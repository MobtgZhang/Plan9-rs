//! Configuration cycles and memory apertures for PPC32 PCI host bridges.

use plan9_common::sync::Spinlock;

use super::cpu::sync;

#[derive(Clone, Copy)]
pub struct MemoryWindow {
    pub bus: u64,
    pub mapped: u32,
    pub length: u64,
}

impl MemoryWindow {
    fn address(self, base: u64, length: u64) -> Option<u64> {
        let offset = base.checked_sub(self.bus)?;
        (length != 0 && offset.checked_add(length)? <= self.length)
            .then(|| u64::from(self.mapped) + offset)
    }
}

enum Bridge {
    UniNorth,
    BookE,
}

struct Host {
    bridge: Bridge,
    registers: u32,
    memory: MemoryWindow,
}

static HOST: Spinlock<Option<Host>> = Spinlock::new(None);

pub fn configure_uni_north(registers: u32, bus: u32, mapped: u32, length: u32) {
    *HOST.lock() = Some(Host {
        bridge: Bridge::UniNorth,
        registers,
        memory: MemoryWindow { bus: bus.into(), mapped, length: length.into() },
    });
}

/// The config registers and memory window must already be mapped as guarded MMIO.
pub unsafe fn configure_booke(registers: u32, memory: MemoryWindow) {
    *HOST.lock() = Some(Host { bridge: Bridge::BookE, registers, memory });
}

pub fn memory_address(base: u64, length: u64) -> Option<u64> {
    HOST.lock().as_ref()?.memory.address(base, length)
}

pub fn config_access<T>(address: u32, offset: u8, operation: impl FnOnce(usize) -> T) -> Option<T> {
    let bus = (address >> 16) as u8;
    let device = (address >> 11) & 31;
    if bus != 0 {
        return None;
    }
    let host = HOST.lock();
    let host = host.as_ref()?;
    let base = host.registers as usize;
    let (index, data, selection) = match host.bridge {
        Bridge::UniNorth if device >= 11 => (
            base + 0x80_0000,
            base + 0xc0_0000 + (address & 4) as usize,
            ((1 << device) | (address & 0x7f8)).to_le(),
        ),
        Bridge::UniNorth => return None,
        Bridge::BookE => (base, base + 4, address),
    };
    // Serialize the selection and data phases across CPUs.
    unsafe { (index as *mut u32).write_volatile(selection) };
    sync();
    let result = operation(data + usize::from(offset));
    sync();
    Some(result)
}
