//! Freescale PCI windows for the direct ePAPR boot path.

use plan9_arch::power32::{booke, cpu, pci::{self, MemoryWindow}};
use plan9_common::sync::Spinlock;
use plan9_drivers::pci::{
    pci_config_read_word, pci_config_write, pci_config_write_word, PciBarResource, PciConfigAddr, PciDevice,
};

use super::epapr::{double_word, word};

const MEMORY_BASE: u32 = 0xc000_0000;
const MAPPING_LIMIT: u64 = 512 * 1024 * 1024;
const PHYS_LIMIT: u64 = 1 << 36;
const WINDOW_ENABLE: u32 = 1 << 31;

#[derive(Clone, Copy)]
pub(super) struct BookeHost {
    registers: u64,
    physical: u64,
    bus: u64,
    length: u64,
}

struct Allocation {
    host: BookeHost,
    next: u64,
}

static HOST: Spinlock<Option<Allocation>> = Spinlock::new(None);

impl BookeHost {
    pub(super) fn parse(registers: &[u8], ranges: &[u8]) -> Option<Self> {
        let registers = double_word(registers)
            .filter(|address| address & 0xfff == 0 && *address < PHYS_LIMIT)?;
        ranges.chunks_exact(28).find_map(|range| {
            if word(range)? & 0x0300_0000 != 0x0200_0000 {
                return None;
            }
            let bus = double_word(range.get(4..)?)?;
            let physical = double_word(range.get(12..)?)?;
            let length = double_word(range.get(20..)?)?;
            if !length.is_power_of_two() || !(4096..=MAPPING_LIMIT).contains(&length)
                || (bus | physical) & (length - 1) != 0
                || bus < 1 << 30 || bus.checked_add(length)? > 1 << 32
                || physical.checked_add(length)? > PHYS_LIMIT
            {
                return None;
            }
            Some(Self { registers, physical, bus, length })
        })
    }
}

pub(super) unsafe fn configure_booke(host: BookeHost, soc: u64, mapped_soc: u32, ram_end: u32) {
    let Some(offset) = host.registers.checked_sub(soc).filter(|&offset| offset < 0x10_0000) else {
        return;
    };

    // Cover DMA RAM with naturally aligned windows. Each installed window
    // ends at or below the firmware-reported RAM boundary.
    let mut inbound = [0; 3];
    let mut remaining = ram_end;
    for size in &mut inbound {
        if remaining < 4096 { break; }
        *size = 1 << remaining.ilog2();
        remaining -= *size;
    }
    if remaining >= 4096 || inbound[0] == 0 {
        return;
    }

    let registers = mapped_soc + offset as u32;
    let write = |reg, value: u32| ((registers + reg) as *mut u32).write_volatile(value);

    // Outbound window 1 translates the FDT CPU address to the PCI bus address.
    write(0xc30, 0);
    write(0xc20, (host.bus >> 12) as u32);
    write(0xc24, (host.bus >> 44) as u32);
    write(0xc28, (host.physical >> 12) as u32);
    write(0xc30, WINDOW_ENABLE | 0x0004_4000 | (host.length.ilog2() - 1));

    let mut start = 0;
    for (slot, size) in inbound.into_iter().enumerate() {
        let reg = 0xde0 - 0x20 * slot as u32;
        write(reg + 0x10, 0);
        if size != 0 {
            write(reg, start >> 12);
            write(reg + 8, start >> 12);
            write(reg + 12, 0);
            // Local memory, with cache snooping for DMA reads and writes.
            write(reg + 0x10, WINDOW_ENABLE | 0x20f5_5000 | (size.ilog2() - 1));
            start += size;
        }
    }
    cpu::sync();

    *HOST.lock() = Some(Allocation { host, next: host.bus });
    map_booke_window();
    pci::configure_booke(registers, MemoryWindow { bus: host.bus, mapped: MEMORY_BASE, length: host.length });
}

pub(super) unsafe fn map_booke_window() {
    if let Some(allocation) = HOST.lock().as_ref() {
        let host = allocation.host;
        // e500mc TLB1 accepts sizes in powers of four. Split an odd
        // power-of-two aperture into two adjacent supported mappings.
        let size = (host.length as u32) >> (host.length.ilog2() % 2);
        booke::map_kernel(4, MEMORY_BASE, host.physical, size, true);
        if u64::from(size) < host.length {
            booke::map_kernel(5, MEMORY_BASE + size, host.physical + u64::from(size), size, true);
        }
    }
}

/// Direct boot has no firmware to assign endpoint BARs.
pub(crate) fn assign_booke_bars(device: &PciDevice, mut bars: [PciBarResource; 6]) -> [PciBarResource; 6] {
    let mut host = HOST.lock();
    let Some(allocation) = host.as_mut() else { return bars };
    if device.class_code == 6 {
        return bars;
    }

    let command = pci_config_read_word(device.bus, device.dev, device.func, 4);
    pci_config_write_word(device.bus, device.dev, device.func, 4, command & !7);
    let mut index = 0;
    while index < bars.len() {
        let bar = &mut bars[index];
        let wide = bar.raw & 7 == 4;
        if bar.raw & 1 == 0 && bar.size.is_power_of_two() && (!wide || index + 1 < 6) {
            let base = allocation.next.next_multiple_of(bar.size);
            if base.checked_add(bar.size).is_some_and(|end| end <= allocation.host.bus + allocation.host.length) {
                let register = 0x10 + 4 * index as u8;
                let address = |reg| PciConfigAddr::new(device.bus, device.dev, device.func, reg);
                if wide {
                    pci_config_write(address(register + 4), 0);
                }
                bar.raw = base | (bar.raw & 15);
                pci_config_write(address(register), bar.raw as u32);
                allocation.next = base + bar.size;
            }
        }
        index += if wide { 2 } else { 1 };
    }
    pci_config_write_word(device.bus, device.dev, device.func, 4, command);
    bars
}
