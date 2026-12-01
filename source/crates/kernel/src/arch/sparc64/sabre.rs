use core::arch::asm;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};
use plan9_bootfs::handoff::{SabreRoute, MAX_SABRE_ROUTES};
use plan9_common::{sync::Spinlock, types::PhysAddr};
use plan9_drivers::pci::{pci_config_read, pci_config_read_byte, PciConfigAddr};

use crate::dev::PciDeviceInfo;

const REGISTERS: u64 = 0x01fe_0000_0000;
pub(super) const IO: u64 = 0x01fe_0200_0000;
const PCI_MEMORY: u64 = 0x01ff_0000_0000;
const IOMMU_CONTROL: u64 = REGISTERS + 0x200;
const IOMMU_TSB: u64 = REGISTERS + 0x208;
const IOMMU_FLUSH: u64 = REGISTERS + 0x210;
const PAGE_SIZE: u64 = 8192;
const ENTRIES: usize = PAGE_SIZE as usize / size_of::<u64>();
const DVMA_BASE: u64 = (1 << 32) - (ENTRIES as u64 * PAGE_SIZE);
const IOPTE_ADDRESS: u64 = 0x01ff_ffff_e000;
const IOPTE_VALID: u64 = 1 << 63;
const IOPTE_CACHE: u64 = 1 << 4;
const IOPTE_WRITE: u64 = 1 << 1;

#[no_mangle]
static sparc_pci_ack: [[AtomicU64; 4]; 48] = [const { [const { AtomicU64::new(0) }; 4] }; 48];

#[no_mangle]
static sparc_pci_interrupts: [AtomicU64; 48] = [const { AtomicU64::new(0) }; 48];

static IOMMU: Spinlock<Option<PhysAddr>> = Spinlock::new(None);
static FIRMWARE_ROUTES: Spinlock<[Option<SabreRoute>; MAX_SABRE_ROUTES]> = Spinlock::new([None; MAX_SABRE_ROUTES]);

pub(crate) fn set_firmware_routes(routes: [Option<SabreRoute>; MAX_SABRE_ROUTES]) {
    *FIRMWARE_ROUTES.lock() = routes;
}

fn firmware_route(bus: u8, slot: u8, function: u8, pin: u8) -> Option<u8> {
    let key = SabreRoute::key(bus, slot, function, pin);
    let routes = FIRMWARE_ROUTES.lock();
    let mut matches = routes.iter().flatten().filter(|route| route.matches(key));
    let ino = matches.next()?.ino;
    matches.all(|route| route.ino == ino).then_some(ino)
}

fn present() -> bool {
    pci_config_read(PciConfigAddr::new(0, 0, 0, 0)) == 0xa000_108e
}

pub(crate) fn memory_address(base: u64, size: u64) -> Option<PhysAddr> {
    (present() && base != 0 && size != 0 && base.checked_add(size)? <= 1 << 32)
        .then(|| PhysAddr::new(PCI_MEMORY + base))
}

pub(crate) fn intx(device: &PciDeviceInfo) -> Option<u8> {
    if !present() {
        return None;
    }
    let mut pin = pci_config_read_byte(device.bus, device.dev, device.func, 0x3d).checked_sub(1)?;
    if pin >= 4 {
        return None;
    }
    let (mut bus, mut slot, mut function) = (device.bus, device.dev, device.func);
    loop {
        if let Some(ino) = firmware_route(bus, slot, function, pin + 1) {
            crate::serial::put_bytes(b"[pci] Sabre firmware INTx INO ");
            crate::serial::put_hex_u32(u32::from(ino));
            crate::serial::put_bytes(b"\n");
            return Some(ino);
        }
        let bridge = crate::dev::pci_iter().find(|bridge| {
            (bridge.class_code, bridge.subclass) == (6, 4) && bridge.bus < bus
                && pci_config_read_byte(bridge.bus, bridge.dev, bridge.func, 0x19) == bus
        })?;
        if bridge.bus == 0 {
            if (bridge.vendor_id, bridge.device_id, bridge.dev) != (0x108e, 0x5000, 1) {
                return None;
            }
            return match (bridge.func, slot) {
                (0, 0..=3) => Some(0x10 + slot * 4 + pin),
                (1, 1) => Some(0x21),
                (1, 3) => Some(0x20),
                (1, 0 | 2) => Some(slot * 4 + pin),
                _ => None,
            };
        }
        pin = (pin + slot) & 3;
        (bus, slot, function) = (bridge.bus, bridge.dev, bridge.func);
    }
}

pub(crate) fn register_io_ack(ino: u8, port: u16) -> bool {
    register_ack(ino, IO + u64::from(port), false)
}

pub(super) fn io_ack_registered(port: u16) -> bool {
    let encoded = (IO + u64::from(port)) << 1;
    sparc_pci_ack.iter().flatten().any(|source| source.load(Ordering::Acquire) == encoded)
}

pub(crate) fn register_memory_ack(ino: u8, address: PhysAddr) -> bool {
    let address = address.as_u64();
    (PCI_MEMORY..PCI_MEMORY + (1 << 32)).contains(&address) && address & 3 == 0
        && register_ack(ino, address, true)
}

pub(crate) fn register_memory_byte_ack(ino: u8, address: u64) -> bool {
    (PCI_MEMORY..PCI_MEMORY + (1 << 32)).contains(&address) && register_ack(ino, address, false)
}

fn register_ack(ino: u8, address: u64, word: bool) -> bool {
    let Some(sources) = sparc_pci_ack.get(usize::from(ino)) else { return false };
    let encoded = address << 1 | u64::from(word);
    if !sources.iter().any(|source| {
        source.compare_exchange(0, encoded, Ordering::Release, Ordering::Relaxed).is_ok()
            || source.load(Ordering::Relaxed) == encoded
    }) {
        return false;
    }
    let map = if ino < 0x20 { 0x0c04 + u64::from(ino / 4) * 8 }
        else { 0x1004 + u64::from(ino - 0x20) * 8 };
    unsafe {
        asm!("membar #Sync", "lda [{map}] 0x15, {value}", "or {value}, {enable}, {value}",
            "stwa {value}, [{map}] 0x15", "membar #Sync",
            map = in(reg) REGISTERS + map, enable = in(reg) 0x8000_0000u64,
            value = out(reg) _, options(nostack, preserves_flags));
    }
    true
}

pub(crate) fn interrupt_count(ino: u8) -> u64 {
    sparc_pci_interrupts.get(usize::from(ino)).map_or(0, |count| count.load(Ordering::Acquire))
}

fn iommu_write(address: u64, value: u64) {
    unsafe {
        asm!("membar #Sync", "stxa {value}, [{address}] 0x15", "membar #Sync",
            address = in(reg) address, value = in(reg) value, options(nostack, preserves_flags));
    }
}

fn table_entry(table: PhysAddr, index: usize) -> *mut u64 {
    (table.as_u64() as *mut u64).wrapping_add(index)
}

pub(crate) fn map_dma<const COUNT: usize>(pages: &[PhysAddr; COUNT]) -> Option<[u64; COUNT]> {
    if !present() || COUNT == 0 || COUNT > ENTRIES
        || pages.iter().any(|page| page.as_u64() == 0 || page.as_u64() & !IOPTE_ADDRESS != 0)
    {
        return None;
    }
    let mut state = IOMMU.lock();
    let table = match *state {
        Some(table) => table,
        None => {
            let table = crate::frame_alloc::frame_alloc_zeroed()?;
            iommu_write(IOMMU_TSB, table.as_u64());
            iommu_write(IOMMU_CONTROL, 1);
            *state = Some(table);
            table
        }
    };
    let first = (0..=ENTRIES - COUNT).find(|&first| (first..first + COUNT).all(|index| {
        unsafe { table_entry(table, index).read_volatile() == 0 }
    }))?;
    Some(core::array::from_fn(|offset| {
        let index = first + offset;
        let dvma = DVMA_BASE + index as u64 * PAGE_SIZE;
        let pte = IOPTE_VALID | IOPTE_CACHE | IOPTE_WRITE | pages[offset].as_u64();
        unsafe { table_entry(table, index).write_volatile(pte) };
        iommu_write(IOMMU_FLUSH, dvma);
        dvma
    }))
}

pub(crate) fn unmap_dma(addresses: &[u64]) {
    let state = IOMMU.lock();
    if let Some(table) = *state {
        for &dvma in addresses {
            if (DVMA_BASE..1 << 32).contains(&dvma) && dvma % PAGE_SIZE == 0 {
                let index = ((dvma - DVMA_BASE) / PAGE_SIZE) as usize;
                unsafe { table_entry(table, index).write_volatile(0) };
                iommu_write(IOMMU_FLUSH, dvma);
            }
        }
    }
}
