//! PCI Bus Driver
//!
//! Implements PCI configuration space access and device enumeration.


extern crate alloc;
extern crate plan9_common;
extern crate plan9_arch;

use plan9_common::error::{ Result };use plan9_common::types::PhysAddr;

// ============================================================================
// PCI Configuration Space
// ============================================================================

/// PCI address port (CONFIG_ADDRESS)
pub const PCI_CONFIG_ADDR: u16 = 0xCF8;

/// PCI data port (CONFIG_DATA)
pub const PCI_CONFIG_DATA: u16 = 0xCFC;

/// PCI config address register format
#[derive(Debug, Clone, Copy)]
pub struct PciConfigAddr(u32);

impl PciConfigAddr {
    /// Create address for bus, device, function, and register.
    ///
    /// `reg` is a byte offset into config space (0..255). The address
    /// register only carries bits [7:0]; byte selection (`reg & 3`) is done
    /// by the caller when extracting a word/byte from the 32-bit data.
    pub fn new(bus: u8, dev: u8, func: u8, reg: u8) -> Self {
        Self(
            (1 << 31) |           // Enable bit
            ((bus as u32) << 16) |
            ((dev as u32) << 11) |
            ((func as u32) << 8) |
            (reg as u32 & 0xFC)
        )
    }
}

/// PCI vendor/device ID
#[derive(Debug, Clone, Copy)]
pub struct PciVendorId(u16);

impl PciVendorId {
    pub const NONE: Self = Self(0xFFFF);
    pub fn vendor(&self) -> u16 { self.0 & 0xFFFF }
    pub fn device(&self) -> u16 { 0 }  // Placeholder - actual impl would need u32
    pub fn is_none(&self) -> bool { self.0 == 0xFFFF }
}

/// PCI device information
#[derive(Debug, Clone, Copy)]
pub struct PciDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
}

#[derive(Clone, Copy, Default)]
pub struct PciBarResource {
    pub raw: u64,
    pub size: u64,
}

impl PciBarResource {
    pub fn memory_range(self, minimum: u64) -> Option<(u64, u64)> {
        if self.raw & 1 != 0 || !matches!(self.raw & 6, 0 | 4)
            || (self.raw & 6 == 0 && self.raw >> 32 != 0)
            || !self.size.is_power_of_two() || self.size < minimum
        {
            return None;
        }
        let base = self.raw & !15;
        if base == 0 || base & (self.size - 1) != 0 || base.checked_add(self.size).is_none() {
            return None;
        }
        Some((base, self.size))
    }
}

#[cfg(test)]
mod bar_resource_tests {
    use super::PciBarResource;

    #[test]
    fn accepts_aligned_memory_resources() {
        assert_eq!(PciBarResource { raw: 0xfebf_0000, size: 4096 }.memory_range(256), Some((0xfebf_0000, 4096)));
        assert_eq!(PciBarResource { raw: 0x1_0000_000c, size: 8192 }.memory_range(8192), Some((0x1_0000_0000, 8192)));
    }

    #[test]
    fn rejects_unassigned_or_inconsistent_resources() {
        for (raw, size) in [(0, 4096), (0xfebf_0001, 4096), (0xfebf_0006, 4096),
            (0xfebf_0000, 0), (0xfebf_0000, 3072), (0xfebf_0010, 4096),
            (0x1_0000_0000, 4096), (0xffff_ffff_ffff_f004, 4096)] {
            assert_eq!(PciBarResource { raw, size }.memory_range(256), None);
        }
        assert_eq!(PciBarResource { raw: 0xfebf_0000, size: 4096 }.memory_range(8192), None);
    }
}

impl PciDevice {
    pub fn probe_bars(&self) -> [PciBarResource; 6] {
        let mut bars = [PciBarResource::default(); 6];
        if (self.class_code, self.subclass) == (6, 0) {
            return bars;
        }
        let count = match pci_config_read_byte(self.bus, self.dev, self.func, 0x0e) & 0x7f {
            0 => 6,
            1 => 2,
            _ => return bars,
        };
        let address = |reg| PciConfigAddr::new(self.bus, self.dev, self.func, reg);
        let command = pci_config_read_word(self.bus, self.dev, self.func, 4);
        pci_config_write_word(self.bus, self.dev, self.func, 4, command & !7);
        let mut index = 0;
        while index < count {
            let register = address(0x10 + 4 * index as u8);
            let original = pci_config_read(register);
            let io = original & 1 != 0;
            let wide = !io && original & 6 == 4;
            if wide && index + 1 == count {
                break;
            }
            let high = address(0x14 + 4 * index as u8);
            let original_high = if wide { pci_config_read(high) } else { 0 };
            pci_config_write(register, u32::MAX);
            if wide {
                pci_config_write(high, u32::MAX);
            }
            let mask = pci_config_read(register);
            let mask_high = if wide { pci_config_read(high) } else { 0 };
            pci_config_write(register, original);
            if wide {
                pci_config_write(high, original_high);
            }
            let address_mask = if io { !3 } else { !15 };
            let size = if wide {
                (u64::from(mask_high) << 32 | u64::from(mask & address_mask)).wrapping_neg()
            } else if io && mask & 0xffff_0000 == 0 {
                u64::from(((mask & address_mask) as u16).wrapping_neg())
            } else {
                u64::from((mask & address_mask).wrapping_neg())
            };
            bars[index] = PciBarResource {
                raw: u64::from(original_high) << 32 | u64::from(original),
                size,
            };
            index += if wide { 2 } else { 1 };
        }
        pci_config_write_word(self.bus, self.dev, self.func, 4, command);
        bars
    }
}

/// PCI capability list structure
#[derive(Debug, Clone)]
pub struct PciCapability {
    pub id: u8,
    pub size: u8,
    pub data: [u8; 252],
}

impl Default for PciCapability {
    fn default() -> Self {
        Self {
            id: 0,
            size: 0,
            data: [0u8; 252],
        }
    }
}

/// PCI BAR (Base Address Register)
// Note: Unions cannot derive Debug, Clone, or Copy in Rust
pub union PciBar {
    pub raw: u32,
    pub memory: PciBarMemory,
    pub io: PciBarIo,
}

impl PciBar {
    /// Create from raw value
    pub const fn from_raw(raw: u32) -> Self {
        Self { raw }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PciBarMemory {
    pub addr: u32,
    pub _type: u8,    // 0=32-bit, 1=64-bit, 2=1M
    pub prefetch: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PciBarIo {
    pub addr: u32,
    pub _type: bool,  // 32-bit vs 64-bit
}

// ============================================================================
// PCI Access Functions
// ============================================================================

pub fn mmio_address(physical: u64) -> u64 {
    #[cfg(target_arch = "riscv64")]
    return crate::plan9_arch::hal::mmu::paging_phys_to_virt(physical);
    #[cfg(any(target_arch = "loongarch64", target_arch = "mips64"))]
    return crate::plan9_arch::hal::mmu::mmio_phys_to_virt(physical);
    #[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64")))]
    physical
}

pub fn dma_address(physical: u64) -> u64 {
    #[cfg(target_arch = "mips64")]
    return mmio_address(physical);
    #[cfg(not(target_arch = "mips64"))]
    physical
}

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "mips64"
))]
fn ecam_config_addr(addr: PciConfigAddr) -> u64 {
    // aarch64/riscv64/loongarch64 have no port I/O: read through the MMIO
    // ECAM window.  QEMU aarch64 virt exposes the Enhanced Configuration
    // Access at VIRT_PCIE_ECAM = 0x40_1000_0000, QEMU riscv64 virt at
    // 0x3000_0000 and QEMU loongarch64 virt at 0x2000_0000 (4 KiB per
    // function slot each).
    #[cfg(target_arch = "aarch64")]
    const ECAM: u64 = 0x40_1000_0000;
    #[cfg(target_arch = "riscv64")]
    const ECAM: u64 = 0x3000_0000;
    #[cfg(target_arch = "loongarch64")]
    const ECAM: u64 = 0x2000_0000;
    #[cfg(target_arch = "mips64")]
    const ECAM: u64 = 0x1a00_0000;
    let a = addr.0;
    let bus  = ((a >> 16) & 0xFF) as u64;
    let dev  = ((a >> 11) & 0x1F) as u64;
    let func = ((a >> 8) & 0x07) as u64;
    let off  = (a & 0xFC) as u64;
    mmio_address(ECAM + (bus << 20) + (dev << 15) + (func << 12) + off)
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64"))]
pub fn pci_config_read(addr: PciConfigAddr) -> u32 {
    unsafe { core::ptr::read_volatile(ecam_config_addr(addr) as *const u32) }
}

/// Read PCI configuration dword
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub fn pci_config_read(addr: PciConfigAddr) -> u32 {
    // Write address to config address port
    crate::plan9_arch::hal::outl(PCI_CONFIG_ADDR, addr.0);

    // Read data from config data port
    crate::plan9_arch::hal::inl(PCI_CONFIG_DATA)
}

/// Write PCI configuration dword
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "mips64"
))]
pub fn pci_config_write(addr: PciConfigAddr, val: u32) {
    unsafe { core::ptr::write_volatile(ecam_config_addr(addr) as *mut u32, val) }
}

/// Write PCI configuration dword
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub fn pci_config_write(addr: PciConfigAddr, val: u32) {
    crate::plan9_arch::hal::outl(PCI_CONFIG_ADDR, addr.0);
    crate::plan9_arch::hal::outl(PCI_CONFIG_DATA, val);
}

#[cfg(target_arch = "sparc64")]
const SABRE_CONFIG: u64 = 0x01fe_0100_0000;

#[cfg(target_arch = "sparc64")]
fn sabre_config_addr(addr: PciConfigAddr) -> u64 {
    SABRE_CONFIG + u64::from(addr.0 & 0x00ff_ffff)
}

#[cfg(target_arch = "sparc64")]
pub fn pci_config_read(addr: PciConfigAddr) -> u32 {
    let value: u64;
    unsafe {
        core::arch::asm!("lduwa [{addr}] 0x1d, {value}",
            addr = in(reg) sabre_config_addr(addr), value = out(reg) value,
            options(nostack, preserves_flags));
    }
    value as u32
}

#[cfg(target_arch = "sparc64")]
pub fn pci_config_write(addr: PciConfigAddr, val: u32) {
    unsafe {
        core::arch::asm!("stwa {value}, [{addr}] 0x1d",
            addr = in(reg) sabre_config_addr(addr), value = in(reg) u64::from(val),
            options(nostack, preserves_flags));
    }
}

#[cfg(target_arch = "powerpc64")]
static PSERIES_CONFIG: plan9_common::sync::Spinlock<Option<(u64, u8, u32, u32)>> =
    plan9_common::sync::Spinlock::new(None);

/// # Safety
/// The tokens must identify the emulated pSeries RTAS PCI configuration calls.
#[cfg(target_arch = "powerpc64")]
pub unsafe fn configure_pseries(buid: u64, last_bus: u8, read_token: u32, write_token: u32) {
    *PSERIES_CONFIG.lock() = Some((buid, last_bus, read_token, write_token));
}

#[cfg(target_arch = "powerpc64")]
fn pseries_config(addr: PciConfigAddr, offset: u8, size: u32, value: Option<u32>) -> Option<u32> {
    let host = PSERIES_CONFIG.lock();
    let (buid, last_bus, read, write) = (*host)?;
    if (addr.0 >> 16) as u8 > last_bus {
        return None;
    }
    let address = addr.0 & 0x00ff_ffff | u32::from(offset);
    let mut packet = [read, 4, 2, address, (buid >> 32) as u32, buid as u32, size, u32::MAX, u32::MAX];
    let status = if let Some(value) = value {
        packet[0] = write;
        packet[1] = 5;
        packet[2] = 1;
        packet[7] = value;
        8
    } else {
        7
    };
    if !unsafe { plan9_arch::power64::qemu_rtas(packet.as_mut_ptr()) } || packet[status] != 0 {
        return None;
    }
    Some(packet[8])
}

#[cfg(target_arch = "powerpc64")]
pub fn pci_config_read(addr: PciConfigAddr) -> u32 {
    pseries_config(addr, 0, 4, None).unwrap_or(u32::MAX)
}

#[cfg(target_arch = "powerpc64")]
pub fn pci_config_write(addr: PciConfigAddr, val: u32) {
    pseries_config(addr, 0, 4, Some(val));
}

#[cfg(target_arch = "powerpc")]
mod uni_north {
    use super::PciConfigAddr;
    use plan9_arch::power32::cpu::sync;
    use plan9_common::sync::Spinlock;

    struct RootBus {
        registers: u32,
        bus_start: u64,
        host_start: u64,
        length: u64,
    }

    static HOST: Spinlock<Option<RootBus>> = Spinlock::new(None);

    pub fn configure(registers: u32, bus_start: u32, host_start: u32, length: u32) {
        *HOST.lock() = Some(RootBus {
            registers, bus_start: bus_start.into(), host_start: host_start.into(), length: length.into(),
        });
    }

    pub fn memory_address(base: u64, length: u64) -> Option<u64> {
        let host = HOST.lock();
        let host = host.as_ref()?;
        let offset = base.checked_sub(host.bus_start)?;
        (length != 0 && offset.checked_add(length)? <= host.length).then(|| host.host_start + offset)
    }

    pub(super) fn access<T>(address: PciConfigAddr, offset: u8, operation: impl FnOnce(usize) -> T) -> Option<T> {
        let bus = (address.0 >> 16) as u8;
        let device = (address.0 >> 11) & 31;
        if bus != 0 || device < 11 {
            return None;
        }
        let host = HOST.lock();
        let base = host.as_ref()?.registers as usize;
        let selection = (1 << device) | (address.0 & 0x7f8);
        // UniNorth uses an eight-byte configuration data aperture.
        let offset = (address.0 & 4) as usize + usize::from(offset);
        // SAFETY: firmware selected a UniNorth root bus and handed off
        // its physical register range. The lock covers both MMIO cycles.
        unsafe { ((base + 0x80_0000) as *mut u32).write_volatile(selection.to_le()) };
        sync();
        let result = operation(base + 0xc0_0000 + offset);
        sync();
        drop(host);
        Some(result)
    }
}

#[cfg(target_arch = "powerpc")]
pub use uni_north::{configure as configure_uni_north, memory_address as uni_north_memory_address};

#[cfg(target_arch = "powerpc")]
pub fn pci_config_read(addr: PciConfigAddr) -> u32 {
    uni_north::access(addr, 0, |ptr| u32::from_le(unsafe { (ptr as *const u32).read_volatile() }))
        .unwrap_or(u32::MAX)
}

#[cfg(target_arch = "powerpc")]
pub fn pci_config_write(addr: PciConfigAddr, val: u32) {
    uni_north::access(addr, 0, |ptr| unsafe { (ptr as *mut u32).write_volatile(val.to_le()) });
}

/// Read PCI vendor/device ID
pub fn pci_vendor_id(bus: u8, dev: u8, func: u8) -> u32 {
    let addr = PciConfigAddr::new(bus, dev, func, 0);
    pci_config_read(addr)
}

macro_rules! config_access {
    ($read:ident, $write:ident, $width:ty, $mask:literal, $in:ident, $out:ident, $load:literal, $store:literal) => {
        pub fn $read(bus: u8, dev: u8, func: u8, reg: u8) -> $width {
            let address = PciConfigAddr::new(bus, dev, func, reg);
            let offset = reg & $mask;
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                use crate::plan9_arch::hal::{outl, $in};
                outl(PCI_CONFIG_ADDR, address.0);
                $in(PCI_CONFIG_DATA + u16::from(offset))
            }
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64"))]
            unsafe { core::ptr::read_volatile((ecam_config_addr(address) + u64::from(offset)) as *const $width) }
            #[cfg(target_arch = "sparc64")]
            {
                let value: u64;
                unsafe {
                    core::arch::asm!($load, addr = in(reg) sabre_config_addr(address) + u64::from(offset),
                        value = out(reg) value, options(nostack, preserves_flags));
                }
                value as $width
            }
            #[cfg(target_arch = "powerpc")]
            {
                uni_north::access(address, offset, |ptr| <$width>::from_le(unsafe { (ptr as *const $width).read_volatile() }))
                    .unwrap_or(<$width>::MAX)
            }
            #[cfg(target_arch = "powerpc64")]
            { pseries_config(address, offset, size_of::<$width>() as u32, None).unwrap_or(u32::MAX) as $width }
        }

        pub fn $write(bus: u8, dev: u8, func: u8, reg: u8, value: $width) {
            let address = PciConfigAddr::new(bus, dev, func, reg);
            let offset = reg & $mask;
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                use crate::plan9_arch::hal::{outl, $out};
                outl(PCI_CONFIG_ADDR, address.0);
                $out(PCI_CONFIG_DATA + u16::from(offset), value);
            }
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64"))]
            unsafe { core::ptr::write_volatile((ecam_config_addr(address) + u64::from(offset)) as *mut $width, value) };
            #[cfg(target_arch = "sparc64")]
            unsafe {
                core::arch::asm!($store, addr = in(reg) sabre_config_addr(address) + u64::from(offset),
                    value = in(reg) u64::from(value), options(nostack, preserves_flags));
            }
            #[cfg(target_arch = "powerpc")]
            { uni_north::access(address, offset, |ptr| unsafe { (ptr as *mut $width).write_volatile(value.to_le()) }); }
            #[cfg(target_arch = "powerpc64")]
            { pseries_config(address, offset, size_of::<$width>() as u32, Some(u32::from(value))); }
        }
    };
}

config_access!(pci_config_read_byte, pci_config_write_byte, u8, 3, inb, outb,
    "lduba [{addr}] 0x1d, {value}", "stba {value}, [{addr}] 0x1d");
config_access!(pci_config_read_word, pci_config_write_word, u16, 2, inw, outw,
    "lduha [{addr}] 0x1d, {value}", "stha {value}, [{addr}] 0x1d");

// ============================================================================
// PCI Device Header
// ============================================================================

/// PCI header type 0 (standard device)
#[derive(Debug, Clone, Copy, Default)]
pub struct PciHeader {
    pub vendor_id: u16,
    pub device_id: u16,
    pub command: u16,
    pub status: u16,
    pub revision: u8,
    pub prog_if: u8,
    pub subclass: u8,
    pub class_code: u8,
    pub cache_line_size: u8,
    pub latency_timer: u8,
    pub header_type: u8,
    pub bist: u8,
}

impl PciHeader {
    /// Read header from PCI config space
    pub fn read(bus: u8, dev: u8, func: u8) -> Self {
        let reg0 = pci_config_read(PciConfigAddr::new(bus, dev, func, 0));
        let reg1 = pci_config_read(PciConfigAddr::new(bus, dev, func, 4));
        let reg2 = pci_config_read(PciConfigAddr::new(bus, dev, func, 8));

        Self {
            vendor_id: (reg0 & 0xFFFF) as u16,
            device_id: (reg0 >> 16) as u16,
            command: (reg1 & 0xFFFF) as u16,
            status: (reg1 >> 16) as u16,
            revision: (reg2 & 0xFF) as u8,
            prog_if: ((reg2 >> 8) & 0xFF) as u8,
            subclass: ((reg2 >> 16) & 0xFF) as u8,
            class_code: ((reg2 >> 24) & 0xFF) as u8,
            cache_line_size: pci_config_read_byte(bus, dev, func, 12),
            latency_timer: pci_config_read_byte(bus, dev, func, 13),
            header_type: pci_config_read_byte(bus, dev, func, 14),
            bist: pci_config_read_byte(bus, dev, func, 15),
        }
    }

    /// Check if this is a multi-function device
    pub fn is_multi_function(&self) -> bool {
        (self.header_type & 0x80) != 0
    }

    /// Get header type (0=standard, 1=bridge, 2=cardbus)
    pub fn header_type(&self) -> u8 {
        self.header_type & 0x7F
    }

    /// Get BAR at index (0-5)
    pub fn read_bar(&self, bus: u8, dev: u8, func: u8, index: usize) -> u32 {
        if index > 5 { return 0; }
        pci_config_read(PciConfigAddr::new(bus, dev, func, 0x10 + (index as u8) * 4))
    }

    /// Check if BAR is I/O space
    pub fn bar_is_io(bar: u32) -> bool {
        (bar & 1) != 0
    }

    /// Get I/O base address from BAR
    pub fn bar_io_addr(bar: u32) -> u32 {
        bar & !3
    }

    /// Get memory base address from BAR
    pub fn bar_mem_addr(bar: u32) -> (PhysAddr, u32, bool) {
        let addr = bar & !0xF;
        let _bar_type = ((bar >> 1) & 0x3) as u8;
        let prefetch = (bar & 0x8) != 0;
        (PhysAddr::new(addr as u64), 0xFFFFFFFF - addr + 1, prefetch)
    }

    /// Get BAR size (write all 1s, read back)
    pub fn bar_size(bus: u8, dev: u8, func: u8, index: usize) -> u32 {
        if index > 5 { return 0; }

        let reg = 0x10 + (index * 4) as u8;
        let original = pci_config_read(PciConfigAddr::new(bus, dev, func, reg));

        // Check if it's an I/O BAR
        if Self::bar_is_io(original) {
            pci_config_write(PciConfigAddr::new(bus, dev, func, reg), 0xFFFFFFFC);
            let size = pci_config_read(PciConfigAddr::new(bus, dev, func, reg)) & 0xFFFFFFFC;
            pci_config_write(PciConfigAddr::new(bus, dev, func, reg), original);
            !size + 1
        } else {
            pci_config_write(PciConfigAddr::new(bus, dev, func, reg), 0xFFFFFFF0);
            let size = pci_config_read(PciConfigAddr::new(bus, dev, func, reg)) & 0xFFFFFFF0;
            pci_config_write(PciConfigAddr::new(bus, dev, func, reg), original);
            !size + 1
        }
    }
}

// ============================================================================
// PCI Bus Scan
// ============================================================================

/// PCI device iterator
pub struct PciDeviceIter {
    buses: [u8; 256],
    seen: [bool; 256],
    bus_count: usize,
    current_bus: usize,
    current_dev: u8,
    current_func: u8,
    done: bool,
}

impl PciDeviceIter {
    pub fn new() -> Self {
        let mut seen = [false; 256];
        seen[0] = true;
        Self {
            buses: [0; 256],
            seen,
            bus_count: 1,
            current_bus: 0,
            current_dev: 0,
            current_func: 0,
            done: false,
        }
    }

    /// Scan every bus/device/function slot.  The PCI header's "multifunction"
    /// bit is not reliable for slots that expose a single function (e.g. the
    /// ISA bridge on device 31, function 0, while SATA is function 2), so we
    /// iterate all eight functions explicitly.
    fn next_internal(&mut self) -> Option<PciDevice> {
        while !self.done {
            let bus = self.buses[self.current_bus];
            let vendor = pci_vendor_id(bus, self.current_dev, self.current_func) as u16;

            if vendor != u16::MAX && vendor != 0 {
                let header = PciHeader::read(bus, self.current_dev, self.current_func);

                if header.class_code == class::BRIDGE && header.subclass == 4 && header.header_type() == 1 {
                    let numbers = pci_config_read(PciConfigAddr::new(bus, self.current_dev, self.current_func, 0x18));
                    let secondary = (numbers >> 8) as u8;
                    let subordinate = (numbers >> 16) as u8;
                    if numbers as u8 == bus && secondary > bus && secondary <= subordinate
                        && !self.seen[usize::from(secondary)]
                    {
                        self.seen[usize::from(secondary)] = true;
                        self.buses[self.bus_count] = secondary;
                        self.bus_count += 1;
                    }
                }

                let device = PciDevice {
                    bus,
                    dev: self.current_dev,
                    func: self.current_func,
                    vendor_id: header.vendor_id,
                    device_id: header.device_id,
                    class_code: header.class_code,
                    subclass: header.subclass,
                    prog_if: header.prog_if,
                    revision: header.revision,
                };

                self.advance();
                return Some(device);
            }

            self.advance();
        }
        None
    }

    fn advance(&mut self) {
        if self.current_func < 7 {
            self.current_func += 1;
        } else {
            self.current_func = 0;
            if self.current_dev < 31 {
                self.current_dev += 1;
            } else {
                self.current_dev = 0;
                self.current_bus += 1;
                self.done = self.current_bus == self.bus_count;
            }
        }
    }
}

impl Iterator for PciDeviceIter {
    type Item = PciDevice;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_internal()
    }
}

// ============================================================================
// PCI Device Driver Trait
// ============================================================================

/// PCI device driver trait
pub trait PciDriver {
    /// Get the vendor ID this driver supports
    fn vendor_id(&self) -> u16;
    /// Get the device ID this driver supports
    fn device_id(&self) -> u16;
    /// Initialize the device
    fn init(&mut self, device: &PciDevice) -> Result<()>;
    /// Handle interrupt
    fn interrupt(&mut self);
}

// ============================================================================
// Common PCI Classes
// ============================================================================

/// PCI class codes
pub mod class {
    pub const UNCLASSIFIED: u8 = 0x00;
    pub const MASS_STORAGE: u8 = 0x01;
    pub const NETWORK: u8 = 0x02;
    pub const DISPLAY: u8 = 0x03;
    pub const MULTIMEDIA: u8 = 0x04;
    pub const MEMORY: u8 = 0x05;
    pub const BRIDGE: u8 = 0x06;
    pub const SIMPLE_COMM: u8 = 0x07;
    pub const BASE_SYSTEM: u8 = 0x08;
    pub const INPUT: u8 = 0x09;
    pub const DOCKING: u8 = 0x0A;
    pub const PROCESSOR: u8 = 0x0B;
    pub const SERIAL_BUS: u8 = 0x0C;
    pub const WIRELESS: u8 = 0x0D;
    pub const I2O: u8 = 0x0E;
    pub const SATELLITE: u8 = 0x0F;
    pub const CRYPTO: u8 = 0x10;
    pub const DSP: u8 = 0x11;
    pub const RECIPROCATING: u8 = 0x12;
    pub const OTHER: u8 = 0xFF;
}

/// Known vendor IDs
pub mod vendor {
    pub const INTEL: u16 = 0x8086;
    pub const AMD: u16 = 0x1022;
    pub const VMWARE: u16 = 0x15AD;
    pub const QEMU: u16 = 0x1234;
    pub const REALTEK: u16 = 0x10EC;
    pub const NVIDIA: u16 = 0x10DE;
    pub const VIRTIO: u16 = 0x1AF4;
}

/// Common device IDs
pub mod device {
    // Intel
    pub const INTEL_82544GC: u16 = 0x100C;
    pub const INTEL_82540EM: u16 = 0x100E;  // E1000
    pub const INTEL_82574L: u16 = 0x10D3;  // ICH9
    pub const INTEL_82545EM: u16 = 0x100F;  // E1000

    // VirtIO
    pub const VIRTIO_NET: u16 = 0x1000;
    pub const VIRTIO_BLOCK: u16 = 0x1001;
    pub const VIRTIO_BALLOON: u16 = 0x1002;
    pub const VIRTIO_CONSOLE: u16 = 0x1003;
    pub const VIRTIO_SCSI: u16 = 0x1004;
    pub const VIRTIO_RNG: u16 = 0x1005;
}

// ============================================================================
// MSI/MSI-X Support
// ============================================================================

const MSI_ID: u8 = 5;
const MSI_ENABLE: u16 = 1;
const MSI_MULTIPLE_ENABLE: u16 = 0x70;
const MSI_ADDRESS_64: u16 = 0x80;
const MSI_VECTOR_MASK: u16 = 0x100;
const MSI_EXTENDED_DATA_ENABLE: u16 = 0x400;
const MSIX_ID: u8 = 0x11;
const MSIX_TABLE_SIZE: u16 = 0x07ff;
const MSIX_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_ENTRY_SIZE: u64 = 16;
const MSIX_VECTOR_MASK: u32 = 1;

fn find_capability(config: &impl Fn(u8) -> u32, wanted: u8) -> Option<(u8, u16)> {
    if config(4) & (1 << 20) == 0 || (config(0x0c) >> 16) & 0x7f > 1 {
        return None;
    }
    let mut offset = config(0x34) as u8;
    let mut seen = 0u64;
    while (0x40..=0xfc).contains(&offset) && offset % 4 == 0 {
        let slot = 1u64 << (offset / 4);
        if seen & slot != 0 {
            return None;
        }
        seen |= slot;
        let [id, next, low, high] = config(offset).to_le_bytes();
        if id == wanted {
            return Some((offset, u16::from_le_bytes([low, high])));
        }
        offset = next;
    }
    None
}

#[derive(Debug, Clone, Copy)]
pub struct MsiCapability {
    offset: u8,
    address_64: bool,
    mask_offset: Option<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct MsiMessage {
    pub address: u64,
    pub data: u32,
}

impl MsiCapability {
    fn find(config: impl Fn(u8) -> u32) -> Option<Self> {
        let (offset, control) = find_capability(&config, MSI_ID)?;
        let address_64 = control & MSI_ADDRESS_64 != 0;
        let data = u16::from(offset) + if address_64 { 12 } else { 8 };
        let has_mask = control & MSI_VECTOR_MASK != 0;
        if data + if has_mask { 12 } else { 2 } > 256 {
            return None;
        }
        let mask_offset = has_mask.then(|| (data + 4) as u8);
        Some(Self { offset, address_64, mask_offset })
    }

    pub fn read(device: &PciDevice) -> Option<Self> {
        Self::find(|offset| pci_config_read(PciConfigAddr::new(device.bus, device.dev, device.func, offset)))
    }

    fn program(
        self,
        message: MsiMessage,
        config: impl Fn(u8) -> u32,
        mut write_word: impl FnMut(u8, u16),
        mut write_dword: impl FnMut(u8, u32),
    ) -> Option<()> {
        if message.address == 0 || message.address & 3 != 0 || (!self.address_64 && message.address >> 32 != 0) {
            return None;
        }
        let data = u16::try_from(message.data).ok()?;
        let header = config(self.offset);
        let control = (header >> 16) as u16;
        if header as u8 != MSI_ID
            || (control & MSI_ADDRESS_64 != 0) != self.address_64
            || (control & MSI_VECTOR_MASK != 0) != self.mask_offset.is_some()
        {
            return None;
        }
        let single_vector = control & !(MSI_ENABLE | MSI_MULTIPLE_ENABLE | MSI_EXTENDED_DATA_ENABLE);
        write_word(self.offset + 2, single_vector);
        write_dword(self.offset + 4, message.address as u32);
        if self.address_64 {
            write_dword(self.offset + 8, (message.address >> 32) as u32);
        }
        write_word(self.offset + if self.address_64 { 12 } else { 8 }, data);
        if let Some(offset) = self.mask_offset {
            write_dword(offset, config(offset) & !1);
        }
        write_word(self.offset + 2, single_vector | MSI_ENABLE);
        (config(self.offset) >> 16 & u32::from(MSI_ENABLE) != 0).then_some(())
    }

    /// Program single-vector MSI; this does not allocate a host interrupt route.
    ///
    /// # Safety
    /// The caller must exclusively own the function and its interrupt configuration,
    /// disable MSI-X, and install the host route for `message` before enabling MSI.
    pub unsafe fn enable(device: &PciDevice, message: MsiMessage) -> Option<()> {
        let addr = |offset| PciConfigAddr::new(device.bus, device.dev, device.func, offset);
        let config = |offset| pci_config_read(addr(offset));
        let word = |offset, value| pci_config_write_word(device.bus, device.dev, device.func, offset, value);
        let dword = |offset, value| pci_config_write(addr(offset), value);
        Self::find(config)?.program(message, config, word, dword)
    }

    /// # Safety
    /// The caller must exclusively own the PCI function and its interrupt configuration.
    pub unsafe fn disable(device: &PciDevice) -> Option<()> {
        let offset = Self::read(device)?.offset + 2;
        let control = pci_config_read_word(device.bus, device.dev, device.func, offset);
        pci_config_write_word(device.bus, device.dev, device.func, offset, control & !MSI_ENABLE);
        (pci_config_read_word(device.bus, device.dev, device.func, offset) & MSI_ENABLE == 0).then_some(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MsixCapability {
    offset: u8,
    vectors: u16,
    table: u32,
    pending: u32,
}

impl MsixCapability {
    fn find(config: &impl Fn(u8) -> u32) -> Option<Self> {
        let (offset, control) = find_capability(config, MSIX_ID)?;
        if offset > 0xf4 {
            return None;
        }
        Some(Self {
            offset,
            vectors: (control & MSIX_TABLE_SIZE) + 1,
            table: config(offset + 4),
            pending: config(offset + 8),
        })
    }

    fn table_base(self, bars: &[PciBarResource; 6]) -> Option<u64> {
        let region = |location: u32, length: u64| {
            let bar = bars.get((location & 7) as usize)?;
            let base = bar.raw & !15;
            let offset = u64::from(location & !7);
            if !matches!(bar.raw & 7, 0 | 4) || base == 0 || offset.checked_add(length)? > bar.size {
                return None;
            }
            let start = base.checked_add(offset)?;
            Some(start..start.checked_add(length)?)
        };
        let table = region(self.table, u64::from(self.vectors) * MSIX_ENTRY_SIZE)?;
        let pending = region(self.pending, u64::from(self.vectors).div_ceil(64) * 8)?;
        (pending.end <= table.start || table.end <= pending.start).then_some(table.start)
    }

    fn program(
        self,
        config: impl Fn(u8) -> u32,
        mut write_control: impl FnMut(u8, u16),
        bars: &[PciBarResource; 6],
        vector: u16,
        message: MsiMessage,
        mut read_table: impl FnMut(u64) -> u32,
        mut write_table: impl FnMut(u64, u32),
    ) -> Option<()> {
        let table = self.table_base(bars)?;
        if vector >= self.vectors || message.address == 0 || message.address & 3 != 0 {
            return None;
        }
        let header = config(self.offset);
        let control = (header >> 16) as u16;
        if header as u8 != MSIX_ID || (control & MSIX_TABLE_SIZE) + 1 != self.vectors {
            return None;
        }
        let masked = control | MSIX_ENABLE | MSIX_FUNCTION_MASK;
        write_control(self.offset + 2, masked);
        if (config(self.offset) >> 16) as u16 & (MSIX_ENABLE | MSIX_FUNCTION_MASK)
            != MSIX_ENABLE | MSIX_FUNCTION_MASK
        {
            write_control(self.offset + 2, (control | MSIX_FUNCTION_MASK) & !MSIX_ENABLE);
            return None;
        }
        for index in 0..self.vectors {
            let address = table + u64::from(index) * MSIX_ENTRY_SIZE + 12;
            let value = read_table(address);
            write_table(address, value | MSIX_VECTOR_MASK);
        }
        let entry = table + u64::from(vector) * MSIX_ENTRY_SIZE;
        write_table(entry, message.address as u32);
        write_table(entry + 4, (message.address >> 32) as u32);
        write_table(entry + 8, message.data);
        let vector_control = read_table(entry + 12);
        write_table(entry + 12, vector_control & !MSIX_VECTOR_MASK);
        let readback = read_table(entry + 12);
        if readback & MSIX_VECTOR_MASK == 0 {
            write_control(self.offset + 2, masked & !MSIX_FUNCTION_MASK);
            if (config(self.offset) >> 16) as u16 & (MSIX_ENABLE | MSIX_FUNCTION_MASK) == MSIX_ENABLE {
                return Some(());
            }
        }
        write_control(self.offset + 2, masked & !MSIX_ENABLE);
        None
    }

    /// Enable one MSI-X table entry and mask every other entry.
    ///
    /// # Safety
    /// The caller must exclusively own the function, disable MSI and device
    /// interrupt sources, and install the host route before calling. `bars`
    /// must describe the current hardware. The callbacks must access the device's
    /// table using ordered little-endian MMIO at the PCI bus addresses supplied.
    pub unsafe fn enable_single(
        device: &PciDevice,
        bars: &[PciBarResource; 6],
        vector: u16,
        message: MsiMessage,
        read_table: impl FnMut(u64) -> u32,
        write_table: impl FnMut(u64, u32),
    ) -> Option<()> {
        let config = |offset| pci_config_read(PciConfigAddr::new(device.bus, device.dev, device.func, offset));
        let write = |offset, value| pci_config_write_word(device.bus, device.dev, device.func, offset, value);
        Self::find(&config)?.program(config, write, bars, vector, message, read_table, write_table)
    }

    /// # Safety
    /// The caller must exclusively own the function and its interrupt configuration.
    pub unsafe fn disable(device: &PciDevice) -> Option<()> {
        let config = |offset| pci_config_read(PciConfigAddr::new(device.bus, device.dev, device.func, offset));
        let offset = Self::find(&config)?.offset;
        let control = (config(offset) >> 16) as u16;
        pci_config_write_word(device.bus, device.dev, device.func, offset + 2,
            (control | MSIX_FUNCTION_MASK) & !MSIX_ENABLE);
        ((config(offset) >> 16) as u16 & MSIX_ENABLE == 0).then_some(())
    }
}

#[cfg(test)]
mod msi_tests {
    use super::{MsiCapability, MsiMessage, MsixCapability, PciBarResource};
    use core::cell::{Cell, RefCell};

    #[test]
    fn programs_a_single_message_and_enables_it_last() {
        let writes = RefCell::new(alloc::vec::Vec::new());
        let control = Cell::new(0x01f3u16);
        let config = |offset| match offset {
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 0x5009,
            0x50 => 5 | (u32::from(control.get()) << 16),
            0x60 => 0xff,
            _ => 0,
        };
        let msi = MsiCapability::find(config).unwrap();
        assert!(msi.program(MsiMessage { address: 0x10_fee0_0000, data: 0x45 }, config,
            |offset, value| {
                writes.borrow_mut().push((offset, u32::from(value)));
                if offset == 0x52 { control.set(value); }
            },
            |offset, value| writes.borrow_mut().push((offset, value))).is_some());
        assert_eq!(*writes.borrow(), [(0x52, 0x182), (0x54, 0xfee00000), (0x58, 0x10),
            (0x5c, 0x45), (0x60, 0xfe), (0x52, 0x183)]);
    }

    #[test]
    fn programs_32_bit_address_and_disables_extended_data() {
        let writes = RefCell::new(alloc::vec::Vec::new());
        let control = Cell::new(0x0671u16);
        let config = |offset| match offset {
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 5 | (u32::from(control.get()) << 16),
            _ => 0,
        };
        let msi = MsiCapability::find(config).unwrap();
        let message = MsiMessage { address: 0xfee0_0000, data: 0x45 };
        assert_eq!(msi.program(message, config, |offset, value| {
            if offset == 0x42 { control.set(value); }
            writes.borrow_mut().push((offset, u32::from(value)));
        }, |offset, value| writes.borrow_mut().push((offset, value))), Some(()));
        assert_eq!(&*writes.borrow(), &[(0x42, 0x200), (0x44, 0xfee0_0000), (0x48, 0x45), (0x42, 0x201)]);
    }

    #[test]
    fn rejects_malformed_capabilities_and_truncation() {
        let config = |offset| match offset {
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 5,
            _ => 0,
        };
        let msi = MsiCapability::find(config).unwrap();
        assert!(msi.program(MsiMessage { address: 1 << 32, data: 0x45 }, config,
            |_, _| panic!("unexpected word write"), |_, _| panic!("unexpected dword write")).is_none());
        assert!(msi.program(MsiMessage { address: 0xfee0_0000, data: 1 << 16 }, config,
            |_, _| panic!("unexpected word write"), |_, _| panic!("unexpected dword write")).is_none());
        assert!(MsiCapability::find(|offset| match offset {
            0x40 => 0x4009,
            _ => config(offset),
        }).is_none());
        assert!(MsiCapability::find(|offset| match offset {
            0x34 => 0xfc,
            0xfc => 5,
            _ => config(offset),
        }).is_none());
    }

    #[test]
    fn msix_masks_all_vectors_before_installing_one_message() {
        let writes = RefCell::new(alloc::vec::Vec::new());
        let control = Cell::new(1u16);
        let registers = RefCell::new([0u32; 8]);
        let config = |offset| match offset {
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 0x11 | (u32::from(control.get()) << 16),
            0x44 => 0x80,
            0x48 => 0xa0,
            _ => 0,
        };
        let mut bars = [PciBarResource::default(); 6];
        bars[0] = PciBarResource { raw: 0x1000, size: 0x100 };
        let index = |address| ((address - 0x1080) / 4) as usize;
        let write_control = |offset, value| {
            writes.borrow_mut().push((u64::from(offset), u32::from(value)));
            control.set(value);
        };
        let write_table = |address, value| {
            writes.borrow_mut().push((address, value));
            registers.borrow_mut()[index(address)] = value;
        };
        let message = MsiMessage { address: 0x10_fee0_0000, data: 0x1234_0045 };
        assert_eq!(MsixCapability::find(&config).unwrap().program(config, write_control, &bars, 1, message,
            |address| registers.borrow()[index(address)], write_table), Some(()));
        assert_eq!(*writes.borrow(), [(0x42, 0xc001), (0x108c, 1), (0x109c, 1),
            (0x1090, 0xfee0_0000), (0x1094, 0x10), (0x1098, 0x1234_0045), (0x109c, 0), (0x42, 0x8001)]);
    }

    #[test]
    fn msix_rejects_missing_overlapping_and_truncated_regions() {
        let capability = MsixCapability { offset: 0x40, vectors: 65, table: 0, pending: 0x440 };
        let mut bars = [PciBarResource::default(); 6];
        bars[0] = PciBarResource { raw: 0x1004, size: 0x450 };
        assert_eq!(capability.table_base(&bars), Some(0x1000));
        assert!(MsixCapability { pending: 0x408, ..capability }.table_base(&bars).is_none());
        assert!(MsixCapability { pending: 0x441, ..capability }.table_base(&bars).is_none());
        bars[0].size -= 1;
        assert!(capability.table_base(&bars).is_none());
        bars[0] = PciBarResource { raw: 0x1001, size: 0x450 };
        assert!(capability.table_base(&bars).is_none());
        assert!(MsixCapability::find(&|offset| match offset {
            4 => 1 << 20,
            0x34 => 0xf8,
            0xf8 => 0x11,
            _ => 0,
        }).is_none());
    }

    #[test]
    fn msix_leaves_function_masked_when_vector_unmask_does_not_stick() {
        let control = Cell::new(0u16);
        let config = |offset| match offset {
            4 => 1 << 20,
            0x34 => 0x40,
            0x40 => 0x11 | (u32::from(control.get()) << 16),
            0x48 => 0x10,
            _ => 0,
        };
        let mut bars = [PciBarResource::default(); 6];
        bars[0] = PciBarResource { raw: 0x1000, size: 0x20 };
        let message = MsiMessage { address: 0xfee0_0000, data: 0x45 };
        let capability = MsixCapability::find(&config).unwrap();
        assert_eq!(capability.program(config, |_, value| control.set(value), &bars, 0, message,
            |_| 1, |_, _| {}), None);
        assert_eq!(control.get(), 0x4000);
    }
}
