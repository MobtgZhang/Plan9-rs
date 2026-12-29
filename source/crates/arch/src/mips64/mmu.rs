use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use plan9_common::types::{PhysAddr, VirtAddr};

use super::cpu::{self, read_cp0, write_cp0};
use super::paging;

const PHYS_MASK: u64 = 0x0000_ffff_ffff_ffff;
const UNCACHED_BASE: u64 = 0x9000_0000_0000_0000;
const ENTRY_LO_VALID: u64 = 2;
const ENTRY_LO_DIRTY: u64 = 4;
const ENTRY_LO_XI: u64 = 1 << 62;
const PAGE_GRAIN_XIE: u64 = 1 << 30;

static ROOTS: [AtomicU64; super::MAX_CPUS] = [const { AtomicU64::new(0) }; super::MAX_CPUS];

pub fn paging_phys_to_virt(phys: u64) -> u64 { paging::PHYS_MEMORY_VIRT | phys }
pub fn firmware_pointer(address: u64) -> u64 {
    if address & !PHYS_MASK == 0 { paging_phys_to_virt(address) } else { address }
}
pub const fn mmio_phys_to_virt(phys: u64) -> u64 { UNCACHED_BASE | phys }

pub fn cr3_read() -> PhysAddr {
    cpu_page_table(cpu::cpu_id())
}

pub fn cpu_page_table(id: usize) -> PhysAddr {
    PhysAddr::new(ROOTS[id].load(Ordering::Relaxed))
}

pub fn cr3_write(root: PhysAddr) {
    ROOTS[cpu::cpu_id()].store(root.as_u64(), Ordering::Relaxed);
    flush_tlb();
}

pub use cr3_write as switch_page_table;
pub use cr3_write as switch_page_table_safe;

pub fn cr2_read() -> u64 { read_cp0::<8, 0>() }

pub fn init_local() {
    unsafe {
        unsafe extern "C" { static mips_vectors: u8; }
        write_cp0::<15, 1>((&raw const mips_vectors as u64) | cpu::cpu_id() as u64);
        write_cp0::<6, 0>(0);
        write_cp0::<7, 0>(1);
        write_cp0::<12, 0>((1 << 29) | (1 << 26) | (1 << 7) | (1 << 5));
        if read_cp0::<16, 3>() & (1 << 12) != 0 {
            write_cp0::<5, 1>(read_cp0::<5, 1>() | PAGE_GRAIN_XIE | (1 << 28));
        }
    }
    flush_tlb();
}

pub fn flush_tlb() {
    let enabled = cpu::interrupts_enabled();
    cpu::disable_interrupts();
    cpu::sync();
    let count = (read_cp0::<16, 1>() >> 25 & 0x3f) + 1;
    unsafe {
        write_cp0::<5, 0>(0);
        write_cp0::<2, 0>(0);
        write_cp0::<3, 0>(0);
        for index in 0..count {
            write_cp0::<0, 0>(index);
            write_cp0::<10, 0>(0x4000_0000_0000_0000 | (index << 13));
            asm!("tlbwi", "ehb", options(nostack));
        }
        write_cp0::<10, 0>(0);
    }
    if enabled { cpu::enable_interrupts(); }
}

pub fn invlpg(address: VirtAddr) {
    let enabled = cpu::interrupts_enabled();
    cpu::disable_interrupts();
    cpu::sync();
    unsafe {
        write_cp0::<10, 0>(address.as_u64() & !0x1fff);
        asm!("tlbp", "ehb", options(nostack));
        let index = read_cp0::<0, 0>();
        if index as u32 & 0x8000_0000 == 0 {
            write_cp0::<10, 0>(0x4000_0000_0000_0000 | ((index & 0xffff) << 13));
            write_cp0::<2, 0>(0);
            write_cp0::<3, 0>(0);
            asm!("tlbwi", "ehb", options(nostack));
        }
        write_cp0::<10, 0>(0);
    }
    if enabled { cpu::enable_interrupts(); }
}

pub fn refill(address: u64, write: bool) -> bool {
    let root = cr3_read();
    if root.is_null() || address > paging::USER_VIRT_END { return false; }
    let pair = address & !0x1fff;
    let entry = |va| {
        let Some(pte) = paging::walk_page_table_entry(root, VirtAddr::new(va)) else { return 0; };
        let flags = pte.flags();
        if !flags.is_present() || !flags.is_user() { return 0; }
        let mut lo = ((pte.addr().as_u64() & PHYS_MASK) >> 6) | (3 << 3) | ENTRY_LO_VALID;
        if flags.is_writable() { lo |= ENTRY_LO_DIRTY; }
        if flags.is_no_exec() { lo |= ENTRY_LO_XI; }
        lo
    };
    let even = entry(pair);
    let odd = entry(pair + 4096);
    let target = if address & 4096 == 0 { even } else { odd };
    if target & ENTRY_LO_VALID == 0 || (write && target & ENTRY_LO_DIRTY == 0) {
        return false;
    }
    unsafe {
        write_cp0::<10, 0>(pair);
        write_cp0::<2, 0>(even);
        write_cp0::<3, 0>(odd);
        asm!("tlbp", "ehb", options(nostack));
        if read_cp0::<0, 0>() as u32 & 0x8000_0000 == 0 {
            asm!("tlbwi", "ehb", options(nostack));
        } else {
            asm!("tlbwr", "ehb", options(nostack));
        }
    }
    true
}

pub struct PageFaultError(u64);

impl PageFaultError {
    pub fn new(raw: u64) -> Self { Self(raw) }
    pub fn present(&self) -> bool { self.0 & 1 != 0 }
    pub fn write(&self) -> bool { self.0 & 2 != 0 }
    pub fn user(&self) -> bool { self.0 & 4 != 0 }
    pub fn reserved(&self) -> bool { false }
    pub fn instruction_fetch(&self) -> bool { self.0 & 16 != 0 }
    pub fn protection_key(&self) -> bool { false }
    pub fn shadow_stack(&self) -> bool { false }
    pub fn raw(&self) -> u64 { self.0 }
}
