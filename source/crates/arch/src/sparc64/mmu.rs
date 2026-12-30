use core::arch::asm;
use plan9_common::types::{PhysAddr, VirtAddr};

use super::{paging, sun4v};

unsafe extern "C" {
    static mut sparc_user_root: u64;
}

pub fn cr3_read() -> PhysAddr {
    let root = if sun4v::active() {
        sun4v::user_root()
    } else {
        unsafe { (&raw const sparc_user_root).read_volatile() }
    };
    PhysAddr::new(root)
}

pub fn cr3_write(root: PhysAddr) {
    if root != cr3_read() {
        flush_tlb();
        if sun4v::active() {
            sun4v::set_user_root(root.as_u64());
        } else {
            unsafe { (&raw mut sparc_user_root).write_volatile(root.as_u64()); }
        }
    }
}

pub use cr3_write as switch_page_table;
pub use cr3_write as switch_page_table_safe;

pub fn cr2_read() -> u64 {
    if sun4v::active() {
        return sun4v::fault_address();
    }
    let address;
    unsafe { asm!("ldxa [{reg}] 0x58, {address}", reg = in(reg) 0x20u64,
        address = out(reg) address, options(nostack, preserves_flags)); }
    address
}

const SECONDARY_CONTEXT: u64 = 0x10;

pub fn flush_tlb() {
    if sun4v::active() {
        sun4v::flush_user();
    } else {
        demap(0x40 | SECONDARY_CONTEXT);
    }
}

pub fn invlpg(virt: VirtAddr) {
    let page = virt.as_u64() & !(paging::PAGESIZE as u64 - 1);
    if sun4v::active() {
        sun4v::invalidate_page(page);
    } else {
        demap(page | SECONDARY_CONTEXT);
    }
}

fn demap(command: u64) {
    unsafe { asm!("stxa %g0, [{command}] 0x57", "stxa %g0, [{command}] 0x5f", "membar #Sync",
        command = in(reg) command, options(nostack, preserves_flags)); }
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
