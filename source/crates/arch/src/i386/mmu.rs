//! i386 MMU control for two-level paging.
#![allow(dead_code)]

extern crate plan9_common;

use plan9_common::types::{PhysAddr, VirtAddr};

use super::cpu;

/// Read the page-table base (CR3).
#[inline]
pub fn cr3_read() -> PhysAddr {
    PhysAddr::new(cpu::cr3_read() as u64 & 0xFFFF_F000 as u64)
}

/// Switch the page-table base (CR3) — implicitly flushes the TLB.
#[inline]
pub fn cr3_write(pa: PhysAddr) {
    unsafe { cpu::cr3_write((pa.as_u64() & 0xFFFF_F000) as u32) }
}

/// Install a non-PAE directory that maps the active code, stack and descriptor tables.
pub unsafe fn enable(root: *const super::paging::PageTable) {
    enable_directory(root, 0);
}

pub unsafe fn enable_large_pages(root: *const super::paging::PageTable) {
    enable_directory(root, 1 << 4);
}

unsafe fn enable_directory(root: *const super::paging::PageTable, cr4_flags: u32) {
    core::arch::asm!(
        "mov eax, cr4",
        "and eax, 0xffffffcf",
        "or eax, {flags}",
        "mov cr4, eax",
        "mov cr3, {root}",
        "mov eax, cr0",
        "or eax, 0x80010000",
        "mov cr0, eax",
        root = in(reg) root,
        flags = in(reg) cr4_flags,
        out("eax") _,
        options(nostack),
    );
}

/// Alias kept for `sched.rs` compatibility.
#[inline]
pub fn switch_page_table(pa: PhysAddr) {
    cr3_write(pa);
}

/// Invalidate one TLB entry (INVLPG).
#[inline]
pub fn invlpg(addr: VirtAddr) {
    unsafe { core::arch::asm!("invlpg [{addr}]", addr = in(reg) addr.as_u64() as u32, options(nostack, preserves_flags)) }
}

/// Flush the whole TLB (CR3 rewrite).
#[inline]
pub fn flush_tlb() {
    let cur = cpu::cr3_read();
    unsafe { cpu::cr3_write(cur) }
}

/// Read the faulting virtual address (CR2).
#[inline]
pub fn cr2_read() -> u64 {
    let v: u32;
    unsafe { core::arch::asm!("mov {v}, cr2", v = out(reg) v, options()) };
    v as u64
}

#[inline]
pub fn read_cr2() -> u64 {
    cr2_read()
}

/// Physical → virtual (identity on i386).
#[inline]
pub fn paging_phys_to_virt(phys: u64) -> u64 {
    phys
}

/// Physical → MMIO virtual (identity on i386).
#[inline]
pub fn mmio_phys_to_virt(phys: u64) -> u64 {
    phys
}

/// Page-fault error decode (i386 error word).
#[derive(Debug, Clone, Copy)]
pub struct PageFaultError {
    raw: u64,
}

impl PageFaultError {
    pub fn new(raw: u64) -> Self { Self { raw } }
    pub fn present(&self) -> bool { (self.raw & 1) != 0 }
    pub fn write(&self) -> bool { (self.raw & 2) != 0 }
    pub fn user(&self) -> bool { (self.raw & 4) != 0 }
    pub fn reserved(&self) -> bool { (self.raw & 8) != 0 }
    pub fn instruction_fetch(&self) -> bool { (self.raw & 16) != 0 }
    pub fn protection_key(&self) -> bool { false }
    pub fn shadow_stack(&self) -> bool { false }
    pub fn raw(&self) -> u64 { self.raw }
}
