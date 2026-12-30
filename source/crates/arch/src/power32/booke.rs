//! e500mc MAS registers and software-managed user translations.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use plan9_common::types::{PhysAddr, VirtAddr};

use super::{cpu, paging};

pub const MAX_CPUS: usize = 32;

const MAS1_VALID: u32 = 1 << 31;
const MAS1_IPROT: u32 = 1 << 30;
const MAS1_TS: u32 = 1 << 12;
const MAS2_COHERENT: u32 = 1 << 2;
const MAS2_MMIO: u32 = (1 << 3) | (1 << 1);
const SUPERVISOR_RWX: u32 = 0x15;
const USER_READ: u32 = 0x02;
const USER_WRITE: u32 = 0x08;
const USER_EXEC: u32 = 0x20;
const TLB1: u32 = 1 << 28;
const TLB0_INVALIDATE: u32 = 4;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static ROOTS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn cpu_id() -> usize {
    if active() {
        // PIR is the hardware thread ID supplied by ePAPR.
        unsafe { cpu::read_spr::<286>() as usize }
    } else {
        0
    }
}

pub unsafe fn enable() {
    ACTIVE.store(true, Ordering::Release);
}

pub unsafe fn map_kernel(slot: u32, address: u32, physical: u64, length: u32, mmio: bool) {
    debug_assert!(length.is_power_of_two() && length >= 4096);
    debug_assert_eq!((u64::from(address) | physical) & (u64::from(length) - 1), 0);
    let attributes = if mmio { MAS2_MMIO } else { MAS2_COHERENT };
    let permissions = if mmio { SUPERVISOR_RWX & !0x10 } else { SUPERVISOR_RWX };
    cpu::write_spr::<624>(TLB1 | (slot << 16));
    cpu::write_spr::<625>(MAS1_VALID | MAS1_IPROT | ((length.ilog2() - 10) << 7));
    install(address | attributes, physical, permissions);
}

unsafe fn install(address: u32, physical: u64, permissions: u32) {
    cpu::write_spr::<626>(address);
    cpu::write_spr::<627>(physical as u32 | permissions);
    cpu::write_spr::<944>((physical >> 32) as u32);
    asm!("isync", "tlbwe", "isync", options(nostack));
}

pub fn root() -> PhysAddr {
    PhysAddr::new(u64::from(ROOTS[cpu_id()].load(Ordering::Relaxed)))
}

pub fn switch_root(root: PhysAddr) {
    let address = u32::try_from(root.as_u64()).expect("PPC32 page table above 4 GiB");
    if ROOTS[cpu_id()].swap(address, Ordering::Relaxed) != address {
        flush_user();
    }
}

pub fn flush_user() {
    unsafe {
        cpu::sync();
        cpu::write_spr::<1012>(TLB0_INVALIDATE);
        asm!("isync", options(nostack));
    }
}

/// Install into the set and way selected by the hardware on a TLB miss.
pub fn refill(address: u64, write: bool, execute: bool) -> bool {
    let root = root();
    if root.is_null() || !(paging::USER_VIRT_BASE..=paging::USER_VIRT_END).contains(&address) {
        return false;
    }
    let Some(pte) = paging::walk_page_table_entry(root, VirtAddr::new(address)) else {
        return false;
    };
    let flags = pte.flags();
    if !flags.is_present() || !flags.is_user() || (write && !flags.is_writable())
        || (execute && flags.is_no_exec())
    {
        return false;
    }
    let mut permissions = USER_READ;
    if flags.is_writable() {
        permissions |= USER_WRITE;
    }
    if !flags.is_no_exec() {
        permissions |= USER_EXEC;
    }
    unsafe {
        cpu::write_spr::<625>(MAS1_VALID | MAS1_TS | (2 << 7));
        install((address as u32 & !0xfff) | MAS2_COHERENT, pte.addr().as_u64(), permissions);
    }
    true
}
