//! Hypervisor services and CPU-local MMU state on sun4v.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

static ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// The boot CPU has installed the sun4v trap table and scratch registers.
pub fn enable() {
    ACTIVE.store(true, Ordering::Release);
}

pub fn cpu_id() -> usize {
    if !active() {
        return 0;
    }
    let id: usize;
    unsafe {
        asm!("ldxa [%g0 + {slot}] 0x20, {id}", slot = in(reg) 8usize,
            id = out(reg) id, options(nostack, preserves_flags));
    }
    id
}

pub(super) fn user_root() -> u64 {
    let root: u64;
    unsafe {
        asm!("ldxa [{slot}] 0x20, {root}", slot = in(reg) 16u64,
            root = out(reg) root, options(nostack, preserves_flags));
    }
    root
}

pub(super) fn set_user_root(root: u64) {
    unsafe {
        asm!("stxa {root}, [{slot}] 0x20", slot = in(reg) 16u64,
            root = in(reg) root, options(nostack, preserves_flags));
    }
}

pub(super) fn fault_address() -> u64 {
    let address: u64;
    unsafe {
        asm!("ldxa [%g0] 0x20, {address}", "add {address}, 0x48, {address}",
            "ldxa [{address}] 0x14, {address}", address = out(reg) address,
            options(nostack, preserves_flags));
    }
    address
}

unsafe extern "C" {
    fn sparc_sun4v_fast(number: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64;
    fn sparc_sun4v_getchar() -> i64;
}

pub fn call(number: u64, [a0, a1, a2, a3, a4]: [u64; 5]) -> u64 {
    unsafe { sparc_sun4v_fast(number, a0, a1, a2, a3, a4) }
}

pub(super) fn getchar() -> Option<u8> {
    u8::try_from(unsafe { sparc_sun4v_getchar() }).ok()
}

pub(super) fn putchar(byte: u8) -> bool {
    call(0x61, [u64::from(byte), 0, 0, 0, 0]) == 0
}

pub(super) fn flush_user() {
    // Local demap for the shared user context. The kernel coordinates remote CPUs.
    assert_eq!(call(0x23, [0, 0, 2, 3, 0]), 0, "sun4v MMU_DEMAP_CTX");
}

pub(super) fn invalidate_page(address: u64) {
    assert_eq!(call(0x22, [0, 0, address, 2, 3]), 0, "sun4v MMU_DEMAP_PAGE");
}
