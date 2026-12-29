//! AArch64 user-mode entry — the equivalent of the x86_64 IRET
//! trampoline.
//!
//! The kernel runs at EL1. `switch_to_user` installs the user address
//! space root (TTBR0_EL1), then performs an `eret` into EL0:
//!
//!   * ELR_EL1  = user entry point
//!   * SPSR_EL1 = 0b0100 (EL0h, SP_EL0 active, DAIF all masked? no —
//!     we leave DAIF inherited: SPSR bit2 = 0 selects EL0, bits 9:6 = 0
//!     so DAIF are *cleared* i.e. interrupts enabled on return)
//!   * SP_EL0   = user stack pointer
//!
//! After the `eret`, exceptions are vectored through VBAR_EL1 and the
//! kernel continues to run on its identity mapping plus the TTBR1
//! direct-map window (both supervisor-only), exactly like the x86_64
//! kernel's clone-the-kernel-half design.

extern crate plan9_common;


use plan9_common::types::PhysAddr;

/// Initial user PSTATE: EL0 with SP_EL0, all DAIF inherited cleared
/// (interrupts enabled). Bits: [3:0]=0b0100 EL0h, [9:6]=0 DAIF clear.
/// Initial SPSR for user mode.
///
/// Bits [3:0] = 0b0000 selects EL0t (user mode with SP_EL0).  With no
/// DAIF bits set, interrupts are enabled on the ERET.  (0b0100 would be
/// EL1t — the kernel must never ERET into EL1 to run user code.)
pub const USER_PSTATE_INIT: u64 = 0b0000;

/// Selectors kept for API parity with the x86_64 module (AArch64 has no
/// GDT; these are informational only).
pub const USER_DS: u16 = 0;
pub const USER_CS: u16 = 0;

/// User RFLAGS equivalent (DAIF mask state) — kept for API parity.
pub const USER_RFLAGS_INIT: u64 = 0;

/// Build the user trap frame on `frame_page` (one fresh 4 KiB page).
///
/// Layout (64-byte header consumed by `switch_to_user_trampoline`):
///   [0] scratch        (consumed by the trampoline)
///   [1] entry (ELR)
///   [2] pstate (SPSR)
///   [3] user stack pointer (SP_EL0)
///   [4] user root table (TTBR0_EL1)
#[inline]
pub unsafe fn build_user_frame(
    frame_page: u64,
    entry: u64,
    user_sp: u64,
    user_root: u64,
) {
    let fp = frame_page as *mut u64;
    fp.add(0).write_volatile(0);
    fp.add(1).write_volatile(entry);
    fp.add(2).write_volatile(USER_PSTATE_INIT);
    fp.add(3).write_volatile(user_sp);
    fp.add(4).write_volatile(user_root);
}

/// Switch to user mode.
///
/// `pml4_phys` is the physical address of the user root table (L0),
/// `frame_ptr` the physical address of the frame built by
/// [`build_user_frame`].
///
/// # Safety
/// Never returns; the CPU leaves EL1 via `eret`.
pub unsafe fn switch_to_user_trampoline(pml4_phys: u64, frame_ptr: u64) -> ! {
    // 1. Install the user root table.
    // The MMU switch also invalidates translations from the previous root
    // because each CPU reuses its ASID across processes.
    super::mmu::switch_page_table(PhysAddr::new(pml4_phys));

    // 2. Load the frame contents.
    let fp = frame_ptr as *const u64;
    let entry = fp.add(1).read_volatile();
    let pstate = fp.add(2).read_volatile();
    let user_sp = fp.add(3).read_volatile();

    // 3. Eret into EL0.
    core::arch::asm!(
        "msr daifset, #0xf",
        "msr sp_el0, {sp}",
        "msr elr_el1, {pc}",
        "msr spsr_el1, {ps}",
        "eret",
        sp = in(reg) user_sp,
        pc = in(reg) entry,
        ps = in(reg) pstate,
        options(noreturn, nostack)
    );
}

/// Resume a user process after a kernel-mode syscall/trap.
///
/// `frame_ptr` points to the full general-purpose and SIMD trap frame.
/// `pml4_phys` is the process root table.
///
/// # Safety
/// Never returns.
pub unsafe fn kernel_resume_user(frame_ptr: u64, pml4_phys: u64) -> ! {
    super::mmu::switch_page_table(PhysAddr::new(pml4_phys));
    resume_installed_user(frame_ptr)
}

/// Restore the caller's local frame after its translation root is installed.
///
/// # Safety
/// `frame_ptr` must address a complete trap frame and TTBR0 must already
/// select the process that owns it. Interrupts must be masked.
pub unsafe fn resume_installed_user(frame_ptr: u64) -> ! {
    unsafe extern "C" {
        fn aarch64_resume_frame(frame: u64) -> !;
    }
    aarch64_resume_frame(frame_ptr)
}
