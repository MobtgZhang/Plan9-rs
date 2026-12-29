use plan9_common::types::PhysAddr;

use super::context::FpuState;
use super::cpu::{MSR_DR, MSR_EE, MSR_FP, MSR_IR, MSR_PR};
use super::{mmu, timer};

pub const USER_START: u64 = 0x4000_0000;
pub const USER_MSR: u64 = (MSR_FP | MSR_EE | MSR_PR | MSR_IR | MSR_DR) as u64;

unsafe extern "C" {
    fn power32_return(frame: *const u8, fp: *const FpuState) -> !;
    fn power32_start_user(root: u64) -> !;
    static power32_trap_fp: FpuState;
}

pub unsafe fn trapped_fp() -> *const FpuState {
    &raw const power32_trap_fp
}

pub unsafe fn kernel_resume_user(frame: u64, root: u64, fp: *const FpuState) -> ! {
    mmu::cr3_write(PhysAddr::new(root));
    timer::reload();
    // SAFETY: the kernel supplies the saved user registers for this user root.
    unsafe { power32_return(frame as *const u8, fp) }
}

pub unsafe fn switch_to_user(root: u64) -> ! {
    // SAFETY: the kernel calls this with the initial process's root.
    unsafe { power32_start_user(root) }
}
