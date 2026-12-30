use super::context::FpuState;
use super::cpu::{MSR_DR, MSR_EE, MSR_FP, MSR_IR, MSR_PR, MSR_SF, MSR_VEC, MSR_VSX};
use super::mmu;
use plan9_common::types::PhysAddr;

pub const USER_START: u64 = 0x4000_0000;
pub const USER_MSR: u64 = MSR_SF | MSR_VEC | MSR_VSX | MSR_FP | MSR_EE | MSR_PR | MSR_IR | MSR_DR;

unsafe extern "C" {
    fn power64_return(frame: u64, fp: *const FpuState) -> !;
}

pub unsafe fn trapped_fp() -> *const FpuState {
    super::cpu::read_spr::<272>() as *const FpuState
}

pub unsafe fn kernel_resume_user(frame: u64, root: u64, fp: *const FpuState) -> ! {
    mmu::cr3_write(PhysAddr::new(root));
    super::timer::reload();
    power64_return(frame, fp);
}

pub unsafe fn resume_installed_user(frame: u64, fp: *const FpuState) -> ! {
    power64_return(frame, fp);
}

pub unsafe fn switch_to_user(root: u64) -> ! {
    unsafe extern "C" { fn power64_start_user(root: u64) -> !; }
    power64_start_user(root)
}
