use plan9_common::types::PhysAddr;

pub const USER_START: u64 = 0x4000_0000;
pub const USER_TOP: u64 = 0x8000_0000;
pub const USER_TSTATE: u64 = 0x1200;

unsafe extern "C" {
    fn sparc_return_user(frame: u64) -> !;
    fn sparc_sun4v_return_user(frame: u64) -> !;
    fn sparc_start_user(root: u64) -> !;
}

pub unsafe fn kernel_resume_user(frame: u64, root: u64) -> ! {
    super::mmu::cr3_write(PhysAddr::new(root));
    if super::sun4v::active() {
        sparc_sun4v_return_user(frame);
    }
    sparc_return_user(frame)
}

pub unsafe fn switch_to_user(root: u64) -> ! { sparc_start_user(root) }
