pub fn user_status() -> u64 {
    (super::cpu::read_cp0::<12, 0>() & !0x1f) | 0x13
}

pub unsafe fn switch_to_user(root: u64) -> ! {
    super::mmu::cr3_write(plan9_common::types::PhysAddr::new(root));
    panic!("MIPS user entry requires a saved frame")
}

pub unsafe fn kernel_resume_user(frame: u64, root: u64) -> ! {
    unsafe extern "C" {
        fn mips_resume_user(frame: u64) -> !;
    }
    if super::mmu::cr3_read().as_u64() != root {
        super::mmu::cr3_write(plan9_common::types::PhysAddr::new(root));
    }
    mips_resume_user(frame)
}
