#[inline(always)]
unsafe fn i386_syscall(number: usize, args: [u64; 6]) -> i64 {
    let low: u32;
    let high: u32;
    core::arch::asm!(
        "int 0x40",
        inlateout("eax") number as u32 => low,
        inlateout("edx") args.as_ptr() as u32 => high,
        options(nostack, preserves_flags),
    );
    ((u64::from(high) << 32) | u64::from(low)) as i64
}
