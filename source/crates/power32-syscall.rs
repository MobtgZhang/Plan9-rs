#[inline(always)]
unsafe fn power32_syscall(number: usize, args: [u64; 6]) -> i64 {
    let high: u32;
    let low: u32;
    // r0 carries the call number. r3 points to six aligned big-endian
    // arguments on entry and returns the high result word alongside r4.
    core::arch::asm!(
        "sc",
        inlateout("r0") number => _,
        inlateout("r3") args.as_ptr() as u32 => high,
        lateout("r4") low,
        lateout("r5") _,
        lateout("r6") _,
        lateout("r7") _,
        lateout("r8") _,
        lateout("r9") _,
        lateout("r10") _,
        lateout("r11") _,
        lateout("r12") _,
        options(nostack),
    );
    ((u64::from(high) << 32) | u64::from(low)) as i64
}
