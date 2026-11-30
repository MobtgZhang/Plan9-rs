#[inline(always)]
unsafe fn mips_syscall(number: usize, args: [u64; 5]) -> i64 {
    let result: i64;
    core::arch::asm!(
        "syscall",
        inlateout("$2") number as u64 => result,
        in("$4") args[0],
        in("$5") args[1],
        in("$6") args[2],
        in("$7") args[3],
        in("$8") args[4],
        options(nostack),
    );
    result
}
