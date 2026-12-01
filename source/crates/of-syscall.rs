#[cfg(target_arch = "powerpc64")]
core::arch::global_asm!(
    ".text",
    ".globl __plan9_of_syscall",
    ".type __plan9_of_syscall,@function",
    "__plan9_of_syscall:",
    "mr 0,3",
    "mr 3,4",
    "mr 4,5",
    "mr 5,6",
    "mr 6,7",
    "mr 7,8",
    "sc",
    "blr",
    ".size __plan9_of_syscall, .-__plan9_of_syscall",
);

#[cfg(target_arch = "sparc64")]
core::arch::global_asm!(
    ".text",
    ".globl __plan9_of_syscall",
    ".type __plan9_of_syscall,@function",
    "__plan9_of_syscall:",
    "mov %o0, %g1",
    "mov %o1, %o0",
    "mov %o2, %o1",
    "mov %o3, %o2",
    "mov %o4, %o3",
    "mov %o5, %o4",
    "ta 0x6d",
    "retl",
    " nop",
    ".size __plan9_of_syscall, .-__plan9_of_syscall",
);

extern "C" {
    fn __plan9_of_syscall(number: usize, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64;
}
