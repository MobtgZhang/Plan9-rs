#[cfg(target_arch = "powerpc64")]
core::arch::global_asm!(
    ".text",
    ".globl {syscall}",
    ".hidden {syscall}",
    ".type {syscall},@function",
    "{syscall}:",
    "mr 0,3",
    "mr 3,4",
    "mr 4,5",
    "mr 5,6",
    "mr 6,7",
    "mr 7,8",
    "sc",
    "blr",
    ".size {syscall}, .-{syscall}",
    syscall = sym __plan9_of_syscall,
);

#[cfg(target_arch = "sparc64")]
core::arch::global_asm!(
    ".text",
    ".globl {syscall}",
    ".hidden {syscall}",
    ".type {syscall},@function",
    "{syscall}:",
    "mov %o0, %g1",
    "mov %o1, %o0",
    "mov %o2, %o1",
    "mov %o3, %o2",
    "mov %o4, %o3",
    "mov %o5, %o4",
    "ta 0x6d",
    "retl",
    " nop",
    ".size {syscall}, .-{syscall}",
    syscall = sym __plan9_of_syscall,
);

extern "C" {
    #[cfg_attr(plan9_c_archive, link_name = "__plan9_sdk_of_syscall")]
    fn __plan9_of_syscall(number: usize, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64;
}
