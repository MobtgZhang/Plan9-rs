#![no_std]
#![cfg_attr(any(target_arch = "mips64", target_arch = "sparc64"), feature(asm_experimental_arch))]

pub mod syscall;
