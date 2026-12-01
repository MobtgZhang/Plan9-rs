//! Direct Plan 9 syscall interface to the Rust kernel.
//!
//! The kernel's syscall gate is `int 0x80`; the ABI follows the Plan 9
//! `syscall.h` numbers:
//!
//!     rax = syscall number
//!     rdi, rsi, rdx, r10, r8, r9 = arg0..arg5
//!
//! Extra prototype syscalls (LIST/PUTS/GETPID/WAIT) occupy numbers 48-51.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
use core::arch::asm;
#[cfg(target_arch = "x86")]
include!("../../i386-syscall.rs");
#[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
include!("../../of-syscall.rs");

pub const SYS_EXITS: usize = 2;
pub const SYS_OPEN: usize = 3;
pub const SYS_CREATE: usize = 4;
pub const SYS_READ: usize = 5;
pub const SYS_WRITE: usize = 6;
pub const SYS_CLOSE: usize = 7;
const SYS_SEEK: usize = 8;
pub const SYS_DUP: usize = 9;
const SYS_STAT: usize = 18;
pub const SYS_CHDIR: usize = 37;
pub const SYS_FORK: usize = 40;
pub const SYS_EXEC: usize = 1;
pub const SYS_YIELD: usize = 33;

pub const SYS_LIST: usize = 48;
pub const SYS_PUTS: usize = 49;
pub const SYS_GETPID: usize = 50;
pub const SYS_WAIT: usize = 51;

pub const SYS_PIPE: usize = 10;
pub const SYS_REMOVE: usize = 13;

/// Plan 9 create-permission bit: create a directory instead of a file.
pub const DMDIR: u32 = 0x8000_0000;

#[inline(always)]
pub unsafe fn syscall0(n: usize) -> i64 {
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    return __plan9_of_syscall(n, 0, 0, 0, 0, 0);
    #[cfg(target_arch = "x86")]
    return i386_syscall(n, [0; 6]);
    #[cfg(target_arch = "mips64")]
    return mips_syscall(n, [0; 5]);
    #[cfg(target_arch = "x86_64")]
    {
        let n64 = n as u64;
        let r: u64;
        asm!(
            "int 0x80",
            inout("rax") n64 => r,
            out("rcx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            options(nostack, preserves_flags),
        );
        return r as i64;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let r: u64;
        asm!(
            "svc #0",
            in("x8") n,
            inout("x0") 0u64 => r,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "riscv64")]
    {
        let r: u64;
        asm!(
            "ecall",
            in("a7") n,
            inout("a0") 0u64 => r,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let r: u64;
        asm!(
            "syscall 0x0",
            in("$a7") n,
            inout("$a0") 0u64 => r,
            options(nostack, preserves_flags),
        );
        r as i64
    }
}

#[inline(always)]
pub unsafe fn syscall1(n: usize, a0: u64) -> i64 {
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    return __plan9_of_syscall(n, a0, 0, 0, 0, 0);
    #[cfg(target_arch = "x86")]
    return i386_syscall(n, [a0, 0, 0, 0, 0, 0]);
    #[cfg(target_arch = "mips64")]
    return mips_syscall(n, [a0, 0, 0, 0, 0]);
    #[cfg(target_arch = "x86_64")]
    {
        let n64 = n as u64;
        let r: u64;
        asm!(
            "int 0x80",
            inout("rax") n64 => r,
            in("rdi") a0,
            out("rcx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            options(nostack, preserves_flags),
        );
        return r as i64;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let r: u64;
        asm!(
            "svc #0",
            in("x8") n,
            inout("x0") a0 => r,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "riscv64")]
    {
        let r: u64;
        asm!(
            "ecall",
            in("a7") n,
            inout("a0") a0 => r,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let r: u64;
        asm!(
            "syscall 0x0",
            in("$a7") n,
            inout("$a0") a0 => r,
            options(nostack, preserves_flags),
        );
        r as i64
    }
}

#[inline(always)]
pub unsafe fn syscall2(n: usize, a0: u64, a1: u64) -> i64 {
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    return __plan9_of_syscall(n, a0, a1, 0, 0, 0);
    #[cfg(target_arch = "x86")]
    return i386_syscall(n, [a0, a1, 0, 0, 0, 0]);
    #[cfg(target_arch = "mips64")]
    return mips_syscall(n, [a0, a1, 0, 0, 0]);
    #[cfg(target_arch = "x86_64")]
    {
        let n64 = n as u64;
        let r: u64;
        asm!(
            "int 0x80",
            inout("rax") n64 => r,
            in("rdi") a0,
            in("rsi") a1,
            out("rcx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            options(nostack, preserves_flags),
        );
        return r as i64;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let r: u64;
        asm!(
            "svc #0",
            in("x8") n,
            inout("x0") a0 => r,
            in("x1") a1,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "riscv64")]
    {
        let r: u64;
        asm!(
            "ecall",
            in("a7") n,
            inout("a0") a0 => r,
            in("a1") a1,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let r: u64;
        asm!(
            "syscall 0x0",
            in("$a7") n,
            inout("$a0") a0 => r,
            in("$a1") a1,
            options(nostack, preserves_flags),
        );
        r as i64
    }
}

#[inline(always)]
pub unsafe fn syscall3(n: usize, a0: u64, a1: u64, a2: u64) -> i64 {
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    return __plan9_of_syscall(n, a0, a1, a2, 0, 0);
    #[cfg(target_arch = "x86")]
    return i386_syscall(n, [a0, a1, a2, 0, 0, 0]);
    #[cfg(target_arch = "mips64")]
    return mips_syscall(n, [a0, a1, a2, 0, 0]);
    #[cfg(target_arch = "x86_64")]
    {
        let n64 = n as u64;
        let r: u64;
        asm!(
            "int 0x80",
            inout("rax") n64 => r,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            out("rcx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            options(nostack, preserves_flags),
        );
        return r as i64;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let r: u64;
        asm!(
            "svc #0",
            in("x8") n,
            inout("x0") a0 => r,
            in("x1") a1,
            in("x2") a2,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "riscv64")]
    {
        let r: u64;
        asm!(
            "ecall",
            in("a7") n,
            inout("a0") a0 => r,
            in("a1") a1,
            in("a2") a2,
            options(nostack, preserves_flags),
        );
        r as i64
    }
    #[cfg(target_arch = "loongarch64")]
    {
        let r: u64;
        asm!(
            "syscall 0x0",
            in("$a7") n,
            inout("$a0") a0 => r,
            in("$a1") a1,
            in("$a2") a2,
            options(nostack, preserves_flags),
        );
        r as i64
    }
}

#[cfg(target_arch = "mips64")]
include!("../../mips64-syscall.rs");

pub fn exit(code: i32) -> ! {
    unsafe {
        syscall1(SYS_EXITS, code as u64);
    }
    loop {
        #[cfg(target_arch = "x86_64")]
        unsafe { asm!("hlt", options(nostack, preserves_flags)) }
        #[cfg(target_arch = "aarch64")]
        unsafe { asm!("wfi", options(nostack, preserves_flags)) }
        #[cfg(target_arch = "riscv64")]
        unsafe { asm!("wfi", options(nostack, preserves_flags)) }
    }
}

pub fn write(fd: i64, buf: *const u8, len: usize) -> i64 {
    unsafe { syscall3(SYS_WRITE, fd as u64, buf as u64, len as u64) }
}

pub fn read(fd: i64, buf: *mut u8, len: usize) -> i64 {
    unsafe { syscall3(SYS_READ, fd as u64, buf as u64, len as u64) }
}

pub fn open(path: *const u8, flags: u32) -> i64 {
    unsafe { syscall2(SYS_OPEN, path as u64, flags as u64) }
}

/// Full Plan 9 create: `create(name, omode, perm)`.
pub fn create3(path: *const u8, omode: u32, perm: u32) -> i64 {
    unsafe { syscall3(SYS_CREATE, path as u64, omode as u64, perm as u64) }
}

/// Remove a file (Plan 9 `remove`).
pub fn remove(path: *const u8) -> i64 {
    unsafe { syscall1(SYS_REMOVE, path as u64) }
}

/// Create a pipe; `fds` receives [read_fd, write_fd].
pub fn pipe(fds: &mut [i64; 2]) -> i64 {
    unsafe { syscall1(SYS_PIPE, fds.as_mut_ptr() as u64) }
}

/// Plan 9 `dup(oldfd, newfd)`: install the duplicate at `newfd`.
pub fn dup2(oldfd: i64, newfd: i64) -> i64 {
    unsafe { syscall2(SYS_DUP, oldfd as u64, newfd as u64) }
}

pub fn close(fd: i64) -> i64 {
    unsafe { syscall1(SYS_CLOSE, fd as u64) }
}

pub fn fork() -> i64 {
    unsafe { syscall0(SYS_FORK) }
}

pub fn wait(pid: i32) -> i64 {
    unsafe { syscall1(SYS_WAIT, pid as u64) }
}

pub fn getpid() -> i64 {
    unsafe { syscall0(SYS_GETPID) }
}

pub fn yield_cpu() -> i64 {
    unsafe { syscall0(SYS_YIELD) }
}

pub fn list(path: *const u8, buf: *mut u8, cap: usize) -> i64 {
    unsafe { syscall3(SYS_LIST, path as u64, buf as u64, cap as u64) }
}

pub fn puts(buf: *const u8) -> i64 {
    unsafe { syscall1(SYS_PUTS, buf as u64) }
}

pub fn stat(path: *const u8, buf: *mut u8, cap: usize) -> i64 {
    unsafe { syscall3(SYS_STAT, path as u64, buf as u64, cap as u64) }
}

pub fn exec(path: *const u8, argv: *const *const u8, _argc: usize) -> i64 {
    unsafe { syscall3(SYS_EXEC, path as u64, argv as u64, 0) }
}

pub fn chdir(path: *const u8) -> i64 {
    unsafe { syscall1(SYS_CHDIR, path as u64) }
}

pub fn seek(fd: i64, offset: i64, whence: u8) -> i64 {
    unsafe { syscall3(SYS_SEEK, fd as u64, offset as u64, whence as u64) }
}
