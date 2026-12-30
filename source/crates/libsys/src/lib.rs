//! Freestanding user-space interface for the Plan9-rs ELF system call ABI.
//!
//! Pass NUL-terminated paths and argument vectors, and keep caller-supplied
//! syscall buffers mapped for the duration of the call.

#![no_std]
#![cfg_attr(any(target_arch = "mips64", target_arch = "sparc64"), feature(asm_experimental_arch))]

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
use core::arch::asm;
#[cfg(target_arch = "x86")]
include!("../../i386-syscall.rs");
#[cfg(target_arch = "powerpc")]
include!("../../power32-syscall.rs");
#[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
include!("../../of-syscall.rs");

pub use plan9_elf_abi::nr;
pub use nr::{
    RFORK as SYS_RFORK,
    EXITS as SYS_EXITS,
    OPEN as SYS_OPEN,
    CREATE as SYS_CREATE,
    READ as SYS_READ,
    WRITE as SYS_WRITE,
    CLOSE as SYS_CLOSE,
    SEEK as SYS_SEEK,
    DUP as SYS_DUP,
    PIPE as SYS_PIPE,
    PREAD as SYS_PREAD,
    PWRITE as SYS_PWRITE,
    REMOVE as SYS_REMOVE,
    STAT as SYS_STAT,
    FSTAT as SYS_FSTAT,
    WSTAT as SYS_WSTAT,
    FWSTAT as SYS_FWSTAT,
    NOTIFY as SYS_NOTIFY,
    NOTED as SYS_NOTED,
    SEGBRK as SYS_SEGBRK,
    MOUNT as SYS_MOUNT,
    UNMOUNT as SYS_UNMOUNT,
    SEGATTACH as SYS_SEGATTACH,
    SEGDETACH as SYS_SEGDETACH,
    SEGFREE as SYS_SEGFREE,
    SEGFLUSH as SYS_SEGFLUSH,
    BIND as SYS_BIND,
    CHDIR as SYS_CHDIR,
    BRK_ as SYS_BRK,
    ERRSTR as SYS_ERRSTR,
    FORK as SYS_FORK,
    SEMACQUIRE as SYS_SEMACQUIRE,
    SEMRELEASE as SYS_SEMRELEASE,
    TSEMACQUIRE as SYS_TSEMACQUIRE,
    SYMLINK as SYS_SYMLINK,
    READLINK as SYS_READLINK,
    EXEC as SYS_EXEC,
    YIELD as SYS_YIELD,
    ALARM as SYS_ALARM,
    AWAIT as SYS_AWAIT,
    SLEEP as SYS_SLEEP,
    RENDEZVOUS as SYS_RENDEZVOUS,
    LIST as SYS_LIST,
    PUTS as SYS_PUTS,
    GETPID as SYS_GETPID,
    WAIT as SYS_WAIT,
    TIME as SYS_TIME,
    GETCWD as SYS_GETCWD,
    GETUID as SYS_GETUID,
    SETUID as SYS_SETUID,
    GETGID as SYS_GETGID,
    GETUSER as SYS_GETUSER,
    GETGROUPS as SYS_GETGROUPS,
    CHMOD as SYS_CHMOD,
    CHOWN as SYS_CHOWN,
    ACL as SYS_ACL,
    AUTH as SYS_AUTH,
    LOGIN as SYS_LOGIN,
    FAUTH as SYS_FAUTH,
    EXITS_TEXT as SYS_EXITS_TEXT,
    WAIT_STATUS as SYS_WAIT_STATUS,
    CHANGE_PASSWORD as SYS_CHANGE_PASSWORD,
    UPDATE_ACCOUNT as SYS_UPDATE_ACCOUNT,
    UPDATE_GROUP as SYS_UPDATE_GROUP,
    PIPE_SHUTDOWN_WRITE as SYS_PIPE_SHUTDOWN_WRITE,
    OPEN_INTO as SYS_OPEN_INTO,
    CREATE_INTO as SYS_CREATE_INTO,
    THREADCREATE as SYS_THREADCREATE,
    THREADEXIT as SYS_THREADEXIT,
    THREADWAIT as SYS_THREADWAIT,
    RENAME as SYS_RENAME,
};
pub use plan9_elf_abi::rfork::*;

pub use plan9_elf_abi::error::{ENOENT, ENOTSUP};
pub const ENOMEM: i64 = -2;
pub const EPERM: i64 = -6;
pub const EEXIST: i64 = -7;
pub const EINTR: i64 = -13;
pub const EAGAIN: i64 = -14;
pub const EBUSY: i64 = -25;

/// Open mode bits (Plan 9): OREAD=0, OWRITE=1, ORDWR=2, OEXEC=3.
pub const OREAD: u32 = 0;
pub const OWRITE: u32 = 1;
pub const ORDWR: u32 = 2;
pub const OEXEC: u32 = 3;
pub const OCEXEC: u32 = 0x20;
pub const ORCLOSE: u32 = 0x40;
pub const OEXCL: u32 = 0x1000;

/// Plan 9 create-permission bit: create a directory instead of a file.
pub const DMDIR: u32 = 0x8000_0000;
pub const MCREATE: u32 = 0x04;

/// "Leave this field unchanged" marker for `chown`.
pub const NO_CHANGE: u32 = u32::MAX;

#[inline(always)]
pub unsafe fn syscall0(n: usize) -> i64 {
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    return __plan9_of_syscall(n, 0, 0, 0, 0, 0);
    #[cfg(target_arch = "x86")]
    return i386_syscall(n, [0; 6]);
    #[cfg(target_arch = "powerpc")]
    return power32_syscall(n, [0; 6]);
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
        r as i64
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
    #[cfg(target_arch = "powerpc")]
    return power32_syscall(n, [a0, 0, 0, 0, 0, 0]);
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
        r as i64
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
    #[cfg(target_arch = "powerpc")]
    return power32_syscall(n, [a0, a1, 0, 0, 0, 0]);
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
        r as i64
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
    #[cfg(target_arch = "powerpc")]
    return power32_syscall(n, [a0, a1, a2, 0, 0, 0]);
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
        r as i64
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

#[inline(always)]
pub unsafe fn syscall4(n: usize, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    syscall5(n, a0, a1, a2, a3, 0)
}

#[inline(always)]
unsafe fn syscall5(n: usize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    return __plan9_of_syscall(n, a0, a1, a2, a3, a4);
    #[cfg(target_arch = "x86")]
    return i386_syscall(n, [a0, a1, a2, a3, a4, 0]);
    #[cfg(target_arch = "powerpc")]
    return power32_syscall(n, [a0, a1, a2, a3, a4, 0]);
    #[cfg(target_arch = "mips64")]
    return mips_syscall(n, [a0, a1, a2, a3, a4]);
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
            in("r10") a3,
            in("r8") a4,
            out("rcx") _,
            out("r9") _,
            out("r11") _,
            options(nostack, preserves_flags),
        );
        r as i64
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
            in("x3") a3,
            in("x4") a4,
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
            in("a3") a3,
            in("a4") a4,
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
            in("$a3") a3,
            in("$a4") a4,
            options(nostack, preserves_flags),
        );
        r as i64
    }
}

#[cfg(target_arch = "mips64")]
include!("../../mips64-syscall.rs");

/// Terminate the process with `code`.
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

pub fn puts(buf: *const u8) -> i64 {
    unsafe { syscall1(SYS_PUTS, buf as u64) }
}

/// Write `len` bytes at `buf` to fd `fd`.
pub fn write(fd: i64, buf: *const u8, len: usize) -> i64 {
    retry_io(|| unsafe { syscall3(SYS_WRITE, fd as u64, buf as u64, len as u64) })
}

/// Write the whole slice, retrying on short writes.
pub fn write_all(fd: i64, bytes: &[u8]) {
    let mut off = 0usize;
    while off < bytes.len() {
        let n = write(fd, bytes[off..].as_ptr(), bytes.len() - off);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

pub fn read(fd: i64, buf: *mut u8, len: usize) -> i64 {
    retry_io(|| unsafe { syscall3(SYS_READ, fd as u64, buf as u64, len as u64) })
}

/// Read from a pipe or network data channel, returning EAGAIN at the deadline.
pub fn read_timeout(fd: i64, output: &mut [u8], ms: u64) -> i64 {
    unsafe { syscall4(nr::READ_TIMEOUT, fd as u64, output.as_mut_ptr() as u64, output.len() as u64, ms) }
}

/// Write to a pipe or network data channel, returning progress or EAGAIN at the deadline.
pub fn write_timeout(fd: i64, input: &[u8], ms: u64) -> i64 {
    unsafe { syscall4(nr::WRITE_TIMEOUT, fd as u64, input.as_ptr() as u64, input.len() as u64, ms) }
}

pub fn pread(fd: i64, output: &mut [u8], offset: u64) -> i64 {
    retry_io(|| unsafe {
        syscall4(SYS_PREAD, fd as u64, output.as_mut_ptr() as u64, output.len() as u64, offset)
    })
}

pub fn pwrite(fd: i64, input: &[u8], offset: u64) -> i64 {
    retry_io(|| unsafe { syscall4(SYS_PWRITE, fd as u64, input.as_ptr() as u64, input.len() as u64, offset) })
}

fn retry_io(mut operation: impl FnMut() -> i64) -> i64 {
    const EAGAIN: i64 = -14;
    loop {
        let result = operation();
        if result != EAGAIN {
            return result;
        }
        yield_cpu();
    }
}

pub fn open(path: *const u8, flags: u32) -> i64 {
    unsafe { syscall2(SYS_OPEN, path as u64, flags as u64) }
}

pub fn open_into(path: *const u8, flags: u32, destination: i64) -> i64 {
    unsafe { syscall3(SYS_OPEN_INTO, path as u64, flags as u64, destination as u64) }
}

/// Full Plan 9 create: `create(name, omode, perm)`.
pub fn create3(path: *const u8, omode: u32, perm: u32) -> i64 {
    unsafe { syscall3(SYS_CREATE, path as u64, omode as u64, perm as u64) }
}

pub fn create_into(path: *const u8, mode: u32, perm: u32, destination: i64) -> i64 {
    unsafe { syscall4(SYS_CREATE_INTO, path as u64, mode as u64, perm as u64, destination as u64) }
}

/// Remove a file (Plan 9 `remove`).
pub fn remove(path: *const u8) -> i64 {
    unsafe { syscall1(SYS_REMOVE, path as u64) }
}

/// Move an entry without replacing an existing destination.
pub fn rename(source: *const u8, destination: *const u8) -> i64 {
    unsafe { syscall2(SYS_RENAME, source as u64, destination as u64) }
}

pub fn symlink(target: *const u8, path: *const u8) -> i64 {
    unsafe { syscall2(SYS_SYMLINK, target as u64, path as u64) }
}

pub fn readlink(path: *const u8, output: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_READLINK, path as u64, output.as_mut_ptr() as u64, output.len() as u64) }
}

/// Create a pipe with two bidirectional endpoints.
pub fn pipe(fds: &mut [i64; 2]) -> i64 {
    unsafe { syscall1(SYS_PIPE, fds.as_mut_ptr() as u64) }
}

/// Plan 9 `dup(oldfd, newfd)`: install the duplicate at `newfd`.
pub fn pipe_shutdown_write(fd: i64) -> i64 {
    unsafe { syscall1(SYS_PIPE_SHUTDOWN_WRITE, fd as u64) }
}

pub fn dup2(oldfd: i64, newfd: i64) -> i64 {
    unsafe { syscall2(SYS_DUP, oldfd as u64, newfd as u64) }
}

pub fn close(fd: i64) -> i64 {
    unsafe { syscall1(SYS_CLOSE, fd as u64) }
}

pub fn fork() -> i64 {
    unsafe { syscall0(SYS_FORK) }
}

pub fn rfork(flags: u32) -> i64 {
    unsafe { syscall1(SYS_RFORK, u64::from(flags)) }
}

pub fn rendezvous(tag: usize, value: usize) -> usize {
    unsafe { syscall2(SYS_RENDEZVOUS, tag as u64, value as u64) as usize }
}

pub fn semacquire(count: &core::sync::atomic::AtomicI32, block: bool) -> i64 {
    unsafe { syscall2(SYS_SEMACQUIRE, count.as_ptr() as u64, u64::from(block)) }
}

pub fn semrelease(count: &core::sync::atomic::AtomicI32, delta: i32) -> i64 {
    unsafe { syscall2(SYS_SEMRELEASE, count.as_ptr() as u64, delta as u64) }
}

pub fn tsemacquire(count: &core::sync::atomic::AtomicI32, timeout_ms: u32) -> i64 {
    unsafe { syscall2(SYS_TSEMACQUIRE, count.as_ptr() as u64, u64::from(timeout_ms)) }
}

pub fn wait(pid: i32) -> i64 {
    unsafe { syscall1(SYS_WAIT, pid as u64) }
}

pub fn wait_nonblock(pid: i32) -> i64 {
    unsafe { syscall1(nr::WAIT_NONBLOCK, pid as u64) }
}

pub fn wait_status(pid: i32, output: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_WAIT_STATUS, pid as u64, output.as_mut_ptr() as u64, output.len() as u64) }
}

pub fn await_child(output: &mut [u8]) -> i64 {
    unsafe { syscall2(SYS_AWAIT, output.as_mut_ptr() as u64, output.len() as u64) }
}

pub fn errstr(buffer: &mut [u8]) -> i64 {
    unsafe { syscall2(SYS_ERRSTR, buffer.as_mut_ptr() as u64, buffer.len() as u64) }
}

pub fn alarm(ms: u64) -> i64 {
    unsafe { syscall1(SYS_ALARM, ms) }
}

pub fn exits(message: &str) -> ! {
    let mut length = message.len().min(255);
    while !message.is_char_boundary(length) {
        length -= 1;
    }
    unsafe { syscall2(SYS_EXITS_TEXT, message.as_ptr() as u64, length as u64) };
    exit(1)
}

pub fn getpid() -> i64 {
    unsafe { syscall0(SYS_GETPID) }
}

pub fn yield_cpu() -> i64 {
    unsafe { syscall0(SYS_YIELD) }
}

/// Sleep for `ms` milliseconds.
pub fn sleep_ms(ms: u64) -> i64 {
    unsafe { syscall1(SYS_SLEEP, ms) }
}

/// Create a kernel-scheduled thread with a caller-mapped writable stack.
pub fn threadcreate(entry: extern "C" fn(usize), argument: usize, stack: &mut [u8]) -> i64 {
    unsafe { syscall4(SYS_THREADCREATE, entry as usize as u64, argument as u64,
        stack.as_mut_ptr() as u64, stack.len() as u64) }
}

/// Terminate the calling thread and publish its join status.
pub fn threadexit(status: i32) -> ! {
    unsafe { syscall1(SYS_THREADEXIT, status as u64); }
    loop { core::hint::spin_loop(); }
}

/// Join one thread in the calling process's thread group.
pub fn threadwait(tid: i64) -> i64 {
    unsafe { syscall1(SYS_THREADWAIT, tid as u64) }
}

/// Read directory names: newline-separated stream into `buf`.
pub fn list(path: *const u8, buf: *mut u8, cap: usize) -> i64 {
    unsafe { syscall3(SYS_LIST, path as u64, buf as u64, cap as u64) }
}

/// stat text into `buf`: "name mode length qid\n".
pub fn stat(path: *const u8, buf: *mut u8, cap: usize) -> i64 {
    unsafe { syscall3(SYS_STAT, path as u64, buf as u64, cap as u64) }
}

pub fn fstat(fd: i64, output: &mut [u8]) -> i64 {
    unsafe { syscall3(SYS_FSTAT, fd as u64, output.as_mut_ptr() as u64, output.len() as u64) }
}

pub fn wstat(path: *const u8, record: &[u8]) -> i64 {
    unsafe { syscall3(SYS_WSTAT, path as u64, record.as_ptr() as u64, record.len() as u64) }
}

pub fn fwstat(fd: i64, record: &[u8]) -> i64 {
    unsafe { syscall3(SYS_FWSTAT, fd as u64, record.as_ptr() as u64, record.len() as u64) }
}

pub fn brk(addr: usize) -> i64 {
    unsafe { syscall1(SYS_BRK, addr as u64) }
}

pub fn exec(path: *const u8, argv: *const *const u8) -> i64 {
    unsafe { syscall3(SYS_EXEC, path as u64, argv as u64, 0) }
}

pub fn dup(fd: i64) -> i64 {
    dup2(fd, -1)
}

pub fn chdir(path: *const u8) -> i64 {
    unsafe { syscall1(SYS_CHDIR, path as u64) }
}

pub fn mount(fd: i64, auth_fd: i64, target: *const u8, flags: u32, spec: *const u8) -> i64 {
    unsafe { syscall5(SYS_MOUNT, fd as u64, auth_fd as u64, target as u64, flags as u64, spec as u64) }
}

pub fn fauth(fd: i64, spec: *const u8) -> i64 {
    unsafe { syscall2(SYS_FAUTH, fd as u64, spec as u64) }
}

pub fn bind(source: *const u8, target: *const u8, flags: u32) -> i64 {
    unsafe { syscall3(SYS_BIND, source as u64, target as u64, flags as u64) }
}

pub fn unmount(source: *const u8, target: *const u8) -> i64 {
    unsafe { syscall2(SYS_UNMOUNT, source as u64, target as u64) }
}

pub fn notify(handler: Option<extern "C" fn(*mut u8, *const u8)>) -> i64 {
    unsafe { syscall1(SYS_NOTIFY, handler.map_or(0, |function| function as u64)) }
}

pub fn noted(action: u64) -> i64 {
    unsafe { syscall1(SYS_NOTED, action) }
}

pub fn seek(fd: i64, offset: i64, whence: u8) -> i64 {
    unsafe { syscall3(SYS_SEEK, fd as u64, offset as u64, whence as u64) }
}

/// Kernel time: `mode` 0 = Unix seconds, 1 = uptime ms, 2 = boot time.
pub fn time(mode: u64) -> i64 {
    unsafe { syscall1(SYS_TIME, mode) }
}

/// Working directory path copied into `buf`; returns the path length.
pub fn getcwd(buf: &mut [u8]) -> i64 {
    unsafe { syscall2(SYS_GETCWD, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

/// Current user id (0 = root).
pub fn getuid() -> i64 {
    unsafe { syscall0(SYS_GETUID) }
}

/// Current group id.
pub fn getgid() -> i64 {
    unsafe { syscall0(SYS_GETGID) }
}

/// Login name copied into `buf`; returns the name length.
pub fn getuser(buf: &mut [u8]) -> i64 {
    unsafe { syscall2(SYS_GETUSER, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

/// Supplementary group ids copied into `buf`; returns the group count.
pub fn getgroups(buf: &mut [u32]) -> i64 {
    let count = unsafe { syscall2(SYS_GETGROUPS, buf.as_mut_ptr() as u64, core::mem::size_of_val(buf) as u64) };
    if count > 0 {
        for group in buf.iter_mut().take(count as usize) {
            *group = u32::from_le(*group);
        }
    }
    count
}

/// Change the caller's uid/gid. Root only, except for a no-op self-change.
pub fn setuid(uid: u32, gid: u32, name: *const u8) -> i64 {
    unsafe { syscall3(SYS_SETUID, uid as u64, gid as u64, name as u64) }
}

/// Change a file's permission bits.
pub fn chmod(path: *const u8, mode: u32) -> i64 {
    unsafe { syscall2(SYS_CHMOD, path as u64, mode as u64) }
}

/// Change a file's owner/group; `u32::MAX` leaves a field unchanged.
pub fn chown(path: *const u8, uid: u32, gid: u32) -> i64 {
    unsafe { syscall3(SYS_CHOWN, path as u64, uid as u64, gid as u64) }
}

/// Set (bits != 0) or remove (bits == 0) an ACL entry, or query it.
pub fn acl(path: *const u8, uid: u32, bits: u32, query: bool) -> i64 {
    unsafe {
        syscall4(
            SYS_ACL,
            path as u64,
            uid as u64,
            bits as u64,
            query as u64,
        )
    }
}

/// Verify a login name and password without changing credentials.
pub fn auth(name: *const u8, password: *const u8) -> i64 {
    unsafe { syscall2(SYS_AUTH, name as u64, password as u64) }
}

/// Switch to another user, verifying `password` unless the caller is root.
pub fn login(name: *const u8, password: *const u8) -> i64 {
    unsafe { syscall2(SYS_LOGIN, name as u64, password as u64) }
}

pub fn change_password(name: *const u8, old: *const u8, new: *const u8) -> i64 {
    unsafe { syscall3(SYS_CHANGE_PASSWORD, name as u64, old as u64, new as u64) }
}

pub fn update_account(previous: *const u8, record: *const u8, prepare_home: bool) -> i64 {
    unsafe { syscall3(SYS_UPDATE_ACCOUNT, previous as u64, record as u64, u64::from(prepare_home)) }
}

pub fn create_group(group: *const u8, gid: u32) -> i64 {
    unsafe { syscall3(SYS_UPDATE_GROUP, 0, group as u64, u64::from(gid)) }
}

pub fn delete_group(group: *const u8) -> i64 {
    unsafe { syscall3(SYS_UPDATE_GROUP, 1, group as u64, 0) }
}

pub fn change_group_member(group: *const u8, member: *const u8, add: bool) -> i64 {
    unsafe { syscall3(SYS_UPDATE_GROUP, if add { 2 } else { 3 }, group as u64, member as u64) }
}

/// Copy `s` NUL-terminated into a 256-byte buffer.
pub fn make_cstr(s: &str) -> [u8; 256] {
    let bytes = s.as_bytes();
    let mut buf = [0u8; 256];
    let n = if bytes.len() < 255 { bytes.len() } else { 255 };
    buf[..n].copy_from_slice(&bytes[..n]);
    buf
}

#[cfg(all(feature = "c-abi", target_os = "none"))]
mod c_abi;

#[cfg(all(plan9_c_archive, target_os = "none"))]
#[panic_handler]
fn c_archive_panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(127)
}
