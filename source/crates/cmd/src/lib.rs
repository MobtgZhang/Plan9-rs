//! Plan 9 user commands — shared `no_std` runtime.
//!
//! Every command in this crate is a standalone bare-metal program linked
//! against the kernel's `int 0x80` syscall gate.  The runtime provides:
//!
//! - the `_start` crt0 stub (the kernel enters user mode with the System V
//!   argument stack: `[rsp] = argc`, `[rsp+8] = argv`)
//! - syscall wrappers (see `syscall`)
//! - panic handling, small formatting helpers and line/pipe I/O
//!
//! Command semantics follow the Plan 9 originals from
//! `plan9/sys/src/cmd/*` as closely as the kernel allows.

#![no_std]
#![cfg_attr(any(target_arch = "mips64", target_arch = "sparc64"), feature(asm_experimental_arch))]
use core::arch::global_asm;

pub mod syscall;
mod workspace;

// ---------------------------------------------------------------------------
// Command modules
// ---------------------------------------------------------------------------

pub mod cat;
pub mod chmod;
pub mod chown;
pub mod cp;
pub mod cut;
pub mod date;
pub mod du;
pub mod echo;
pub mod grep;
pub mod group;
pub mod head;
pub mod hostname;
pub mod id;
pub mod kill;
pub mod lineedit;
pub mod ls;
pub mod mkdir;
pub mod mv;
pub mod namespace;
pub mod network;
pub mod passwd;
pub mod passwd_cmd;
pub mod printf;
pub mod ps;
pub mod pwd;
pub mod rm;
pub mod seq;
pub mod sleep;
pub mod sort;
pub mod stat;
pub mod su;
pub mod tail;
pub mod tee;
pub mod test;
pub mod time;
pub mod touch;
pub mod tr;
pub mod uniq;
pub mod useradd;
pub mod usermod;
pub mod wc;
pub mod whoami;
pub mod tty;
pub mod uname;
pub mod basename;
pub mod clear;
pub mod cmp;
pub mod dc;
pub mod diff;
pub mod dirname;
pub mod ed;
pub mod env;
pub mod expr;
pub mod false_cmd;
pub mod fortune;
pub mod ln;
pub mod more;
pub mod nl;
pub mod rmdir;
pub mod true_cmd;
pub mod units;
pub mod uptime;
pub mod who;
pub mod yes;

// ---------------------------------------------------------------------------
// crt0: the kernel jumps to `_start` with the SysV argument stack.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    mov     rdi, qword ptr [rsp]        # argc
    lea     rsi, [rsp + 8]              # argv
    call    cmd_main
    # cmd_main returned an exit status in eax -> exits(status)
    mov     rdi, rax
    mov     rax, 2                      # SYS_EXITS
    int     0x80
.halt:
    hlt
    jmp     .halt
    .size _start, . - _start
"#
);

#[cfg(target_arch = "x86")]
global_asm!(
    ".section .text.start,\"ax\",@progbits",
    ".global _start",
    ".type _start,@function",
    "_start:",
    "mov eax, [esp]",
    "lea edx, [esp + 4]",
    "and esp, -16",
    "push 0",
    "push edx",
    "push 0",
    "push eax",
    "call cmd_main",
    "cdq",
    "sub esp, 48",
    "mov [esp], eax",
    "mov [esp + 4], edx",
    "mov eax, 2",
    "mov edx, esp",
    "int 0x40",
    "ud2",
    ".size _start, . - _start",
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    ldr     x0, [sp]                    /* argc */
    add     x1, sp, #8                  /* argv */
    bl      cmd_main
    /* exit status in x0 -> exits(status) */
    mov     x19, x0
    mov     x8, #2                      /* SYS_EXITS */
    svc     #0
.halt_a64:
    wfi
    b       .halt_a64
    .size _start, . - _start
"#
);

#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    ld      a0, 0(sp)                   /* argc */
    addi    a1, sp, 8                   /* argv */
    call    cmd_main
    /* exit status in a0 -> exits(status) */
    li      a7, 2                       /* SYS_EXITS */
    ecall
.halt_rv64:
    wfi
    j       .halt_rv64
    .size _start, . - _start
"#
);

#[cfg(target_arch = "loongarch64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    ld.d    $a0, $sp, 0                 /* argc */
    addi.d  $a1, $sp, 8                 /* argv */
    bl      cmd_main
    /* exit status in a0 -> exits(status) */
    li.d    $a7, 2                      /* SYS_EXITS */
    syscall 0x0                         /* Plan 9 syscall gate (ECODE=SYS) */
.halt_la:
    b       .halt_la
    .size _start, . - _start
"#
);

#[cfg(target_arch = "mips64")]
global_asm!(
    r#"
    .set push
    .set noreorder
    .option pic0
    .section .text.start,"ax",@progbits
    .globl _start
    .type _start, @function
_start:
    ld $4, 0($sp)
    daddiu $5, $sp, 8
    dla $25, cmd_main
    jalr $25
     nop
    move $4, $2
    li $2, 2
    syscall
1:
    b 1b
     nop
    .size _start, . - _start
    .set pop
"#
);

#[cfg(target_arch = "powerpc64")]
global_asm!(
    ".abiversion 2",
    ".section .text.start,\"ax\",@progbits",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "lis 2,.TOC.@ha",
    "addi 2,2,.TOC.@l",
    "ld 3,0(1)",
    "addi 4,1,8",
    "li 0,0",
    "stdu 0,-32(1)",
    "bl cmd_main",
    "nop",
    "extsw 3,3",
    "li 0,2",
    "sc",
    "1: b 1b",
    ".size _start, .-_start",
);

#[cfg(target_arch = "sparc64")]
global_asm!(
    ".section .text.start,\"ax\",@progbits",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "ldx [%sp + 2047], %o0",
    "add %sp, 2047 + 8, %o1",
    "sub %sp, 176, %sp",
    "call cmd_main",
    " nop",
    "sra %o0, 0, %o0",
    "mov 2, %g1",
    "ta 0x6d",
    "1: ba 1b",
    " nop",
    ".size _start, .-_start",
);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    out_str("panic: user program aborted\n");
    syscall::exit(1)
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

pub fn out(bytes: &[u8]) {
    syscall::write_all(1, bytes);
}

pub fn out_str(s: &str) {
    out(s.as_bytes());
}

pub fn outln(s: &str) {
    out(s.as_bytes());
    out(b"\n");
}

// ---------------------------------------------------------------------------
// argv helpers
// ---------------------------------------------------------------------------

/// NUL-terminated C string starting at `p`, as a `&str`.
///
/// # Safety
/// `p` must point to a NUL-terminated UTF-8 string valid for the process
/// lifetime (the kernel places argv on the user stack).
pub unsafe fn cstr_to_str<'a>(p: *const u8) -> &'a str {
    let mut len = 0usize;
    unsafe {
        while *p.add(len) != 0 && len < 256 {
            len += 1;
        }
        let bytes = core::slice::from_raw_parts(p, len);
        core::str::from_utf8_unchecked(bytes)
    }
}

/// Argument `i` as a `&str`, or `None` past the end.
pub fn arg<'a>(argc: usize, argv: *const *const u8, i: usize) -> Option<&'a str> {
    if i >= argc {
        return None;
    }
    unsafe {
        let p = *argv.add(i);
        if p.is_null() {
            return None;
        }
        Some(cstr_to_str(p))
    }
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

/// Format `v` into `buf`, returning the rendered slice.
pub fn utoa(mut v: u64, buf: &mut [u8]) -> &str {
    if v == 0 {
        buf[0] = b'0';
        return unsafe { core::str::from_utf8_unchecked(&buf[..1]) };
    }
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    for i in 0..n {
        buf[i] = tmp[n - 1 - i];
    }
    unsafe { core::str::from_utf8_unchecked(&buf[..n]) }
}

/// Format a signed value into `buf`.
pub fn itoa(v: i64, buf: &mut [u8]) -> &str {
    if v < 0 {
        buf[0] = b'-';
        let s = utoa(v.unsigned_abs(), &mut buf[1..]);
        let n = s.len() + 1;
        return unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
    }
    utoa(v as u64, buf)
}

/// Parse a non-negative decimal integer.
pub fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(v)
}

/// Parse a (possibly negative) decimal integer.
pub fn parse_i64(s: &str) -> Option<i64> {
    if let Some(rest) = s.strip_prefix('-') {
        Some(-(parse_u64(rest)? as i64))
    } else {
        Some(parse_u64(s)? as i64)
    }
}

// ---------------------------------------------------------------------------
// File helpers
// ---------------------------------------------------------------------------

/// Open `path` for reading (OREAD); returns the fd or a negative error.
pub fn open_read(path: &str) -> i64 {
    let mut buf = [0u8; 256];
    let n = path.len().min(255);
    buf[..n].copy_from_slice(path.as_bytes());
    syscall::open(buf.as_ptr(), syscall::OREAD)
}

/// Create (or truncate) `path` for writing (OWRITE).
pub fn create_write(path: &str) -> i64 {
    let mut buf = [0u8; 256];
    let n = path.len().min(255);
    buf[..n].copy_from_slice(path.as_bytes());
    syscall::create3(buf.as_ptr(), syscall::OWRITE, 0o644)
}

/// Copy everything from fd `src` to fd `dst`; returns total bytes or -1.
pub fn copy_fd(src: i64, dst: i64) -> i64 {
    let mut total: i64 = 0;
    let mut buf = [0u8; 1024];
    loop {
        let n = syscall::read(src, buf.as_mut_ptr(), buf.len());
        if n <= 0 {
            break;
        }
        if syscall::write(dst, buf.as_ptr(), n as usize) < 0 {
            return -1;
        }
        total += n;
    }
    total
}

/// Copy a file `src` -> `dst` (create/truncate semantics).
pub fn copy_path(src: &str, dst: &str) -> bool {
    let fd1 = open_read(src);
    if fd1 < 0 {
        return false;
    }
    let fd2 = create_write(dst);
    if fd2 < 0 {
        syscall::close(fd1);
        return false;
    }
    copy_fd(fd1, fd2);
    syscall::close(fd1);
    syscall::close(fd2);
    true
}

/// Directory listing: read the newline-separated name stream into a
/// caller buffer.  Returns the number of bytes read or a negative error.
pub fn list_dir(path: &str, buf: &mut [u8]) -> i64 {
    let mut p = [0u8; 256];
    let n = path.len().min(255);
    p[..n].copy_from_slice(path.as_bytes());
    syscall::list(p.as_ptr(), buf.as_mut_ptr(), buf.len())
}

pub struct DirReader {
    fd: i64,
    buf: [u8; 1024],
    end: usize,
    pos: usize,
}

impl DirReader {
    pub fn new(fd: i64) -> Self {
        Self { fd, buf: [0; 1024], end: 0, pos: 0 }
    }

    pub fn next_name(&mut self) -> Option<&[u8]> {
        if self.pos == self.end {
            let count = syscall::read(self.fd, self.buf.as_mut_ptr(), self.buf.len());
            if count <= 0 {
                return None;
            }
            self.end = count as usize;
            self.pos = 0;
        }
        let (size, _) = self.buf.get(self.pos..self.end)?.split_first_chunk::<2>()?;
        let end = self.pos + 2 + u16::from_le_bytes(*size) as usize;
        let name = stat_name(self.buf.get(self.pos..self.end)?.get(..end - self.pos)?)?;
        self.pos = end;
        Some(name)
    }
}

/// `stat` text for `path`: "name mode length qid\n".
pub fn stat_text(path: &str, buf: &mut [u8]) -> Option<usize> {
    use core::fmt::Write;

    struct Output<'a> {
        bytes: &'a mut [u8],
        count: usize,
    }

    impl Write for Output<'_> {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let count = text.len().min(self.bytes.len() - self.count);
            self.bytes[self.count..self.count + count].copy_from_slice(&text.as_bytes()[..count]);
            self.count += count;
            Ok(())
        }
    }

    let mut path_bytes = [0u8; 256];
    path_bytes.get_mut(..path.len())?.copy_from_slice(path.as_bytes());
    if path.len() == path_bytes.len() {
        return None;
    }
    let mut record = [0u8; 1024];
    let count = usize::try_from(syscall::stat(path_bytes.as_ptr(), record.as_mut_ptr(), record.len())).ok()?;
    let record = record.get(..count)?;
    let name = core::str::from_utf8(stat_name(record)?).ok()?;
    let mode = u32::from_le_bytes(record[21..25].try_into().ok()?);
    let length = u64::from_le_bytes(record[33..41].try_into().ok()?);
    let qid = u64::from_le_bytes(record[13..21].try_into().ok()?);
    let mut output = Output { bytes: buf, count: 0 };
    writeln!(output, "{name} {mode} {length} {qid}").ok()?;
    Some(output.count)
}

pub fn stat_name(record: &[u8]) -> Option<&[u8]> {
    let size = u16::from_le_bytes(record.get(..2)?.try_into().ok()?) as usize;
    if size + 2 != record.len() {
        return None;
    }
    let length = u16::from_le_bytes(record.get(41..43)?.try_into().ok()?) as usize;
    record.get(43..43 + length)
}

// ---------------------------------------------------------------------------
// Line input
// ---------------------------------------------------------------------------

/// Buffered line reader over a file descriptor (no allocation).
pub struct LineReader {
    fd: i64,
    buf: [u8; 1024],
    len: usize,
    pos: usize,
    eof: bool,
}

impl LineReader {
    pub fn new(fd: i64) -> Self {
        Self {
            fd,
            buf: [0u8; 1024],
            len: 0,
            pos: 0,
            eof: false,
        }
    }

    fn fill(&mut self) -> bool {
        if self.eof {
            return false;
        }
        self.pos = 0;
        let n = syscall::read(self.fd, self.buf.as_mut_ptr(), self.buf.len());
        if n <= 0 {
            self.eof = true;
            self.len = 0;
            return false;
        }
        self.len = n as usize;
        true
    }

    /// Read the next line (without '\n') into `out`.
    /// Returns the line length, or `None` at end of input.
    pub fn next_line(&mut self, out: &mut [u8]) -> Option<usize> {
        let mut n = 0usize;
        loop {
            // Scan for a newline in the unconsumed window.
            while self.pos < self.len {
                let b = self.buf[self.pos];
                self.pos += 1;
                if b == b'\n' {
                    return Some(n);
                }
                if b != b'\r' && n < out.len() {
                    out[n] = b;
                    n += 1;
                }
            }
            if !self.fill() {
                // Final line without trailing newline.
                if n > 0 {
                    return Some(n);
                }
                return None;
            }
        }
    }
}
