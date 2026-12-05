use crate::proc::{NoteFrame, Proc, SavedUserFrame, SegType};
use crate::syscall::{nr, Error, Result, SyscallFrame};
use crate::userelf::{Image, LoadSegment};
use crate::user_regs::Note;
use alloc::vec;
use core::ops::Range;

#[cfg(target_arch = "x86_64")]
pub(crate) const TEXT_BASE: u64 = 0x0020_0000;
#[cfg(target_arch = "x86")]
pub(crate) const TEXT_BASE: u64 = PAGE_SIZE;
#[cfg(target_arch = "aarch64")]
pub(crate) const TEXT_BASE: u64 = 0x0001_0000;
#[cfg(any(target_arch = "powerpc64", target_arch = "sparc64", target_arch = "riscv64"))]
pub(crate) const TEXT_BASE: u64 = PAGE_SIZE;
#[cfg(target_arch = "mips64")]
pub(crate) const TEXT_BASE: u64 = SEGMENT_ALIGN;
#[cfg(target_arch = "x86_64")]
pub(crate) const IMAGE_LIMIT: u64 = crate::heap::BOOT_HEAP_START;
#[cfg(target_arch = "x86")]
pub(crate) const IMAGE_LIMIT: u64 = 0x000a_0000;
#[cfg(target_arch = "aarch64")]
pub(crate) const IMAGE_LIMIT: u64 = 0x0800_0000;
#[cfg(target_arch = "powerpc64")]
pub(crate) const IMAGE_LIMIT: u64 = crate::init_loader::USER_STACK_FLOOR;
#[cfg(any(target_arch = "sparc64", target_arch = "mips64"))]
pub(crate) const IMAGE_LIMIT: u64 = 0x0100_0000;
#[cfg(target_arch = "riscv64")]
pub(crate) const IMAGE_LIMIT: u64 = 0x0010_0000;
#[cfg(target_arch = "x86_64")]
pub(crate) const SEGMENT_ALIGN: u64 = 0x0020_0000;
#[cfg(target_arch = "x86")]
pub(crate) const SEGMENT_ALIGN: u64 = PAGE_SIZE;
#[cfg(target_arch = "aarch64")]
pub(crate) const SEGMENT_ALIGN: u64 = 0x0001_0000;
#[cfg(any(target_arch = "powerpc64", target_arch = "sparc64", target_arch = "riscv64"))]
pub(crate) const SEGMENT_ALIGN: u64 = PAGE_SIZE;
#[cfg(target_arch = "mips64")]
pub(crate) const SEGMENT_ALIGN: u64 = 0x4000;
pub(crate) const TOS_SIZE: usize = if WORD == 4 { 56 } else { 72 };
const HEADER_SIZE: usize = if MAGIC & 0x8000 == 0 { 32 } else { 40 };
#[cfg(target_arch = "x86")]
const MAGIC: u32 = 0x01eb;
#[cfg(target_arch = "x86_64")]
const MAGIC: u32 = 0x8a97;
#[cfg(target_arch = "aarch64")]
const MAGIC: u32 = 0x8c47;
#[cfg(target_arch = "powerpc64")]
const MAGIC: u32 = 0x8b63;
#[cfg(target_arch = "sparc64")]
const MAGIC: u32 = 0x09cb;
#[cfg(target_arch = "riscv64")]
const MAGIC: u32 = 0x0e17;
#[cfg(target_arch = "mips64")]
const MAGIC: u32 = 0x0797;
#[cfg(any(target_arch = "x86", target_arch = "sparc64"))]
type Word = u32;
#[cfg(not(any(target_arch = "x86", target_arch = "sparc64")))]
type Word = u64;
pub(crate) const WORD: usize = core::mem::size_of::<Word>();
const PAGE_SIZE: u64 = plan9_arch::hal::paging::PAGESIZE as u64;

pub(crate) const fn tos_address() -> u64 {
    stack_top() - TOS_SIZE as u64
}

pub(crate) const fn stack_top() -> u64 {
    #[cfg(target_arch = "aarch64")]
    { 0x0000_0007_ffff_0000 }
    #[cfg(not(target_arch = "aarch64"))]
    { crate::init_loader::USER_STACK_TOP }
}

pub(crate) fn syscall(number: u64, stack: u64) -> Result<SyscallFrame> {
    let (call, count) = match number {
        0 => (nr::NATIVE_SYSR1, 0),
        1 => (nr::ERRSTR, 1),
        2 => (nr::BIND, 3),
        3 => (nr::CHDIR, 1),
        4 => (nr::CLOSE, 1),
        5 => (nr::DUP, 2),
        6 => (nr::ALARM, 1),
        7 => (nr::EXEC, 2),
        8 => (nr::NATIVE_EXITS, 1),
        10 => (nr::FAUTH, 2),
        11 => (nr::NATIVE_OLD_FSTAT, 2),
        12 => (nr::SEGBRK, 2),
        13 => (nr::MOUNT, 4),
        14 => (nr::OPEN, 2),
        15 => (nr::READ, 3),
        16 => (nr::SEEK, 3),
        17 => (nr::SLEEP, 1),
        18 => (nr::NATIVE_OLD_STAT, 2),
        19 => (nr::RFORK, 1),
        20 => (nr::WRITE, 3),
        21 => (nr::PIPE, 1),
        22 => (nr::CREATE, 3),
        23 => (nr::NATIVE_FD2PATH, 3),
        24 => (nr::BRK_, 1),
        25 => (nr::REMOVE, 1),
        26 => (nr::NATIVE_OLD_WSTAT, 0),
        27 => (nr::NATIVE_OLD_FWSTAT, 0),
        28 => (nr::NOTIFY, 1),
        29 => (nr::NOTED, 1),
        30 => (nr::SEGATTACH, 4),
        31 => (nr::SEGDETACH, 1),
        32 => (nr::SEGFREE, 2),
        33 => (nr::SEGFLUSH, 2),
        34 => (nr::RENDEZVOUS, 2),
        35 => (nr::UNMOUNT, 2),
        36 => (nr::NATIVE_OLD_WAIT, 1),
        37 => (nr::SEMACQUIRE, 2),
        38 => (nr::SEMRELEASE, 2),
        39 => (nr::NATIVE_SEEK, 4),
        40 => (nr::NATIVE_FVERSION, 4),
        41 => (nr::ERRSTR, 2),
        42 => (nr::STAT, 3),
        43 => (nr::FSTAT, 3),
        44 => (nr::WSTAT, 3),
        45 => (nr::FWSTAT, 3),
        46 => (nr::MOUNT, 5),
        47 => (nr::AWAIT, 2),
        50 => (nr::READ, 4),
        51 => (nr::WRITE, 4),
        52 => (nr::TSEMACQUIRE, 2),
        53 => (nr::NATIVE_NSEC, usize::from(WORD == 4 || cfg!(target_arch = "mips64"))),
        _ => return Err(Error::Failed),
    };
    let proc = crate::proc::curproc().ok_or(Error::Eperm)?;
    let skip = if cfg!(target_arch = "mips64") { 0 } else { WORD as u64 };
    let address = stack.checked_add(skip).ok_or(Error::Efault)?;
    #[cfg(target_arch = "riscv64")]
    let mut args = riscv_arguments(proc, address, number, count)?;
    #[cfg(not(target_arch = "riscv64"))]
    let mut args = {
        let mut raw = [0; 6 * WORD];
        let words = count + usize::from(WORD == 4 && matches!(number, 39 | 50 | 51));
        crate::syscall::get_user_bytes(proc, address, &mut raw[..words * WORD])?;
        let mut args = [0; 6];
        for (arg, bytes) in args.iter_mut().zip(raw.chunks_exact(WORD)) {
            *arg = Word::from_ne_bytes(bytes.try_into().unwrap()) as u64;
        }
        args
    };
    match number {
        1 => args[1] = 64,
        13 => {
            args.copy_within(1..4, 2);
            args[1] = u64::MAX;
        }
        _ => {}
    }
    if WORD == 4 {
        let vlong = |first, second| {
            if cfg!(target_endian = "big") { (first << 32) | second } else { first | (second << 32) }
        };
        match number {
            39 => {
                args[2] = vlong(args[2], args[3]);
                args[3] = args[4];
            }
            50 | 51 => args[3] = vlong(args[3], args[4]),
            _ => {}
        }
    }
    match number {
        15 | 20 => args[3] = u64::MAX,
        16 if args[2] as u32 > 2 => return Err(Error::Einval),
        16 => args[1] = args[1] as i32 as i64 as u64,
        39 if args[3] as u32 > 2 => return Err(Error::Einval),
        _ => {}
    }
    let narrow = |value: u64| u64::from(value as u32);
    match number {
        6 => args[0] = narrow(args[0]),
        15 | 20 | 50 | 51 => {
            let length = args[2] as i32;
            if length < 0 {
                return Err(Error::Einval);
            }
            args[2] = length as u64;
        }
        17 => args[0] = (args[0] as i32).max(0) as u64,
        30 => {
            args[0] = narrow(args[0]);
            args[3] = narrow(args[3]);
        }
        32 | 33 | 41 | 47 => args[1] = narrow(args[1]),
        42..=45 => args[2] = narrow(args[2]),
        _ => {}
    }
    Ok(SyscallFrame::new(call, args))
}

#[cfg(target_arch = "riscv64")]
fn riscv_arguments(proc: &Proc, address: u64, number: u64, count: usize) -> Result<[u64; 6]> {
    let wide = match number {
        1 | 3 | 8 | 14 | 21 | 22 | 24 | 25 | 28 | 31 | 32 | 33 | 36 | 37 | 38 | 41 | 47 | 52 => 0b00001,
        10 | 11 | 15 | 20 | 23 | 43 | 45 => 0b00010,
        2 | 7 | 12 | 18 | 34 | 35 | 42 | 44 => 0b00011,
        13 => 0b01010,
        30 => 0b00110,
        39 => 0b00101,
        40 => 0b00100,
        46 => 0b10100,
        50 | 51 => 0b01010,
        _ => 0,
    };
    let mut next = 0usize;
    let mut slots = [(0, 0); 6];
    for (index, slot) in slots[..count].iter_mut().enumerate() {
        let size = if wide & (1 << index) != 0 { 8 } else { 4 };
        if size == 8 {
            next = next.next_multiple_of(8usize);
        }
        *slot = (next, size);
        next += size;
    }
    let mut raw = [0; 6 * WORD];
    crate::syscall::get_user_bytes(proc, address, &mut raw[..next])?;
    let mut args = [0; 6];
    for (arg, &(offset, size)) in args.iter_mut().zip(&slots[..count]) {
        let mut bytes = [0; WORD];
        bytes[..size].copy_from_slice(&raw[offset..offset + size]);
        *arg = Word::from_le_bytes(bytes);
    }
    Ok(args)
}

pub(crate) fn parse(data: &[u8], _path: &[u8]) -> Option<(Image, Range<u64>)> {
    #[cfg(target_arch = "mips64")]
    if !_path.ends_with(b".mips64") {
        return None;
    }
    let header = data.get(..HEADER_SIZE)?;
    let field = |offset| u32::from_be_bytes(header[offset..offset + 4].try_into().unwrap());
    if field(0) != MAGIC {
        return None;
    }

    let entry = if HEADER_SIZE == 32 { u64::from(field(20)) }
        else { u64::from_be_bytes(header[32..40].try_into().unwrap()) };
    let text_file_end = HEADER_SIZE.checked_add(field(4) as usize)?;
    let data_size = field(8) as usize;
    let data_file_end = text_file_end.checked_add(data_size)?;
    let text_end = TEXT_BASE + text_file_end as u64;
    let data_start = text_end.next_multiple_of(SEGMENT_ALIGN);
    let data_end = data_start + data_size as u64;
    let bss_start = data_end.next_multiple_of(PAGE_SIZE);
    let bss_end = (data_end + u64::from(field(12))).next_multiple_of(PAGE_SIZE);
    if (cfg!(any(target_arch = "aarch64", target_arch = "mips64", target_arch = "powerpc64", target_arch = "sparc64")) && entry & 3 != 0)
        || (cfg!(target_arch = "riscv64") && entry & 1 != 0)
        || !(TEXT_BASE + HEADER_SIZE as u64..text_end).contains(&entry)
        || bss_end > IMAGE_LIMIT
        || data_file_end > data.len()
    {
        return None;
    }

    let mut segments = vec![LoadSegment {
        file: 0..text_file_end,
        memory: TEXT_BASE..text_end,
        writable: false,
        executable: true,
    }];
    if data_start != bss_end {
        segments.push(LoadSegment {
            file: text_file_end..data_file_end,
            memory: data_start..bss_end,
            writable: true,
            executable: false,
        });
    }
    Some((Image::fixed(entry, segments), bss_start..bss_end))
}

pub(crate) fn resize_bss(proc: &mut Proc, segment_address: Option<u64>, new_break: u64) -> Result<usize> {
    let (index, bss) = proc.seg.iter().enumerate().find_map(|(index, segment)| {
        segment.as_ref().filter(|segment| segment.segtype == SegType::Bss
            && segment.attachment.as_ref().is_some_and(|attachment| attachment.image))
            .map(|segment| (index, segment))
    }).ok_or(Error::Einval)?;
    let base = bss.base;
    let old_top = bss.top;
    if segment_address.is_some_and(|address| !(base..old_top).contains(&address)) {
        return Err(Error::Einval);
    }
    if new_break == 0 {
        return Ok(base as usize);
    }

    let data_base = proc.seg.iter().flatten().find(|segment| segment.segtype == SegType::Data)
        .map_or(base, |segment| segment.base);
    if new_break < data_base || new_break > IMAGE_LIMIT {
        return Err(Error::Enomem);
    }
    let new_top = new_break.max(base).next_multiple_of(PAGE_SIZE);
    crate::usersegment::resize_backing(proc, index, new_top)
}

#[repr(C)]
#[derive(Default)]
#[cfg(target_arch = "x86_64")]
struct Ureg {
    ax: u64,
    bx: u64,
    cx: u64,
    dx: u64,
    si: u64,
    di: u64,
    bp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    selectors: [u16; 4],
    trap: u64,
    error: u64,
    pc: u64,
    cs: u64,
    flags: u64,
    sp: u64,
    ss: u64,
}

#[repr(C)]
#[derive(Default)]
#[cfg(target_arch = "x86")]
struct Ureg {
    di: u32,
    si: u32,
    bp: u32,
    nsp: u32,
    bx: u32,
    dx: u32,
    cx: u32,
    ax: u32,
    gs: u32,
    fs: u32,
    es: u32,
    ds: u32,
    trap: u32,
    error: u32,
    pc: u32,
    cs: u32,
    flags: u32,
    sp: u32,
    ss: u32,
}

#[repr(C)]
#[derive(Default)]
#[cfg(target_arch = "aarch64")]
struct Ureg {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    psr: u64,
    exception: u64,
}

#[repr(C)]
#[derive(Default)]
#[cfg(target_arch = "powerpc64")]
struct Ureg {
    cause: u64,
    msr: u64,
    pc: u64,
    unused: u64,
    lr: u64,
    pad: u32,
    cr: u32,
    xer: u64,
    ctr: u64,
    gpr: [u64; 32],
}

#[repr(C)]
#[derive(Default)]
#[cfg(target_arch = "sparc64")]
struct Ureg {
    groups: [[u32; 8]; 4],
    y: u32,
    trap: u32,
    pstate: u32,
    npc: u32,
    pc: u32,
    pad: u32,
}

#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 184);
#[cfg(target_arch = "x86")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 76);
#[cfg(target_arch = "aarch64")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 280);
#[cfg(target_arch = "powerpc64")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 320);
#[cfg(target_arch = "sparc64")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 152);

#[repr(C)]
#[cfg(target_arch = "riscv64")]
#[derive(Default)]
struct Ureg {
    pc: u64,
    gpr: [u64; 31],
    status: u64,
    ie: u64,
    cause: u64,
    tval: u64,
    curmode: u64,
}

#[cfg(target_arch = "riscv64")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 296);

#[repr(C)]
#[cfg(target_arch = "mips64")]
#[derive(Default)]
struct Ureg {
    status: u64,
    pc: u64,
    sp: u64,
    cause: u64,
    badvaddr: u64,
    tlbvirt: u64,
    hi: u64,
    lo: u64,
    link: u64,
    r30: u64,
    descending: [u64; 28],
}

#[cfg(target_arch = "mips64")]
const _: () = assert!(core::mem::size_of::<Ureg>() == 304);

pub(crate) fn note_frame(proc: &Proc, original: SavedUserFrame, handler: u64, note: Note)
    -> Result<(SavedUserFrame, NoteFrame)>
{
    #[cfg(target_arch = "mips64")]
    let saved = Ureg {
        status: original.status,
        pc: original.pc,
        sp: original.stack(),
        cause: original.cause,
        badvaddr: original.badvaddr,
        tlbvirt: original.tlbvirt,
        hi: original.hi,
        lo: original.lo,
        link: original.gpr[31],
        r30: original.gpr[30],
        descending: core::array::from_fn(|index| original.gpr[28 - index]),
    };
    let registers = original.stack().checked_sub(256 + core::mem::size_of::<Ureg>() as u64)
        .ok_or(Error::Efault)? & !(WORD as u64 - 1);
    let message = registers.checked_sub((note.msg.len() + WORD) as u64).ok_or(Error::Efault)?;
    let stack = message.checked_sub((3 * WORD) as u64).ok_or(Error::Efault)?;
    #[cfg(target_arch = "x86_64")]
    let saved = Ureg {
        ax: original.rax, bx: original.rbx, cx: original.rcx, dx: original.rdx,
        si: original.rsi, di: original.rdi, bp: original.rbp, r8: original.r8,
        r9: original.r9, r10: original.r10, r11: original.r11, r12: original.r12,
        r13: original.r13, r14: original.r14, r15: original.r15,
        selectors: [original.ss as u16, original.ss as u16, 0, 0],
        pc: original.rip, cs: original.cs, flags: original.rflags, sp: original.rsp, ss: original.ss,
        ..Ureg::default()
    };
    #[cfg(target_arch = "x86")]
    let saved = Ureg {
        ax: original.rax as u32, bx: original.rbx as u32, cx: original.rcx as u32,
        dx: original.rdx as u32, si: original.rsi as u32, di: original.rdi as u32,
        bp: original.rbp as u32, es: original.ss as u32, ds: original.ss as u32,
        pc: original.rip as u32, cs: original.cs as u32, flags: original.rflags as u32,
        sp: original.rsp as u32, ss: original.ss as u32,
        ..Ureg::default()
    };
    #[cfg(target_arch = "aarch64")]
    let saved = {
        if handler & 3 != 0 {
            return Err(Error::Efault);
        }
        Ureg {
            x: original.x, sp: original.sp, pc: original.pc, psr: original.pstate,
            exception: original.exception,
        }
    };
    #[cfg(target_arch = "powerpc64")]
    let saved = {
        if handler & 3 != 0 {
            return Err(Error::Efault);
        }
        Ureg {
            cause: original.cause(), msr: original.status, pc: original.pc,
            lr: original.link, cr: original.cr as u32, xer: original.xer,
            ctr: original.ctr, gpr: original.gpr, ..Ureg::default()
        }
    };
    #[cfg(target_arch = "sparc64")]
    let saved = {
        if handler & 3 != 0 {
            return Err(Error::Efault);
        }
        Ureg {
            groups: [original.globals, original.out, original.locals, original.ins]
                .map(|group| group.map(|value| value as u32)),
            y: original.y as u32,
            trap: original.trap as u32,
            pstate: (original.status >> 8) as u32 & 0xfff,
            npc: original.npc as u32,
            pc: original.pc as u32,
            pad: 0,
        }
    };
    #[cfg(target_arch = "riscv64")]
    let saved = {
        if handler & 1 != 0 {
            return Err(Error::Efault);
        }
        Ureg {
            pc: original.pc,
            gpr: original.x[1..].try_into().unwrap(),
            status: original.sstatus,
            ie: original.ie,
            cause: original.cause,
            tval: original.tval,
            curmode: 0,
        }
    };
    let previous = proc.note_frames.last().map_or(0, |frame| frame.registers);
    for (index, value) in [0, registers, message].into_iter().enumerate() {
        crate::syscall::put_note_bytes(proc, stack + (index * WORD) as u64, &(value as Word).to_ne_bytes())?;
    }
    crate::syscall::put_note_bytes(proc, message, &note.msg)?;
    crate::syscall::put_note_bytes(proc, registers - WORD as u64, &(previous as Word).to_ne_bytes())?;
    let bytes = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(saved).cast(), core::mem::size_of::<Ureg>()) };
    crate::syscall::put_note_bytes(proc, registers, bytes)?;
    let mut frame = original;
    frame.set_entry(handler);
    frame.set_stack(stack);
    #[cfg(target_arch = "x86_64")]
    { frame.rbp = registers; }
    #[cfg(target_arch = "aarch64")]
    {
        frame.x[0] = registers;
        frame.x[30] = 0;
    }
    #[cfg(target_arch = "powerpc64")]
    { frame.set_note_args(registers, message); }
    #[cfg(target_arch = "riscv64")]
    {
        frame.x[8] = registers;
        frame.x[1] = 0;
    }
    #[cfg(target_arch = "mips64")]
    {
        frame.gpr[1] = registers;
        frame.gpr[31] = 0;
    }
    #[cfg(target_arch = "sparc64")]
    {
        frame.globals[7] = registers;
        frame.out[7] = 0;
    }
    Ok((frame, NoteFrame { original, registers, message, stack, note }))
}

pub(crate) fn restore_note(proc: &Proc, saved: NoteFrame, resume_from_handler: bool) -> Result<SavedUserFrame> {
    let mut registers = Ureg::default();
    let bytes = unsafe { core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(registers).cast(), core::mem::size_of::<Ureg>()) };
    crate::syscall::get_user_bytes(proc, saved.registers, bytes)?;
    let mut frame = saved.original;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
    frame.rax = u64::from(registers.ax);
    frame.rbx = u64::from(registers.bx);
    frame.rcx = u64::from(registers.cx);
    frame.rdx = u64::from(registers.dx);
    frame.rsi = u64::from(registers.si);
    frame.rdi = u64::from(registers.di);
    frame.rbp = u64::from(registers.bp);
    #[cfg(target_arch = "x86_64")]
    {
        frame.r8 = registers.r8;
        frame.r9 = registers.r9;
        frame.r10 = registers.r10;
        frame.r11 = registers.r11;
        frame.r12 = registers.r12;
        frame.r13 = registers.r13;
        frame.r14 = registers.r14;
        frame.r15 = registers.r15;
    }
    frame.rip = u64::from(registers.pc);
    frame.rflags = (saved.original.rflags & !0xff) | (u64::from(registers.flags) & 0xff) | 2;
    frame.rsp = u64::from(registers.sp);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if registers.pc & 3 != 0 || (!resume_from_handler && registers.sp & 7 != 0) {
            return Err(Error::Efault);
        }
        frame.x = registers.x;
        frame.pc = registers.pc;
        frame.sp = registers.sp;
        const NZCV: u64 = 0xf << 28;
        frame.pstate = (saved.original.pstate & !NZCV) | (registers.psr & NZCV);
    }
    #[cfg(target_arch = "powerpc64")]
    {
        if registers.pc & 3 != 0 || (!resume_from_handler && registers.gpr[1] & 7 != 0) {
            return Err(Error::Efault);
        }
        frame.gpr = registers.gpr;
        frame.pc = registers.pc;
        frame.link = registers.lr;
        frame.cr = u64::from(registers.cr);
        frame.xer = registers.xer;
        frame.ctr = registers.ctr;
    }
    #[cfg(target_arch = "sparc64")]
    {
        if (registers.pc | registers.npc) & 3 != 0
            || (!resume_from_handler && registers.groups[0][1] & 3 != 0)
        {
            return Err(Error::Efault);
        }
        [frame.globals, frame.out, frame.locals, frame.ins] = registers.groups.map(|group| group.map(u64::from));
        frame.globals[0] = 0;
        frame.y = u64::from(registers.y);
        frame.pc = u64::from(registers.pc);
        frame.npc = u64::from(registers.npc);
    }
    #[cfg(target_arch = "riscv64")]
    {
        let stack = registers.gpr[1];
        if registers.pc & 1 != 0 || (!resume_from_handler && stack & 7 != 0) {
            return Err(Error::Efault);
        }
        frame.x[1..].copy_from_slice(&registers.gpr);
        frame.pc = registers.pc;
        frame.set_stack(stack);
    }
    #[cfg(target_arch = "mips64")]
    {
        if registers.pc & 3 != 0 || (!resume_from_handler && registers.sp & 7 != 0) {
            return Err(Error::Efault);
        }
        frame.pc = registers.pc;
        frame.set_stack(registers.sp);
        for (index, value) in registers.descending.into_iter().enumerate() {
            let reg = 28 - index;
            if !matches!(reg, 26 | 27) {
                frame.gpr[reg] = value;
            }
        }
        frame.gpr[30] = registers.r30;
        frame.gpr[31] = registers.link;
        frame.hi = registers.hi;
        frame.lo = registers.lo;
    }
    if resume_from_handler {
        frame.set_stack(saved.stack);
        #[cfg(target_arch = "x86_64")]
        { frame.rbp = saved.registers; }
        #[cfg(target_arch = "aarch64")]
        { frame.x[0] = saved.registers; }
        #[cfg(target_arch = "powerpc64")]
        { frame.gpr[3] = saved.registers; }
        #[cfg(target_arch = "riscv64")]
        { frame.x[8] = saved.registers; }
        #[cfg(target_arch = "mips64")]
        { frame.gpr[1] = saved.registers; }
        #[cfg(target_arch = "sparc64")]
        { frame.globals[7] = saved.registers; }
        crate::syscall::put_note_bytes(proc, saved.stack, &Word::default().to_ne_bytes())?;
        crate::syscall::put_note_bytes(proc, saved.stack + WORD as u64, &(saved.registers as Word).to_ne_bytes())?;
    }
    Ok(frame)
}
