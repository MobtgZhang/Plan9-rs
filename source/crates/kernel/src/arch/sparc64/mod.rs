use core::arch::asm;
use plan9_arch::sparc64::{mmu, timer};

use crate::proc::{curproc, curproc_mut, SavedUserFrame};
use crate::trap::{ExceptionFrame, SyscallFrame};

const TICK: u64 = 0x4e;
const INSTRUCTION_MISS: u64 = 0x64;
const DATA_MISS: u64 = 0x68;
const DATA_PROTECTION: u64 = 0x6c;
const SYSCALL: u64 = 0x16d;
const NATIVE_SYSCALL: u64 = 0x100;
const WINDOW_WRITE: u64 = 0x200;
const WINDOW_READ: u64 = 0x201;

pub(crate) mod sabre;

pub(crate) struct AtaInterrupts {
    pstate: u64,
    pil: u64,
}

impl AtaInterrupts {
    pub(crate) fn enable(status_port: u16) -> Option<Self> {
        if !sabre::io_ack_registered(status_port) {
            return None;
        }
        let pstate: u64;
        let pil: u64;
        unsafe {
            asm!("rdpr %pstate, {pstate}", "rdpr %pil, {pil}",
                "wrpr %g0, 15, %pil", "or {pstate}, 2, {enabled}", "wrpr {enabled}, 0, %pstate",
                pstate = out(reg) pstate, pil = out(reg) pil, enabled = out(reg) _, options(nostack, preserves_flags));
        }
        Some(Self { pstate, pil })
    }
}

impl Drop for AtaInterrupts {
    fn drop(&mut self) {
        unsafe {
            asm!("wrpr {pstate}, 0, %pstate", "wrpr {pil}, 0, %pil",
                pstate = in(reg) self.pstate, pil = in(reg) self.pil, options(nostack, preserves_flags));
        }
    }
}

#[no_mangle]
extern "C" fn sparc_boot(info: u64, frequency: u64) -> ! {
    timer::configure(frequency);
    crate::entry::kstart(crate::entry::MB2_MAGIC, info)
}

#[no_mangle]
unsafe extern "C" fn sparc_start_user(root: u64) -> ! {
    let proc = curproc_mut().expect("missing user process");
    assert_eq!(root, proc.mmupdb.as_u64());
    crate::userfp::resume(proc)
}

#[no_mangle]
unsafe extern "C" fn sparc_trap(saved: &mut SavedUserFrame) -> ! {
    let native = curproc().is_some_and(|proc| proc.native_plan9);
    if native {
        saved.set_native_abi();
    }
    crate::userfp::capture();
    match saved.trap {
        TICK => {
            timer::reload();
            crate::timer::increment_ticks();
            crate::sched::scheduler().timer_tick();
            crate::syscall::user_tick(*saved);
            let proc = curproc_mut().expect("timer returned without a process");
            proc.user_frame = Some(*saved);
            crate::userfp::resume(proc)
        }
        SYSCALL if !native => syscall(saved, false),
        NATIVE_SYSCALL if native => syscall(saved, true),
        WINDOW_WRITE | WINDOW_READ => {
            let reason = if saved.trap == WINDOW_WRITE { "fault write" } else { "fault read" };
            crate::syscall::user_fault(*saved, reason, Some(saved.window_address));
        }
        INSTRUCTION_MISS | 0x08 | 0x0a => memory_fault(saved, saved.pc, false, true),
        DATA_MISS => {
            let tag: u64;
            asm!("ldxa [{register}] 0x58, {tag}", register = in(reg) 0x30u64,
                tag = out(reg) tag, options(nostack, preserves_flags));
            memory_fault(saved, tag & !0x1fff, false, false);
        }
        DATA_PROTECTION | 0x30 | 0x32 => {
            let status: u64;
            let address = mmu::cr2_read();
            asm!("ldxa [{register}] 0x58, {status}", "stxa %g0, [{register}] 0x58", "membar #Sync",
                register = in(reg) 0x18u64, status = out(reg) status, options(nostack, preserves_flags));
            memory_fault(saved, address, saved.trap == DATA_PROTECTION || status & 4 != 0, false);
        }
        _ => crate::syscall::user_fault(*saved, "illegal instruction", None),
    }
}

unsafe fn memory_fault(saved: &SavedUserFrame, address: u64, write: bool, execute: bool) -> ! {
    let proc = curproc_mut().expect("fault without a process");
    if crate::usersegment::fault(proc, address, write, execute).is_ok() {
        proc.user_frame = Some(*saved);
        crate::userfp::resume(proc)
    }
    let reason = if execute { "fault execute" } else if write { "fault write" } else { "fault read" };
    crate::syscall::user_fault(*saved, reason, Some(address));
}

unsafe fn syscall(saved: &mut SavedUserFrame, native: bool) -> ! {
    let number = saved.globals[1] as usize;
    saved.pc = saved.npc;
    saved.npc += 4;
    let frame = SyscallFrame {
        exc: ExceptionFrame { error_code: 0, rip: saved.pc, cs: 0, rflags: saved.status, rsp: saved.stack(), ss: 0 },
        syscall_num: number as u64,
        arg0: saved.out[0], arg1: saved.out[1], arg2: saved.out[2],
        arg3: saved.out[3], arg4: saved.out[4], arg5: saved.out[5], ret: 0,
    };
    let proc = curproc_mut().expect("syscall without a process");
    proc.insyscall = true;
    proc.nsyscall += 1;
    proc.user_frame = Some(*saved);
    crate::syscall::user_syscall_entry(4);
    let (result, is_exec) = if native {
        let request = crate::plan9native::syscall(saved.globals[7], saved.stack());
        let is_exec = request.as_ref().is_ok_and(|request| request.nr == crate::syscall::nr::EXEC);
        (crate::syscall::dispatch_frame(request), is_exec)
    } else {
        (crate::syscall::dispatch(number, &frame), number == crate::syscall::nr::EXEC)
    };
    let proc = curproc_mut().expect("syscall returned without a process");
    proc.insyscall = false;
    if is_exec && result >= 0 && proc.has_exec_context() {
        crate::trap::set_exec_frame(proc);
        crate::syscall::user_exec_return();
    } else {
        crate::syscall::user_return(result);
    }
    crate::userfp::resume(curproc_mut().expect("syscall lost its process"))
}

#[no_mangle]
extern "C" fn sparc_bad_trap(vector: u64, pc: u64, status: u64, tag: u64) -> ! {
    use core::fmt::Write;

    struct Serial;
    impl Write for Serial {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            crate::serial::put_bytes(text.as_bytes());
            Ok(())
        }
    }
    let _ = writeln!(Serial, "SPARC64 kernel exception {vector:#x} pc={pc:#x} tstate={status:#x} data={tag:#x}");
    loop { core::hint::spin_loop(); }
}
