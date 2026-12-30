//! Machine trap entry points.

use crate::arch::userframe::set_exec_frame;
use crate::proc::{curproc, Proc, SavedUserFrame};
use crate::sched::scheduler;
use crate::trap::{ExceptionFrame, SyscallFrame};

// ===========================================================================
// RISC-V user trap (stvec target; entered from boot.S `_user_trap` with the
// frame pointer in a0, and returned through the same frame).
//
// Frame layout (u64 slots, mirrors the aarch64 trap frame):
//   [0..32]  x0..x31  (a0..a5 = [10..15]; syscall number in a7 = [17];
//                      x2 = [2] holds the user sp)
//   [32]     sepc
//   [33]     sstatus  (SPP=0 on a user trap; SIE=0 in the handler)
//
// S-mode interrupts stay disabled while running kernel code. The
// supervisor timer can still interrupt U-mode.
// ===========================================================================
#[inline]
fn read_scause() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("csrr {}, scause", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
fn read_stval() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("csrr {}, stval", out(reg) v, options(nomem, nostack)) };
    v
}

/// Trap from U-mode, including system calls and synchronous faults.
///
/// # Safety
/// `fp` must point at the live 34-slot trap frame built by boot.S.
#[no_mangle]
pub unsafe extern "C" fn riscv64_user_trap_handler(fp: *mut u64) -> u64 {
    let scause = read_scause();
    if *fp.add(33) & (1 << 8) != 0 {
        panic!("RISC-V kernel trap: scause={scause:#x} sepc={:#x} stval={:#x}", *fp.add(32), read_stval());
    }
    crate::smp::enter_kernel();
    let result = riscv64_user_trap(fp, scause);
    crate::smp::leave_kernel();
    result
}

unsafe fn riscv64_user_trap(fp: *mut u64, scause: u64) -> u64 {
    let code = scause & !(1u64 << 63);
    let interrupt = scause & (1u64 << 63) != 0;
    crate::arch::userfp::capture();

    let mut registers = [0; 32];
    core::ptr::copy_nonoverlapping(fp.add(1), registers.as_mut_ptr().add(1), registers.len() - 1);
    let ie: u64;
    core::arch::asm!("csrr {ie}, sie", ie = out(reg) ie, options(nomem, nostack));
    let mut saved = SavedUserFrame {
        x: registers,
        pc: *fp.add(32),
        sstatus: *fp.add(33),
        sp: *fp.add(2),
        ie,
        cause: scause,
        tval: read_stval(),
    };
    if interrupt && code == 5 {
        plan9_arch::riscv64::timer::set_oneshot(1);
        if crate::smp::current_cpu() == 0 {
            scheduler().timer_tick();
        }
        crate::syscall::user_tick(saved);
        return fp as u64;
    }
    if interrupt {
        panic!("RISC-V trap: scause={scause:#x} sepc={:#x} stval={:#x}", saved.pc, read_stval());
    }
    if code != 8 {
        if matches!(code, 12 | 13 | 15) && curproc().is_some_and(|proc|
            crate::usersegment::hardware_fault(proc, read_stval(), code == 15, code == 12).is_ok())
        {
            return fp as u64;
        }
        let (reason, address) = match code {
            0 | 4 | 6 => ("alignment fault", Some(read_stval())),
            1 | 12 => ("fault execute", Some(read_stval())),
            3 => ("breakpoint", None),
            5 | 13 => ("fault read", Some(read_stval())),
            7 | 15 => ("fault write", Some(read_stval())),
            _ => ("illegal instruction", None),
        };
        crate::syscall::user_fault(saved, reason, address);
    }

    let native = curproc().is_some_and(|proc| proc.native_plan9);
    let num = *fp.add(17) as usize;
    let a0 = *fp.add(10);
    let a1 = *fp.add(11);
    let a2 = *fp.add(12);
    let a3 = *fp.add(13);
    let a4 = *fp.add(14);
    let a5 = *fp.add(15);

    // Unlike AArch64's SVC (whose hardware return address is already the
    // following instruction), RISC-V's `ecall` leaves sepc pointing at the
    // ecall itself.  Advance the saved pc so the eret resumes *after* the
    // gate; otherwise every syscall would re-execute its own ecall with
    // x10 holding the previous return value.  The exec path overrides the
    // pc anyway, so this is unconditionally safe on the ecall path.
    saved.pc = saved.pc.wrapping_add(4);
    *fp.add(32) = saved.pc;

    // Process context, mirroring the x86_64 syscall path.
    if let Some(proc) = curproc() {
        let p = &mut *(core::ptr::addr_of!(*proc) as *mut Proc);
        p.insyscall = true;
        p.nsyscall += 1;
        p.user_frame = Some(saved);
    }

    let frame = SyscallFrame {
        exc: ExceptionFrame {
            error_code: 0,
            rip: saved.pc,
            cs: 0,
            rflags: saved.sstatus,
            rsp: saved.sp,
            ss: 0,
        },
        syscall_num: num as u64,
        arg0: a0,
        arg1: a1,
        arg2: a2,
        arg3: a3,
        arg4: a4,
        arg5: a5,
        ret: 0,
    };

    crate::syscall::user_syscall_entry(4);
    let (result, is_exec) = if native {
        let request = crate::plan9native::syscall(saved.x[8], saved.sp);
        let is_exec = request.as_ref().is_ok_and(|request| request.nr == crate::syscall::nr::EXEC);
        (crate::syscall::dispatch_frame(request), is_exec)
    } else {
        (crate::syscall::dispatch(num, &frame), num == crate::syscall::nr::EXEC)
    };

    if is_exec {
        if let Some(proc) = curproc() {
            let p = &mut *(core::ptr::addr_of!(*proc) as *mut Proc);
            if p.has_exec_context() && result >= 0 {
                set_exec_frame(p);
                p.insyscall = false;
                crate::syscall::user_exec_return();

                crate::arch::userfp::resume(p);
            }
        }
    }

    if let Some(proc) = curproc() {
        let p = &mut *(core::ptr::addr_of!(*proc) as *mut Proc);
        p.insyscall = false;
    }

    crate::syscall::user_return(result);
    *fp.add(if native { 8 } else { 10 }) = result as u64;
    fp as u64
}
