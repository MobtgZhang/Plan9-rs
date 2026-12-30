//! Machine trap entry points.

use crate::arch::userframe::set_exec_frame;
use crate::proc::SavedUserFrame;
use crate::sched::scheduler;
use crate::trap::{ExceptionFrame, SyscallFrame};

#[no_mangle]
pub unsafe extern "C" fn mips_trap(saved: &mut SavedUserFrame) {
    use crate::proc::curproc;
    use plan9_arch::mips64::{mmu, timer};

    let cause = saved.cause as u32;
    let address = saved.badvaddr;
    let code = (cause >> 2) & 31;
    let user = saved.status & 0x18 == 0x10;
    if code == 0 && cause & saved.status as u32 & crate::arch::smp::IPI_PENDING != 0 {
        crate::arch::smp::handle_tlb_ipi();
        if cause & (1 << 15) == 0 {
            return;
        }
    }
    if user {
        crate::smp::enter_kernel();
    }
    let write = matches!(code, 1 | 3);
    if matches!(code, 1..=3) && (mmu::refill(address, write) || (user
        && curproc().is_some_and(|proc| crate::usersegment::hardware_fault(proc, address, write, false).is_ok())
        && mmu::refill(address, write)))
    {
        if user {
            crate::smp::leave_kernel();
        }
        return;
    }
    if !user {
        panic!("MIPS kernel trap: cause={cause:#x} pc={:#x} address={address:#x}", saved.pc);
    }
    if code == 0 && cause & (1 << 15) != 0 {
        timer::set_oneshot(1);
        crate::arch::userfp::capture();
        if plan9_arch::mips64::cpu::cpu_id() == 0 {
            scheduler().timer_tick();
        }
        crate::syscall::user_tick(*saved);
        crate::smp::leave_kernel();
        return;
    }
    crate::arch::userfp::capture();
    if code != 8 || cause >> 31 != 0 {
        let reason = match code {
            1 | 3 | 5 => "fault write",
            2 | 4 | 19 => "fault read",
            20 => "fault execute",
            9 => "breakpoint",
            _ => "illegal instruction",
        };
        let address = matches!(code, 1..=5 | 19 | 20).then_some(address);
        crate::syscall::user_fault(*saved, reason, address);
    }

    saved.pc += 4;
    let number = saved.gpr[2] as usize;
    let frame = SyscallFrame {
        exc: ExceptionFrame {
            error_code: 0, rip: saved.pc, cs: 0, rflags: saved.status, rsp: saved.stack(), ss: 0,
        },
        syscall_num: number as u64,
        arg0: saved.gpr[4], arg1: saved.gpr[5], arg2: saved.gpr[6],
        arg3: saved.gpr[7], arg4: saved.gpr[8], arg5: saved.gpr[9], ret: 0,
    };
    let proc = crate::proc::curproc_mut().expect("syscall without a process");
    proc.insyscall = true;
    proc.nsyscall += 1;
    proc.user_frame = Some(*saved);
    let native = proc.native_plan9;
    crate::syscall::user_syscall_entry(4);

    let (result, is_exec) = if native {
        let request = crate::plan9native::syscall(saved.gpr[1], saved.stack());
        let is_exec = request.as_ref().is_ok_and(|request| request.nr == crate::syscall::nr::EXEC);
        (crate::syscall::dispatch_frame(request), is_exec)
    } else {
        (crate::syscall::dispatch(number, &frame), number == crate::syscall::nr::EXEC)
    };
    let proc = crate::proc::curproc_mut().expect("syscall returned without a process");
    proc.insyscall = false;
    if is_exec && result >= 0 && proc.has_exec_context() {
        set_exec_frame(proc);
        crate::syscall::user_exec_return();
        crate::arch::userfp::resume(proc);
    }
    crate::syscall::user_return(result);
    saved.set_abi_ret(native, result as u64);
    crate::smp::leave_kernel();
}
