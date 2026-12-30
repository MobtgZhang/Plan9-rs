//! Machine trap entry points.

use crate::arch::userframe::set_exec_frame;
use crate::proc::{curproc, Proc, SavedUserFrame};
use crate::sched::scheduler;
use crate::trap::{ExceptionFrame, SyscallFrame};

// ============================================================================
// LoongArch64 user trap handler
// ============================================================================

#[no_mangle]
pub extern "C" fn loongarch64_kernel_fault() -> ! {
    use plan9_arch::loongarch64::cpu::{csr, csr_read};

    let estat = csr_read::<{ csr::ESTAT }>();
    panic!(
        "LoongArch kernel fault: ecode={} ESTAT={estat:#x} ERA={:#x} BADV={:#x}",
        (estat >> 16) & 0x3f,
        csr_read::<{ csr::ERA }>(),
        csr_read::<{ csr::BADV }>(),
    );
}

/// LoongArch64 user trap entry, called from boot.S's `_user_trap`
/// with $a0 = the trap frame pointer.
///
/// Trap frame layout (u64 slots — see boot.S): `[i]` = $r(i+1) for
/// i = 0..30 (so a0..a5 = $r4..$r9 are slots 3..8, a7 = $r11 is slot 10
/// and the user sp = $r3 is slot 2), ERA in slot 31 and the trapped
/// PRMD in slot 32.
#[no_mangle]
pub unsafe extern "C" fn loongarch64_user_trap_handler(fp: *mut u64) -> u64 {
    use plan9_arch::loongarch64::cpu::{csr, csr_read};

    let estat = csr_read::<{ csr::ESTAT }>();
    // The sender holds the kernel lock until all targets acknowledge.
    if (estat >> 16) & 0x3f == 0 && crate::arch::smp::handle_ipi(estat) && estat & (1 << 11) == 0 {
        return fp as u64;
    }
    crate::smp::enter_kernel();
    let result = loongarch64_user_trap(fp, estat);
    crate::smp::leave_kernel();
    result
}

unsafe fn loongarch64_user_trap(fp: *mut u64, estat: u64) -> u64 {
    use plan9_arch::loongarch64::cpu::{csr, csr_read};

    crate::arch::userfp::capture();
    let code = (estat >> 16) & 0x3F;

    let mut registers = [0; 31];
    core::ptr::copy_nonoverlapping(fp, registers.as_mut_ptr(), registers.len());
    let mut saved = SavedUserFrame {
        x: registers,
        pc: *fp.add(31),
        prmd: *fp.add(32),
        sp: *fp.add(2),
    };
    if code == 0 && estat & (1 << 11) != 0 {
        plan9_arch::loongarch64::timer::clear_interrupt();
        plan9_arch::loongarch64::timer::set_oneshot(1);
        if crate::smp::current_cpu() == 0 {
            scheduler().timer_tick();
        }
        crate::syscall::user_tick(saved);
        return fp as u64;
    }
    if code != 11 {
        let badv = csr_read::<{ csr::BADV }>();
        if matches!(code, 1..=4) && curproc().is_some_and(|proc|
            crate::usersegment::hardware_fault(proc, badv, matches!(code, 2 | 4), code == 3).is_ok())
        {
            return fp as u64;
        }
        let (reason, address) = match code {
            1 | 5 => ("fault read", Some(badv)),
            2 | 4 => ("fault write", Some(badv)),
            3 | 6 => ("fault execute", Some(badv)),
            7 => ("protection fault", Some(badv)),
            8 | 9 => ("address or alignment fault", Some(badv)),
            12 => ("breakpoint", None),
            _ => ("illegal instruction", None),
        };
        crate::syscall::user_fault(saved, reason, address);
    }

    // ---- syscall: the Plan 9 syscall gate (number in a7, args a0..a5) ----
    let num = *fp.add(10) as usize;
    let a0 = *fp.add(3);
    let a1 = *fp.add(4);
    let a2 = *fp.add(5);
    let a3 = *fp.add(6);
    let a4 = *fp.add(7);
    let a5 = *fp.add(8);

    // The `syscall` instruction leaves ERA pointing at the gate itself;
    // advance the saved PC so the ertn resumes *after* it.  The exec
    // path overrides the pc anyway, so this is unconditionally safe.
    saved.pc = saved.pc.wrapping_add(4);
    *fp.add(31) = saved.pc;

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
            rflags: saved.prmd,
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
    let result = crate::syscall::dispatch(num, &frame);

    if num == crate::syscall::nr::EXEC {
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
    *fp.add(3) = result as u64;
    fp as u64
}
