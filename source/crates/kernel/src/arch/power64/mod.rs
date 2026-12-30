use plan9_arch::power64::{cpu, mmu, switch_to_user, timer, uart};

use crate::proc::{curproc, curproc_mut, SavedUserFrame};
use crate::trap::{ExceptionFrame, SyscallFrame};

pub(crate) mod pci;

const DATA: u64 = 0x300;
const DATA_SEGMENT: u64 = 0x380;
const INSTRUCTION: u64 = 0x400;
const INSTRUCTION_SEGMENT: u64 = 0x480;
const DECREMENTER: u64 = 0x900;
const SYSTEM_CALL: u64 = 0xc00;

#[no_mangle]
unsafe extern "C" fn power64_boot(info: u64, terminal: u64, frequency: u64) -> ! {
    unsafe extern "C" {
        static _power64_trap_top: u8;
        static power64_trap_entry: u8;
    }
    cpu::set_cpu_id(0);
    cpu::enable_fpu();
    cpu::write_spr::<272>(trap_stack_top(&raw const _power64_trap_top as usize) as u64);
    uart::configure(terminal);
    timer::configure(frequency);
    let target = &raw const power64_trap_entry as u64;
    for vector in [0x200, DATA, DATA_SEGMENT, INSTRUCTION, INSTRUCTION_SEGMENT, 0x500, 0x600,
        0x700, 0x800, DECREMENTER, SYSTEM_CALL, 0xd00, 0xf20, 0xf40]
    {
        let displacement = target - (vector + 8);
        assert!(displacement < 0x0200_0000 && displacement % 4 == 0);
        let instructions = [0x7c11_43a6, 0x3800_0000 | vector as u32, 0x4800_0000 | displacement as u32];
        for (index, instruction) in instructions.into_iter().enumerate() {
            (vector as *mut u32).add(index).write_volatile(instruction);
        }
        cpu::sync_text(vector, 12);
    }
    crate::entry::kstart(crate::entry::MB2_MAGIC, info)
}

pub(crate) fn trap_stack_top(end: usize) -> usize {
    // The trap entry stores VSX/FPU state above SPRG0 and grows the stack below it.
    end - crate::arch::userfp::SIZE
}

#[no_mangle]
unsafe extern "C" fn power64_start_user(root: u64) -> ! {
    let proc = curproc_mut().expect("missing user process");
    assert_eq!(root, proc.mmupdb.as_u64());
    crate::arch::userfp::resume(proc)
}

#[no_mangle]
unsafe extern "C" fn power64_trap(vector: u64, saved: &mut SavedUserFrame) -> ! {
    if saved.status & cpu::MSR_PR == 0 {
        if vector == DECREMENTER {
            timer::reload();
            resume_trap(saved);
        }
        panic!("POWER64 kernel exception {vector:#x}: pc={:#x}, msr={:#x}, dar={:#x}, dsisr={:#x}",
            saved.pc, saved.status, mmu::cr2_read(), cpu::read_spr::<18>());
    }
    crate::smp::enter_kernel();
    saved.status = switch_to_user::USER_MSR;
    if curproc().is_some_and(|proc| proc.native_plan9) {
        saved.set_cause(vector);
    }
    let data = matches!(vector, DATA | DATA_SEGMENT);
    let execute = matches!(vector, INSTRUCTION | INSTRUCTION_SEGMENT);
    // A segment miss leaves DSISR unchanged. Install the segment first;
    // a retried store to a read-only page raises a data storage interrupt.
    let write = vector == DATA && cpu::read_spr::<18>() & (1 << 25) != 0;
    let address = if data { mmu::cr2_read() } else { saved.pc };
    if data || execute {
        let segment_miss = matches!(vector, DATA_SEGMENT | INSTRUCTION_SEGMENT);
        if mmu::refill(address, write, execute, segment_miss)
            || (curproc().is_some_and(|proc| crate::usersegment::hardware_fault(proc, address, write, execute).is_ok())
                && mmu::refill(address, write, execute, segment_miss))
        {
            crate::smp::leave_kernel();
            resume_trap(saved);
        }
    }
    crate::arch::userfp::capture();
    match vector {
        DECREMENTER => {
            timer::reload();
            if cpu::cpu_id() == 0 {
                crate::sched::scheduler().timer_tick();
            }
            crate::syscall::user_tick(*saved);
            crate::smp::leave_kernel();
            resume_trap(saved);
        }
        SYSTEM_CALL => syscall(saved),
        _ => {
            let reason = if execute { "fault execute" } else if write { "fault write" }
                else if data { "fault read" } else if vector == 0xd00 { "breakpoint" }
                else { "illegal instruction" };
            crate::syscall::user_fault(*saved, reason, (data || execute).then_some(address));
        }
    }
}

unsafe fn resume_trap(saved: &SavedUserFrame) -> ! {
    unsafe extern "C" {
        fn power64_return(frame: *const SavedUserFrame, fp: *const plan9_arch::power64::context::FpuState) -> !;
    }
    power64_return(saved, switch_to_user::trapped_fp())
}

unsafe fn syscall(saved: &SavedUserFrame) -> ! {
    let number = saved.gpr[0] as usize;
    let frame = SyscallFrame {
        exc: ExceptionFrame {
            error_code: 0, rip: saved.pc, cs: 0, rflags: saved.status, rsp: saved.stack(), ss: 0,
        },
        syscall_num: number as u64,
        arg0: saved.gpr[3], arg1: saved.gpr[4], arg2: saved.gpr[5],
        arg3: saved.gpr[6], arg4: saved.gpr[7], arg5: saved.gpr[8], ret: 0,
    };
    let proc = curproc_mut().expect("syscall without a process");
    proc.insyscall = true;
    proc.nsyscall += 1;
    proc.user_frame = Some(*saved);
    crate::syscall::user_syscall_entry(4);

    let (result, is_exec) = if curproc().is_some_and(|proc| proc.native_plan9) {
        let request = crate::plan9native::syscall(saved.gpr[3], saved.stack());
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
    crate::arch::userfp::resume(curproc_mut().expect("syscall lost its process"))
}
