mod macio;

pub(crate) use macio::{ata_channels, reboot};

use plan9_arch::power32::{context::FpuState, cpu, mmu, switch_to_user, timer, uart};

use crate::proc::{curproc, curproc_mut, SavedUserFrame};
use crate::syscall::{Error, SyscallFrame};

const DATA: u32 = 0x300;
const INSTRUCTION: u32 = 0x400;
const DECREMENTER: u32 = 0x900;
const SYSTEM_CALL: u32 = 0xc00;

unsafe extern "C" {
    static _power32_trap_top: u8;
    static power32_trap_entry: u8;
    fn power32_return(frame: *const SavedUserFrame, fp: *const FpuState) -> !;
}

#[no_mangle]
unsafe extern "C" fn power32_boot(
    info: u32, console: u32, frequency: u32, ata0: u32, ata1: u32, pmu: u32,
) -> ! {
    cpu::write_spr::<272>(&raw const _power32_trap_top as u32);
    uart::configure(console);
    timer::configure(frequency);
    macio::configure([ata0, ata1], pmu);
    let target = &raw const power32_trap_entry as u32;
    for vector in [
        0x200,
        DATA,
        INSTRUCTION,
        0x500,
        0x600,
        0x700,
        0x800,
        DECREMENTER,
        SYSTEM_CALL,
        0xd00,
        0xe00,
        0xf00,
        0xf20,
        0xf40,
        0x1300,
        0x1400,
        0x1600,
        0x1700,
    ] {
        let displacement = target - (vector + 8);
        assert!(displacement < 0x0200_0000 && displacement % 4 == 0);
        // Save r0 to SPRG1, load the vector number, and branch to the trap entry.
        let instructions = [
            0x7c11_43a6,
            0x3800_0000 | vector,
            0x4800_0000 | displacement,
        ];
        for (index, instruction) in instructions.into_iter().enumerate() {
            (vector as *mut u32).add(index).write_volatile(instruction);
        }
        cpu::sync_text(u64::from(vector), 12);
    }
    crate::entry::kstart(crate::entry::MB2_MAGIC, u64::from(info))
}

#[no_mangle]
unsafe extern "C" fn power32_start_user(root: u64) -> ! {
    let proc = curproc_mut().expect("missing user process");
    assert_eq!(root, proc.mmupdb.as_u64());
    crate::userfp::resume(proc)
}

#[no_mangle]
unsafe extern "C" fn power32_trap(
    vector: u32,
    saved: &mut SavedUserFrame,
    fp: *const FpuState,
) -> ! {
    if saved.status & u64::from(cpu::MSR_PR) == 0 {
        if vector == DECREMENTER {
            timer::reload();
            power32_return(saved, fp);
        }
        panic!(
            "PPC32 kernel exception {vector:#x}: pc={:#x}, msr={:#x}, dar={:#x}, dsisr={:#x}",
            saved.pc,
            saved.status,
            mmu::cr2_read(),
            cpu::read_spr::<18>()
        );
    }

    saved.status = switch_to_user::USER_MSR;
    let data = vector == DATA;
    let execute = vector == INSTRUCTION;
    let write = data && cpu::read_spr::<18>() & (1 << 25) != 0;
    let address = if data { mmu::cr2_read() } else { saved.pc };
    if (data || execute)
        && (mmu::refill(address, write, execute)
            || (curproc().is_some_and(|proc| {
                crate::usersegment::fault(proc, address, write, execute).is_ok()
            }) && mmu::refill(address, write, execute)))
    {
        power32_return(saved, fp);
    }

    crate::userfp::capture();
    match vector {
        DECREMENTER => {
            timer::reload();
            crate::sched::scheduler().timer_tick();
            crate::syscall::user_tick(*saved);
            power32_return(saved, fp);
        }
        SYSTEM_CALL => syscall(saved),
        _ => {
            let reason = if execute {
                "fault execute"
            } else if write {
                "fault write"
            } else if data {
                "fault read"
            } else if vector == 0xd00 {
                "breakpoint"
            } else {
                "illegal instruction"
            };
            crate::syscall::user_fault(*saved, reason, (data || execute).then_some(address));
        }
    }
}

unsafe fn syscall(saved: &SavedUserFrame) -> ! {
    let number = saved.gpr[0] as usize;
    let proc = curproc_mut().expect("syscall without a process");
    proc.insyscall = true;
    proc.nsyscall += 1;
    proc.user_frame = Some(*saved);
    crate::syscall::user_syscall_entry(4);

    let mut arguments = [0; 48];
    let address = saved.gpr[3];
    let request = if address % 8 != 0 {
        Err(Error::Efault)
    } else {
        let proc = curproc().expect("syscall without a process");
        crate::syscall::get_user_bytes(proc, address, &mut arguments).map(|()| {
            let mut decoded = [0; 6];
            for (argument, bytes) in decoded.iter_mut().zip(arguments.chunks_exact(8)) {
                *argument = u64::from_be_bytes(bytes.try_into().unwrap());
            }
            SyscallFrame::new(number, decoded)
        })
    };
    let result = crate::syscall::dispatch_frame(request);
    let proc = curproc_mut().expect("syscall returned without a process");
    proc.insyscall = false;
    if number == crate::syscall::nr::EXEC && result >= 0 && proc.has_exec_context() {
        crate::trap::set_exec_frame(proc);
        crate::syscall::user_exec_return();
    } else {
        crate::syscall::user_return(result);
    }
    crate::userfp::resume(curproc_mut().expect("syscall lost its process"))
}
