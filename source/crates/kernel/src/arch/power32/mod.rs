pub(crate) mod atomic;
mod epapr;
mod macio;
pub(crate) mod pci;
pub(crate) mod smp;

pub(crate) use macio::{ata_channels, reboot};

use plan9_arch::power32::{booke, context::FpuState, cpu, mmu, switch_to_user, timer, uart};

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
        // Save r0 and CTR in SPRG1 and SPRG3. The kernel lies beyond the
        // range of a direct branch from the low exception vectors.
        let instructions = [
            0x7c11_43a6,                    // mtspr 273,r0
            0x7c09_02a6,                    // mfctr r0
            0x7c13_43a6,                    // mtspr 275,r0
            0x3c00_0000 | (target >> 16),   // lis r0,target@h
            0x6000_0000 | (target & 0xffff), // ori r0,r0,target@l
            0x7c09_03a6,                    // mtctr r0
            0x3800_0000 | vector,           // li r0,vector
            0x4e80_0420,                    // bctr
        ];
        for (index, instruction) in instructions.into_iter().enumerate() {
            (vector as *mut u32).add(index).write_volatile(instruction);
        }
        cpu::sync_text(u64::from(vector), core::mem::size_of_val(&instructions));
    }
    crate::entry::kstart(crate::entry::MB2_MAGIC, u64::from(info))
}

#[no_mangle]
unsafe extern "C" fn power32_start_user(root: u64) -> ! {
    let proc = curproc_mut().expect("missing user process");
    assert_eq!(root, proc.mmupdb.as_u64());
    crate::arch::userfp::resume(proc)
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
            if booke::active() { cpu::read_spr::<62>() } else { cpu::read_spr::<18>() }
        );
    }

    saved.status = switch_to_user::USER_MSR;
    crate::smp::enter_kernel();
    let miss = booke::active() && matches!(vector, epapr::DATA_MISS | epapr::INSTRUCTION_MISS);
    let data = vector == DATA || (miss && vector == epapr::DATA_MISS);
    let execute = vector == INSTRUCTION || (miss && vector == epapr::INSTRUCTION_MISS);
    let write = data && if booke::active() {
        cpu::read_spr::<62>() & (1 << 23) != 0
    } else {
        cpu::read_spr::<18>() & (1 << 25) != 0
    };
    let address = if data { mmu::cr2_read() } else { saved.pc };
    if (data || execute)
        && ((!booke::active() || miss) && mmu::refill(address, write, execute)
            || (curproc().is_some_and(|proc| {
                crate::usersegment::hardware_fault(proc, address, write, execute).is_ok()
            }) && (booke::active() || mmu::refill(address, write, execute))))
    {
        crate::smp::leave_kernel();
        power32_return(saved, fp);
    }

    fp.copy_to_nonoverlapping(&mut curproc_mut().expect("trap without a process").user_fp, 1);
    match vector {
        DECREMENTER => {
            timer::reload();
            if !booke::active() || smp::current_cpu() == 0 {
                crate::sched::scheduler().timer_tick();
            }
            crate::syscall::user_tick(*saved);
            crate::smp::leave_kernel();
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
    crate::arch::userfp::resume(curproc_mut().expect("syscall lost its process"))
}
