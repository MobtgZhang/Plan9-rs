use core::ptr::addr_of_mut;

use plan9_arch::i386::{interrupts, mmu, paging, regs::{Frame, UserFrame}, switch_to_user, timer};
use plan9_common::types::PhysAddr;

use crate::proc::{curproc_mut, SavedUserFrame};
use crate::syscall::{self, SyscallFrame};

static mut BOOT_DIRECTORY: paging::PageTable = paging::PageTable::new();

extern "C" {
    static _bootstack_top: u8;
}

pub(super) unsafe fn init() {
    crate::userfp::init_boot();
    interrupts::install((&raw const _bootstack_top) as u32, trap);
    let directory = addr_of_mut!(BOOT_DIRECTORY);
    for slot in 0..paging::PT_ENTRIES {
        let base = (slot as u64) << 22;
        if (crate::USER_BASE..0x8000_0000).contains(&base) {
            continue;
        }
        let flags = paging::PteFlags::KERNEL_RW | paging::PteFlags::PS;
        (*directory).set_entry(slot, paging::PageTableEntry::new(PhysAddr::new(base), flags));
    }
    mmu::enable_large_pages(directory);
}

fn saved_user_frame(frame: &UserFrame) -> SavedUserFrame {
    let registers = &frame.common;
    SavedUserFrame {
        rbp: u64::from(registers.ebp),
        rdi: u64::from(registers.edi),
        rsi: u64::from(registers.esi),
        rdx: u64::from(registers.edx),
        rcx: u64::from(registers.ecx),
        rbx: u64::from(registers.ebx),
        rax: u64::from(registers.eax),
        rip: u64::from(registers.eip),
        cs: u64::from(registers.cs),
        rflags: u64::from(registers.eflags),
        rsp: u64::from(frame.esp),
        ss: u64::from(frame.ss),
        ..SavedUserFrame::default()
    }
}

pub(super) unsafe fn resume(saved: &SavedUserFrame, root: u64) -> ! {
    let frame = UserFrame {
        common: Frame {
            es: u32::from(switch_to_user::USER_DS),
            ds: u32::from(switch_to_user::USER_DS),
            edi: saved.rdi as u32,
            esi: saved.rsi as u32,
            ebp: saved.rbp as u32,
            ebx: saved.rbx as u32,
            edx: saved.rdx as u32,
            ecx: saved.rcx as u32,
            eax: saved.rax as u32,
            eip: saved.rip as u32,
            cs: u32::from(switch_to_user::USER_CS),
            eflags: (saved.rflags as u32 & 0x40dd5) | 0x202,
            ..Frame::default()
        },
        esp: saved.rsp as u32,
        ss: u32::from(switch_to_user::USER_DS),
    };
    switch_to_user::kernel_resume_user((&raw const frame) as u64, root)
}

extern "C" fn trap(frame: &mut Frame) {
    if frame.vector == u32::from(interrupts::PIC_BASE) + 1 {
        crate::trap::keyboard_interrupt();
        return;
    }
    let is_timer = frame.vector == u32::from(interrupts::PIC_BASE);
    if is_timer {
        timer::interrupt();
        crate::timer::increment_ticks();
        crate::sched::scheduler().timer_tick();
    }
    if !frame.from_user() {
        if !is_timer {
            panic!("IA32 kernel trap {} at {:#x}, error {:#x}, cr2 {:#x}", frame.vector, frame.eip, frame.error, mmu::cr2_read());
        }
        return;
    }

    let user_frame = unsafe { &*(frame as *const Frame).cast::<UserFrame>() };
    let saved = saved_user_frame(user_frame);
    unsafe { crate::userfp::capture() };
    if is_timer {
        syscall::user_tick(saved);
        return;
    }
    if frame.vector != u32::from(interrupts::SYSCALL_VECTOR) {
        if frame.vector == 14 && frame.error & 9 == 0 {
            if let Some(proc) = crate::proc::curproc_mut() {
                if crate::plan9native::segment::fault(proc, mmu::cr2_read(), frame.error & 2 != 0, false).is_ok() {
                    proc.user_frame = Some(saved);
                    syscall::resume_user(proc);
                }
            }
        }
        let (reason, address) = match frame.vector {
            0 => ("divide error", None),
            3 => ("breakpoint", None),
            14 if frame.error & 2 != 0 => ("fault write", Some(mmu::cr2_read())),
            14 => ("fault read", Some(mmu::cr2_read())),
            _ => ("illegal instruction", None),
        };
        syscall::user_fault(saved, reason, address);
    }

    let native = curproc_mut().is_some_and(|proc| proc.native_plan9);
    let result = run_syscall(saved, native);
    frame.eax = result as u32;
    if !native {
        frame.edx = ((result as u64) >> 32) as u32;
    }
}

fn elf_syscall(proc: &crate::proc::Proc, saved: SavedUserFrame) -> syscall::Result<SyscallFrame> {
    let mut bytes = [0; 6 * size_of::<u64>()];
    syscall::get_user_bytes(proc, saved.rdx, &mut bytes)?;
    let args = core::array::from_fn(|slot| {
        let offset = slot * size_of::<u64>();
        u64::from_le_bytes(bytes[offset..offset + size_of::<u64>()].try_into().unwrap())
    });
    Ok(SyscallFrame::new(saved.rax as usize, args))
}

fn run_syscall(saved: SavedUserFrame, native: bool) -> i64 {
    let proc = curproc_mut().expect("IA32 syscall without a process");
    proc.insyscall = true;
    proc.nsyscall += 1;
    proc.user_frame = Some(saved);
    syscall::user_syscall_entry(2);
    let frame = if native { crate::plan9native::syscall(saved.rax, saved.rsp) } else { elf_syscall(proc, saved) };
    let exec = frame.as_ref().is_ok_and(|frame| frame.nr == syscall::nr::EXEC);
    let result = syscall::dispatch_frame(frame);
    let proc = curproc_mut().expect("IA32 syscall returned without a process");
    proc.insyscall = false;
    if exec && result >= 0 && proc.has_exec_context() {
        crate::trap::set_exec_frame(proc);
        syscall::user_exec_return();
        syscall::resume_user(proc);
    }
    syscall::user_return(result);
    result
}
