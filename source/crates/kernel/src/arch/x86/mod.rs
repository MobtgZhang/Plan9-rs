use core::ptr::addr_of_mut;

use plan9_arch::i386::{interrupts, mmu, paging, regs::{Frame, UserFrame}, switch_to_user, timer};
use plan9_common::types::PhysAddr;

use crate::proc::{curproc_mut, SavedUserFrame};
use crate::syscall::{self, SyscallFrame};

static mut BOOT_DIRECTORY: paging::PageTable = paging::PageTable::new();

extern "C" {
    static _bootstack_top: u8;
}

pub(crate) unsafe fn init() {
    plan9_common::sync::set_cpu_id_provider(plan9_arch::i386::cpu::cpu_id);
    crate::arch::userfp::init_boot();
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

/// Copy firmware data before AP startup, while the BSP still uses the boot root.
pub(super) unsafe fn copy_boot_physical(mut address: u64, mut output: &mut [u8]) -> Option<()> {
    let directory = addr_of_mut!(BOOT_DIRECTORY);
    if mmu::cr3_read().as_u64() != directory as u64
        || address.checked_add(output.len() as u64)? > 1u64 << 32
    {
        return None;
    }
    let page_size = paging::LARGE_PAGE_SIZE;
    while !output.is_empty() {
        let offset = address as usize & (page_size - 1);
        let count = output.len().min(page_size - offset);
        let slot = (address >> paging::LARGE_PAGE_SHIFT) as usize;
        let previous = (*directory).entry(slot);
        if !previous.is_present() {
            let base = address - offset as u64;
            let flags = paging::PteFlags::KERNEL_RO | paging::PteFlags::PS;
            (*directory).set_entry(slot, paging::PageTableEntry::new(PhysAddr::new(base), flags));
            mmu::flush_tlb();
        }
        core::ptr::copy_nonoverlapping(address as *const u8, output.as_mut_ptr(), count);
        if !previous.is_present() {
            (*directory).set_entry(slot, previous);
            mmu::flush_tlb();
        }
        address += count as u64;
        output = &mut output[count..];
    }
    Some(())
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

pub(crate) unsafe fn resume(saved: &SavedUserFrame, root: u64) -> ! {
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
    mmu::cr3_write(PhysAddr::new(root));
    crate::smp::leave_kernel();
    switch_to_user::kernel_resume_user((&raw const frame) as u64, root)
}

extern "C" fn trap(frame: &mut Frame) {
    let vector = frame.vector as u8;
    if vector == interrupts::TLB_VECTOR {
        crate::arch::smp::acknowledge_tlb();
        return;
    }
    if vector == interrupts::APIC_SPURIOUS_VECTOR {
        return;
    }
    if frame.vector == u32::from(interrupts::PIC_BASE) + 1 {
        let scheduling = crate::arch::smp::scheduling();
        if scheduling {
            crate::smp::enter_kernel();
        }
        crate::arch::trap::keyboard_interrupt();
        if scheduling {
            crate::smp::leave_kernel();
        }
        return;
    }
    let pit = vector == interrupts::PIC_BASE;
    let local_timer = vector == interrupts::APIC_TIMER_VECTOR;
    if pit {
        timer::interrupt();
        crate::timer::increment_ticks();
    } else if local_timer {
        crate::arch::smp::acknowledge_lapic();
    }
    if !frame.from_user() {
        if !pit && !local_timer {
            panic!("IA32 kernel trap {} at {:#x}, error {:#x}, cr2 {:#x}", frame.vector, frame.eip, frame.error, mmu::cr2_read());
        }
        return;
    }

    let fault_address = (vector == 14).then(mmu::cr2_read);
    crate::smp::enter_kernel();
    let user_frame = unsafe { &*(frame as *const Frame).cast::<UserFrame>() };
    let saved = saved_user_frame(user_frame);
    unsafe { crate::arch::userfp::capture() };
    if pit || local_timer {
        if pit {
            crate::sched::scheduler().timer_tick();
        }
        syscall::user_tick(saved);
        crate::smp::leave_kernel();
        return;
    }
    if frame.vector != u32::from(interrupts::SYSCALL_VECTOR) {
        if let Some(address) = fault_address.filter(|_| frame.error & 8 == 0) {
            if let Some(proc) = crate::proc::curproc_mut() {
                if crate::usersegment::hardware_fault(proc, address, frame.error & 2 != 0, false).is_ok() {
                    proc.user_frame = Some(saved);
                    syscall::resume_user(proc);
                }
            }
        }
        let (reason, address) = match frame.vector {
            0 => ("divide error", None),
            3 => ("breakpoint", None),
            14 if frame.error & 2 != 0 => ("fault write", fault_address),
            14 => ("fault read", fault_address),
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
    crate::smp::leave_kernel();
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
