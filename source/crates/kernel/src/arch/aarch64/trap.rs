//! Machine trap entry points.

use crate::arch::userframe::set_exec_frame;
use crate::proc::{curproc, Proc, SavedUserFrame};
use crate::trap::{ExceptionFrame, SyscallFrame};

/// ============================================================================
// AArch64 trap entry (called from arch/aarch64/boot.S vector table)
// ============================================================================

/// EL0 synchronous exception dispatcher.
///
/// SVC from EL0 (EC=0x15) vectors to the sync slot; everything else is a
/// genuine fault.  `fp` points at the trap frame saved by the
/// vector stub: x0..x30 at [8*i], PC at [248], PSTATE at [256], user SP
/// at [264].
///
/// Returns the frame pointer for the stub's restore-and-ERET. Faults
/// dispatch a note through the process's saved frame or exit the process.
///
/// # Safety
/// `fp` must point at a live trap frame on the kernel stack.
#[no_mangle]
pub unsafe extern "C" fn aarch64_el0_sync_handler(fp: *mut u64) -> u64 {
    crate::smp::enter_kernel();
    crate::arch::smp::account_clock();
    let result = aarch64_el0_sync(fp);
    crate::smp::leave_kernel();
    result
}

unsafe fn aarch64_el0_sync(fp: *mut u64) -> u64 {
    let saved = fp.cast::<SavedUserFrame>().read();
    let esr = saved.exception;
    let ec = (esr >> 26) & 0x3F;
    if ec == 0x15 {
        // SVC — the Plan 9 syscall gate.
        return aarch64_svc_handler(fp, saved);
    }
    if matches!(ec, 0x20 | 0x24) && matches!(esr & 0x3f, 4..=7 | 13..=15) && esr & (1 << 10) == 0
        && curproc().is_some_and(|proc| crate::usersegment::hardware_fault(
            proc, read_far_el1(), ec == 0x24 && esr & (1 << 6) != 0, ec == 0x20).is_ok())
    {
        return fp as u64;
    }
    let (reason, address) = match ec {
        0x20 => ("fault execute", Some(read_far_el1())),
        0x24 => {
            let reason = if esr & (1 << 6) == 0 { "fault read" } else { "fault write" };
            (reason, Some(read_far_el1()))
        }
        0x22 | 0x26 => ("alignment fault", None),
        0x3c => ("breakpoint", None),
        _ => ("illegal instruction", None),
    };
    crate::syscall::user_fault(saved, reason, address)
}

/// SVC from EL0: the Plan 9 syscall gate.
///
unsafe fn aarch64_svc_handler(fp: *mut u64, saved: SavedUserFrame) -> u64 {
    let num = saved.x[8] as usize;
    let [a0, a1, a2, a3, a4, a5] = saved.x[..6].try_into().unwrap();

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
            rflags: saved.pstate,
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
    let (result, is_exec) = if curproc().is_some_and(|proc| proc.native_plan9) {
        let request = crate::plan9native::syscall(saved.x[0], saved.sp);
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
    *fp = result as u64;
    fp as u64
}

/// IRQ from EL0 (timer tick): acknowledge, rearm, and maybe preempt.
///
/// # Safety
/// `fp` must point at a live trap frame on the kernel stack.
#[no_mangle]
pub unsafe extern "C" fn aarch64_irq_handler(fp: *mut u64) -> u64 {
    if gic_irq_eoi() {
        crate::smp::enter_kernel();
        crate::arch::smp::clock_interrupt();
        crate::arch::smp::account_clock();
        crate::syscall::user_tick(fp.cast::<SavedUserFrame>().read());
        crate::smp::leave_kernel();
    }
    fp as u64
}

/// Synchronous exception (data abort, bad instruction, ...) — fatal.
///
/// # Safety
/// `fp` must point at a live trap frame on the kernel stack.
#[no_mangle]
pub unsafe extern "C" fn aarch64_sync_handler(fp: *mut u64) -> ! {
    let esr = read_esr_el1();
    let far = read_far_el1();
    crate::cons::puts(b"\nPANIC: aarch64 sync exception\n");
    crate::cons::puts(b"  ESR=");
    crate::serial::put_hex_u64(esr);
    crate::cons::puts(b" FAR=");
    crate::serial::put_hex_u64(far);
    crate::cons::puts(b"\n  frame pc=");
    crate::serial::put_hex_u64(*fp.add(31));
    crate::cons::puts(b" sp=");
    crate::serial::put_hex_u64(*fp.add(33));
    crate::cons::puts(b"\n");
    hlt_forever();
}

/// Kernel-mode synchronous exception (from the EL1 vector stub, which now
/// passes a pointer to the full 272-byte trap frame in x0).  Fatal.
/// Dumps ESR/FAR/ELR and every GPR so a clobbered return address or
/// function pointer (e.g. a jump to PC=0x65) can be identified.
///
/// # Safety
/// Never returns; called only from `vec_el1_sync`.
#[no_mangle]
pub unsafe extern "C" fn aarch64_sync_el1_handler(fp: *mut u64) -> ! {
    let esr = read_esr_el1();
    let far = read_far_el1();
    let elr = *fp.add(31); // ELR saved at frame offset 248
    panic!("aarch64 kernel exception: ESR={esr:#x} FAR={far:#x} ELR={elr:#x}");
}

/// Kernel-mode IRQ (EL1): acknowledge the GIC and return.  No scheduling
/// from kernel mode — preemption happens at the next user-mode tick.
///
/// # Safety
/// Called only from the EL1 IRQ vector with a minimal 64-byte frame.
#[no_mangle]
pub unsafe extern "C" fn aarch64_irq_el1_handler() {
    if gic_irq_eoi() {
        crate::arch::smp::clock_interrupt();
    }
}

#[inline]
fn hlt_forever() -> ! {
    loop {
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}

#[inline]
fn read_esr_el1() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, esr_el1", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
fn read_far_el1() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) v, options(nomem, nostack)) };
    v
}

// ---- GICv2 (QEMU virt: GICD @0x0800_0000, GICC @0x0801_0000) ------------

mod gic {
    const GICD_BASE: u64 = 0x0800_0000;
    const GICC_BASE: u64 = 0x0801_0000;
    /// Generic timer virtual interrupt (PPI 11 → GIC id 27).
    pub const IRQ_CNTV: usize = 27;

    #[inline]
    pub unsafe fn gicd_read(off: usize) -> u32 {
        core::ptr::read_volatile((GICD_BASE + off as u64) as *const u32)
    }

    #[inline]
    pub unsafe fn gicd_write(off: usize, v: u32) {
        core::ptr::write_volatile((GICD_BASE + off as u64) as *mut u32, v);
    }

    #[inline]
    pub unsafe fn gicc_read(off: usize) -> u32 {
        core::ptr::read_volatile((GICC_BASE + off as u64) as *const u32)
    }

    #[inline]
    pub unsafe fn gicc_write(off: usize, v: u32) {
        core::ptr::write_volatile((GICC_BASE + off as u64) as *mut u32, v);
    }

    pub fn init_distributor() {
        unsafe { gicd_write(0x000, 0x3) };
    }

    /// Bring up the banked GIC CPU interface and the private timer IRQ.
    pub fn init_local() {
        unsafe {
            // Route the timer PPI to this CPU and enable it.
            let id = IRQ_CNTV;
            // GICD_ISENABLER<n> for ids 32n..; id 27 lives in ISENABLER0.
            gicd_write(0x100, 1u32 << (id & 31));
            // GICC: priority mask (all), enable.
            gicc_write(0x004, 0xFF);
            gicc_write(0x000, 0x1);
        }
    }

    /// Acknowledge the pending IRQ and send EOI.  Rearm the timer when
    /// the tick interrupt fired.
    pub unsafe fn irq_eoi() -> bool {
        let iar = gicc_read(0x00C);
        let id = (iar & 0x3FF) as usize;
        if id < 1020 {
            if id == IRQ_CNTV {
                // Rearm the oneshot comparator for the next tick.
                plan9_arch::aarch64::timer::set_oneshot(1);
            }
            gicc_write(0x010, iar);
        }
        id == IRQ_CNTV
    }
}

fn gic_irq_eoi() -> bool {
    unsafe { gic::irq_eoi() }
}

/// Initialize the aarch64 interrupt subsystem (GIC + timer IRQ).
pub fn init_interrupts_aarch64() {
    gic::init_distributor();
    init_local_interrupts_aarch64();
}

pub(crate) fn init_local_interrupts_aarch64() {
    gic::init_local();
}
