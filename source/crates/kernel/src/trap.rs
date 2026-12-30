//! Common exception and syscall records.

pub(crate) use crate::arch::userframe::set_exec_frame;
#[cfg(target_arch = "aarch64")]
pub use crate::arch::trap::{aarch64_el0_sync_handler, aarch64_irq_el1_handler, aarch64_irq_handler,
    aarch64_sync_el1_handler, aarch64_sync_handler, init_interrupts_aarch64};
#[cfg(target_arch = "loongarch64")]
pub use crate::arch::trap::{loongarch64_kernel_fault, loongarch64_user_trap_handler};
#[cfg(target_arch = "mips64")]
pub use crate::arch::trap::mips_trap;
#[cfg(target_arch = "riscv64")]
pub use crate::arch::trap::riscv64_user_trap_handler;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub use crate::arch::trap::{attr, exc, handle_interrupt, irq};
#[cfg(target_arch = "x86_64")]
pub use crate::arch::trap::{init, init_idt, kernel_exception_from_kernel, kernel_exception_from_user,
    kernel_interrupt_from_user, kernel_syscall_from_user, return_to_user, return_to_user_iret,
    setup_idt_handlers, should_use_exec_context, syscall, NUM_VECTORS};

// ============================================================================
// Exception Frame
// ============================================================================

/// Exception frame - pushed by the CPU on interrupt/trap
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExceptionFrame {
    /// Error code (for some exceptions)
    pub error_code: u64,
    /// Instruction pointer
    pub rip: u64,
    /// Code segment
    pub cs: u64,
    /// RFLAGS
    pub rflags: u64,
    /// Stack pointer
    pub rsp: u64,
    /// Stack segment
    pub ss: u64,
}

/// System call frame - extends exception frame with syscall args
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SyscallFrame {
    /// Parent frame
    pub exc: ExceptionFrame,
    /// Syscall number
    pub syscall_num: u64,
    /// Argument 0
    pub arg0: u64,
    /// Argument 1
    pub arg1: u64,
    /// Argument 2
    pub arg2: u64,
    /// Argument 3
    pub arg3: u64,
    /// Argument 4
    pub arg4: u64,
    /// Argument 5
    pub arg5: u64,
    /// Return value (set by handler)
    pub ret: u64,
}

impl SyscallFrame {
    /// Get argument by index (0-5)
    pub fn arg(&self, n: usize) -> u64 {
        match n {
            0 => self.arg0,
            1 => self.arg1,
            2 => self.arg2,
            3 => self.arg3,
            4 => self.arg4,
            5 => self.arg5,
            _ => 0,
        }
    }

    /// Set return value
    pub fn set_ret(&mut self, val: u64) {
        self.ret = val;
    }
}
