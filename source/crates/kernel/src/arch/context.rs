//! Architecture state saved by a kernel context switch.

use plan9_arch::hal::context::{goto_context, Context, Label as ArchLabel};

/// Label for context switching (setjmp/longjmp style)
/// Stores the minimal state needed to restore execution
#[derive(Debug, Clone, Copy, Default)]
pub struct Label {
    #[cfg(target_arch = "powerpc")]
    pub power32: Option<plan9_arch::power32::context::Context>,
    #[cfg(target_arch = "powerpc64")]
    pub power64: Option<plan9_arch::power64::context::Context>,
    #[cfg(target_arch = "sparc64")]
    pub sparc64: Option<plan9_arch::sparc64::context::Context>,
    /// Stack pointer
    pub sp: u64,
    /// Program counter
    pub pc: u64,
    /// Callee-saved registers
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    /// AArch64-only callee-saved registers x25-x28 (ignored on x86_64,
    /// where these fields remain 0).
    pub r25: u64,
    pub r26: u64,
    pub r27: u64,
    pub r28: u64,
}

impl Label {
    /// Create a new empty label
    pub const fn new() -> Self {
        Self {
            #[cfg(target_arch = "powerpc")]
            power32: None,
            #[cfg(target_arch = "powerpc64")]
            power64: None,
            #[cfg(target_arch = "sparc64")]
            sparc64: None,
            sp: 0,
            pc: 0,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            r25: 0,
            r26: 0,
            r27: 0,
            r28: 0,
        }
    }

    /// Check if label is set (has valid context)
    pub fn is_set(&self) -> bool {
        self.sp != 0 || self.pc != 0
    }
}

/// Keep the save call in the scheduler's frame on ports that resume it.
pub(crate) fn was_restored(result: u64) -> bool {
    cfg!(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))
        && result != 0
}

impl Label {
    pub(crate) fn from_context(ctx: Context) -> Self {
        let mut label = Self {
            sp: ctx.rsp as u64,
            pc: ctx.ret as u64,
            ..Self::new()
        };
        #[cfg(target_arch = "powerpc")]
        { label.power32 = Some(ctx); }
        #[cfg(target_arch = "powerpc64")]
        { label.power64 = Some(ctx); }
        #[cfg(target_arch = "sparc64")]
        { label.sparc64 = Some(ctx); }
        #[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
        {
            label.rbx = ctx.rbx as u64;
            label.rbp = ctx.rbp as u64;
            label.r12 = ctx.r12 as u64;
            label.r13 = ctx.r13 as u64;
            label.r14 = ctx.r14 as u64;
            label.r15 = ctx.r15 as u64;
        }
        #[cfg(target_arch = "aarch64")]
        {
            label.r25 = ctx.r25;
            label.r26 = ctx.r26;
            label.r27 = ctx.r27;
            label.r28 = ctx.r28;
        }
        label
    }

    pub(crate) unsafe fn resume(&self) -> ! {
        #[cfg(target_arch = "powerpc")]
        if let Some(context) = &self.power32 {
            goto_context(context);
        }
        #[cfg(target_arch = "powerpc64")]
        if let Some(context) = &self.power64 {
            goto_context(context);
        }
        #[cfg(target_arch = "sparc64")]
        if let Some(context) = &self.sparc64 {
            goto_context(context);
        }
        let label = ArchLabel {
            sp: self.sp as _,
            pc: self.pc as _,
            rbx: self.rbx as _,
            rbp: self.rbp as _,
            r12: self.r12 as _,
            r13: self.r13 as _,
            r14: self.r14 as _,
            r15: self.r15 as _,
            #[cfg(target_arch = "aarch64")]
            r25: self.r25,
            #[cfg(target_arch = "aarch64")]
            r26: self.r26,
            #[cfg(target_arch = "aarch64")]
            r27: self.r27,
            #[cfg(target_arch = "aarch64")]
            r28: self.r28,
            ..Default::default()
        };
        goto_context(&Context::from_label(&label))
    }
}

/// Set up a thread as though its entry point was called by the user C ABI.
pub(crate) fn thread_frame(
    caller: &crate::proc::Proc,
    entry: u64,
    argument: u64,
    stack_end: u64,
) -> crate::syscall::Result<crate::proc::SavedUserFrame> {
    use crate::proc::SavedUserFrame;
    use crate::syscall::Error;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
    use crate::syscall::put_user_bytes;

    let caller_frame = caller.user_frame.ok_or(Error::Eperm)?;
    let mut initial = SavedUserFrame::default();
    initial.set_entry(entry);
    initial.restore_mode_from(&caller_frame);
    let aligned_top = stack_end & !15;
    // Start in the C ABI's callee state. On x86 the call leaves a return
    // address on the stack. The other architectures use a link register.
    #[cfg(target_arch = "x86_64")]
    let initial_stack = {
        let sp = aligned_top - 8;
        put_user_bytes(caller, sp, &[0; 8])?;
        sp
    };
    #[cfg(target_arch = "x86")]
    let initial_stack = {
        let sp = aligned_top - 20;
        put_user_bytes(caller, sp, &[0; 4])?;
        put_user_bytes(caller, sp + 4, &(argument as u32).to_ne_bytes())?;
        sp
    };
    #[cfg(not(target_arch = "x86"))]
    initial.set_arg(argument);
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    let initial_stack = {
        // Reserve the PowerPC caller linkage area and align the stack.
        let sp = aligned_top - 32;
        put_user_bytes(caller, sp, &[0; 32])?;
        sp
    };
    #[cfg(target_arch = "sparc64")]
    let initial_stack = {
        // A register-window spill also needs the caller's frame in memory.
        let sp = aligned_top - 176;
        put_user_bytes(caller, sp, &[0; 176])?;
        sp
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64"))]
    let initial_stack = aligned_top;
    initial.set_stack(initial_stack);
    Ok(initial)
}

/// Register-window spills need resident, writable stack pages on SPARC.
pub(crate) fn requires_writable_stack(proc: &crate::proc::Proc, start: u64, end: u64) -> bool {
    writable_stack_range(proc).is_some_and(|(low, high)| low < end && start < high)
}

pub(crate) fn writable_stack_range(proc: &crate::proc::Proc) -> Option<(u64, u64)> {
    if WIRED_REGISTER_WINDOWS {
        proc.thread_stack
    } else {
        None
    }
}

pub(crate) const WIRED_REGISTER_WINDOWS: bool = cfg!(target_arch = "sparc64");

#[inline(always)]
pub(crate) fn capture_kernel_context() -> [u64; 2] {
    let (pc, sp): (usize, usize);
    unsafe {
        #[cfg(target_arch = "x86")]
        core::arch::asm!("call 2f", "2: pop {pc}", "mov {sp}, esp", pc = out(reg) pc, sp = out(reg) sp, options(preserves_flags));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("lea {pc}, [rip + 2f]", "2: mov {sp}, rsp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("adr {pc}, 2f", "2: mov {sp}, sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("auipc {pc}, 0", "mv {sp}, sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("pcaddi {pc}, 0", "move {sp}, $sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "mips64")]
        core::arch::asm!("move {pc}, $ra", "move {sp}, $sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        core::arch::asm!("mflr {pc}", "mr {sp}, 1", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "sparc64")]
        core::arch::asm!("rd %pc, {pc}", "add %sp, 2047, {sp}", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
    }
    [pc as u64, sp as u64]
}
