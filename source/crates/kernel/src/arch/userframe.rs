//! User register frames and calling conventions.

/// A saved ring-3 register/IRET frame.
///
/// x86_64: the assembly syscall stub copies these fields from the kernel
/// stack after the user registers and the CPU's IRET frame.  `frame_ptr`
/// points at the first saved register (R15); the IRET fields start at
/// +120 bytes.
///
/// aarch64: the vector table saves an 816-byte trap frame — x0..x30 at
/// [8*i], PC at [248], PSTATE at [256], user SP at [264]; the syscall
/// number travels in x8 and the return value in x0.  This struct is
/// byte-for-byte that frame, so `kernel_resume_user` can ERET from it.
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "mips64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "sparc64"
)))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::offset_of!(SavedUserFrame, rip) == 120);

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    /// x0..x30; the syscall return value travels in x[0], the syscall
    /// number in x[8].
    pub x: [u64; 31],
    pub pc: u64,
    pub pstate: u64,
    pub sp: u64,
    pub simd: [u128; 32],
    pub fpsr: u64,
    pub fpcr: u64,
    pub exception: u64,
}

#[cfg(target_arch = "aarch64")]
const _: () = {
    assert!(core::mem::offset_of!(SavedUserFrame, exception) == 800);
    assert!(core::mem::size_of::<SavedUserFrame>() == 816);
};

#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    /// x0..x31; the syscall return value travels in x[10] (a0), the
    /// syscall number in x[17] (a7).  x[2] doubles as the user sp.
    pub x: [u64; 32],
    pub pc: u64,
    pub sstatus: u64,
    pub sp: u64,
    pub ie: u64,
    pub cause: u64,
    pub tval: u64,
}

/// LoongArch64 trap frame: `x[i]` = register $r(i+1), so x[2] = $r3 (the
/// user sp), x[3] = $r4 (a0, syscall return value) and x[10] = $r11 (a7,
/// syscall number).  `pc` is ERA and `prmd` the trapped PRMD — both at
/// the trap-frame offsets `kernel_resume_user` reads (248 / 256).
#[cfg(target_arch = "loongarch64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    /// $r1..$r31 ($r0 is the hard-wired zero register).
    pub x: [u64; 31],
    /// ERA (exception return address).
    pub pc: u64,
    /// PRMD as trapped (PPLV / PIE / PWE).
    pub prmd: u64,
    /// Duplicate of x[2] ($r3) for API parity with the other arches.
    pub sp: u64,
}

#[cfg(target_arch = "mips64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub gpr: [u64; 32],
    pub pc: u64,
    pub status: u64,
    pub hi: u64,
    pub lo: u64,
    pub cause: u64,
    pub badvaddr: u64,
    pub tlbvirt: u64,
}

impl SavedUserFrame {
    #[cfg(target_arch = "riscv64")]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::offset_of!(Self, ie);
    #[cfg(target_arch = "mips64")]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::offset_of!(Self, cause);
    #[cfg(target_arch = "sparc64")]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::offset_of!(Self, fault_status);
    #[cfg(not(any(target_arch = "riscv64", target_arch = "mips64", target_arch = "sparc64")))]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::size_of::<Self>();

    #[cfg(target_arch = "aarch64")]
    pub(crate) const PROC_REGS_SIZE: usize = core::mem::offset_of!(Self, simd);
    #[cfg(not(target_arch = "aarch64"))]
    pub(crate) const PROC_REGS_SIZE: usize = Self::ELF_NOTE_SIZE;
}

#[cfg(target_arch = "mips64")]
const _: () = assert!(core::mem::size_of::<SavedUserFrame>() == 312);

#[cfg(target_arch = "mips64")]
impl SavedUserFrame {
    pub fn entry(&self) -> u64 { self.pc }
    pub fn stack(&self) -> u64 { self.gpr[29] }
    pub fn set_entry(&mut self, value: u64) {
        self.pc = value;
        self.gpr[25] = value;
    }
    pub fn set_arg(&mut self, value: u64) { self.gpr[4] = value; }
    pub fn set_stack(&mut self, value: u64) { self.gpr[29] = value; }
    pub fn set_ret(&mut self, value: u64) { self.gpr[2] = value; }
    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        self.gpr[4] = registers;
        self.gpr[5] = message;
        self.gpr[31] = 0;
    }
    pub fn restore_mode_from(&mut self, original: &Self) { self.status = original.status; }
}

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub gpr: [u64; 32],
    pub pc: u64,
    pub status: u64,
    pub link: u64,
    pub ctr: u64,
    pub xer: u64,
    pub cr: u64,
}

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const _: () = assert!(core::mem::size_of::<SavedUserFrame>() == 304);

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
impl SavedUserFrame {
    pub fn entry(&self) -> u64 { self.pc }
    pub fn stack(&self) -> u64 { self.gpr[1] }
    pub fn cause(&self) -> u64 { self.cr >> 32 }
    pub fn set_cause(&mut self, vector: u64) { self.cr = (vector << 32) | (self.cr & u64::from(u32::MAX)); }
    pub fn set_entry(&mut self, value: u64) {
        self.pc = value;
        self.gpr[12] = value;
    }
    pub fn set_arg(&mut self, value: u64) { self.gpr[3] = value; }
    pub fn set_stack(&mut self, value: u64) { self.gpr[1] = value; }
    pub fn set_ret(&mut self, value: u64) {
        #[cfg(target_arch = "powerpc")]
        {
            self.gpr[3] = value >> 32;
            self.gpr[4] = u64::from(value as u32);
        }
        #[cfg(target_arch = "powerpc64")]
        { self.gpr[3] = value; }
    }
    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        self.gpr[3] = registers;
        self.gpr[4] = message;
        self.link = 0;
    }
    pub fn restore_mode_from(&mut self, original: &Self) { self.status = original.status; }
}

#[cfg(target_arch = "sparc64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub globals: [u64; 8],
    pub out: [u64; 8],
    pub locals: [u64; 8],
    pub ins: [u64; 8],
    pub pc: u64,
    pub npc: u64,
    pub status: u64,
    pub trap: u64,
    pub y: u64,
    pub fault_address: u64,
    pub fault_status: u64,
}

#[cfg(target_arch = "sparc64")]
const _: () = {
    assert!(core::mem::offset_of!(SavedUserFrame, fault_address) == 296);
    assert!(core::mem::offset_of!(SavedUserFrame, fault_status) == 304);
    assert!(core::mem::size_of::<SavedUserFrame>() == 312);
};

#[cfg(target_arch = "sparc64")]
impl SavedUserFrame {
    const NATIVE_ABI: u64 = 1 << 63;

    pub fn set_native_abi(&mut self) { self.status |= Self::NATIVE_ABI; }
    pub fn entry(&self) -> u64 { self.pc }
    pub fn stack(&self) -> u64 {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[1] }
        else { self.out[6].wrapping_add(plan9_arch::sparc64::cpu::STACK_BIAS) }
    }
    pub fn set_entry(&mut self, value: u64) {
        self.pc = value;
        self.npc = value.wrapping_add(4);
    }
    pub fn set_arg(&mut self, value: u64) {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[1] = value; }
        else { self.out[0] = value; }
    }
    pub fn set_stack(&mut self, value: u64) {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[1] = value; }
        else { self.out[6] = value.wrapping_sub(plan9_arch::sparc64::cpu::STACK_BIAS); }
    }
    pub fn set_ret(&mut self, value: u64) {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[7] = value as u32 as u64; }
        else { self.out[0] = value; }
    }
    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        self.out[0] = registers;
        self.out[1] = message;
        self.out[7] = 0;
    }
    pub fn restore_mode_from(&mut self, original: &Self) {
        const CCR: u64 = 0xff << 32;
        self.status = (self.status & CCR) | (original.status & !CCR);
    }
}

impl SavedUserFrame {
    pub(crate) fn set_abi_ret(&mut self, _native: bool, value: u64) {
        #[cfg(target_arch = "mips64")]
        if _native {
            self.gpr[1] = value;
            return;
        }
        #[cfg(target_arch = "riscv64")]
        if _native {
            self.x[8] = value;
            return;
        }
        self.set_ret(value);
    }
}

#[cfg(not(any(target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
impl SavedUserFrame {
    /// User resume address (RIP / PC).
    #[inline]
    pub fn entry(&self) -> u64 {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rip }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
        { self.pc }
    }

    /// User stack pointer (RSP / SP).
    #[inline]
    pub fn stack(&self) -> u64 {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rsp }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
        { self.sp }
    }

    /// Set the user resume address.
    #[inline]
    pub fn set_entry(&mut self, v: u64) {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rip = v; }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
        { self.pc = v; }
    }

    pub fn set_arg(&mut self, value: u64) {
        #[cfg(target_arch = "x86_64")]
        { self.rdi = value; }
        #[cfg(target_arch = "aarch64")]
        { self.x[0] = value; }
        #[cfg(target_arch = "riscv64")]
        { self.x[10] = value; }
        #[cfg(target_arch = "loongarch64")]
        { self.x[3] = value; }
        #[cfg(target_arch = "x86")]
        { self.rdi = value & u64::from(u32::MAX); }
    }

    /// Set the user stack pointer.
    #[inline]
    pub fn set_stack(&mut self, v: u64) {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rsp = v; }
        #[cfg(target_arch = "aarch64")]
        { self.sp = v; }
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        {
            // x[2] doubles as the user sp in the trap-frame layout the
            // resume asm reads (offset 16), so keep both slots in sync.
            self.sp = v;
            self.x[2] = v;
        }
    }

    /// Set the syscall return value (RAX / x0 / a0).
    #[inline]
    pub fn set_ret(&mut self, v: u64) {
        #[cfg(target_arch = "x86")]
        { self.rax = v & u64::from(u32::MAX); self.rdx = v >> 32; }
        #[cfg(target_arch = "x86_64")]
        { self.rax = v; }
        #[cfg(target_arch = "aarch64")]
        { self.x[0] = v; }
        #[cfg(target_arch = "riscv64")]
        { self.x[10] = v; }
        #[cfg(target_arch = "loongarch64")]
        { self.x[3] = v; }
    }

    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        #[cfg(target_arch = "x86_64")]
        { self.rdi = registers; self.rsi = message; }
        #[cfg(target_arch = "aarch64")]
        { self.x[0] = registers; self.x[1] = message; self.x[30] = 0; }
        #[cfg(target_arch = "riscv64")]
        { self.x[10] = registers; self.x[11] = message; self.x[1] = 0; }
        #[cfg(target_arch = "loongarch64")]
        { self.x[3] = registers; self.x[4] = message; self.x[0] = 0; }
    }

    pub fn restore_mode_from(&mut self, original: &Self) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            const USER_FLAGS: u64 = 0xCD5;
            self.cs = original.cs;
            self.ss = original.ss;
            self.rflags = (self.rflags & USER_FLAGS) | (original.rflags & !USER_FLAGS);
        }
        #[cfg(target_arch = "aarch64")]
        {
            const NZCV: u64 = 0xf000_0000;
            self.pstate = (self.pstate & NZCV) | (original.pstate & !NZCV);
            self.fpcr = original.fpcr;
            self.fpsr = original.fpsr;
        }
        #[cfg(target_arch = "riscv64")]
        { self.sstatus = original.sstatus; }
        #[cfg(target_arch = "loongarch64")]
        { self.prmd = original.prmd; }
        self.set_stack(self.stack());
    }
}

pub(super) fn initial_frame(entry: u64, stack: u64) -> SavedUserFrame {
    let mut frame = SavedUserFrame::default();
    frame.set_entry(entry);
    frame.set_stack(stack);
    set_user_mode(&mut frame);
    frame
}

pub(crate) fn set_exec_frame(proc: &mut crate::proc::Proc) {
    #[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
    let mut frame = SavedUserFrame::default();
    #[cfg(not(any(target_arch = "x86", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
    let mut frame = proc.user_frame.unwrap_or_default();
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64"))]
    if proc.native_plan9 {
        frame = SavedUserFrame::default();
    }
    #[cfg(target_arch = "sparc64")]
    if proc.native_plan9 {
        frame.set_native_abi();
    }
    frame.set_entry(proc.get_exec_entry());
    frame.set_stack(proc.get_exec_stack());
    frame.set_ret(0);
    #[cfg(plan9_aout)]
    if proc.native_plan9 {
        frame.set_abi_ret(true, crate::plan9native::tos_address());
    }
    set_user_mode(&mut frame);
    proc.user_frame = Some(frame);
    proc.clear_exec_context();
}

fn set_user_mode(_frame: &mut SavedUserFrame) {
    #[cfg(not(target_arch = "sparc64"))]
    let frame = _frame;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        use plan9_arch::hal::switch_to_user::{USER_CS, USER_DS, USER_RFLAGS_INIT};
        frame.cs = u64::from(USER_CS);
        frame.ss = u64::from(USER_DS);
        frame.rflags = USER_RFLAGS_INIT;
    }
    #[cfg(target_arch = "aarch64")]
    { frame.pstate = plan9_arch::hal::switch_to_user::USER_PSTATE_INIT; }
    #[cfg(target_arch = "riscv64")]
    { frame.sstatus = crate::arch::userfp::user_sstatus(); }
    #[cfg(target_arch = "loongarch64")]
    { frame.prmd = plan9_arch::hal::switch_to_user::USER_PRMD_INIT; }
    #[cfg(target_arch = "mips64")]
    { frame.status = plan9_arch::mips64::switch_to_user::user_status(); }
    #[cfg(target_arch = "powerpc")]
    { frame.status = plan9_arch::power32::switch_to_user::USER_MSR; }
    #[cfg(target_arch = "powerpc64")]
    { frame.status = plan9_arch::power64::switch_to_user::USER_MSR; }
}
