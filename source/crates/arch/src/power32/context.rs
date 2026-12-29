//! PowerPC ELF32 kernel context and user floating-point state.

pub const FPU_STATE_SIZE: usize = 33 * 8;

#[repr(C, align(8))]
pub struct FpuState {
    pub data: [u8; FPU_STATE_SIZE],
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Label {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub sp: u64,
    pub pc: u64,
}

#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct Context {
    pub rsp: u32,
    pub ret: u32,
    pub callee_saved: [u32; 19],
    pub r2: u32,
    pub cr: u32,
    pub link: u32,
}

impl Context {
    pub fn from_label(label: &Label) -> Self {
        Self {
            rsp: label.sp as u32,
            ret: label.pc as u32,
            ..Self::default()
        }
    }
}

#[inline(always)]
pub unsafe fn save_context(context: &mut Context) -> u32 {
    let resumed: u32;
    // SAFETY: the caller keeps the saved stack and this context alive until
    // goto_context, and the offsets below match the repr(C) fields.
    unsafe {
        core::arch::asm!(
            "stw 1,0(3)",
            "stmw 13,8(3)",
            "stw 2,84(3)",
            "mfcr 12",
            "stw 12,88(3)",
            "mflr 12",
            "stw 12,92(3)",
            "bl 3f",
            "2: b 4f",
            "3: mflr 0",
            "stw 0,4(3)",
            "li 3,0",
            "4: mtlr 12",
            inlateout("r3") context => resumed,
            out("r0") _, out("r12") _,
        );
    }
    resumed
}

pub unsafe fn goto_context(context: &Context) -> ! {
    // SAFETY: the caller provides a saved context or a label with a valid
    // stack and entry PC, and this function never returns to its caller.
    unsafe {
        core::arch::asm!(
            "lwz 1,0(3)",
            "lwz 12,4(3)",
            "mtctr 12",
            "lmw 13,8(3)",
            "lwz 2,84(3)",
            "lwz 0,88(3)",
            "mtcr 0",
            "lwz 12,92(3)",
            "mtlr 12",
            "li 3,1",
            "bctr",
            in("r3") context, options(noreturn),
        );
    }
}
