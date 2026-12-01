pub const FPU_STATE_SIZE: usize = 1056;

#[repr(C, align(16))]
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
    pub rsp: u64,
    pub ret: u64,
    pub callee_saved: [u64; 18],
    pub toc: u64,
    pub cr: u64,
    pub link: u64,
}

impl Context {
    pub fn from_label(label: &Label) -> Self {
        Self { rsp: label.sp, ret: label.pc, ..Self::default() }
    }
}

#[inline(always)]
pub unsafe fn save_context(context: &mut Context) -> u64 {
    let resumed: u64;
    core::arch::asm!(
        "std 1,0(3)",
        ".irp number,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "std \\number, (16+8*(\\number-14))(3)",
        ".endr",
        "std 2,160(3)",
        "mfcr 12",
        "std 12,168(3)",
        "mflr 12",
        "std 12,176(3)",
        "bl 3f",
        "2: b 4f",
        "3: mflr 0",
        "std 0,8(3)",
        "li 3,0",
        "4: mtlr 12",
        inlateout("r3") context => resumed,
        out("r0") _, out("r12") _,
    );
    resumed
}

pub unsafe fn goto_context(context: &Context) -> ! {
    core::arch::asm!(
        "ld 1,0(3)",
        "ld 12,8(3)",
        "mtctr 12",
        ".irp number,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "ld \\number, (16+8*(\\number-14))(3)",
        ".endr",
        "ld 2,160(3)",
        "ld 0,168(3)",
        "mtcr 0",
        "ld 0,176(3)",
        "mtlr 0",
        "li 3,1",
        "bctr",
        in("r3") context, options(noreturn),
    );
}
