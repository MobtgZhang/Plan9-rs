#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct Label {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub sp: u64,
    pub pc: u64,
    pub r25: u64,
    pub r26: u64,
    pub r27: u64,
    pub r28: u64,
}

#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct Context {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub ret: u64,
    pub r25: u64,
    pub r26: u64,
    pub r27: u64,
    pub r28: u64,
}

impl Context {
    pub fn from_label(label: &Label) -> Self {
        Self {
            rbx: label.rbx, rbp: label.rbp, r12: label.r12, r13: label.r13,
            r14: label.r14, r15: label.r15, rsp: label.sp, ret: label.pc,
            r25: label.r25, r26: label.r26, r27: label.r27, r28: label.r28,
        }
    }
}

#[inline(always)]
pub unsafe fn save_context(context: &mut Context) -> u64 {
    let resumed: u64;
    core::arch::asm!(
        ".set push",
        ".set noreorder",
        "sd $16, 0({context})",
        "sd $17, 8({context})",
        "sd $18, 16({context})",
        "sd $19, 24({context})",
        "sd $20, 32({context})",
        "sd $21, 40({context})",
        "sd $29, 48({context})",
        "sd $22, 64({context})",
        "sd $23, 72({context})",
        "sd $30, 80({context})",
        "sd $28, 88({context})",
        "move $8, $31",
        "bal 3f",
        "move $2, $zero",
        "2: b 4f",
        "move $31, $8",
        "3: sd $31, 56({context})",
        "move $31, $8",
        "4:",
        ".set pop",
        context = in(reg) context,
        out("$2") resumed,
        out("$8") _,
    );
    resumed
}

pub unsafe fn goto_context(context: &Context) -> ! {
    core::arch::asm!(
        "ld $16, 0($4)",
        "ld $17, 8($4)",
        "ld $18, 16($4)",
        "ld $19, 24($4)",
        "ld $20, 32($4)",
        "ld $21, 40($4)",
        "ld $22, 64($4)",
        "ld $23, 72($4)",
        "ld $30, 80($4)",
        "ld $28, 88($4)",
        "ld $29, 48($4)",
        "ld $25, 56($4)",
        ".set push",
        ".set noreorder",
        "jr $25",
        "li $2, 1",
        ".set pop",
        in("$4") context,
        options(noreturn),
    );
}

pub const FPU_STATE_SIZE: usize = 264;

#[repr(C, align(8))]
pub struct FpuState {
    pub data: [u8; FPU_STATE_SIZE],
}

core::arch::global_asm!(
    ".text",
    ".set push",
    ".set noreorder",
    ".globl mips_fpsave",
    "mips_fpsave:",
    ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
    "sdc1 $f\\reg, (8*\\reg)($4)",
    ".endr",
    "cfc1 $8, $31",
    "jr $ra",
    "sd $8, 256($4)",
    ".globl mips_fprestore",
    "mips_fprestore:",
    ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
    "ldc1 $f\\reg, (8*\\reg)($4)",
    ".endr",
    "lw $8, 256($4)",
    "ctc1 $8, $31",
    "jr $ra",
    "nop",
    ".set pop",
);

unsafe extern "C" {
    fn mips_fpsave(state: *mut FpuState);
    fn mips_fprestore(state: *const FpuState);
}

pub unsafe fn fpsave(state: &mut FpuState) { mips_fpsave(state); }
pub unsafe fn fprestore(state: &FpuState) { mips_fprestore(state); }
