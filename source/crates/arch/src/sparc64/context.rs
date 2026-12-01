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
    pub window: [u64; 16],
}

impl Context {
    pub fn from_label(label: &Label) -> Self {
        Self { rsp: (label.sp & !15) - 176 - super::cpu::STACK_BIAS, ret: label.pc, ..Self::default() }
    }
}

unsafe extern "C" {
    pub fn sparc_save_context(context: &mut Context) -> u64;
    pub fn sparc_goto_context(context: &Context) -> !;
    pub fn sparc_save_fp(state: &mut FpuState);
    pub fn sparc_restore_fp(state: &FpuState);
}

pub use sparc_goto_context as goto_context;
pub use sparc_restore_fp as fprestore;
pub use sparc_save_context as save_context;
pub use sparc_save_fp as fpsave;

pub const FPU_STATE_SIZE: usize = 272;

#[repr(C, align(16))]
pub struct FpuState {
    pub data: [u8; FPU_STATE_SIZE],
}

