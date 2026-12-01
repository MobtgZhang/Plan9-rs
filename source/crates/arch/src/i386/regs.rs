//! Stack layout shared by the protected-mode trap and IRET entry points.

#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct Frame {
    pub gs: u32,
    pub fs: u32,
    pub es: u32,
    pub ds: u32,
    pub edi: u32,
    pub esi: u32,
    pub ebp: u32,
    pub kernel_esp: u32,
    pub ebx: u32,
    pub edx: u32,
    pub ecx: u32,
    pub eax: u32,
    pub vector: u32,
    pub error: u32,
    pub eip: u32,
    pub cs: u32,
    pub eflags: u32,
}

impl Frame {
    pub fn from_user(&self) -> bool { self.cs & 3 == 3 }
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct UserFrame {
    pub common: Frame,
    pub esp: u32,
    pub ss: u32,
}

const _: () = assert!(size_of::<Frame>() == 17 * 4 && size_of::<UserFrame>() == 19 * 4);
