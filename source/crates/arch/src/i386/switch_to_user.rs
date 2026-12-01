//! IRET-based ring-3 entry and resume for 32-bit x86.

use core::sync::atomic::{AtomicU32, Ordering};

use super::regs::{Frame, UserFrame};

pub const USER_CS: u16 = 0x1B;
pub const USER_DS: u16 = 0x23;
pub const USER_RFLAGS_INIT: u64 = 0x202;

static SWITCH_FRAME: AtomicU32 = AtomicU32::new(0);

pub fn set_switch_frame(frame_phys: u64) {
    SWITCH_FRAME.store(frame_phys as u32, Ordering::Release);
}

pub unsafe fn build_user_frame(frame_page: u64, entry: u64, user_sp: u64, _user_root: u64) {
    let frame = UserFrame {
        common: Frame {
            cs: u32::from(USER_CS), ds: u32::from(USER_DS), es: u32::from(USER_DS),
            eip: entry as u32, eflags: USER_RFLAGS_INIT as u32, ..Frame::default()
        },
        esp: user_sp as u32,
        ss: u32::from(USER_DS),
    };
    (frame_page as *mut UserFrame).write(frame);
}

pub unsafe fn switch_to_user_trampoline(root: u64, frame_ptr: u64) -> ! {
    let frame = if frame_ptr == 0 { u64::from(SWITCH_FRAME.load(Ordering::Acquire)) } else { frame_ptr };
    kernel_resume_user(frame, root)
}

pub unsafe fn kernel_resume_user(frame_ptr: u64, root: u64) -> ! {
    core::arch::asm!(
        "cli",
        "mov cr3, {root}",
        "mov esp, {frame}",
        "jmp i386_restore_trap",
        frame = in(reg) frame_ptr as u32,
        root = in(reg) root as u32,
        options(noreturn),
    );
}
