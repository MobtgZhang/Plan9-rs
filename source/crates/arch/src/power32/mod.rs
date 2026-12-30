//! 32-bit PowerPC support for the Mac mini G4 and Freescale Book E.

extern crate alloc;

use crate::arch_trait::{self, Arch, ContextArch, InterruptControl, TimerArch};

pub mod booke;
pub mod context;
pub mod cpu;
pub mod mmu;
#[path = "../x86_64/paging.rs"]
pub mod paging;
pub mod pci;
pub mod probe;
pub mod switch_to_user;
pub mod timer;
pub mod uart;

struct Power32;

impl InterruptControl for Power32 {
    unsafe fn disable_interrupts(&self) {
        cpu::disable_interrupts();
    }
    unsafe fn enable_interrupts(&self) {
        cpu::enable_interrupts();
    }
    fn are_enabled(&self) -> bool {
        cpu::interrupts_enabled()
    }
}

impl TimerArch for Power32 {
    fn init_timer(&self) {
        timer::init_timer();
    }
    fn current_tick(&self) -> u64 {
        timer::counter()
    }
}

impl ContextArch for Power32 {
    unsafe fn switch_to_user(&self, root: u64) -> ! {
        unsafe { switch_to_user::switch_to_user(root) }
    }
}

impl Arch for Power32 {
    fn name(&self) -> &'static str {
        "ppc32"
    }
}

pub fn early_init() {
    // SAFETY: the architecture is installed once, on the boot CPU.
    unsafe { arch_trait::set_arch(0, alloc::boxed::Box::new(Power32)) };
}

pub fn paging_init() {
    // SAFETY: the kernel enters supervisor real mode with interrupts disabled.
    unsafe { mmu::init() };
}
