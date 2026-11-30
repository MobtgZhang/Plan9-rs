extern crate alloc;

use crate::arch_trait::{self, Arch, ContextArch, InterruptControl, TimerArch};

pub mod cache;
pub mod context;
pub mod cpu;
pub mod mmu;
#[path = "x86_64/paging.rs"]
pub mod paging;
pub mod switch_to_user;
pub mod timer;
#[path = "loongarch64/uart.rs"]
pub mod uart;

pub const MAX_CPUS: usize = 16;

struct Mips;

impl InterruptControl for Mips {
    unsafe fn disable_interrupts(&self) { cpu::disable_interrupts(); }
    unsafe fn enable_interrupts(&self) { cpu::enable_interrupts(); }
    fn are_enabled(&self) -> bool { cpu::interrupts_enabled() }
}

impl TimerArch for Mips {
    fn init_timer(&self) { timer::init_timer(); }
    fn current_tick(&self) -> u64 { timer::read_counter() }
}

impl ContextArch for Mips {
    unsafe fn switch_to_user(&self, root: u64) -> ! {
        switch_to_user::switch_to_user(root)
    }
}

impl Arch for Mips {
    fn name(&self) -> &'static str { "mips64el" }
    fn cpu_id(&self) -> usize { cpu::cpu_id() }
}

pub fn early_init() {
    unsafe { arch_trait::set_arch(0, alloc::boxed::Box::new(Mips)); }
}

pub fn paging_init() {
    mmu::init_local();
}
