use crate::arch_trait::{self, Arch, ContextArch, InterruptControl, TimerArch};
use plan9_common::Box;

pub mod context;
pub mod cpu;
pub mod mmu;
pub mod sun4v;
#[path = "x86_64/paging.rs"]
pub mod paging;
pub mod switch_to_user;
pub mod timer;
pub mod uart;

struct Sparc64;

impl InterruptControl for Sparc64 {
    unsafe fn disable_interrupts(&self) { cpu::disable_interrupts(); }
    unsafe fn enable_interrupts(&self) { cpu::enable_interrupts(); }
    fn are_enabled(&self) -> bool { cpu::interrupts_enabled() }
}

impl TimerArch for Sparc64 {
    fn init_timer(&self) { timer::init_timer(); }
    fn current_tick(&self) -> u64 { timer::counter() }
}

impl ContextArch for Sparc64 {
    unsafe fn switch_to_user(&self, root: u64) -> ! { switch_to_user::switch_to_user(root) }
}

impl Arch for Sparc64 {
    fn name(&self) -> &'static str { "sparc64" }
    fn cpu_id(&self) -> usize { sun4v::cpu_id() }
}

pub fn early_init() {
    unsafe { arch_trait::set_arch(0, Box::new(Sparc64)); }
}

pub fn paging_init() {}
pub mod io;
