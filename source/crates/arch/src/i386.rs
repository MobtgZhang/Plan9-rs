//! Architecture support for 32-bit x86 protected mode.

#![allow(dead_code)]

pub mod context;
pub mod cpu;
pub mod interrupts;
pub mod mmu;
pub mod paging;
pub mod regs;
pub mod switch_to_user;
pub mod timer;
pub mod uart;

use crate::arch_trait::{Arch, ContextArch, InterruptControl, TimerArch};

pub struct I386Arch;

impl InterruptControl for I386Arch {
    unsafe fn disable_interrupts(&self) { cpu::cli() }
    unsafe fn enable_interrupts(&self) { cpu::sti() }
    fn are_enabled(&self) -> bool { cpu::interrupts_enabled() }
}

impl TimerArch for I386Arch {
    fn init_timer(&self) { timer::init_timer() }
    fn current_tick(&self) -> u64 { timer::current_tick() }
}

impl ContextArch for I386Arch {
    unsafe fn switch_to_user(&self, _pml4_phys: u64) -> ! {
        switch_to_user::switch_to_user_trampoline(_pml4_phys, 0)
    }
}

impl Arch for I386Arch {
    fn name(&self) -> &'static str { "i386" }
    fn cpu_id(&self) -> usize { cpu::cpu_id() }
}

pub fn early_init() { uart::init() }

/// Paging init stub (2-level tables brought up by boot code).
pub fn paging_init() {}
