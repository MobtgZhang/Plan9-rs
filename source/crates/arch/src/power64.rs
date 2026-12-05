extern crate alloc;

use crate::arch_trait::{self, Arch, ContextArch, InterruptControl, TimerArch};

pub mod context;
pub mod cpu;
pub mod mmu;
#[path = "x86_64/paging.rs"]
pub mod paging;
pub mod switch_to_user;
pub mod timer;
pub mod uart;

struct Power64;

impl InterruptControl for Power64 {
    unsafe fn disable_interrupts(&self) { cpu::disable_interrupts(); }
    unsafe fn enable_interrupts(&self) { cpu::enable_interrupts(); }
    fn are_enabled(&self) -> bool { cpu::interrupts_enabled() }
}

impl TimerArch for Power64 {
    fn init_timer(&self) { timer::init_timer(); }
    fn current_tick(&self) -> u64 { timer::counter() }
}

impl ContextArch for Power64 {
    unsafe fn switch_to_user(&self, root: u64) -> ! {
        switch_to_user::switch_to_user(root)
    }
}

impl Arch for Power64 {
    fn name(&self) -> &'static str { "power64" }
    fn cpu_id(&self) -> usize { 0 }
}

pub fn early_init() {
    unsafe { arch_trait::set_arch(0, alloc::boxed::Box::new(Power64)); }
}

pub fn paging_init() {
    mmu::init();
}

pub fn random_word() -> Result<u64, i64> {
    const H_RANDOM: u64 = 0x300;
    const H_BUSY: i64 = 1;
    for _ in 0..10 {
        let (status, [word, _, _]) = hypercall(H_RANDOM, [0; 4]);
        match status {
            0 => return Ok(word),
            H_BUSY => core::hint::spin_loop(),
            error => return Err(error),
        }
    }
    Err(H_BUSY)
}

pub(crate) fn hypercall(operation: u64, args: [u64; 4]) -> (i64, [u64; 3]) {
    let status: i64;
    let first: u64;
    let second: u64;
    let third: u64;
    unsafe {
        core::arch::asm!(
            "sc 1",
            inlateout("r3") operation => status,
            inlateout("r4") args[0] => first,
            inlateout("r5") args[1] => second,
            inlateout("r6") args[2] => third,
            inlateout("r7") args[3] => _,
            lateout("r0") _, lateout("r8") _, lateout("r9") _, lateout("r10") _,
            lateout("r11") _, lateout("r12") _, options(nostack),
        );
    }
    (status, [first, second, third])
}
