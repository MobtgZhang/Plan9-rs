//! Periodic 8254 channel 0 clock routed through the bootstrap 8259 PIC.

use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::outb;
use super::interrupts;

pub const HZ: u64 = 100;
const PIT_HZ: u64 = 1_193_182;
const PIT_COMMAND: u16 = 0x43;
const PIT_DATA: u16 = 0x40;

static TICKS: AtomicU64 = AtomicU64::new(0);

pub fn init_timer() {
    let reload = PIT_HZ.div_ceil(HZ) as u16;
    unsafe {
        outb(PIT_COMMAND, 0x34);
        outb(PIT_DATA, reload as u8);
        outb(PIT_DATA, (reload >> 8) as u8);
        interrupts::enable_pit();
    }
}

pub fn interrupt() {
    TICKS.fetch_add(1, Ordering::Relaxed);
    unsafe { interrupts::end_pit_interrupt(); }
}

pub fn frequency() -> u64 { HZ }
pub fn counter() -> u64 { TICKS.load(Ordering::Relaxed) }
pub fn current_tick() -> u64 { counter() }
pub fn ms_since_boot() -> u64 { counter() * (1000 / HZ) }
