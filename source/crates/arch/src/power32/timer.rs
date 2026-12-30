//! PowerPC G4 timebase and decrementer.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{booke, cpu};

static FREQUENCY: AtomicU32 = AtomicU32::new(0);
static BOOT_HIGH: AtomicU32 = AtomicU32::new(0);
static BOOT_LOW: AtomicU32 = AtomicU32::new(0);

/// Set the Open Firmware timebase frequency before enabling interrupts.
pub fn configure(frequency: u32) {
    assert!(frequency >= 1_000 && FREQUENCY.load(Ordering::Relaxed) == 0);
    let boot = counter();
    BOOT_HIGH.store((boot >> 32) as u32, Ordering::Relaxed);
    BOOT_LOW.store(boot as u32, Ordering::Relaxed);
    FREQUENCY.store(frequency, Ordering::Release);
}

pub fn counter() -> u64 {
    loop {
        let (high, low, next_high): (u32, u32, u32);
        // SAFETY: these instructions read the timebase without changing CPU state.
        unsafe {
            asm!(
                "mftbu {high}",
                "mftb {low}",
                "mftbu {next_high}",
                high = out(reg) high,
                low = out(reg) low,
                next_high = out(reg) next_high,
                options(nomem, nostack, preserves_flags),
            );
        }
        if high == next_high {
            return (u64::from(high) << 32) | u64::from(low);
        }
    }
}

pub fn frequency() -> u64 {
    u64::from(FREQUENCY.load(Ordering::Acquire))
}

pub fn ms_since_boot() -> u64 {
    let frequency = frequency();
    if frequency == 0 {
        return 0;
    }
    let boot = (u64::from(BOOT_HIGH.load(Ordering::Relaxed)) << 32)
        | u64::from(BOOT_LOW.load(Ordering::Relaxed));
    let elapsed = counter().wrapping_sub(boot);
    let seconds = elapsed / frequency;
    let remainder = elapsed % frequency;
    seconds
        .saturating_mul(1_000)
        .saturating_add(remainder * 1_000 / frequency)
}

pub fn reload() {
    let interval = FREQUENCY.load(Ordering::Acquire) / 100;
    assert!(interval != 0);
    // SAFETY: the decrementer is a supervisor SPR, with the period in ticks.
    unsafe {
        if booke::active() {
            cpu::write_spr::<336>(1 << 27); // TSR[DIS], write one to clear
            cpu::write_spr::<340>(1 << 26); // TCR[DIE]
        }
        cpu::write_spr::<22>(interval);
    }
}

pub use reload as init_timer;
