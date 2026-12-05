use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::{read_spr, write_spr};

static FREQUENCY: AtomicU64 = AtomicU64::new(0);
static BOOT: AtomicU64 = AtomicU64::new(0);

pub fn configure(frequency: u64) {
    assert!(frequency >= 1000);
    FREQUENCY.store(frequency, Ordering::Relaxed);
    BOOT.store(counter(), Ordering::Relaxed);
}

pub fn counter() -> u64 { read_spr::<268>() }

pub fn frequency() -> u64 { FREQUENCY.load(Ordering::Relaxed) }

pub fn ms_since_boot() -> u64 {
    let ticks_per_ms = frequency() / 1000;
    counter().wrapping_sub(BOOT.load(Ordering::Relaxed)) / ticks_per_ms
}

pub fn init_timer() { reload(); }

pub fn reload() {
    let interval = frequency() / 100;
    unsafe { write_spr::<22>(interval); }
}
