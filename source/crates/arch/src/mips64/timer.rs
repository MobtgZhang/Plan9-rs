use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::{cpu_id, read_cp0, write_cp0};

const COUNT_HZ: u64 = 400_000_000;
const TICK_HZ: u64 = 100;
const UNINITIALIZED: u64 = u64::MAX;
static COUNT: [AtomicU64; super::MAX_CPUS] = [const { AtomicU64::new(UNINITIALIZED) }; super::MAX_CPUS];
static BASE: [AtomicU64; super::MAX_CPUS] = [const { AtomicU64::new(0) }; super::MAX_CPUS];
static CLOCK_MS: AtomicU64 = AtomicU64::new(0);

pub const fn frequency() -> u64 {
    COUNT_HZ
}

pub fn counter() -> u64 {
    read_cp0::<9, 0>() as u32 as u64
}

pub fn init_timer() {
    set_oneshot(1);
    unsafe { write_cp0::<12, 0>(read_cp0::<12, 0>() | (1 << 15)) };
}

pub fn set_oneshot(ticks: u64) {
    let delta = ticks.saturating_mul(COUNT_HZ / TICK_HZ).clamp(1, i32::MAX as u64);
    unsafe { write_cp0::<11, 0>((counter() as u32).wrapping_add(delta as u32) as u64) };
}

pub fn ms_since_boot() -> u64 {
    let id = cpu_id();
    let raw = counter();
    let previous = COUNT[id].load(Ordering::Relaxed);
    let elapsed = if previous == UNINITIALIZED {
        let base = CLOCK_MS.load(Ordering::Relaxed);
        BASE[id].store((base << 32) | raw, Ordering::Relaxed);
        raw
    } else {
        previous + u64::from((raw as u32).wrapping_sub(previous as u32))
    };
    COUNT[id].store(elapsed, Ordering::Relaxed);
    let base = BASE[id].load(Ordering::Relaxed);
    let ms = (base >> 32) + (elapsed - u64::from(base as u32)) / (COUNT_HZ / 1000);
    CLOCK_MS.fetch_max(ms, Ordering::Relaxed).max(ms)
}

pub fn read_counter() -> u64 {
    ms_since_boot() / (1000 / TICK_HZ)
}
