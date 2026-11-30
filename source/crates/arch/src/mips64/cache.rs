use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu::{cpu_id, read_cp0, sync};

static GENERATION: AtomicU64 = AtomicU64::new(0);
static SEEN: [AtomicU64; super::MAX_CPUS] = [const { AtomicU64::new(0) }; super::MAX_CPUS];

pub fn publish_text(address: u64, length: usize) {
    let line_field = (read_cp0::<16, 1>() >> 10) & 7;
    if line_field != 0 {
        let line_size = 2 << line_field;
        let first = address & !(line_size - 1);
        for line in (first..address + length as u64).step_by(line_size as usize) {
            unsafe { asm!("cache 0x15, 0({line})", line = in(reg) line, options(nostack)) };
        }
    }
    sync();
    GENERATION.fetch_add(1, Ordering::Release);
}

pub fn sync_local_text() {
    let generation = GENERATION.load(Ordering::Acquire);
    let seen = &SEEN[cpu_id()];
    if seen.load(Ordering::Relaxed) == generation {
        return;
    }
    let config = read_cp0::<16, 1>();
    let line_field = (config >> 19) & 7;
    if line_field != 0 {
        let line_size = 2 << line_field;
        let sets = 64 << ((config >> 22) & 7);
        let ways = ((config >> 16) & 7) + 1;
        for offset in (0..line_size * sets * ways).step_by(line_size as usize) {
            let index = 0xffff_ffff_8000_0000 | offset;
            unsafe { asm!("cache 0, 0({index})", index = in(reg) index, options(nostack)) };
        }
    }
    sync();
    seen.store(generation, Ordering::Relaxed);
}
