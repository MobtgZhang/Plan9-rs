use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

static FREQUENCY: AtomicU64 = AtomicU64::new(0);
static BOOT: AtomicU64 = AtomicU64::new(0);

pub fn configure(frequency: u64) {
    assert!(frequency >= 1000);
    FREQUENCY.store(frequency, Ordering::Relaxed);
    BOOT.store(counter(), Ordering::Relaxed);
}

pub fn counter() -> u64 {
    let value: u64;
    unsafe {
        if super::sun4v::active() {
            asm!("rd %asr24, {value}", value = out(reg) value, options(nomem, nostack, preserves_flags));
        } else {
            asm!("rd %tick, {value}", value = out(reg) value, options(nomem, nostack, preserves_flags));
        }
    }
    value & u64::MAX.wrapping_div(2)
}

pub fn frequency() -> u64 {
    FREQUENCY.load(Ordering::Relaxed)
}

pub fn ms_since_boot() -> u64 {
    counter().wrapping_sub(BOOT.load(Ordering::Relaxed)) / (frequency() / 1000)
}

pub fn init_timer() { reload(); }

pub fn reload() {
    let deadline = counter().wrapping_add(FREQUENCY.load(Ordering::Relaxed) / 100) & (u64::MAX >> 1);
    unsafe {
        if super::sun4v::active() {
            asm!("wr {deadline}, 0, %asr25", "wr {stick}, 0, %clear_softint",
                deadline = in(reg) deadline, stick = in(reg) (1u64 << 16),
                options(nostack, preserves_flags));
        } else {
            asm!("wr {deadline}, 0, %tick_cmpr", "wr %g0, 1, %clear_softint", deadline = in(reg) deadline,
                options(nostack, preserves_flags));
        }
    }
}
