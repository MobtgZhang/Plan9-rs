//! Instruction stream rendezvous on ports with a periodic per-CPU timer.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::{counter, current_cpu, elapsed_ticks, frequency, is_online, CPU_SLOTS};

static GENERATION: AtomicUsize = AtomicUsize::new(0);
static SEEN: [AtomicUsize; CPU_SLOTS] = [const { AtomicUsize::new(0) }; CPU_SLOTS];

pub(super) fn service() {
    let generation = GENERATION.load(Ordering::Acquire);
    let seen = &SEEN[current_cpu()];
    if seen.load(Ordering::Relaxed) == generation {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    plan9_arch::aarch64::cpu::isb();
    #[cfg(target_arch = "mips64")]
    plan9_arch::mips64::cache::sync_local_text();
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    unsafe { core::arch::asm!("isync", options(nostack)) };
    #[cfg(target_arch = "sparc64")]
    plan9_arch::sparc64::cpu::sync();
    seen.store(generation, Ordering::Release);
}

pub(super) fn synchronize() {
    // The caller holds the kernel lock. A running user CPU reaches service()
    // when its timer traps and it waits for that lock. Idle CPUs also reenter
    // the lock on each tick or service requests in their interrupt handler.
    let current = current_cpu();
    let targets = (0..CPU_SLOTS).filter(|&cpu| cpu != current && is_online(cpu));
    let generation = GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    GENERATION.store(generation, Ordering::Release);
    service();

    let start = counter();
    let timeout = frequency().saturating_mul(2);
    while targets.clone().any(|cpu| SEEN[cpu].load(Ordering::Acquire) != generation) {
        assert!(elapsed_ticks(start) < timeout, "timed out synchronizing user instructions");
        core::hint::spin_loop();
    }
}
