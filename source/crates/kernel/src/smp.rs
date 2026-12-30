//! CPU counts, scheduling quanta and serialization of shared kernel state.

use core::sync::atomic::{AtomicUsize, Ordering};
use core::fmt::Write;

use crate::arch;
use crate::atomic::AtomicU64;

pub(crate) use crate::arch::{current_cpu, is_online};

/// Number of CPUs configured by the boot platform (at least one).
pub(crate) static CPU_COUNT: AtomicUsize = AtomicUsize::new(1);
/// CPUs that completed startup (including the boot CPU).
pub(crate) static CPUS_ONLINE: AtomicUsize = AtomicUsize::new(1);

static NEXT_TICKET: AtomicUsize = AtomicUsize::new(0);
static SERVING: AtomicUsize = AtomicUsize::new(0);
static LOCK_WAITS: AtomicU64 = AtomicU64::new(0);
static LOCK_WAIT_TICKS: AtomicU64 = AtomicU64::new(0);
static LOCK_MAX_WAIT_TICKS: AtomicU64 = AtomicU64::new(0);
static QUANTUM: [AtomicUsize; arch::CPU_SLOTS] =
    [const { AtomicUsize::new(0) }; arch::CPU_SLOTS];

pub fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Acquire)
}

pub fn online_cpus() -> usize {
    CPUS_ONLINE.load(Ordering::Acquire)
}

fn lock_wait_stats() -> [u64; 4] {
    [
        LOCK_WAITS.load(Ordering::Relaxed),
        LOCK_WAIT_TICKS.load(Ordering::Relaxed),
        LOCK_MAX_WAIT_TICKS.load(Ordering::Relaxed),
        arch::frequency(),
    ]
}

pub(crate) fn status() -> alloc::string::String {
    let cpu = current_cpu();
    let online = online_cpus();
    let [dispatches, wait, longest] = crate::syscall::user_ready_wait_stats();
    let mut text = alloc::format!(
        "cpu {cpu:20}\nonline {online:20}\nready_dispatches {dispatches:20}\nready_wait_ms {wait:20}\nready_max_wait_ms {longest:20}\n",
    );
    if arch::MULTICORE {
        let [waits, ticks, max_ticks, frequency] = lock_wait_stats();
        let text_acks = arch::text_remote_acks();
        let _ = write!(text,
            "lock_waits {waits:20}\nlock_wait_ticks {ticks:20}\nlock_max_wait_ticks {max_ticks:20}\nclock_hz {frequency:20}\ntext_remote_acks {text_acks:20}\n",
        );
    }
    let (ipi, remote) = arch::tlb_ack_stats();
    if let Some(acks) = ipi {
        let _ = writeln!(text, "tlb_ipi_acks {acks:20}");
    }
    if let Some(acks) = remote {
        let _ = writeln!(text, "tlb_remote_acks {acks:20}");
    }
    text
}

/// Acquire the kernel lock with local interrupts already masked. A CPU waiting
/// on the lock still services shootdowns so the current owner can complete them.
pub(crate) fn enter_kernel() {
    if !arch::MULTICORE {
        return;
    }
    let ticket = NEXT_TICKET.fetch_add(1, Ordering::Relaxed);
    if SERVING.load(Ordering::Acquire) == ticket {
        return;
    }
    let start = arch::counter();
    while SERVING.load(Ordering::Acquire) != ticket {
        arch::service_cpu_requests();
        core::hint::spin_loop();
    }
    let ticks = arch::elapsed_ticks(start);
    LOCK_WAITS.fetch_add(1, Ordering::Relaxed);
    LOCK_WAIT_TICKS.fetch_add(ticks, Ordering::Relaxed);
    LOCK_MAX_WAIT_TICKS.fetch_max(ticks, Ordering::Relaxed);
}

pub(crate) fn leave_kernel() {
    if arch::MULTICORE {
        SERVING.fetch_add(1, Ordering::Release);
    }
}

/// Recheck the run queue after idling. An idle secondary can wait for its
/// next interrupt instead of joining a convoy of CPUs woken by the same tick.
/// Take a ticket on the third attempt so work wired to this CPU cannot starve.
pub(crate) fn enter_idle_kernel(mut now: u64) {
    for _ in 0..2 {
        arch::idle(now);
        arch::service_cpu_requests();
        let serving = SERVING.load(Ordering::Acquire);
        if NEXT_TICKET.compare_exchange(serving, serving.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            return;
        }
        if current_cpu() == 0 {
            enter_kernel();
            return;
        }
        now = plan9_arch::hal::timer::ms_since_boot();
    }
    arch::idle(now);
    enter_kernel();
}

pub(crate) fn advance_quantum() -> bool {
    if !arch::MULTICORE {
        return crate::sched::scheduler().should_preempt();
    }
    QUANTUM[current_cpu()].fetch_add(1, Ordering::Relaxed) % crate::sched::SCHED_QUANTUM as usize == 0
}
