//! Firmware-started sun4v CPUs and completion of remote user TLB demaps.

use alloc::alloc::{alloc_zeroed, Layout};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use plan9_arch::sparc64::{cpu, mmu, sun4v, timer};

pub(crate) const MAX_CPUS: usize = 32;
const STACK_SIZE: usize = 128 * 1024;

#[no_mangle]
static sparc_sun4v_stack_tops: [AtomicUsize; MAX_CPUS] =
    [const { AtomicUsize::new(0) }; MAX_CPUS];
static ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static GENERATION: AtomicUsize = AtomicUsize::new(0);
static SEEN: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static ACKS: AtomicUsize = AtomicUsize::new(0);

pub(crate) use sun4v::cpu_id as current_cpu;

pub(crate) fn is_online(id: usize) -> bool {
    id == 0 || ONLINE.get(id).is_some_and(|state| state.load(Ordering::Acquire))
}

pub(crate) fn stack_range() -> Option<Range<usize>> {
    let top = sparc_sun4v_stack_tops[current_cpu()].load(Ordering::Relaxed);
    (top != 0).then(|| top - STACK_SIZE..top)
}

pub(super) fn configure(cpus: usize) {
    assert!((1..=MAX_CPUS).contains(&cpus));
    crate::smp::CPU_COUNT.store(cpus, Ordering::Release);
}

pub(crate) fn start_scheduling() {
    cpu::disable_interrupts();
    crate::smp::enter_kernel();
    if !sun4v::active() {
        return;
    }
    // Firmware starts the other CPUs on a stackless assembly loop.
    unsafe { plan9_common::sync::set_cpu_id_provider(current_cpu) };
    let count = crate::smp::cpu_count();
    let layout = Layout::from_size_align(STACK_SIZE, 16).unwrap();
    for stack in &sparc_sun4v_stack_tops[1..count] {
        let base = unsafe { alloc_zeroed(layout) };
        assert!(!base.is_null(), "sun4v secondary stack allocation failed");
        stack.store(base as usize + STACK_SIZE, Ordering::Release);
    }
    let start = timer::ms_since_boot();
    while !(1..count).all(is_online) {
        assert!(timer::ms_since_boot().wrapping_sub(start) < 2000, "sun4v secondary startup timed out");
        core::hint::spin_loop();
    }
    for id in 1..count {
        crate::serial::put_bytes(b"[smp] cpu ");
        crate::serial::put_hex_u32(id as u32);
        crate::serial::put_bytes(b" online\n");
    }
    crate::smp::CPUS_ONLINE.store(count, Ordering::Release);
}

#[no_mangle]
extern "C" fn sparc_sun4v_secondary() -> ! {
    let id = current_cpu();
    timer::init_timer();
    ONLINE[id].store(true, Ordering::Release);
    crate::smp::enter_kernel();
    crate::syscall::resume_next(None)
}

pub(crate) fn idle(now: u64) {
    while timer::ms_since_boot() == now {
        service_tlb();
        core::hint::spin_loop();
    }
}

pub(crate) fn tlb_acks() -> u64 {
    ACKS.load(Ordering::Relaxed) as u64
}

pub(crate) fn service_tlb() {
    let id = current_cpu();
    let generation = GENERATION.load(Ordering::Acquire);
    if SEEN[id].load(Ordering::Relaxed) != generation {
        mmu::flush_tlb();
        SEEN[id].store(generation, Ordering::Release);
    }
}

pub(crate) fn invalidate_tlb() {
    let current = current_cpu();
    let generation = GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    GENERATION.store(generation, Ordering::Release);
    service_tlb();
    let targets = (0..crate::smp::cpu_count()).filter(|&id| id != current && is_online(id));
    let start = timer::ms_since_boot();
    while targets.clone().any(|id| SEEN[id].load(Ordering::Acquire) != generation) {
        assert!(timer::ms_since_boot().wrapping_sub(start) < 2000, "sun4v remote TLB demap timed out");
        core::hint::spin_loop();
    }
    ACKS.fetch_add(targets.count(), Ordering::Relaxed);
}
