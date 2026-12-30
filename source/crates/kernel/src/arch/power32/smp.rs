//! Secondary e500mc startup and cross-CPU user TLB invalidation.

use core::sync::atomic::{AtomicUsize, Ordering};

use plan9_arch::power32::{booke, cpu, timer};

use super::epapr::{configure_cpu, map_uart, SPIN_MMIO};

const MAX_CPUS: usize = booke::MAX_CPUS;
const STACK_SIZE: usize = 128 * 1024;
const STARTING: usize = 1;
const ONLINE: usize = 2;

#[repr(align(16))]
struct Stack([u8; STACK_SIZE]);

static mut STACKS: [Stack; MAX_CPUS - 1] = [const { Stack([0; STACK_SIZE]) }; MAX_CPUS - 1];
static mut RELEASE: [u64; MAX_CPUS] = [0; MAX_CPUS];
static STATE: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static GENERATION: AtomicUsize = AtomicUsize::new(0);
static SEEN: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static ACKS: AtomicUsize = AtomicUsize::new(0);

pub(crate) use booke::cpu_id as current_cpu;

pub(crate) fn is_online(id: usize) -> bool {
    id == 0 || STATE.get(id).is_some_and(|state| state.load(Ordering::Acquire) == ONLINE)
}

pub(crate) fn stack_range(id: usize) -> core::ops::Range<usize> {
    let start = unsafe { (&raw const STACKS[id - 1].0) as usize };
    start..start + STACK_SIZE
}

pub(super) unsafe fn configure(release: &[u64; MAX_CPUS]) {
    (&raw mut RELEASE).write(*release);
}

pub(crate) fn start_scheduling() {
    cpu::disable_interrupts();
    crate::smp::enter_kernel();
    if !booke::active() {
        return;
    }
    // Only the boot CPU accesses the immutable ePAPR release addresses.
    let addresses = unsafe { (&raw const RELEASE).read() };
    let count = addresses.iter().rposition(|&address| address != 0).map_or(1, |id| id + 1);
    crate::smp::CPU_COUNT.store(count, Ordering::Release);
    for (id, &address) in addresses.iter().enumerate().take(count).skip(1) {
        if address != 0 && address & 31 == 0 {
            STATE[id].store(STARTING, Ordering::Release);
            unsafe { start_cpu(address, id) };
        }
    }

    let start = timer::ms_since_boot();
    while STATE[1..count].iter().any(|state| state.load(Ordering::Acquire) == STARTING)
        && timer::ms_since_boot().wrapping_sub(start) < 2_000
    {
        core::hint::spin_loop();
    }
    let mut online = 1;
    for (id, state) in STATE.iter().enumerate().take(count).skip(1) {
        let _ = state.compare_exchange(STARTING, 0, Ordering::AcqRel, Ordering::Acquire);
        let started = is_online(id);
        online += usize::from(started);
        crate::serial::put_bytes(b"[smp] cpu ");
        crate::serial::put_hex_u32(id as u32);
        crate::serial::put_bytes(if started { b" online\n" } else { b" startup failed\n" });
    }
    crate::smp::CPUS_ONLINE.store(online, Ordering::Release);
}

unsafe fn start_cpu(address: u64, id: usize) {
    unsafe extern "C" { static power32_secondary_entry: u8; }
    booke::map_kernel(3, SPIN_MMIO, address & !0xfff, 4096, true);
    let table = (SPIN_MMIO as u64 + (address & 0xfff)) as *mut u32;
    let entry = &raw const power32_secondary_entry as u32;
    assert!(entry < 64 * 1024 * 1024);
    let stack = stack_range(id).end as u32;
    assert!(stack <= 64 * 1024 * 1024);
    table.add(2).write_volatile(0);
    table.add(3).write_volatile(stack);
    table.write_volatile(0);
    cpu::sync();
    // The low entry word releases the CPU. Its initial 64 MiB mapping includes
    // both the entry point and the private stack passed in r3.
    table.add(1).write_volatile(entry);
    cpu::sync();
}

#[no_mangle]
unsafe extern "C" fn power32_secondary(stack: u32) -> ! {
    booke::map_kernel(1, 0, 0, 1024 * 1024 * 1024, false);
    map_uart();
    super::pci::map_booke_window();
    configure_cpu(stack);
    timer::init_timer();
    let id = current_cpu();
    if STATE[id].compare_exchange(STARTING, ONLINE, Ordering::AcqRel, Ordering::Acquire).is_err() {
        crate::entry::hlt_loop();
    }
    crate::smp::enter_kernel();
    crate::syscall::resume_next(None)
}

pub(crate) fn idle(now: u64) {
    while timer::ms_since_boot() == now {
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
        booke::flush_user();
        SEEN[id].store(generation, Ordering::Release);
    }
}

pub(crate) fn invalidate_tlb() {
    if !booke::active() {
        plan9_arch::power32::mmu::flush_tlb();
        return;
    }
    booke::flush_user();
    let current = current_cpu();
    let generation = GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    SEEN[current].store(generation, Ordering::Relaxed);
    GENERATION.store(generation, Ordering::Release);

    let targets = (0..MAX_CPUS).filter(|&id| id != current && is_online(id));
    let start = timer::ms_since_boot();
    while targets.clone().any(|id| SEEN[id].load(Ordering::Acquire) != generation) {
        assert!(timer::ms_since_boot().wrapping_sub(start) < 2_000, "PPC32 TLB shootdown timed out");
        core::hint::spin_loop();
    }
    ACKS.fetch_add(targets.count(), Ordering::Relaxed);
}
