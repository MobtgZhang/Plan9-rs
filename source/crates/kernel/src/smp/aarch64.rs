//! Secondary CPU bring-up on the QEMU virt GICv2 platform.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use plan9_arch::aarch64::{cpu, timer};

use super::{CPUS_ONLINE, CPU_COUNT};

// GICv2 supports up to eight CPUs on one virt affinity cluster.
const MAX_CPUS: usize = 8;
const STACK_SIZE: usize = 256 * 1024;
const FW_CFG: usize = 0x0902_0000;
const PSCI_CPU_ON_64: u64 = 0xc400_0003;

const OFFLINE: u8 = 0;
const STARTING: u8 = 1;
const ONLINE: u8 = 2;

#[repr(align(16))]
struct Stacks([[u8; STACK_SIZE]; MAX_CPUS - 1]);

static mut STACKS: Stacks = Stacks([[0; STACK_SIZE]; MAX_CPUS - 1]);
static STATE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(OFFLINE) }; MAX_CPUS];
static NEXT_TICKET: AtomicUsize = AtomicUsize::new(0);
static SERVING: AtomicUsize = AtomicUsize::new(0);
static SCHEDULING: AtomicBool = AtomicBool::new(false);
static CLOCK_PENDING: AtomicBool = AtomicBool::new(false);
static QUANTUM: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];

pub(super) fn is_online(id: usize) -> bool {
    STATE.get(id).is_some_and(|state| state.load(Ordering::Acquire) == ONLINE)
}

pub(crate) fn enter_kernel() {
    let ticket = NEXT_TICKET.fetch_add(1, Ordering::Relaxed);
    if SERVING.load(Ordering::Acquire) == ticket {
        return;
    }
    let start = timer::counter();
    while SERVING.load(Ordering::Acquire) != ticket {
        core::hint::spin_loop();
    }
    super::record_lock_wait(timer::counter().wrapping_sub(start));
}

pub(crate) fn leave_kernel() {
    SERVING.fetch_add(1, Ordering::Release);
}

pub(crate) fn advance_quantum() -> bool {
    QUANTUM[cpu::cpu_id()].fetch_add(1, Ordering::Relaxed)
        % crate::sched::SCHED_QUANTUM as usize == 0
}

pub(crate) fn idle() {
    // EL1 timer interrupts only acknowledge the private comparator and
    // publish a pending clock tick while CPUs are waiting outside the lock.
    unsafe { core::arch::asm!("msr daifclr, #2", "wfi", "msr daifset, #2", options(nostack)) };
}

pub(crate) fn clock_interrupt() {
    if cpu::cpu_id() == 0 {
        CLOCK_PENDING.store(true, Ordering::Relaxed);
        if !SCHEDULING.load(Ordering::Relaxed) {
            account_clock();
        }
    }
}

pub(crate) fn account_clock() {
    if CLOCK_PENDING.swap(false, Ordering::Relaxed) {
        crate::sched::scheduler().timer_tick();
    }
}

pub(crate) fn stack_range() -> Option<core::ops::Range<usize>> {
    let id = cpu::cpu_id();
    if !(1..MAX_CPUS).contains(&id) {
        return None;
    }
    let start = unsafe { (&raw const STACKS.0 as usize) + (id - 1) * STACK_SIZE };
    Some(start..start + STACK_SIZE)
}

fn configured_cpus() -> usize {
    unsafe {
        let select = (FW_CFG + 8) as *mut u16;
        let data = FW_CFG as *const u8;
        select.write_volatile(0);
        let signature: [u8; 4] = core::array::from_fn(|_| data.read_volatile());
        if signature != *b"QEMU" {
            return 1;
        }
        select.write_volatile(5u16.to_be());
        usize::from(u16::from_le_bytes([data.read_volatile(), data.read_volatile()]))
            .clamp(1, MAX_CPUS)
    }
}

fn cpu_on(id: usize, stack_top: usize) -> i64 {
    unsafe extern "C" {
        fn aarch64_secondary_start();
    }
    let result: u64;
    unsafe {
        // QEMU virt's default EL1 firmware uses the HVC PSCI conduit.
        core::arch::asm!(
            "hvc #0",
            inlateout("x0") PSCI_CPU_ON_64 => result,
            in("x1") id,
            in("x2") aarch64_secondary_start as *const (),
            in("x3") stack_top,
            clobber_abi("C"),
            options(nostack),
        );
    }
    result as i64
}

pub(crate) fn start_scheduling() {
    cpu::cli();
    // The read-only EL0 thread ID reports the CPU executing user code.
    plan9_arch::write_sysreg!("TPIDRRO_EL0", cpu::cpu_id());
    enter_kernel();
    SCHEDULING.store(true, Ordering::Relaxed);
    STATE[cpu::cpu_id()].store(ONLINE, Ordering::Relaxed);
    let count = configured_cpus();
    CPU_COUNT.store(count, Ordering::Relaxed);
    for (id, state) in STATE.iter().enumerate().take(count).skip(1) {
        let stack_top = unsafe { (&raw mut STACKS.0 as usize) + id * STACK_SIZE };
        state.store(STARTING, Ordering::Release);
        cpu::dsb_sy();
        if cpu_on(id, stack_top) != 0 {
            state.store(OFFLINE, Ordering::Relaxed);
        }
    }

    let deadline = timer::ms_since_boot() + 2_000;
    let secondary = &STATE[1..count];
    while secondary.iter().any(|state| state.load(Ordering::Acquire) == STARTING)
        && timer::ms_since_boot() < deadline
    {
        core::hint::spin_loop();
    }
    let mut online = 1;
    for (offset, state) in secondary.iter().enumerate() {
        // A late CPU must park rather than entering the scheduler after
        // the boot CPU reports that its startup failed.
        let _ = state.compare_exchange(STARTING, OFFLINE, Ordering::AcqRel, Ordering::Acquire);
        let started = state.load(Ordering::Acquire) == ONLINE;
        online += usize::from(started);
        crate::serial::put_bytes(b"[smp] aarch64 cpu ");
        crate::serial::put_hex_u32((offset + 1) as u32);
        crate::serial::put_bytes(if started { b" online\n" } else { b" startup failed\n" });
    }
    CPUS_ONLINE.store(online, Ordering::Release);
}

#[no_mangle]
extern "C" fn aarch64_secondary_main() -> ! {
    unsafe { plan9_arch::aarch64::init_secondary_mmu() };
    plan9_arch::write_sysreg!("TPIDRRO_EL0", cpu::cpu_id());
    timer::init_timer();
    crate::trap::init_local_interrupts_aarch64();
    timer::set_oneshot(1);
    let Some(state) = STATE.get(cpu::cpu_id()) else { cpu::hlt_loop() };
    if state.compare_exchange(STARTING, ONLINE, Ordering::Release, Ordering::Relaxed).is_err() {
        timer::init_timer();
        cpu::hlt_loop();
    }
    enter_kernel();
    crate::syscall::resume_next(None)
}
