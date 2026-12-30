//! Secondary CPUs and the user scheduler on the RISC-V and LoongArch virt machines.

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use plan9_arch::hal::{mmu, timer};
#[cfg(target_arch = "riscv64")]
use plan9_arch::riscv64::cpu;
#[cfg(target_arch = "loongarch64")]
use plan9_arch::loongarch64::cpu;
use plan9_common::types::PhysAddr;

use super::virt_platform::{fw_config_base, init_secondary, prepare_boot, prepare_frame, start_secondary};
pub(super) use super::virt_platform::service_tlb;
pub(crate) use super::virt_platform::invalidate_user_tlb;
#[cfg(target_arch = "loongarch64")]
pub(crate) use super::virt_platform::{handle_ipi, tlb_ipi_acks};

use crate::smp::{CPUS_ONLINE, CPU_COUNT};

pub(super) const MAX_CPUS: usize = 16;
const STACK_SIZE: usize = 128 * 1024;
const TRAP_BYTES: usize = 34 * 8;
const FP_BYTES: usize = 272;
const OFFLINE: u8 = 0;
const STARTING: u8 = 1;
const ONLINE: u8 = 2;

#[repr(align(4096))]
struct Stacks([[u8; STACK_SIZE]; MAX_CPUS]);

#[no_mangle]
static mut VIRT_CPU_STACKS: Stacks = Stacks([[0; STACK_SIZE]; MAX_CPUS]);
static STATE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(OFFLINE) }; MAX_CPUS];
static KERNEL_ROOT: AtomicUsize = AtomicUsize::new(0);
pub(super) static TLB_ACKS: AtomicUsize = AtomicUsize::new(0);

pub(super) fn current_cpu() -> usize {
    cpu::hart_id()
}

pub(super) fn is_online(id: usize) -> bool {
    STATE.get(id).is_some_and(|state| state.load(Ordering::Acquire) == ONLINE)
}

pub(crate) fn stack_range(id: usize) -> core::ops::Range<usize> {
    let start = unsafe { &raw const VIRT_CPU_STACKS.0 as usize } + id * STACK_SIZE;
    start..start + STACK_SIZE
}

fn frame_for(id: usize) -> usize {
    stack_range(id).end - TRAP_BYTES - FP_BYTES
}

#[no_mangle]
pub(crate) extern "C" fn virt_trap_frame() -> usize {
    frame_for(cpu::hart_id())
}

#[cfg(target_arch = "loongarch64")]
pub(crate) fn user_fp_address() -> *mut [u8; FP_BYTES] {
    (virt_trap_frame() + TRAP_BYTES) as *mut _
}

pub(crate) fn idle(now: u64) {
    // The scheduler runs with interrupts masked. Respond to outstanding
    // local invalidations while waiting for the next scheduling poll.
    while timer::ms_since_boot() == now {
        service_tlb();
        core::hint::spin_loop();
    }
}

pub(crate) fn use_kernel_root() {
    mmu::cr3_write(PhysAddr::new(KERNEL_ROOT.load(Ordering::Acquire) as u64));
}

pub(crate) fn start_scheduling() {
    cpu::cli();
    crate::smp::enter_kernel();
    let boot = cpu::hart_id();
    KERNEL_ROOT.store(mmu::cr3_read().as_u64() as usize, Ordering::Release);
    prepare_frame(boot, frame_for(boot));
    STATE[boot].store(ONLINE, Ordering::Release);
    let count = configured_cpus().max(boot + 1);
    CPU_COUNT.store(count, Ordering::Release);

    prepare_boot();

    for (id, state) in STATE.iter().enumerate().take(count).filter(|(id, _)| *id != boot) {
        let frame = frame_for(id);
        prepare_frame(id, frame);
        state.store(STARTING, Ordering::Release);
        if !start_secondary(id, frame) {
            state.store(OFFLINE, Ordering::Release);
        }
    }

    let start = timer::ms_since_boot();
    while STATE[..count].iter().any(|state| state.load(Ordering::Acquire) == STARTING)
        && timer::ms_since_boot().wrapping_sub(start) < 2_000
    {
        core::hint::spin_loop();
    }
    let mut online = 1;
    for (id, state) in STATE.iter().enumerate().take(count).filter(|(id, _)| *id != boot) {
        let _ = state.compare_exchange(STARTING, OFFLINE, Ordering::AcqRel, Ordering::Acquire);
        let started = is_online(id);
        online += usize::from(started);
        crate::serial::put_bytes(b"[smp] cpu ");
        crate::serial::put_hex_u32(id as u32);
        crate::serial::put_bytes(if started { b" online\n" } else { b" startup failed\n" });
    }
    CPUS_ONLINE.store(online, Ordering::Release);
}

fn configured_cpus() -> usize {
    let Some(base) = fw_config_base() else { return 1 };
    unsafe {
        let selector = (base + 8) as *mut u16;
        let data = base as *const u8;
        selector.write_volatile(0);
        let signature: [u8; 4] = core::array::from_fn(|_| data.read_volatile());
        if signature != *b"QEMU" {
            return 1;
        }
        selector.write_volatile(5u16.to_be());
        usize::from(u16::from_le_bytes([data.read_volatile(), data.read_volatile()])).clamp(1, MAX_CPUS)
    }
}

#[no_mangle]
extern "C" fn virt_secondary_main() -> ! {
    let id = cpu::hart_id();
    use_kernel_root();
    init_secondary();
    timer::set_oneshot(1);

    if STATE[id].compare_exchange(STARTING, ONLINE, Ordering::AcqRel, Ordering::Acquire).is_err() {
        cpu::hlt_loop();
    }
    crate::smp::enter_kernel();
    crate::syscall::resume_next(None);
}

pub(crate) fn invalidate_page(address: u64) {
    invalidate_user_tlb(Some(address));
}

pub(crate) fn tlb_acks() -> usize {
    TLB_ACKS.load(Ordering::Relaxed)
}

pub(super) fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::Relaxed)
}
