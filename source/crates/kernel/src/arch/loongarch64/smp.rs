//! IOCSR mailbox startup and cross-CPU cache fences on LoongArch virt.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use plan9_arch::hal::{mmu, timer};
use plan9_arch::loongarch64::cpu;

use super::smp::{cpu_count, is_online, MAX_CPUS, TLB_ACKS};

const IPI_PENDING: u64 = 1 << 12;
const FENCE_IPI: u32 = 1;
const BLOCKING: u32 = 1 << 31;
static GENERATION: AtomicUsize = AtomicUsize::new(0);
static SEEN: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static SYNC_TEXT: AtomicBool = AtomicBool::new(false);
static TLB_IPI_ACKS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn tlb_ipi_acks() -> usize {
    TLB_IPI_ACKS.load(Ordering::Relaxed)
}

fn iocsr_write32(reg: usize, value: u32) {
    unsafe { core::arch::asm!("iocsrwr.w {value}, {reg}", value = in(reg) value, reg = in(reg) reg, options(nostack)) };
}

fn mailbox(id: usize, number: usize, value: usize) {
    for half in [1, 0] {
        let command = ((value >> (32 * half)) & 0xffff_ffff) << 32
            | BLOCKING as usize | (id << 16) | ((number * 2 + half) << 2);
        unsafe {
            core::arch::asm!("iocsrwr.d {value}, {reg}", value = in(reg) command, reg = in(reg) 0x1048usize, options(nostack));
        }
    }
}

fn send_ipi(id: usize, action: u32) {
    iocsr_write32(0x1040, BLOCKING | ((id as u32) << 16) | action);
}

pub(super) fn start_secondary(id: usize, _frame: usize) -> bool {
    unsafe extern "C" {
        fn loongarch_secondary_start();
    }
    cpu::dbar();
    mailbox(id, 0, loongarch_secondary_start as *const () as usize);
    send_ipi(id, 0);
    true
}

fn enable_ipi() {
    use cpu::{csr, csr_read, csr_write};
    iocsr_write32(0x100c, u32::MAX);
    iocsr_write32(0x1004, FENCE_IPI);
    csr_write::<{ csr::ECFG }>(csr_read::<{ csr::ECFG }>() | IPI_PENDING);
}

fn service_pending_fence(in_interrupt: bool) {
    let generation = GENERATION.load(Ordering::Acquire);
    let seen = &SEEN[cpu::hart_id()];
    if seen.load(Ordering::Relaxed) == generation {
        return;
    }
    if SYNC_TEXT.load(Ordering::Relaxed) {
        cpu::ibar();
    } else {
        mmu::flush_tlb();
        TLB_ACKS.fetch_add(1, Ordering::Relaxed);
        if in_interrupt {
            TLB_IPI_ACKS.fetch_add(1, Ordering::Relaxed);
        }
    }
    seen.store(generation, Ordering::Release);
}

pub(super) fn service_tlb() {
    service_pending_fence(false);
}

pub(crate) fn handle_ipi(estat: u64) -> bool {
    if estat & IPI_PENDING == 0 {
        return false;
    }
    // Clear the interrupt before acknowledgement, so a later request is
    // never cleared by the completion of the current one.
    iocsr_write32(0x100c, FENCE_IPI);
    cpu::dbar();
    service_pending_fence(true);
    true
}

pub(crate) fn invalidate_user_tlb(_address: Option<u64>) {
    mmu::flush_tlb();
    fence_peers(false);
}

pub(super) fn sync_text() {
    cpu::dbar();
    cpu::ibar();
    fence_peers(true);
}

fn fence_peers(sync_text: bool) {
    let current = cpu::hart_id();
    let targets = (0..cpu_count()).filter(|&id| id != current && is_online(id));
    if targets.clone().next().is_none() {
        return;
    }
    let generation = GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    SYNC_TEXT.store(sync_text, Ordering::Relaxed);
    SEEN[current].store(generation, Ordering::Relaxed);
    GENERATION.store(generation, Ordering::Release);
    cpu::dbar();
    for id in targets.clone() {
        send_ipi(id, FENCE_IPI.trailing_zeros());
    }
    let start = timer::ms_since_boot();
    while targets.clone().any(|id| SEEN[id].load(Ordering::Acquire) != generation) {
        assert!(timer::ms_since_boot().wrapping_sub(start) < 2_000, "LoongArch remote fence timed out");
        core::hint::spin_loop();
    }
}

pub(super) fn fw_config_base() -> Option<usize> {
    Some(mmu::mmio_phys_to_virt(0x1e02_0000) as usize)
}

pub(super) fn prepare_boot() {
    enable_ipi();
}

pub(super) fn prepare_frame(_id: usize, _frame: usize) {}

pub(super) fn init_secondary() {
    timer::init_timer();
    timer::clear_interrupt();
    enable_ipi();
}
