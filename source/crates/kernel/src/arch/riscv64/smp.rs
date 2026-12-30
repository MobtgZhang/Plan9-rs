//! OpenSBI hart startup and remote fences on RISC-V virt.

use core::sync::atomic::Ordering;
use plan9_arch::hal::mmu;
use plan9_arch::riscv64::cpu;
use plan9_common::types::VirtAddr;

use super::smp::{cpu_count, is_online, MAX_CPUS, TLB_ACKS};

#[no_mangle]
static mut riscv_boot_hart: usize = usize::MAX;

fn hardware_hart(id: usize) -> usize {
    let boot = unsafe { riscv_boot_hart };
    match id {
        0 => boot,
        id if id == boot => 0,
        id => id,
    }
}

pub(super) fn start_secondary(id: usize, frame: usize) -> bool {
    unsafe extern "C" {
        fn riscv_secondary_start();
    }
    cpu::fence_rw();
    cpu::sbi_hart_start(hardware_hart(id), riscv_secondary_start as *const () as usize, frame) == 0
}

pub(super) fn service_tlb() {}

fn remote_harts() -> usize {
    let current = cpu::hart_id();
    (0..cpu_count()).filter(|&id| id != current && is_online(id))
        .fold(0, |mask, id| mask | (1usize << hardware_hart(id)))
}

pub(super) fn sync_text() {
    cpu::fence_i();
    let harts = remote_harts();
    if harts != 0 {
        cpu::fence_rw();
        assert_eq!(cpu::sbi_remote_fence_i(harts), 0, "RISC-V remote instruction fence");
    }
}

pub(crate) fn invalidate_user_tlb(address: Option<u64>) {
    match address {
        Some(address) => mmu::invlpg(VirtAddr::new(address)),
        None => mmu::flush_tlb(),
    }
    let harts = remote_harts();
    if harts != 0 {
        cpu::fence_rw();
        assert_eq!(cpu::sbi_remote_sfence_vma(harts, address), 0, "RISC-V remote TLB fence");
        TLB_ACKS.fetch_add(harts.count_ones() as usize, Ordering::Relaxed);
    }
}

pub(super) fn fw_config_base() -> Option<usize> {
    // The UEFI handoff names the boot hart, which the scheduler calls CPU 0.
    (unsafe { riscv_boot_hart } < MAX_CPUS).then_some(0x1010_0000)
}

pub(super) fn prepare_boot() {}

pub(super) fn prepare_frame(id: usize, frame: usize) {
    unsafe { (frame as *mut usize).write(id) };
}

pub(super) fn init_secondary() {
    unsafe {
        if crate::arch::userfp::available() {
            plan9_arch::riscv64::context::init_fpu();
        }
        cpu::enable_timer_interrupts();
    }
}
