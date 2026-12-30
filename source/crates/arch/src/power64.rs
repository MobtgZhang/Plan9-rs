extern crate alloc;

use crate::arch_trait::{self, Arch, ContextArch, InterruptControl, TimerArch};

pub mod context;
pub mod cpu;
pub mod mmu;
#[path = "x86_64/paging.rs"]
pub mod paging;
pub mod switch_to_user;
pub mod timer;
pub mod uart;

struct Power64;

impl InterruptControl for Power64 {
    unsafe fn disable_interrupts(&self) { cpu::disable_interrupts(); }
    unsafe fn enable_interrupts(&self) { cpu::enable_interrupts(); }
    fn are_enabled(&self) -> bool { cpu::interrupts_enabled() }
}

impl TimerArch for Power64 {
    fn init_timer(&self) { timer::init_timer(); }
    fn current_tick(&self) -> u64 { timer::counter() }
}

impl ContextArch for Power64 {
    unsafe fn switch_to_user(&self, root: u64) -> ! {
        switch_to_user::switch_to_user(root)
    }
}

impl Arch for Power64 {
    fn name(&self) -> &'static str { "power64" }
    fn cpu_id(&self) -> usize { cpu::cpu_id() }
}

pub fn early_init() {
    unsafe {
        plan9_common::sync::set_cpu_id_provider(cpu::cpu_id);
        arch_trait::set_arch(0, alloc::boxed::Box::new(Power64));
    }
}

pub fn paging_init() {
    mmu::init();
}

pub fn random_word() -> Result<u64, i64> {
    const H_RANDOM: u64 = 0x300;
    const H_BUSY: i64 = 1;
    for _ in 0..10 {
        let (status, [word, _, _]) = hypercall(H_RANDOM, [0; 4]);
        match status {
            0 => return Ok(word),
            H_BUSY => core::hint::spin_loop(),
            error => return Err(error),
        }
    }
    Err(H_BUSY)
}

pub fn set_dma_page(liobn: u32, address: u64, entry: u64) -> bool {
    const H_PUT_TCE: u64 = 0x20;
    hypercall(H_PUT_TCE, [u64::from(liobn), address, entry, 0]).0 == 0
}

/// # Safety
/// `packet` must hold a valid, writable big-endian RTAS packet in real memory.
pub unsafe fn qemu_rtas(packet: *mut u32) -> bool {
    const QEMU_H_RTAS: u64 = 0xf000;
    hypercall(QEMU_H_RTAS, [packet as u64, 0, 0, 0]).0 == 0
}

/// # Safety
/// `address` must be mapped PCI MMIO supporting a naturally aligned access of `size` bytes.
pub unsafe fn pci_mmio_read(address: u64, size: u64) -> u64 {
    const H_LOGICAL_CI_LOAD: u64 = 0x3c;
    let (status, [value, ..]) = hypercall(H_LOGICAL_CI_LOAD, [size, address, 0, 0]);
    if status == 0 { value } else { u64::MAX }
}

/// # Safety
/// `address` must be mapped PCI MMIO supporting a naturally aligned access of `size` bytes.
pub unsafe fn pci_mmio_write(address: u64, size: u64, value: u64) {
    const H_LOGICAL_CI_STORE: u64 = 0x40;
    hypercall(H_LOGICAL_CI_STORE, [size, address, value, 0]);
}

pub(crate) fn hypercall(operation: u64, args: [u64; 4]) -> (i64, [u64; 3]) {
    let status: i64;
    let first: u64;
    let second: u64;
    let third: u64;
    unsafe {
        core::arch::asm!(
            "sc 1",
            inlateout("r3") operation => status,
            inlateout("r4") args[0] => first,
            inlateout("r5") args[1] => second,
            inlateout("r6") args[2] => third,
            inlateout("r7") args[3] => _,
            lateout("r0") _, lateout("r8") _, lateout("r9") _, lateout("r10") _,
            lateout("r11") _, lateout("r12") _, options(nostack),
        );
    }
    (status, [first, second, third])
}
