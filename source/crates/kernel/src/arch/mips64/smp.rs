//! Secondary CPUs and the TLB mailbox on Loongson-3 virt.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::smp::{CPUS_ONLINE, CPU_COUNT};
use plan9_arch::mips64::{cpu, mmu, timer, MAX_CPUS};
use plan9_common::types::{PhysAddr, VirtAddr};

const FW_CFG: u64 = 0x1008_0100;
const IPI_BASE: u64 = 0x3ff0_1000;
const IPI_ENABLE: u64 = 0x04;
const IPI_SET: u64 = 0x08;
const IPI_CLEAR: u64 = 0x0c;
const IPI_MAILBOX: u64 = 0x20;
const TLB_IPI: u32 = 1;
pub const IPI_PENDING: u32 = 1 << 14;
pub const STACK_SIZE: usize = 128 * 1024;

static ONLINE_MASK: AtomicUsize = AtomicUsize::new(0);
static REVERSED_IPI_BANKS: AtomicBool = AtomicBool::new(false);
static TLB_ADDRESS: AtomicU64 = AtomicU64::new(0);
static TLB_GENERATION: AtomicUsize = AtomicUsize::new(0);
static TLB_SEEN: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
static TLB_IPI_ACKS: AtomicUsize = AtomicUsize::new(0);

pub(super) fn service_tlb() -> bool {
    let generation = TLB_GENERATION.load(Ordering::Acquire);
    let seen = &TLB_SEEN[cpu::cpu_id()];
    if generation != seen.load(Ordering::Relaxed) {
        mmu::invlpg(VirtAddr::new(TLB_ADDRESS.load(Ordering::Relaxed)));
        seen.store(generation, Ordering::Release);
        return true;
    }
    false
}

pub fn invalidate_page(root: PhysAddr, address: u64) {
    mmu::invlpg(VirtAddr::new(address));
    let current = cpu::cpu_id();
    // A CPU installs its next root and flushes its TLB before it releases
    // the kernel lock to run user code. Only CPUs using this root can have
    // cached the changed PTE when we hold that same lock.
    let online = ONLINE_MASK.load(Ordering::Acquire) & !(1 << current);
    let targets = (0..MAX_CPUS)
        .filter(|&id| online & (1 << id) != 0 && mmu::cpu_page_table(id) == root)
        .fold(0, |mask, id| mask | (1 << id));
    if targets == 0 {
        return;
    }

    TLB_ADDRESS.store(address, Ordering::Relaxed);
    let generation = TLB_GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    TLB_SEEN[current].store(generation, Ordering::Relaxed);
    TLB_GENERATION.store(generation, Ordering::Release);
    cpu::sync();
    for id in 0..MAX_CPUS {
        if targets & (1 << id) != 0 {
            unsafe { ipi_register(id, IPI_SET).write_volatile(TLB_IPI) };
        }
    }
    let start = timer::counter() as u32;
    while TLB_SEEN.iter().enumerate().any(|(id, seen)|
        targets & (1 << id) != 0 && seen.load(Ordering::Acquire) != generation)
    {
        assert!((timer::counter() as u32).wrapping_sub(start) < 400_000_000,
            "timed out waiting for MIPS64EL TLB shootdown");
        core::hint::spin_loop();
    }
}

pub(super) fn current_cpu() -> usize {
    cpu::cpu_id()
}

pub(super) fn is_online(id: usize) -> bool {
    id < MAX_CPUS && ONLINE_MASK.load(Ordering::Acquire) & (1 << id) != 0
}

pub(super) fn idle(now: u64) {
    while timer::ms_since_boot() == now {
        service_tlb();
        core::hint::spin_loop();
    }
}

fn ipi_register(id: usize, offset: u64) -> *mut u32 {
    let bank = if REVERSED_IPI_BANKS.load(Ordering::Acquire) {
        CPU_COUNT.load(Ordering::Relaxed) - 1 - id
    } else {
        id
    };
    mailbox_register(bank, offset)
}

fn mailbox_register(id: usize, offset: u64) -> *mut u32 {
    let address = IPI_BASE + (((id / 4) as u64) << 44) + (id % 4) as u64 * 0x100;
    mmu::mmio_phys_to_virt(address + offset) as *mut u32
}

fn detect_ipi_routing(boot: usize, count: usize) {
    // QEMU versions that create CPUs in descending order wire the MMIO
    // interrupt banks in reverse CPUNum order. Firmware still polls the
    // startup mailbox at its numbered address.
    let direct = unsafe { probe_ipi_bank(boot) };
    if !direct {
        assert!(unsafe { probe_ipi_bank(count - 1 - boot) }, "cannot route Loongson IPIs");
        REVERSED_IPI_BANKS.store(true, Ordering::Release);
    }
}

unsafe fn probe_ipi_bank(bank: usize) -> bool {
    mailbox_register(bank, IPI_ENABLE).write_volatile(TLB_IPI);
    mailbox_register(bank, IPI_SET).write_volatile(TLB_IPI);
    cpu::sync();
    let routed = cpu::read_cp0::<13, 0>() & u64::from(IPI_PENDING) != 0;
    mailbox_register(bank, IPI_CLEAR).write_volatile(TLB_IPI);
    cpu::sync();
    routed
}

fn enable_tlb_ipi(id: usize) {
    unsafe {
        // Firmware is finished with this bank. QEMU lowers IP6 only
        // when all pending bits have been cleared.
        ipi_register(id, IPI_ENABLE).write_volatile(TLB_IPI);
        ipi_register(id, IPI_CLEAR).write_volatile(u32::MAX);
        cpu::sync();
        cpu::write_cp0::<12, 0>(cpu::read_cp0::<12, 0>() | u64::from(IPI_PENDING));
    }
}

pub fn handle_tlb_ipi() {
    // Clear the interrupt before acknowledging the generation. A new
    // request can be sent as soon as the issuing CPU observes that ACK.
    unsafe { ipi_register(cpu::cpu_id(), IPI_CLEAR).write_volatile(u32::MAX) };
    cpu::sync();
    if service_tlb() {
        TLB_IPI_ACKS.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn tlb_ipi_acks() -> usize {
    TLB_IPI_ACKS.load(Ordering::Relaxed)
}

unsafe fn fw_config_cpus() -> usize {
    let selector = mmu::mmio_phys_to_virt(FW_CFG) as *mut u16;
    let data = mmu::mmio_phys_to_virt(FW_CFG + 8) as *const u8;
    selector.write_volatile(0);
    if [data.read_volatile(), data.read_volatile(), data.read_volatile(), data.read_volatile()] != *b"QEMU" {
        return 1;
    }
    selector.write_volatile(5u16.to_be());
    usize::from(u16::from_le_bytes([data.read_volatile(), data.read_volatile()])).clamp(1, MAX_CPUS)
}

pub fn start_aps() {
    unsafe extern "C" {
        fn mips_ap_start();
        static _mips_trap_stacks: u8;
    }
    let boot_cpu = cpu::cpu_id();
    let count = unsafe { fw_config_cpus() };
    CPU_COUNT.store(count, Ordering::Release);
    if count > 1 {
        detect_ipi_routing(boot_cpu, count);
        enable_tlb_ipi(boot_cpu);
    }
    ONLINE_MASK.store(1 << boot_cpu, Ordering::Release);
    let secondary = (0..count).filter(|&id| id != boot_cpu);
    for id in secondary.clone() {
        let stack_top = (&raw const _mips_trap_stacks as usize) + (id + 1) * STACK_SIZE;
        unsafe {
            let mail = mailbox_register(id, IPI_MAILBOX);
            for word in 1..8 {
                mail.add(word).write_volatile(0);
            }
            mail.add(2).write_volatile(stack_top as u32 & 0x1fff_ffff);
            cpu::sync();
            mail.write_volatile(mips_ap_start as *const () as u32);
            cpu::sync();
        }
    }
    let start = timer::ms_since_boot();
    while secondary.clone().any(|id| !is_online(id)) && timer::ms_since_boot().wrapping_sub(start) < 2_000 {
        core::hint::spin_loop();
    }
    for id in secondary {
        crate::serial::put_bytes(b"[smp] mips cpu ");
        crate::serial::put_hex_u32(id as u32);
        if is_online(id) {
            crate::serial::put_bytes(b" online\n");
        } else {
            crate::serial::put_bytes(b" startup timed out\n");
        }
    }
}

#[no_mangle]
extern "C" fn mips_ap_main() -> ! {
    let id = cpu::cpu_id();
    mmu::init_local();
    timer::init_timer();
    unsafe { mailbox_register(id, IPI_MAILBOX).write_volatile(0) };
    enable_tlb_ipi(id);
    CPUS_ONLINE.fetch_add(1, Ordering::Relaxed);
    ONLINE_MASK.fetch_or(1 << id, Ordering::Release);
    crate::smp::enter_kernel();
    crate::syscall::resume_next(None);
}
