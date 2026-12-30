//! Protected-mode AP entry and local timer calibration against the 8254.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use plan9_arch::{hal::paging::PAGESIZE, i386::{cpu, interrupts}};

use super::{APIC_IDS, AP_MAILBOX, AP_STACK_BASES, AP_STACK_BYTES, AP_TRAMPOLINE, CPUS_ONLINE, KERNEL_ROOT, ONLINE,
    lapic_read, lapic_write, start_processor};

core::arch::global_asm!(include_str!("ia32-ap.S"));

unsafe extern "C" {
    static ia32_ap_start: u8;
    static ia32_ap_end: u8;
}

const TIMER_LVT: usize = 0x320;
const TIMER_INITIAL: usize = 0x380;
const TIMER_CURRENT: usize = 0x390;
const TIMER_DIVIDE: usize = 0x3e0;
const LVT_MASKED: u32 = 1 << 16;
const TIMER_PERIODIC: u32 = 1 << 17;
const DIVIDE_BY_16: u32 = 3;
const TIMER_VECTOR: u32 = interrupts::APIC_TIMER_VECTOR as u32;

static TIMER_COUNT: AtomicU32 = AtomicU32::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);

pub(super) fn counter() -> u64 {
    unsafe { core::arch::x86::_rdtsc() }
}

pub(super) fn tsc_frequency() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

pub(super) fn prepare(lapic: usize) -> bool {
    // Keep the BSP in virtual-wire mode for the legacy PIT and keyboard.
    lapic_write(0xf0, (1 << 8) | u32::from(interrupts::APIC_SPURIOUS_VECTOR));
    lapic_write(0x350, 7 << 8);
    lapic_write(0x80, 0);
    cpu::set_local_apic(lapic);

    // Channel 2 is independent of the periodic clock on channel 0.
    // Count one 10 ms interval without enabling interrupts or the speaker.
    let speaker = cpu::inb(0x61);
    cpu::outb(0x61, speaker & !3);
    cpu::outb(0x43, 0xb0);
    let divisor = 11_932u16;
    for byte in divisor.to_le_bytes() {
        cpu::outb(0x42, byte);
    }
    lapic_write(TIMER_DIVIDE, DIVIDE_BY_16);
    lapic_write(TIMER_LVT, LVT_MASKED | TIMER_VECTOR);
    lapic_write(TIMER_INITIAL, u32::MAX);
    let start = counter();
    cpu::outb(0x61, (speaker & !2) | 1);
    while cpu::inb(0x61) & (1 << 5) == 0 {
        if counter().wrapping_sub(start) > 5_000_000_000 {
            lapic_write(TIMER_INITIAL, 0);
            cpu::outb(0x61, speaker);
            return false;
        }
        core::hint::spin_loop();
    }
    let elapsed = counter().wrapping_sub(start);
    let timer_count = u32::MAX - lapic_read(TIMER_CURRENT);
    lapic_write(TIMER_INITIAL, 0);
    cpu::outb(0x61, speaker);
    if timer_count == 0 || elapsed == 0 {
        return false;
    }
    TIMER_COUNT.store(timer_count, Ordering::Relaxed);
    TSC_HZ.store(elapsed.saturating_mul(100), Ordering::Relaxed);

    let start = &raw const ia32_ap_start;
    let size = (&raw const ia32_ap_end as usize) - start as usize;
    assert!(size < (AP_MAILBOX - AP_TRAMPOLINE) as usize);
    unsafe { core::ptr::copy_nonoverlapping(start, AP_TRAMPOLINE as *mut u8, size) };
    true
}

pub(super) fn start_ap(apic_id: u8, logical_id: u8) -> bool {
    let Some(stack) = crate::vm::alloc_frames(AP_STACK_BYTES / PAGESIZE) else { return false };
    let base = crate::vm::boot_memory_virt(stack.as_u64()).as_u64();
    let top = base + AP_STACK_BYTES as u64;
    AP_STACK_BASES[usize::from(logical_id)].store(base as usize, Ordering::Release);
    let mailbox = AP_MAILBOX as *mut u8;
    static GDT: [u64; 3] = [0, 0x00cf_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
    unsafe {
        (mailbox.add(0x08) as *mut u32).write_volatile(top as u32);
        (mailbox.add(0x10) as *mut u32).write_volatile(ap_main as *const () as u32);
        (mailbox.add(0x18) as *mut u32).write_volatile(KERNEL_ROOT.load(Ordering::Relaxed) as u32);
        (mailbox.add(0x28) as *mut u16).write_volatile((size_of_val(&GDT) - 1) as u16);
        (mailbox.add(0x2a) as *mut u32).write_unaligned(GDT.as_ptr() as u32);
        (mailbox.add(0x30) as *mut u32).write_volatile(u32::from(logical_id));
    }
    APIC_IDS[usize::from(logical_id)].store(apic_id, Ordering::Release);
    cpu::set_cpu_id(apic_id, logical_id);
    start_processor(apic_id, logical_id)
}

extern "C" fn ap_main(id: usize, stack: u32) -> ! {
    // Do not accept the local timer or a TLB shootdown while the AP is still
    // installing its private descriptor tables and loading the shared IDT.
    unsafe { core::arch::asm!("cli", options(nostack, preserves_flags)) };
    unsafe {
        interrupts::install_cpu(id, stack);
        crate::arch::userfp::init_boot();
    }
    lapic_write(0xf0, (1 << 8) | u32::from(interrupts::APIC_SPURIOUS_VECTOR));
    lapic_write(0x80, 0);
    lapic_write(0x350, LVT_MASKED);
    lapic_write(0x360, LVT_MASKED);
    lapic_write(TIMER_DIVIDE, DIVIDE_BY_16);
    lapic_write(TIMER_LVT, TIMER_PERIODIC | TIMER_VECTOR);
    lapic_write(TIMER_INITIAL, TIMER_COUNT.load(Ordering::Relaxed));
    CPUS_ONLINE.fetch_add(1, Ordering::SeqCst);
    ONLINE[id].store(true, Ordering::Release);

    while !super::scheduling() {
        super::idle();
    }
    crate::smp::enter_kernel();
    crate::syscall::resume_next(None);
}
