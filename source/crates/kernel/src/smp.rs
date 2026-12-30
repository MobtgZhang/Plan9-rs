//! SMP bring-up.
//!
//! AMD64 enumerates the CPUs from the ACPI MADT, then wakes the application
//! processors through the classic INIT + SIPI handshake.  Each AP runs the
//! 16-bit real-mode trampoline copied to the low-memory page at
//! `AP_TRAMPOLINE` (see `arch::x86_64::ap_trampoline.S`), which switches on
//! paging with a fresh AP page table and calls [`ap_main`] in long mode.
//!
//! MIPS64EL uses its boot mailbox. AArch64 starts QEMU virt CPUs via PSCI.
//! Secondary CPUs run user processes and service TLB invalidations.

use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(target_arch = "x86_64", target_arch = "mips64", target_arch = "aarch64"))]
use core::sync::atomic::AtomicU64;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, AtomicU8};
#[cfg(target_arch = "x86_64")]
use crate::plan9_arch::hal::{idt, mmu, paging::PAGESIZE};

#[cfg(target_arch = "x86_64")]
static LAPIC_BASE: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_arch = "x86_64")]
static ONLINE: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];
#[cfg(target_arch = "x86_64")]
static APIC_IDS: [AtomicU8; 256] = [const { AtomicU8::new(0) }; 256];
#[cfg(target_arch = "x86_64")]
static TLB_ADDRESS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static TLB_GENERATION: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static TLB_SEEN: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
#[cfg(target_arch = "x86_64")]
static NEXT_TICKET: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_arch = "x86_64")]
static SERVING: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_arch = "x86_64")]
static SCHEDULING: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static QUANTUM: [AtomicUsize; 256] = [const { AtomicUsize::new(0) }; 256];
#[cfg(target_arch = "x86_64")]
static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);

#[cfg(any(target_arch = "x86_64", target_arch = "mips64", target_arch = "aarch64"))]
static LOCK_WAITS: AtomicU64 = AtomicU64::new(0);
#[cfg(any(target_arch = "x86_64", target_arch = "mips64", target_arch = "aarch64"))]
static LOCK_WAIT_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(any(target_arch = "x86_64", target_arch = "mips64", target_arch = "aarch64"))]
static LOCK_MAX_WAIT_TICKS: AtomicU64 = AtomicU64::new(0);

#[cfg(any(target_arch = "x86_64", target_arch = "mips64", target_arch = "aarch64"))]
fn record_lock_wait(ticks: u64) {
    LOCK_WAITS.fetch_add(1, Ordering::Relaxed);
    LOCK_WAIT_TICKS.fetch_add(ticks, Ordering::Relaxed);
    LOCK_MAX_WAIT_TICKS.fetch_max(ticks, Ordering::Relaxed);
}

#[cfg(any(target_arch = "x86_64", target_arch = "mips64", target_arch = "aarch64"))]
pub(crate) fn lock_wait_stats() -> [u64; 4] {
    #[cfg(target_arch = "x86_64")]
    let frequency = plan9_arch::x86_64::timer::frequency();
    #[cfg(target_arch = "mips64")]
    let frequency = plan9_arch::mips64::timer::frequency();
    #[cfg(target_arch = "aarch64")]
    let frequency = plan9_arch::aarch64::timer::frequency();
    [
        LOCK_WAITS.load(Ordering::Relaxed),
        LOCK_WAIT_TICKS.load(Ordering::Relaxed),
        LOCK_MAX_WAIT_TICKS.load(Ordering::Relaxed),
        frequency,
    ]
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn enter_kernel() {
    use plan9_arch::x86_64::timer::counter;

    let ticket = NEXT_TICKET.fetch_add(1, Ordering::Relaxed);
    if SERVING.load(Ordering::Acquire) == ticket {
        return;
    }
    let start = counter();
    while SERVING.load(Ordering::Acquire) != ticket {
        service_tlb();
        core::hint::spin_loop();
    }
    record_lock_wait(counter().saturating_sub(start));
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn leave_kernel() {
    SERVING.fetch_add(1, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn scheduling() -> bool {
    SCHEDULING.load(Ordering::Acquire)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn start_scheduling() {
    unsafe { core::arch::asm!("cli", options(nostack)) };
    enter_kernel();
    SCHEDULING.store(true, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn use_kernel_root() {
    mmu::cr3_write(plan9_common::types::PhysAddr::new(KERNEL_ROOT.load(Ordering::Relaxed)));
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn advance_quantum() -> bool {
    QUANTUM[current_cpu()].fetch_add(1, Ordering::Relaxed) % crate::sched::SCHED_QUANTUM as usize == 0
}

pub(crate) fn current_cpu() -> usize {
    #[cfg(target_arch = "x86_64")]
    return plan9_arch::x86_64::smp::current_cpu_id();
    #[cfg(target_arch = "mips64")]
    return plan9_arch::mips64::cpu::cpu_id();
    #[cfg(target_arch = "aarch64")]
    return plan9_arch::aarch64::cpu::cpu_id();
    #[cfg(not(any(target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64")))]
    0
}

pub(crate) fn is_online(cpu: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    return ONLINE.get(cpu).is_some_and(|online| online.load(Ordering::Acquire));
    #[cfg(target_arch = "mips64")]
    return mips::is_online(cpu);
    #[cfg(target_arch = "aarch64")]
    return aarch64::is_online(cpu);
    #[cfg(not(any(target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64")))]
    return cpu == 0;
}

/// Physical page the trampoline binary is linked at (SIPI vector 0x50).
const AP_TRAMPOLINE: u64 = 0x50000;
/// Mailbox offset inside the trampoline page.
const AP_MAILBOX: u64 = AP_TRAMPOLINE + 0x800;

/// Number of CPUs configured by the boot platform (at least 1).
static CPU_COUNT: AtomicUsize = AtomicUsize::new(1);
/// CPUs that completed startup (including the boot CPU).
static CPUS_ONLINE: AtomicUsize = AtomicUsize::new(1);

/// Number of CPUs configured by the boot platform.
pub fn cpu_count() -> usize {
    CPU_COUNT.load(Ordering::SeqCst)
}

/// Number of CPUs that completed bring-up (BSP included).
pub fn online_cpus() -> usize {
    CPUS_ONLINE.load(Ordering::SeqCst)
}

#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;

#[cfg(target_arch = "mips64")]
pub(crate) mod mips {
    use super::{CPUS_ONLINE, CPU_COUNT, AtomicUsize, Ordering};
    use core::sync::atomic::AtomicU64;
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

    static NEXT_TICKET: AtomicUsize = AtomicUsize::new(0);
    static SERVING: AtomicUsize = AtomicUsize::new(0);
    static ONLINE_MASK: AtomicUsize = AtomicUsize::new(0);
    static QUANTUM: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
    static TLB_ADDRESS: AtomicU64 = AtomicU64::new(0);
    static TLB_GENERATION: AtomicUsize = AtomicUsize::new(0);
    static TLB_SEEN: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
    static TLB_IPI_ACKS: AtomicUsize = AtomicUsize::new(0);

    pub fn enter_kernel() {
        let ticket = NEXT_TICKET.fetch_add(1, Ordering::Relaxed);
        if SERVING.load(Ordering::Acquire) == ticket {
            return;
        }
        let start = timer::counter() as u32;
        while SERVING.load(Ordering::Acquire) != ticket {
            service_tlb();
            core::hint::spin_loop();
        }
        let elapsed = (timer::counter() as u32).wrapping_sub(start);
        super::record_lock_wait(u64::from(elapsed));
    }

    pub fn service_tlb() -> bool {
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

    pub fn leave_kernel() {
        SERVING.fetch_add(1, Ordering::Release);
    }

    pub fn is_online(id: usize) -> bool {
        id < MAX_CPUS && ONLINE_MASK.load(Ordering::Acquire) & (1 << id) != 0
    }

    pub fn advance_quantum() -> bool {
        QUANTUM[cpu::cpu_id()].fetch_add(1, Ordering::Relaxed) % crate::sched::SCHED_QUANTUM as usize == 0
    }

    fn ipi_register(id: usize, offset: u64) -> *mut u32 {
        let address = IPI_BASE + (((id / 4) as u64) << 44) + (id % 4) as u64 * 0x100;
        mmu::mmio_phys_to_virt(address + offset) as *mut u32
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
        if count > 1 {
            enable_tlb_ipi(boot_cpu);
        }
        ONLINE_MASK.store(1 << boot_cpu, Ordering::Release);
        CPU_COUNT.store(count, Ordering::Release);
        let secondary = (0..count).filter(|&id| id != boot_cpu);
        for id in secondary.clone() {
            let stack_top = (&raw const _mips_trap_stacks as usize) + (id + 1) * STACK_SIZE;
            unsafe {
                let mail = ipi_register(id, IPI_MAILBOX);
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
        unsafe { ipi_register(id, IPI_MAILBOX).write_volatile(0) };
        enable_tlb_ipi(id);
        CPUS_ONLINE.fetch_add(1, Ordering::Relaxed);
        ONLINE_MASK.fetch_or(1 << id, Ordering::Release);
        enter_kernel();
        crate::syscall::resume_next(None);
    }
}

// ============================================================================
// RSDP / MADT discovery
// ============================================================================

/// Copy of the RSDP structure taken from the Multiboot2 ACPI tag (14/15).
/// Under OVMF/UEFI the legacy BIOS scan regions (EBDA, 0xE0000..0x100000)
/// hold nothing, so the bootloader-supplied copy is the primary source.
static mut RSDP_COPY: [u8; 36] = [0u8; 36];
static mut RSDP_COPY_LEN: usize = 0;

/// Record the RSDP bytes handed over by the bootloader.  Called from
/// `parse_boot_info` when it sees the Multiboot2 ACPI tags.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub fn store_rsdp_copy(bytes: &[u8]) {
    let n = bytes.len().min(36);
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), (&raw mut RSDP_COPY).cast::<u8>(), n);
        RSDP_COPY_LEN = n;
    }
}

/// Validate the stored RSDP copy and return its address.  The copy lives in
/// the kernel image, which is identity-mapped, so the address can be used
/// directly as an RSDP pointer (the bytes are identical to the original).
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) fn rsdp_from_copy() -> Option<u64> {
    unsafe {
        if RSDP_COPY_LEN < 20 {
            return None;
        }
        let buf = &raw const RSDP_COPY;
        let b = &*buf;
        if b[0..8] != *b"RSD PTR " {
            return None;
        }
        let sum20 = b[0..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        if sum20 != 0 {
            return None;
        }
        if RSDP_COPY_LEN >= 32 {
            // RSDPv2: the extended checksum covers all 36 bytes.
            let sum36 = b[0..36].iter().fold(0u8, |a, &x| a.wrapping_add(x));
            if sum36 != 0 {
                return None;
            }
        }
        Some(buf as *const u8 as u64)
    }
}

/// Scan the conventional BIOS memory areas for the RSDP signature and
/// return its physical address, or `None`.
///
/// The Multiboot2 ACPI tags are the primary source (see `rsdp_from_copy`);
/// the standard BIOS scan is the fallback for non-UEFI boots: the EBDA
/// region pointed to by BDA word 0x40E, the 0x60000..0xA0000 conventional
/// memory top, then the 0xE0000..0x100000 BIOS ROM shadow area.
#[cfg(target_arch = "x86_64")]
fn find_rsdp() -> Option<u64> {
    if let Some(a) = rsdp_from_copy() {
        return Some(a);
    }
    let ebda_seg = unsafe { *(0x40Eusize as *const u16) } as u64;
    let ebda_base = ebda_seg << 4;
    // The EBDA can be as small as 512 bytes; scan up to 1 KiB but never
    // leave the conventional-memory area.
    let ebda_end = (ebda_base + 1024).min(0xA0000);
    if ebda_base >= 0x50000 && ebda_base < ebda_end {
        if let Some(a) = scan_rsdp_range(ebda_base, ebda_end) {
            return Some(a);
        }
    }
    // QEMU sometimes places the RSDP anywhere in the 0x60000..0xA0000
    // conventional-memory top; scan that too before the BIOS ROM area.
    if let Some(a) = scan_rsdp_range(0x60000, 0xA0000) {
        return Some(a);
    }
    scan_rsdp_range(0xE0000, 0x100000)
}

/// Look for "RSD PTR " followed by a valid ACPI 1.0 checksum.
#[cfg(target_arch = "x86_64")]
fn scan_rsdp_range(start: u64, end: u64) -> Option<u64> {
    let mut addr = start;
    while addr + 8 <= end {
        let sig = unsafe { *(addr as *const u64) };
        if sig == u64::from_le_bytes(*b"RSD PTR ") {
            // Verify the 20-byte ACPI 1.0 checksum.
            let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, 20) };
            let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            if sum == 0 {
                return Some(addr);
            }
        }
        addr += 16; // RSDPs are 16-byte aligned
    }
    None
}

/// Extract the RSDT/XSDT address from the RSDP at `rsdp`.  Returns the
/// table address plus whether it is an XSDT (64-bit entry format).
#[cfg(target_arch = "x86_64")]
unsafe fn rsdt_address(rsdp: u64) -> Option<(u64, bool)> {
    let revision = core::ptr::read_unaligned((rsdp as *const u8).add(15));
    if revision >= 2 {
        let xsdt = core::ptr::read_unaligned((rsdp as *const u64).add(3)); // offset 24
        if xsdt != 0 {
            return Some((xsdt, true));
        }
    }
    // RSDT pointer is at offset 16 (four u32 slots past the signature).
    let rsdt = core::ptr::read_unaligned((rsdp as *const u32).add(4)) as u64;
    if rsdt != 0 {
        return Some((rsdt, false));
    }
    None
}

/// Walk the RSDT/XSDT (a table of pointers to other SDTs), find the MADT
/// ("APIC" table) and return the APIC IDs of every enabled CPU.
#[cfg(target_arch = "x86_64")]
fn madt_apic_ids(rsdt: u64, xsdt: bool) -> Option<alloc::vec::Vec<u8>> {
    unsafe {
        // ACPI SDT header: 32-bit length field at offset 4. Firmware tables
        // are not guaranteed to be aligned for the entry width, so every
        // multi-byte access uses `read_unaligned`.
        let table_len = core::ptr::read_unaligned((rsdt as *const u32).add(1)) as usize;
        // 36-byte SDT header, then the pointer entries (u32 for RSDT,
        // u64 for XSDT).
        let stride = if xsdt { 8usize } else { 4usize };
        let mut off = 36usize;
        while off + stride <= table_len {
            let ptr = if xsdt {
                core::ptr::read_unaligned((rsdt + off as u64) as *const u64)
            } else {
                core::ptr::read_unaligned((rsdt + off as u64) as *const u32) as u64
            };
            if ptr != 0 {
                let sig = core::ptr::read_unaligned(ptr as *const [u8; 4]);
                if sig == *b"APIC" {
                    return parse_madt(ptr);
                }
            }
            off += stride;
        }
        None
    }
}

/// Parse a MADT ("APIC") table: return the APIC IDs of every enabled CPU.
///
/// Entry layout for type 0 (Processor Local APIC, 8 bytes):
/// [0]=type [1]=len [2]=ACPI UID [3]=APIC ID [4..8]=flags (bit 0 = enabled).
#[cfg(target_arch = "x86_64")]
fn parse_madt(madt: u64) -> Option<alloc::vec::Vec<u8>> {
    unsafe {
        let table_len = core::ptr::read_unaligned((madt as *const u32).add(1)) as usize;
        if table_len <= 44 {
            return None;
        }
        let mut ids = alloc::vec::Vec::new();
        // 36-byte SDT header + u32 local APIC controller address + u32
        // flags; variable entries start right after.
        let mut off = 44usize;
        while off + 2 <= table_len {
            let entry = madt + off as u64;
            let etype = core::ptr::read_unaligned(entry as *const u8);
            let elen = core::ptr::read_unaligned((entry + 1) as *const u8) as usize;
            if elen < 2 || off + elen > table_len {
                break;
            }
            if etype == 0 && elen >= 8 {
                let apic_id = core::ptr::read_unaligned((entry + 3) as *const u8);
                let flags = core::ptr::read_unaligned((entry + 4) as *const u32);
                if flags & 1 != 0 {
                    ids.push(apic_id);
                }
            }
            off += elen;
        }
        if ids.is_empty() {
            None
        } else {
            Some(ids)
        }
    }
}

// ============================================================================
// AP start
// ============================================================================

/// Bring up the application processors.  Must run once, from the BSP,
/// after the frame allocator, heap and scheduler are initialised.
#[cfg(target_arch = "x86_64")]
pub fn init_aps() {
    KERNEL_ROOT.store(mmu::cr3_read().as_u64(), Ordering::Relaxed);
    ONLINE[0].store(true, Ordering::Relaxed);
    let cpus = unsafe {
        let rsdp = match find_rsdp() {
            Some(a) => a,
            None => {
                crate::serial::put_bytes(b"[smp] no RSDP found, single CPU\n");
                return;
            }
        };
        let (rsdt, xsdt) = match rsdt_address(rsdp) {
            Some(a) => a,
            None => {
                crate::serial::put_bytes(b"[smp] no RSDT/XSDT, single CPU\n");
                return;
            }
        };
        madt_apic_ids(rsdt, xsdt)
    };
    let cpus = match cpus {
        Some(c) => c,
        None => {
            crate::serial::put_bytes(b"[smp] no MADT or no CPUs, single CPU\n");
            return;
        }
    };

    CPU_COUNT.store(cpus.len(), Ordering::SeqCst);
    crate::serial::put_bytes(b"[smp] MADT reports ");
    crate::serial::put_hex_u32(cpus.len() as u32);
    crate::serial::put_bytes(b" cpus: ");
    for id in &cpus {
        crate::serial::put_hex_u32(*id as u32);
        crate::serial::put_bytes(b" ");
    }
    crate::serial::put_bytes(b"\n");

    if cpus.len() < 2 {
        return;
    }
    let apic_low: u32;
    let apic_high: u32;
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") 0x1bu32, out("eax") apic_low,
            out("edx") apic_high, options(nostack, preserves_flags));
    }
    if apic_low & (3 << 10) != 1 << 11 {
        crate::serial::put_bytes(b"[smp] xAPIC unavailable\n");
        return;
    }
    let physical = ((u64::from(apic_high) << 32) | u64::from(apic_low)) & 0x000f_ffff_ffff_f000;
    let lapic = unsafe { crate::vm::map_phys_range(physical, PAGESIZE as u64) };
    if lapic.is_null() {
        return;
    }
    LAPIC_BASE.store(lapic as usize, Ordering::Release);

    // Copy the trampoline into low memory.  The page is identity-mapped
    // in both the boot page tables (0..1 GiB) and every AP page table.
    let tramp = AP_TRAMPOLINE as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(
            crate::plan9_arch::hal::smp::AP_TRAMPOLINE.as_ptr(),
            tramp,
            crate::plan9_arch::hal::smp::AP_TRAMPOLINE.len(),
        );
    }

    // BSP LAPIC id (MSR-free: read the LAPIC ID register directly).
    let bsp_id = (lapic_read(0x20) >> 24) as u8;
    APIC_IDS[0].store(bsp_id, Ordering::Relaxed);
    plan9_arch::x86_64::smp::init_smp_bsp();

    let mut started = 0usize;
    for (index, id) in cpus.into_iter().filter(|&id| id != bsp_id).take(255).enumerate() {
        if !start_ap(id, (index + 1) as u8) {
            break;
        }
        started += 1;
    }

    crate::serial::put_bytes(b"[smp] ");
    crate::serial::put_hex_u32(started as u32);
    crate::serial::put_bytes(b" AP(s) started, online=");
    crate::serial::put_hex_u32(CPUS_ONLINE.load(Ordering::SeqCst) as u32);
    crate::serial::put_bytes(b"\n");
    if started != 0 {
        invalidate_page(AP_TRAMPOLINE);
        crate::serial::put_bytes(b"[smp] TLB shootdown acknowledged by all online APs\n");
    }
}

#[cfg(target_arch = "x86_64")]
fn lapic_read(register: usize) -> u32 {
    let addr = LAPIC_BASE.load(Ordering::Acquire) + register;
    unsafe { (addr as *const u32).read_volatile() }
}

#[cfg(target_arch = "x86_64")]
fn lapic_write(register: usize, value: u32) {
    let addr = LAPIC_BASE.load(Ordering::Acquire) + register;
    unsafe { (addr as *mut u32).write_volatile(value) }
}

/// Invalidate a page on every online CPU before reclaiming its old frame.
/// The kernel lock serializes page-table updates after user scheduling starts.
#[cfg(target_arch = "x86_64")]
pub(crate) fn invalidate_page(address: u64) {
    mmu::invlpg(plan9_common::types::VirtAddr::new(address));
    if online_cpus() <= 1 {
        return;
    }

    let current = current_cpu();
    let mut targets = [false; 256];
    for (id, target) in targets.iter_mut().enumerate() {
        *target = id != current && is_online(id);
    }
    TLB_ADDRESS.store(address, Ordering::Relaxed);
    let generation = TLB_GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    TLB_SEEN[current].store(generation, Ordering::Relaxed);
    TLB_GENERATION.store(generation, Ordering::Release);
    for (id, &target) in targets.iter().enumerate() {
        if target {
            icr_write(APIC_IDS[id].load(Ordering::Relaxed), u32::from(idt::TLB_VECTOR));
        }
    }

    let start = plan9_arch::hal::timer::ms_since_boot();
    while targets.iter().zip(&TLB_SEEN).any(|(&target, seen)| target && seen.load(Ordering::Acquire) != generation) {
        assert!(plan9_arch::hal::timer::ms_since_boot().wrapping_sub(start) < 1000,
            "timed out waiting for AMD64 TLB shootdown");
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn acknowledge_tlb() {
    service_tlb();
    acknowledge_lapic();
}

#[cfg(target_arch = "x86_64")]
fn service_tlb() {
    let seen = &TLB_SEEN[current_cpu()];
    let generation = TLB_GENERATION.load(Ordering::Acquire);
    if seen.load(Ordering::Relaxed) != generation {
        let address = TLB_ADDRESS.load(Ordering::Relaxed);
        mmu::invlpg(plan9_common::types::VirtAddr::new(address));
        seen.store(generation, Ordering::Release);
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn acknowledge_lapic() {
    lapic_write(0xb0, 0);
}

/// Minimal GDT for the AP's real->long transition.  The far jump in the
/// trampoline selects index 1 (selector 0x08 = kernel code, long mode);
/// `ap_main` then loads the kernel's own GDT.
#[repr(C, align(16))]
struct ApGdt {
    null: u64,
    code64: u64,
    data64: u64,
    pad: u64,
}

static mut AP_GDT: ApGdt = ApGdt {
    null: 0,
    // Long-mode code segment: P=1, DPL=0, S=1, EX=1, DC=0, RW=0, A=1
    // (0x9A), G=1, L=1, D=0 (0xA0 in the flags byte) -> 0x00AF9A000000FFFF
    code64: 0x00AF_9A00_0000_FFFF,
    // Flat data segment: 0x00CF92000000FFFF
    data64: 0x00CF_9200_0000_FFFF,
    pad: 0,
};

/// Start one AP by APIC id.  Returns whether it reported online.
#[cfg(target_arch = "x86_64")]
fn start_ap(apic_id: u8, logical_id: u8) -> bool {
    use plan9_arch::hal::gdt::{EMERGENCY_STACK_SIZE, INTERRUPT_STACK_SIZE};

    // The physical-memory mapping holds the AP stack under every root.
    const BOOT_STACK_PAGES: usize = 8;
    const STACK_PAGES: usize = BOOT_STACK_PAGES + (INTERRUPT_STACK_SIZE + 3 * EMERGENCY_STACK_SIZE) / PAGESIZE;
    let stack_phys = match crate::vm::alloc_frames(STACK_PAGES) {
        Some(p) => p,
        None => return false,
    };
    let stack_top_virt = crate::vm::boot_memory_virt(stack_phys.as_u64()).as_u64()
        + (BOOT_STACK_PAGES * PAGESIZE) as u64;

    // Fill the mailbox.
    let mb = AP_MAILBOX as *mut u8;
    unsafe {
        // +0x08 u64 ap_stack_top
        (mb.add(0x08) as *mut u64).write_volatile(stack_top_virt);
        // +0x10 u64 ap_entry
        (mb.add(0x10) as *mut u64).write_volatile(ap_main as *const () as usize as u64);
        // +0x18 u32 ap_cr3
        (mb.add(0x18) as *mut u32).write_volatile(KERNEL_ROOT.load(Ordering::Relaxed) as u32);
        // +0x28 lgdt operand: limit16, base32 (linear == physical for the
        // low GDT in every page table).
        let gdt_addr = (&raw const AP_GDT) as *const u8 as u64;
        // The GDT lives in the kernel image, which is identity-mapped.
        (mb.add(0x28) as *mut u16).write_volatile((core::mem::size_of::<ApGdt>() - 1) as u16);
        (mb.add(0x2A) as *mut u32).write_volatile(gdt_addr as u32);
        // +0x30 u32 ap_cpu_id
        (mb.add(0x30) as *mut u32).write_volatile(u32::from(logical_id));
    }

    APIC_IDS[usize::from(logical_id)].store(apic_id, Ordering::Release);

    // INIT + SIPI sequence (Intel SDM vol.3 §11.6, "typical startup").
    icr_write(apic_id, 0x0000_4500); // INIT with assert, physical dest
    delay();
    let vector = (AP_TRAMPOLINE >> 12) as u8;
    icr_write(apic_id, 0x0000_0600 | vector as u32); // SIPI #1
    delay();
    icr_write(apic_id, 0x0000_0600 | vector as u32); // SIPI #2

    // Wait for the AP to report online (bounded).
    for _ in 0..2_000_000 {
        if is_online(usize::from(logical_id)) {
            return true;
        }
        unsafe { core::arch::asm!("pause", options(nostack, preserves_flags)); }
    }
    crate::serial::put_bytes(b"[smp] ap ");
    crate::serial::put_hex_u32(apic_id as u32);
    crate::serial::put_bytes(b" did not come online\n");
    false
}

/// Write one ICR command (destination APIC id + command word).
///
#[inline]
#[cfg(target_arch = "x86_64")]
fn icr_write(dest_apic_id: u8, command: u32) {
    lapic_write(0x310, u32::from(dest_apic_id) << 24);
    lapic_write(0x300, command);
    // Wait for the send to complete.  The delivery-status bit (12) is only
    // meaningful on older APICs; QEMU stores the ICR verbatim so the bit
    // never self-clears.  Poll a bounded number of times, then move on.
    for _ in 0..1000 {
        if lapic_read(0x300) & (1 << 12) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

/// Bounded busy-wait between IPI phases.
#[cfg(target_arch = "x86_64")]
#[inline]
fn delay() {
    for _ in 0..200_000 {
        unsafe { core::arch::asm!("pause", options(nostack, preserves_flags)); }
    }
}

/// AP entry point, called in long mode with the CPU id in the first
/// argument register.  Never returns.
#[cfg(target_arch = "x86_64")]
pub extern "C" fn ap_main(cpu_id: u32, stacks: u64) -> ! {
    plan9_arch::x86_64::smp::init_cpu(cpu_id as u8);
    unsafe {
        plan9_arch::hal::gdt::init_ap(cpu_id as usize, stacks);
        idt::load_idt();
        idt::enable_syscall_instruction();
        crate::userfp::init_boot();
    }

    crate::serial::put_bytes(b"[smp] cpu ");
    crate::serial::put_hex_u32(cpu_id);
    crate::serial::put_bytes(b" online\n");

    lapic_write(0x80, 0);
    lapic_write(0xf0, (1 << 8) | u32::from(idt::APIC_SPURIOUS_VECTOR));
    start_local_timer();
    CPUS_ONLINE.fetch_add(1, Ordering::SeqCst);
    ONLINE[cpu_id as usize].store(true, Ordering::Release);
    while !scheduling() {
        idle();
    }
    enter_kernel();
    crate::syscall::resume_next(None);
}

#[cfg(target_arch = "x86_64")]
fn start_local_timer() {
    use plan9_arch::hal::timer;
    let vector = u32::from(idt::APIC_TIMER_VECTOR);
    lapic_write(0x3e0, 0x3);
    lapic_write(0x320, (1 << 16) | vector);
    lapic_write(0x380, u32::MAX);
    let start = timer::counter();
    while timer::counter().wrapping_sub(start) < timer::frequency() / timer::HZ {
        core::hint::spin_loop();
    }
    let ticks = u32::MAX - lapic_read(0x390);
    lapic_write(0x320, (1 << 17) | vector);
    lapic_write(0x380, ticks.max(1));
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn idle() {
    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack, preserves_flags)) };
}
