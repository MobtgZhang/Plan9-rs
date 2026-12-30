//! Local APIC and ACPI CPU discovery shared by IA32 and AMD64.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use plan9_arch::hal::{mmu, paging::PAGESIZE};
#[cfg(target_arch = "x86_64")]
use plan9_arch::hal::idt;
#[cfg(target_arch = "x86")]
use plan9_arch::i386::interrupts as idt;

use crate::smp::{CPUS_ONLINE, CPU_COUNT};

use super::CPU_SLOTS;

#[cfg(target_arch = "x86")]
#[path = "smp.rs"]
mod ia32;

#[cfg(target_arch = "x86_64")]
pub(crate) use plan9_arch::x86_64::timer::{counter, frequency};
#[cfg(target_arch = "x86")]
pub(crate) fn counter() -> u64 {
    ia32::counter()
}
#[cfg(target_arch = "x86")]
pub(crate) fn frequency() -> u64 {
    ia32::tsc_frequency()
}

static LAPIC_BASE: AtomicUsize = AtomicUsize::new(0);
static ONLINE: [AtomicBool; CPU_SLOTS] = [const { AtomicBool::new(false) }; CPU_SLOTS];
static APIC_IDS: [AtomicU8; CPU_SLOTS] = [const { AtomicU8::new(0) }; CPU_SLOTS];
static TLB_ADDRESS: AtomicU64 = AtomicU64::new(0);
static TLB_FLUSH_ALL: AtomicBool = AtomicBool::new(false);
static TLB_GENERATION: AtomicU64 = AtomicU64::new(0);
static TLB_SEEN: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
static SCHEDULING: AtomicBool = AtomicBool::new(false);
static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);
static AP_STACK_BASES: [AtomicUsize; CPU_SLOTS] = [const { AtomicUsize::new(0) }; CPU_SLOTS];

#[cfg(target_arch = "x86")]
const AP_STACK_BYTES: usize = 32 * PAGESIZE;
#[cfg(target_arch = "x86_64")]
const AP_BOOT_STACK_BYTES: usize = 8 * PAGESIZE;
#[cfg(target_arch = "x86_64")]
const AP_STACK_BYTES: usize = AP_BOOT_STACK_BYTES
    + plan9_arch::hal::gdt::INTERRUPT_STACK_SIZE
    + 3 * plan9_arch::hal::gdt::EMERGENCY_STACK_SIZE;

pub(super) fn ap_stack_range() -> Option<core::ops::Range<usize>> {
    let base = AP_STACK_BASES.get(current_cpu())?.load(Ordering::Acquire);
    (base != 0).then_some(base..base + AP_STACK_BYTES)
}

pub(crate) fn scheduling() -> bool {
    SCHEDULING.load(Ordering::Acquire)
}

pub(crate) fn start_scheduling() {
    unsafe { core::arch::asm!("cli", options(nostack)) };
    crate::smp::enter_kernel();
    SCHEDULING.store(true, Ordering::Release);
}

pub(crate) fn use_kernel_root() {
    mmu::cr3_write(plan9_common::types::PhysAddr::new(KERNEL_ROOT.load(Ordering::Relaxed)));
}

pub(crate) fn current_cpu() -> usize {
    #[cfg(target_arch = "x86")]
    return plan9_arch::i386::cpu::cpu_id();
    #[cfg(target_arch = "x86_64")]
    return plan9_arch::x86_64::smp::current_cpu_id();
}

pub(crate) fn is_online(cpu: usize) -> bool {
    ONLINE.get(cpu).is_some_and(|online| online.load(Ordering::Acquire))
}

/// Physical page the trampoline binary is linked at (SIPI vector 0x50).
const AP_TRAMPOLINE: u64 = 0x50000;
/// Mailbox offset inside the trampoline page.
const AP_MAILBOX: u64 = AP_TRAMPOLINE + 0x800;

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
    #[cfg(target_arch = "x86")]
    if core::arch::x86::__cpuid(1).edx & (1 << 9) == 0 {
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
    #[cfg(target_arch = "x86_64")]
    let tramp = AP_TRAMPOLINE as *mut u8;
    #[cfg(target_arch = "x86_64")]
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
    #[cfg(target_arch = "x86_64")]
    plan9_arch::x86_64::smp::init_smp_bsp();
    #[cfg(target_arch = "x86")]
    if !ia32::prepare(lapic as usize) {
        return;
    }

    #[cfg(target_arch = "x86")]
    use ia32::start_ap;
    let mut started = 0usize;
    for (index, id) in cpus.into_iter().filter(|&id| id != bsp_id).take(CPU_SLOTS - 1).enumerate() {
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

fn lapic_read(register: usize) -> u32 {
    let addr = LAPIC_BASE.load(Ordering::Acquire) + register;
    unsafe { (addr as *const u32).read_volatile() }
}

fn lapic_write(register: usize, value: u32) {
    let addr = LAPIC_BASE.load(Ordering::Acquire) + register;
    unsafe { (addr as *mut u32).write_volatile(value) }
}

/// Invalidate a page on every online CPU before reclaiming its old frame.
/// The kernel lock serializes page-table updates after user scheduling starts.
pub(crate) fn invalidate_page(address: u64) {
    invalidate_user_tlb(Some(address));
}

pub(crate) fn invalidate_user_tlb(address: Option<u64>) {
    flush_user_tlb(address);
    if crate::smp::online_cpus() <= 1 {
        return;
    }

    let current = current_cpu();
    let mut targets = [false; CPU_SLOTS];
    for (id, target) in targets.iter_mut().enumerate() {
        *target = id != current && is_online(id);
    }
    TLB_ADDRESS.store(address.unwrap_or(0), Ordering::Relaxed);
    TLB_FLUSH_ALL.store(address.is_none(), Ordering::Relaxed);
    let generation = TLB_GENERATION.load(Ordering::Relaxed).wrapping_add(1);
    TLB_SEEN[current].store(generation, Ordering::Relaxed);
    TLB_GENERATION.store(generation, Ordering::Release);
    for (id, &target) in targets.iter().enumerate() {
        if target {
            icr_write(APIC_IDS[id].load(Ordering::Relaxed), u32::from(idt::TLB_VECTOR));
        }
    }

    let start = counter();
    let timeout = frequency();
    while targets.iter().zip(&TLB_SEEN).any(|(&target, seen)| target && seen.load(Ordering::Acquire) != generation) {
        assert!(counter().wrapping_sub(start) < timeout, "timed out waiting for x86 TLB shootdown");
        core::hint::spin_loop();
    }
}

pub(crate) fn acknowledge_tlb() {
    service_tlb();
    acknowledge_lapic();
}

pub(super) fn service_tlb() {
    let seen = &TLB_SEEN[current_cpu()];
    let generation = TLB_GENERATION.load(Ordering::Acquire);
    if seen.load(Ordering::Relaxed) != generation {
        let address = (!TLB_FLUSH_ALL.load(Ordering::Relaxed))
            .then(|| TLB_ADDRESS.load(Ordering::Relaxed));
        flush_user_tlb(address);
        seen.store(generation, Ordering::Release);
    }
}

fn flush_user_tlb(address: Option<u64>) {
    match address {
        Some(address) => mmu::invlpg(plan9_common::types::VirtAddr::new(address)),
        None => mmu::flush_tlb(),
    }
}

pub(crate) fn acknowledge_lapic() {
    lapic_write(0xb0, 0);
}

/// Minimal GDT for the AP's real->long transition.  The far jump in the
/// trampoline selects index 1 (selector 0x08 = kernel code, long mode);
/// `ap_main` then loads the kernel's own GDT.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct ApGdt {
    null: u64,
    code64: u64,
    data64: u64,
    pad: u64,
}

#[cfg(target_arch = "x86_64")]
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
    // The physical-memory mapping holds the AP stack under every root.
    let stack_phys = match crate::vm::alloc_frames(AP_STACK_BYTES / PAGESIZE) {
        Some(p) => p,
        None => return false,
    };
    let base = crate::vm::boot_memory_virt(stack_phys.as_u64()).as_u64();
    let stack_top_virt = base + AP_BOOT_STACK_BYTES as u64;
    AP_STACK_BASES[usize::from(logical_id)].store(base as usize, Ordering::Release);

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
        (mb.add(0x2A) as *mut u32).write_unaligned(gdt_addr as u32);
        // +0x30 u32 ap_cpu_id
        (mb.add(0x30) as *mut u32).write_volatile(u32::from(logical_id));
    }

    APIC_IDS[usize::from(logical_id)].store(apic_id, Ordering::Release);

    start_processor(apic_id, logical_id)
}

fn start_processor(apic_id: u8, logical_id: u8) -> bool {
    let logical_id = usize::from(logical_id);
    let tsc_hz = frequency();
    // INIT to first SIPI: 10 ms. Retry the SIPI after 200 µs if needed.
    icr_write(apic_id, 0x4500);
    wait_ticks(tsc_hz / 100);
    let sipi = 0x600 | (AP_TRAMPOLINE >> 12) as u32;
    icr_write(apic_id, sipi);
    wait_ticks(tsc_hz / 5_000);
    if !is_online(logical_id) {
        icr_write(apic_id, sipi);
    }

    let start = counter();
    while !is_online(logical_id) {
        if counter().wrapping_sub(start) >= tsc_hz {
            crate::serial::put_bytes(b"[smp] ap ");
            crate::serial::put_hex_u32(apic_id as u32);
            crate::serial::put_bytes(b" did not come online\n");
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Write one ICR command (destination APIC id + command word).
///
#[inline]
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

fn wait_ticks(ticks: u64) {
    let start = counter();
    while counter().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
}

/// AP entry point, called in long mode with the CPU id in the first
/// argument register.  Never returns.
#[cfg(target_arch = "x86_64")]
pub extern "C" fn ap_main(cpu_id: u32, stacks: u64) -> ! {
    // INIT/SIPI entry is expected to leave IF clear, but firmware and some
    // virtual APIC implementations can resume an AP with interrupts enabled.
    // Keep the local timer and TLB IPI from arriving until this CPU has its
    // private GDT, TSS and shared IDT installed.
    unsafe { core::arch::asm!("cli", options(nostack, preserves_flags)) };
    plan9_arch::x86_64::smp::init_cpu(cpu_id as u8);
    unsafe {
        plan9_arch::hal::gdt::init_ap(cpu_id as usize, stacks);
        idt::load_idt();
        idt::enable_syscall_instruction();
        crate::arch::userfp::init_boot();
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
    crate::smp::enter_kernel();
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

pub(crate) fn idle() {
    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack, preserves_flags)) };
}
