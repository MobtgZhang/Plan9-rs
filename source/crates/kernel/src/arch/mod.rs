//! Machine-dependent kernel entry points and SMP operations.

use plan9_common::types::PhysAddr;
#[cfg(any(target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
use plan9_common::types::VirtAddr;

pub(crate) mod backtrace;
pub(crate) mod boot;
pub(crate) mod context;
pub(crate) mod memory;
#[cfg(any(target_arch = "aarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
mod text_sync;
pub(crate) mod userfp;
pub(crate) mod userframe;
pub(crate) mod userpage;

#[cfg(target_arch = "loongarch64")]
#[path = "loongarch64/directboot.rs"]
pub mod directboot;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64/trap.rs"]
pub(crate) mod trap;
#[cfg(target_arch = "loongarch64")]
#[path = "loongarch64/trap.rs"]
pub(crate) mod trap;
#[cfg(target_arch = "mips64")]
#[path = "mips64/trap.rs"]
pub(crate) mod trap;
#[cfg(target_arch = "riscv64")]
#[path = "riscv64/trap.rs"]
pub(crate) mod trap;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[path = "x86/trap.rs"]
pub(crate) mod trap;

#[cfg(target_arch = "x86")]
#[path = "x86/mod.rs"]
pub(crate) mod ia32;
#[cfg(target_arch = "powerpc")]
pub(crate) mod power32;
#[cfg(target_arch = "powerpc64")]
pub(crate) mod power64;
#[cfg(target_arch = "sparc64")]
pub(crate) mod sparc64;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64/smp.rs"]
pub(crate) mod smp;
#[cfg(target_arch = "mips64")]
#[path = "mips64/smp.rs"]
pub(crate) mod smp;
#[cfg(target_arch = "powerpc64")]
#[path = "power64/smp.rs"]
pub(crate) mod smp;
#[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
#[path = "virt_smp.rs"]
pub(crate) mod smp;
#[cfg(target_arch = "riscv64")]
#[path = "riscv64/smp.rs"]
mod virt_platform;
#[cfg(target_arch = "loongarch64")]
#[path = "loongarch64/smp.rs"]
mod virt_platform;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[path = "x86/apic.rs"]
pub(crate) mod smp;

#[cfg(target_arch = "powerpc")]
pub(crate) use power32::smp;
#[cfg(target_arch = "sparc64")]
pub(crate) use sparc64::smp;

pub(crate) const MULTICORE: bool = CPU_SLOTS > 1;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) const CPU_SLOTS: usize = plan9_common::sync::MAX_CPUS;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
pub(crate) const CPU_SLOTS: usize = smp::MAX_CPUS;
#[cfg(target_arch = "mips64")]
pub(crate) const CPU_SLOTS: usize = plan9_arch::mips64::MAX_CPUS;
#[cfg(target_arch = "powerpc64")]
pub(crate) const CPU_SLOTS: usize = plan9_arch::power64::cpu::MAX_CPUS;
#[cfg(target_arch = "powerpc")]
pub(crate) const CPU_SLOTS: usize = plan9_arch::power32::booke::MAX_CPUS;
#[cfg(target_arch = "sparc64")]
pub(crate) const CPU_SLOTS: usize = smp::MAX_CPUS;

pub(crate) use self::smp_clock::{counter, frequency};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use self::smp as smp_clock;
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
use plan9_arch::hal::timer as smp_clock;

pub(crate) fn elapsed_ticks(start: u64) -> u64 {
    #[cfg(target_arch = "mips64")]
    return u64::from((counter() as u32).wrapping_sub(start as u32));
    #[cfg(not(target_arch = "mips64"))]
    return counter().wrapping_sub(start);
}

pub(crate) fn current_cpu() -> usize { smp::current_cpu() }
pub(crate) fn is_online(cpu: usize) -> bool { smp::is_online(cpu) }

/// Called with local interrupts masked while queued for the kernel lock.
pub(crate) fn service_cpu_requests() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "sparc64"))]
    { smp::service_tlb(); }
    #[cfg(any(target_arch = "aarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
    text_sync::service();
}

pub(crate) fn use_kernel_root() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64", target_arch = "loongarch64"))]
    smp::use_kernel_root();
    #[cfg(target_arch = "aarch64")]
    plan9_arch::aarch64::use_boot_root();
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "mips64", target_arch = "sparc64"))]
    plan9_arch::hal::mmu::cr3_write(PhysAddr::new(0));
}

pub(crate) fn idle(_now: u64) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    smp::idle();
    #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "mips64", target_arch = "sparc64"))]
    smp::idle(_now);
}

pub(crate) fn account_clock() {
    #[cfg(target_arch = "aarch64")]
    smp::account_clock();
}

/// Finish invalidating all translations that could still access this mapping.
pub(crate) fn invalidate_user_page(_root: PhysAddr, address: u64) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64", target_arch = "loongarch64"))]
    smp::invalidate_page(address);
    #[cfg(target_arch = "mips64")]
    smp::invalidate_page(_root, address);
    #[cfg(target_arch = "powerpc64")]
    plan9_arch::power64::mmu::invalidate_root_page(_root, VirtAddr::new(address));
    #[cfg(target_arch = "aarch64")]
    plan9_arch::hal::mmu::invlpg(VirtAddr::new(address));
    #[cfg(target_arch = "sparc64")]
    if plan9_arch::sparc64::sun4v::active() {
        smp::invalidate_tlb();
    } else {
        plan9_arch::hal::mmu::invlpg(VirtAddr::new(address));
    }
    #[cfg(target_arch = "powerpc")]
    {
        if plan9_arch::power32::booke::active() {
            smp::invalidate_tlb();
        } else {
            plan9_arch::hal::mmu::invlpg(VirtAddr::new(address));
        }
    }
}

/// Ports that can invalidate all user translations on every CPU in one operation.
pub(crate) const BATCH_USER_TLB: bool = cfg!(any(
    target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "sparc64",
));

pub(crate) fn invalidate_user_tlb() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64", target_arch = "loongarch64"))]
    smp::invalidate_user_tlb(None);
    #[cfg(target_arch = "aarch64")]
    plan9_arch::aarch64::mmu::flush_tlb();
    #[cfg(any(target_arch = "powerpc", target_arch = "sparc64"))]
    smp::invalidate_tlb();
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "sparc64")))]
    unreachable!("this port invalidates user translations individually");
}

pub(crate) fn tlb_ack_stats() -> (Option<usize>, Option<u64>) {
    #[cfg(any(target_arch = "mips64", target_arch = "loongarch64"))]
    let ipi = Some(smp::tlb_ipi_acks());
    #[cfg(not(any(target_arch = "mips64", target_arch = "loongarch64")))]
    let ipi = None;
    #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
    let remote = Some(smp::tlb_acks() as u64);
    #[cfg(target_arch = "powerpc64")]
    let remote = Some(plan9_arch::power64::mmu::remote_invalidations());
    #[cfg(target_arch = "powerpc")]
    let remote = plan9_arch::power32::booke::active().then(smp::tlb_acks);
    #[cfg(target_arch = "sparc64")]
    let remote = plan9_arch::sparc64::sun4v::active().then(smp::tlb_acks);
    #[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
    let remote = None;
    (ipi, remote)
}

use core::sync::atomic::{AtomicUsize, Ordering};

static TEXT_REMOTE_ACKS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn text_remote_acks() -> usize {
    TEXT_REMOTE_ACKS.load(Ordering::Relaxed)
}

/// Complete instruction stream synchronization for CPUs already in userspace.
pub(crate) fn sync_remote_user_text() {
    #[cfg(any(target_arch = "aarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
    text_sync::synchronize();
    #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
    virt_platform::sync_text();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    // Reloading CR3 is serializing on both x86 ports.
    smp::invalidate_user_tlb(None);
    TEXT_REMOTE_ACKS.fetch_add(crate::smp::online_cpus().saturating_sub(1), Ordering::Relaxed);
}

pub(crate) const NEEDS_TEXT_SYNC: bool = !cfg!(any(target_arch = "x86", target_arch = "x86_64"));

pub(crate) fn sync_user_text(_address: u64, _length: usize) {
    #[cfg(target_arch = "aarch64")]
    plan9_arch::aarch64::cpu::sync_text(_address, _length);
    #[cfg(target_arch = "powerpc")]
    plan9_arch::power32::cpu::sync_text(_address, _length);
    #[cfg(target_arch = "powerpc64")]
    plan9_arch::power64::cpu::sync_text(_address, _length);
    #[cfg(target_arch = "sparc64")]
    plan9_arch::sparc64::cpu::sync_text(_address, _length);
    #[cfg(target_arch = "mips64")]
    plan9_arch::mips64::cache::publish_text(_address, _length);
    #[cfg(target_arch = "riscv64")]
    plan9_arch::riscv64::cpu::fence_i();
    #[cfg(target_arch = "loongarch64")]
    {
        plan9_arch::loongarch64::cpu::dbar();
        plan9_arch::loongarch64::cpu::ibar();
    }
}
