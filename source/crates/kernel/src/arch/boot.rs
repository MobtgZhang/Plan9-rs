//! Platform preparation for entering the user scheduler.

use crate::entry::{BootInfo, MB2_MAGIC};
use crate::init_loader::InitImage;
use crate::proc::{Proc, SavedUserFrame};
use crate::serial;

pub(crate) fn prepare_handoff(magic: u64, info: u64) -> u64 {
    #[cfg(target_arch = "mips64")]
    let info = plan9_arch::mips64::mmu::firmware_pointer(info);

    serial::put_bytes(b"[kernel] kstart entered\n");
    serial::put_bytes(b"[kernel] magic=");
    serial::put_hex_u64(magic);
    serial::put_bytes(b" info=");
    serial::put_hex_u64(info);
    serial::put_bytes(b"\n");

    #[cfg(target_arch = "x86_64")]
    {
        unsafe extern "C" {
            static _scratch_start: u8;
        }
        let scratch = (&raw const _scratch_start).cast::<u64>();
        serial::put_bytes(b"[kernel] scratch_magic=");
        serial::put_hex_u64(unsafe { scratch.read_volatile() });
        serial::put_bytes(b" scratch_info=");
        serial::put_hex_u64(unsafe { scratch.add(1).read_volatile() });
        serial::put_bytes(b"\n");
    }

    serial::init();
    serial::put_bytes(b"[kernel] after_init\n");

    // QEMU's direct LoongArch boot supplies modules in fixed RAM locations.
    #[cfg(target_arch = "loongarch64")]
    let (magic, info) = if magic != MB2_MAGIC && magic != 0x36D7620A {
        serial::put_bytes(b"[kernel] loongarch64: synthesizing Multiboot2 blob\n");
        unsafe { super::directboot::synthesize() }
    } else {
        (magic, info)
    };

    if magic != MB2_MAGIC && magic != 0x36D7620A {
        serial::put_bytes(b"[kernel] unrecognized boot handoff magic\n");
        crate::entry::hlt_loop();
    }

    serial::put_bytes(b"[kernel] calling plan9_arch::early_init...\n");
    plan9_arch::early_init();
    #[cfg(target_arch = "x86")]
    unsafe { super::ia32::init() };
    serial::put_bytes(b"[kernel] arch early_init done\n");

    #[cfg(not(target_arch = "x86_64"))]
    {
        serial::put_bytes(b"[kernel] non-x86_64: paging_init (enable MMU)\n");
        plan9_arch::paging_init();
        serial::put_bytes(b"[kernel] non-x86_64: MMU enabled\n");
    }

    info
}

pub(crate) fn configure_memory(_boot: &BootInfo) {
    #[cfg(target_arch = "x86_64")]
    unsafe { super::memory::init_kernel_page_table() };
    #[cfg(target_arch = "powerpc64")]
    crate::power::configure_pseries(_boot.pseries_power);
}

pub(crate) fn register_frame_allocator() {
    #[cfg(target_arch = "riscv64")]
    plan9_arch::hal::register_frame_allocator(|| crate::frame_alloc::frame_alloc().map(|frame| frame.as_u64()));
}

pub(crate) fn configure_pci(_boot: &BootInfo) {
    #[cfg(target_arch = "powerpc")]
    if let Some(host) = _boot.uni_north_pci {
        plan9_arch::power32::pci::configure_uni_north(host.registers, host.bus_start, host.host_start, host.length);
    }
    #[cfg(target_arch = "sparc64")]
    crate::sparc64::sabre::set_firmware_routes(_boot.sabre_routes);
    #[cfg(target_arch = "powerpc64")]
    if let Some(host) = _boot.pseries_pci {
        crate::power64::pci::configure(host);
    }
}

pub(crate) fn configure_acpi() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if let Some(rsdp) = super::smp::rsdp_from_copy() {
        if let Err(reason) = crate::acpi::init_acpi(rsdp) {
            serial::put_bytes(b"[kstart] ACPI unavailable: ");
            serial::put_bytes(reason.as_bytes());
            serial::put_bytes(b"\n");
        }
    }
}

pub(crate) fn enable_scheduler_interrupts() {
    #[cfg(not(target_arch = "x86_64"))]
    use plan9_arch::hal::timer;

    #[cfg(target_arch = "x86")]
    {
        timer::init_timer();
        plan9_arch::i386::interrupts::enable_keyboard();
    }

    #[cfg(target_arch = "x86_64")]
    {
        crate::serial::put_bytes(b"[kstart] enabling interrupts\n");
        plan9_arch::hal::idt::start_interrupts();
        crate::devaudio::init_ac97();
    }

    #[cfg(target_arch = "aarch64")]
    {
        crate::serial::put_bytes(b"[kstart] gic::init\n");
        super::trap::init_interrupts_aarch64();
        timer::set_oneshot(1);
        crate::serial::put_bytes(b"[kstart] enabling interrupts\n");
        unsafe { core::arch::asm!("msr daifclr, #2", options(nomem, nostack)) };
    }

    #[cfg(target_arch = "riscv64")]
    {
        timer::set_oneshot(1);
        unsafe { plan9_arch::riscv64::cpu::enable_timer_interrupts() };
    }

    #[cfg(target_arch = "loongarch64")]
    {
        timer::init_timer();
        timer::clear_interrupt();
        timer::set_oneshot(1);
    }

    #[cfg(any(target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
    timer::init_timer();
}

pub(crate) fn prepare_user_scheduler() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        crate::serial::put_bytes(b"[kstart] smp::init_aps\n");
        super::smp::init_aps();
    }
}

pub(crate) fn initial_user_frame(image: InitImage, _boot: &BootInfo) -> SavedUserFrame {
    #[cfg(target_arch = "powerpc64")]
    super::smp::start_scheduling(_boot.pseries_cpus.as_ref());
    #[cfg(target_arch = "powerpc")]
    super::smp::start_scheduling();
    #[cfg(target_arch = "mips64")]
    {
        crate::smp::enter_kernel();
        // The initial and recovered PID 1 frames inherit the local IPI mask.
        super::smp::start_aps();
    }

    unsafe { super::userfp::init_boot() };
    super::userframe::initial_frame(image.entry, image.user_sp)
}

pub(crate) fn enter_initial_process(proc: &'static mut Proc) -> ! {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
    super::smp::start_scheduling();

    #[cfg(target_arch = "sparc64")]
    super::smp::start_scheduling();
    crate::syscall::resume_user(proc)
}

#[cfg(feature = "panic-smoke")]
#[inline(never)]
pub(crate) fn panic_smoke() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    unsafe {
        core::arch::asm!("ud2", options(noreturn));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(".inst 0", options(noreturn));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!(".4byte 0", options(noreturn));
    }
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        core::arch::asm!(".word 0", options(noreturn));
    }
    #[cfg(target_arch = "mips64")]
    unsafe {
        core::arch::asm!(".word 0x00000037", options(noreturn));
    }
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    unsafe {
        core::arch::asm!(".long 0", options(noreturn));
    }
    #[cfg(target_arch = "sparc64")]
    unsafe {
        core::arch::asm!("unimp 0", options(noreturn));
    }
}
