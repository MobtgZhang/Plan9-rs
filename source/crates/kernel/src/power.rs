//! Platform reset and power-off behind the privileged `#cpowerctl` device.

use core::sync::atomic::{AtomicBool, Ordering};
use crate::dev::Error;

static POWER_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

pub(crate) fn control(data: &[u8]) -> Result<(), Error> {
    let action = match core::str::from_utf8(data).map(str::trim) {
        Ok("reboot") => reboot,
        Ok("poweroff") => poweroff,
        _ => return Err(Error::Einval),
    };
    if POWER_IN_PROGRESS.swap(true, Ordering::AcqRel) {
        return Err(Error::Eagain);
    }
    let result = crate::filemapping::sync_all(false)
        .and_then(|()| crate::rootdisk::sync_for_power())
        .map_err(|_| Error::Eio)
        .and_then(|()| {
            action();
            Err(Error::Eio)
        });
    POWER_IN_PROGRESS.store(false, Ordering::Release);
    result
}

#[cfg(target_arch = "powerpc64")]
static PSERIES_REBOOT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(target_arch = "powerpc64")]
static PSERIES_POWEROFF: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(target_arch = "powerpc64")]
pub(crate) fn configure_pseries(power: plan9_bootfs::handoff::PseriesPower) {
    PSERIES_REBOOT.store(power.reboot.unwrap_or(0), Ordering::Relaxed);
    PSERIES_POWEROFF.store(power.poweroff.unwrap_or(0), Ordering::Relaxed);
}

pub(crate) fn reboot() {
    #[cfg(target_arch = "powerpc")]
    crate::power32::reboot();
    #[cfg(target_arch = "powerpc64")]
    {
        let token = PSERIES_REBOOT.load(Ordering::Relaxed);
        if token != 0 {
            let mut packet = [token, 0, 1, u32::MAX];
            // The kernel stack is in identity-mapped real memory.
            unsafe { plan9_arch::power64::qemu_rtas(packet.as_mut_ptr()); }
        }
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    plan9_arch::hal::outb(0xcf9, 0x06);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("hvc #0", inout("x0") 0x8400_0009u64 => _, clobber_abi("C"), options(nostack));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("ecall", in("a7") 0x5352_5354usize, in("a6") 0usize,
            inout("a0") 1usize => _, inout("a1") 1usize => _, options(nostack));
    }
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        let register = plan9_arch::loongarch64::mmu::mmio_phys_to_virt(0x100e_001e);
        (register as *mut u8).write_volatile(0x42);
    }
    #[cfg(target_arch = "mips64")]
    unsafe {
        let register = plan9_arch::mips64::mmu::mmio_phys_to_virt(0x1008_0010);
        (register as *mut u8).write_volatile(0);
    }
    #[cfg(target_arch = "sparc64")]
    {
        // QEMU sun4u exposes an i8042 command port on the Sabre EBus.
        const COMMAND_PORT: u16 = 0x64;
        const INPUT_BUFFER_FULL: u8 = 1 << 1;
        const PULSE_RESET: u8 = 0xfe;
        for _ in 0..1024 {
            if plan9_arch::sparc64::io::inb(COMMAND_PORT) & INPUT_BUFFER_FULL == 0 {
                plan9_arch::sparc64::io::outb(COMMAND_PORT, PULSE_RESET);
                break;
            }
            core::hint::spin_loop();
        }
    }
}

fn poweroff() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    crate::acpi::acpi_shutdown();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("hvc #0", inout("x0") 0x8400_0008u64 => _, clobber_abi("C"), options(nostack));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("ecall", in("a7") 0x5352_5354usize, in("a6") 0usize,
            inout("a0") 0usize => _, inout("a1") 0usize => _, options(nostack));
    }
    #[cfg(target_arch = "powerpc64")]
    {
        let token = PSERIES_POWEROFF.load(Ordering::Relaxed);
        if token != 0 {
            let mut packet = [token, 2, 1, u32::MAX, u32::MAX, u32::MAX];
            unsafe { plan9_arch::power64::qemu_rtas(packet.as_mut_ptr()); }
        }
    }
}
