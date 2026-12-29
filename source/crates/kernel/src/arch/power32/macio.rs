//! Firmware-discovered Mac I/O devices used in supervisor real mode.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};

use plan9_arch::power32::timer;

static ATA: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
static PMU: AtomicU32 = AtomicU32::new(0);

/// The firmware loader supplies validated physical register windows, or zero.
pub(super) fn configure(ata: [u32; 2], pmu: u32) {
    for (register, base) in ATA.iter().zip(ata) {
        register.store(base, Ordering::Release);
    }
    PMU.store(pmu, Ordering::Release);
}

pub(crate) fn ata_channels() -> impl Iterator<Item = u32> {
    ATA.iter().map(|base| base.load(Ordering::Acquire)).filter(|&base| base != 0)
}

const PORT_B: u32 = 0;
const DIRECTION_B: u32 = 0x400;
const SHIFT: u32 = 0x1400;
const AUXILIARY: u32 = 0x1600;
const ACKNOWLEDGE: u8 = 0x08;
const REQUEST: u8 = 0x10;
const SHIFT_CONTROL: u8 = 0x1c;
const SHIFT_OUT_EXTERNAL: u8 = 0x1c;
const PMU_RESET: u8 = 0xd0;

pub(crate) fn reboot() {
    let base = PMU.load(Ordering::Acquire);
    if base == 0 {
        return;
    }

    // The kernel owns the VIA after quiescing Open Firmware. The request
    // and acknowledge signals are both active low.
    let read = |offset: u32| unsafe {
        let value = ((base + offset) as *const u8).read_volatile();
        asm!("eieio", options(nostack));
        value
    };
    let write = |offset: u32, value| unsafe {
        ((base + offset) as *mut u8).write_volatile(value);
        asm!("eieio", options(nostack));
    };
    let wait_acknowledge = |high| {
        let start = timer::ms_since_boot();
        while (read(PORT_B) & ACKNOWLEDGE != 0) != high {
            if timer::ms_since_boot().wrapping_sub(start) >= 40 {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    };

    let idle = read(PORT_B) | REQUEST;
    write(PORT_B, idle);
    write(DIRECTION_B, (read(DIRECTION_B) | REQUEST) & !ACKNOWLEDGE);
    if !wait_acknowledge(true) {
        return;
    }
    write(AUXILIARY, (read(AUXILIARY) & !SHIFT_CONTROL) | SHIFT_OUT_EXTERNAL);
    write(SHIFT, PMU_RESET);
    write(PORT_B, idle & !REQUEST);
    let accepted = wait_acknowledge(false);
    write(PORT_B, idle);
    if accepted && wait_acknowledge(true) {
        // Give the PMU time to assert hardware reset before the panic
        // handler announces its halt fallback.
        let start = timer::ms_since_boot();
        while timer::ms_since_boot().wrapping_sub(start) < 1_000 {
            core::hint::spin_loop();
        }
    }
}
