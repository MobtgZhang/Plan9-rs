//! PowerPC G4 supervisor registers.

use core::arch::asm;

pub const MSR_EE: u32 = 1 << 15;
pub const MSR_PR: u32 = 1 << 14;
pub const MSR_FP: u32 = 1 << 13;
pub const MSR_IR: u32 = 1 << 5;
pub const MSR_DR: u32 = 1 << 4;

pub fn msr() -> u32 {
    let value;
    // SAFETY: mfmsr only reads the supervisor machine state.
    unsafe { asm!("mfmsr {value}", value = out(reg) value, options(nomem, nostack)) };
    value
}

pub unsafe fn read_spr<const SPR: u16>() -> u32 {
    let value;
    // SAFETY: the caller selects a readable SPR for the current CPU mode.
    unsafe {
        asm!("mfspr {value}, {spr}", value = out(reg) value, spr = const SPR, options(nomem, nostack))
    };
    value
}

pub unsafe fn write_spr<const SPR: u16>(value: u32) {
    // SAFETY: the caller supplies a valid value for the selected SPR.
    unsafe {
        asm!("mtspr {spr}, {value}", spr = const SPR, value = in(reg) value, options(nostack))
    };
}

pub fn interrupts_enabled() -> bool {
    msr() & MSR_EE != 0
}

pub fn disable_interrupts() {
    // SAFETY: the kernel runs in supervisor mode and only changes MSR[EE].
    unsafe { asm!("mtmsr {value}", "isync", value = in(reg) msr() & !MSR_EE, options(nostack)) };
}

pub fn enable_interrupts() {
    // SAFETY: callers enable interrupts after installing valid vectors.
    unsafe { asm!("mtmsr {value}", "isync", value = in(reg) msr() | MSR_EE, options(nostack)) };
}

pub use disable_interrupts as cli;
pub use enable_interrupts as sti;

pub fn hlt() {
    core::hint::spin_loop();
}

pub fn sync() {
    // SAFETY: sync orders memory access without modifying registers.
    unsafe { asm!("sync", options(nostack)) };
}

/// Publish newly written instructions at their real-mode addresses.
pub fn sync_text(address: u64, len: usize) {
    if len == 0 {
        return;
    }
    const LINE_SIZE: usize = 32;
    let start = address as usize;
    let end = start.checked_add(len).expect("PPC32 cache range overflow");
    let lines = ((start & !(LINE_SIZE - 1))..end).step_by(LINE_SIZE);
    // SAFETY: callers provide loaded RAM addresses. Cache maintenance does
    // not access the instructions through the user MMU.
    unsafe {
        for line in lines.clone() {
            asm!("dcbst 0, {line}", line = in(reg) line, options(nostack));
        }
        sync();
        for line in lines {
            asm!("icbi 0, {line}", line = in(reg) line, options(nostack));
        }
        asm!("sync", "isync", options(nostack));
    }
}
