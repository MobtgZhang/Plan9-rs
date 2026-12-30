use core::arch::asm;

pub const MSR_EE: u64 = 1 << 15;
pub const MSR_PR: u64 = 1 << 14;
pub const MSR_FP: u64 = 1 << 13;
pub const MSR_IR: u64 = 1 << 5;
pub const MSR_DR: u64 = 1 << 4;
pub const MSR_SF: u64 = 1 << 63;
pub const MSR_VEC: u64 = 1 << 25;
pub const MSR_VSX: u64 = 1 << 23;
pub const MAX_CPUS: usize = 32;

pub fn cpu_id() -> usize { read_spr::<275>() as usize }

/// Reserve SPRG3 for the kernel's logical CPU number.
pub unsafe fn set_cpu_id(id: usize) {
    write_spr::<275>(id as u64);
}

pub fn msr() -> u64 {
    let value;
    unsafe { asm!("mfmsr {value}", value = out(reg) value, options(nomem, nostack)); }
    value
}

pub fn read_spr<const SPR: u16>() -> u64 {
    let value;
    unsafe { asm!("mfspr {value}, {spr}", value = out(reg) value, spr = const SPR, options(nomem, nostack)); }
    value
}

pub unsafe fn write_spr<const SPR: u16>(value: u64) {
    asm!("mtspr {spr}, {value}", spr = const SPR, value = in(reg) value, options(nostack));
}

pub fn interrupts_enabled() -> bool { msr() & MSR_EE != 0 }

pub fn disable_interrupts() {
    unsafe { asm!("mtmsrd {value}, 1", value = in(reg) msr() & !MSR_EE, options(nostack)); }
}

pub fn enable_interrupts() {
    unsafe { asm!("mtmsrd {value}, 1", value = in(reg) msr() | MSR_EE, options(nostack)); }
}

/// Enable the register files used by the user context switch.
pub unsafe fn enable_fpu() {
    asm!(
        "mtmsrd {msr}",
        "isync",
        msr = in(reg) (msr() | MSR_FP | MSR_VEC | MSR_VSX),
        options(nostack),
    );
}

pub use disable_interrupts as cli;
pub use enable_interrupts as sti;

pub fn hlt() { core::hint::spin_loop(); }

pub fn sync() {
    unsafe { asm!("sync", options(nostack)); }
}

pub fn sync_text(start: u64, size: usize) {
    let end = start + size as u64;
    unsafe {
        for address in (start..end).step_by(4) {
            asm!("dcbst 0, {address}", address = in(reg) address, options(nostack));
        }
        sync();
        for address in (start..end).step_by(4) {
            asm!("icbi 0, {address}", address = in(reg) address, options(nostack));
        }
        asm!("sync", "isync", options(nostack));
    }
}
