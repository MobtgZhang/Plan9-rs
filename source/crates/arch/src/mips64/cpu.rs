use core::arch::asm;

#[inline]
pub fn read_cp0<const REG: u8, const SEL: u8>() -> u64 {
    let value: u64;
    unsafe { asm!("dmfc0 {value}, ${reg}, {sel}", value = out(reg) value, reg = const REG, sel = const SEL, options(nomem, nostack)); }
    value
}

#[inline]
pub unsafe fn write_cp0<const REG: u8, const SEL: u8>(value: u64) {
    asm!("dmtc0 {value}, ${reg}, {sel}", "ehb", value = in(reg) value, reg = const REG, sel = const SEL, options(nostack));
}

pub fn cpu_id() -> usize { read_cp0::<15, 1>() as usize & 0x3ff }

pub fn interrupts_enabled() -> bool { read_cp0::<12, 0>() & 7 == 1 }

pub fn disable_interrupts() {
    unsafe { asm!("di", "ehb", options(nostack)); }
}

pub fn enable_interrupts() {
    unsafe { asm!("ei", "ehb", options(nostack)); }
}

pub use disable_interrupts as cli;
pub use enable_interrupts as sti;

pub fn hlt() {
    if interrupts_enabled() {
        unsafe { asm!("wait", options(nostack)); }
    } else {
        core::hint::spin_loop();
    }
}

#[inline]
pub fn sync() {
    unsafe { asm!("sync", options(nostack)); }
}
