use core::arch::asm;

const PSTATE_IE: u64 = 2;

pub const STACK_BIAS: u64 = 2047;

fn pstate() -> u64 {
    let value;
    unsafe { asm!("rdpr %pstate, {value}", value = out(reg) value, options(nomem, nostack, preserves_flags)); }
    value
}

pub fn interrupts_enabled() -> bool { pstate() & PSTATE_IE != 0 }

pub fn disable_interrupts() {
    unsafe { asm!("wrpr {value}, 0, %pstate", value = in(reg) pstate() & !PSTATE_IE, options(nostack, preserves_flags)); }
}

pub fn enable_interrupts() {
    unsafe { asm!("wrpr {value}, 0, %pstate", value = in(reg) pstate() | PSTATE_IE, options(nostack, preserves_flags)); }
}

pub use disable_interrupts as cli;
pub use enable_interrupts as sti;

pub fn hlt() { core::hint::spin_loop(); }

pub fn sync() {
    unsafe { asm!("membar #Sync", options(nostack, preserves_flags)); }
}

pub fn sync_text(start: u64, size: usize) {
    for address in ((start & !7)..start + size as u64).step_by(8) {
        unsafe { asm!("flush {address}", address = in(reg) address, options(nostack, preserves_flags)); }
    }
    sync();
}
