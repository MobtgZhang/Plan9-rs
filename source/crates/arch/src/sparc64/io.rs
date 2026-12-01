use core::arch::asm;

const SABRE_IO: u64 = 0x01fe_0200_0000;

pub fn inb(port: u16) -> u8 {
    let value: u64;
    unsafe {
        asm!("lduba [{address}] 0x1d, {value}",
            address = in(reg) SABRE_IO + u64::from(port), value = out(reg) value,
            options(nostack, preserves_flags));
    }
    value as u8
}

pub fn outb(port: u16, value: u8) {
    unsafe {
        asm!("stba {value}, [{address}] 0x1d",
            address = in(reg) SABRE_IO + u64::from(port), value = in(reg) u64::from(value),
            options(nostack, preserves_flags));
    }
}

pub fn inw(port: u16) -> u16 {
    let value: u64;
    unsafe {
        asm!("lduha [{address}] 0x1d, {value}",
            address = in(reg) SABRE_IO + u64::from(port), value = out(reg) value,
            options(nostack, preserves_flags));
    }
    value as u16
}

pub fn outw(port: u16, value: u16) {
    unsafe {
        asm!("stha {value}, [{address}] 0x1d",
            address = in(reg) SABRE_IO + u64::from(port), value = in(reg) u64::from(value),
            options(nostack, preserves_flags));
    }
}
