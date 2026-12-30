use core::arch::asm;

const COM1: u64 = 0x01fe_0200_03f8;

pub fn init() {}

fn read(register: u64) -> u8 {
    let value: u64;
    unsafe {
        asm!("lduba [{port}] 0x15, {value}", port = in(reg) COM1 + register,
            value = out(reg) value, options(nostack, preserves_flags));
    }
    value as u8
}

pub fn try_putc(byte: u8) -> bool {
    if super::sun4v::active() {
        return super::sun4v::putchar(byte);
    }
    if read(5) & 0x20 == 0 { return false; }
    unsafe {
        asm!("stba {byte}, [{port}] 0x15", port = in(reg) COM1,
            byte = in(reg) u64::from(byte), options(nostack, preserves_flags));
    }
    true
}

pub fn putc(byte: u8) {
    for _ in 0..100_000 {
        if try_putc(byte) { break; }
        core::hint::spin_loop();
    }
}

pub fn getc() -> Option<u8> {
    if super::sun4v::active() {
        return super::sun4v::getchar();
    }
    (read(5) & 1 != 0).then(|| read(0))
}

pub fn puts(text: &str) {
    for byte in text.bytes() {
        if byte == b'\n' { putc(b'\r'); }
        putc(byte);
    }
}

pub fn flush() {}
