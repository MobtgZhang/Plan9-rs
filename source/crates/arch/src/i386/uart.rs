//! i386 early console — 16550A port-I/O UART at COM1.
#![allow(dead_code)]

use super::cpu::{inb, outb};

const COM1: u16 = 0x3F8;

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80);
        outb(COM1, 1);
        outb(COM1 + 1, 0);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0xC7);
        outb(COM1 + 4, 0x0B);
    }
}

pub fn putc(b: u8) {
    unsafe {
        for _ in 0..0x10000 {
            if inb(COM1 + 5) & 0x20 != 0 { break; }
        }
        outb(COM1, b);
    }
}

pub fn try_putc(b: u8) {
    putc(b);
}

pub fn write_bytes(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' { putc(b'\r'); }
        putc(b);
    }
}

pub fn getc() -> Option<u8> {
    unsafe {
        if inb(COM1 + 5) & 1 != 0 { Some(inb(COM1)) } else { None }
    }
}

pub fn flush() {}
