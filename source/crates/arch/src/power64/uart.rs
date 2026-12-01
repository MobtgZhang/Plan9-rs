use core::sync::atomic::{AtomicU64, Ordering};

use plan9_common::sync::Spinlock;

use super::hypercall;

const H_GET_TERM_CHAR: u64 = 0x54;
const H_PUT_TERM_CHAR: u64 = 0x58;
const H_BUSY: i64 = 1;

static TERMINAL: AtomicU64 = AtomicU64::new(0);
static INPUT: Spinlock<Input> = Spinlock::new(Input { bytes: [0; 16], next: 0, end: 0 });

struct Input {
    bytes: [u8; 16],
    next: usize,
    end: usize,
}

pub fn configure(terminal: u64) { TERMINAL.store(terminal, Ordering::Relaxed); }
pub fn init() {}

pub fn putc(byte: u8) {
    for _ in 0..1024 {
        let status = send(byte);
        if status != H_BUSY { return; }
    }
}

fn send(byte: u8) -> i64 {
    hypercall(H_PUT_TERM_CHAR, [TERMINAL.load(Ordering::Relaxed), 1, u64::from(byte) << 56, 0]).0
}

pub fn try_putc(byte: u8) -> bool { send(byte) == 0 }

pub fn getc() -> Option<u8> {
    let mut input = INPUT.lock();
    if input.next == input.end {
        let (status, [count, first, second]) = hypercall(H_GET_TERM_CHAR, [TERMINAL.load(Ordering::Relaxed), 0, 0, 0]);
        if status != 0 || !(1..=16).contains(&count) { return None; }
        input.bytes[..8].copy_from_slice(&first.to_be_bytes());
        input.bytes[8..].copy_from_slice(&second.to_be_bytes());
        input.next = 0;
        input.end = count as usize;
    }
    let byte = input.bytes[input.next];
    input.next += 1;
    Some(byte)
}

pub fn puts(text: &str) {
    for byte in text.bytes() {
        if byte == b'\n' { putc(b'\r'); }
        putc(byte);
    }
}

pub fn flush() {}
