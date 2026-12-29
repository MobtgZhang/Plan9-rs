//! Polling Mac I/O ESCC console, on firmware-configured serial ports.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};

const RX_READY: u8 = 1;
const TX_READY: u8 = 4;
const DATA_OFFSET: u32 = 16;
static CONTROL: AtomicU32 = AtomicU32::new(0);

/// Install the physical address of a configured ESCC channel.
///
/// # Safety
/// The caller must verify that the byte registers at `control` and
/// `control + 16` are the ESCC status and data registers.
pub unsafe fn configure(control: u32) {
    CONTROL.store(control, Ordering::Relaxed);
}

pub fn init() {}

fn port() -> Option<u32> {
    let control = CONTROL.load(Ordering::Relaxed);
    (control != 0).then_some(control)
}

fn read_byte(address: u32) -> u8 {
    // SAFETY: the address is a byte-access ESCC register discovered at boot.
    unsafe {
        let byte = (address as *const u8).read_volatile();
        asm!("eieio", options(nostack));
        byte
    }
}

pub fn try_putc(byte: u8) -> bool {
    let Some(control) = port() else { return false };
    if read_byte(control) & TX_READY == 0 {
        return false;
    }
    // SAFETY: configure established that this is the channel's data port.
    unsafe {
        ((control + DATA_OFFSET) as *mut u8).write_volatile(byte);
        asm!("eieio", options(nostack));
    }
    true
}

pub fn putc(byte: u8) {
    for _ in 0..4096 {
        if try_putc(byte) {
            return;
        }
        core::hint::spin_loop();
    }
}

pub fn getc() -> Option<u8> {
    let control = port()?;
    (read_byte(control) & RX_READY != 0).then(|| read_byte(control + DATA_OFFSET))
}

pub fn write_bytes(bytes: &[u8]) {
    for &byte in bytes {
        if byte == b'\n' {
            putc(b'\r');
        }
        putc(byte);
    }
}

pub fn flush() {}
