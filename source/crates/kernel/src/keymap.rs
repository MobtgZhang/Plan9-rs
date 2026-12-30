//! PS/2 keyboard scancode translation.
//!
//! The kernel keeps no input line discipline: whatever bytes the keyboard
//! produces land in the console device verbatim.  This module owns the
//! scan-code-set-1 to byte mapping, the modifier state (Shift, Caps Lock,
//! Ctrl) and the escape sequences for the cursor keys that the shell's line
//! editor understands.
//!
//! Modifier state is plain atomics rather than a lock because the mapping
//! runs from interrupt context and from the polling path in `dev.rs`.

use core::sync::atomic::{AtomicBool, Ordering};

/// Shift is currently held (either shift key).
static SHIFT: AtomicBool = AtomicBool::new(false);
/// Caps Lock is engaged.
static CAPS: AtomicBool = AtomicBool::new(false);
/// Control is currently held.
static CTRL: AtomicBool = AtomicBool::new(false);
/// Set when an 0xE0 prefix was seen, so the next code is "extended".
static EXTENDED: AtomicBool = AtomicBool::new(false);
/// Set while the keyboard IRQ handler is processing a scancode.  The
/// polling read path in `dev.rs` consults it to avoid consuming the same
/// keystroke a second time when the interrupt arrives mid-poll.
static IN_IRQ: AtomicBool = AtomicBool::new(false);

/// Claim the keyboard controller from the IRQ handler.
pub fn in_irq_mark() {
    IN_IRQ.store(true, Ordering::Release);
}

/// Release the keyboard controller after the IRQ handler finished.
pub fn in_irq_clear() {
    IN_IRQ.store(false, Ordering::Release);
}

/// Set when the *interrupt* path has already consumed a scancode that the
/// polling path has not yet seen, so the poller must not read port 0x60
/// again for this keystroke (QEMU keeps the port readable for a moment
/// after the IRQ, which otherwise produces double-delivered keys).
static IRQ_DELIVERED: AtomicBool = AtomicBool::new(false);

/// Returns true while the IRQ handler owns the keyboard controller.
pub fn irq_in_progress() -> bool {
    IN_IRQ.load(Ordering::Acquire)
}

/// Mark that the interrupt path has consumed a scancode that is now
/// queued in the console input buffer.
pub fn mark_irq_delivered() {
    IRQ_DELIVERED.store(true, Ordering::Release);
}

/// Clear the "delivered" flag once the polling path has observed it.
pub fn clear_irq_delivered() {
    IRQ_DELIVERED.store(false, Ordering::Release);
}

/// True when the last keystroke was consumed by the interrupt path and
/// the polling path should stand down for this round.
pub fn irq_delivered_pending() -> bool {
    IRQ_DELIVERED.load(Ordering::Acquire)
}

/// Navigation keys use SS3 after the application enables DECCKM.
pub(crate) fn cursor_key(key: u8) -> &'static [u8] {
    match (crate::console::application_cursor_keys(), key) {
        (false, b'A') => b"\x1b[A",
        (false, b'B') => b"\x1b[B",
        (false, b'C') => b"\x1b[C",
        (false, b'D') => b"\x1b[D",
        (false, b'H') => b"\x1b[H",
        (false, b'F') => b"\x1b[F",
        (true, b'A') => b"\x1bOA",
        (true, b'B') => b"\x1bOB",
        (true, b'C') => b"\x1bOC",
        (true, b'D') => b"\x1bOD",
        (true, b'H') => b"\x1bOH",
        (true, b'F') => b"\x1bOF",
        _ => b"",
    }
}

pub(crate) const FUNCTION_KEYS: [&[u8]; 12] = [
    b"\x1bOP", b"\x1bOQ", b"\x1bOR", b"\x1bOS", b"\x1b[15~", b"\x1b[17~",
    b"\x1b[18~", b"\x1b[19~", b"\x1b[20~", b"\x1b[21~", b"\x1b[23~", b"\x1b[24~",
];
const ESC_INS: &[u8] = b"\x1b[2~";
const ESC_DEL: &[u8] = b"\x1b[3~";
const ESC_PGUP: &[u8] = b"\x1b[5~";
const ESC_PGDN: &[u8] = b"\x1b[6~";

/// Unshifted and shifted legends for the main keyboard block, indexed by
/// scan code.
fn base(scan: u8) -> Option<(u8, u8)> {
    Some(match scan {
        0x02 => (b'1', b'!'),
        0x03 => (b'2', b'@'),
        0x04 => (b'3', b'#'),
        0x05 => (b'4', b'$'),
        0x06 => (b'5', b'%'),
        0x07 => (b'6', b'^'),
        0x08 => (b'7', b'&'),
        0x09 => (b'8', b'*'),
        0x0A => (b'9', b'('),
        0x0B => (b'0', b')'),
        0x0C => (b'-', b'_'),
        0x0D => (b'=', b'+'),
        0x10 => (b'q', b'Q'),
        0x11 => (b'w', b'W'),
        0x12 => (b'e', b'E'),
        0x13 => (b'r', b'R'),
        0x14 => (b't', b'T'),
        0x15 => (b'y', b'Y'),
        0x16 => (b'u', b'U'),
        0x17 => (b'i', b'I'),
        0x18 => (b'o', b'O'),
        0x19 => (b'p', b'P'),
        0x1A => (b'[', b'{'),
        0x1B => (b']', b'}'),
        0x1E => (b'a', b'A'),
        0x1F => (b's', b'S'),
        0x20 => (b'd', b'D'),
        0x21 => (b'f', b'F'),
        0x22 => (b'g', b'G'),
        0x23 => (b'h', b'H'),
        0x24 => (b'j', b'J'),
        0x25 => (b'k', b'K'),
        0x26 => (b'l', b'L'),
        0x27 => (b';', b':'),
        0x28 => (b'\'', b'"'),
        0x29 => (b'`', b'~'),
        0x2B => (b'\\', b'|'),
        0x2C => (b'z', b'Z'),
        0x2D => (b'x', b'X'),
        0x2E => (b'c', b'C'),
        0x2F => (b'v', b'V'),
        0x30 => (b'b', b'B'),
        0x31 => (b'n', b'N'),
        0x32 => (b'm', b'M'),
        0x33 => (b',', b'<'),
        0x34 => (b'.', b'>'),
        0x35 => (b'/', b'?'),
        0x39 => (b' ', b' '),
        _ => return None,
    })
}

/// Translate one raw scan code (with its break/release bit) into zero or
/// more bytes to append to the console input stream.
///
/// Returns a static slice: the mapping never builds a buffer, so the
/// interrupt handler can hand the bytes straight to the console device.
pub fn translate(scan: u8) -> &'static [u8] {
    // The 0xE0 prefix marks the grey navigation keys.
    if scan == 0xE0 {
        EXTENDED.store(true, Ordering::Release);
        return b"";
    }
    let released = scan & 0x80 != 0;
    let code = scan & 0x7F;
    let extended = EXTENDED.swap(false, Ordering::AcqRel);
    if extended && code != 0x1D {
        if released {
            return b"";
        }
        return match code {
            0x48 => cursor_key(b'A'),
            0x50 => cursor_key(b'B'),
            0x4D => cursor_key(b'C'),
            0x4B => cursor_key(b'D'),
            0x47 => cursor_key(b'H'),
            0x4F => cursor_key(b'F'),
            0x52 => ESC_INS,
            0x53 => ESC_DEL,
            0x49 => ESC_PGUP,
            0x51 => ESC_PGDN,
            0x1C => b"\n", // Keypad Enter.
            0x35 => b"/",  // Keypad slash.
            _ => b"",
        };
    }

    // Modifier keys change state on both press and release.
    match code {
        0x2A | 0x36 => {
            SHIFT.store(!released, Ordering::Release);
            return b"";
        }
        0x1D => {
            // Right Ctrl uses the same code with the extended prefix.
            CTRL.store(!released, Ordering::Release);
            return b"";
        }
        0x3A => {
            if !released {
                CAPS.store(!CAPS.load(Ordering::Acquire), Ordering::Release);
            }
            return b"";
        }
        _ => {}
    }

    if released {
        return b"";
    }

    let out: &'static [u8] = match code {
        0x01 => b"\x1b",
        0x0E => b"\x7f", // Backspace: DEL, what the line editor erases on
        0x0F => b"\t",
        0x1C => b"\n", // Enter (main block)
        0x3B..=0x44 => FUNCTION_KEYS[(code - 0x3B) as usize],
        0x57..=0x58 => FUNCTION_KEYS[(code - 0x57 + 10) as usize],
        _ => {
            let (lo, hi) = match base(code) {
                Some(p) => p,
                None => return b"",
            };
            let shift = SHIFT.load(Ordering::Acquire);
            let caps = CAPS.load(Ordering::Acquire);
            let mut ch = if shift { hi } else { lo };
            // Caps Lock affects letters only, and combines with Shift by
            // cancelling it (the usual behaviour).
            if caps && lo.is_ascii_lowercase() {
                let flipped = shift;
                ch = if flipped { lo } else { hi };
            }
            if CTRL.load(Ordering::Acquire) {
                // Ctrl-A .. Ctrl-Z map to 0x01 .. 0x1A.
                let upper = ch.to_ascii_uppercase();
                if upper.is_ascii_uppercase() {
                    return ctrl_byte(upper - b'A' + 1);
                }
                if ch == b'[' {
                    return ctrl_byte(0x1b);
                }
                if ch == b'\\' {
                    return ctrl_byte(0x1c);
                }
            }
            return single(ch);
        }
    };
    out
}

/// Single-byte slice for the common printable case.
fn single(ch: u8) -> &'static [u8] {
    ONE_BYTES.get(ch as usize).map(|b| &b[..]).unwrap_or(b"")
}

/// One-byte static array for every byte value, used by `single`.
static ONE_BYTES: [[u8; 1]; 256] = {
    let mut t = [[0u8; 1]; 256];
    let mut i = 0;
    while i < 256 {
        t[i][0] = i as u8;
        i += 1;
    }
    t
};

fn ctrl_byte(v: u8) -> &'static [u8] {
    ONE_BYTES.get(v as usize).map(|b| &b[..]).unwrap_or(b"")
}
