//! Kernel Message Buffer
//!
//! Implements the Plan 9 style kernel message buffer (/dev/kmesg).
//! This provides a circular buffer for kernel log messages that can be
//! read by userspace programs.
//!
//! ## Reference
//! - Plan 9: `/sys/src/9/port/kmesg.c`

use core::fmt::Write;
use spin::Mutex;

use crate::dev::{Chan, Dev, DirEntry, Error, Qid, devtype, qidtype};

/// Size of the kernel message buffer (16KB)
pub const KMESG_SIZE: usize = 16384;

struct Ring {
    bytes: [u8; KMESG_SIZE],
    read: usize,
    write: usize,
    overruns: usize,
}

impl Ring {
    fn available(&self) -> usize {
        (self.write + KMESG_SIZE - self.read) % KMESG_SIZE
    }

    fn put(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.bytes[self.write] = byte;
            self.write = (self.write + 1) % KMESG_SIZE;
            if self.write == self.read {
                self.read = (self.read + 1) % KMESG_SIZE;
                self.overruns = self.overruns.wrapping_add(1);
            }
        }
    }
}

pub struct KMesg {
    ring: Mutex<Ring>,
}

impl KMesg {
    pub const fn new() -> Self {
        Self {
            ring: Mutex::new(Ring {
                bytes: [0; KMESG_SIZE],
                read: 0,
                write: 0,
                overruns: 0,
            }),
        }
    }

    pub fn putc(&self, byte: u8) {
        self.puts(&[byte]);
    }

    /// Diagnostic output can run in an interrupt or panic while the lock is held.
    pub fn puts(&self, bytes: &[u8]) {
        if let Some(mut ring) = self.ring.try_lock() {
            ring.put(bytes);
        }
    }

    pub fn read(&self, output: &mut [u8]) -> usize {
        let mut ring = self.ring.lock();
        let count = output.len().min(ring.available());
        let first = count.min(KMESG_SIZE - ring.read);
        output[..first].copy_from_slice(&ring.bytes[ring.read..ring.read + first]);
        output[first..count].copy_from_slice(&ring.bytes[..count - first]);
        ring.read = (ring.read + count) % KMESG_SIZE;
        count
    }

    pub fn available(&self) -> usize {
        self.ring.lock().available()
    }

    pub fn sequence(&self) -> usize {
        self.ring.lock().overruns
    }

    pub fn clear(&self) {
        let mut ring = self.ring.lock();
        ring.read = 0;
        ring.write = 0;
        ring.overruns = 0;
    }
}

static KMESG: KMesg = KMesg::new();

pub fn kmesg() -> &'static KMesg {
    &KMESG
}

pub fn kmesg_putc(c: u8) {
    kmesg().putc(c);
}

pub fn kmesg_puts(s: &[u8]) {
    kmesg().puts(s);
}

struct KMesgWriter<'a>(&'a KMesg);

impl Write for KMesgWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.puts(s.as_bytes());
        Ok(())
    }
}

pub fn kmesg_printf(fmt: core::fmt::Arguments<'_>) {
    let _ = KMesgWriter(kmesg()).write_fmt(fmt);
}

/// Print a formatted kernel message with newline
///
/// Convenience function that formats the message and appends a newline.
#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => ({
        $crate::kmesg::kmesg_printf(format_args!($($arg)*));
        $crate::kmesg::kmesg_putc(b'\n');
    });
}

/// Print a formatted kernel message without newline
///
/// Convenience function for printing without trailing newline.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => ({
        $crate::kmesg::kmesg_printf(format_args!($($arg)*));
    });
}

// ============================================================================
// Kmesg Device (Plan 9 style)
// ============================================================================

/// Kernel message device
pub struct KmesgDev {
    name: &'static str,
    dev_char: char,
}

impl KmesgDev {
    /// Create a new kmesg device
    pub fn new() -> Self {
        Self {
            name: "kmesg",
            dev_char: 'K',  // 'K' for kernel messages
        }
    }
}

impl Dev for KmesgDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> {
        Ok(Chan::new(devtype::NONE, Qid::new(0, 0, qidtype::NONE), 0))
    }

    fn open(&mut self, _ch: &mut Chan, _mode: u8) -> Result<(), Error> {
        Ok(())
    }

    fn walk(&mut self, _ch: &mut Chan, _name: &str) -> Result<Option<Qid>, Error> {
        Err(Error::Enoent)
    }

    fn create(&mut self, _ch: &mut Chan, _name: &str, _mode: u8, _perm: u32) -> Result<(), Error> {
        Err(Error::Eperm)
    }

    fn close(&mut self, _ch: &mut Chan) {
        // Nothing to clean up
    }

    fn read(&mut self, _ch: &mut Chan, buf: &mut [u8], _offset: u64) -> Result<usize, Error> {
        let km = kmesg();
        let n = km.read(buf);
        Ok(n)
    }

    fn write(&mut self, _ch: &mut Chan, buf: &[u8], _offset: u64) -> Result<usize, Error> {
        kmesg().ring.lock().put(buf);
        Ok(buf.len())
    }

    fn stat(&mut self, _ch: &mut Chan) -> Result<DirEntry, Error> {
        Ok(DirEntry {
            dev: devtype::NONE,
            qid: Qid::new(0, 0, qidtype::NONE),
            mode: 0o666,
            atime: 0,
            mtime: 0,
            length: kmesg().available() as u64,
            name: b"kmesg".to_vec(),
            uid: 0,
            gid: 0,
})
    }

    fn wstat(&mut self, _ch: &mut Chan, _dir: &DirEntry) -> Result<(), Error> {
        // Allow clearing the buffer via wstat
        if _dir.length == 0 {
            kmesg().clear();
            Ok(())
        } else {
            Err(Error::Eperm)
        }
    }

    fn remove(&mut self, _ch: &mut Chan) -> Result<(), Error> {
        Err(Error::Eperm)
    }

    fn dev_char(&self) -> char {
        self.dev_char
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

// ============================================================================
// Global Console Output with Kmesg Integration
// ============================================================================

/// Print character to both console and kmesg buffer
pub fn console_putc(c: u8) {
    // Write to kmesg buffer
    kmesg_putc(c);
    // Also write to hardware console
    crate::cons::putchar(c);
}

/// Print string to both console and kmesg buffer
pub fn console_puts(s: &[u8]) {
    // Write to kmesg buffer
    kmesg_puts(s);
    // Also write to hardware console
    crate::cons::puts(s);
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn expect(args: core::fmt::Arguments<'_>, expected: &[u8]) {
        let log = KMesg::new();
        KMesgWriter(&log).write_fmt(args).unwrap();
        let mut output = [0; 32];
        for chunk in expected.chunks(4) {
            assert_eq!(log.read(&mut output[..chunk.len()]), chunk.len());
            assert_eq!(&output[..chunk.len()], chunk);
        }
        assert_eq!(log.read(&mut output), 0);
    }

    #[test_case]
    fn formatting_and_partial_reads() {
        expect(format_args!("Hello"), b"Hello");
        expect(format_args!("Value: {}", 42), b"Value: 42");
        expect(format_args!("Hex: {:x}", 0xdeadbeefu32), b"Hex: deadbeef");
        expect(format_args!("{} + {} = {}", 1, 2, 3), b"1 + 2 = 3");
        expect(format_args!("Width: {:5}", 42), b"Width:    42");
    }

    #[test_case]
    fn wrap_preserves_the_newest_bytes() {
        let log = KMesg::new();
        for n in 0..KMESG_SIZE + 6 {
            log.putc(n as u8);
        }
        assert_eq!(log.available(), KMESG_SIZE - 1);
        assert_eq!(log.sequence(), 7);
        let mut output = [0; 8];
        assert_eq!(log.read(&mut output), output.len());
        assert_eq!(output, [7, 8, 9, 10, 11, 12, 13, 14]);

        let mut rest = alloc::vec![0; KMESG_SIZE];
        let count = log.read(&mut rest);
        assert_eq!(count, KMESG_SIZE - 9);
        assert_eq!(&rest[count - 7..count], &[255, 0, 1, 2, 3, 4, 5]);
        assert_eq!(log.available(), 0);
    }

    #[test_case]
    fn diagnostic_output_does_not_wait_on_the_log_lock() {
        let log = KMesg::new();
        {
            let _guard = log.ring.lock();
            log.puts(b"nested log");
        }
        assert_eq!(log.available(), 0);
    }
}
