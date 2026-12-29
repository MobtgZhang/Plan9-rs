// Wire constants used by the 9P2000 client.

pub(super) const TVERSION: u8 = 100;
pub(super) const TAUTH: u8 = 102;
pub(super) const TATTACH: u8 = 104;
pub(super) const RERROR: u8 = 107;
pub(super) const TFLUSH: u8 = 108;
pub(super) const RFLUSH: u8 = 109;
pub(super) const TWALK: u8 = 110;
pub(super) const TOPEN: u8 = 112;
pub(super) const TCREATE: u8 = 114;
pub(super) const TREAD: u8 = 116;
pub(super) const TWRITE: u8 = 118;
pub(super) const TCLUNK: u8 = 120;
pub(super) const TREMOVE: u8 = 122;
pub(super) const TSTAT: u8 = 124;
pub(super) const TWSTAT: u8 = 126;
pub(super) const NOTAG: u16 = u16::MAX;
pub(super) const NOFID: u32 = u32::MAX;
pub(super) const IOHDRSZ: u32 = 24;
pub(super) const MSIZE: u32 = 8192 + IOHDRSZ;
pub(super) const VERSION9P: &[u8] = b"9P2000";
