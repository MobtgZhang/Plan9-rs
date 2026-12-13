//! Device Tests
//!
//! Tests for device drivers and the device framework.

use crate::dev::{Chan, Dev, Error, Qid, RootDev, devtype, qidtype};

#[test_case]
fn test_rootdev_creation() {
    let dev = RootDev::new();
    assert_eq!(dev.dev_char(), '/');
    assert_eq!(dev.name(), "root");
}

#[test_case]
fn test_qid_creation() {
    let qid = Qid::new(0, 0, qidtype::DIR);
    assert!(qid.is_dir());
    assert_eq!(qid.path, 0);
}

#[test_case]
fn test_qid_file() {
    let qid = Qid::new(1, 0, qidtype::FILE);
    assert!(!qid.is_dir());
    assert_eq!(qid.path, 1);
}

#[test_case]
fn test_rootdev_lookup_dirs() {
    let mut dev = RootDev::new();
    let mut root = Chan::new(devtype::NONE, Qid::new(0, 0, qidtype::DIR), 0);
    let dev_dir = dev.walk(&mut root, "dev").unwrap().unwrap();
    assert!(dev_dir.is_dir());
    assert_eq!(dev_dir.path, 1);
    assert!(matches!(dev.walk(&mut root, "missing"), Err(Error::Enoent)));
}
