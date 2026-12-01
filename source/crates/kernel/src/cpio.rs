//! Borrowed payloads from the initial `newc` root file system.

use alloc::string::String;
use alloc::vec::Vec;

pub struct CpioEntry<'archive> {
    pub name: String,
    pub data: &'archive [u8],
    pub mode: u32,
    pub is_dir: bool,
}

pub fn parse_newc(archive: &[u8]) -> Vec<CpioEntry<'_>> {
    plan9_bootfs::Entries::new(archive)
        .map_while(Result::ok)
        .map(|entry| {
            let is_dir = entry.is_dir();
            CpioEntry {
                name: String::from_utf8_lossy(entry.name).into_owned(),
                data: if is_dir { &[] } else { entry.data },
                mode: entry.mode & 0o7777,
                is_dir,
            }
        })
        .collect()
}
