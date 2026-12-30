// SFTP version 3 packet layout, draft-ietf-secsh-filexfer-02.
use alloc::{format, string::String, vec::Vec};
use cmd::syscall;

use super::{common::{c_string, Result}, wire::{Fields, Packet}};

pub const INIT: u8 = 1;
pub const VERSION: u8 = 2;
pub const OPEN: u8 = 3;
pub const CLOSE: u8 = 4;
pub const READ: u8 = 5;
pub const WRITE: u8 = 6;
pub const LSTAT: u8 = 7;
pub const FSTAT: u8 = 8;
pub const SETSTAT: u8 = 9;
pub const FSETSTAT: u8 = 10;
pub const OPENDIR: u8 = 11;
pub const READDIR: u8 = 12;
pub const REMOVE: u8 = 13;
pub const MKDIR: u8 = 14;
pub const RMDIR: u8 = 15;
pub const REALPATH: u8 = 16;
pub const STAT: u8 = 17;
pub const RENAME: u8 = 18;
pub const READLINK: u8 = 19;
pub const SYMLINK: u8 = 20;
pub const STATUS: u8 = 101;
pub const HANDLE: u8 = 102;
pub const DATA: u8 = 103;
pub const NAME: u8 = 104;
pub const ATTRS: u8 = 105;

pub const OK: u32 = 0;
pub const EOF: u32 = 1;
pub const NO_FILE: u32 = 2;
pub const DENIED: u32 = 3;
pub const FAILURE: u32 = 4;
pub const BAD_MESSAGE: u32 = 5;
pub const UNSUPPORTED: u32 = 8;

pub const RD: u32 = 1;
pub const WR: u32 = 2;
pub const APPEND: u32 = 4;
pub const CREAT: u32 = 8;
pub const TRUNC: u32 = 16;
pub const EXCL: u32 = 32;
pub const BLOCK: usize = 24 * 1024;

#[derive(Default)]
pub struct Attributes {
    pub size: Option<u64>,
    pub mode: Option<u32>,
    pub times: Option<(u32, u32)>,
    pub ownership: bool,
}

impl Attributes {
    pub fn from_stat(record: &[u8]) -> Self {
        let raw = u32::from_le_bytes(record[21..25].try_into().unwrap());
        let kind = if raw & syscall::DMDIR != 0 { 0o040000 } else { 0o100000 };
        Self {
            size: Some(u64::from_le_bytes(record[33..41].try_into().unwrap())),
            mode: Some(kind | raw & 0o777),
            times: Some((
                u32::from_le_bytes(record[25..29].try_into().unwrap()),
                u32::from_le_bytes(record[29..33].try_into().unwrap()),
            )),
            ownership: false,
        }
    }

    pub fn parse(fields: &mut Fields<'_>) -> Result<Self> {
        let flags = fields.u32()?;
        if flags & !0x8000_000f != 0 {
            return Err("unsupported attribute flags".into());
        }
        let size = (flags & 1 != 0).then(|| fields.u64()).transpose()?;
        let ownership = flags & 2 != 0;
        if ownership {
            fields.take(8)?;
        }
        let mode = (flags & 4 != 0).then(|| fields.u32()).transpose()?;
        let times = (flags & 8 != 0).then(|| Ok::<_, String>((fields.u32()?, fields.u32()?))).transpose()?;
        if flags & 0x8000_0000 != 0 {
            for _ in 0..fields.u32()? {
                fields.string()?;
                fields.string()?;
            }
        }
        Ok(Self { size, mode, times, ownership })
    }

    pub fn encode(&self, packet: &mut Packet) {
        packet.u32(u32::from(self.size.is_some())
            | (u32::from(self.mode.is_some()) << 2)
            | (u32::from(self.times.is_some()) << 3));
        if let Some(size) = self.size {
            packet.u64(size);
        }
        if let Some(mode) = self.mode {
            packet.u32(mode);
        }
        if let Some((atime, mtime)) = self.times {
            packet.u32(atime);
            packet.u32(mtime);
        }
    }

    pub fn directory(&self) -> bool {
        self.mode.is_some_and(|mode| mode & 0o170000 == 0o040000)
    }
}

pub fn cwd() -> Result<String> {
    let mut path = [0; 256];
    let len = syscall::getcwd(&mut path);
    if len <= 0 || len as usize >= path.len() {
        return Err("cannot read working directory".into());
    }
    Ok(core::str::from_utf8(&path[..len as usize]).map_err(|_| "invalid working directory")?.into())
}

pub fn path_attributes(path: &str, follow: bool) -> Result<Attributes> {
    let raw = c_string(path)?;
    if !follow {
        let mut target = [0; 256];
        let len = syscall::readlink(raw.as_ptr(), &mut target);
        if len >= 0 {
            return Ok(Attributes { size: Some(len as u64), mode: Some(0o120777), ..Default::default() });
        }
    }
    let mut record = [0; 1024];
    let len = syscall::stat(raw.as_ptr(), record.as_mut_ptr(), record.len());
    if len < 43 {
        return Err(format!("cannot stat {path}"));
    }
    Ok(Attributes::from_stat(&record[..len as usize]))
}

pub fn join(directory: &str, name: &str) -> String {
    if name.starts_with('/') {
        name.into()
    } else {
        format!("{}/{name}", directory.trim_end_matches('/'))
    }
}

pub fn canonical(path: &str) -> Result<String> {
    let absolute = if path.starts_with('/') { path.into() } else { join(&cwd()?, path) };
    let mut pieces = Vec::new();
    for part in absolute.split('/') {
        match part {
            "" | "." => {}
            ".." => { pieces.pop(); }
            _ => pieces.push(part),
        }
    }
    Ok(format!("/{}", pieces.join("/")))
}
