use alloc::{vec, vec::Vec};

use super::common::{read_exact, write_all, Result};

pub const MAX_PACKET: usize = 128 * 1024;

pub fn receive(fd: i64) -> Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    if !read_exact(fd, &mut length)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=MAX_PACKET).contains(&length) {
        return Err("invalid packet length".into());
    }
    let mut packet = vec![0; length];
    if !read_exact(fd, &mut packet)? {
        return Err("truncated packet".into());
    }
    Ok(Some(packet))
}

pub fn send(fd: i64, packet: &[u8]) -> Result<()> {
    write_all(fd, &(packet.len() as u32).to_be_bytes())?;
    write_all(fd, packet)
}

pub struct Packet(pub Vec<u8>);

impl Packet {
    pub fn new(kind: u8) -> Self {
        Self(vec![kind])
    }

    pub fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub fn string(&mut self, bytes: impl AsRef<[u8]>) {
        let bytes = bytes.as_ref();
        self.u32(bytes.len() as u32);
        self.0.extend_from_slice(bytes);
    }
}

pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (field, tail) = self.0.split_at_checked(len).ok_or("truncated packet field")?;
        self.0 = tail;
        Ok(field)
    }

    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn string(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn text(&mut self) -> Result<&'a str> {
        core::str::from_utf8(self.string()?).map_err(|_| "unsupported non-UTF-8 pathname".into())
    }
}
