//! Read-only migration from the earlier P9RAMFS1 image.

use super::{FileMode, Tree};
use alloc::vec::Vec;
const MODE_BITS: u32 = FileMode::DIR | FileMode::APPEND | FileMode::EXCL | 0o777;
pub const HEADER_SIZE: usize = 12;
const MAGIC: &[u8; 8] = b"P9RAMFS1";
#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Invalid,
    Capacity,
}
pub fn snapshot_size(header: &[u8; HEADER_SIZE]) -> Result<usize, SnapshotError> {
    if &header[..8] != MAGIC {
        return Err(SnapshotError::Invalid);
    }
    let len = u32::from_le_bytes(header[8..].try_into().unwrap()) as usize;
    if len <= HEADER_SIZE {
        return Err(SnapshotError::Invalid);
    }
    Ok(len)
}
impl Tree {
    pub fn restore_snapshot(
        &self,
        bytes: &[u8],
        max_file_size: usize,
    ) -> Result<(), SnapshotError> {
        let limits = self.limits.as_ref().ok_or(SnapshotError::Invalid)?;
        let h = bytes
            .get(..HEADER_SIZE)
            .and_then(|x| x.try_into().ok())
            .ok_or(SnapshotError::Invalid)?;
        if self.root.num_children() != 0 || snapshot_size(h)? != bytes.len() {
            return Err(SnapshotError::Invalid);
        }
        let owner = self.root.dir.borrow().uid.clone();
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(limits.max_nodes + 1)
            .map_err(|_| SnapshotError::Capacity)?;
        let mut input = &bytes[HEADER_SIZE..];
        while !input.is_empty() {
            let parent = read(&mut input)?;
            let mode = read(&mut input)?;
            let atime = read(&mut input)?;
            let mtime = read(&mut input)?;
            let nl = read(&mut input)? as usize;
            let len = read(&mut input)? as usize;
            if nodes.len() > limits.max_nodes
                || mode & !MODE_BITS != 0
                || len > max_file_size
                || (mode & FileMode::DIR != 0 && len != 0)
                || nl > limits.max_name_bytes
            {
                return Err(SnapshotError::Invalid);
            }
            let name =
                core::str::from_utf8(take(&mut input, nl)?).map_err(|_| SnapshotError::Invalid)?;
            let data = take(&mut input, len)?;
            let node = if nodes.is_empty() {
                if parent != u32::MAX || name != "/" || mode & FileMode::DIR == 0 {
                    return Err(SnapshotError::Invalid);
                }
                self.root()
            } else {
                let p = nodes.get(parent as usize).ok_or(SnapshotError::Invalid)?;
                self.create(p, name, &owner, mode)
                    .map_err(|_| SnapshotError::Invalid)?
            };
            {
                let mut d = node.dir.borrow_mut();
                d.mode = FileMode(mode);
                d.qid.qtype = (mode >> 24) as u8;
                d.atime = atime;
                d.mtime = mtime;
                d.length = len as u64
            }
            let mut c = node.data.borrow_mut();
            c.try_reserve_exact(len)
                .map_err(|_| SnapshotError::Capacity)?;
            c.extend_from_slice(data);
            drop(c);
            nodes.push(node);
        }
        Ok(())
    }
}
fn take<'a>(i: &mut &'a [u8], n: usize) -> Result<&'a [u8], SnapshotError> {
    let b = i.get(..n).ok_or(SnapshotError::Invalid)?;
    *i = &i[n..];
    Ok(b)
}
fn read(i: &mut &[u8]) -> Result<u32, SnapshotError> {
    Ok(u32::from_le_bytes(take(i, 4)?.try_into().unwrap()))
}
