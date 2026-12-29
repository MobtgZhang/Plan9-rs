//! EXT2/EXT3/EXT4 read-only parser.
//!
//! Supports the ext4 extent tree used by modern images and the classic
//! direct/indirect block layout used by ext2/ext3.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::block::{le16, le32, read_block, read_exact, FsBlockReader};
use super::generic::{FsNode, Filesystem, Result};
use super::common::error::Error;

const EXT_MAGIC: u16 = 0xEF53;
const EXTENT_MAGIC: u16 = 0xF30A;
const INODE_EXTENTS: u32 = 0x0008_0000;
// File types, extents, 64-bit descriptors, flexible groups, checksum seed,
// and large directories. In particular, dirty journals and meta_bg require
// readers other than this one.
const SUPPORTED_INCOMPAT: u32 = 0x0000_62c2;

pub struct ExtFilesystem {
    source: Arc<dyn FsBlockReader>,
    block_size: u64,
    block_count: u64,
    inode_size: u64,
    inodes_per_group: u64,
    group_desc_size: u64,
    gdt_block: u64,
    inodes_count: u64,
}

impl ExtFilesystem {
    pub fn new(source: Arc<dyn FsBlockReader>) -> Result<Self> {
        let mut sb = [0u8; 1024];
        read_exact(source.as_ref(), 1024, &mut sb)?;

        if le16(&sb, 56) != EXT_MAGIC {
            return Err(Error::Einval);
        }

        let log_block = le32(&sb, 24);
        let incompat = le32(&sb, 96);
        let bigalloc = le32(&sb, 100) & 0x200 != 0;
        if log_block > 6 || incompat & !SUPPORTED_INCOMPAT != 0 || bigalloc {
            return Err(Error::Einval);
        }
        let block_size = 1024u64 << log_block;
        let has_64bits = incompat & 0x80 != 0;
        let mut block_count = u64::from(le32(&sb, 4));
        if has_64bits {
            block_count |= u64::from(le32(&sb, 336)) << 32;
        }
        let first_data_block = u64::from(le32(&sb, 20));
        let inodes_per_group = u64::from(le32(&sb, 40));
        let inode_size = if le32(&sb, 76) == 0 { 128 } else { u64::from(le16(&sb, 88)) };
        let group_desc_size = if has_64bits { u64::from(le16(&sb, 254)) } else { 32 };
        let inodes_count = u64::from(le32(&sb, 0));
        if block_count > source.total_bytes() / block_size
            || first_data_block != u64::from(block_size == 1024)
            || block_count <= first_data_block + 1
            || inodes_per_group == 0 || inodes_count < 2
            || !inode_size.is_power_of_two() || !(128..=block_size).contains(&inode_size)
            || !group_desc_size.is_power_of_two()
            || !(if has_64bits { 64 } else { 32 }..=block_size).contains(&group_desc_size)
        {
            return Err(Error::Einval);
        }

        Ok(Self {
            source,
            block_size,
            block_count,
            inode_size,
            inodes_per_group,
            group_desc_size,
            gdt_block: first_data_block + 1,
            inodes_count,
        })
    }

    fn read_inode(&self, id: u64) -> Result<Vec<u8>> {
        if id == 0 || id > self.inodes_count {
            return Err(Error::Enoent);
        }
        let group = (id - 1) / self.inodes_per_group;
        let index = (id - 1) % self.inodes_per_group;

        let desc_off = self.gdt_block * self.block_size + group * self.group_desc_size;
        let mut desc = [0; 64];
        let desc_size = (self.group_desc_size as usize).min(desc.len());
        let volume_size = self.block_count * self.block_size;
        if desc_off > volume_size || desc_size as u64 > volume_size - desc_off {
            return Err(Error::Eio);
        }
        read_exact(self.source.as_ref(), desc_off, &mut desc[..desc_size])?;
        let mut inode_table = u64::from(le32(&desc, 8));
        if desc_size == 64 {
            inode_table |= u64::from(le32(&desc, 40)) << 32;
        }
        if inode_table == 0 || inode_table >= self.block_count {
            return Err(Error::Eio);
        }
        let inode_off = inode_table.checked_mul(self.block_size)
            .and_then(|offset| offset.checked_add(index * self.inode_size))
            .ok_or(Error::Eio)?;
        if inode_off > volume_size || self.inode_size > volume_size - inode_off {
            return Err(Error::Eio);
        }
        read_block(self.source.as_ref(), inode_off, self.inode_size as usize)
    }

    fn is_dir_mode(mode: u16) -> bool {
        (mode & 0xF000) == 0x4000
    }

    fn inode_info(&self, inode: &[u8], id: u64, name: &[u8]) -> FsNode {
        let mode = le16(inode, 0) as u32;
        let size_lo = le32(inode, 4) as u64;
        let size_hi = if inode.len() >= 112 {
            le32(inode, 108) as u64
        } else {
            0
        };
        FsNode {
            id,
            name: name.to_vec(),
            size: size_lo | (size_hi << 32),
            mode,
            is_dir: Self::is_dir_mode(mode as u16),
        }
    }

    fn block(&self, physical: u64) -> Result<Vec<u8>> {
        if physical == 0 || physical >= self.block_count {
            return Err(Error::Eio);
        }
        read_block(self.source.as_ref(), physical * self.block_size, self.block_size as usize)
    }

    fn extent_pointer(&self, root: &[u8], logical: u64) -> Result<Option<u64>> {
        let mut scratch: Option<Vec<u8>> = None;
        let mut depth = le16(root, 6);
        if depth > 5 {
            return Err(Error::Eio);
        }
        loop {
            let data = scratch.as_deref().unwrap_or(root);
            let entries = usize::from(le16(data, 2));
            if le16(data, 0) != EXTENT_MAGIC || le16(data, 6) != depth
                || entries > (data.len() - 12) / 12
            {
                return Err(Error::Eio);
            }
            let mut selected = None;
            let mut previous = None;
            for entry in data[12..12 + entries * 12].chunks_exact(12) {
                let first = u64::from(le32(entry, 0));
                if previous.is_some_and(|offset| first <= offset) {
                    return Err(Error::Eio);
                }
                previous = Some(first);
                if first <= logical {
                    selected = Some((entry, logical - first));
                }
            }
            let Some((entry, delta)) = selected else { return Ok(None) };
            if depth == 0 {
                let length = u64::from(le16(entry, 4));
                // 32768 is an initialized extent; larger values mark unwritten extents.
                if length == 0 {
                    return Err(Error::Eio);
                }
                if length > 32768 || delta >= length {
                    return Ok(None);
                }
                let physical = (u64::from(le16(entry, 6)) << 32) | u64::from(le32(entry, 8));
                return Ok(Some(physical + delta));
            }
            let child = (u64::from(le16(entry, 8)) << 32) | u64::from(le32(entry, 4));
            scratch = Some(self.block(child)?);
            depth -= 1;
        }
    }

    fn indirect_pointer(&self, inode: &[u8], logical: u64) -> Result<Option<u64>> {
        let pointers = &inode[40..100];
        if logical < 12 {
            let block = u64::from(le32(pointers, logical as usize * 4));
            return Ok((block != 0).then_some(block));
        }
        let per_block = self.block_size / 4;
        let mut index = logical - 12;
        let mut capacity = per_block;
        for level in 1..=3 {
            if index < capacity {
                let mut block = u64::from(le32(pointers, (11 + level) * 4));
                let mut span = capacity;
                for _ in 0..level {
                    if block == 0 {
                        return Ok(None);
                    }
                    span /= per_block;
                    let data = self.block(block)?;
                    block = u64::from(le32(&data, (index / span) as usize * 4));
                    index %= span;
                }
                return Ok((block != 0).then_some(block));
            }
            index -= capacity;
            capacity *= per_block;
        }
        Err(Error::Efbig)
    }

    fn logical_block(&self, inode: &[u8], logical: u64) -> Result<Option<Vec<u8>>> {
        let physical = if le32(inode, 32) & INODE_EXTENTS != 0 {
            self.extent_pointer(&inode[40..100], logical)?
        } else {
            self.indirect_pointer(inode, logical)?
        };
        physical.map(|block| self.block(block)).transpose()
    }

    fn list_dir_entries(&self, id: u64) -> Result<Vec<FsNode>> {
        let inode = self.read_inode(id)?;
        let info = self.inode_info(&inode, id, b"");
        if !info.is_dir {
            return Err(Error::Enotdir);
        }
        let blocks = info.size.div_ceil(self.block_size);
        if blocks > self.block_count {
            return Err(Error::Eio);
        }
        let mut out = Vec::new();

        for b in 0..blocks {
            let block = self.logical_block(&inode, b)?.ok_or(Error::Eio)?;
            let mut pos = 0usize;
            while pos + 8 <= block.len() {
                let ino = le32(&block, pos) as u64;
                let length = le16(&block, pos + 4);
                let rec_len = if block.len() == 65536 && matches!(length, 0 | 65535) {
                    65536
                } else {
                    usize::from(length)
                };
                if rec_len < 8 || rec_len % 4 != 0 || pos + rec_len > block.len() {
                    return Err(Error::Eio);
                }
                if ino != 0 {
                    let name_len = block[pos + 6] as usize;
                    if name_len > 0 && 8 + name_len <= rec_len {
                        let name = &block[pos + 8..pos + 8 + name_len];
                        let child = self.read_inode(ino)?;
                        let child_info = self.inode_info(&child, ino, name);
                        out.try_reserve(1).map_err(|_| Error::Enomem)?;
                        out.push(child_info);
                    }
                }
                pos += rec_len;
            }
        }
        Ok(out)
    }
}

impl Filesystem for ExtFilesystem {
    fn root_id(&self) -> u64 {
        2
    }

    fn node_info(&self, id: u64) -> Result<FsNode> {
        let inode = self.read_inode(id)?;
        Ok(self.inode_info(&inode, id, b""))
    }

    fn lookup(&self, dir: u64, name: &[u8]) -> Result<u64> {
        let entries = self.list_dir_entries(dir)?;
        for e in entries {
            if e.name == name {
                return Ok(e.id);
            }
        }
        Err(Error::Enoent)
    }

    fn list_dir(&self, dir: u64) -> Result<Vec<FsNode>> {
        self.list_dir_entries(dir)
    }

    fn read_file(&self, id: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let inode = self.read_inode(id)?;
        let info = self.inode_info(&inode, id, b"");
        if info.is_dir {
            return Err(Error::Eisdir);
        }
        if offset >= info.size {
            return Ok(0);
        }
        let want = core::cmp::min(buf.len() as u64, info.size - offset);
        if info.mode & 0xf000 == 0xa000 && info.size <= 60 && le32(&inode, 28) == 0 {
            let range = 40 + offset as usize..40 + (offset + want) as usize;
            buf[..want as usize].copy_from_slice(&inode[range]);
            return Ok(want as usize);
        }
        let mut done = 0usize;
        while (done as u64) < want {
            let pos = offset + done as u64;
            let logical_block = pos / self.block_size;
            let within = pos % self.block_size;
            let n = (want - done as u64).min(self.block_size - within) as usize;
            let output = &mut buf[done..done + n];
            if let Some(block) = self.logical_block(&inode, logical_block)? {
                output.copy_from_slice(&block[within as usize..within as usize + n]);
            } else {
                output.fill(0);
            }
            done += n;
        }
        Ok(done)
    }
}

/// Keep a helper used by callers that want the ext4 block size reported.
impl ExtFilesystem {
    pub fn block_size(&self) -> u64 {
        self.block_size
    }
}
