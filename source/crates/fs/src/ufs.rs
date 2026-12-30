//! Read-only BSD UFS1 and UFS2 over a sector-backed byte source.

use alloc::{sync::Arc, vec::Vec};

use super::{
    block::{read_block, read_exact, FsBlockReader},
    common::error::Error,
    generic::{copy_name, Filesystem, FsNode, Result},
};

const ROOT: u64 = 2;
const DIRECTORY_BLOCK: usize = 512;
const MAX_DIRECTORY_ENTRIES: usize = 16_384;

struct Geometry {
    big_endian: bool,
    ufs2: bool,
    block: u64,
    fragment: u64,
    fragments: u64,
    inode_fragment: u64,
    inodes_per_group: u64,
    fragments_per_group: u64,
    groups: u64,
    cylinder_offset: u64,
    cylinder_mask: u64,
}

pub struct UfsFilesystem {
    source: Arc<dyn FsBlockReader>,
    geometry: Geometry,
}

impl UfsFilesystem {
    /// Probe the standard BSD primary superblock positions.
    pub fn probe(source: Arc<dyn FsBlockReader>) -> Result<Option<Self>> {
        let mut bytes = [0; 1376];
        for (offset, magic, ufs2) in [
            (65536, 0x1954_0119, true),
            (8192, 0x0001_1954, false),
            (8192, 0x1954_0119, true),
        ] {
            if source.total_bytes() < offset + bytes.len() as u64 {
                continue;
            }
            read_exact(source.as_ref(), offset, &mut bytes)?;
            let raw = bytes[1372..].try_into().unwrap();
            let big_endian = if u32::from_le_bytes(raw) == magic {
                false
            } else if u32::from_be_bytes(raw) == magic {
                true
            } else {
                continue;
            };
            let word = |offset| u64::from(u32_at(&bytes, offset, big_endian));
            let geometry = Geometry {
                big_endian,
                ufs2,
                block: word(48),
                fragment: word(52),
                fragments: if ufs2 {
                    u64_at(&bytes, 1080, big_endian)
                } else {
                    word(36)
                },
                inode_fragment: word(16),
                inodes_per_group: word(184),
                fragments_per_group: word(188),
                groups: word(44),
                cylinder_offset: if ufs2 { 0 } else { word(24) },
                cylinder_mask: !word(28) & u64::from(u32::MAX),
            };
            let g = &geometry;
            if !(4096..=65536).contains(&g.block)
                || !g.block.is_power_of_two()
                || g.fragment < 512
                || g.fragment > g.block
                || !g.fragment.is_power_of_two()
                || g.block / g.fragment != word(56)
                || g.block / g.pointer_size() != word(116)
                || g.block / g.inode_size() != word(120)
                || g.inodes_per_group <= ROOT
                || g.inodes_per_group % word(120) != 0
                || g.inode_fragment >= g.fragments_per_group
                || g.groups == 0
                || g.fragments == 0
                || g.fragments.div_ceil(g.fragments_per_group) != g.groups
                || g.fragments > source.total_bytes() / g.fragment
            {
                return Err(Error::Einval);
            }
            let fs = Self { source, geometry };
            if !fs.node_info(ROOT)?.is_dir {
                return Err(Error::Einval);
            }
            return Ok(Some(fs));
        }
        Ok(None)
    }

    fn inode(&self, id: u64) -> Result<[u8; 256]> {
        let g = &self.geometry;
        let group = id / g.inodes_per_group;
        if id < ROOT || group >= g.groups {
            return Err(Error::Enoent);
        }
        let start = group
            .checked_mul(g.fragments_per_group)
            .and_then(|base| base.checked_add(g.cylinder_offset * (group & g.cylinder_mask)))
            .and_then(|base| base.checked_add(g.inode_fragment))
            .ok_or(Error::Eio)?;
        let offset = start
            .checked_mul(g.fragment)
            .and_then(|base| base.checked_add((id % g.inodes_per_group) * g.inode_size()))
            .ok_or(Error::Eio)?;
        let mut bytes = [0; 256];
        self.read_range(offset, &mut bytes[..g.inode_size() as usize])?;
        if u16_at(&bytes, 0, g.big_endian) & 0o170000 == 0 || u16_at(&bytes, 2, g.big_endian) == 0 {
            return Err(Error::Enoent);
        }
        Ok(bytes)
    }

    fn describe(&self, id: u64, inode: &[u8], name: Vec<u8>) -> FsNode {
        let g = &self.geometry;
        let mode = u32::from(u16_at(inode, 0, g.big_endian));
        let size = u64_at(inode, if g.ufs2 { 16 } else { 8 }, g.big_endian);
        FsNode {
            id,
            name,
            size,
            mode,
            is_dir: mode & 0o170000 == 0o040000,
        }
    }

    fn read_range(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let size = self.geometry.fragments * self.geometry.fragment;
        if offset > size || buf.len() as u64 > size - offset {
            return Err(Error::Eio);
        }
        read_exact(self.source.as_ref(), offset, buf)
    }

    fn fragment(&self, inode: &[u8], logical: u64) -> Result<u64> {
        let g = &self.geometry;
        let direct = if g.ufs2 { 112 } else { 40 };
        let pointer = |bytes: &[u8], index: u64| {
            let at = (index * g.pointer_size()) as usize;
            if g.ufs2 {
                u64_at(bytes, at, g.big_endian)
            } else {
                u64::from(u32_at(bytes, at, g.big_endian))
            }
        };
        if logical < 12 {
            return Ok(pointer(&inode[direct..], logical));
        }
        let per_block = g.block / g.pointer_size();
        let mut index = logical - 12;
        let mut span = per_block;
        for level in 0..3 {
            if index < span {
                let mut fragment = pointer(&inode[direct..], 12 + level);
                let mut stride = span / per_block;
                loop {
                    if fragment == 0 {
                        return Ok(0);
                    }
                    if fragment >= g.fragments || g.fragments - fragment < g.block / g.fragment {
                        return Err(Error::Eio);
                    }
                    let data = read_block(
                        self.source.as_ref(),
                        fragment * g.fragment,
                        g.block as usize,
                    )?;
                    fragment = pointer(&data, index / stride);
                    if stride == 1 {
                        return Ok(fragment);
                    }
                    index %= stride;
                    stride /= per_block;
                }
            }
            index -= span;
            span *= per_block;
        }
        Err(Error::Eio)
    }

    fn read_inode(&self, inode: &[u8], offset: u64, buf: &mut [u8]) -> Result<()> {
        let g = &self.geometry;
        let mut rest = buf;
        let mut position = offset;
        while !rest.is_empty() {
            let within = position % g.block;
            let fragment = self.fragment(inode, position / g.block)?;
            let length = rest.len().min((g.block - within) as usize);
            let (block, tail) = rest.split_at_mut(length);
            if fragment == 0 {
                block.fill(0);
            } else {
                let at = fragment
                    .checked_mul(g.fragment)
                    .and_then(|base| base.checked_add(within))
                    .ok_or(Error::Eio)?;
                self.read_range(at, block)?;
            }
            rest = tail;
            position += length as u64;
        }
        Ok(())
    }

    fn directory(&self, id: u64, mut visit: impl FnMut(u64, &[u8]) -> Result<bool>) -> Result<()> {
        let inode = self.inode(id)?;
        let info = self.describe(id, &inode, Vec::new());
        if !info.is_dir {
            return Err(Error::Enotdir);
        }
        if info.size % DIRECTORY_BLOCK as u64 != 0 || info.size > 16 * 1024 * 1024 {
            return Err(Error::Eio);
        }
        let mut block = [0; DIRECTORY_BLOCK];
        let be = self.geometry.big_endian;
        for offset in (0..info.size).step_by(DIRECTORY_BLOCK) {
            self.read_inode(&inode, offset, &mut block)?;
            let mut rest = block.as_slice();
            while !rest.is_empty() {
                if rest.len() < 8 {
                    return Err(Error::Eio);
                }
                let target = u64::from(u32_at(rest, 0, be));
                let length = usize::from(u16_at(rest, 4, be));
                let record = rest
                    .get(..length)
                    .filter(|_| length >= 8 && length % 4 == 0)
                    .ok_or(Error::Eio)?;
                rest = &rest[length..];
                if target == 0 {
                    continue;
                }
                let name_length = usize::from(record[7]);
                let name = record
                    .get(8..8 + name_length)
                    .filter(|name| !name.is_empty() && !name.contains(&0) && !name.contains(&b'/'))
                    .ok_or(Error::Eio)?;
                if name != b"." && name != b".." && visit(target, name)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

impl Geometry {
    fn inode_size(&self) -> u64 {
        if self.ufs2 {
            256
        } else {
            128
        }
    }

    fn pointer_size(&self) -> u64 {
        if self.ufs2 {
            8
        } else {
            4
        }
    }
}

impl Filesystem for UfsFilesystem {
    fn root_id(&self) -> u64 {
        ROOT
    }

    fn node_info(&self, id: u64) -> Result<FsNode> {
        Ok(self.describe(id, &self.inode(id)?, Vec::new()))
    }

    fn lookup(&self, dir: u64, name: &[u8]) -> Result<u64> {
        let mut found = None;
        self.directory(dir, |target, entry| {
            if entry == name {
                found = Some(target);
            }
            Ok(found.is_some())
        })?;
        found.ok_or(Error::Enoent)
    }

    fn list_dir(&self, dir: u64) -> Result<Vec<FsNode>> {
        let mut result = Vec::new();
        self.directory(dir, |id, name| {
            if result.len() >= MAX_DIRECTORY_ENTRIES {
                return Err(Error::Enospc);
            }
            result.try_reserve(1).map_err(|_| Error::Enomem)?;
            result.push(self.describe(id, &self.inode(id)?, copy_name(name)?));
            Ok(false)
        })?;
        Ok(result)
    }

    fn read_file(&self, id: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let inode = self.inode(id)?;
        let info = self.describe(id, &inode, Vec::new());
        if info.is_dir {
            return Err(Error::Eisdir);
        }
        if info.mode & 0o170000 != 0o100000 {
            return Err(Error::Eperm);
        }
        let length = buf
            .len()
            .min(info.size.saturating_sub(offset).min(usize::MAX as u64) as usize);
        self.read_inode(&inode, offset, &mut buf[..length])?;
        Ok(length)
    }
}

fn u16_at(bytes: &[u8], offset: usize, be: bool) -> u16 {
    let raw = bytes[offset..offset + 2].try_into().unwrap();
    if be {
        u16::from_be_bytes(raw)
    } else {
        u16::from_le_bytes(raw)
    }
}

fn u32_at(bytes: &[u8], offset: usize, be: bool) -> u32 {
    let raw = bytes[offset..offset + 4].try_into().unwrap();
    if be {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    }
}

fn u64_at(bytes: &[u8], offset: usize, be: bool) -> u64 {
    let raw = bytes[offset..offset + 8].try_into().unwrap();
    if be {
        u64::from_be_bytes(raw)
    } else {
        u64::from_le_bytes(raw)
    }
}
