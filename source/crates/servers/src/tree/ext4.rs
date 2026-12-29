//! A bounded EXT4 image for a single-owner ramfs volume.
//!
//! The writer emits one block group, linear directories and contiguous
//! extents. An entire new image is staged before replacing the old image.

use super::{File, FileMode, Tree};
use alloc::{sync::Arc, vec::Vec};
use core::str;

const BLOCK: usize = 1024;
pub const IMAGE_SIZE: usize = 512 * BLOCK;
const BLOCKS: usize = IMAGE_SIZE / BLOCK;
const INODES: usize = 80;
const INODE_SIZE: usize = 256;
const ROOT_INODE: usize = 2;
const FIRST_INODE: usize = 11;
const BLOCK_BITMAP: usize = 3;
const INODE_BITMAP: usize = 4;
const INODE_TABLE: usize = 5;
const FIRST_DATA: usize = INODE_TABLE + INODES * INODE_SIZE / BLOCK;
const EXTENTS: u32 = 0x0008_0000;
const APPEND: u32 = 0x20;
const FILE_TYPE_AND_EXTENTS: u32 = 0x42;

#[derive(Debug, PartialEq, Eq)]
pub enum ImageError {
    Invalid,
    Capacity,
}

type Result<T> = core::result::Result<T, ImageError>;

impl Tree {
    pub fn write_ext4(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.limits.is_none() {
            return Err(ImageError::Invalid);
        }
        out.clear();
        out.try_reserve_exact(IMAGE_SIZE)
            .map_err(|_| ImageError::Capacity)?;
        out.resize(IMAGE_SIZE, 0);
        let mut writer = Writer {
            image: out,
            next_inode: FIRST_INODE,
            next_block: FIRST_DATA,
            directories: 0,
        };
        writer.node(&self.root, ROOT_INODE, ROOT_INODE)?;
        writer.finish();
        Ok(())
    }

    /// Restore the bounded volume into an unpublished tree.
    pub fn restore_ext4(&self, bytes: &[u8], max_file_size: usize) -> Result<()> {
        if self.limits.is_none() || self.root.num_children() != 0 {
            return Err(ImageError::Invalid);
        }
        let mut reader = Reader::new(bytes, max_file_size)?;
        let owner = self.root.dir.borrow().uid.clone();
        reader.node(self, &self.root, ROOT_INODE, ROOT_INODE, &owner)
    }
}

struct Writer<'a> {
    image: &'a mut [u8],
    next_inode: usize,
    next_block: usize,
    directories: u16,
}

impl Writer<'_> {
    fn node(&mut self, file: &File, id: usize, parent: usize) -> Result<()> {
        let dir = file.dir.borrow();
        let contents = file.data.borrow();
        let children = file.children.borrow();
        let is_dir = dir.is_dir();
        let first_child = self.next_inode;
        self.next_inode += children.len();
        if self.next_inode > INODES + 1 || dir.mode.0 & FileMode::EXCL != 0 {
            return Err(ImageError::Capacity);
        }

        let first_block = self.next_block;
        let mut links = 1;
        let size = if is_dir {
            self.directories += 1;
            links = 2 + children
                .iter()
                .filter(|(_, child)| child.dir.borrow().is_dir())
                .count();
            self.directory(id, parent, &children, first_child)?
        } else {
            self.next_block += contents.len().div_ceil(BLOCK);
            if self.next_block > BLOCKS {
                return Err(ImageError::Capacity);
            }
            let start = first_block * BLOCK;
            self.image[start..start + contents.len()].copy_from_slice(&contents);
            contents.len()
        };

        let inode = inode_bytes_mut(self.image, id);
        let kind = if is_dir { 0o040000 } else { 0o100000 };
        put16(inode, 0, kind | (dir.mode.0 & 0o777) as u16);
        put32(inode, 4, size as u32);
        put32(inode, 8, dir.atime);
        put32(inode, 12, dir.mtime);
        put32(inode, 16, dir.mtime);
        put16(inode, 26, links as u16);
        let blocks = self.next_block - first_block;
        put32(inode, 28, (blocks * (BLOCK / 512)) as u32);
        let append = if dir.mode.0 & FileMode::APPEND != 0 {
            APPEND
        } else {
            0
        };
        put32(inode, 32, EXTENTS | append);
        put16(inode, 40, 0xf30a);
        put16(inode, 42, u16::from(blocks != 0));
        put16(inode, 44, 4);
        if blocks != 0 {
            put16(inode, 56, blocks as u16);
            put32(inode, 60, first_block as u32);
        }
        // EXT4 stores signed low seconds and two high epoch bits.
        put16(inode, 128, 32);
        put32(inode, 132, dir.mtime >> 31);
        put32(inode, 136, dir.mtime >> 31);
        put32(inode, 140, dir.atime >> 31);

        for (index, (_, child)) in children.iter().enumerate() {
            self.node(child, first_child + index, id)?;
        }
        Ok(())
    }

    fn directory(
        &mut self,
        id: usize,
        parent: usize,
        children: &[(alloc::string::String, alloc::sync::Arc<File>)],
        first_child: usize,
    ) -> Result<usize> {
        let mut entries = [(0, 0, &[][..]); 2];
        entries[0] = (id, 2, b".");
        entries[1] = (parent, 2, b"..");
        let entries =
            entries
                .into_iter()
                .chain(children.iter().enumerate().map(|(index, (name, child))| {
                    (
                        first_child + index,
                        if child.dir.borrow().is_dir() { 2 } else { 1 },
                        name.as_bytes(),
                    )
                }));
        let start = self.next_block;
        let mut offset = BLOCK;
        let mut previous = 0;
        for (target, kind, name) in entries {
            let length = (8 + name.len()).next_multiple_of(4);
            if length > BLOCK || name.len() > 255 {
                return Err(ImageError::Capacity);
            }
            if offset + length > BLOCK {
                if offset != BLOCK {
                    self.pad_record(previous);
                }
                if self.next_block == BLOCKS {
                    return Err(ImageError::Capacity);
                }
                self.next_block += 1;
                offset = 0;
            }
            let position = (self.next_block - 1) * BLOCK + offset;
            let entry = &mut self.image[position..position + length];
            put32(entry, 0, target as u32);
            put16(entry, 4, length as u16);
            entry[6] = name.len() as u8;
            entry[7] = kind;
            entry[8..8 + name.len()].copy_from_slice(name);
            previous = position;
            offset += length;
        }
        self.pad_record(previous);
        Ok((self.next_block - start) * BLOCK)
    }

    fn pad_record(&mut self, position: usize) {
        put16(self.image, position + 4, (BLOCK - position % BLOCK) as u16);
    }

    fn finish(&mut self) {
        let free_blocks = (BLOCKS - self.next_block) as u16;
        let free_inodes = (INODES + 1 - self.next_inode) as u16;
        let sb = &mut self.image[BLOCK..2 * BLOCK];
        for (offset, value) in [
            (0, INODES as u32),
            (4, BLOCKS as u32),
            (12, u32::from(free_blocks)),
            (16, u32::from(free_inodes)),
            (20, 1),
            (32, (8 * BLOCK) as u32),
            (36, (8 * BLOCK) as u32),
            (40, INODES as u32),
            (76, 1),
            (84, FIRST_INODE as u32),
            (96, FILE_TYPE_AND_EXTENTS),
        ] {
            put32(sb, offset, value);
        }
        for (offset, value) in [
            (54, u16::MAX),
            (56, 0xef53),
            (58, 1),
            (60, 1),
            (88, INODE_SIZE as u16),
            (348, 32),
            (350, 32),
        ] {
            put16(sb, offset, value);
        }
        sb[120..129].copy_from_slice(b"plan9-ram");
        let group = &mut self.image[2 * BLOCK..3 * BLOCK];
        put32(group, 0, BLOCK_BITMAP as u32);
        put32(group, 4, INODE_BITMAP as u32);
        put32(group, 8, INODE_TABLE as u32);
        put16(group, 12, free_blocks);
        put16(group, 14, free_inodes);
        put16(group, 16, self.directories);
        fill_bitmap(
            &mut self.image[BLOCK_BITMAP * BLOCK..][..BLOCK],
            self.next_block - 1,
            BLOCKS - 1,
        );
        fill_bitmap(
            &mut self.image[INODE_BITMAP * BLOCK..][..BLOCK],
            self.next_inode - 1,
            INODES,
        );
    }
}

fn fill_bitmap(bitmap: &mut [u8], used: usize, valid: usize) {
    for bit in (0..used).chain(valid..8 * bitmap.len()) {
        bitmap[bit / 8] |= 1 << (bit % 8);
    }
}

struct Reader<'a> {
    image: &'a [u8],
    seen: [bool; INODES],
    max_file_size: usize,
}

impl<'a> Reader<'a> {
    fn new(image: &'a [u8], max_file_size: usize) -> Result<Self> {
        if image.len() != IMAGE_SIZE {
            return Err(ImageError::Invalid);
        }
        let sb = &image[BLOCK..2 * BLOCK];
        let group = &image[2 * BLOCK..3 * BLOCK];
        if get16(sb, 56) != 0xef53
            || get16(sb, 58) != 1
            || get32(sb, 76) != 1
            || get32(sb, 0) != INODES as u32
            || get32(sb, 4) != BLOCKS as u32
            || get32(sb, 20) != 1
            || get32(sb, 24) != 0
            || get32(sb, 40) != INODES as u32
            || get16(sb, 88) != INODE_SIZE as u16
            || get32(sb, 92) != 0
            || get32(sb, 96) != FILE_TYPE_AND_EXTENTS
            || get32(sb, 100) != 0
            || get32(group, 8) != INODE_TABLE as u32
        {
            return Err(ImageError::Invalid);
        }
        Ok(Self {
            image,
            seen: [false; INODES],
            max_file_size,
        })
    }

    fn inode(&self, id: usize) -> Result<&'a [u8]> {
        if id != ROOT_INODE && !(FIRST_INODE..=INODES).contains(&id) {
            return Err(ImageError::Invalid);
        }
        Ok(&self.image[inode_offset(id)..][..INODE_SIZE])
    }

    fn node(
        &mut self,
        tree: &Tree,
        file: &Arc<File>,
        id: usize,
        parent: usize,
        owner: &str,
    ) -> Result<()> {
        let inode = self.inode(id)?;
        if core::mem::replace(&mut self.seen[id - 1], true) {
            return Err(ImageError::Invalid);
        }
        let disk_mode = get16(inode, 0);
        let is_dir = disk_mode & 0o170000 == 0o040000;
        if (id == ROOT_INODE && !is_dir)
            || (!is_dir && disk_mode & 0o170000 != 0o100000)
            || disk_mode & 0o7000 != 0
            || get32(inode, 108) != 0
        {
            return Err(ImageError::Invalid);
        }
        let flags = get32(inode, 32);
        if flags & !APPEND != EXTENTS {
            return Err(ImageError::Invalid);
        }
        let size = get32(inode, 4) as usize;
        let bytes = self.data(inode, size)?;
        let mut mode = u32::from(disk_mode & 0o777);
        if is_dir {
            mode |= FileMode::DIR;
        }
        if flags & APPEND != 0 {
            mode |= FileMode::APPEND;
        }
        {
            let mut dir = file.dir.borrow_mut();
            dir.mode = FileMode(mode);
            dir.qid.qtype = (mode >> 24) as u8;
            dir.atime = get32(inode, 8);
            dir.mtime = get32(inode, 16);
        }

        if is_dir {
            let mut dot = false;
            let mut dotdot = false;
            if bytes.is_empty() || bytes.len() % BLOCK != 0 {
                return Err(ImageError::Invalid);
            }
            for block in bytes.chunks_exact(BLOCK) {
                let mut rest = block;
                while !rest.is_empty() {
                    if rest.len() < 8 {
                        return Err(ImageError::Invalid);
                    }
                    let target = get32(rest, 0) as usize;
                    let length = usize::from(get16(rest, 4));
                    let name_length = usize::from(rest[6]);
                    let entry = rest
                        .get(..length)
                        .filter(|_| length >= 8 && length % 4 == 0)
                        .ok_or(ImageError::Invalid)?;
                    rest = &rest[length..];
                    if target == 0 {
                        continue;
                    }
                    let name =
                        str::from_utf8(entry.get(8..8 + name_length).ok_or(ImageError::Invalid)?)
                            .map_err(|_| ImageError::Invalid)?;
                    match name {
                        "." if target == id && !dot => dot = true,
                        ".." if target == parent && !dotdot => dotdot = true,
                        "." | ".." => return Err(ImageError::Invalid),
                        _ => {
                            let child_inode = self.inode(target)?;
                            let child_mode = u32::from(get16(child_inode, 0));
                            let child_mode = (child_mode & 0o777)
                                | if child_mode & 0o170000 == 0o040000 {
                                    FileMode::DIR
                                } else {
                                    0
                                };
                            let child = tree
                                .create(file, name, owner, child_mode)
                                .map_err(|_| ImageError::Invalid)?;
                            self.node(tree, &child, target, id, owner)?;
                        }
                    }
                }
            }
            if !dot || !dotdot {
                return Err(ImageError::Invalid);
            }
        } else {
            if size > self.max_file_size || get16(inode, 26) != 1 {
                return Err(ImageError::Invalid);
            }
            let mut data = file.data.borrow_mut();
            data.try_reserve_exact(size)
                .map_err(|_| ImageError::Capacity)?;
            data.extend_from_slice(bytes);
            file.dir.borrow_mut().length = size as u64;
        }
        Ok(())
    }

    fn data(&self, inode: &[u8], size: usize) -> Result<&'a [u8]> {
        let entries = get16(inode, 42);
        if get16(inode, 40) != 0xf30a || get16(inode, 46) != 0 {
            return Err(ImageError::Invalid);
        }
        if size == 0 && entries == 0 {
            return Ok(&[]);
        }
        if entries != 1 || get32(inode, 52) != 0 || get16(inode, 58) != 0 {
            return Err(ImageError::Invalid);
        }
        let start = get32(inode, 60) as usize;
        let blocks = usize::from(get16(inode, 56));
        if start < FIRST_DATA
            || blocks != size.div_ceil(BLOCK)
            || start.checked_add(blocks).is_none_or(|end| end > BLOCKS)
        {
            return Err(ImageError::Invalid);
        }
        Ok(&self.image[start * BLOCK..][..size])
    }
}

fn inode_offset(inode: usize) -> usize {
    INODE_TABLE * BLOCK + (inode - 1) * INODE_SIZE
}

fn inode_bytes_mut(image: &mut [u8], inode: usize) -> &mut [u8] {
    &mut image[inode_offset(inode)..][..INODE_SIZE]
}

fn get16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn get32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    #[test]
    fn bounded_image_round_trips_and_passes_e2fsck() {
        let tree = Tree::bounded("service", "service", 0o700, 64, 120);
        let root = tree.root();
        let dir = tree
            .create(&root, "dir", "service", FileMode::DIR | 0o750)
            .unwrap();
        let file = tree.create(&dir, "message", "service", 0o640).unwrap();
        file.dir.borrow_mut().mtime = 0x8000_0007;
        file.data.borrow_mut().extend([0x41; BLOCK * 2 + 11]);
        for index in 0..15 {
            let name = std::format!("entry-{index:02}-{}", "x".repeat(90));
            tree.create(&dir, &name, "service", 0o600).unwrap();
        }

        let mut bytes = Vec::new();
        tree.write_ext4(&mut bytes).unwrap();
        let restored = Tree::bounded("service", "service", 0o700, 64, 120);
        restored.restore_ext4(&bytes, 32 * 1024).unwrap();
        let read = restored.walk("/dir/message").unwrap();
        assert_eq!(*read.data.borrow(), *file.data.borrow());
        assert_eq!(read.dir.borrow().mode, FileMode(0o640));
        assert_eq!(read.dir.borrow().mtime, file.dir.borrow().mtime);
        assert_eq!(restored.walk("/dir").unwrap().num_children(), 16);
        assert_eq!(
            Tree::bounded("service", "service", 0o700, 64, 120)
                .restore_ext4(&bytes[..bytes.len() - 1], 32 * 1024),
            Err(ImageError::Invalid),
        );

        let path =
            std::env::temp_dir().join(std::format!("plan9-ramfs-{}.ext4", std::process::id()));
        let mut image = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut image, &bytes).unwrap();
        drop(image);
        let check = Command::new("e2fsck").arg("-fn").arg(&path).output();
        let read = Command::new("debugfs")
            .args(["-R", "cat /dir/message"])
            .arg(&path)
            .output();
        fs::remove_file(path).unwrap();
        match check {
            Ok(result) => assert!(
                result.status.success(),
                "{}",
                std::string::String::from_utf8_lossy(&result.stdout)
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => panic!("e2fsck: {error}"),
        }
        let read = read.unwrap();
        assert!(read.status.success());
        assert_eq!(read.stdout, *file.data.borrow());
    }
}
