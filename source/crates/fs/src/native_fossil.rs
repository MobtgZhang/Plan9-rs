//! Access to native Fossil partitions, including Venti-backed files.

use crate::block::{be16, be32, be64, read_block, FsBlockReader, Result};
use crate::common::error::Error;
use alloc::{vec, vec::Vec};
use plan9_libventi::{blocktype, Score, VentiConn};

#[cfg(feature = "std")]
mod archive;
#[cfg(feature = "std")]
mod format;
#[cfg(all(feature = "std", unix))]
mod edit;
#[cfg(feature = "std")]
pub mod server;
#[cfg(all(feature = "std", unix))]
pub use edit::{edit_image, FossilEdit};
#[cfg(feature = "std")]
pub use format::{format_image, restore_image};

const HEADER_OFFSET: u64 = 128 * 1024;
const HEADER_MAGIC: u32 = 0x3776_ae89;
const SUPER_MAGIC: u32 = 0x2340_a3b1;
const META_MAGIC: u32 = 0x5656_fc7a;
const DIR_MAGIC: u32 = 0x1c4d_9072;
const PLAN9_OPTION: u8 = 1;
const QID_SPACE_OPTION: u8 = 3;
const DIR_MODE: u32 = 1 << 15;
const LOCAL: u8 = 1 << 5;
const ACTIVE: u8 = 1;
const DIRECTORY: u8 = 2;
const DIR_BLOCK: u8 = 8;
const LABEL_SIZE: usize = 14;
const ENTRY_SIZE: usize = 40;
const SCORE_SIZE: usize = 20;
const EMPTY_SCORE: Score = Score([
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09,
]);

#[derive(Clone, Copy)]
struct Entry {
    generation: u32,
    pointer_size: usize,
    data_size: usize,
    depth: u8,
    directory: bool,
    size: u64,
    score: Score,
    tag: u32,
    epoch: u32,
}

impl Entry {
    fn parse(bytes: &[u8], block_size: usize, epoch: u32) -> Result<Self> {
        let flags = bytes[8];
        let pointer_size = usize::from(be16(bytes, 4));
        let data_size = usize::from(be16(bytes, 6));
        let depth = (flags >> 2) & 7;
        let directory = flags & DIRECTORY != 0;
        if flags & ACTIVE == 0
            || !(SCORE_SIZE..=block_size).contains(&pointer_size)
            || pointer_size % SCORE_SIZE != 0
            || !(1..=block_size).contains(&data_size)
            || (directory && data_size < ENTRY_SIZE)
        {
            return Err(Error::Eio);
        }
        let size = u64::from(be16(bytes, 14)) << 32 | u64::from(be32(bytes, 16));
        let capacity = (0..depth).fold(data_size as u64, |capacity, _| {
            capacity.saturating_mul((pointer_size / SCORE_SIZE) as u64)
        });
        if size > capacity {
            return Err(Error::Eio);
        }
        let (score, tag, epoch) = if flags & LOCAL != 0 {
            let tag = be32(bytes, 32);
            let snapshot = be32(bytes, 28);
            if tag == 0 || snapshot > epoch {
                return Err(Error::Eio);
            }
            let mut score = Score::new();
            score.0[16..].copy_from_slice(&bytes[36..40]);
            (score, tag, if snapshot == 0 { epoch } else { snapshot })
        } else {
            (Score(bytes[20..40].try_into().unwrap()), 0, epoch)
        };
        Ok(Self {
            generation: be32(bytes, 0),
            pointer_size,
            data_size,
            depth,
            directory,
            size,
            score,
            tag,
            epoch,
        })
    }
}

#[derive(Clone)]
pub struct FossilNode {
    pub name: Vec<u8>,
    pub qid: u64,
    pub mode: u32,
    pub uid: Vec<u8>,
    pub gid: Vec<u8>,
    pub muid: Vec<u8>,
    pub mtime: u32,
    pub atime: u32,
    pub ctime: u32,
    pub version: u32,
    pub qid_space: Option<(u64, u64)>,
    qid_offset: u64,
    data: Entry,
    metadata: Option<Entry>,
}

impl FossilNode {
    pub fn is_dir(&self) -> bool {
        self.data.directory
    }

    pub fn size(&self) -> u64 {
        if self.is_dir() {
            0
        } else {
            self.data.size
        }
    }
}

pub struct FossilReader<'a> {
    image: &'a dyn FsBlockReader,
    venti: Option<&'a mut VentiConn>,
    block_size: usize,
    label: u32,
    data: u32,
    end: u32,
    first_epoch: u32,
    root: FossilNode,
    #[cfg(feature = "std")]
    root_entries: Entry,
    #[cfg(feature = "std")]
    next_qid: u64,
}

impl<'a> FossilReader<'a> {
    pub fn open(image: &'a dyn FsBlockReader, venti: Option<&'a mut VentiConn>) -> Result<Self> {
        let header = read_block(image, HEADER_OFFSET, 512)?;
        let block_size = usize::from(be16(&header, 6));
        let superblock = be32(&header, 8);
        let label = be32(&header, 12);
        let data = be32(&header, 16);
        let end = be32(&header, 20);
        let labels_per_block = (block_size / LABEL_SIZE) as u64;
        if be32(&header, 0) != HEADER_MAGIC
            || be16(&header, 4) != 1
            || block_size < 512
            || block_size % 512 != 0
            || u64::from(superblock) * block_size as u64 <= HEADER_OFFSET
            || !(superblock < label && label < data && data < end)
            || u64::from(end) * block_size as u64 > image.total_bytes()
            || u64::from(data - label) * labels_per_block < u64::from(end - data)
        {
            return Err(Error::Einval);
        }
        let superblock = read_block(image, u64::from(superblock) * block_size as u64, block_size)?;
        let first_epoch = be32(&superblock, 6);
        let epoch = be32(&superblock, 10);
        if be32(&superblock, 0) != SUPER_MAGIC
            || be16(&superblock, 4) != 1
            || first_epoch == 0
            || first_epoch > epoch
            || be64(&superblock, 14) == 0
        {
            return Err(Error::Eio);
        }
        let mut score = Score::new();
        score.0[16..].copy_from_slice(&superblock[22..26]);
        let active = Entry {
            generation: 0,
            pointer_size: 0,
            data_size: block_size,
            depth: 0,
            directory: true,
            size: ENTRY_SIZE as u64,
            score,
            tag: 1,
            epoch,
        };
        let mut reader = Self {
            image,
            venti,
            block_size,
            label,
            data,
            end,
            first_epoch,
            root: FossilNode {
                name: Vec::new(),
                qid: 0,
                mode: DIR_MODE,
                uid: Vec::new(),
                gid: Vec::new(),
                muid: Vec::new(),
                mtime: 0,
                atime: 0,
                ctime: 0,
                version: 0,
                qid_space: None,
                qid_offset: 0,
                data: active,
                metadata: None,
            },
            #[cfg(feature = "std")]
            root_entries: active,
            #[cfg(feature = "std")]
            next_qid: be64(&superblock, 14),
        };
        let root_entries = reader.stream_entry(active, 0)?;
        #[cfg(feature = "std")]
        {
            reader.root_entries = root_entries;
        }
        let own_metadata = reader.stream_entry(root_entries, 2)?;
        if own_metadata.directory || own_metadata.size != own_metadata.data_size as u64 {
            return Err(Error::Eio);
        }
        let block = reader.stream_block(own_metadata, 0)?;
        let records = meta_records(&block)?;
        if records.len() != 1 {
            return Err(Error::Eio);
        }
        reader.root = reader.node(root_entries, 0, DirectoryRecord::parse(records[0])?)?;
        if !reader.root.is_dir() {
            return Err(Error::Eio);
        }
        Ok(reader)
    }

    pub fn resolve(&mut self, path: &[u8]) -> Result<FossilNode> {
        let mut parents = vec![self.root.clone()];
        for name in path
            .split(|byte| *byte == b'/')
            .filter(|name| !name.is_empty())
        {
            let current = parents.last().unwrap();
            if !current.is_dir() {
                return Err(Error::Enotdir);
            }
            match name {
                b"." => {}
                b".." if parents.len() > 1 => {
                    parents.pop();
                }
                b".." => {}
                _ => {
                    let next = self.find(current, name)?;
                    parents.push(next);
                }
            }
        }
        Ok(parents.pop().unwrap())
    }

    pub fn list(&mut self, node: &FossilNode) -> Result<Vec<FossilNode>> {
        let metadata = node.metadata.ok_or(Error::Enotdir)?;
        self.check_epoch(metadata)?;
        let mut children = Vec::new();
        for index in 0..metadata.size.div_ceil(metadata.data_size as u64) {
            let block = self.stream_block(metadata, index)?;
            for record in meta_records(&block)? {
                children.push(self.node(
                    node.data,
                    node.qid_offset,
                    DirectoryRecord::parse(record)?,
                )?);
            }
        }
        Ok(children)
    }

    pub fn read(&mut self, node: &FossilNode, mut offset: u64, output: &mut [u8]) -> Result<usize> {
        if node.is_dir() {
            return Err(Error::Eisdir);
        }
        let entry = node.data;
        self.check_epoch(entry)?;
        let length = entry.size.saturating_sub(offset).min(output.len() as u64) as usize;
        let mut remaining = &mut output[..length];
        while !remaining.is_empty() {
            let index = offset / entry.data_size as u64;
            let start = (offset % entry.data_size as u64) as usize;
            let count = (entry.data_size - start).min(remaining.len());
            let block = self.stream_block(entry, index)?;
            remaining[..count].copy_from_slice(&block[start..start + count]);
            remaining = &mut remaining[count..];
            offset += count as u64;
        }
        Ok(length)
    }

    fn find(&mut self, node: &FossilNode, name: &[u8]) -> Result<FossilNode> {
        self.find_matching(node, |record| Ok(record.name == name))
    }

    #[cfg(feature = "std")]
    fn find_qid(&mut self, node: &FossilNode, qid: u64) -> Result<FossilNode> {
        self.find_matching(node, |record| {
            let absolute = node.qid_offset.checked_add(record.qid_space.map_or(0, |(base, _)| base))
                .and_then(|offset| record.qid.checked_add(offset))
                .ok_or(Error::Eio)?;
            Ok(absolute == qid)
        })
    }

    fn find_matching(
        &mut self, node: &FossilNode, matches: impl Fn(&DirectoryRecord<'_>) -> Result<bool>,
    ) -> Result<FossilNode> {
        let metadata = node.metadata.ok_or(Error::Enotdir)?;
        for index in 0..metadata.size.div_ceil(metadata.data_size as u64) {
            let block = self.stream_block(metadata, index)?;
            for record in meta_records(&block)? {
                let record = DirectoryRecord::parse(record)?;
                if matches(&record)? {
                    let child = self.node(node.data, node.qid_offset, record)?;
                    self.check_epoch(child.data)?;
                    if let Some(metadata) = child.metadata {
                        self.check_epoch(metadata)?;
                    }
                    return Ok(child);
                }
            }
        }
        Err(Error::Enoent)
    }

    fn node(
        &mut self,
        parent: Entry,
        offset: u64,
        record: DirectoryRecord<'_>,
    ) -> Result<FossilNode> {
        let data = self.stream_entry(parent, record.data_index)?;
        if data.generation != record.data_generation
            || data.directory != (record.mode & DIR_MODE != 0)
        {
            return Err(Error::Eio);
        }
        let metadata = if data.directory {
            let entry = self.stream_entry(parent, record.meta_index)?;
            if entry.generation != record.meta_generation || entry.directory {
                return Err(Error::Eio);
            }
            Some(entry)
        } else {
            None
        };
        let qid_offset = offset
            .checked_add(record.qid_space.map_or(0, |(base, _)| base))
            .ok_or(Error::Eio)?;
        Ok(FossilNode {
            name: record.name.to_vec(),
            qid: record.qid.checked_add(qid_offset).ok_or(Error::Eio)?,
            mode: record.mode,
            uid: record.uid.to_vec(),
            gid: record.gid.to_vec(),
            muid: record.muid.to_vec(),
            mtime: record.mtime,
            atime: record.atime,
            ctime: record.ctime,
            version: record.version,
            qid_space: record.qid_space,
            qid_offset,
            data,
            metadata,
        })
    }

    fn stream_entry(&mut self, parent: Entry, index: u32) -> Result<Entry> {
        if !parent.directory {
            return Err(Error::Eio);
        }
        let per_block = (parent.data_size / ENTRY_SIZE) as u64;
        let index = u64::from(index);
        let block_index = index / per_block;
        let start = (index % per_block) as usize * ENTRY_SIZE;
        if block_index * parent.data_size as u64 + (start + ENTRY_SIZE) as u64 > parent.size {
            return Err(Error::Eio);
        }
        let block = self.stream_block(parent, block_index)?;
        Entry::parse(
            &block[start..start + ENTRY_SIZE],
            self.block_size,
            parent.epoch,
        )
    }

    fn stream_block(&mut self, entry: Entry, mut index: u64) -> Result<Vec<u8>> {
        self.check_epoch(entry)?;
        let base = if entry.directory { DIR_BLOCK } else { 0 };
        let mut score = entry.score;
        let fanout = (entry.pointer_size / SCORE_SIZE) as u64;
        for depth in (1..=entry.depth).rev() {
            let span = fanout.saturating_pow(u32::from(depth - 1));
            let slot = (index / span) as usize;
            index %= span;
            let block = self.load(
                score,
                base | depth,
                entry.pointer_size,
                entry.tag,
                entry.epoch,
            )?;
            let start = slot.checked_mul(SCORE_SIZE).ok_or(Error::Eio)?;
            let pointer = block.get(start..start + SCORE_SIZE).ok_or(Error::Eio)?;
            score = Score(pointer.try_into().unwrap());
        }
        self.load(score, base, entry.data_size, entry.tag, entry.epoch)
    }

    fn check_epoch(&self, entry: Entry) -> Result<()> {
        if entry.epoch < self.first_epoch {
            return Err(Error::Estale);
        }
        Ok(())
    }

    fn load(
        &mut self,
        score: Score,
        kind: u8,
        size: usize,
        tag: u32,
        epoch: u32,
    ) -> Result<Vec<u8>> {
        let depth = kind & 7;
        let mut block = if score == EMPTY_SCORE {
            Vec::new()
        } else if score.0[..16] == [0; 16] {
            let address = be32(&score.0, 16);
            if tag == 0 || address >= self.end - self.data {
                return Err(Error::Eio);
            }
            let per_label = (self.block_size / LABEL_SIZE) as u32;
            let byte_offset = u64::from(self.label + address / per_label) * self.block_size as u64
                + u64::from(address % per_label) * LABEL_SIZE as u64;
            let label = read_block(self.image, byte_offset, LABEL_SIZE)?;
            let state = label[0];
            let allocated = be32(&label, 2);
            let closed = be32(&label, 6);
            if state & 1 == 0
                || state & !0xf != 0
                || label[1] != kind
                || be32(&label, 10) != tag
                || allocated == 0
                || allocated > epoch
                || epoch >= closed
                || (state & 8 != 0) == (closed == u32::MAX)
            {
                return Err(Error::Eio);
            }
            let byte_offset = u64::from(self.data + address) * self.block_size as u64;
            return read_block(self.image, byte_offset, size);
        } else {
            self.venti
                .as_deref_mut()
                .ok_or(Error::Enodev)?
                .read(&score, venti_block_type(kind))
                .map_err(|_| Error::Eio)?
        };
        if block.len() > size || (depth != 0 && block.len() % SCORE_SIZE != 0) {
            return Err(Error::Eio);
        }
        if depth != 0 {
            while block.len() + SCORE_SIZE <= size {
                block.extend_from_slice(&EMPTY_SCORE.0);
            }
        }
        block.resize(size, 0);
        Ok(block)
    }
}

fn venti_block_type(kind: u8) -> u32 {
    match (kind & 7, kind & DIR_BLOCK != 0) {
        (0, false) => blocktype::DATA,
        (0, true) => blocktype::DIR,
        (1, _) => blocktype::POINTER,
        (level, _) => blocktype::POINTER1 + u32::from(level - 2),
    }
}

fn meta_records(block: &[u8]) -> Result<Vec<&[u8]>> {
    if block.iter().all(|byte| *byte == 0) {
        return Ok(Vec::new());
    }
    if block.len() < 12 || !(META_MAGIC - 1..=META_MAGIC).contains(&be32(block, 0)) {
        return Err(Error::Eio);
    }
    let size = usize::from(be16(block, 4));
    let capacity = usize::from(be16(block, 8));
    let count = usize::from(be16(block, 10));
    let records_start = 12 + capacity * 4;
    if records_start > size || size > block.len() || count > capacity {
        return Err(Error::Eio);
    }
    let mut records = Vec::with_capacity(count);
    for index in block[12..12 + count * 4].chunks_exact(4) {
        let start = usize::from(be16(index, 0));
        let length = usize::from(be16(index, 2));
        if start < records_start || start + length > size || length < 8 {
            return Err(Error::Eio);
        }
        records.push(&block[start..start + length]);
    }
    Ok(records)
}

struct DirectoryRecord<'a> {
    name: &'a [u8],
    uid: &'a [u8],
    gid: &'a [u8],
    muid: &'a [u8],
    data_index: u32,
    data_generation: u32,
    meta_index: u32,
    meta_generation: u32,
    qid: u64,
    mode: u32,
    mtime: u32,
    atime: u32,
    ctime: u32,
    version: u32,
    qid_space: Option<(u64, u64)>,
    #[cfg(feature = "std")]
    qid_max: Option<(u64, usize)>,
}

impl<'a> DirectoryRecord<'a> {
    fn parse(mut bytes: &'a [u8]) -> Result<Self> {
        #[cfg(feature = "std")]
        let record_length = bytes.len();
        let header = take(&mut bytes, 6)?;
        let version = be16(header, 4);
        if be32(header, 0) != DIR_MAGIC || !(7..=9).contains(&version) {
            return Err(Error::Eio);
        }
        let name = take_string(&mut bytes)?;
        if name.is_empty() || name.contains(&0) || name.contains(&b'/') {
            return Err(Error::Eio);
        }
        let data_index = be32(take(&mut bytes, 4)?, 0);
        let (data_generation, meta_index, meta_generation) = if version == 9 {
            let indices = take(&mut bytes, 12)?;
            (be32(indices, 0), be32(indices, 4), be32(indices, 8))
        } else {
            (0, data_index.checked_add(1).ok_or(Error::Eio)?, 0)
        };
        let qid = be64(take(&mut bytes, 8)?, 0);
        if version == 7 {
            take(&mut bytes, SCORE_SIZE)?;
        }
        let uid = take_string(&mut bytes)?;
        let gid = take_string(&mut bytes)?;
        let muid = take_string(&mut bytes)?;
        let attrs = take(&mut bytes, 20)?;
        let mut modification_count = be32(attrs, 4);
        let mut legacy_qid = false;
        let mut qid_space = None;
        #[cfg(feature = "std")]
        let mut qid_max = None;
        while !bytes.is_empty() {
            let option = take(&mut bytes, 3)?;
            let data = take(&mut bytes, usize::from(be16(option, 1)))?;
            match option[0] {
                PLAN9_OPTION if version < 9 => {
                    if legacy_qid || data.len() != 12 {
                        return Err(Error::Eio);
                    }
                    legacy_qid = true;
                    if modification_count == 0 {
                        modification_count = be32(data, 8);
                    }
                }
                QID_SPACE_OPTION => {
                    if data.len() != 16 || qid_space.is_some() {
                        return Err(Error::Eio);
                    }
                    qid_space = Some((be64(data, 0), be64(data, 8)));
                    #[cfg(feature = "std")]
                    {
                        qid_max = Some((be64(data, 8), record_length - bytes.len() - 8));
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            name,
            uid,
            gid,
            muid,
            data_index,
            data_generation,
            meta_index,
            meta_generation,
            qid,
            mode: be32(attrs, 16),
            mtime: be32(attrs, 0),
            atime: be32(attrs, 12),
            ctime: be32(attrs, 8),
            version: modification_count,
            qid_space,
            #[cfg(feature = "std")]
            qid_max,
        })
    }
}

fn take<'a>(bytes: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
    let (value, rest) = bytes.split_at_checked(size).ok_or(Error::Eio)?;
    *bytes = rest;
    Ok(value)
}

fn take_string<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8]> {
    let length = usize::from(be16(take(bytes, 2)?, 0));
    take(bytes, length)
}
