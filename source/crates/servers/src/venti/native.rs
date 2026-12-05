use super::{block_score, wire::disk_type, BlockType, Score, VentiError};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::string::ToString;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{format, vec, vec::Vec};

mod index;
pub use index::{build_native_index, check_native_index, check_native_index_sections};

const PART_OFFSET: u64 = 256 * 1024;
const PART_MAGIC: u32 = 0xa9e4a5e7;
const HEAD_MAGIC: u32 = 0xd15c4ead;
const TAIL_MAGIC: u32 = 0xf2a14ead;
const V4_CLUMP_MAGIC: u32 = 0xd15cb10c;
const CLUMP_SIZE: u64 = 38;
const DIRECTORY_ENTRY: usize = 25;
const MAX_ARENAS: usize = 31 * 1024;
const MAX_TABLE: u64 = 4 * 1024 * 1024;

pub fn format_native_partition(
    path: &Path,
    name_prefix: &str,
    version: u32,
    block_size: u64,
    arena_size: u64,
    count: usize,
) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid arena partition geometry or name");
    if !matches!(version, 4 | 5)
        || !valid_block_size(block_size)
        || arena_size < 1024 * 1024
        || !arena_size.is_multiple_of(block_size)
        || !(1..=MAX_ARENAS).contains(&count)
        || name_prefix.is_empty()
        || name_prefix.len() + (count - 1).to_string().len() >= 64
        || !name_prefix.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid());
    }
    let table_size = (count as u64 * (64 + 2 * 20 + 3) + 32).next_multiple_of(block_size);
    if table_size > MAX_TABLE {
        return Err(invalid());
    }
    let table_pos = (PART_OFFSET + 512).next_multiple_of(block_size);
    let first_arena = table_pos + table_size;
    let length = arena_size.checked_mul(count as u64)
        .and_then(|size| first_arena.checked_add(size))
        .filter(|&size| size <= i64::MAX as u64)
        .ok_or_else(invalid)?;

    let mut random = File::open("/dev/urandom")?;
    publish_partition(path, |file| {
        file.set_len(length)?;
        let mut table = format!("{count}\n");
        let mut block = vec![0; block_size as usize];
        for index in 0..count {
            let name = format!("{name_prefix}{index}");
            let start = first_arena + index as u64 * arena_size;
            let end = start + arena_size;
            writeln!(table, "{name}\t{start}\t{end}").map_err(io::Error::other)?;
            block.fill(0);
            block[..4].copy_from_slice(&HEAD_MAGIC.to_be_bytes());
            block[4..8].copy_from_slice(&version.to_be_bytes());
            block[8..8 + name.len()].copy_from_slice(name.as_bytes());
            block[72..76].copy_from_slice(&(block_size as u32).to_be_bytes());
            block[76..84].copy_from_slice(&arena_size.to_be_bytes());
            let mut magic = [0; 4];
            if version == 5 {
                while matches!(u32::from_be_bytes(magic), 0 | V4_CLUMP_MAGIC) {
                    random.read_exact(&mut magic)?;
                }
                block[84..88].copy_from_slice(&magic);
            }
            file.write_all_at(&block, start)?;

            block[..4].copy_from_slice(&TAIL_MAGIC.to_be_bytes());
            block[72..].fill(0);
            if version == 5 {
                block[88..92].copy_from_slice(&magic);
            }
            file.write_all_at(&block, end - block_size)?;
        }
        file.write_all_at(table.as_bytes(), table_pos)?;
        let mut header = [0; 16];
        header[..4].copy_from_slice(&PART_MAGIC.to_be_bytes());
        header[4..8].copy_from_slice(&3u32.to_be_bytes());
        header[8..12].copy_from_slice(&(block_size as u32).to_be_bytes());
        header[12..16].copy_from_slice(&(first_arena as u32).to_be_bytes());
        file.write_all_at(&header, PART_OFFSET)
    })
}

fn publish_partition(path: &Path, write: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = File::open(parent)?;
    let mut nonce = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let staging = path.with_file_name(format!(".venti-format-{:032x}", u128::from_ne_bytes(nonce)));
    let file = File::create_new(&staging)?;
    let result = write(&file).and_then(|()| file.sync_all()).and_then(|()| fs::hard_link(&staging, path));
    let cleanup = fs::remove_file(staging);
    result?;
    parent.sync_all()?;
    cleanup
}

fn encode_disk_type(kind: BlockType) -> Result<u8, VentiError> {
    Ok(match kind {
        BlockType::Root => 1,
        BlockType::Directory => 2,
        BlockType::Pointer => 3,
        BlockType::Pointer1 => 4,
        BlockType::Pointer2 => 5,
        BlockType::Pointer3 => 6,
        BlockType::Pointer4 => 7,
        BlockType::Pointer5 => 8,
        BlockType::Pointer6 => 9,
        BlockType::Data => 13,
        BlockType::Meta | BlockType::Text => return Err(VentiError::InvalidPacket),
    })
}

#[derive(Clone, Copy)]
struct Clump {
    kind: BlockType,
    offset: u64,
    magic: u32,
    stored_size: u16,
    size: u16,
}

#[derive(Clone, Copy)]
struct ArenaTail {
    data_pos: u64,
    trailer_pos: u64,
    block_size: u64,
    magic: u32,
    used_offset: usize,
    count: u32,
    compressed: u32,
    used: u64,
    uncompressed: u64,
    sealed: bool,
}

impl ArenaTail {
    fn entries_per_block(&self) -> u64 {
        self.block_size / DIRECTORY_ENTRY as u64
    }

    fn directory_size(&self, count: u32) -> u64 {
        (u64::from(count) / self.entries_per_block() + 1) * self.block_size
    }

    fn directory_entry(&self, index: u32) -> u64 {
        let index = u64::from(index);
        let entries = self.entries_per_block();
        self.trailer_pos - (index / entries + 1) * self.block_size
            + (index % entries) * DIRECTORY_ENTRY as u64
    }

    fn can_append(&self, size: u16) -> bool {
        let Some(next) = self.count.checked_add(1) else {
            return false;
        };
        !self.sealed
            && self.used + CLUMP_SIZE + u64::from(size) + 4 + self.directory_size(next)
                <= self.trailer_pos - self.data_pos
    }

    fn with_clump(mut self, clump: &Clump) -> Self {
        self.count += 1;
        self.compressed += u32::from(clump.stored_size < clump.size);
        self.used += CLUMP_SIZE + u64::from(clump.stored_size);
        self.uncompressed += u64::from(clump.size);
        self
    }

    fn publish(&self, file: &File) -> Result<(), VentiError> {
        let mut stats = [0; 26];
        stats[0] = 1;
        stats[1..5].copy_from_slice(&self.count.to_be_bytes());
        stats[5..9].copy_from_slice(&self.compressed.to_be_bytes());
        stats[9..17].copy_from_slice(&self.used.to_be_bytes());
        stats[17..25].copy_from_slice(&self.uncompressed.to_be_bytes());
        stats[25] = u8::from(self.sealed);
        file.write_all_at(&stats, self.trailer_pos + self.used_offset as u64 + 17)
            .and_then(|()| file.sync_data())
            .map_err(|_| VentiError::IoError)
    }
}

pub(super) struct NativeArena {
    file: File,
    index: HashMap<[u8; 20], Vec<Clump>>,
    disk_index: Option<index::DiskIndex>,
    tails: Vec<ArenaTail>,
    active: usize,
    writable: bool,
    write_failed: bool,
}

impl NativeArena {
    pub(super) fn detect(file: &File) -> Result<bool, VentiError> {
        let mut magic = [0; 4];
        for (offset, expected) in [(0, HEAD_MAGIC), (PART_OFFSET, PART_MAGIC)] {
            match file.read_exact_at(&mut magic, offset) {
                Ok(()) if u32::from_be_bytes(magic) == expected => return Ok(true),
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => (),
                Err(_) => return Err(VentiError::IoError),
            }
        }
        Ok(false)
    }

    pub(super) fn open(file: File, max_block: usize, writable: bool) -> Result<Self, VentiError> {
        let length = file.metadata().map_err(|_| VentiError::IoError)?.len();
        let first = read_at::<4>(&file, 0)?;
        let mut arena = Self {
            file,
            index: HashMap::new(),
            disk_index: None,
            tails: Vec::new(),
            active: 0,
            writable,
            write_failed: false,
        };
        if u32::from_be_bytes(first) == HEAD_MAGIC {
            arena.index_arena(0, length, None, max_block)?;
            return Ok(arena);
        }

        let partition = read_at::<16>(&arena.file, PART_OFFSET)?;
        let block_size = u64::from(be32(&partition, 8));
        let first_arena = u64::from(be32(&partition, 12));
        if be32(&partition, 0) != PART_MAGIC
            || be32(&partition, 4) != 3
            || !valid_block_size(block_size)
        {
            return Err(VentiError::CorruptArena);
        }
        let table_start = (PART_OFFSET + 512).next_multiple_of(block_size);
        let table_size = first_arena
            .checked_sub(table_start)
            .filter(|&size| size > 0 && first_arena <= length)
            .ok_or(VentiError::CorruptArena)?;
        let mut table = vec![0; table_size.min(MAX_TABLE) as usize];
        arena
            .file
            .read_exact_at(&mut table, table_start)
            .map_err(|_| VentiError::IoError)?;
        let table = table.split(|&byte| byte == 0).next().unwrap_or_default();
        let mut lines = std::str::from_utf8(table)
            .map_err(|_| VentiError::CorruptArena)?
            .lines();
        let count = lines
            .next()
            .and_then(|line| line.parse::<usize>().ok())
            .filter(|&count| count <= MAX_ARENAS)
            .ok_or(VentiError::CorruptArena)?;
        let mut previous_end = first_arena;
        let mut names = HashSet::new();
        for _ in 0..count {
            let mut fields = lines.next().ok_or(VentiError::CorruptArena)?.split('\t');
            let name = fields.next().ok_or(VentiError::CorruptArena)?;
            let start = number(fields.next())?;
            let end = number(fields.next())?;
            if name.is_empty()
                || name.len() >= 64
                || !names.insert(name)
                || fields.next().is_some()
                || start < previous_end
                || end <= start
                || end > length
                || !start.is_multiple_of(block_size)
                || !end.is_multiple_of(block_size)
            {
                return Err(VentiError::CorruptArena);
            }
            arena.index_arena(start, end, Some((name.as_bytes(), block_size)), max_block)?;
            previous_end = end;
        }
        Ok(arena)
    }

    pub(super) fn open_index(&mut self, paths: &[&Path]) -> io::Result<()> {
        if self.tails.is_empty() || !matches!(read_at::<4>(&self.file, PART_OFFSET), Ok(magic) if u32::from_be_bytes(magic) == PART_MAGIC) {
            return Err(io::Error::other("expected a native Venti arena partition"));
        }
        self.disk_index = Some(index::DiskIndex::open(self, paths, self.writable)?);
        self.index = HashMap::new();
        Ok(())
    }

    fn index_arena(
        &mut self,
        start: u64,
        end: u64,
        expected: Option<(&[u8], u64)>,
        max_block: usize,
    ) -> Result<(), VentiError> {
        let head = read_at::<88>(&self.file, start)?;
        let version = be32(&head, 4);
        let block_size = u64::from(be32(&head, 72));
        let size = be64(&head, 76);
        let name = arena_name(&head);
        if be32(&head, 0) != HEAD_MAGIC
            || !matches!(version, 4 | 5)
            || !valid_block_size(block_size)
            || size < 3 * block_size
            || !size.is_multiple_of(block_size)
            || size > end - start
            || expected.is_some_and(|(wanted, block)| {
                wanted != name || block != block_size || size != end - start
            })
        {
            return Err(VentiError::CorruptArena);
        }

        let trailer_pos = start + size - block_size;
        let trailer = read_at::<144>(&self.file, trailer_pos)?;
        let (magic, used_offset) = if version == 4 {
            (V4_CLUMP_MAGIC, 88)
        } else {
            (be32(&head, 84), 92)
        };
        if be32(&trailer, 0) != TAIL_MAGIC
            || be32(&trailer, 4) != version
            || arena_name(&trailer) != name
            || magic == 0
            || (version == 5 && be32(&trailer, 88) != magic)
        {
            return Err(VentiError::CorruptArena);
        }
        if trailer[used_offset + 16] > 1 {
            return Err(VentiError::CorruptArena);
        }
        let checkpoint = ArenaTail {
            data_pos: start + block_size,
            trailer_pos,
            block_size,
            magic,
            used_offset,
            count: be32(&trailer, 72),
            compressed: be32(&trailer, 76),
            used: be64(&trailer, used_offset),
            uncompressed: be64(&trailer, used_offset + 8),
            sealed: trailer[used_offset + 16] == 1,
        };
        let extension = used_offset + 17;
        let published = match trailer[extension] {
            _ if checkpoint.sealed => Ok(checkpoint),
            0 => Ok(checkpoint),
            1 if trailer[extension + 25] <= 1 => Ok(ArenaTail {
                count: be32(&trailer, extension + 1),
                compressed: be32(&trailer, extension + 5),
                used: be64(&trailer, extension + 9),
                uncompressed: be64(&trailer, extension + 17),
                sealed: trailer[extension + 25] == 1,
                ..checkpoint
            }),
            _ => Err(VentiError::CorruptArena),
        };
        let (mut tail, records, repair) = match published.and_then(|tail| {
            if tail.count < checkpoint.count || tail.used < checkpoint.used {
                return Err(VentiError::CorruptArena);
            }
            self.directory_records(&tail, max_block).map(|records| (tail, records, false))
        }) {
            Err(VentiError::CorruptArena) if !checkpoint.sealed && trailer[extension + 25] != 1 => {
                (checkpoint, self.directory_records(&checkpoint, max_block)?, true)
            }
            result => result?,
        };
        for (score, clump) in records {
            self.index_clump(score, clump);
        }
        let original_count = tail.count;
        while let Some((score, clump)) = self.scan_next(&tail, max_block)? {
            tail = tail.with_clump(&clump);
            self.index_clump(score, clump);
        }
        if self.writable && (repair || tail.count != original_count) {
            self.file.sync_data().map_err(|_| VentiError::IoError)?;
            tail.publish(&self.file)?;
        }
        if tail.count != 0 || tail.sealed {
            self.active = self.tails.len();
        }
        self.tails.push(tail);
        Ok(())
    }

    fn index_clump(&mut self, score: Score, clump: Clump) {
        let matches = self.index.entry(score.0).or_default();
        if !matches.iter().any(|entry| entry.kind == clump.kind) {
            matches.push(clump);
        }
    }

    fn directory_records(&self, tail: &ArenaTail, max_block: usize) -> Result<Vec<(Score, Clump)>, VentiError> {
        let directory_size = tail.directory_size(tail.count);
        let capacity = tail.trailer_pos - tail.data_pos;
        if tail.compressed > tail.count
            || tail.uncompressed > u64::from(tail.count) * u64::from(u16::MAX)
            || directory_size > capacity
            || tail.used > capacity - directory_size
            || u64::from(tail.count) > tail.used / CLUMP_SIZE
        {
            return Err(VentiError::CorruptArena);
        }

        let count = u64::from(tail.count);
        let entries_per_block = tail.entries_per_block();
        let mut offset = tail.data_pos;
        let mut uncompressed = 0;
        let mut compressed = 0;
        let mut records = Vec::new();
        let mut directory = vec![0; tail.block_size as usize];
        for directory_block in 0..count.div_ceil(entries_per_block) {
            let position = tail.trailer_pos - (directory_block + 1) * tail.block_size;
            self.file
                .read_exact_at(&mut directory, position)
                .map_err(|_| VentiError::IoError)?;
            let remaining = count - directory_block * entries_per_block;
            for entry in directory
                .chunks_exact(DIRECTORY_ENTRY)
                .take(remaining as usize)
            {
                let stored_size = be16(entry, 1);
                let size = be16(entry, 3);
                let end = offset + CLUMP_SIZE + u64::from(stored_size);
                if end > tail.data_pos + tail.used {
                    return Err(VentiError::CorruptArena);
                }
                if entry[0] != 0xff {
                    let kind = disk_type(entry[0]).map_err(|_| VentiError::CorruptArena)?;
                    if stored_size > size || usize::from(size) > max_block {
                        return Err(VentiError::CorruptArena);
                    }
                    let score = Score(entry[5..25].try_into().unwrap());
                    records.push((score, Clump { kind, offset, magic: tail.magic, stored_size, size }));
                }
                uncompressed += u64::from(size);
                compressed += u32::from(stored_size < size);
                offset = end;
            }
        }
        if offset - tail.data_pos != tail.used || uncompressed != tail.uncompressed || compressed != tail.compressed {
            return Err(VentiError::CorruptArena);
        }
        Ok(records)
    }

    fn scan_next(
        &self,
        tail: &ArenaTail,
        max_block: usize,
    ) -> Result<Option<(Score, Clump)>, VentiError> {
        if !tail.can_append(0) {
            return Ok(None);
        }
        let offset = tail.data_pos + tail.used;
        let header = read_at::<{ CLUMP_SIZE as usize }>(&self.file, offset)?;
        if be32(&header, 0) != tail.magic {
            return Ok(None);
        }
        let Ok(kind) = disk_type(header[4]) else {
            return Ok(None);
        };
        let stored_size = be16(&header, 5);
        let size = be16(&header, 7);
        if !tail.can_append(stored_size) || stored_size > size || usize::from(size) > max_block {
            return Ok(None);
        }
        let directory = read_at::<DIRECTORY_ENTRY>(&self.file, tail.directory_entry(tail.count))?;
        if directory != header[4..29] {
            return Ok(None);
        }
        let score = Score(header[9..29].try_into().unwrap());
        let clump = Clump {
            kind,
            offset,
            magic: tail.magic,
            stored_size,
            size,
        };
        match self.read_clump(&score, &clump) {
            Ok(_) => Ok(Some((score, clump))),
            Err(VentiError::CorruptArena) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn append(
        &mut self,
        score: Score,
        data: &[u8],
        kind: BlockType,
        max_block: usize,
    ) -> Result<bool, VentiError> {
        if !self.writable {
            return Err(VentiError::ReadOnly);
        }
        if self.write_failed {
            return Err(VentiError::IoError);
        }
        let size = u16::try_from(data.len()).map_err(|_| VentiError::BlockTooLarge)?;
        if data.len() > max_block {
            return Err(VentiError::BlockTooLarge);
        }
        if let Some(clump) = self.find(&score, Some(kind))? {
            if self.read_clump(&score, &clump)? != data {
                return Err(VentiError::CorruptArena);
            }
            return Ok(false);
        }
        let disk_kind = encode_disk_type(kind)?;
        let compressed = whack(data);
        let (encoding, payload) = match compressed.as_deref() {
            Some(compressed) => (2, compressed),
            None => (1, data),
        };
        let stored_size = payload.len() as u16;
        let (index, tail) = self
            .tails
            .iter_mut()
            .enumerate()
            .skip(self.active)
            .find(|(_, tail)| tail.can_append(stored_size))
            .ok_or(VentiError::ArenaFull)?;
        let offset = tail.data_pos + tail.used;
        let clump = Clump { kind, offset, magic: tail.magic, stored_size, size };
        let update = self.disk_index.as_ref().map(|index| index.prepare(&score, &clump))
            .transpose().map_err(|_| VentiError::IoError)?;
        let mut record = vec![0; CLUMP_SIZE as usize + payload.len() + 4];
        record[4] = disk_kind;
        record[5..7].copy_from_slice(&stored_size.to_be_bytes());
        record[7..9].copy_from_slice(&size.to_be_bytes());
        record[9..29].copy_from_slice(&score.0);
        record[29] = encoding;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        record[34..38].copy_from_slice(&(now.min(u64::from(u32::MAX)) as u32).to_be_bytes());
        record[38..38 + payload.len()].copy_from_slice(payload);

        self.write_failed = true;
        self.file
            .write_all_at(&record, offset)
            .and_then(|()| {
                self.file
                    .write_all_at(&record[4..29], tail.directory_entry(tail.count))
            })
            .and_then(|()| self.file.sync_data())
            .and_then(|()| self.file.write_all_at(&tail.magic.to_be_bytes(), offset))
            .and_then(|()| self.file.sync_data())
            .map_err(|_| VentiError::IoError)?;
        let updated = tail.with_clump(&clump);
        updated.publish(&self.file)?;
        if let (Some(index), Some(update)) = (&self.disk_index, update) {
            index.publish(update).map_err(|_| VentiError::IoError)?;
        }

        if self.disk_index.is_none() {
            self.index.entry(score.0).or_default().push(clump);
        }
        *tail = updated;
        self.active = index;
        self.write_failed = false;
        Ok(true)
    }

    pub(super) fn sync(&self) -> Result<(), VentiError> {
        if self.write_failed {
            return Err(VentiError::IoError);
        }
        if self.writable {
            self.file.sync_data().map_err(|_| VentiError::IoError)?;
        }
        Ok(())
    }

    fn find(&self, score: &Score, kind: Option<BlockType>) -> Result<Option<Clump>, VentiError> {
        if let Some(index) = &self.disk_index {
            return index.find(self, score, kind);
        }
        Ok(self.index.get(&score.0).and_then(|entries| {
            entries.iter().find(|entry| kind.is_none_or(|kind| entry.kind == kind)).copied()
        }))
    }

    pub(super) fn read(
        &self,
        score: &Score,
        kind: Option<BlockType>,
    ) -> Result<Vec<u8>, VentiError> {
        let clump = self.find(score, kind)?.ok_or(VentiError::ScoreNotFound)?;
        self.read_clump(score, &clump)
    }

    fn read_clump(&self, score: &Score, clump: &Clump) -> Result<Vec<u8>, VentiError> {
        let header = read_at::<{ CLUMP_SIZE as usize }>(&self.file, clump.offset)?;
        if be32(&header, 0) != clump.magic
            || disk_type(header[4]) != Ok(clump.kind)
            || be16(&header, 5) != clump.stored_size
            || be16(&header, 7) != clump.size
            || header[9..29] != score.0
        {
            return Err(VentiError::CorruptArena);
        }
        let mut payload = vec![0; usize::from(clump.stored_size)];
        self.file
            .read_exact_at(&mut payload, clump.offset + CLUMP_SIZE)
            .map_err(|_| VentiError::IoError)?;
        let data = match header[29] {
            1 if clump.size == clump.stored_size => payload,
            2 if clump.stored_size < clump.size => unwhack(&payload, usize::from(clump.size))?,
            _ => return Err(VentiError::CorruptArena),
        };
        if block_score(&data) != *score {
            return Err(VentiError::CorruptArena);
        }
        Ok(data)
    }
}

fn read_at<const SIZE: usize>(file: &File, offset: u64) -> Result<[u8; SIZE], VentiError> {
    let mut data = [0; SIZE];
    file.read_exact_at(&mut data, offset)
        .map_err(|_| VentiError::IoError)?;
    Ok(data)
}

fn arena_name(header: &[u8]) -> &[u8] {
    header[8..72]
        .split(|&byte| byte == 0)
        .next()
        .unwrap_or_default()
}

fn number(field: Option<&str>) -> Result<u64, VentiError> {
    field
        .and_then(|field| field.parse().ok())
        .ok_or(VentiError::CorruptArena)
}

fn valid_block_size(size: u64) -> bool {
    size.is_power_of_two() && (512..=65536).contains(&size)
}

fn be16(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(data[offset..offset + 2].try_into().unwrap())
}

fn be32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn be64(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().unwrap())
}

struct Bits<'a> {
    data: &'a [u8],
    position: usize,
}

impl Bits<'_> {
    fn take(&mut self, width: usize) -> Result<usize, VentiError> {
        if width > self.remaining() {
            return Err(VentiError::CorruptArena);
        }
        let start = self.position;
        self.position += width;
        Ok((start..self.position).fold(0, |value, bit| {
            (value << 1) | usize::from((self.data[bit / 8] >> (7 - bit % 8)) & 1)
        }))
    }

    fn remaining(&self) -> usize {
        self.data.len() * 8 - self.position
    }

    fn match_length(&mut self, max: usize) -> Result<usize, VentiError> {
        if self.take(1)? == 0 {
            return Ok(3);
        }
        if self.take(1)? == 0 {
            return Ok(4);
        }
        let prefix = self.take(2)?;
        if prefix < 2 {
            return Ok(prefix + 5);
        }
        let mut code = (prefix - 2) * 2 + self.take(1)?;
        let mut length = 7;
        let mut group = 1;
        let mut grow = true;
        while code >= group {
            length += group;
            if length > max {
                return Err(VentiError::CorruptArena);
            }
            code = ((code - group) << 1) | self.take(1)?;
            group <<= usize::from(grow);
            grow = !grow;
        }
        Ok(length + code)
    }
}

const OFFSETS: [usize; 16] = [
    0, 32, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 8192,
];
const WIDTHS: [usize; 16] = [5, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 12, 13];

fn unwhack(data: &[u8], size: usize) -> Result<Vec<u8>, VentiError> {
    let mut bits = Bits { data, position: 0 };
    let mut output = Vec::with_capacity(size);
    let mut literal_history = 0xfu8;
    while output.len() < size {
        if bits.take(1)? == 0 {
            let literal = if literal_history & 0xf != 0 {
                bits.take(8)? as u8
            } else {
                let prefix = bits.take(7)? as u8;
                match prefix {
                    0..=23 => ((prefix << 2) | bits.take(2)? as u8).wrapping_sub(64),
                    24..=31 => ((prefix << 3) | bits.take(3)? as u8).wrapping_sub(64),
                    _ => prefix,
                }
            };
            literal_history = (literal_history << 1) | u8::from(!(32..=127).contains(&literal));
            output.push(literal);
        } else {
            let remaining = size - output.len();
            let length = bits.match_length(remaining)?;
            let prefix = bits.take(4)?;
            let distance = OFFSETS[prefix] + bits.take(WIDTHS[prefix])? + 1;
            if distance > output.len() || length > remaining {
                return Err(VentiError::CorruptArena);
            }
            for _ in 0..length {
                output.push(output[output.len() - distance]);
            }
        }
    }
    if bits.remaining() >= 8 || bits.take(bits.remaining())? != 0 {
        return Err(VentiError::CorruptArena);
    }
    Ok(output)
}

#[derive(Default)]
struct WhackWriter {
    bytes: Vec<u8>,
    pending: u32,
    bits: usize,
}

impl WhackWriter {
    fn put(&mut self, value: u32, width: usize) {
        self.pending = (self.pending << width) | value;
        self.bits += width;
        while self.bits >= 8 {
            self.bits -= 8;
            self.bytes.push((self.pending >> self.bits) as u8);
        }
    }

    fn length(&mut self, length: usize) {
        const SHORT: [(u32, usize); 9] = [
            (0x2, 2), (0x6, 3), (0x1c, 5), (0x1d, 5), (0x3c, 6),
            (0x7a, 7), (0x7b, 7), (0xf8, 8), (0xf9, 8),
        ];
        if let Some(&(code, width)) = SHORT.get(length - 3) {
            self.put(code, width);
            return;
        }
        let mut remaining = (length - 12) as u32;
        let mut code = 0x1f4;
        let mut width = 9;
        let mut group = 4;
        while remaining >= group {
            remaining -= group;
            code = (code + group) << 1;
            width += 1;
            group <<= (width & 1) as u32;
        }
        self.put(code + remaining, width);
    }
}

fn whack(data: &[u8]) -> Option<Vec<u8>> {
    const HASH_SIZE: usize = 4096;
    const MAX_DISTANCE: usize = 16384;
    const MAX_LENGTH: usize = 2051;

    let hash = |position| {
        let bytes = data.get(position..position + 3)?;
        let key = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        Some((key.wrapping_mul(0x9e37_79b1) >> 20) as usize)
    };
    let mut previous = vec![usize::MAX; HASH_SIZE];
    let mut writer = WhackWriter::default();
    let mut history = 15u8;
    let mut position = 0;
    while position < data.len() {
        if writer.bytes.len() >= data.len() {
            return None;
        }
        let candidate = hash(position).map_or(usize::MAX, |bucket| previous[bucket]);
        let length = if position.checked_sub(candidate).is_some_and(|distance| distance <= MAX_DISTANCE) {
            let end = data.len().min(position + MAX_LENGTH);
            data[position..end].iter()
                .zip(&data[candidate..])
                .take_while(|(left, right)| left == right)
                .count()
        } else {
            0
        };
        let step = if length >= 3 {
            let distance = position - candidate - 1;
            let prefix = OFFSETS.partition_point(|offset| *offset <= distance) - 1;
            writer.length(length);
            writer.put(prefix as u32, 4);
            writer.put((distance - OFFSETS[prefix]) as u32, WIDTHS[prefix]);
            length
        } else {
            let byte = data[position];
            let special = !(32..=127).contains(&byte);
            if history & 15 != 0 {
                writer.put(u32::from(byte), 9);
            } else if special {
                let adjusted = byte.wrapping_add(64);
                writer.put(u32::from(adjusted), if adjusted < 96 { 10 } else { 11 });
            } else {
                writer.put(u32::from(byte), 8);
            }
            history = (history << 1) | u8::from(special);
            1
        };
        for index in position..position + step {
            if let Some(bucket) = hash(index) {
                previous[bucket] = index;
            }
        }
        position += step;
    }
    if writer.bits != 0 {
        writer.put(0, 8 - writer.bits);
    }
    (writer.bytes.len() < data.len()).then_some(writer.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whack_preserves_binary_blocks_and_literal_transitions() {
        let mixed = b"printable text\x01\x85\xff another line with printable text\n".repeat(100);
        let long_match = vec![0xab; 32_000];
        for data in [mixed, long_match] {
            let compressed = whack(&data).unwrap();
            assert!(compressed.len() < data.len() / 4);
            assert_eq!(unwhack(&compressed, data.len()).unwrap(), data);
        }
        assert!(whack(b"abc").is_none());
    }

    #[test]
    fn torn_native_trailer_replays_committed_clumps() {
        const MAX_BLOCK: usize = 32 * 1024;
        for version in [4, 5] {
            let path = std::env::temp_dir().join(format!(
                "plan9-venti-torn-{}-{version}.arena",
                std::process::id()
            ));
            format_native_partition(&path, "test", version, 8192, 1024 * 1024, 1).unwrap();
            let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let mut arena = NativeArena::open(file.try_clone().unwrap(), MAX_BLOCK, true).unwrap();
            let first = b"base checkpoint";
            let second = [b'v'; 4096];
            let third = b"appended after recovery";
            let first_score = block_score(first);
            let second_score = block_score(&second);
            let third_score = block_score(third);
            arena.append(first_score, first, BlockType::Data, MAX_BLOCK).unwrap();
            let checkpoint = arena.tails[0];
            let extension = checkpoint.trailer_pos + checkpoint.used_offset as u64 + 17;
            let stats = read_at::<26>(&file, extension).unwrap();
            file.write_all_at(&stats[1..9], checkpoint.trailer_pos + 72).unwrap();
            file.write_all_at(&stats[9..25], extension - 17).unwrap();
            arena.append(second_score, &second, BlockType::Data, MAX_BLOCK).unwrap();
            drop(arena);

            let published = read_at::<26>(&file, extension).unwrap();
            for (offset, value) in [(0, 0), (0, 2), (4, 127), (16, 0), (24, 0xff)] {
                let mut damaged = published;
                damaged[offset] = value;
                file.write_all_at(&damaged, extension).unwrap();
                let arena = NativeArena::open(File::open(&path).unwrap(), MAX_BLOCK, false).unwrap();
                assert_eq!(arena.read(&first_score, Some(BlockType::Data)).unwrap(), first);
                assert_eq!(arena.read(&second_score, Some(BlockType::Data)).unwrap(), second);
                assert_eq!(read_at::<26>(&file, extension).unwrap(), damaged);
                let arena = NativeArena::open(file.try_clone().unwrap(), MAX_BLOCK, true).unwrap();
                assert_eq!(arena.tails[0].count, 2);
                assert_eq!(read_at::<26>(&file, extension).unwrap(), published);
            }

            let mut arena = NativeArena::open(file.try_clone().unwrap(), MAX_BLOCK, true).unwrap();
            arena.append(third_score, third, BlockType::Data, MAX_BLOCK).unwrap();
            let arena = NativeArena::open(File::open(&path).unwrap(), MAX_BLOCK, false).unwrap();
            assert_eq!(arena.read(&third_score, Some(BlockType::Data)).unwrap(), third);

            let mut sealed = read_at::<26>(&file, extension).unwrap();
            sealed[25] = 1;
            sealed[4] = 127;
            file.write_all_at(&sealed, extension).unwrap();
            assert!(matches!(NativeArena::open(file, MAX_BLOCK, true), Err(VentiError::CorruptArena)));
            fs::remove_file(path).unwrap();
        }
    }
}
