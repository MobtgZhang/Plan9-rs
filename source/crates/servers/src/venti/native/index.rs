use super::{
    arena_name, be32, encode_disk_type, publish_partition, read_at, Clump, NativeArena, CLUMP_SIZE,
    MAX_TABLE, PART_MAGIC, PART_OFFSET,
};
use crate::venti::{
    wire::{disk_type, MAX_BLOCK},
    BlockType, Score, VentiError,
};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;

const INDEX_MAGIC: u32 = 0xd15c5ec7;
const ADDRESS_BASE: u64 = 1024 * 1024;
const INDEX_BLOCK: u64 = 8192;
const INDEX_TABLE: u64 = 512 * 1024;
const BUCKET_HEADER: usize = 6;
const ENTRY_SIZE: usize = 38;
const DISK_TYPE_OFFSET: usize = 36;
const SCORE_SPACE: u64 = 1 << 32;

struct Layout {
    section: String,
    index: String,
    block_size: u64,
    block_base: u64,
    start: u32,
    stop: u32,
    magic: u32,
}

struct Region {
    physical: u64,
    address: u64,
    end: u64,
}

type Buckets = BTreeMap<u32, Vec<[u8; ENTRY_SIZE]>>;

struct Section {
    file: File,
    layout: Layout,
}

pub(super) struct DiskIndex {
    sections: Vec<Section>,
    regions: Vec<Region>,
    divisor: u64,
}

pub(super) struct BucketUpdate {
    section: usize,
    offset: u64,
    block: Vec<u8>,
}

/// Rebuild a native Venti index with one section from an offline arena partition.
pub fn build_native_index(arena: &Path, path: &Path, name: &str, length: u64) -> io::Result<()> {
    if !valid_name(name) || length > i64::MAX as u64 || length % INDEX_BLOCK != 0 {
        return Err(invalid("invalid Venti index name or size"));
    }
    let block_base = table_offset(INDEX_BLOCK) + INDEX_TABLE;
    let blocks = length.checked_sub(block_base).unwrap_or_default() / INDEX_BLOCK;
    if blocks < 2 || blocks > u64::from(u32::MAX) {
        return Err(invalid("invalid Venti index capacity"));
    }
    let divisor = SCORE_SPACE.div_ceil(blocks).max(100);
    let buckets = ((SCORE_SPACE - 1) / divisor + 1) as u32;
    let mut random = File::open("/dev/urandom")?;
    let mut magic = [0; 4];
    while magic == [0; 4] {
        random.read_exact(&mut magic)?;
    }
    let layout = Layout {
        section: name.into(),
        index: name.into(),
        block_size: INDEX_BLOCK,
        block_base,
        start: 0,
        stop: buckets,
        magic: u32::from_be_bytes(magic),
    };
    let arena = open_arena(arena)?;
    let (config, regions) = index_configuration(&arena, &[&layout])?;
    let entries = index_contents(&arena, &regions, divisor, layout.capacity())?;
    publish_partition(path, |file| {
        file.set_len(length)?;
        file.write_all_at(config.as_bytes(), table_offset(layout.block_size))?;
        let mut block = vec![0; layout.block_size as usize];
        for (bucket, entries) in entries {
            fill_bucket(&mut block, layout.magic, &entries);
            file.write_all_at(&block, layout.bucket_offset(bucket))?;
        }

        let mut header = [0; 512];
        header[..4].copy_from_slice(&INDEX_MAGIC.to_be_bytes());
        header[4..8].copy_from_slice(&2u32.to_be_bytes());
        header[8..8 + name.len()].copy_from_slice(name.as_bytes());
        header[72..72 + name.len()].copy_from_slice(name.as_bytes());
        header[136..140].copy_from_slice(&(layout.block_size as u32).to_be_bytes());
        header[140..144].copy_from_slice(&(layout.block_base as u32).to_be_bytes());
        header[144..148].copy_from_slice(&(blocks as u32).to_be_bytes());
        header[152..156].copy_from_slice(&layout.stop.to_be_bytes());
        header[156..160].copy_from_slice(&magic);
        file.write_all_at(&header, PART_OFFSET)
    })
}

/// Check a native index against its offline arena partition and clump contents.
pub fn check_native_index(arena: &Path, path: &Path) -> io::Result<()> {
    check_native_index_sections(arena, &[path])
}

pub fn check_native_index_sections(arena: &Path, paths: &[&Path]) -> io::Result<()> {
    let arena = open_arena(arena)?;
    DiskIndex::open(&arena, paths, false).map(|_| ())
}

fn read_layout(file: &File) -> io::Result<Layout> {
    let header = read_at::<512>(&file, PART_OFFSET).map_err(arena_error)?;
    let length = file.metadata()?.len();
    let version = be32(&header, 4);
    let layout = Layout {
        section: name_field(&header[8..72])?.into(),
        index: name_field(&header[72..136])?.into(),
        block_size: u64::from(be32(&header, 136)),
        block_base: u64::from(be32(&header, 140)),
        start: be32(&header, 148),
        stop: be32(&header, 152),
        magic: if version == 2 { be32(&header, 156) } else { 0 },
    };
    let blocks = u64::from(be32(&header, 144));
    if be32(&header, 0) != INDEX_MAGIC
        || !matches!(version, 1 | 2)
        || (version == 2 && layout.magic == 0)
        || !(512..=65536).contains(&layout.block_size)
        || !layout.block_size.is_power_of_two()
        || !layout.block_base.is_multiple_of(layout.block_size)
        || layout.block_base <= table_offset(layout.block_size)
        || layout.start > layout.stop
        || u64::from(layout.stop - layout.start) > blocks
        || layout.block_base + blocks * layout.block_size > length
        || layout.block_base - table_offset(layout.block_size) > MAX_TABLE
    {
        return Err(invalid("invalid Venti index section geometry"));
    }
    Ok(layout)
}

impl Layout {
    fn capacity(&self) -> usize {
        (self.block_size as usize - BUCKET_HEADER) / ENTRY_SIZE
    }

    fn bucket_offset(&self, bucket: u32) -> u64 {
        self.block_base + u64::from(bucket - self.start) * self.block_size
    }
}

impl DiskIndex {
    pub(super) fn open(arena: &NativeArena, paths: &[&Path], writable: bool) -> io::Result<Self> {
        let mut sections = Vec::with_capacity(paths.len());
        for path in paths {
            let file = OpenOptions::new().read(true).write(writable).open(path)?;
            if writable {
                file.try_lock()?;
            } else {
                file.try_lock_shared()?;
            }
            let layout = read_layout(&file)?;
            sections.push(Section { file, layout });
        }
        sections.sort_unstable_by_key(|section| (section.layout.start, section.layout.stop));
        let first = &sections
            .first()
            .ok_or_else(|| invalid("missing index sections"))?
            .layout;
        let table_pos = table_offset(first.block_size);
        let table_len = first.block_base - table_pos;
        let mut stop = 0;
        let mut names = std::collections::HashSet::new();
        for Section { layout, .. } in &sections {
            if layout.start != stop
                || layout.block_size != first.block_size
                || layout.block_base != first.block_base
                || layout.index != first.index
                || !names.insert(&layout.section)
            {
                return Err(invalid("inconsistent Venti index sections"));
            }
            stop = layout.stop;
        }
        if stop < 2 {
            return Err(invalid("insufficient Venti index capacity"));
        }
        let divisor = SCORE_SPACE.div_ceil(u64::from(stop));
        if (SCORE_SPACE - 1) / divisor + 1 != u64::from(stop) {
            return Err(invalid("inconsistent Venti index bucket count"));
        }
        let layouts: Vec<_> = sections.iter().map(|section| &section.layout).collect();
        let (config, regions) = index_configuration(arena, &layouts)?;
        let mut table = vec![0; table_len as usize];
        for section in &sections {
            section.file.read_exact_at(&mut table, table_pos)?;
            let text = table.split(|&byte| byte == 0).next().unwrap_or_default();
            if text != config.as_bytes() {
                return Err(invalid(
                    "Venti index configuration disagrees with the arena or sections",
                ));
            }
        }
        let mut expected = index_contents(arena, &regions, divisor, first.capacity())?;
        let mut block = vec![0; first.block_size as usize];
        for Section { file, layout } in &sections {
            let mut changed = false;
            for bucket in layout.start..layout.stop {
                let offset = layout.bucket_offset(bucket);
                file.read_exact_at(&mut block, offset)?;
                let wanted = expected.remove(&bucket).unwrap_or_default();
                if bucket_matches(&block, layout.magic, &wanted) {
                    continue;
                }
                if !writable {
                    return Err(invalid(format!(
                        "Venti index bucket {bucket} disagrees with the arena"
                    )));
                }
                fill_bucket(&mut block, layout.magic, &wanted);
                file.write_all_at(&block, offset)?;
                changed = true;
            }
            if changed {
                file.sync_data()?;
            }
        }
        Ok(Self {
            sections,
            regions,
            divisor,
        })
    }

    pub(super) fn prepare(&self, score: &Score, clump: &Clump) -> io::Result<BucketUpdate> {
        let (section, offset, mut block) = self.read_bucket(score)?;
        let layout = &self.sections[section].layout;
        let count = bucket_count(&block, layout.magic);
        if count >= layout.capacity() {
            return Err(invalid("Venti index bucket is full"));
        }
        let mut entries: Vec<[u8; ENTRY_SIZE]> = block[BUCKET_HEADER..]
            .chunks_exact(ENTRY_SIZE)
            .take(count)
            .map(|entry| entry.try_into().unwrap())
            .collect();
        let entry = encode_entry(&self.regions, &score.0, clump)?;
        let insert = entries
            .binary_search_by(|old| compare_entries(old, &entry))
            .err()
            .ok_or_else(|| invalid("duplicate Venti index entry"))?;
        entries.insert(insert, entry);
        fill_bucket(&mut block, layout.magic, &entries);
        Ok(BucketUpdate {
            section,
            offset,
            block,
        })
    }

    fn read_bucket(&self, score: &Score) -> io::Result<(usize, u64, Vec<u8>)> {
        let bucket = (u64::from(be32(&score.0, 0)) / self.divisor) as u32;
        let section = self
            .sections
            .partition_point(|section| section.layout.stop <= bucket);
        let Section { file, layout } = &self.sections[section];
        let offset = layout.bucket_offset(bucket);
        let mut block = vec![0; layout.block_size as usize];
        file.read_exact_at(&mut block, offset)?;
        if bucket_count(&block, layout.magic) > layout.capacity() {
            return Err(invalid("invalid Venti index bucket length"));
        }
        Ok((section, offset, block))
    }

    pub(super) fn find(
        &self,
        arena: &NativeArena,
        score: &Score,
        kind: Option<BlockType>,
    ) -> Result<Option<Clump>, VentiError> {
        let (section, _, block) = self.read_bucket(score).map_err(|_| VentiError::IoError)?;
        let count = bucket_count(&block, self.sections[section].layout.magic);
        for entry in block[BUCKET_HEADER..].chunks_exact(ENTRY_SIZE).take(count) {
            if entry[..20] != score.0 {
                continue;
            }
            let stored_kind =
                disk_type(entry[DISK_TYPE_OFFSET]).map_err(|_| VentiError::CorruptArena)?;
            if kind.is_some_and(|kind| kind != stored_kind) {
                continue;
            }
            let address = super::be64(entry, 26);
            let region = self
                .regions
                .partition_point(|region| region.address <= address)
                .checked_sub(1)
                .ok_or(VentiError::CorruptArena)?;
            let offset = address - self.regions[region].address;
            let tail = &arena.tails[region];
            if offset
                .checked_add(CLUMP_SIZE)
                .is_none_or(|end| end > tail.used)
            {
                return Err(VentiError::CorruptArena);
            }
            let offset = tail.data_pos + offset;
            let header = read_at::<{ CLUMP_SIZE as usize }>(&arena.file, offset)?;
            let size = super::be16(entry, 34);
            let stored_size = super::be16(&header, 5);
            if offset + CLUMP_SIZE + u64::from(stored_size) > tail.data_pos + tail.used
                || stored_size > size
                || (CLUMP_SIZE + u64::from(stored_size)).div_ceil(512) != u64::from(entry[37])
            {
                return Err(VentiError::CorruptArena);
            }
            return Ok(Some(Clump {
                kind: stored_kind,
                offset,
                magic: tail.magic,
                stored_size,
                size,
            }));
        }
        Ok(None)
    }

    pub(super) fn publish(&self, update: BucketUpdate) -> io::Result<()> {
        let file = &self.sections[update.section].file;
        file.write_all_at(&update.block, update.offset)?;
        file.sync_data()
    }
}

fn bucket_count(block: &[u8], magic: u32) -> usize {
    if magic != 0 && be32(block, 2) != magic {
        return 0;
    }
    usize::from(u16::from_be_bytes(block[..2].try_into().unwrap()))
}

fn bucket_matches(block: &[u8], magic: u32, expected: &[[u8; ENTRY_SIZE]]) -> bool {
    bucket_count(block, magic) == expected.len()
        && block[BUCKET_HEADER..]
            .chunks_exact(ENTRY_SIZE)
            .zip(expected)
            .all(|(actual, wanted)| actual[..20] == wanted[..20] && actual[26..] == wanted[26..])
}

fn fill_bucket(block: &mut [u8], magic: u32, entries: &[[u8; ENTRY_SIZE]]) {
    block.fill(0);
    block[..2].copy_from_slice(&(entries.len() as u16).to_be_bytes());
    block[2..BUCKET_HEADER].copy_from_slice(&magic.to_be_bytes());
    for (dest, entry) in block[BUCKET_HEADER..]
        .chunks_exact_mut(ENTRY_SIZE)
        .zip(entries)
    {
        dest.copy_from_slice(entry);
    }
}

fn compare_entries(left: &[u8; ENTRY_SIZE], right: &[u8; ENTRY_SIZE]) -> core::cmp::Ordering {
    left[..20]
        .cmp(&right[..20])
        .then(left[DISK_TYPE_OFFSET].cmp(&right[DISK_TYPE_OFFSET]))
}

fn encode_entry(
    regions: &[Region],
    score: &[u8; 20],
    clump: &Clump,
) -> io::Result<[u8; ENTRY_SIZE]> {
    let region = regions
        .get(regions.partition_point(|region| region.end <= clump.offset))
        .filter(|region| region.physical <= clump.offset)
        .ok_or_else(|| invalid("Venti index clump is outside its arena"))?;
    let address = region.address + (clump.offset - region.physical);
    let mut entry = [0; ENTRY_SIZE];
    entry[..20].copy_from_slice(score);
    entry[26..34].copy_from_slice(&address.to_be_bytes());
    entry[34..36].copy_from_slice(&clump.size.to_be_bytes());
    entry[DISK_TYPE_OFFSET] = encode_disk_type(clump.kind).map_err(arena_error)?;
    entry[37] = (CLUMP_SIZE + u64::from(clump.stored_size)).div_ceil(512) as u8;
    Ok(entry)
}

fn index_configuration(
    arena: &NativeArena,
    layouts: &[&Layout],
) -> io::Result<(String, Vec<Region>)> {
    let first = &layouts[0];
    let mut config = format!(
        "venti index configuration\n1\n{}\n{}\n{}\n",
        first.index,
        first.block_size,
        layouts.len(),
    );
    for layout in layouts {
        writeln!(
            config,
            "{}\t{}\t{}",
            layout.section, layout.start, layout.stop
        )
        .map_err(io::Error::other)?;
    }
    writeln!(config, "{}", arena.tails.len()).map_err(io::Error::other)?;
    let mut address = ADDRESS_BASE;
    let mut regions = Vec::with_capacity(arena.tails.len());
    for tail in &arena.tails {
        let header =
            read_at::<72>(&arena.file, tail.data_pos - tail.block_size).map_err(arena_error)?;
        let name = core::str::from_utf8(arena_name(&header)).map_err(io::Error::other)?;
        if !valid_name(name) {
            return Err(invalid("invalid Venti arena name"));
        }
        let size = tail.trailer_pos - tail.data_pos;
        let next = address
            .checked_add(size)
            .ok_or_else(|| invalid("Venti arena address overflow"))?;
        writeln!(config, "{name}\t{address}\t{next}").map_err(io::Error::other)?;
        regions.push(Region {
            physical: tail.data_pos,
            address,
            end: tail.trailer_pos,
        });
        address = next;
    }
    if config.len() as u64 >= first.block_base - table_offset(first.block_size) {
        return Err(invalid(
            "Venti index configuration exceeds section capacity",
        ));
    }

    Ok((config, regions))
}

fn index_contents(
    arena: &NativeArena,
    regions: &[Region],
    divisor: u64,
    capacity: usize,
) -> io::Result<Buckets> {
    let mut buckets = Buckets::new();
    for (score, clumps) in &arena.index {
        let bucket = (u64::from(be32(score, 0)) / divisor) as u32;
        let entries = buckets.entry(bucket).or_default();
        for clump in clumps {
            if entries.len() == capacity {
                return Err(invalid(format!("Venti index bucket {bucket} is full")));
            }
            arena
                .read_clump(&Score(*score), clump)
                .map_err(arena_error)?;
            entries.push(encode_entry(regions, score, clump)?);
        }
    }
    for entries in buckets.values_mut() {
        entries.sort_unstable_by(compare_entries);
    }
    Ok(buckets)
}

fn open_arena(path: &Path) -> io::Result<NativeArena> {
    let file = File::open(path)?;
    file.try_lock_shared()?;
    let magic = read_at::<4>(&file, PART_OFFSET).map_err(arena_error)?;
    if u32::from_be_bytes(magic) != PART_MAGIC {
        return Err(invalid("expected a native Venti arena partition"));
    }
    let arena = NativeArena::open(file, MAX_BLOCK, false).map_err(arena_error)?;
    if arena.tails.is_empty() {
        return Err(invalid("Venti arena partition is empty"));
    }
    Ok(arena)
}

fn table_offset(block_size: u64) -> u64 {
    (PART_OFFSET + 512).next_multiple_of(block_size)
}

fn name_field(bytes: &[u8]) -> io::Result<&str> {
    let name = core::str::from_utf8(bytes.split(|&byte| byte == 0).next().unwrap_or_default())
        .map_err(io::Error::other)?;
    if !valid_name(name) {
        return Err(invalid("invalid Venti index name"));
    }
    Ok(name)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() < 64 && name.bytes().all(|byte| byte.is_ascii_graphic())
}

fn invalid(message: impl Into<std::string::String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn arena_error(error: VentiError) -> io::Error {
    io::Error::other(error.to_string())
}
