use super::{
    be16, meta_records, DirectoryRecord, Entry, ACTIVE, DIRECTORY, DIR_BLOCK, DIR_MAGIC, DIR_MODE,
    EMPTY_SCORE, ENTRY_SIZE, HEADER_MAGIC, HEADER_OFFSET, LABEL_SIZE, LOCAL, META_MAGIC,
    SUPER_MAGIC,
};
use alloc::vec;
use alloc::vec::Vec;
use plan9_libventi::{blocktype, Score, VentiConn};
use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

const BLOCK_SIZE: usize = 8192;
const ROOT_ENTRIES: u32 = 1;
const ROOT_STAT: u32 = 2;
const ROOT_METADATA: u32 = 3;
const ROOT_CHILDREN: u32 = 4;
const ROOT_TAG: u32 = 1;
const ENTRIES_TAG: u32 = 32;
const STAT_TAG: u32 = 33;
const METADATA_TAG: u32 = 34;
const CHILDREN_TAG: u32 = 35;

/// Create a new native Fossil image with empty active, archive and snapshot directories.
pub fn format_image(path: &Path, length: u64) -> io::Result<()> {
    let directory_names = [b"active".as_slice(), b"archive", b"snapshot"];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(u64::from(u32::MAX)) as u32;
    let children: Vec<_> = directory_names
        .iter()
        .enumerate()
        .map(|(index, name)| record(name, 2 * index as u32, 2 + index as u64, now))
        .collect();
    let root_metadata = metadata(&children);
    let root_stat = metadata(&[record(b"root", 0, 1, now)]);

    let child_sources = 2 * directory_names.len();
    let mut directory = Vec::with_capacity(child_sources * ENTRY_SIZE);
    for index in 0..child_sources {
        directory.extend_from_slice(&entry(BLOCK_SIZE, index % 2 == 0, 0, None));
    }

    let sources = [
        entry(
            BLOCK_SIZE,
            true,
            (child_sources * ENTRY_SIZE) as u32,
            Some((ROOT_CHILDREN, CHILDREN_TAG)),
        ),
        entry(
            BLOCK_SIZE,
            false,
            BLOCK_SIZE as u32,
            Some((ROOT_METADATA, METADATA_TAG)),
        ),
        entry(
            BLOCK_SIZE,
            false,
            BLOCK_SIZE as u32,
            Some((ROOT_STAT, STAT_TAG)),
        ),
    ];
    write_image(
        path,
        length,
        BLOCK_SIZE,
        2 + directory_names.len() as u64,
        &sources.concat(),
        &[
            (0, STAT_TAG, &root_stat),
            (0, METADATA_TAG, &root_metadata),
            (DIR_BLOCK, CHILDREN_TAG, &directory),
        ],
    )
}

/// Restore a native Fossil/VAC root into a new image backed by a Venti server.
pub fn restore_image(
    path: &Path,
    length: u64,
    venti: &mut VentiConn,
    score: &Score,
) -> io::Result<()> {
    let root = venti.read(score, blocktype::ROOT).map_err(venti_error)?;
    if root.len() != 300 || !root[130..258].starts_with(b"vac\0") || be16(&root, 0) & 0x7fff != 2 {
        return Err(invalid_archive());
    }
    let block_size = usize::from(be16(&root, 278));
    let block_size = if be16(&root, 0) & 0x8000 != 0 {
        (block_size >> 5) << (block_size & 31)
    } else {
        block_size
    };
    if !(512..=u16::MAX as usize).contains(&block_size) || block_size % 512 != 0 {
        return Err(invalid_archive());
    }
    let directory_score = Score(root[258..278].try_into().unwrap());
    let mut entries = venti
        .read(&directory_score, blocktype::DIR)
        .map_err(venti_error)?;
    if (ENTRY_SIZE..=2 * ENTRY_SIZE).contains(&entries.len()) && entries.len() % ENTRY_SIZE == 0 {
        let wrapper = archive_entry(&entries[..ENTRY_SIZE], block_size)?;
        if !wrapper.directory || wrapper.depth != 0 || wrapper.size != (3 * ENTRY_SIZE) as u64 {
            return Err(invalid_archive());
        }
        entries = venti
            .read(&wrapper.score, blocktype::DIR)
            .map_err(venti_error)?;
    }
    if !(2 * ENTRY_SIZE + 1..=3 * ENTRY_SIZE).contains(&entries.len()) {
        return Err(invalid_archive());
    }
    entries.resize(3 * ENTRY_SIZE, 0);
    let [data, metadata, stat] = entries.as_chunks::<ENTRY_SIZE>().0 else {
        return Err(invalid_archive());
    };
    let data = archive_entry(data, block_size)?;
    let metadata = archive_entry(metadata, block_size)?;
    let stat = archive_entry(stat, block_size)?;
    if !data.directory
        || metadata.directory
        || stat.directory
        || stat.depth != 0
        || stat.size != stat.data_size as u64
    {
        return Err(invalid_archive());
    }
    let mut stat_block = venti
        .read(&stat.score, blocktype::DATA)
        .map_err(venti_error)?;
    if stat_block.len() > stat.data_size {
        return Err(invalid_archive());
    }
    stat_block.resize(stat.data_size, 0);
    let records = meta_records(&stat_block).map_err(|_| invalid_archive())?;
    let [record] = records.as_slice() else {
        return Err(invalid_archive());
    };
    let directory = DirectoryRecord::parse(record).map_err(|_| invalid_archive())?;
    let qid = directory
        .qid_max
        .map(|(value, _)| value)
        .filter(|value| *value > directory.qid && *value < u64::MAX)
        .ok_or_else(invalid_archive)?;
    if directory.mode & DIR_MODE == 0
        || (directory.data_index, directory.meta_index) != (0, 1)
        || directory.data_generation != data.generation
        || directory.meta_generation != metadata.generation
    {
        return Err(invalid_archive());
    }
    write_image(path, length, block_size, qid, &entries, &[])
}

fn archive_entry(bytes: &[u8], block_size: usize) -> io::Result<Entry> {
    if bytes[8] & LOCAL != 0 {
        return Err(invalid_archive());
    }
    let entry = Entry::parse(bytes, block_size, 1).map_err(|_| invalid_archive())?;
    if entry.pointer_size < 256 || entry.data_size < 256 || entry.score.0[..16] == [0; 16] {
        return Err(invalid_archive());
    }
    Ok(entry)
}

fn invalid_archive() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Fossil Venti archive root",
    )
}

fn venti_error(error: plan9_libventi::VentiError) -> io::Error {
    io::Error::other(alloc::format!("Venti: {error}"))
}

fn write_image(
    path: &Path,
    length: u64,
    block_size: usize,
    qid: u64,
    root: &[u8],
    additional: &[(u8, u32, &[u8])],
) -> io::Result<()> {
    let blocks = length / block_size as u64;
    if length < HEADER_OFFSET * 10 || length % block_size as u64 != 0 || blocks >= 1 << 31 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            alloc::format!("invalid Fossil image size for {block_size}-byte blocks"),
        ));
    }
    let labels_per_block = (block_size / LABEL_SIZE) as u32;
    let superblock = (HEADER_OFFSET / block_size as u64) as u32 + 2;
    let label_start = superblock + 1;
    let block_count = (u64::from(labels_per_block) * (blocks - u64::from(label_start))
        / u64::from(labels_per_block + 1)) as u32;
    let data_start = label_start + block_count.div_ceil(labels_per_block);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_len(length)?;
    let offset = |block| u64::from(block) * block_size as u64;
    let mut block = vec![0; block_size];

    let active = entry(
        block_size,
        true,
        (3 * ENTRY_SIZE) as u32,
        Some((ROOT_ENTRIES, ENTRIES_TAG)),
    );
    let root_blocks = [
        (DIR_BLOCK, ROOT_TAG, active.as_slice()),
        (DIR_BLOCK, ENTRIES_TAG, root),
    ];
    for (address, &(kind, tag, contents)) in root_blocks.iter().chain(additional).enumerate() {
        file.write_all_at(contents, offset(data_start + address as u32))?;
        let start = address * LABEL_SIZE;
        block[start] = 1;
        block[start + 1] = kind;
        put32(&mut block, start + 2, 1);
        put32(&mut block, start + 6, u32::MAX);
        put32(&mut block, start + 10, tag);
    }
    file.write_all_at(&block, offset(label_start))?;

    block.fill(0);
    put32(&mut block, 0, SUPER_MAGIC);
    put16(&mut block, 4, 1);
    put32(&mut block, 6, 1);
    put32(&mut block, 10, 1);
    block[14..22].copy_from_slice(&qid.to_be_bytes());
    put32(&mut block, 26, u32::MAX);
    put32(&mut block, 30, u32::MAX);
    block[34..54].copy_from_slice(&EMPTY_SCORE.0);
    block[54..57].copy_from_slice(b"vfs");
    file.write_all_at(&block, offset(superblock))?;
    file.sync_all()?;

    block.fill(0);
    put32(&mut block, 0, HEADER_MAGIC);
    put16(&mut block, 4, 1);
    put16(&mut block, 6, block_size as u16);
    put32(&mut block, 8, superblock);
    put32(&mut block, 12, label_start);
    put32(&mut block, 16, data_start);
    put32(&mut block, 20, data_start + block_count);
    file.write_all_at(&block[..512], HEADER_OFFSET)?;
    file.sync_all()
}

fn entry(
    block_size: usize,
    directory: bool,
    size: u32,
    local: Option<(u32, u32)>,
) -> [u8; ENTRY_SIZE] {
    let mut bytes = [0; ENTRY_SIZE];
    put16(&mut bytes, 4, (block_size / ENTRY_SIZE * ENTRY_SIZE) as u16);
    put16(&mut bytes, 6, block_size as u16);
    bytes[8] = ACTIVE | if directory { DIRECTORY } else { 0 };
    put32(&mut bytes, 16, size);
    if let Some((address, tag)) = local {
        bytes[8] |= LOCAL;
        put32(&mut bytes, 32, tag);
        put32(&mut bytes, 36, address);
    } else {
        bytes[20..].copy_from_slice(&EMPTY_SCORE.0);
    }
    bytes
}

fn record(name: &[u8], source: u32, qid: u64, now: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&DIR_MAGIC.to_be_bytes());
    bytes.extend_from_slice(&9u16.to_be_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_be_bytes());
    bytes.extend_from_slice(name);
    for field in [source, 0, source + 1, 0] {
        bytes.extend_from_slice(&field.to_be_bytes());
    }
    bytes.extend_from_slice(&qid.to_be_bytes());
    for _ in 0..3 {
        bytes.extend_from_slice(b"\0\x03adm");
    }
    let permissions = if name == b"active" { 0o755 } else { 0o555 };
    for field in [now, 0, now, now, DIR_MODE | permissions] {
        bytes.extend_from_slice(&field.to_be_bytes());
    }
    bytes
}

fn metadata(records: &[Vec<u8>]) -> [u8; BLOCK_SIZE] {
    let mut block = [0; BLOCK_SIZE];
    let capacity = BLOCK_SIZE / 100;
    let mut start = 12 + 4 * capacity;
    for (index, record) in records.iter().enumerate() {
        put16(&mut block, 12 + index * 4, start as u16);
        put16(&mut block, 14 + index * 4, record.len() as u16);
        let end = start + record.len();
        block[start..end].copy_from_slice(record);
        start = end;
    }
    put32(&mut block, 0, META_MAGIC);
    put16(&mut block, 4, start as u16);
    put16(&mut block, 8, capacity as u16);
    put16(&mut block, 10, records.len() as u16);
    block
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}
