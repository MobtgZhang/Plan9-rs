use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use plan9_common::sync::Spinlock;

use crate::dev::{self, Error};
use crate::devsd::{SdDev, SdUnit, SD_MAX_UNITS};
use crate::rootfs::{AclEntry, RamNode, RootFsDev};

const BLOCK: usize = 4096;
const DISK_MAGIC: &[u8; 8] = b"P9ROOT1\0";
const SLOT_MAGIC: &[u8; 8] = b"P9SLOT1\0";
const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_NODES: u64 = 16_384;
const HASH_SEED: u64 = 0xcbf29ce484222325;
const NODE_HEADER_BYTES: u64 = 11 * 8;
const ACL_ENTRY_BYTES: u64 = 2 * 8;

use crate::userelf::MACHINE;

type Result<T> = core::result::Result<T, Error>;

struct Header {
    slot: u64,
    generation: u64,
    length: u64,
    hash: u64,
}

struct RootDisk {
    unit: usize,
    checkpoint: Checkpoint,
}

enum Checkpoint {
    Empty,
    Current(Header),
    Unrecoverable,
}

enum Slot {
    Empty,
    Invalid,
    Candidate(Header),
}

impl Slot {
    fn generation(&self) -> Option<u64> {
        match self {
            Self::Candidate(header) => Some(header.generation),
            _ => None,
        }
    }
}

static ROOT: Spinlock<Option<RootDisk>> = Spinlock::new(None);
static RESCUE: AtomicBool = AtomicBool::new(false);

pub(crate) enum Recovery {
    Archive,
    Checkpoint,
    Rescue,
}

pub(crate) fn rescue_active() -> bool {
    RESCUE.load(Ordering::Acquire)
}

fn rescue() -> Recovery {
    RESCUE.store(true, Ordering::Release);
    Recovery::Rescue
}

#[derive(Clone, Copy)]
struct Disk<'a> {
    unit: &'a SdUnit,
    sectors_per_block: u64,
    blocks_per_slot: u64,
}

impl<'a> Disk<'a> {
    fn new(unit: &'a SdUnit) -> Option<Self> {
        if !unit.supports_checkpoint() || unit.block_size == 0 || BLOCK % unit.block_size != 0 {
            return None;
        }
        let sectors_per_block = (BLOCK / unit.block_size) as u64;
        let blocks_per_slot = (unit.sectors / sectors_per_block).saturating_sub(1) / 2;
        (blocks_per_slot >= 2).then_some(Self { unit, sectors_per_block, blocks_per_slot })
    }

    fn read(&self, block: u64, buffer: &mut [u8]) -> Result<()> {
        let count = self.unit.read(block * self.sectors_per_block, buffer)?;
        (count == BLOCK).then_some(()).ok_or(Error::Eio)
    }

    fn write(&self, block: u64, buffer: &[u8]) -> Result<()> {
        let count = self.unit.write(block * self.sectors_per_block, buffer)?;
        (count == BLOCK).then_some(()).ok_or(Error::Eio)
    }

    fn slot_start(&self, slot: u64) -> u64 {
        1 + slot * self.blocks_per_slot
    }

    fn limit(&self) -> u64 {
        (self.blocks_per_slot - 1).saturating_mul(BLOCK as u64).min(MAX_BYTES)
    }

    fn header(&self, slot: u64, buffer: &mut [u8]) -> Result<Slot> {
        self.read(self.slot_start(slot), buffer)?;
        if buffer.iter().all(|byte| *byte == 0) {
            return Ok(Slot::Empty);
        }
        if buffer.get(..8) != Some(SLOT_MAGIC) || buffer[8..10] != MACHINE.to_le_bytes() {
            return Ok(Slot::Invalid);
        }
        let generation = word(&buffer[16..24]);
        let length = word(&buffer[24..32]);
        let hash = word(&buffer[32..40]);
        let header_hash = word(&buffer[40..48]);
        if generation == 0 || !(8..=self.limit()).contains(&length)
            || hash_bytes(HASH_SEED, &buffer[..40]) != header_hash
        {
            return Ok(Slot::Invalid);
        }
        Ok(Slot::Candidate(Header { slot, generation, length, hash }))
    }
}

struct Stream<'a> {
    disk: Disk<'a>,
    first: u64,
    buffer: Vec<u8>,
    offset: u64,
    limit: u64,
    hash: u64,
}

impl Stream<'_> {
    fn read(&mut self, mut output: &mut [u8]) -> Result<()> {
        if output.len() as u64 > self.limit - self.offset {
            return Err(Error::Einval);
        }
        while !output.is_empty() {
            let start = self.offset as usize % BLOCK;
            if start == 0 {
                self.disk.read(self.first + self.offset / BLOCK as u64, &mut self.buffer)?;
            }
            let count = output.len().min(BLOCK - start);
            let bytes = &self.buffer[start..start + count];
            output[..count].copy_from_slice(bytes);
            output = &mut output[count..];
            self.hash = hash_bytes(self.hash, bytes);
            self.offset += count as u64;
        }
        Ok(())
    }

    fn write(&mut self, mut input: &[u8]) -> Result<()> {
        if input.len() as u64 > self.limit - self.offset {
            return Err(Error::Enospace);
        }
        while !input.is_empty() {
            let start = self.offset as usize % BLOCK;
            let count = input.len().min(BLOCK - start);
            let bytes = &input[..count];
            self.buffer[start..start + count].copy_from_slice(bytes);
            self.hash = hash_bytes(self.hash, bytes);
            if start + count == BLOCK {
                self.disk.write(self.first + self.offset / BLOCK as u64, &self.buffer)?;
            }
            self.offset += count as u64;
            input = &input[count..];
        }
        Ok(())
    }

    fn get_word(&mut self) -> Result<u64> {
        let mut bytes = [0; 8];
        self.read(&mut bytes)?;
        Ok(word(&bytes))
    }

    fn put_word(&mut self, value: u64) -> Result<()> {
        self.write(&value.to_le_bytes())
    }

    fn get_bytes(&mut self, len: u64) -> Result<Vec<u8>> {
        if len > self.limit - self.offset {
            return Err(Error::Einval);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len as usize).map_err(|_| Error::Enomem)?;
        out.resize(len as usize, 0);
        self.read(&mut out)?;
        Ok(out)
    }

    fn finish(mut self, slot: u64, generation: u64) -> Result<Header> {
        let remainder = self.offset as usize % BLOCK;
        if remainder != 0 {
            self.buffer[remainder..].fill(0);
            self.disk.write(self.first + self.offset / BLOCK as u64, &self.buffer)?;
        }
        self.disk.unit.flush()?;
        self.buffer.fill(0);
        self.buffer[..8].copy_from_slice(SLOT_MAGIC);
        self.buffer[8..10].copy_from_slice(&MACHINE.to_le_bytes());
        self.buffer[16..24].copy_from_slice(&generation.to_le_bytes());
        self.buffer[24..32].copy_from_slice(&self.offset.to_le_bytes());
        self.buffer[32..40].copy_from_slice(&self.hash.to_le_bytes());
        let header_hash = hash_bytes(HASH_SEED, &self.buffer[..40]);
        self.buffer[40..48].copy_from_slice(&header_hash.to_le_bytes());
        self.disk.write(self.disk.slot_start(slot), &self.buffer)?;
        self.disk.unit.flush()?;
        Ok(Header { slot, generation, length: self.offset, hash: self.hash })
    }
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
    }
    hash
}

fn encode(stream: &mut Stream<'_>, nodes: &[RamNode]) -> Result<()> {
    let linked = nodes.iter().filter(|node| node.id == 0 || node.parent.is_some());
    let count = linked.clone().count() as u64;
    if !(1..=MAX_NODES).contains(&count) {
        return Err(Error::Enospace);
    }
    let length = linked.clone().try_fold(8u64, |length, node| {
        length.checked_add(NODE_HEADER_BYTES)?
            .checked_add(node.name.len() as u64)?
            .checked_add((node.acl.len() as u64).checked_mul(ACL_ENTRY_BYTES)?)?
            .checked_add(node.data.len() as u64)
    });
    if !length.is_some_and(|length| length <= stream.limit) {
        return Err(Error::Enospace);
    }
    stream.put_word(count)?;
    for node in linked {
        for value in [node.id, node.parent.unwrap_or(u64::MAX), u64::from(node.is_dir),
                      node.perm.into(), node.uid.into(), node.gid.into(), node.atime.into(), node.mtime.into(),
                      node.name.len() as u64, node.acl.len() as u64, node.data.len() as u64] {
            stream.put_word(value)?;
        }
        stream.write(node.name.as_bytes())?;
        for entry in &node.acl {
            stream.put_word(entry.uid.into())?;
            stream.put_word(entry.bits.into())?;
        }
        stream.write(&node.data)?;
    }
    Ok(())
}

fn decode(stream: &mut Stream<'_>) -> Result<Vec<RamNode>> {
    let count = stream.get_word()?;
    if !(1..=MAX_NODES).contains(&count) || count > (stream.limit - 8) / NODE_HEADER_BYTES {
        return Err(Error::Einval);
    }
    let mut nodes = Vec::<RamNode>::new();
    nodes.try_reserve_exact(count as usize).map_err(|_| Error::Enomem)?;
    for index in 0..count {
        let id = stream.get_word()?;
        let parent = match stream.get_word()? {
            u64::MAX => None,
            value => Some(value),
        };
        let is_dir = match stream.get_word()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Einval),
        };
        let mut get_u32 = || u32::try_from(stream.get_word()?).map_err(|_| Error::Einval);
        let perm = get_u32()?;
        let uid = get_u32()?;
        let gid = get_u32()?;
        let atime = get_u32()?;
        let mtime = get_u32()?;
        let name_size = stream.get_word()?;
        let acl_count = stream.get_word()?;
        let size = stream.get_word()?;
        let record_size = acl_count.checked_mul(ACL_ENTRY_BYTES)
            .and_then(|bytes| bytes.checked_add(name_size))
            .and_then(|bytes| bytes.checked_add(size));
        if id >= u64::MAX - 1 || !(1..=4096).contains(&name_size)
            || !record_size.is_some_and(|bytes| bytes <= stream.limit - stream.offset)
            || (is_dir && size != 0) || (index != 0 && (id == 0 || parent.is_none()))
        {
            return Err(Error::Einval);
        }
        let name = String::from_utf8(stream.get_bytes(name_size)?).map_err(|_| Error::Einval)?;
        if index == 0 {
            if id != 0 || parent.is_some() || !is_dir || name != "/" {
                return Err(Error::Einval);
            }
        } else if name.contains(['/', '\0']) || name == "." || name == ".." {
            return Err(Error::Einval);
        }
        let mut acl = Vec::new();
        acl.try_reserve_exact(acl_count as usize).map_err(|_| Error::Enomem)?;
        for _ in 0..acl_count {
            let entry_uid = u32::try_from(stream.get_word()?).map_err(|_| Error::Einval)?;
            let bits = u32::try_from(stream.get_word()?).map_err(|_| Error::Einval)?;
            acl.push(AclEntry { uid: entry_uid, bits });
        }
        let data = stream.get_bytes(size)?;
        let is_symlink = !is_dir && perm & 0o170000 == 0o120000;
        nodes.push(RamNode { id, name, parent, is_dir, is_symlink, perm, uid, gid, atime, mtime, acl, data: data.into(), mappings: 0 });
    }
    validate_tree(&nodes)?;
    Ok(nodes)
}

fn validate_tree(nodes: &[RamNode]) -> Result<()> {
    let mut indices = Vec::new();
    indices.try_reserve_exact(nodes.len()).map_err(|_| Error::Enomem)?;
    indices.extend(0..nodes.len());
    indices.sort_unstable_by_key(|&index| nodes[index].id);
    if indices.windows(2).any(|pair| nodes[pair[0]].id == nodes[pair[1]].id) {
        return Err(Error::Einval);
    }
    for (index, node) in nodes.iter().enumerate() {
        if let Some(parent_id) = node.parent {
            let slot = indices.binary_search_by_key(&parent_id, |&entry| nodes[entry].id)
                .map_err(|_| Error::Einval)?;
            let parent = indices[slot];
            if parent >= index || !nodes[parent].is_dir {
                return Err(Error::Einval);
            }
        }
    }
    let path_key = |index: usize| (nodes[index].parent, nodes[index].name.as_str());
    indices.sort_unstable_by_key(|&index| path_key(index));
    if indices.windows(2).any(|pair| path_key(pair[0]) == path_key(pair[1])) {
        return Err(Error::Einval);
    }
    Ok(())
}

pub(crate) fn recover(root: &RootFsDev) -> Recovery {
    let Ok(mut buffer) = checkpoint_buffer() else {
        crate::serial::put_bytes(b"[rootdisk] no checkpoint buffer available; rootsync disabled\n");
        return rescue();
    };
    let mut selected = None;
    for disk in (0..SD_MAX_UNITS)
        .filter_map(|index| SdDev::get_global().get_unit(index))
        .filter_map(Disk::new)
    {
        if disk.read(0, &mut buffer).is_err() {
            crate::serial::put_bytes(b"[rootdisk] root marker read failed; rootsync disabled\n");
            return rescue();
        }
        if buffer.get(..8) == Some(DISK_MAGIC) {
            if selected.is_some() {
                crate::serial::put_bytes(b"[rootdisk] multiple marked disks; rootsync disabled\n");
                return rescue();
            }
            selected = Some(disk);
        }
    }
    let Some(disk) = selected else { return Recovery::Archive };
    let unit = disk.unit;
    let Ok((checkpoint, nodes)) = read_checkpoint(&disk, buffer) else {
        crate::serial::put_bytes(b"[rootdisk] checkpoint read unavailable; rootsync disabled\n");
        return rescue();
    };
    if let Some(nodes) = nodes {
        let next = nodes.iter().map(|node| node.id).max().unwrap_or(0) + 1;
        *root.next_id.lock() = next;
        *root.nodes.lock() = nodes;
    }
    let outcome = match checkpoint {
        Checkpoint::Empty => {
            crate::serial::put_bytes(b"[rootdisk] using boot archive\n");
            Recovery::Archive
        }
        Checkpoint::Current(_) => {
            crate::serial::put_bytes(b"[rootdisk] recovered checkpoint\n");
            Recovery::Checkpoint
        }
        Checkpoint::Unrecoverable => {
            crate::serial::put_bytes(b"[rootdisk] no valid checkpoint; rootsync disabled\n");
            return rescue();
        }
    };
    *ROOT.lock() = Some(RootDisk { unit: unit.unit, checkpoint });
    outcome
}

fn read_checkpoint(disk: &Disk<'_>, mut buffer: Vec<u8>) -> Result<(Checkpoint, Option<Vec<RamNode>>)> {
    let mut slots = [disk.header(0, &mut buffer)?, disk.header(1, &mut buffer)?];
    let mut blank = matches!(slots, [Slot::Empty, Slot::Empty]);
    if blank {
        for slot in 0..2 {
            disk.read(disk.slot_start(slot) + 1, &mut buffer)?;
            blank &= buffer.iter().all(|byte| *byte == 0);
        }
    }
    slots.sort_unstable_by_key(|slot| core::cmp::Reverse(slot.generation()));
    for slot in slots {
        let Slot::Candidate(header) = slot else { continue };
        let mut stream = Stream { first: disk.slot_start(header.slot) + 1, disk: *disk,
            offset: 0, limit: header.length, hash: HASH_SEED, buffer };
        match decode(&mut stream) {
            Ok(nodes) if stream.offset == header.length && stream.hash == header.hash => {
                return Ok((Checkpoint::Current(header), Some(nodes)));
            }
            Ok(_) | Err(Error::Einval) => {}
            // A valid newer generation may still exist. Recovery cannot
            // safely enable writes based on an older generation in this case.
            Err(error) => return Err(error),
        }
        buffer = stream.buffer;
    }
    Ok((if blank { Checkpoint::Empty } else { Checkpoint::Unrecoverable }, None))
}

pub(crate) fn sync(unit: &SdUnit) -> Result<()> {
    if rescue_active() {
        return Err(Error::Erofs);
    }
    let mut state = ROOT.try_lock().ok_or(Error::Eagain)?;
    let root_disk = state.as_mut().filter(|disk| disk.unit == unit.unit).ok_or(Error::Enotsup)?;
    let (slot, generation) = match &root_disk.checkpoint {
        Checkpoint::Current(header) => (1 - header.slot, header.generation.checked_add(1).ok_or(Error::Enospace)?),
        Checkpoint::Empty => (0, 1),
        Checkpoint::Unrecoverable => return Err(Error::Eio),
    };
    let disk = Disk::new(unit).ok_or(Error::Eio)?;
    let mut buffer = checkpoint_buffer()?;
    disk.read(0, &mut buffer)?;
    if buffer.get(..8) != Some(DISK_MAGIC) {
        return Err(Error::Eio);
    }
    let root = dev::devs().find_by_char('/').and_then(|index| dev::devs().get(index))
        .and_then(|device| device.as_any().downcast_ref::<RootFsDev>()).ok_or(Error::Enoent)?;
    crate::filemapping::sync_all(true)?;
    let checkpoint = write_checkpoint(disk, buffer, slot, generation, &root.nodes.lock())?;
    root_disk.checkpoint = Checkpoint::Current(checkpoint);
    Ok(())
}

pub(crate) fn sync_for_power() -> Result<()> {
    let unit = ROOT.try_lock().ok_or(Error::Eagain)?.as_ref().map(|disk| disk.unit);
    if let Some(unit) = unit {
        sync(SdDev::get_global().get_unit(unit).ok_or(Error::Eio)?)?;
    }
    Ok(())
}

fn checkpoint_buffer() -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(BLOCK).map_err(|_| Error::Enomem)?;
    buffer.resize(BLOCK, 0);
    Ok(buffer)
}

fn write_checkpoint(disk: Disk<'_>, buffer: Vec<u8>, slot: u64, generation: u64, nodes: &[RamNode]) -> Result<Header> {
    let mut stream = Stream { first: disk.slot_start(slot) + 1, limit: disk.limit(), disk, buffer,
        offset: 0, hash: HASH_SEED };
    encode(&mut stream, nodes)?;
    stream.finish(slot, generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{sync::Arc, vec};
    use crate::devsd::{SdError, SdResult, StorageBackend};

    const BLOCKS: usize = 9;
    const SECTOR: usize = 512;

    struct TestDisk {
        durable: Vec<u8>,
        cache: Vec<u8>,
        writes_left: Option<usize>,
        unreadable_lba: Option<u64>,
    }

    impl TestDisk {
        fn operation(&mut self) -> SdResult<()> {
            if let Some(left) = &mut self.writes_left {
                *left = left.checked_sub(1).ok_or(SdError::IoError)?;
            }
            Ok(())
        }

        fn power_loss(&mut self) {
            self.cache.copy_from_slice(&self.durable);
            self.writes_left = None;
        }
    }

    impl StorageBackend for Spinlock<TestDisk> {
        fn read_sectors(&self, lba: u64, count: usize, buf: &mut [u8]) -> SdResult<usize> {
            let disk = self.lock();
            if disk.unreadable_lba == Some(lba) {
                return Err(SdError::IoError);
            }
            let start = lba as usize * SECTOR;
            let bytes = count * SECTOR;
            buf[..bytes].copy_from_slice(&disk.cache[start..start + bytes]);
            Ok(bytes)
        }

        fn write_sectors(&self, lba: u64, count: usize, buf: &[u8]) -> SdResult<usize> {
            let mut disk = self.lock();
            disk.operation()?;
            let start = lba as usize * SECTOR;
            let bytes = count * SECTOR;
            disk.cache[start..start + bytes].copy_from_slice(&buf[..bytes]);
            Ok(bytes)
        }

        fn flush(&self) -> SdResult<()> {
            let mut guard = self.lock();
            let disk = &mut *guard;
            disk.operation()?;
            disk.durable.copy_from_slice(&disk.cache);
            Ok(())
        }

        fn supports_checkpoint(&self) -> bool { true }
        fn capacity(&self) -> u64 { (BLOCKS * BLOCK / SECTOR) as u64 }
        fn block_size(&self) -> usize { SECTOR }
        fn is_online(&self) -> bool { true }
        fn model(&self) -> [u8; 40] { [0; 40] }
        fn serial(&self) -> [u8; 20] { [0; 20] }
    }

    fn assert_generation(disk: &Disk<'_>, expected: u64, data: u8) {
        let (checkpoint, nodes) = read_checkpoint(disk, vec![0; BLOCK]).unwrap();
        let Checkpoint::Current(header) = checkpoint else { panic!("missing valid checkpoint") };
        assert_eq!(header.generation, expected);
        let nodes = nodes.unwrap();
        assert_eq!(nodes[1].data.len(), BLOCK);
        assert!(nodes[1].data.iter().all(|byte| *byte == data));
    }

    #[test_case]
    fn checkpoint_tree_requires_unique_paths_and_earlier_directory_parents() {
        let root = RootFsDev::new();
        let mut nodes = root.nodes.lock();
        nodes.truncate(1);
        let mut directory = nodes[0].clone();
        directory.id = 10;
        directory.parent = Some(0);
        directory.name = "data".into();
        let mut file = directory.clone();
        file.id = 2;
        file.parent = Some(10);
        file.is_dir = false;
        nodes.extend([directory, file]);
        assert!(validate_tree(&nodes).is_ok());
        nodes.swap(1, 2);
        assert!(matches!(validate_tree(&nodes), Err(Error::Einval)));
        nodes.swap(1, 2);
        nodes[2].id = 10;
        assert!(matches!(validate_tree(&nodes), Err(Error::Einval)));
        nodes[2].id = 2;
        nodes[1].is_dir = false;
        assert!(matches!(validate_tree(&nodes), Err(Error::Einval)));
        nodes[1].is_dir = true;
        nodes[2].parent = Some(0);
        assert!(matches!(validate_tree(&nodes), Err(Error::Einval)));
    }

    #[test_case]
    fn checkpoint_io_failure_preserves_last_commit() {
        let backend = Arc::new(Spinlock::new(TestDisk {
            durable: vec![0; BLOCKS * BLOCK],
            cache: vec![0; BLOCKS * BLOCK],
            writes_left: None,
            unreadable_lba: None,
        }));
        let mut unit = SdUnit::new(0);
        unit.set_backend(backend.clone());
        let disk = Disk::new(&unit).unwrap();
        let root = RootFsDev::new();
        let mut nodes = root.nodes.lock();
        nodes.truncate(1);
        let mut file = nodes[0].clone();
        file.id = 1;
        file.parent = Some(0);
        file.name = "file".into();
        file.is_dir = false;
        file.perm = 0o600;
        file.data = vec![1; BLOCK].into();
        nodes.push(file);
        assert!(write_checkpoint(disk, vec![0; BLOCK], 0, 1, &nodes).is_ok());
        nodes[1].data.to_mut().fill(2);
        assert!(write_checkpoint(disk, vec![0; BLOCK], 1, 2, &nodes).is_ok());
        assert_generation(&disk, 2, 2);

        // A transient read error must preserve the newer generation, even
        // while a valid older slot can be decoded from the same disk.
        for block in [disk.slot_start(1), disk.slot_start(1) + 1] {
            backend.lock().unreadable_lba = Some(block * disk.sectors_per_block);
            assert!(matches!(read_checkpoint(&disk, vec![0; BLOCK]), Err(Error::Eio)));
        }
        backend.lock().unreadable_lba = None;
        assert_generation(&disk, 2, 2);

        nodes[1].data.to_mut().fill(3);
        // Interrupt each payload write, its flush, the header write, and the final flush.
        for completed_operations in 0..5 {
            backend.lock().writes_left = Some(completed_operations);
            assert!(matches!(write_checkpoint(disk, vec![0; BLOCK], 0, 3, &nodes), Err(Error::Eio)));
            backend.lock().power_loss();
            assert_generation(&disk, 2, 2);
        }
        backend.lock().writes_left = Some(5);
        assert!(write_checkpoint(disk, vec![0; BLOCK], 0, 3, &nodes).is_ok());
        assert_eq!(backend.lock().writes_left, Some(0));
        backend.lock().power_loss();
        assert_generation(&disk, 3, 3);

        nodes[1].data.to_mut().resize(disk.limit() as usize, 4);
        backend.lock().writes_left = Some(0);
        assert!(matches!(write_checkpoint(disk, vec![0; BLOCK], 1, 4, &nodes), Err(Error::Enospace)));
        assert_generation(&disk, 3, 3);
    }
}
