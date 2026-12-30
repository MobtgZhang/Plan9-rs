//! FAT32 directory and file operations for whole-volume images.

mod volume;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use super::common::error::Error;
use super::common::sync::Mutex;
use super::fat::{
    fat_time_to_unix, lfn_checksum, try_decode_lfn_sequence, unix_to_fat_time, FatBootSector,
    FatCodePage, FatDevice, FatDirEntry, FatFileSystem, FatLfnEntry, FatType,
};
use super::generic::{Filesystem, FsNode, Result};
use volume::{buffer, Edits, Volume, EOC};

const ROOT: u64 = 1;
const SLOT_SIZE: usize = 32;
const MAX_LFN_SLOTS: usize = 20;
const MAX_NODE_ID: u64 = (1 << 47) - 1;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Slot {
    sector: u32,
    offset: usize,
}

struct Entry {
    slot: Slot,
    preceding: Vec<Slot>,
    raw: FatDirEntry,
    name: String,
    parent: u64,
}

impl Entry {
    fn try_clone(&self) -> Result<Self> {
        let mut preceding = Vec::new();
        preceding.try_reserve_exact(self.preceding.len()).map_err(|_| Error::Enomem)?;
        preceding.extend_from_slice(&self.preceding);
        Ok(Self {
            slot: self.slot,
            preceding,
            raw: self.raw,
            name: copy_name(&self.name)?,
            parent: self.parent,
        })
    }

    fn info(&self, id: u64) -> Result<FsNode> {
        let is_dir = self.raw.is_directory();
        Ok(FsNode {
            id,
            name: copy_name(&self.name)?.into_bytes(),
            size: if is_dir {
                0
            } else {
                u64::from(self.raw.file_size)
            },
            mode: if self.raw.is_readonly() { 0o555 } else { 0o755 },
            is_dir,
        })
    }

    fn matches(&self, name: &str, code_page: FatCodePage) -> Result<bool> {
        Ok(same_name(&self.name, name) || same_name(&short_name(&self.raw, code_page)?, name))
    }
}

struct Directory {
    chain: Vec<u32>,
    entries: Vec<Entry>,
    tail: usize,
    deleted: Vec<usize>,
}

struct DirectoryIndex {
    names: Vec<(String, usize)>,
    children: Vec<u64>,
}

// Sorted keys let lookup use binary search and let mutations reserve space
// before a disk transaction can change the volume.
struct NodeIndex<K, V>(Vec<(K, V)>);

impl<K: Ord, V> NodeIndex<K, V> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn position(&self, key: &K) -> core::result::Result<usize, usize> {
        self.0.binary_search_by(|(existing, _)| existing.cmp(key))
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.position(key).ok().map(|index| &self.0[index].1)
    }

    fn reserve_key(&mut self, key: &K) -> Result<()> {
        if self.position(key).is_err() {
            self.reserve(1)?;
        }
        Ok(())
    }

    fn reserve(&mut self, additional: usize) -> Result<()> {
        self.0.try_reserve(additional).map_err(|_| Error::Enomem)
    }

    fn insert(&mut self, key: K, value: V) {
        match self.position(&key) {
            Ok(index) => self.0[index].1 = value,
            Err(index) => {
                debug_assert!(self.0.len() < self.0.capacity());
                self.0.insert(index, (key, value));
            }
        }
    }

    fn remove(&mut self, key: &K) {
        if let Ok(index) = self.position(key) {
            self.0.remove(index);
        }
    }
}

struct State {
    ids: NodeIndex<Slot, u64>,
    entries: NodeIndex<u64, Entry>,
    directories: NodeIndex<u64, DirectoryIndex>,
    mappings: Vec<MappedNode>,
    indexed: bool,
    next_id: u64,
    free_hint: u32,
    failed: bool,
}

struct MappedNode {
    id: u64,
    references: usize,
    unlinked: bool,
}

impl State {
    fn entry(&self, id: u64) -> Result<&Entry> {
        self.entries.get(&id).ok_or(Error::Enoent)
    }

    fn mapping_index(&self, id: u64) -> core::result::Result<usize, usize> {
        self.mappings.binary_search_by_key(&id, |node| node.id)
    }

    fn is_unlinked(&self, id: u64) -> bool {
        self.mapping_index(id).is_ok_and(|index| self.mappings[index].unlinked)
    }

    fn next_id(&self) -> Result<u64> {
        if self.next_id > MAX_NODE_ID {
            Err(Error::Enospc)
        } else {
            Ok(self.next_id)
        }
    }

    fn reserve_entry(&mut self, slot: Slot) -> Result<u64> {
        let id = match self.ids.get(&slot) {
            Some(&known) => known,
            None => self.next_id()?,
        };
        self.ids.reserve_key(&slot)?;
        self.entries.reserve_key(&id)?;
        Ok(id)
    }

    fn publish_entry(&mut self, id: u64, entry: Entry) {
        if id == self.next_id {
            self.next_id += 1;
        }
        self.ids.insert(entry.slot, id);
        self.entries.insert(id, entry);
    }

    fn register(&mut self, entry: Entry) -> Result<u64> {
        let id = self.reserve_entry(entry.slot)?;
        self.publish_entry(id, entry);
        Ok(id)
    }

    fn commit(&mut self, mut edits: Edits<'_>) -> Result<()> {
        edits.prepare()?;
        match edits.commit() {
            Ok(hint) => {
                self.free_hint = hint;
                Ok(())
            }
            Err((error, rollback_failed)) => {
                self.failed = rollback_failed;
                Err(error)
            }
        }
    }
}

pub struct FatImage {
    volume: Volume,
    code_page: FatCodePage,
    state: Mutex<State>,
}

pub type FatImageArc = Arc<FatImage>;

impl FatImage {
    pub fn new(device: Box<dyn FatDevice>) -> Result<Self> {
        Self::with_code_page(device, FatCodePage::default())
    }

    pub fn with_code_page(device: Box<dyn FatDevice>, code_page: FatCodePage) -> Result<Self> {
        let volume = Volume::new(device)?;
        Ok(Self {
            volume,
            code_page,
            state: Mutex::new(State {
                ids: NodeIndex(Vec::new()),
                entries: NodeIndex(Vec::new()),
                directories: NodeIndex(Vec::new()),
                mappings: Vec::new(),
                next_id: ROOT + 1,
                free_hint: 2,
                failed: false,
                indexed: false,
            }),
        })
    }

    pub fn code_page(&self) -> FatCodePage {
        self.code_page
    }

    pub fn fat_type(&self) -> FatType {
        FatType::Fat32
    }

    pub fn retain_mapping(&self, id: u64) -> Result<()> {
        let mut state = self.state.lock();
        if state.entry(id)?.raw.is_directory() {
            return Err(Error::Eisdir);
        }
        match state.mapping_index(id) {
            Ok(index) => {
                let node = &mut state.mappings[index];
                node.references = node.references.checked_add(1).ok_or(Error::Enomem)?;
            }
            Err(index) => {
                state.mappings.try_reserve(1).map_err(|_| Error::Enomem)?;
                state.mappings.insert(index, MappedNode { id, references: 1, unlinked: false });
            }
        }
        Ok(())
    }

    pub fn release_mapping(&self, id: u64) -> Result<()> {
        let mut state = self.state.lock();
        let index = state.mapping_index(id).map_err(|_| Error::Enoent)?;
        let node = &mut state.mappings[index];
        if node.references > 1 {
            node.references -= 1;
            return Ok(());
        }
        if node.unlinked {
            let mut edits = self.mutation(&state)?;
            let chain = edits.chain(state.entry(id)?.raw.first_cluster())?;
            edits.free(&chain)?;
            state.commit(edits)?;
            state.entries.remove(&id);
        }
        state.mappings.remove(index);
        Ok(())
    }

    pub fn check_writable(&self) -> Result<()> {
        let mut state = self.state.lock();
        if state.failed {
            return Err(Error::Eio);
        }
        self.volume.check_writable()?;
        state.indexed = true;
        Ok(())
    }

    fn edits<'a>(&'a self, state: &State) -> Result<Edits<'a>> {
        if state.failed {
            return Err(Error::Eio);
        }
        Ok(self.volume.edits(state.free_hint))
    }

    fn mutation<'a>(&'a self, state: &State) -> Result<Edits<'a>> {
        if !state.indexed {
            return Err(Error::Erofs);
        }
        self.edits(state)
    }

    fn dir_cluster(&self, state: &State, dir: u64) -> Result<u32> {
        if dir == ROOT {
            return Ok(self.volume.boot.root_cluster);
        }
        let entry = state.entry(dir)?;
        if !entry.raw.is_directory() {
            return Err(Error::Enotdir);
        }
        Ok(entry.raw.first_cluster())
    }

    fn read_directory(&self, state: &State, edits: &Edits<'_>, dir: u64) -> Result<Directory> {
        let cluster = self.dir_cluster(state, dir)?;
        self.volume.cluster_sector(cluster)?;
        let chain = edits.chain(cluster)?;
        let mut bytes = buffer(self.volume.boot.bytes_per_sector())?;
        let mut directory = Directory {
            chain,
            entries: Vec::new(),
            tail: 0,
            deleted: Vec::new(),
        };
        let mut pending = Vec::new();
        let sectors_per_cluster = u32::from(self.volume.boot.sectors_per_cluster);
        'directory: for &cluster in &directory.chain {
            let start = self.volume.cluster_sector(cluster)?;
            for sector in start..start + sectors_per_cluster {
                edits.read(sector, &mut bytes)?;
                for (index, bytes) in bytes.chunks_exact(SLOT_SIZE).enumerate() {
                    let bytes: &[u8; SLOT_SIZE] = bytes.try_into().unwrap();
                    if bytes[0] == 0 {
                        break 'directory;
                    }
                    let slot = Slot {
                        sector,
                        offset: index * SLOT_SIZE,
                    };
                    let ordinal = directory.tail;
                    directory.tail += 1;
                    if bytes[0] == 0xe5 {
                        directory
                            .deleted
                            .try_reserve(1)
                            .map_err(|_| Error::Enomem)?;
                        directory.deleted.push(ordinal);
                        pending.clear();
                        continue;
                    }
                    let raw = FatDirEntry::from_bytes(bytes);
                    if raw.is_long_filename() {
                        let part = FatLfnEntry::from_bytes(bytes);
                        if part.is_last() || pending.len() == MAX_LFN_SLOTS {
                            pending.clear();
                        }
                        pending.try_reserve(1).map_err(|_| Error::Enomem)?;
                        pending.push((slot, part));
                        continue;
                    }
                    if !raw.is_volume_label() && !raw.is_dot() {
                        let mut preceding = Vec::new();
                        let name = if let Some(name) = long_name(&pending, &raw)? {
                            preceding.try_reserve_exact(pending.len()).map_err(|_| Error::Enomem)?;
                            preceding.extend(pending.iter().map(|(slot, _)| *slot));
                            name
                        } else {
                            short_name(&raw, self.code_page)?
                        };
                        directory
                            .entries
                            .try_reserve(1)
                            .map_err(|_| Error::Enomem)?;
                        directory.entries.push(Entry {
                            slot,
                            preceding,
                            raw,
                            name,
                            parent: dir,
                        });
                    }
                    pending.clear();
                }
            }
        }
        Ok(directory)
    }

    fn build_index(&self, state: &mut State, dir: u64) -> Result<DirectoryIndex> {
        let entries = self
            .read_directory(state, &self.edits(state)?, dir)?
            .entries;
        let mut index = DirectoryIndex {
            names: Vec::new(),
            children: Vec::new(),
        };
        index
            .children
            .try_reserve_exact(entries.len())
            .map_err(|_| Error::Enomem)?;
        let name_count = entries.len().checked_mul(2).ok_or(Error::Enomem)?;
        index.names.try_reserve_exact(name_count).map_err(|_| Error::Enomem)?;
        for (position, entry) in entries.iter().enumerate() {
            index.names.push((folded_name(&entry.name)?, position));
            index.names.push((folded_name(&short_name(&entry.raw, self.code_page)?)?, position));
        }
        // Keep the first directory slot when malformed volumes contain duplicates.
        index.names.sort_unstable();
        index.names.dedup_by(|next, first| next.0 == first.0);

        let new_ids = entries.iter().filter(|entry| state.ids.get(&entry.slot).is_none()).count();
        if new_ids as u64 > (MAX_NODE_ID + 1).saturating_sub(state.next_id) {
            return Err(Error::Enospc);
        }
        state.ids.reserve(new_ids)?;
        state.entries.reserve(new_ids)?;
        for entry in entries {
            let id = state.ids.get(&entry.slot).copied().unwrap_or(state.next_id);
            state.publish_entry(id, entry);
            index.children.push(id);
        }
        Ok(index)
    }

    fn ensure_index(&self, state: &mut State, dir: u64) -> Result<()> {
        if state.failed {
            return Err(Error::Eio);
        }
        if state.directories.get(&dir).is_none() {
            state.directories.reserve_key(&dir)?;
            let index = self.build_index(state, dir)?;
            state.directories.insert(dir, index);
        }
        Ok(())
    }

    fn check_parent(state: &State, parent: u64) -> Result<()> {
        if parent != ROOT && state.entry(parent)?.raw.is_readonly() {
            return Err(Error::Eperm);
        }
        Ok(())
    }

    pub fn create(
        &self,
        parent: u64,
        name: &str,
        is_dir: bool,
        mode: u32,
        now: u64,
    ) -> Result<u64> {
        validate_name(name)?;
        let mut state = self.state.lock();
        Self::check_parent(&state, parent)?;
        let mut edits = self.mutation(&state)?;
        let (time, date) = unix_to_fat_time(now);
        let mut entry = FatDirEntry {
            attr: if is_dir { 0x10 } else { 0x20 },
            creation_time: time,
            creation_date: date,
            last_access_date: date,
            last_write_time: time,
            last_write_date: date,
            ..FatDirEntry::default()
        };
        set_mode(&mut entry, mode);
        if is_dir {
            let cluster = edits.allocate()?;
            let parent_cluster = if parent == ROOT {
                0
            } else {
                self.dir_cluster(&state, parent)?
            };
            let sector = self.volume.cluster_sector(cluster)?;
            for (index, (name, target)) in [
                (*b".          ", cluster),
                (*b"..         ", parent_cluster),
            ]
            .into_iter()
            .enumerate()
            {
                let mut dot = FatDirEntry {
                    name,
                    attr: 0x10,
                    ..entry
                };
                dot.set_first_cluster(target);
                edits.patch(
                    sector,
                    index * SLOT_SIZE,
                    &FatFileSystem::entry_to_bytes(&dot),
                )?;
            }
            entry.set_first_cluster(cluster);
        }
        let entry = self.insert(&state, &mut edits, parent, name, entry)?;
        let id = state.reserve_entry(entry.slot)?;
        state.commit(edits)?;
        state.directories.remove(&parent);
        state.publish_entry(id, entry);
        Ok(id)
    }

    fn insert(
        &self,
        state: &State,
        edits: &mut Edits<'_>,
        parent: u64,
        name: &str,
        mut raw: FatDirEntry,
    ) -> Result<Entry> {
        let mut directory = self.read_directory(state, edits, parent)?;
        for entry in &directory.entries {
            if entry.matches(name, self.code_page)? {
                return Err(Error::Eexist);
            }
        }
        let short = choose_alias(name, &directory.entries, self.code_page)?;
        raw.name = short;
        raw.nt_reserved &= !0x18;
        let mut slots = Vec::new();
        if short_name(&raw, self.code_page)? != name {
            let mut chars = Vec::new();
            chars.try_reserve_exact(name.encode_utf16().count() + 1).map_err(|_| Error::Enomem)?;
            chars.extend(name.encode_utf16());
            if chars.len() % FatLfnEntry::CHARS_PER_ENTRY != 0 {
                chars.push(0);
            }
            let segments = chars.chunks(FatLfnEntry::CHARS_PER_ENTRY);
            let count = segments.len();
            slots.try_reserve_exact(count + 1).map_err(|_| Error::Enomem)?;
            for (i, part) in segments.rev().enumerate() {
                slots.push(encode_lfn(
                    part,
                    (count - i) as u8 | if i == 0 { 0x40 } else { 0 },
                    lfn_checksum(&short),
                ));
            }
        } else {
            slots.try_reserve_exact(1).map_err(|_| Error::Enomem)?;
        }
        slots.push(FatFileSystem::entry_to_bytes(&raw));
        let bpc = self.volume.boot.bytes_per_cluster();
        let slots_per_cluster = bpc / SLOT_SIZE;
        let begin = free_run(&directory, slots.len());
        let end = begin + slots.len();
        let extra_clusters = end.div_ceil(slots_per_cluster).saturating_sub(directory.chain.len());
        directory.chain.try_reserve_exact(extra_clusters).map_err(|_| Error::Enomem)?;
        while end > directory.chain.len() * slots_per_cluster {
            let cluster = edits.allocate()?;
            edits.set_link(*directory.chain.last().ok_or(Error::Eio)?, cluster)?;
            directory.chain.push(cluster);
        }
        // Keep a terminator after an insertion that consumed the old end marker.
        if end > directory.tail && end < directory.chain.len() * slots_per_cluster {
            let slot = self.slot(&directory.chain, end)?;
            edits.patch(slot.sector, slot.offset, &[0])?;
        }
        let mut preceding = Vec::new();
        preceding.try_reserve_exact(slots.len()).map_err(|_| Error::Enomem)?;
        let mut locations = (begin..end).map(|i| self.slot(&directory.chain, i));
        for (bytes, location) in slots.iter().zip(&mut locations) {
            let slot = location?;
            edits.patch(slot.sector, slot.offset, bytes)?;
            preceding.push(slot);
        }
        let slot = preceding.pop().ok_or(Error::Eio)?;
        Ok(Entry {
            slot,
            preceding,
            raw,
            name: copy_name(name)?,
            parent,
        })
    }

    fn slot(&self, chain: &[u32], index: usize) -> Result<Slot> {
        let bytes = index.checked_mul(SLOT_SIZE).ok_or(Error::Eio)?;
        let bpc = self.volume.boot.bytes_per_cluster();
        let cluster = *chain.get(bytes / bpc).ok_or(Error::Eio)?;
        let within = bytes % bpc;
        let sector_size = self.volume.boot.bytes_per_sector();
        Ok(Slot {
            sector: self.volume.cluster_sector(cluster)? + (within / sector_size) as u32,
            offset: within % sector_size,
        })
    }

    fn data_location(&self, chain: &[u32], position: u64) -> Result<(u32, usize)> {
        let bpc = self.volume.boot.bytes_per_cluster() as u64;
        let bps = self.volume.boot.bytes_per_sector() as u64;
        let cluster = *chain.get((position / bpc) as usize).ok_or(Error::Eio)?;
        Ok((
            self.volume.cluster_sector(cluster)? + (position % bpc / bps) as u32,
            (position % bps) as usize,
        ))
    }

    fn resize(
        &self,
        edits: &mut Edits<'_>,
        raw: &mut FatDirEntry,
        size: u32,
        data: Option<(u64, &[u8])>,
    ) -> Result<(Option<u32>, Vec<u32>)> {
        let bpc = self.volume.boot.bytes_per_cluster() as u64;
        let need = u64::from(size).div_ceil(bpc) as usize;
        let mut chain = edits.chain(raw.first_cluster())?;
        if chain.len() < u64::from(raw.file_size).div_ceil(bpc) as usize {
            return Err(Error::Eio);
        }
        if need as u64 > u64::from(self.volume.cluster_limit - 2) {
            return Err(Error::Enospc);
        }
        while chain.len() < need {
            let cluster = edits.allocate()?;
            if let Some(&previous) = chain.last() {
                edits.set_link(previous, cluster)?;
            }
            chain.try_reserve(1).map_err(|_| Error::Enomem)?;
            chain.push(cluster);
        }

        let zero_end = data.map_or(u64::from(size), |(offset, _)| offset);
        let zero_start = u64::from(raw.file_size);
        let sector_size = self.volume.boot.bytes_per_sector();
        let mut pos = zero_start;
        while pos < zero_end {
            let (sector, within) = self.data_location(&chain, pos)?;
            let n = (sector_size - within).min((zero_end - pos) as usize);
            edits.zero(sector, within, n)?;
            pos += n as u64;
        }
        if let Some((mut pos, mut data)) = data {
            while !data.is_empty() {
                let (sector, within) = self.data_location(&chain, pos)?;
                let n = (sector_size - within).min(data.len());
                edits.patch(sector, within, &data[..n])?;
                data = &data[n..];
                pos += n as u64;
            }
        }
        raw.set_first_cluster(chain.first().copied().filter(|_| need != 0).unwrap_or(0));
        raw.file_size = size;

        if need == chain.len() {
            return Ok((None, Vec::new()));
        }
        let last = (need != 0).then(|| chain[need - 1]);
        drop(chain.drain(..need));
        Ok((last, chain))
    }

    pub fn write(&self, id: u64, offset: u64, data: &[u8], now: u64) -> Result<usize> {
        let mut state = self.state.lock();
        let mut entry = state.entry(id)?.try_clone()?;
        if entry.raw.is_directory() {
            return Err(Error::Eisdir);
        }
        if entry.raw.is_readonly() {
            return Err(Error::Eperm);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .and_then(|end| u32::try_from(end).ok())
            .ok_or(Error::Efbig)?;
        let size = end.max(entry.raw.file_size);
        let mut edits = self.mutation(&state)?;
        let (last, released) =
            self.resize(&mut edits, &mut entry.raw, size, Some((offset, data)))?;
        (entry.raw.last_write_time, entry.raw.last_write_date) = unix_to_fat_time(now);
        entry.raw.attr |= 0x20;
        if !state.is_unlinked(id) {
            update_entry(&mut edits, &entry)?;
        }
        if let Some(last) = last {
            edits.set_link(last, EOC)?;
        }
        edits.free(&released)?;
        state.commit(edits)?;
        state.entries.insert(id, entry);
        Ok(data.len())
    }

    pub fn remove(&self, id: u64) -> Result<()> {
        let mut state = self.state.lock();
        if state.is_unlinked(id) {
            return Err(Error::Enoent);
        }
        let entry = state.entry(id)?.try_clone()?;
        Self::check_parent(&state, entry.parent)?;
        if entry.raw.is_readonly() {
            return Err(Error::Eperm);
        }
        let mut edits = self.mutation(&state)?;
        if entry.raw.is_directory() && !self.read_directory(&state, &edits, id)?.entries.is_empty()
        {
            return Err(Error::Enotempty);
        }
        let mapped = state.mapping_index(id).ok();
        delete_entry(&mut edits, &entry)?;
        if mapped.is_none() {
            let chain = edits.chain(entry.raw.first_cluster())?;
            edits.free(&chain)?;
        }
        state.commit(edits)?;
        state.ids.remove(&entry.slot);
        if let Some(index) = mapped {
            // The directory slot can be reused now. The old ID and its data
            // chain stay live until the last mapping releases them.
            state.mappings[index].unlinked = true;
        } else {
            state.entries.remove(&id);
        }
        state.directories.remove(&id);
        state.directories.remove(&entry.parent);
        Ok(())
    }

    pub fn rename(&self, id: u64, parent: u64, name: &str) -> Result<()> {
        validate_name(name)?;
        if id == ROOT {
            return Err(Error::Eperm);
        }
        let mut state = self.state.lock();
        if state.is_unlinked(id) {
            return Err(Error::Enoent);
        }
        let entry = state.entry(id)?.try_clone()?;
        Self::check_parent(&state, entry.parent)?;
        Self::check_parent(&state, parent)?;
        if entry.raw.is_readonly() {
            return Err(Error::Eperm);
        }
        let mut edits = self.mutation(&state)?;
        let same_parent = parent == entry.parent;
        if same_parent && name == entry.name {
            return Ok(());
        }
        let reparent = !same_parent && entry.raw.is_directory();
        if reparent {
            self.check_move_parent(&state, entry.raw.first_cluster(), parent)?;
        }

        // In the same directory, the old slots are available for the new name.
        if same_parent {
            delete_entry(&mut edits, &entry)?;
        }
        let moved = self.insert(&state, &mut edits, parent, name, entry.raw)?;
        if !same_parent {
            if reparent {
                self.reparent_directory(&state, &mut edits, &entry, parent)?;
            }
            // Publish the destination before deleting the source's directory slots.
            delete_entry(&mut edits, &entry)?;
        }
        state.commit(edits)?;
        state.directories.remove(&entry.parent);
        state.directories.remove(&parent);
        state.ids.remove(&entry.slot);
        state.ids.insert(moved.slot, id);
        state.entries.insert(id, moved);
        Ok(())
    }

    fn check_move_parent(&self, state: &State, cluster: u32, mut ancestor: u64) -> Result<()> {
        for _ in 0..=state.entries.len() {
            if ancestor == ROOT {
                return Ok(());
            }
            if self.dir_cluster(state, ancestor)? == cluster {
                return Err(Error::Einval);
            }
            ancestor = state.entry(ancestor)?.parent;
        }
        Err(Error::Eio)
    }

    fn reparent_directory(
        &self,
        state: &State,
        edits: &mut Edits<'_>,
        entry: &Entry,
        parent: u64,
    ) -> Result<()> {
        let old_parent = self.dir_cluster(state, entry.parent)?;
        let new_parent = if parent == ROOT { 0 } else { self.dir_cluster(state, parent)? };
        let sector = self.volume.cluster_sector(entry.raw.first_cluster())?;
        let mut bytes = buffer(self.volume.boot.bytes_per_sector())?;
        edits.read(sector, &mut bytes)?;
        let mut dotdot = FatDirEntry::from_bytes(bytes[SLOT_SIZE..2 * SLOT_SIZE].try_into().unwrap());
        let recorded = dotdot.first_cluster();
        if dotdot.name != *b"..         " || !dotdot.is_directory()
            || recorded != old_parent && (recorded != 0 || entry.parent != ROOT)
        {
            return Err(Error::Eio);
        }
        dotdot.set_first_cluster(new_parent);
        edits.patch(sector, SLOT_SIZE, &FatFileSystem::entry_to_bytes(&dotdot))
    }

    pub fn times(&self, id: u64) -> Result<(u32, u32)> {
        if id == ROOT {
            return Ok((0, 0));
        }
        let raw = self.state.lock().entry(id)?.raw;
        Ok((
            fat_time_to_unix(0, raw.last_access_date).min(u64::from(u32::MAX)) as u32,
            fat_time_to_unix(raw.last_write_time, raw.last_write_date).min(u64::from(u32::MAX))
                as u32,
        ))
    }

    pub fn wstat(
        &self,
        id: u64,
        name: &str,
        mode: u32,
        length: u64,
        atime: u32,
        mtime: u32,
    ) -> Result<()> {
        let mut state = self.state.lock();
        let mut entry = state.entry(id)?.try_clone()?;
        let old_slot = entry.slot;
        let rename = name != entry.name;
        let unlinked = state.is_unlinked(id);
        if rename {
            if unlinked {
                return Err(Error::Enoent);
            }
            validate_name(name)?;
            Self::check_parent(&state, entry.parent)?;
            if entry.raw.is_readonly() {
                return Err(Error::Eperm);
            }
        }
        let size = u32::try_from(length).map_err(|_| Error::Efbig)?;
        let mut edits = self.mutation(&state)?;
        let (last, released) = if size != entry.raw.file_size {
            if entry.raw.is_directory() {
                return Err(Error::Eisdir);
            }
            if entry.raw.is_readonly() {
                return Err(Error::Eperm);
            }
            self.resize(&mut edits, &mut entry.raw, size, None)?
        } else {
            (None, Vec::new())
        };
        if u64::from(atime) != fat_time_to_unix(0, entry.raw.last_access_date) {
            entry.raw.last_access_date = if atime == 0 {
                0
            } else {
                unix_to_fat_time(u64::from(atime)).1
            };
        }
        if u64::from(mtime)
            != fat_time_to_unix(entry.raw.last_write_time, entry.raw.last_write_date)
        {
            (entry.raw.last_write_time, entry.raw.last_write_date) = if mtime == 0 {
                (0, 0)
            } else {
                unix_to_fat_time(u64::from(mtime))
            };
        }
        set_mode(&mut entry.raw, mode);
        if rename {
            delete_entry(&mut edits, &entry)?;
            entry = self.insert(&state, &mut edits, entry.parent, name, entry.raw)?;
        } else if !unlinked {
            update_entry(&mut edits, &entry)?;
        }
        if let Some(last) = last {
            edits.set_link(last, EOC)?;
        }
        edits.free(&released)?;
        state.commit(edits)?;
        if rename {
            state.directories.remove(&entry.parent);
            state.ids.remove(&old_slot);
            state.ids.insert(entry.slot, id);
        }
        state.entries.insert(id, entry);
        Ok(())
    }
}

impl Filesystem for FatImage {
    fn fat32(&self) -> Option<&FatImage> {
        Some(self)
    }

    fn root_id(&self) -> u64 {
        ROOT
    }

    fn parent_id(&self, id: u64) -> Result<u64> {
        if id == ROOT {
            return Ok(ROOT);
        }
        Ok(self.state.lock().entry(id)?.parent)
    }

    fn node_info(&self, id: u64) -> Result<FsNode> {
        let state = self.state.lock();
        if state.failed {
            return Err(Error::Eio);
        }
        if id == ROOT {
            return Ok(FsNode {
                id,
                name: copy_name("fs")?.into_bytes(),
                size: 0,
                mode: 0o755,
                is_dir: true,
            });
        }
        state.entry(id)?.info(id)
    }

    fn lookup(&self, dir: u64, name: &[u8]) -> Result<u64> {
        let name = core::str::from_utf8(name).map_err(|_| Error::Einval)?;
        let mut state = self.state.lock();
        if state.indexed {
            self.ensure_index(&mut state, dir)?;
            let name = folded_name(name)?;
            let index = state.directories.get(&dir).ok_or(Error::Eio)?;
            let position = index.names.binary_search_by(|(key, _)| key.cmp(&name))
                .map_err(|_| Error::Enoent)?;
            return Ok(index.children[index.names[position].1]);
        }
        for entry in self.read_directory(&state, &self.edits(&state)?, dir)?.entries {
            if entry.matches(name, self.code_page)? {
                return state.register(entry);
            }
        }
        Err(Error::Enoent)
    }

    fn list_dir(&self, dir: u64) -> Result<Vec<FsNode>> {
        let mut state = self.state.lock();
        let uncached;
        let index = if state.indexed {
            self.ensure_index(&mut state, dir)?;
            state.directories.get(&dir).ok_or(Error::Eio)?
        } else {
            uncached = self.build_index(&mut state, dir)?;
            &uncached
        };
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(index.children.len())
            .map_err(|_| Error::Enomem)?;
        // The index is protected by the same lock as the entries.
        for &id in &index.children {
            nodes.push(state.entry(id)?.info(id)?);
        }
        Ok(nodes)
    }

    fn read_file(&self, id: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let state = self.state.lock();
        let edits = self.edits(&state)?;
        let raw = &state.entry(id)?.raw;
        if raw.is_directory() {
            return Err(Error::Eisdir);
        }
        let want = (buf.len() as u64).min(u64::from(raw.file_size).saturating_sub(offset)) as usize;
        if want == 0 {
            return Ok(0);
        }
        let chain = edits.chain(raw.first_cluster())?;
        let mut bytes = buffer(self.volume.boot.bytes_per_sector())?;
        let mut done = 0;
        while done < want {
            let (sector, within) = self.data_location(&chain, offset + done as u64)?;
            self.volume.read(sector, &mut bytes)?;
            let count = (want - done).min(bytes.len() - within);
            buf[done..done + count].copy_from_slice(&bytes[within..within + count]);
            done += count;
        }
        Ok(done)
    }
}

fn update_entry(edits: &mut Edits<'_>, entry: &Entry) -> Result<()> {
    edits.patch(
        entry.slot.sector,
        entry.slot.offset,
        &FatFileSystem::entry_to_bytes(&entry.raw),
    )
}

fn delete_entry(edits: &mut Edits<'_>, entry: &Entry) -> Result<()> {
    edits.patch(entry.slot.sector, entry.slot.offset, &[0xe5])?;
    for slot in &entry.preceding {
        edits.patch(slot.sector, slot.offset, &[0xe5])?;
    }
    Ok(())
}

fn set_mode(raw: &mut FatDirEntry, mode: u32) {
    if mode & 0o200 == 0 {
        raw.attr |= 1;
    } else {
        raw.attr &= !1;
    }
}

fn copy_name(name: &str) -> Result<String> {
    let mut copy = String::new();
    copy.try_reserve_exact(name.len()).map_err(|_| Error::Enomem)?;
    copy.push_str(name);
    Ok(copy)
}

fn append_chars(name: &mut String, chars: impl Iterator<Item = char> + Clone) -> Result<()> {
    name.try_reserve_exact(chars.clone().map(char::len_utf8).sum()).map_err(|_| Error::Enomem)?;
    name.extend(chars);
    Ok(())
}

fn folded_name(name: &str) -> Result<String> {
    let mut folded = String::new();
    append_chars(&mut folded, name.chars().flat_map(char::to_uppercase))?;
    Ok(folded)
}

fn same_name(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_uppercase)
        .eq(b.chars().flat_map(char::to_uppercase))
}

fn short_name(entry: &FatDirEntry, code_page: FatCodePage) -> Result<String> {
    let name = entry.try_name_with_code_page(code_page)?;
    if entry.nt_reserved & 0x18 == 0 {
        return Ok(name);
    }
    let (base, ext) = name.split_once('.').unwrap_or((&name, ""));
    let mut result = String::new();
    if entry.nt_reserved & 8 != 0 {
        append_chars(&mut result, base.chars().flat_map(char::to_lowercase))?;
    } else {
        append_chars(&mut result, base.chars())?;
    }
    if !ext.is_empty() {
        let dot = core::iter::once('.');
        if entry.nt_reserved & 16 != 0 {
            append_chars(&mut result, dot.chain(ext.chars().flat_map(char::to_lowercase)))?;
        } else {
            append_chars(&mut result, dot.chain(ext.chars()))?;
        }
    }
    Ok(result)
}

fn long_name(pending: &[(Slot, FatLfnEntry)], entry: &FatDirEntry) -> Result<Option<String>> {
    let Some((_, first)) = pending.first() else { return Ok(None) };
    let checksum = lfn_checksum(&entry.name);
    if !first.is_last()
        || usize::from(first.seq_number()) != pending.len()
        || !pending.iter().enumerate().all(|(i, (_, part))| {
            part.seq_number() as usize == pending.len() - i
                && part.is_last() == (i == 0)
                && part.checksum == checksum
                && part.lfn_type == 0
                && part.first_cluster == 0
        })
    {
        return Ok(None);
    }
    let mut parts = [FatLfnEntry::default(); MAX_LFN_SLOTS];
    for (output, (_, part)) in parts.iter_mut().zip(pending) {
        *output = *part;
    }
    Ok(try_decode_lfn_sequence(&parts[..pending.len()])?.filter(|name| validate_name(name).is_ok()))
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.encode_utf16().count() > 255
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|')
        })
    {
        return Err(Error::Einval);
    }
    Ok(())
}

fn sfn_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"$%'-_@~`!(){}^#&".contains(&byte)
}

fn choose_alias(name: &str, entries: &[Entry], code_page: FatCodePage) -> Result<[u8; 11]> {
    let mut upper = copy_name(name)?;
    upper.make_ascii_uppercase();
    let (base, extension) = upper.rsplit_once('.').unwrap_or((&upper, ""));
    let used = |alias: &[u8; 11]| -> Result<bool> {
        let raw = FatDirEntry {
            name: *alias,
            ..FatDirEntry::default()
        };
        let alias = raw.try_name_with_code_page(code_page)?;
        for entry in entries {
            if entry.matches(&alias, code_page)? {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let mut short = [b' '; 11];
    let extension_len = copy_alias_bytes(&mut short[8..], extension);
    if !base.is_empty()
        && base.len() <= 8
        && extension.len() == extension_len
        && base.bytes().all(sfn_byte)
    {
        short[..base.len()].copy_from_slice(base.as_bytes());
        if !used(&short)? {
            return Ok(short);
        }
    }
    let mut prefix = [b'_'; 6];
    let prefix_len = copy_alias_bytes(&mut prefix, base).max(1);
    let mut suffix = String::new();
    suffix.try_reserve_exact(7).map_err(|_| Error::Enomem)?;
    for i in 1..=999_999 {
        suffix.clear();
        write!(suffix, "~{i}").map_err(|_| Error::Eio)?;
        let take = prefix_len.min(8 - suffix.len());
        short[..8].fill(b' ');
        short[..take].copy_from_slice(&prefix[..take]);
        short[take..take + suffix.len()].copy_from_slice(suffix.as_bytes());
        if !used(&short)? {
            return Ok(short);
        }
    }
    Err(Error::Enospc)
}

fn copy_alias_bytes(output: &mut [u8], field: &str) -> usize {
    let mut len = 0;
    for (slot, byte) in output.iter_mut().zip(field.bytes().filter(|&byte| sfn_byte(byte))) {
        *slot = byte;
        len += 1;
    }
    len
}

fn encode_lfn(chars: &[u16], sequence: u8, checksum: u8) -> [u8; SLOT_SIZE] {
    let mut slot = [0; SLOT_SIZE];
    slot[0] = sequence;
    slot[11] = 0xf;
    slot[13] = checksum;
    for (i, offset) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
        .into_iter()
        .enumerate()
    {
        slot[offset..offset + 2]
            .copy_from_slice(&chars.get(i).copied().unwrap_or(0xffff).to_le_bytes());
    }
    slot
}

fn free_run(dir: &Directory, count: usize) -> usize {
    let mut begin = dir.tail;
    let mut len = 0;
    for &index in &dir.deleted {
        if begin + len != index {
            begin = index;
            len = 0;
        }
        len += 1;
        if len == count {
            return begin;
        }
    }
    if begin + len == dir.tail {
        begin
    } else {
        dir.tail
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use core::sync::atomic::{AtomicU32, Ordering};

    const SECTORS: u32 = 131_072;

    struct MemoryDisk {
        sectors: Mutex<BTreeMap<u32, [u8; 512]>>,
        fail_sector: AtomicU32,
        fail_operation: AtomicU32,
    }

    struct Device(Arc<MemoryDisk>);

    impl Device {
        fn complete_io(&self) -> Result<()> {
            let countdown = self.0.fail_operation.load(Ordering::Relaxed);
            if countdown != 0 && self.0.fail_operation.fetch_sub(1, Ordering::Relaxed) == 1 {
                return Err(Error::Eio);
            }
            Ok(())
        }
    }

    impl FatDevice for Device {
        fn sector_size(&self) -> usize {
            512
        }
        fn total_sectors(&self) -> u64 {
            u64::from(SECTORS)
        }
        fn flush(&self) -> Result<()> {
            self.complete_io()
        }

        fn read_sector(&self, sector: u32, buf: &mut [u8]) -> Result<()> {
            if sector >= SECTORS || buf.len() != 512 {
                return Err(Error::Eio);
            }
            if let Some(data) = self.0.sectors.lock().get(&sector) {
                buf.copy_from_slice(data);
            } else {
                buf.fill(0);
            }
            Ok(())
        }

        fn write_sector(&self, sector: u32, buf: &[u8]) -> Result<()> {
            if self.0.fail_sector.load(Ordering::Relaxed) == sector || sector >= SECTORS {
                return Err(Error::Eio);
            }
            self.0
                .sectors
                .lock()
                .insert(sector, buf.try_into().map_err(|_| Error::Einval)?);
            self.complete_io()
        }
    }

    fn disk() -> (Arc<MemoryDisk>, FatImage) {
        let disk = Arc::new(MemoryDisk {
            sectors: Mutex::new(BTreeMap::new()),
            fail_sector: AtomicU32::new(u32::MAX),
            fail_operation: AtomicU32::new(0),
        });
        let mut boot = [0; 512];
        boot[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&32u16.to_le_bytes());
        boot[16] = 2;
        boot[32..36].copy_from_slice(&SECTORS.to_le_bytes());
        boot[36..40].copy_from_slice(&1024u32.to_le_bytes());
        boot[44..48].copy_from_slice(&2u32.to_le_bytes());
        boot[510..].copy_from_slice(&[0x55, 0xaa]);
        let mut fat = [0; 512];
        fat[..4].copy_from_slice(&0x0fff_fff8u32.to_le_bytes());
        fat[4..8].copy_from_slice(&EOC.to_le_bytes());
        fat[8..12].copy_from_slice(&EOC.to_le_bytes());
        {
            let mut sectors = disk.sectors.lock();
            sectors.insert(0, boot);
            sectors.insert(32, fat);
            sectors.insert(32 + 1024, fat);
        }
        let volume = FatImage::new(Box::new(Device(disk.clone()))).unwrap();
        volume.check_writable().unwrap();
        (disk, volume)
    }

    #[test]
    fn legacy_oem_short_names_survive_lookup_and_rename() {
        let (disk, image) = disk();
        let root_sector = image.volume.cluster_sector(2).unwrap();
        let mut sector = [0; 512];
        sector[..11].copy_from_slice(b"R\x90SUM\x90  T\x90X");
        sector[12] = 0x18;
        sector[32..43].copy_from_slice(b"\x05       TXT");
        disk.sectors.lock().insert(root_sector, sector);

        let first = image.lookup(ROOT, "RÉSUMÉ.TÉX".as_bytes()).unwrap();
        assert_eq!(image.node_info(first).unwrap().name, "résumé.téx".as_bytes());
        let second = image.lookup(ROOT, "Σ.txt".as_bytes()).unwrap();
        assert_eq!(image.node_info(second).unwrap().name, "σ.TXT".as_bytes());
        assert!(matches!(image.create(ROOT, "RÉSUMÉ.TÉX", false, 0o644, 0), Err(Error::Eexist)));
        image.wstat(first, "résumé nouveau.téx", 0o755, 0, 0, 0).unwrap();
        assert_eq!(image.lookup(ROOT, "RÉSUMÉ NOUVEAU.TÉX".as_bytes()), Ok(first));
        let reopened = FatImage::new(Box::new(Device(disk))).unwrap();
        assert!(reopened.lookup(ROOT, "résumé nouveau.téx".as_bytes()).is_ok());
        assert!(reopened.lookup(ROOT, "Σ.txt".as_bytes()).is_ok());
    }

    #[test]
    fn alternate_oem_code_pages_apply_to_indexed_and_uncached_lookup() {
        let fixtures = [
            (FatCodePage::Cp720, 0x9d, "إ.TXT", "إ.txt"),
            (FatCodePage::Cp737, 0x9d, "Ζ.TXT", "ζ.txt"),
            (FatCodePage::Cp770, 0x80, "Č.TXT", "č.txt"),
            (FatCodePage::Cp772, 0xb5, "Ą.TXT", "ą.txt"),
            (FatCodePage::Cp773, 0x80, "Ć.TXT", "ć.txt"),
            (FatCodePage::Cp775, 0x9d, "Ø.TXT", "ø.txt"),
            (FatCodePage::Cp850, 0x9d, "Ø.TXT", "ø.txt"),
            (FatCodePage::Cp851, 0xa4, "Α.TXT", "α.txt"),
            (FatCodePage::Cp852, 0xa4, "Ą.TXT", "ą.txt"),
            (FatCodePage::Cp855, 0x9d, "Ю.TXT", "ю.txt"),
            (FatCodePage::Cp857, 0x9d, "Ø.TXT", "ø.txt"),
            (FatCodePage::Cp858, 0xd5, "€.TXT", "€.txt"),
            (FatCodePage::Cp860, 0x9d, "Ù.TXT", "ù.txt"),
            (FatCodePage::Cp861, 0x9d, "Ø.TXT", "ø.txt"),
            (FatCodePage::Cp862, 0x80, "א.TXT", "א.txt"),
            (FatCodePage::Cp863, 0x9d, "Ù.TXT", "ù.txt"),
            (FatCodePage::Cp864, 0x25, "٪.TXT", "٪.txt"),
            (FatCodePage::Cp865, 0x9d, "Ø.TXT", "ø.txt"),
            (FatCodePage::Cp866, 0x8f, "П.TXT", "п.txt"),
            (FatCodePage::Cp869, 0x9d, "Έ.TXT", "έ.txt"),
            (FatCodePage::Cp874, 0xa1, "ก.TXT", "ก.txt"),
            (FatCodePage::Cp1006, 0xa1, "۰.TXT", "۰.txt"),
            (FatCodePage::Cp1046, 0x9d, "ﻸ.TXT", "ﻸ.txt"),
            (FatCodePage::Cp771, 0xf2, "Ė.TXT", "ė.txt"),
            (FatCodePage::Cp774, 0xd5, "Š.TXT", "š.txt"),
            (FatCodePage::Cp856, 0x80, "א.TXT", "א.txt"),
            (FatCodePage::Cp868, 0x9d, "ﺟ.TXT", "ﺟ.txt"),
            (FatCodePage::Cp1125, 0xf2, "Ґ.TXT", "ґ.txt"),
            (FatCodePage::Cp1133, 0xa1, "ກ.TXT", "ກ.txt"),
        ];
        for (code_page, byte, uppercase, lowercase) in fixtures {
            let (disk, default) = disk();
            let root_sector = default.volume.cluster_sector(2).unwrap();
            let mut sector = [0; 512];
            sector[..11].copy_from_slice(b"X       TXT");
            sector[0] = byte;
            sector[12] = 0x18;
            disk.sectors.lock().insert(root_sector, sector);
            assert_eq!(default.lookup(ROOT, uppercase.as_bytes()), Err(Error::Enoent));

            let image = FatImage::with_code_page(Box::new(Device(disk.clone())), code_page).unwrap();
            let id = image.lookup(ROOT, uppercase.as_bytes()).unwrap();
            assert_eq!(image.node_info(id).unwrap().name, lowercase.as_bytes());
            image.check_writable().unwrap();
            assert_eq!(image.lookup(ROOT, lowercase.as_bytes()), Ok(id));
            assert_eq!(image.create(ROOT, uppercase, false, 0o755, 0), Err(Error::Eexist));
            image.rename(id, ROOT, "新文件.txt").unwrap();
            let reopened = FatImage::with_code_page(Box::new(Device(disk)), code_page).unwrap();
            assert_eq!(reopened.lookup(ROOT, uppercase.as_bytes()), Err(Error::Enoent));
            assert!(reopened.lookup(ROOT, "新文件.txt".as_bytes()).is_ok());
        }
    }

    #[test]
    fn indexed_lookup_keeps_the_first_case_insensitive_match() {
        let (disk, image) = disk();
        let mut sector = [0; 512];
        sector[..11].copy_from_slice(b"FIRST   TXT");
        sector[32..43].copy_from_slice(b"first   TXT");
        disk.sectors.lock().insert(image.volume.cluster_sector(2).unwrap(), sector);

        let first = image.lookup(ROOT, b"first.txt").unwrap();
        image.check_writable().unwrap();
        let nodes = image.list_dir(ROOT).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].id, first);
        assert_ne!(nodes[1].id, first);
        assert_eq!(image.lookup(ROOT, b"FIRST.TXT"), Ok(first));
    }

    #[test]
    fn undefined_single_byte_oem_names_keep_distinct_bytes() {
        let (disk, default) = disk();
        let mut sector = [0; 512];
        sector[..11].copy_from_slice(b"\xa0       TXT");
        sector[32..43].copy_from_slice(b"\xa1       TXT");
        disk.sectors.lock().insert(default.volume.cluster_sector(2).unwrap(), sector);
        let image = FatImage::with_code_page(Box::new(Device(disk)), FatCodePage::Cp856).unwrap();
        let first = image.lookup(ROOT, "\u{f00a0}.TXT".as_bytes()).unwrap();
        let second = image.lookup(ROOT, "\u{f00a1}.TXT".as_bytes()).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn double_byte_oem_names_keep_field_boundaries_and_trail_bytes() {
        let fixtures = [
            (FatCodePage::Cp932, b"\x05\x40      \x95\x5cX", "蕁.表X"),
            (FatCodePage::Cp932, b"ABCDEFG\x95\x40AB", "ABCDEFG\u{f0095}.@AB"),
            (FatCodePage::Cp932, b"\x95\x7fZ     TXT", "\u{f0095}\u{7f}Z.TXT"),
            (FatCodePage::Cp936, b"\xd6\xd0\xce\xc4    TXT", "中文.TXT"),
            (FatCodePage::Cp949, b"\xc7\xd1\xb1\xdb    TXT", "한글.TXT"),
            (FatCodePage::Cp950, b"\xc1\x63\xc5\xe9    TXT", "繁體.TXT"),
        ];
        for (code_page, bytes, name) in fixtures {
            let (disk, default) = disk();
            let root_sector = default.volume.cluster_sector(2).unwrap();
            let mut sector = [0; 512];
            sector[..11].copy_from_slice(bytes);
            disk.sectors.lock().insert(root_sector, sector);
            let image = FatImage::with_code_page(Box::new(Device(disk.clone())), code_page).unwrap();
            let id = image.lookup(ROOT, name.as_bytes()).unwrap();
            assert_eq!(image.node_info(id).unwrap().name, name.as_bytes());
            image.check_writable().unwrap();
            assert_eq!(image.lookup(ROOT, name.as_bytes()), Ok(id));
            image.rename(id, ROOT, "新文件.txt").unwrap();
            let reopened = FatImage::with_code_page(Box::new(Device(disk)), code_page).unwrap();
            assert!(reopened.lookup(ROOT, "新文件.txt".as_bytes()).is_ok());
        }
    }

    #[test]
    fn directory_growth_reopen_short_alias_and_stale_identity() {
        let (disk, image) = disk();
        let dir = image.create(ROOT, "Long parent", true, 0o755, 0).unwrap();
        for index in 0..14 {
            let name = alloc::format!("A long filename {index} with a common prefix.txt");
            let id = image.create(dir, &name, false, 0o644, 0).unwrap();
            assert_eq!(
                image.lookup(dir, name.to_ascii_uppercase().as_bytes()),
                Ok(id)
            );
        }
        let unicode = "卷".repeat(255);
        image.create(dir, &unicode, false, 0o644, 0).unwrap();
        assert_eq!(
            image.create(dir, &"卷".repeat(256), false, 0o644, 0),
            Err(Error::Einval)
        );
        let first = image.lookup(dir, b"ALONGF~1.TXT").unwrap();
        assert_eq!(image.write(first, 1025, b"data", 0), Ok(4));
        let times = image.times(first).unwrap();
        image
            .wstat(first, "Renamed file.txt", 0o755, 1029, times.0, times.1)
            .unwrap();
        assert_eq!(image.lookup(dir, b"RENAMED FILE.TXT"), Ok(first));
        assert_eq!(image.lookup(dir, b"ALONGF~1.TXT"), Err(Error::Enoent));
        let (atime, mtime) = image.times(dir).unwrap();
        image
            .wstat(dir, "Renamed parent", 0o755, 0, atime, mtime)
            .unwrap();
        assert_eq!(image.lookup(ROOT, b"renamed parent"), Ok(dir));
        assert_eq!(image.parent_id(first), Ok(dir));
        let image = FatImage::new(Box::new(Device(disk))).unwrap();
        let dir = image.lookup(ROOT, b"renamed parent").unwrap();
        assert_eq!(image.parent_id(dir), Ok(ROOT));
        assert_eq!(image.list_dir(dir).unwrap().len(), 15);
        let unicode_id = image.lookup(dir, unicode.as_bytes()).unwrap();
        assert_eq!(
            image.node_info(unicode_id).unwrap().name,
            unicode.as_bytes()
        );
        let id = image.lookup(dir, b"renamed file.txt").unwrap();
        let mut bytes = [0xff; 8];
        assert_eq!(image.read_file(id, 1021, &mut bytes), Ok(8));
        assert_eq!(&bytes, b"\0\0\0\0data");
        image.check_writable().unwrap();
        image.remove(id).unwrap();
        let next = image
            .create(dir, "Renamed file.txt", false, 0o755, 0)
            .unwrap();
        assert_ne!(id, next);
        assert!(matches!(image.node_info(id), Err(Error::Enoent)));
    }

    #[test]
    fn full_volume_reuses_rename_slots_and_preserves_a_failed_edit() {
        let (disk, image) = disk();
        let id = image.create(ROOT, "OLD.TXT", false, 0o644, 0).unwrap();
        for index in 0..15 {
            let name = alloc::format!("FILE{index:02}.TXT");
            image.create(ROOT, &name, false, 0o644, 0).unwrap();
        }
        let fat = [0xff; 512];
        let mut sectors = disk.sectors.lock();
        for sector in 32..32 + 2 * 1024 {
            sectors.insert(sector, fat);
        }
        drop(sectors);
        assert_eq!(
            image.create(ROOT, "EXTRA.TXT", false, 0o644, 0),
            Err(Error::Enospc)
        );
        let (atime, mtime) = image.times(id).unwrap();
        assert_eq!(
            image.wstat(id, "FILE00.TXT", 0o644, 0, atime, mtime),
            Err(Error::Eexist)
        );
        assert_eq!(image.lookup(ROOT, b"OLD.TXT"), Ok(id));
        assert_eq!(image.wstat(id, "NEW.TXT", 0o644, 0, atime, mtime), Ok(()));
        assert_eq!(image.lookup(ROOT, b"OLD.TXT"), Err(Error::Enoent));
        assert_eq!(image.lookup(ROOT, b"NEW.TXT"), Ok(id));
        let reopened = FatImage::new(Box::new(Device(disk))).unwrap();
        assert_eq!(reopened.list_dir(ROOT).unwrap().len(), 16);
        assert!(reopened.lookup(ROOT, b"NEW.TXT").is_ok());
        assert_eq!(
            reopened.create(ROOT, "EXTRA.TXT", false, 0o644, 0),
            Err(Error::Erofs)
        );
    }

    #[test]
    fn cross_directory_rename_preserves_identity_and_parent_links() {
        let (disk, image) = disk();
        let source = image.create(ROOT, "Source Directory", true, 0o755, 0).unwrap();
        let target = image.create(ROOT, "Target Directory", true, 0o755, 0).unwrap();
        let child = image.create(source, "Subdirectory", true, 0o755, 0).unwrap();
        let data = image.create(child, "Original Data.txt", false, 0o755, 0).unwrap();
        let guard = image.create(target, "Guard.txt", false, 0o555, 0).unwrap();
        let locked = image.create(ROOT, "Read Only", true, 0o555, 0).unwrap();
        assert_eq!(image.write(data, 127, b"data", 0), Ok(4));
        assert!(image.list_dir(target).is_ok());
        assert!(image.list_dir(child).is_ok());

        let snapshot = disk.sectors.lock().clone();
        assert_eq!(image.rename(source, child, "Cycle"), Err(Error::Einval));
        assert_eq!(image.rename(data, target, "GUARD.TXT"), Err(Error::Eexist));
        assert_eq!(image.rename(guard, source, "Guard.txt"), Err(Error::Eperm));
        assert_eq!(image.rename(data, locked, "Data.txt"), Err(Error::Eperm));
        assert_eq!(*disk.sectors.lock(), snapshot);

        image.rename(data, target, "Moved Data.txt").unwrap();
        image.rename(child, target, "Moved Subdirectory").unwrap();
        image.rename(source, target, "Former Source").unwrap();
        assert_eq!(image.lookup(child, b"Original Data.txt"), Err(Error::Enoent));
        assert_eq!(image.lookup(target, b"moved data.txt"), Ok(data));
        assert_eq!(image.lookup(target, b"moved subdirectory"), Ok(child));
        assert_eq!(image.parent_id(data), Ok(target));
        assert_eq!(image.parent_id(child), Ok(target));
        assert_eq!(image.list_dir(child).unwrap().len(), 0);
        assert_eq!(image.lookup(ROOT, b"Source Directory"), Err(Error::Enoent));
        let mut bytes = [0; 4];
        assert_eq!(image.read_file(data, 127, &mut bytes), Ok(4));
        assert_eq!(&bytes, b"data");

        let reopened = FatImage::new(Box::new(Device(disk))).unwrap();
        reopened.check_writable().unwrap();
        let target = reopened.lookup(ROOT, b"target directory").unwrap();
        let child = reopened.lookup(target, b"MOVED SUBDIRECTORY").unwrap();
        let data = reopened.lookup(target, b"MOVED DATA.TXT").unwrap();
        assert_eq!(reopened.parent_id(child), Ok(target));
        assert_eq!(reopened.parent_id(data), Ok(target));
        let state = reopened.state.lock();
        let target_cluster = reopened.dir_cluster(&state, target).unwrap();
        let child_cluster = reopened.dir_cluster(&state, child).unwrap();
        let child_sector = reopened.volume.cluster_sector(child_cluster).unwrap();
        let mut bytes = [0; 512];
        reopened.volume.read(child_sector, &mut bytes).unwrap();
        let dotdot = FatDirEntry::from_bytes(bytes[32..64].try_into().unwrap());
        assert_eq!(dotdot.first_cluster(), target_cluster);
    }

    #[test]
    fn cross_directory_rename_keeps_source_on_staging_failure_and_marks_io_failure_dirty() {
        let (disk, image) = disk();
        let source = image.create(ROOT, "SOURCE", true, 0o755, 0).unwrap();
        let target = image.create(ROOT, "TARGET", true, 0o755, 0).unwrap();
        let data = image.create(source, "SAVED.TXT", false, 0o755, 0).unwrap();
        image.write(data, 0, b"saved", 0).unwrap();
        for index in 0..13 {
            image.create(target, &alloc::format!("FILE{index:02}.TXT"), false, 0o755, 0).unwrap();
        }

        {
            let mut sectors = disk.sectors.lock();
            for sector in 32..32 + 2 * 1024 {
                sectors.insert(sector, [0xff; 512]);
            }
        }
        let snapshot = disk.sectors.lock().clone();
        assert_eq!(image.rename(data, target, "Long file name.txt"), Err(Error::Enospc));
        assert_eq!(image.lookup(source, b"SAVED.TXT"), Ok(data));
        assert_eq!(image.lookup(target, b"Long file name.txt"), Err(Error::Enoent));
        assert_eq!(*disk.sectors.lock(), snapshot);

        let source_slot = image.state.lock().entry(data).unwrap().slot;
        disk.fail_sector.store(source_slot.sector, Ordering::Relaxed);
        assert_eq!(image.rename(data, target, "SAVED.TXT"), Err(Error::Eio));
        assert_eq!(image.rename(data, target, "SAVED.TXT"), Err(Error::Eio));
        let reopened = FatImage::new(Box::new(Device(disk))).unwrap();
        assert_eq!(reopened.check_writable(), Err(Error::Eio));
        let source = reopened.lookup(ROOT, b"SOURCE").unwrap();
        assert!(reopened.lookup(source, b"SAVED.TXT").is_ok());
    }

    #[test]
    fn oversized_edit_preserves_data_and_io_failure_leaves_volume_dirty() {
        let (disk, image) = disk();
        let id = image.create(ROOT, "file", false, 0o755, 0).unwrap();
        assert_eq!(image.write(id, 0, b"old", 0), Ok(3));
        assert_eq!(
            image.write(id, 2 * 1024 * 1024, b"too large", 0),
            Err(Error::E2big)
        );
        let mut bytes = [0; 3];
        assert_eq!(image.read_file(id, 0, &mut bytes), Ok(3));
        assert_eq!(&bytes, b"old");
        let sector = image.volume.cluster_sector(3).unwrap();
        disk.fail_sector.store(sector, Ordering::Relaxed);
        assert_eq!(image.write(id, 0, b"new", 0), Err(Error::Eio));
        assert_eq!(image.write(id, 0, b"new", 0), Err(Error::Eio));
        assert_eq!(image.read_file(id, 0, &mut bytes), Err(Error::Eio));
        let reopened = FatImage::new(Box::new(Device(disk))).unwrap();
        assert_eq!(reopened.check_writable(), Err(Error::Eio));
    }

    #[test]
    fn transient_write_and_flush_failures_restore_fat_data_and_metadata() {
        // A write that changes the data and directory entry uses two FAT
        // header writes plus a flush at either end, with a flush of its own.
        for operation in 1..=9 {
            let (disk, image) = disk();
            let id = image.create(ROOT, "FILE.TXT", false, 0o644, 0).unwrap();
            image.write(id, 0, b"old", 0).unwrap();
            let before = disk.sectors.lock().clone();
            disk.fail_operation.store(operation, Ordering::Relaxed);
            assert_eq!(image.write(id, 0, b"new!", 0), Err(Error::Eio), "I/O {operation}");
            assert_eq!(*disk.sectors.lock(), before, "I/O {operation}");
            let reopened = FatImage::new(Box::new(Device(disk))).unwrap();
            reopened.check_writable().unwrap();
            let mut data = [0; 3];
            assert_eq!(image.read_file(id, 0, &mut data), Ok(3));
            assert_eq!(&data, b"old");
            assert_eq!(image.write(id, 0, b"retry", 0), Ok(5));
        }
    }

    #[test]
    fn failed_create_leaves_index_and_next_node_id_available_for_retry() {
        let (disk, image) = disk();
        let root_sector = image.volume.cluster_sector(2).unwrap();
        disk.sectors.lock().insert(root_sector, [0; 512]);
        let before = disk.sectors.lock().clone();
        let next_id = image.state.lock().next_id().unwrap();
        disk.fail_operation.store(4, Ordering::Relaxed);
        assert_eq!(image.create(ROOT, "Long filename.txt", false, 0o644, 0), Err(Error::Eio));
        assert_eq!(*disk.sectors.lock(), before);
        assert_eq!(image.lookup(ROOT, b"Long filename.txt"), Err(Error::Enoent));
        let id = image.create(ROOT, "Long filename.txt", false, 0o644, 0).unwrap();
        assert_eq!(id, next_id);
        assert_eq!(image.lookup(ROOT, b"LONG FILENAME.TXT"), Ok(id));
    }
}
