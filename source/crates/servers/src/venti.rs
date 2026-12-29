//! Venti Server - Log-Structured Storage Server
//!
//! Implements the Venti server for archival storage in Plan 9.
//! Venti provides a write-once storage system that stores data blocks
//! and returns cryptographic hashes (scores) that can be used to
//! retrieve the data later.
//!
//! Reference: Plan 9 sys/src/cmd/venti


extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use core::cell::RefCell;
use crate::AtomicU64;
use core::sync::atomic::Ordering;

#[cfg(feature = "std")]
pub mod wire;
#[cfg(all(feature = "std", unix))]
mod native;
#[cfg(all(feature = "std", unix))]
pub use native::{build_native_index, check_native_index, check_native_index_sections, format_native_partition};

/// Venti server configuration
#[derive(Debug, Clone)]
pub struct VentiServerConfig {
    /// Maximum block size
    pub max_block_size: usize,
    /// Maximum cache size
    pub max_cache_size: usize,
    /// Arena file path
    pub arena_path: String,
    /// Index file path
    pub index_path: String,
    /// Sync interval in milliseconds
    pub sync_interval_ms: u64,
}

impl Default for VentiServerConfig {
    fn default() -> Self {
        Self {
            max_block_size: 8192,
            max_cache_size: 64 * 1024 * 1024,
            arena_path: String::from("venti.arena"),
            index_path: String::from("venti.index"),
            sync_interval_ms: 5000,
        }
    }
}

/// Block types stored in Venti
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BlockType {
    /// Data block
    Data = 0,
    /// Pointer block (contains pointers to other blocks)
    Pointer = 1,
    /// Root block
    Root = 2,
    /// Meta block
    Meta = 3,
    /// Text block (compressed data)
    Text = 4,
    Directory = 5,
    Pointer1 = 6,
    Pointer2 = 7,
    Pointer3 = 8,
    Pointer4 = 9,
    Pointer5 = 10,
    Pointer6 = 11,
}

impl BlockType {
    pub fn from_u32(v: u32) -> Self {
        Self::decode(v).unwrap_or(Self::Data)
    }

    fn decode(v: u32) -> Option<Self> {
        Some(match v {
            0 => Self::Data,
            1 => Self::Pointer,
            2 => Self::Root,
            3 => Self::Meta,
            4 => Self::Text,
            5 => Self::Directory,
            6 => Self::Pointer1,
            7 => Self::Pointer2,
            8 => Self::Pointer3,
            9 => Self::Pointer4,
            10 => Self::Pointer5,
            11 => Self::Pointer6,
            _ => return None,
        })
    }
}

// ============================================================================
// Score (20-byte SHA-1 hash)
// ============================================================================

/// A 20-byte score (SHA-1 hash)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Score(pub [u8; 20]);

impl Score {
    /// Create a zero score
    pub fn zero() -> Self {
        Self([0u8; 20])
    }

    /// Check if score is zero
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    /// Get score as hex string
    pub fn to_hex(&self) -> alloc::string::String {
        self.0.iter().map(|b| alloc::format!("{:02x}", b)).collect()
    }

    /// Parse score from hex string
    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 40 {
            return None;
        }
        let mut bytes = [0u8; 20];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            if chunk.len() != 2 {
                return None;
            }
            let hi = hex_char_to_nibble(chunk[0])?;
            let lo = hex_char_to_nibble(chunk[1])?;
            bytes[i] = (hi << 4) | lo;
        }
        Some(Self(bytes))
    }
}

fn hex_char_to_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Arena Management
// ============================================================================

const ARENA_MAGIC: &[u8; 8] = b"P9RSVT01";
const RECORD_LEN: usize = 28;

pub trait ArenaStorage: Send {
    fn len(&mut self) -> Result<u64, VentiError>;
    fn read_at(&mut self, offset: u64, data: &mut [u8]) -> Result<(), VentiError>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), VentiError>;
    fn truncate(&mut self, len: u64) -> Result<(), VentiError>;
    fn sync(&mut self) -> Result<(), VentiError>;
}

#[cfg(feature = "std")]
impl ArenaStorage for std::fs::File {
    fn len(&mut self) -> Result<u64, VentiError> {
        Ok(self.metadata().map_err(|_| VentiError::IoError)?.len())
    }

    fn read_at(&mut self, offset: u64, data: &mut [u8]) -> Result<(), VentiError> {
        use std::io::{Read, Seek, SeekFrom};
        self.seek(SeekFrom::Start(offset)).map_err(|_| VentiError::IoError)?;
        self.read_exact(data).map_err(|_| VentiError::IoError)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), VentiError> {
        use std::io::{Seek, SeekFrom, Write};
        self.seek(SeekFrom::Start(offset)).map_err(|_| VentiError::IoError)?;
        self.write_all(data).map_err(|_| VentiError::IoError)
    }

    fn truncate(&mut self, len: u64) -> Result<(), VentiError> {
        self.set_len(len).map_err(|_| VentiError::IoError)
    }

    fn sync(&mut self) -> Result<(), VentiError> {
        self.sync_all().map_err(|_| VentiError::IoError)
    }
}

pub struct Arena {
    storage: RefCell<Box<dyn ArenaStorage>>,
    size: u64,
    block_size: usize,
    used: u64,
    failed: bool,
}

impl Arena {
    fn open(mut storage: Box<dyn ArenaStorage>, size: u64, block_size: usize) -> Result<(Self, Vec<IndexEntry>), VentiError> {
        let mut length = storage.len()?;
        if length == 0 {
            storage.write_at(0, ARENA_MAGIC)?;
            storage.sync()?;
            length = ARENA_MAGIC.len() as u64;
        }
        let mut magic = [0; ARENA_MAGIC.len()];
        storage.read_at(0, &mut magic)?;
        if &magic != ARENA_MAGIC || length > size {
            return Err(VentiError::CorruptArena);
        }
        let mut used = magic.len() as u64;
        let mut entries = Vec::new();
        while length - used >= RECORD_LEN as u64 {
            let mut record = [0; RECORD_LEN];
            storage.read_at(used, &mut record)?;
            let score = Score(record[..20].try_into().unwrap());
            let count = u32::from_le_bytes(record[20..24].try_into().unwrap());
            let kind = BlockType::decode(u32::from_le_bytes(record[24..28].try_into().unwrap()))
                .ok_or(VentiError::CorruptArena)?;
            let offset = used + RECORD_LEN as u64;
            if count as usize > block_size {
                return Err(VentiError::CorruptArena);
            }
            if count as u64 > length - offset {
                break;
            }
            let mut data = vec![0; count as usize];
            storage.read_at(offset, &mut data)?;
            if block_score(&data) != score {
                return Err(VentiError::CorruptArena);
            }
            entries.push(IndexEntry::new(score, offset, count, kind));
            used = offset + count as u64;
        }
        if used != length {
            storage.truncate(used)?;
            storage.sync()?;
        }
        Ok((Self { storage: RefCell::new(storage), size, block_size, used, failed: false }, entries))
    }

    pub fn write_block(&mut self, score: &Score, data: &[u8], block_type: BlockType) -> Result<u64, VentiError> {
        if self.failed {
            return Err(VentiError::IoError);
        }
        if data.len() > self.block_size || data.len() > u32::MAX as usize {
            return Err(VentiError::BlockTooLarge);
        }
        let offset = self.used + RECORD_LEN as u64;
        let end = offset + data.len() as u64;
        if end > self.size {
            return Err(VentiError::ArenaFull);
        }
        let mut record = [0; RECORD_LEN];
        record[..20].copy_from_slice(&score.0);
        record[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        record[24..].copy_from_slice(&(block_type as u32).to_le_bytes());
        let storage = self.storage.get_mut();
        if let Err(error) = storage.write_at(self.used, &record)
            .and_then(|()| storage.write_at(offset, data))
            .and_then(|()| storage.sync())
        {
            self.failed = storage.truncate(self.used).and_then(|()| storage.sync()).is_err();
            return Err(error);
        }
        self.used = end;
        Ok(offset)
    }

    pub fn read_block(&self, offset: u64, data: &mut [u8]) -> Result<(), VentiError> {
        self.storage.borrow_mut().read_at(offset, data)
    }

    fn sync(&mut self) -> Result<(), VentiError> {
        if self.failed {
            return Err(VentiError::IoError);
        }
        self.storage.get_mut().sync()
    }

    /// Get arena statistics
    pub fn stats(&self) -> ArenaStats {
        ArenaStats {
            size: self.size,
            used: self.used,
            free: self.size - self.used,
            block_size: self.block_size,
        }
    }
}

/// Arena statistics
#[derive(Debug, Clone)]
pub struct ArenaStats {
    pub size: u64,
    pub used: u64,
    pub free: u64,
    pub block_size: usize,
}

// ============================================================================
// Index Management
// ============================================================================

/// Index entry mapping score to arena location
#[derive(Debug, Clone)]
pub struct IndexEntry {
    /// Block score (20 bytes)
    pub score: Score,
    /// Arena offset
    pub offset: u64,
    /// Block size
    pub size: u32,
    /// Block type
    pub block_type: BlockType,
    /// Generation number
    pub gen: u32,
}

impl IndexEntry {
    pub fn new(score: Score, offset: u64, size: u32, block_type: BlockType) -> Self {
        Self {
            score,
            offset,
            size,
            block_type,
            gen: 0,
        }
    }

    /// Arena offset of this block
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Block generation number
    pub fn generation(&self) -> u32 {
        self.gen
    }
}

/// Memory index for fast lookups
pub struct Index {
    /// Index entries (in-memory)
    entries: RefCell<Vec<IndexEntry>>,
    /// Index file path
    path: String,
    /// Index size
    size: AtomicU64,
}

impl Index {
    /// Create a new index
    pub fn new(path: &str) -> Self {
        Self {
            entries: RefCell::new(Vec::new()),
            path: path.to_string(),
            size: AtomicU64::new(0),
        }
    }

    /// Insert a new entry
    pub fn insert(&self, entry: IndexEntry) {
        // Check if score already exists (should not happen in Venti)
        let mut entries = self.entries.borrow_mut();
        for e in entries.iter_mut() {
            if e.score == entry.score && e.block_type == entry.block_type {
                // Score already exists - this is an error in Venti
                return;
            }
        }
        entries.push(entry);
        self.size.fetch_add(1, Ordering::SeqCst);
    }

    /// Lookup a score
    pub fn lookup(&self, score: &Score) -> Option<IndexEntry> {
        let entries = self.entries.borrow();
        for e in entries.iter() {
            if &e.score == score {
                return Some(e.clone());
            }
        }
        None
    }

    fn lookup_typed(&self, score: &Score, kind: BlockType) -> Option<IndexEntry> {
        self.entries.borrow().iter().find(|entry| entry.score == *score && entry.block_type == kind).cloned()
    }

    /// Get all entries
    pub fn entries(&self) -> Vec<IndexEntry> {
        self.entries.borrow().clone()
    }

    /// Get index statistics
    pub fn stats(&self) -> IndexStats {
        let entries = self.entries.borrow();
        IndexStats {
            count: entries.len() as u64,
            path: self.path.clone(),
        }
    }
}

/// Index statistics
#[derive(Debug, Clone)]
pub struct IndexStats {
    pub count: u64,
    pub path: String,
}

// ============================================================================
// Cache
// ============================================================================

/// Cache entry
pub struct CacheEntry {
    /// Score
    pub score: Score,
    /// Data
    pub data: Vec<u8>,
    /// Block type
    pub block_type: BlockType,
    /// Reference count
    pub refcount: AtomicU64,
}

impl CacheEntry {
    pub fn new(score: Score, data: Vec<u8>, block_type: BlockType) -> Self {
        Self {
            score,
            data,
            block_type,
            refcount: AtomicU64::new(1),
        }
    }

    pub fn inc_ref(&self) {
        self.refcount.fetch_add(1, Ordering::SeqCst);
    }

    pub fn dec_ref(&self) -> u64 {
        self.refcount.fetch_sub(1, Ordering::SeqCst)
    }
}

/// Block cache
pub struct VentiCache {
    /// Maximum cache size
    max_size: usize,
    /// Current size
    current_size: AtomicU64,
    /// Cache entries
    entries: RefCell<Vec<Option<Arc<CacheEntry>>>>,
}

impl VentiCache {
    pub fn new(max_size: usize) -> Self {
        Self {
            max_size,
            current_size: AtomicU64::new(0),
            entries: RefCell::new(Vec::new()),
        }
    }

    /// Get a cached block
    pub fn get(&self, score: &Score) -> Option<Arc<CacheEntry>> {
        let entries = self.entries.borrow();
        for entry in entries.iter() {
            if let Some(ref e) = entry {
                if &e.score == score {
                    e.inc_ref();
                    return Some(Arc::clone(entry.as_ref().unwrap()));
                }
            }
        }
        None
    }

    /// Insert a block into the cache
    pub fn insert(&self, score: Score, data: Vec<u8>, block_type: BlockType) {
        if data.is_empty() || data.len() > self.max_size {
            return;
        }
        self.evict(self.max_size - data.len());
        self.current_size.fetch_add(data.len() as u64, Ordering::SeqCst);
        let entry = Arc::new(CacheEntry::new(score, data, block_type));
        self.entries.borrow_mut().push(Some(entry));
    }

    /// Evict entries to free memory
    pub fn evict(&self, target_size: usize) {
        let mut entries = self.entries.borrow_mut();
        let mut i = 0;
        while i < entries.len() {
            if self.current_size.load(Ordering::SeqCst) <= target_size as u64 {
                break;
            }
            if let Some(ref entry) = entries[i] {
                let size = entry.data.len() as u64;
                self.current_size.fetch_sub(size, Ordering::SeqCst);
                entries[i] = None;
            }
            i += 1;
        }
        entries.retain(|e| e.is_some());
    }

    /// Maximum cache size in bytes
    pub fn max_size(&self) -> usize {
        self.max_size
    }
}

// ============================================================================
// Venti Server
// ============================================================================

/// Venti server state
pub struct VentiServer {
    /// Configuration
    config: VentiServerConfig,
    /// Arena
    arena: RefCell<Option<Arena>>,
    #[cfg(all(feature = "std", unix))]
    native: RefCell<Option<native::NativeArena>>,
    /// Index
    index: Index,
    /// Cache
    cache: VentiCache,
    /// Statistics
    read_count: AtomicU64,
    write_count: AtomicU64,
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
}

impl VentiServer {
    /// Create a new Venti server
    pub fn new(config: VentiServerConfig) -> Self {
        Self {
            arena: RefCell::new(None),
            #[cfg(all(feature = "std", unix))]
            native: RefCell::new(None),
            index: Index::new(&config.index_path),
            cache: VentiCache::new(config.max_cache_size),
            config,
            read_count: AtomicU64::new(0),
            write_count: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
        }
    }

    /// Open the arena file and reconstruct its index from the durable records.
    #[cfg(feature = "std")]
    pub fn init(&mut self) -> Result<(), VentiError> {
        #[cfg(unix)]
        if self.native.get_mut().is_some() {
            return Ok(());
        }
        if self.arena.get_mut().is_some() {
            return Ok(());
        }
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(&self.config.arena_path).map_err(|_| VentiError::IoError)?;
        file.try_lock().map_err(|_| VentiError::IoError)?;
        #[cfg(unix)]
        if native::NativeArena::detect(&file)? {
            *self.native.get_mut() = Some(native::NativeArena::open(file, self.config.max_block_size, true)?);
            return Ok(());
        }
        self.init_with_storage(Box::new(file))
    }

    #[cfg(feature = "std")]
    pub fn init_read_only(&mut self) -> Result<(), VentiError> {
        #[cfg(unix)]
        if self.native.get_mut().is_some() {
            return Ok(());
        }
        if self.arena.get_mut().is_some() {
            return Ok(());
        }
        let file = std::fs::File::open(&self.config.arena_path).map_err(|_| VentiError::IoError)?;
        file.try_lock_shared().map_err(|_| VentiError::IoError)?;
        #[cfg(unix)]
        if native::NativeArena::detect(&file)? {
            *self.native.get_mut() = Some(native::NativeArena::open(file, self.config.max_block_size, false)?);
            return Ok(());
        }
        self.init_with_storage(Box::new(file))
    }

    #[cfg(all(feature = "std", unix))]
    pub fn open_native_index(&mut self, paths: &[&std::path::Path]) -> std::io::Result<()> {
        self.native.get_mut().as_mut()
            .ok_or_else(|| std::io::Error::other("disk index requires a native Venti arena"))?
            .open_index(paths)
    }

    #[cfg(not(feature = "std"))]
    pub fn init(&mut self) -> Result<(), VentiError> {
        self.arena.get_mut().as_ref().map(|_| ()).ok_or(VentiError::NotInitialized)
    }

    pub fn init_with_storage(&mut self, storage: Box<dyn ArenaStorage>) -> Result<(), VentiError> {
        #[cfg(all(feature = "std", unix))]
        if self.native.get_mut().is_some() {
            return Ok(());
        }
        if self.arena.get_mut().is_some() {
            return Ok(());
        }
        let (arena, entries) = Arena::open(storage, 1024 * 1024 * 1024, self.config.max_block_size)?;
        for entry in entries {
            self.index.insert(entry);
        }
        *self.arena.get_mut() = Some(arena);
        Ok(())
    }

    /// Read a block by score
    pub fn read(&self, score: &Score) -> Result<Vec<u8>, VentiError> {
        self.read_block(score, None)
    }

    pub fn read_typed(&self, score: &Score, kind: BlockType) -> Result<Vec<u8>, VentiError> {
        self.read_block(score, Some(kind))
    }

    fn read_block(&self, score: &Score, kind: Option<BlockType>) -> Result<Vec<u8>, VentiError> {
        #[cfg(all(feature = "std", unix))]
        if let Some(arena) = self.native.borrow().as_ref() {
            let data = arena.read(score, kind)?;
            self.read_count.fetch_add(1, Ordering::SeqCst);
            self.bytes_read.fetch_add(data.len() as u64, Ordering::SeqCst);
            return Ok(data);
        }
        let entry = match kind {
            Some(kind) => self.index.lookup_typed(score, kind),
            None => self.index.lookup(score),
        }.ok_or(VentiError::ScoreNotFound)?;

        // Check cache first
        if let Some(entry) = self.cache.get(score) {
            self.read_count.fetch_add(1, Ordering::SeqCst);
            self.bytes_read.fetch_add(entry.data.len() as u64, Ordering::SeqCst);
            return Ok(entry.data.clone());
        }

        // Read from arena
        let arena = self.arena.borrow();
        let arena = arena.as_ref().ok_or(VentiError::NotInitialized)?;

        let mut data = vec![0u8; entry.size as usize];
        arena.read_block(entry.offset, &mut data)?;
        if block_score(&data) != *score {
            return Err(VentiError::CorruptArena);
        }

        // Cache the result
        self.cache.insert(*score, data.clone(), entry.block_type);

        self.read_count.fetch_add(1, Ordering::SeqCst);
        self.bytes_read.fetch_add(data.len() as u64, Ordering::SeqCst);

        Ok(data)
    }

    /// Write a block and return its score
    pub fn write(&self, data: &[u8], block_type: BlockType) -> Result<Score, VentiError> {
        // Calculate score (SHA-1 hash)
        let score = block_score(data);

        #[cfg(all(feature = "std", unix))]
        if let Some(arena) = self.native.borrow_mut().as_mut() {
            if arena.append(score, data, block_type, self.config.max_block_size)? {
                self.write_count.fetch_add(1, Ordering::SeqCst);
                self.bytes_written.fetch_add(data.len() as u64, Ordering::SeqCst);
            }
            return Ok(score);
        }

        // Check if already exists
        if self.index.lookup_typed(&score, block_type).is_some() {
            return Ok(score);
        }

        // Write to arena
        let mut arena = self.arena.borrow_mut();
        let arena = arena.as_mut().ok_or(VentiError::NotInitialized)?;
        let offset = arena.write_block(&score, data, block_type)?;

        // Update index
        let entry = IndexEntry::new(score, offset, data.len() as u32, block_type);
        self.index.insert(entry);

        self.write_count.fetch_add(1, Ordering::SeqCst);
        self.bytes_written.fetch_add(data.len() as u64, Ordering::SeqCst);

        Ok(score)
    }

    /// Get server statistics
    pub fn stats(&self) -> VentiServerStats {
        let arena_stats = self.arena.borrow().as_ref().map(|a| a.stats());
        let index_stats = self.index.stats();
        
        VentiServerStats {
            arena: arena_stats,
            index: index_stats,
            read_count: self.read_count.load(Ordering::SeqCst),
            write_count: self.write_count.load(Ordering::SeqCst),
            bytes_read: self.bytes_read.load(Ordering::SeqCst),
            bytes_written: self.bytes_written.load(Ordering::SeqCst),
        }
    }

    /// Flush the arena to storage.
    pub fn sync(&mut self) -> Result<(), VentiError> {
        #[cfg(all(feature = "std", unix))]
        if let Some(arena) = self.native.get_mut() {
            return arena.sync();
        }
        self.arena.get_mut().as_mut().ok_or(VentiError::NotInitialized)?.sync()
    }
}

#[allow(deprecated)]
fn block_score(data: &[u8]) -> Score {
    Score(plan9_security::sha1::hash(data))
}

/// Venti server statistics
#[derive(Debug, Clone)]
pub struct VentiServerStats {
    pub arena: Option<ArenaStats>,
    pub index: IndexStats,
    pub read_count: u64,
    pub write_count: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

// ============================================================================
// Venti Protocol Types
// ============================================================================

/// Venti RPC message types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    /// Ping
    Ping = 0,
    /// Read request
    Read = 1,
    /// Write request
    Write = 2,
    /// Read response
    ReadResponse = 3,
    /// Write response
    WriteResponse = 4,
    /// Error
    Error = 5,
}

/// Venti packet
#[derive(Debug, Clone)]
pub struct VentiPacket {
    /// Message type
    pub msg_type: MsgType,
    /// Tag for matching requests/responses
    pub tag: u16,
    /// Packet data
    pub data: Vec<u8>,
}

impl VentiPacket {
    pub fn new_read(tag: u16, score: Score) -> Self {
        let mut data = Vec::with_capacity(20);
        data.extend_from_slice(&score.0);
        
        Self {
            msg_type: MsgType::Read,
            tag,
            data,
        }
    }

    pub fn new_write(tag: u16, score: Score, data: &[u8], block_type: BlockType) -> Self {
        let mut packet_data = Vec::with_capacity(24 + data.len());
        packet_data.extend_from_slice(&score.0);
        packet_data.extend_from_slice(&(data.len() as u32).to_le_bytes());
        packet_data.extend_from_slice(&(block_type as u32).to_le_bytes());
        packet_data.extend_from_slice(data);
        
        Self {
            msg_type: MsgType::Write,
            tag,
            data: packet_data,
        }
    }

    pub fn read_score(&self) -> Option<Score> {
        if self.data.len() < 20 {
            return None;
        }
        let mut score = [0u8; 20];
        score.copy_from_slice(&self.data[..20]);
        Some(Score(score))
    }
}

// ============================================================================
// Errors
// ============================================================================

/// Venti server errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VentiError {
    /// Arena is full
    ArenaFull,
    BlockTooLarge,
    ReadOnly,
    CorruptArena,
    /// Score not found
    ScoreNotFound,
    /// Not initialized
    NotInitialized,
    /// Invalid packet
    InvalidPacket,
    /// IO error
    IoError,
    /// Protocol error
    ProtocolError,
}

impl core::fmt::Display for VentiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VentiError::ArenaFull => write!(f, "arena is full"),
            VentiError::BlockTooLarge => write!(f, "block is too large"),
            VentiError::ReadOnly => write!(f, "read only"),
            VentiError::CorruptArena => write!(f, "invalid arena record"),
            VentiError::ScoreNotFound => write!(f, "score not found"),
            VentiError::NotInitialized => write!(f, "server not initialized"),
            VentiError::InvalidPacket => write!(f, "invalid packet"),
            VentiError::IoError => write!(f, "I/O error"),
            VentiError::ProtocolError => write!(f, "protocol error"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_score_hex() {
        let score = Score([0xde, 0xad, 0xbe, 0xef, 0xff, 0xfe, 0xfd, 0xfc, 
                           0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4,
                           0xf3, 0xf2, 0xf1, 0xf0]);
        let hex = score.to_hex();
        assert_eq!(hex, "deadbeeffffefdfcfbfaf9f8f7f6f5f4f3f2f1f0");
    }

    #[test]
    fn test_score_parse_hex() {
        let score = Score::from_hex("deadbeeffffefdfcfbfaf9f8f7f6f5f4f3f2f1f0").unwrap();
        assert_eq!(score.0[0], 0xde);
        assert_eq!(score.0[19], 0xf0);
    }

    #[test]
    fn test_block_type() {
        assert_eq!(BlockType::from_u32(0), BlockType::Data);
        assert_eq!(BlockType::from_u32(1), BlockType::Pointer);
        assert_eq!(BlockType::from_u32(2), BlockType::Root);
    }

    #[cfg(feature = "std")]
    #[test]
    fn arena_reopens_recovers_partial_tail_and_rejects_corruption() {
        use std::io::{Seek, SeekFrom, Write};

        let path = std::env::temp_dir().join(alloc::format!("plan9-venti-{}.arena", std::process::id()));
        let config = VentiServerConfig { arena_path: path.to_str().unwrap().into(), ..Default::default() };
        let score;
        let empty;
        {
            let mut server = VentiServer::new(config.clone());
            server.init().unwrap();
            score = server.write(b"abc", BlockType::Data).unwrap();
            empty = server.write(b"", BlockType::Data).unwrap();
            assert_eq!(score.to_hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");
            assert_eq!(server.write(b"abc", BlockType::Data).unwrap(), score);
            assert_eq!(server.stats().index.count, 2);
            server.sync().unwrap();
        }
        let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"interrupted record").unwrap();
        drop(file);
        {
            let mut server = VentiServer::new(config.clone());
            server.init().unwrap();
            assert_eq!(server.read(&score).unwrap(), b"abc");
            assert!(server.read(&empty).unwrap().is_empty());
            assert_eq!(server.stats().arena.unwrap().used, std::fs::metadata(&path).unwrap().len());
        }
        let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start((ARENA_MAGIC.len() + RECORD_LEN) as u64)).unwrap();
        file.write_all(b"X").unwrap();
        drop(file);
        assert!(matches!(VentiServer::new(config).init(), Err(VentiError::CorruptArena)));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_venti_cache() {
        let cache = VentiCache::new(1024);
        let score = Score::zero();
        cache.insert(score, vec![1, 2, 3, 4], BlockType::Data);
        
        let entry = cache.get(&score);
        assert!(entry.is_some());
    }
}
