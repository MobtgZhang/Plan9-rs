//! 9P Server Implementation
//!
//! Implements a complete 9P server that handles all protocol messages.


extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::dirread::{DirReader, file_stat};
use crate::hasperm::{READ, WRITE, EXECUTE, check_permission};
use crate::net::protocol::{P9Msg, P9Codec, P9Error, Qid, Stat};
use crate::p9session::{FidEntry, OpenMode, P9Session, SessionState, MAX_FIDS};
use crate::tree::{File, FileMode, Tree, TreeError, current_time};

#[cfg(test)]
#[path = "p9server_tests.rs"]
mod tests;

const IO_HEADER: u32 = 24;
const MAX_FILE_SIZE: usize = 64 * 1024 * 1024;
const OTRUNC: u8 = 0x10;
const OCEXEC: u8 = 0x20;
const ORCLOSE: u8 = 0x40;
const FILE_PERMISSIONS: u32 = FileMode::DIR | FileMode::APPEND | FileMode::EXCL | 0o777;

// ============================================================================
// Config and Stats
// ============================================================================

/// 9P server configuration
#[derive(Debug, Clone)]
pub struct P9ServerConfig {
    /// Maximum message size
    pub max_msize: u32,
    /// Root path
    pub root_path: String,
    /// Default user
    pub default_user: String,
    /// Use the configured user for every attach on a trusted local transport.
    pub fixed_user: bool,
    pub max_fids: usize,
    pub max_file_size: usize,
    /// Enable dotl extensions
    pub enable_dotl: bool,
    /// Enable locking extensions
    pub enable_locking: bool,
}

impl Default for P9ServerConfig {
    fn default() -> Self {
        Self {
            max_msize: 65536,
            root_path: "/".to_string(),
            default_user: "none".to_string(),
            fixed_user: false,
            max_fids: MAX_FIDS,
            max_file_size: MAX_FILE_SIZE,
            enable_dotl: false,
            enable_locking: false,
        }
    }
}

/// 9P server statistics
#[derive(Debug, Clone, Default)]
pub struct P9ServerStats {
    /// Total requests handled
    pub total_requests: u64,
    /// Requests by type
    pub attach_count: u64,
    pub walk_count: u64,
    pub open_count: u64,
    pub read_count: u64,
    pub write_count: u64,
    pub create_count: u64,
    pub stat_count: u64,
}

/// P9Server type alias for P9ServerImpl
pub type P9Server = P9ServerImpl;

// ============================================================================
// 9P Server Implementation
// ============================================================================

/// 9P server errors
#[derive(Debug)]
pub enum ServerError {
    IoError,
    NotFound,
    PermissionDenied,
    AlreadyExists,
    IsDirectory,
    NotDirectory,
    InvalidPath,
    FileTooLarge,
    NoSpace,
    AuthFailed,
    LockFailed,
    P9Error(P9Error),
    Message(String),
}

impl From<&str> for ServerError {
    fn from(s: &str) -> Self {
        Self::Message(s.into())
    }
}

impl From<String> for ServerError {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

impl From<P9Error> for ServerError {
    fn from(e: P9Error) -> Self {
        ServerError::P9Error(e)
    }
}

impl From<TreeError> for ServerError {
    fn from(error: TreeError) -> Self {
        Self::Message(error.to_string())
    }
}

impl ServerError {
    fn name(&self) -> &str {
        match self {
            Self::IoError => "I/O error",
            Self::NotFound => "file does not exist",
            Self::PermissionDenied => "permission denied",
            Self::AlreadyExists => "file already exists",
            Self::IsDirectory => "is a directory",
            Self::NotDirectory => "not a directory",
            Self::InvalidPath => "invalid path",
            Self::FileTooLarge => "file too large",
            Self::NoSpace => "no space",
            Self::AuthFailed => "authentication not required",
            Self::LockFailed => "file is locked",
            Self::P9Error(P9Error(22)) => "invalid or duplicate fid",
            Self::P9Error(P9Error(24)) => "too many fids",
            Self::P9Error(_) => "bad 9P request",
            Self::Message(message) => message,
        }
    }
}

impl From<core::convert::Infallible> for ServerError {
    fn from(_: core::convert::Infallible) -> Self {
        ServerError::IoError
    }
}

/// 9P server implementation
pub struct P9ServerImpl {
    /// Session
    session: P9Session,
    tree: Arc<Tree>,
    config: P9ServerConfig,
    /// Maximum message size
    max_msize: u32,
    /// Supported protocol versions
    pub supported_versions: Vec<String>,
}

impl Default for P9ServerImpl {
    fn default() -> Self {
        Self::new(65536)
    }
}

impl P9ServerImpl {
    pub fn new(max_msize: u32) -> Self {
        let config = P9ServerConfig { max_msize, ..P9ServerConfig::default() };
        Self::with_tree(config, Tree::new_default())
    }

    pub fn with_tree(config: P9ServerConfig, tree: Arc<Tree>) -> Self {
        let max_msize = config.max_msize.max(256);
        Self {
            session: P9Session::with_fid_limit(max_msize, config.max_fids),
            supported_versions: vec!["9P2000".into()],
            max_msize,
            config,
            tree,
        }
    }

    pub fn session(&self) -> &P9Session {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut P9Session {
        &mut self.session
    }

    pub fn handle_message(&mut self, msg: P9Msg) -> Result<P9Msg, ServerError> {
        if let P9Msg::TVersion { tag, msize, version } = msg {
            self.reset();
            let msize = msize.min(self.max_msize);
            if msize < 256 {
                return Err("message size too small".into());
            }
            let version = if version.starts_with("9P2000") {
                self.session.negotiate_version("9P2000", msize)?.1
            } else {
                "unknown".into()
            };
            return Ok(P9Msg::RVersion { tag, msize, version });
        }
        if self.session.state == SessionState::New {
            return Err("version not negotiated".into());
        }

        match msg {
            P9Msg::TAuth { .. } => Err(ServerError::AuthFailed),
            P9Msg::TAttach { tag, fid, afid, uname, aname } => {
                if afid != u32::MAX {
                    return Err(ServerError::AuthFailed);
                }
                if !aname.is_empty() && aname != self.config.root_path {
                    return Err(ServerError::InvalidPath);
                }
                let file = self.tree.root();
                let qid = file_qid(&file);
                let mut entry = FidEntry::new(fid, qid);
                entry.file = Some(file);
                entry.user = if self.config.fixed_user || uname.is_empty() {
                    self.config.default_user.clone()
                } else {
                    uname
                };
                self.session.fid_pool.alloc(entry)?;
                self.session.root_qid = Some(qid);
                self.session.state = SessionState::Attached;
                Ok(P9Msg::RAttach { tag, qid })
            }
            P9Msg::TWalk { tag, fid, new_fid, names } => self.walk(tag, fid, new_fid, &names),
            P9Msg::TOpen { tag, fid, mode } => {
                let (entry, file) = self.lookup(fid)?;
                if entry.mode != OpenMode::NotOpen {
                    return Err("fid already open".into());
                }
                let (open_mode, access) = parse_mode(mode, file.is_dir())?;
                require_permission(&file, &entry.user, access)?;
                if mode & ORCLOSE != 0 {
                    self.require_remove(&file, &entry.user)?;
                }
                let file_mode = file.dir.borrow().mode.0;
                if file_mode & FileMode::EXCL != 0 && file.open_count.load(Ordering::Relaxed) != 0 {
                    return Err(ServerError::LockFailed);
                }
                if mode & OTRUNC != 0 && file_mode & FileMode::APPEND == 0 {
                    file.data.borrow_mut().clear();
                    changed(&file, &entry.user, Some(0));
                }
                let (qid, iounit) = self.open(fid, file, mode, open_mode)?;
                Ok(P9Msg::ROpen { tag, qid, iounit })
            }
            P9Msg::TCreate { tag, fid, name, mode, perm } => {
                let (entry, parent) = self.lookup(fid)?;
                if entry.mode != OpenMode::NotOpen {
                    return Err("fid already open".into());
                }
                if !parent.is_dir() {
                    return Err(ServerError::NotDirectory);
                }
                if perm & !FILE_PERMISSIONS != 0 {
                    return Err("unsupported file mode".into());
                }
                let mode = u8::try_from(mode).map_err(|_| "invalid open mode")?;
                let (open_mode, _) = parse_mode(mode, perm & FileMode::DIR != 0)?;
                require_permission(&parent, &entry.user, WRITE)?;
                let mask = if perm & FileMode::DIR != 0 { 0o777 } else { 0o666 };
                let perm = perm & (!mask | parent.dir.borrow().mode.0);
                let file = self.tree.create(&parent, &name, &entry.user, perm)?;
                changed(&parent, &entry.user, None);
                let (qid, iounit) = self.open(fid, file, mode, open_mode)?;
                Ok(P9Msg::RCreate { tag, qid, iounit })
            }
            P9Msg::TRead { tag, fid, offset, count } => self.read(tag, fid, offset, count),
            P9Msg::TWrite { tag, fid, offset, data } => self.write(tag, fid, offset, &data),
            P9Msg::TClunk { tag, fid } => {
                let entry = self.session.fid_pool.take(fid).ok_or("unknown fid")?;
                self.release(entry);
                Ok(P9Msg::RClunk { tag })
            }
            P9Msg::TRemove { tag, fid } => {
                let mut entry = self.session.fid_pool.take(fid).ok_or("unknown fid")?;
                let result = entry.file.as_ref().ok_or(ServerError::NotFound)
                    .and_then(|file| self.remove(file, &entry.user));
                entry.remove_on_close = false;
                self.release(entry);
                result?;
                Ok(P9Msg::RRemove { tag })
            }
            P9Msg::TStat { tag, fid } => {
                let (_, file) = self.lookup(fid)?;
                let stat = file_stat(&file.dir.borrow());
                Ok(P9Msg::RStat { tag, stat })
            }
            P9Msg::TWStat { tag, fid, stat } => {
                self.wstat(fid, stat)?;
                Ok(P9Msg::RWStat { tag })
            }
            P9Msg::TFlush { tag, .. } => Ok(P9Msg::RFlush { tag }),
            _ => Err("unsupported 9P message".into()),
        }
    }

    fn lookup(&self, fid: u32) -> Result<(&FidEntry, Arc<File>), ServerError> {
        let entry = self.session.get_fid(u64::from(fid)).ok_or("unknown fid")?;
        let file = entry.file.clone().ok_or(ServerError::NotFound)?;
        Ok((entry, file))
    }

    fn entry_mut(&mut self, fid: u32) -> Result<&mut FidEntry, ServerError> {
        self.session.get_fid_mut(u64::from(fid)).ok_or_else(|| "unknown fid".into())
    }

    fn walk(&mut self, tag: u16, fid: u32, new_fid: u32, names: &[String]) -> Result<P9Msg, ServerError> {
        if names.len() > 16 || 9 + names.len() * 13 > self.session.msize as usize {
            return Err("too many walk elements".into());
        }
        let (entry, mut file) = self.lookup(fid)?;
        if entry.mode != OpenMode::NotOpen {
            return Err("cannot walk open fid".into());
        }
        if new_fid == u32::MAX || (new_fid != fid && self.session.fid_pool.exists(new_fid)) {
            return Err("invalid or duplicate fid".into());
        }
        let mut qids = Vec::with_capacity(names.len());
        for name in names {
            let next = walk_one(&file, &entry.user, name);
            match next {
                Ok(next) => {
                    qids.push(file_qid(&next));
                    file = next;
                }
                Err(error) if qids.is_empty() => return Err(error),
                Err(_) => return Ok(P9Msg::RWalk { tag, qids }),
            }
        }
        let qid = file_qid(&file);
        if new_fid == fid {
            let entry = self.entry_mut(fid)?;
            entry.file = Some(file);
            entry.qid = qid;
        } else {
            let mut new_entry = entry.clone_as(new_fid);
            new_entry.file = Some(file);
            new_entry.qid = qid;
            self.session.fid_pool.alloc(new_entry)?;
        }
        Ok(P9Msg::RWalk { tag, qids })
    }

    fn open(&mut self, fid: u32, file: Arc<File>, mode: u8, open_mode: OpenMode) -> Result<(Qid, u32), ServerError> {
        let qid = file_qid(&file);
        let iounit = self.session.msize - IO_HEADER;
        let entry = self.entry_mut(fid)?;
        file.open_count.fetch_add(1, Ordering::Relaxed);
        entry.directory = file.is_dir().then(|| DirReader::new(file.clone()));
        entry.file = Some(file);
        entry.remove_on_close = mode & ORCLOSE != 0;
        entry.mode = open_mode;
        entry.iounit = iounit;
        entry.qid = qid;
        Ok((qid, iounit))
    }

    fn read(&mut self, tag: u16, fid: u32, offset: u64, count: u32) -> Result<P9Msg, ServerError> {
        let (entry, file) = self.lookup(fid)?;
        if !matches!(entry.mode, OpenMode::Read | OpenMode::ReadWrite | OpenMode::Execute) {
            return Err("fid not open for reading".into());
        }
        if offset > i64::MAX as u64 {
            return Err("invalid offset".into());
        }
        let count = count.min(entry.iounit) as usize;
        let data = if file.is_dir() {
            let entry = self.entry_mut(fid)?;
            if offset != 0 && offset != entry.offset {
                return Err("invalid directory offset".into());
            }
            if offset == 0 {
                entry.directory = Some(DirReader::new(file.clone()));
            }
            let mut data = vec![0; count];
            let len = entry.directory.as_mut().ok_or(ServerError::IoError)?.read(&mut data);
            data.truncate(len);
            entry.offset = offset + len as u64;
            data
        } else {
            let bytes = file.data.borrow();
            let start = offset.min(bytes.len() as u64) as usize;
            bytes[start..start + count.min(bytes.len() - start)].to_vec()
        };
        file.dir.borrow_mut().atime = current_time();
        Ok(P9Msg::RRead { tag, data })
    }

    fn write(&self, tag: u16, fid: u32, offset: u64, bytes: &[u8]) -> Result<P9Msg, ServerError> {
        let (entry, file) = self.lookup(fid)?;
        if !matches!(entry.mode, OpenMode::Write | OpenMode::ReadWrite) {
            return Err("fid not open for writing".into());
        }
        if offset > i64::MAX as u64 {
            return Err("invalid offset".into());
        }
        let bytes = &bytes[..bytes.len().min(entry.iounit as usize)];
        if !bytes.is_empty() {
            let mut data = file.data.borrow_mut();
            let start = if file.dir.borrow().mode.0 & FileMode::APPEND != 0 {
                data.len()
            } else {
                self.checked_length(offset)?
            };
            let end = self.checked_length(start as u64 + bytes.len() as u64)?;
            if end > data.len() {
                self.reserve_data(&mut data, end)?;
                data.resize(end, 0);
            }
            data[start..end].copy_from_slice(bytes);
            changed(&file, &entry.user, Some(data.len() as u64));
        }
        Ok(P9Msg::RWrite { tag, count: bytes.len() as u32 })
    }

    fn require_remove(&self, file: &File, user: &str) -> Result<Arc<File>, ServerError> {
        let parent = file.parent().ok_or(ServerError::PermissionDenied)?;
        require_permission(&parent, user, WRITE)?;
        Ok(parent)
    }

    fn remove(&self, file: &Arc<File>, user: &str) -> Result<(), ServerError> {
        let parent = self.require_remove(file, user)?;
        self.tree.remove(file)?;
        changed(&parent, user, None);
        Ok(())
    }

    fn release(&self, entry: FidEntry) {
        if let Some(file) = entry.file {
            if entry.mode != OpenMode::NotOpen {
                file.open_count.fetch_sub(1, Ordering::Relaxed);
            }
            if entry.remove_on_close {
                let _ = self.remove(&file, &entry.user);
            }
        }
    }

    fn reset(&mut self) {
        let mut previous = core::mem::replace(&mut self.session,
            P9Session::with_fid_limit(self.max_msize, self.config.max_fids));
        for entry in previous.fid_pool.drain() {
            self.release(entry);
        }
    }

    fn wstat(&self, fid: u32, stat: Stat) -> Result<(), ServerError> {
        let (entry, file) = self.lookup(fid)?;
        if stat.kind != u16::MAX || stat.dev != u32::MAX
            || stat.qid != Qid::new(u64::MAX, u32::MAX, u8::MAX)
            || !stat.uid.is_empty() || !stat.muid.is_empty() || stat.atime != u32::MAX
        {
            return Err("attempt to change a read-only stat field".into());
        }
        let old = file.dir.borrow();
        let mode = (stat.mode != u32::MAX).then_some(stat.mode);
        let mtime = (stat.mtime != u32::MAX).then_some(stat.mtime);
        let length = (stat.length != u64::MAX).then_some(stat.length);
        if (mode.is_some() || mtime.is_some() || !stat.gid.is_empty()) && entry.user != old.uid {
            return Err(ServerError::PermissionDenied);
        }
        if !stat.gid.is_empty() && stat.gid != old.gid && stat.gid != entry.user {
            return Err(ServerError::PermissionDenied);
        }
        if mode.is_some_and(|mode| mode & !FILE_PERMISSIONS != 0 || (mode ^ old.mode.0) & FileMode::DIR != 0) {
            return Err("invalid file mode".into());
        }
        if length.is_some() && old.mode.0 & (FileMode::DIR | FileMode::APPEND) != 0 {
            return Err("cannot change file length".into());
        }
        let rename = !stat.name.is_empty() && stat.name != old.name;
        drop(old);

        let mut data = file.data.borrow_mut();
        let new_length = if let Some(length) = length {
            require_permission(&file, &entry.user, WRITE)?;
            let length = self.checked_length(length)?;
            self.reserve_data(&mut data, length)?;
            Some(length)
        } else {
            None
        };
        if rename {
            let parent = self.require_remove(&file, &entry.user)?;
            self.tree.rename(&file, &stat.name)?;
            changed(&parent, &entry.user, None);
        }
        if let Some(length) = new_length {
            data.resize(length, 0);
        }
        if rename || mode.is_some() || length.is_some() || mtime.is_some() || !stat.gid.is_empty() {
            changed(&file, &entry.user, length);
            let mut dir = file.dir.borrow_mut();
            if let Some(mode) = mode {
                dir.mode = FileMode(mode);
                dir.qid.qtype = (mode >> 24) as u8;
            }
            if let Some(mtime) = mtime {
                dir.mtime = mtime;
            }
            if !stat.gid.is_empty() {
                dir.gid = stat.gid;
            }
        }
        Ok(())
    }

    fn checked_length(&self, length: u64) -> Result<usize, ServerError> {
        if length > self.config.max_file_size.min(MAX_FILE_SIZE) as u64 {
            return Err(ServerError::FileTooLarge);
        }
        Ok(length as usize)
    }

    fn reserve_data(&self, data: &mut Vec<u8>, length: usize) -> Result<(), ServerError> {
        if length <= data.capacity() {
            return Ok(());
        }
        let limit = self.config.max_file_size.min(MAX_FILE_SIZE);
        let capacity = length.max(data.capacity().saturating_mul(2).min(limit));
        data.try_reserve_exact(capacity - data.len()).map_err(|_| ServerError::NoSpace)
    }
}

impl Drop for P9ServerImpl {
    fn drop(&mut self) {
        self.reset();
    }
}

fn file_qid(file: &File) -> Qid {
    let qid = file.dir.borrow().qid;
    Qid::new(qid.path, qid.version, qid.qtype)
}

fn require_permission(file: &File, user: &str, bits: u8) -> Result<(), ServerError> {
    if check_permission(file, user, user, bits).as_bool() {
        Ok(())
    } else {
        Err(ServerError::PermissionDenied)
    }
}

fn walk_one(file: &Arc<File>, user: &str, name: &str) -> Result<Arc<File>, ServerError> {
    if !file.is_dir() {
        return Err(ServerError::NotDirectory);
    }
    require_permission(file, user, EXECUTE)?;
    match name {
        "." => Ok(file.clone()),
        ".." => Ok(file.parent().unwrap_or_else(|| file.clone())),
        _ => file.child(name).ok_or(ServerError::NotFound),
    }
}

fn parse_mode(mode: u8, directory: bool) -> Result<(OpenMode, u8), ServerError> {
    if mode & !(3 | OTRUNC | OCEXEC | ORCLOSE) != 0 {
        return Err("invalid open mode".into());
    }
    if directory && mode & (3 | OTRUNC) != 0 {
        return Err(ServerError::IsDirectory);
    }
    let (open_mode, access) = match mode & 3 {
        0 => (OpenMode::Read, READ),
        1 => (OpenMode::Write, WRITE),
        2 => (OpenMode::ReadWrite, READ | WRITE),
        _ => (OpenMode::Execute, EXECUTE),
    };
    Ok((open_mode, access | if mode & OTRUNC != 0 { WRITE } else { 0 }))
}

fn changed(file: &File, user: &str, length: Option<u64>) {
    let mut dir = file.dir.borrow_mut();
    dir.qid.version = dir.qid.version.wrapping_add(1);
    dir.mtime = current_time();
    dir.muid = user.into();
    if let Some(length) = length {
        dir.length = length;
    }
}

/// Trait for 9P server transport
pub trait P9Transport {
    /// Read data from transport
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ServerError>;
    /// Write data to transport
    fn write(&mut self, buf: &[u8]) -> Result<usize, ServerError>;
}

/// Run the 9P server loop
pub fn run_server<T: P9Transport>(transport: &mut T, max_msize: u32) -> Result<(), ServerError> {
    run_connection(transport, P9Connection::new(max_msize))
}

/// Serve a configured connection until the transport reaches EOF.
pub fn run_connection<T: P9Transport>(transport: &mut T, mut connection: P9Connection) -> Result<(), ServerError> {
    run_connection_with(transport, &mut connection, P9ServerImpl::handle_message)
}

pub fn run_connection_with<T: P9Transport>(
    transport: &mut T,
    connection: &mut P9Connection,
    mut handle: impl FnMut(&mut P9ServerImpl, P9Msg) -> Result<P9Msg, ServerError>,
) -> Result<(), ServerError> {
    loop {
        let mut header = [0; 4];
        let first = transport.read(&mut header)?;
        if first == 0 {
            return Ok(());
        }
        read_exact(transport, header.get_mut(first..).ok_or(ServerError::IoError)?)?;
        let size = u32::from_le_bytes(header);
        if !(7..=connection.server.max_msize).contains(&size) {
            return Err("invalid message size".into());
        }
        let mut frame = vec![0; size as usize];
        frame[..4].copy_from_slice(&header);
        read_exact(transport, &mut frame[4..])?;
        let response = connection.handle_data_with(&frame, &mut handle)?;
        let mut remaining = response.as_slice();
        while !remaining.is_empty() {
            let count = transport.write(remaining)?;
            if count == 0 || count > remaining.len() {
                return Err(ServerError::IoError);
            }
            remaining = &remaining[count..];
        }
    }
}

fn read_exact<T: P9Transport>(transport: &mut T, mut bytes: &mut [u8]) -> Result<(), ServerError> {
    while !bytes.is_empty() {
        let count = transport.read(bytes)?;
        if count == 0 || count > bytes.len() {
            return Err(ServerError::IoError);
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

// ============================================================================
// Connection Handler
// ============================================================================

/// Handle a single 9P connection
pub struct P9Connection {
    /// Server instance
    server: P9ServerImpl,
    /// Connected flag
    connected: bool,
}

impl P9Connection {
    /// Create a new connection handler
    pub fn new(max_msize: u32) -> Self {
        Self::with_server(P9ServerImpl::new(max_msize))
    }

    pub fn with_server(server: P9ServerImpl) -> Self {
        Self {
            server,
            connected: true,
        }
    }

    /// Handle incoming data
    pub fn handle_data(&mut self, data: &[u8]) -> Result<Vec<u8>, ServerError> {
        self.handle_data_with(data, P9ServerImpl::handle_message)
    }

    pub fn handle_data_with(
        &mut self,
        data: &[u8],
        handler: impl FnOnce(&mut P9ServerImpl, P9Msg) -> Result<P9Msg, ServerError>,
    ) -> Result<Vec<u8>, ServerError> {
        if !self.connected {
            return Err("connection closed".into());
        }
        if data.len() < 7 || data.len() > self.server.max_msize as usize {
            return Err("invalid message size".into());
        }
        let tag = u16::from_le_bytes([data[5], data[6]]);
        let codec = P9Codec::new();
        let result = if data.len() <= self.server.session.msize as usize || data[4] == 100 {
            codec.decode(data).map_err(ServerError::from)
                .and_then(|msg| handler(&mut self.server, msg))
        } else {
            Err("message exceeds negotiated size".into())
        };
        let limit = self.server.session.msize as usize;
        let error = match result {
            Ok(response) => match codec.encode(&response) {
                Ok(bytes) if bytes.len() <= limit => return Ok(bytes),
                Ok(_) => ServerError::from("reply exceeds negotiated size"),
                Err(error) => error.into(),
            },
            Err(error) => error,
        };
        let name = error.name();
        let mut end = name.len().min(limit - 9);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        Ok(codec.encode(&P9Msg::RError { tag, ename: name[..end].into() })?)
    }

    /// Check if connection is still active
    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// Close the connection
    pub fn close(&mut self) {
        self.connected = false;
        self.server.reset();
    }
}
