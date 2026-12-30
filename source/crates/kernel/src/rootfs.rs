//! In-memory root filesystem.
//!
//! Plan 9 boots from a root file server.  In this Rust prototype the root
//! is a RAM file system (`ramfs`) that is populated from a `cpio` archive
//! loaded by GRUB as a Multiboot2 module.  The device exposes the Plan 9
//! naming conventions (`/bin`, `/dev`, `/rc/bin`, `/usr`, ...), and can be
//! mounted as the root channel by `vfs::set_root_chan()`.

extern crate alloc;

use alloc::borrow::Cow;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::chan::chanflag::CRCLOSE;

use crate::dev::{Chan, Dev, DirEntry, Error as DevError, devtype, qidtype};
use crate::plan9_common::sync::{Mutex, Spinlock};

/// One access-control entry attached to a file.
///
/// Plan 9 models ACLs as extra `DMACL` directory entries; this prototype
/// stores the same information inline: an explicit user id plus the
/// read/write/execute bits granted to it, which are OR-ed with the
/// traditional owner/group/other bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AclEntry {
    /// User id the entry applies to.
    pub uid: u32,
    /// Granted permission bits (0o7).
    pub bits: u32,
}

/// One node in the RAM root tree.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub struct RamNode {
    /// Qid path (unique within the device).
    pub id: u64,
    /// File name (not the full path).
    pub name: String,
    /// Parent node id.
    pub parent: Option<u64>,
    /// Directory flag.
    pub is_dir: bool,
    /// Symbolic link flag. The target is stored in `data` as raw path bytes.
    pub is_symlink: bool,
    /// Permission bits (Plan 9 style).
    pub perm: u32,
    /// Owning user id.
    pub uid: u32,
    /// Owning group id.
    pub gid: u32,
    pub atime: u32,
    pub mtime: u32,
    /// Explicit per-user access-control entries.
    pub acl: Vec<AclEntry>,
    /// File contents.
    pub data: Cow<'static, [u8]>,
    pub(super) mappings: usize,
}

impl RamNode {
    fn writable_data(&mut self, length: usize) -> Result<&mut Vec<u8>, DevError> {
        if let Cow::Borrowed(contents) = self.data {
            let mut owned = Vec::new();
            owned.try_reserve_exact(length.max(contents.len())).map_err(|_| DevError::Enomem)?;
            owned.extend_from_slice(contents);
            self.data = Cow::Owned(owned);
        }
        let Cow::Owned(contents) = &mut self.data else { unreachable!() };
        if length > contents.len() {
            contents.try_reserve(length - contents.len()).map_err(|_| DevError::Enomem)?;
            contents.resize(length, 0);
        }
        Ok(contents)
    }

    fn resize_data(&mut self, length: usize) -> Result<(), DevError> {
        if length > self.data.len() {
            self.writable_data(length)?;
        } else {
            match &mut self.data {
                Cow::Borrowed(contents) => *contents = &contents[..length],
                Cow::Owned(contents) => contents.truncate(length),
            }
        }
        Ok(())
    }
}

pub(crate) struct RootFileUpdate<'a> {
    pub name: &'a str,
    pub expected: Option<&'a [u8]>,
    pub replacement: Option<(Vec<u8>, u32)>,
}

pub(crate) struct AccountHome<'a> {
    pub path: &'a str,
    pub uid: u32,
    pub gid: u32,
    pub initialize: bool,
}

/// What a caller wants to do with a file, expressed as Plan 9 permission
/// bits (4 = read, 2 = write, 1 = execute/search).
pub mod want {
    /// Read a file or list a directory.
    pub const READ: u32 = 4;
    /// Write a file or create/remove entries in a directory.
    pub const WRITE: u32 = 2;
    /// Execute a file or search a directory while walking.
    pub const EXEC: u32 = 1;
}

/// Credentials of the caller, captured once per operation.
#[derive(Clone, Debug)]
struct Caller {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

impl Caller {
    fn current() -> Self {
        match crate::proc::curproc() {
            Some(p) => Self {
                uid: p.uid,
                gid: p.gid,
                groups: p.groups.clone(),
            },
            // Kernel-context callers (boot, mount) act as the host owner.
            None => Self { uid: 0, gid: 0, groups: Vec::new() },
        }
    }

    fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.iter().any(|g| *g == gid)
    }
}

/// Plan 9-style permission check.
///
/// The owner bits apply to the file owner, the group bits to the owner's
/// primary or supplementary groups, and the remaining bits to everyone
/// else.  Explicit ACL entries are consulted as well and can only widen
/// access.  uid 0 (the host owner) is never denied.
fn permitted(node: &RamNode, who: &Caller, bits: u32) -> bool {
    if who.uid == 0 {
        return true;
    }
    let perm = node.perm & 0o777;
    let mut granted = if node.uid == who.uid {
        (perm >> 6) & 0o7
    } else if who.in_group(node.gid) {
        (perm >> 3) & 0o7
    } else {
        perm & 0o7
    };
    for entry in &node.acl {
        if entry.uid == who.uid {
            granted |= entry.bits & 0o7;
        }
    }
    granted & bits == bits
}

pub struct RootFsDev {
    pub(super) nodes: Spinlock<Vec<RamNode>>,
    pub(super) next_id: Mutex<u64>,
    read_only: AtomicBool,
}

impl RootFsDev {
    pub(crate) fn retain_mapping(&self, id: u64) -> Result<(), DevError> {
        let mut nodes = self.nodes.lock();
        let node = nodes.iter_mut().find(|node| node.id == id).ok_or(DevError::Enoent)?;
        node.mappings += 1;
        Ok(())
    }

    pub(crate) fn release_mapping(&self, id: u64) {
        let mut nodes = self.nodes.lock();
        if let Some(index) = nodes.iter().position(|node| node.id == id) {
            let node = &mut nodes[index];
            node.mappings -= 1;
            if node.mappings == 0 && node.parent.is_none() {
                nodes.remove(index);
            }
        }
    }

    pub(crate) fn mapped_read(&self, id: u64, buf: &mut [u8], offset: u64) -> Result<usize, DevError> {
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, id).ok_or(DevError::Enoent)?;
        Ok(crate::dev::read_bytes(&node.data, buf, offset))
    }

    pub(crate) fn mapped_write(&self, id: u64, buf: &[u8], offset: u64) -> Result<(), DevError> {
        self.require_writable()?;
        let mut nodes = self.nodes.lock();
        let node = nodes.iter_mut().find(|node| node.id == id).ok_or(DevError::Enoent)?;
        let start = (offset.min(node.data.len() as u64)) as usize;
        let count = buf.len().min(node.data.len() - start);
        if count != 0 {
            node.writable_data(start + count)?[start..start + count].copy_from_slice(&buf[..count]);
        }
        Ok(())
    }

    pub fn new() -> Self {
        let mut nodes = Vec::new();
        // Node 0 is `/`.
        nodes.push(RamNode {
            id: 0,
            name: "/".to_string(),
            parent: None,
            is_dir: true,
            is_symlink: false,
            perm: 0o755 | 0o40000,
            uid: 0,
            gid: 0,
            atime: 0,
            mtime: 0,
            acl: Vec::new(),
            data: Cow::Borrowed(&[]),
            mappings: 0,
        });

        let dev = Self {
            nodes: Spinlock::new(nodes),
            next_id: Mutex::new(1),
            read_only: AtomicBool::new(false),
        };

        // Standard Plan 9 root directories.
        for path in [
            "bin", "boot", "cfg", "dev", "etc", "proc", "tmp", "usr", "home",
            "adm", "env", "fd", "mnt", "n", "net", "rc", "srv",
            "lib", "lib/modules", "usr/glenda", "usr/root",
        ] {
            dev.mkdir_path(path);
        }
        dev.mkdir_path("rc/bin");
        // Everyone can write to the temporary directory (Plan 9 sets the
        // same permissions on /tmp: sticky is not modelled).
        for path in ["tmp"] {
            if let Some(id) = dev.lookup_path(path) {
                let mut nodes = dev.nodes.lock();
                if let Some(n) = nodes.iter_mut().find(|n| n.id == id) {
                    n.perm = 0o777 | 0o40000;
                }
            }
        }
        dev
    }

    /// Finish boot-time population before exposing a rescue root to init.
    pub(crate) fn seal(&self) {
        self.read_only.store(true, Ordering::Release);
    }

    fn require_writable(&self) -> Result<(), DevError> {
        if self.read_only.load(Ordering::Acquire) {
            return Err(DevError::Erofs);
        }
        Ok(())
    }

    fn new_id(&self) -> u64 {
        let mut next = self.next_id.lock();
        let id = *next;
        *next += 1;
        id
    }

    /// Resolve an absolute or slash-separated path to a node id.
    pub fn lookup_path(&self, path: &str) -> Option<u64> {
        Self::lookup(&self.nodes.lock(), path)
    }

    fn lookup(nodes: &[RamNode], path: &str) -> Option<u64> {
        let mut parent = 0u64;
        for comp in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if comp == ".." {
                parent = Self::node(nodes, parent)?.parent.unwrap_or(0);
                continue;
            }
            parent = Self::find_child(nodes, parent, comp)?.id;
        }
        Some(parent)
    }

    fn find_child<'a>(nodes: &'a [RamNode], parent: u64, name: &str) -> Option<&'a RamNode> {
        nodes.iter()
            .find(|n| n.parent == Some(parent) && n.name == name)
    }

    fn node(nodes: &[RamNode], id: u64) -> Option<&RamNode> {
        nodes.iter().find(|n| n.id == id)
    }

    pub(crate) fn read_file_data(&self, path: &str) -> Option<Vec<u8>> {
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, Self::lookup(&nodes, path)?)?;
        (!node.is_dir).then(|| node.data.to_vec())
    }

    pub(crate) fn replace_root_file(
        &self,
        path: &str,
        expected: Option<&[u8]>,
        data: Vec<u8>,
        perm: u32,
    ) -> Result<(), DevError> {
        let (directory, name) = path.rsplit_once('/').ok_or(DevError::Einval)?;
        self.update_root_files(directory, [RootFileUpdate { name, expected, replacement: Some((data, perm)) }])
    }

    pub(crate) fn update_root_files<const COUNT: usize>(
        &self,
        directory: &str,
        changes: [RootFileUpdate<'_>; COUNT],
    ) -> Result<(), DevError> {
        self.update_root_files_and_home(directory, changes, None)
    }

    pub(crate) fn update_root_files_and_home<const COUNT: usize>(
        &self,
        directory: &str,
        changes: [RootFileUpdate<'_>; COUNT],
        home: Option<AccountHome<'_>>,
    ) -> Result<(), DevError> {
        self.require_writable()?;
        let mut nodes = self.nodes.lock();
        let mut parent = 0;
        for component in directory.split('/').filter(|part| !part.is_empty()) {
            parent = nodes.iter()
                .find(|node| node.parent == Some(parent) && node.name == component && node.is_dir)
                .ok_or(DevError::Enoent)?.id;
        }
        if !nodes.iter().any(|node| node.id == parent && node.is_dir && node.uid == 0) {
            return Err(DevError::Eperm);
        }
        let mut positions = [None; COUNT];
        for (index, change) in changes.iter().enumerate() {
            let position = nodes.iter().position(|node| node.parent == Some(parent) && node.name == change.name);
            let current = position.map(|position| &nodes[position]);
            if current.is_some_and(|node| node.is_dir || node.uid != 0) {
                return Err(DevError::Eperm);
            }
            if current.map(|node| node.data.as_ref()) != change.expected {
                return Err(DevError::Eagain);
            }
            positions[index] = position;
        }
        let root = Caller { uid: 0, gid: 0, groups: Vec::new() };
        let new_home = match home {
            Some(home) => self.prepare_account_home(&nodes, home, &root)?,
            None => Vec::new(),
        };
        if new_home.iter().any(|node| node.parent == Some(parent) && changes.iter().any(|change| change.name == node.name)) {
            return Err(DevError::Eexists);
        }
        for (change, position) in changes.into_iter().zip(positions) {
            let Some((data, perm)) = change.replacement else { continue };
            if let Some(position) = position {
                let node = &mut nodes[position];
                node.data = data.into();
                node.perm = 0o100000 | perm;
                node.gid = 0;
                node.acl.clear();
            } else {
                nodes.push(self.new_node(parent, change.name, false, 0o100000 | perm, data, &root));
            }
        }
        nodes.extend(new_home);
        Ok(())
    }

    fn prepare_account_home(&self, nodes: &[RamNode], home: AccountHome<'_>, root: &Caller) -> Result<Vec<RamNode>, DevError> {
        let mut components = home.path.split('/').filter(|part| !part.is_empty()).peekable();
        if !home.path.starts_with('/') || components.peek().is_none() {
            return Err(DevError::Einval);
        }
        let owner = Caller { uid: home.uid, gid: home.gid, groups: Vec::new() };
        let mut additions = Vec::new();
        let mut parent = 0;
        while let Some(name) = components.next() {
            if matches!(name, "." | "..") {
                return Err(DevError::Einval);
            }
            let last = components.peek().is_none();
            if let Some(node) = nodes.iter().find(|node| node.parent == Some(parent) && node.name == name) {
                if !node.is_dir {
                    return Err(DevError::Enotdir);
                }
                if last {
                    if home.initialize {
                        return Err(DevError::Eexists);
                    }
                    return Ok(additions);
                }
                parent = node.id;
                continue;
            }
            let node = self.new_node(parent, name, true, 0o40755, Vec::new(), if last { &owner } else { root });
            parent = node.id;
            additions.push(node);
        }
        if home.initialize {
            let lib = self.new_node(parent, "lib", true, 0o40755, Vec::new(), &owner);
            let profile = self.new_node(
                lib.id,
                "profile",
                false,
                0o100644,
                b"path=(. /bin /usr/bin /usr/sbin)\n".to_vec(),
                &owner,
            );
            additions.extend([lib, profile]);
        }
        Ok(additions)
    }

    fn new_node(&self, parent: u64, name: &str, is_dir: bool, perm: u32, data: impl Into<Cow<'static, [u8]>>, owner: &Caller) -> RamNode {
        RamNode {
            id: self.new_id(),
            name: name.to_string(),
            parent: Some(parent),
            is_dir,
            is_symlink: false,
            perm,
            uid: owner.uid,
            gid: owner.gid,
            atime: 0,
            mtime: 0,
            acl: Vec::new(),
            data: data.into(),
            mappings: 0,
        }
    }

    /// Create every directory component of `path`.
    pub fn mkdir_path(&self, path: &str) -> u64 {
        self.mkdir_path_mode(path, 0o755)
    }

    /// `mkdir_path` with an explicit permission word for the final and any
    /// newly created intermediate directories.
    pub fn mkdir_path_mode(&self, path: &str, bits: u32) -> u64 {
        let bits = if bits & 0o777 == 0 { 0o755 } else { bits & 0o777 };
        let mut parent = 0u64;
        for comp in path.split('/').filter(|s| !s.is_empty()) {
            parent = self.mkdir_path_from(parent, comp, bits);
        }
        parent
    }

    /// Add a file at an absolute path, creating its parent directories.
    ///
    /// `perm` is the permission word from the archive (mode bits only are
    /// used); pass 0 to get the default 0o755.
    pub fn add_file(&self, path: &str, data: Vec<u8>) -> u64 {
        self.add_file_mode(path, data.into(), 0o755)
    }

    /// `add_file` with an explicit permission word.
    fn add_file_mode(&self, path: &str, data: Cow<'static, [u8]>, perm: u32) -> u64 {
        let bits = if perm & 0o777 == 0 { 0o755 } else { perm & 0o777 };
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return 0;
        }
        let mut parent = 0u64;
        for comp in &parts[..parts.len() - 1] {
            parent = self.mkdir_path_from(parent, comp, 0o755);
        }
        let name = parts[parts.len() - 1];
        let who = Caller::current();
        let mut nodes = self.nodes.lock();
        if let Some(node) = nodes.iter_mut().find(|n| n.parent == Some(parent) && n.name == name) {
            node.is_dir = false;
            node.data = data;
            node.perm = bits | 0o100000;
            return node.id;
        }
        let node = self.new_node(parent, name, false, bits | 0o100000, data, &who);
        let id = node.id;
        nodes.push(node);
        id
    }

    fn mkdir_path_from(&self, parent: u64, name: &str, bits: u32) -> u64 {
        let who = Caller::current();
        let mut nodes = self.nodes.lock();
        if let Some(node) = nodes.iter_mut().find(|n| n.parent == Some(parent) && n.name == name) {
            if !node.is_dir {
                node.is_dir = true;
                node.data = Cow::Borrowed(&[]);
                node.perm = bits | 0o40000;
            }
            return node.id;
        }
        let node = self.new_node(parent, name, true, bits | 0o40000, Vec::new(), &who);
        let id = node.id;
        nodes.push(node);
        id
    }

    fn remove_node(&self, id: u64, caller: Option<&Caller>) -> Result<(), DevError> {
        self.require_writable()?;
        let mut nodes = self.nodes.lock();
        let index = nodes.iter().position(|node| node.id == id).ok_or(DevError::Enoent)?;
        let parent = nodes[index].parent.ok_or(DevError::Eperm)?;
        if let Some(caller) = caller {
            let parent = nodes.iter().find(|node| node.id == parent).ok_or(DevError::Enoent)?;
            if !permitted(parent, caller, want::WRITE | want::EXEC) {
                return Err(DevError::Eperm);
            }
        }
        if nodes.iter().any(|node| node.parent == Some(id)) {
            return Err(DevError::Enotdir);
        }
        if nodes[index].mappings == 0 {
            nodes.remove(index);
        } else {
            nodes[index].parent = None;
        }
        Ok(())
    }

    /// Owner (uid, gid) of a node.
    pub fn owner(&self, id: u64) -> Option<(u32, u32)> {
        Self::node(&self.nodes.lock(), id).map(|n| (n.uid, n.gid))
    }

    /// Permission bits of a node.
    pub fn node_perm(&self, id: u64) -> Option<u32> {
        Self::node(&self.nodes.lock(), id).map(|n| n.perm & 0o777)
    }

    /// Change the permission bits.  `bits` is masked to the low nine bits.
    pub fn set_perm(&self, id: u64, bits: u32) -> bool {
        if self.require_writable().is_err() {
            return false;
        }
        let mut nodes = self.nodes.lock();
        match nodes.iter_mut().find(|n| n.id == id) {
            Some(n) => {
                n.perm = (n.perm & !0o777) | (bits & 0o777);
                true
            }
            None => false,
        }
    }

    /// Change ownership.
    pub fn set_owner(&self, id: u64, uid: u32, gid: u32) -> bool {
        if self.require_writable().is_err() {
            return false;
        }
        let mut nodes = self.nodes.lock();
        match nodes.iter_mut().find(|n| n.id == id) {
            Some(n) => {
                n.uid = uid;
                n.gid = gid;
                true
            }
            None => false,
        }
    }

    /// Add, replace or (with `bits == 0`) remove an ACL entry.
    pub fn set_acl(&self, id: u64, uid: u32, bits: u32) -> Result<(), DevError> {
        self.require_writable()?;
        let mut nodes = self.nodes.lock();
        match nodes.iter_mut().find(|n| n.id == id) {
            Some(n) => {
                n.acl.retain(|e| e.uid != uid);
                if bits & 0o7 != 0 {
                    n.acl.push(AclEntry { uid, bits: bits & 0o7 });
                }
                Ok(())
            }
            None => Err(DevError::Enoent),
        }
    }

    /// Current ACL of a node.
    pub fn acl_entries(&self, id: u64) -> Vec<AclEntry> {
        Self::node(&self.nodes.lock(), id).map(|n| n.acl.clone()).unwrap_or_default()
    }

    fn dir_entry(&self, node: &RamNode) -> DirEntry {
        // Plan 9 marks directories with the CHDIR mode bit (0x40000000) so
        // `ls -l` can render the leading `d`.
        let mode = if node.is_dir { node.perm | 0x4000_0000 } else { node.perm };
        DirEntry {
            dev: devtype::ROOT,
            qid: crate::chan::Qid::new(node.id, 0, if node.is_symlink {
                qidtype::LINK
            } else if node.is_dir {
                qidtype::DIR
            } else {
                qidtype::FILE
            }),
            mode,
            atime: node.atime,
            mtime: node.mtime,
            length: node.data.len() as u64,
            name: node.name.as_bytes().to_vec(),
            uid: node.uid,
            gid: node.gid,
        }
    }

    pub(crate) fn create_symlink(&self, parent_id: u64, name: &str, target: &[u8]) -> Result<(), DevError> {
        self.require_writable()?;
        if name.is_empty() || name.contains(['/', '\0', '\n']) || target.contains(&0) {
            return Err(DevError::Einval);
        }
        let who = Caller::current();
        let mut nodes = self.nodes.lock();
        let parent = nodes.iter().find(|node| node.id == parent_id).ok_or(DevError::Enoent)?;
        if !parent.is_dir {
            return Err(DevError::Enotdir);
        }
        if !permitted(parent, &who, want::WRITE | want::EXEC) {
            return Err(DevError::Eperm);
        }
        if nodes.iter().any(|node| node.parent == Some(parent_id) && node.name == name) {
            return Err(DevError::Eexists);
        }
        let mut link = self.new_node(parent_id, name, false, 0o120777, target.to_vec(), &who);
        link.is_symlink = true;
        nodes.push(link);
        Ok(())
    }

    pub(crate) fn read_symlink(&self, id: u64, output: &mut [u8]) -> Result<usize, DevError> {
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, id).ok_or(DevError::Enoent)?;
        if !node.is_symlink {
            return Err(DevError::Einval);
        }
        let count = output.len().min(node.data.len());
        output[..count].copy_from_slice(&node.data[..count]);
        Ok(count)
    }

    /// Populate the root from a reserved boot archive, copying file data on write.
    pub fn import_cpio(&self, archive: &'static [u8]) -> usize {
        let entries = crate::cpio::parse_newc(archive);
        let mut count = 0usize;
        for entry in entries {
            if entry.name == "TRAILER!!!" {
                break;
            }
            // cpio paths are relative; normalise `./` and `/` prefixes.
            let path = entry.name
                .trim_start_matches('/')
                .trim_start_matches("./")
                .trim_start_matches('.');
            if path.is_empty() || path == "." {
                continue;
            }
            if entry.is_dir {
                self.mkdir_path_mode(path, entry.mode & 0o777);
            } else {
                self.add_file_mode(path, Cow::Borrowed(entry.data), entry.mode & 0o777);
            }
            count += 1;
        }
        count
    }
}

impl Dev for RootFsDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, DevError> {
        Ok(Chan::new(
            devtype::ROOT,
            crate::chan::Qid::new(0, 0, qidtype::DIR),
            0,
        ))
    }

    fn walk(&mut self, ch: &mut Chan, name: &str) -> Result<Option<crate::chan::Qid>, DevError> {
        let who = Caller::current();
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, ch.qid.path).ok_or(DevError::Enoent)?;
        if !node.is_dir {
            return Err(DevError::Enotdir);
        }

        if name == ".." {
            let parent_id = node.parent.unwrap_or(0);
            ch.qid = crate::chan::Qid::new(parent_id, 0, qidtype::DIR);
            return Ok(Some(ch.qid));
        }

        // Walking through a directory requires search permission on it;
        // the final component only needs to be reachable, the operation
        // performed on it is checked when it is opened.
        if !permitted(node, &who, want::EXEC) {
            return Err(DevError::Eperm);
        }

        // A missing name is reported as "not found" rather than an error so
        // that `namec` can create the entry when the caller asked for it.
        let child = match Self::find_child(&nodes, node.id, name) {
            Some(c) => c,
            None => return Ok(None),
        };
        ch.qid = crate::chan::Qid::new(child.id, 0, if child.is_symlink {
            qidtype::LINK
        } else if child.is_dir {
            qidtype::DIR
        } else {
            qidtype::FILE
        });
        Ok(Some(ch.qid))
    }

    fn open(&mut self, ch: &mut Chan, mode: u8) -> Result<(), DevError> {
        if matches!(mode & 3, 1 | 2) || mode & 0x10 != 0 || ch.flag & CRCLOSE != 0 {
            self.require_writable()?;
        }
        let who = Caller::current();
        let nodes = self.nodes.lock();
        let index = nodes.iter().position(|node| node.id == ch.qid.path).ok_or(DevError::Enoent)?;
        let node = &nodes[index];
        // Plan 9 omode: 0 = OREAD, 1 = OWRITE, 2 = ORDWR, 3 = OEXEC.
        let bits = match mode & 3 {
            0 => want::READ,
            1 => want::WRITE,
            2 => want::READ | want::WRITE,
            _ => want::EXEC,
        };
        if ch.flag & CRCLOSE != 0 {
            let parent = node.parent.and_then(|id| nodes.iter().find(|node| node.id == id))
                .ok_or(DevError::Eperm)?;
            if !permitted(parent, &who, want::WRITE | want::EXEC) {
                return Err(DevError::Eperm);
            }
        }
        let truncate = mode & 0x10 != 0;
        if truncate && node.is_dir {
            return Err(DevError::Eisdir);
        }
        // Directories may always be opened for reading (listing); the
        // listing itself is filtered by read permission on the directory.
        if node.is_dir && bits & want::WRITE == 0 {
            return Ok(());
        }
        if !permitted(node, &who, bits | if truncate { want::WRITE } else { 0 }) {
            return Err(DevError::Eperm);
        }
        if truncate {
            drop(nodes);
            crate::filemapping::sync_io((ch.dev, ch.qid.path), 0..u64::MAX, true)?;
            let mut nodes = self.nodes.lock();
            let node = nodes.iter_mut().find(|node| node.id == ch.qid.path).ok_or(DevError::Enoent)?;
            node.resize_data(0)?;
        }
        Ok(())
    }

    fn close(&mut self, ch: &mut Chan) {
        if ch.flag & CRCLOSE != 0 {
            ch.flag &= !CRCLOSE;
            let _ = self.remove_node(ch.qid.path, None);
        }
    }

    fn create(&mut self, ch: &mut Chan, name: &str, _mode: u8, perm: u32) -> Result<(), DevError> {
        self.require_writable()?;
        let who = Caller::current();
        let mut nodes = self.nodes.lock();
        let node = nodes.iter().find(|node| node.id == ch.qid.path).ok_or(DevError::Enoent)?;
        if !node.is_dir {
            return Err(DevError::Enotdir);
        }
        // Creating an entry modifies the directory.
        if !permitted(node, &who, want::WRITE | want::EXEC) {
            return Err(DevError::Eperm);
        }
        if nodes.iter().any(|child| child.parent == Some(node.id) && child.name == name) {
            return Err(DevError::Eexists);
        }
        // Plan 9 DMDIR (0x80000000) in the permission bits requests a
        // directory; strip it before storing the mode.
        let is_dir = perm & 0x8000_0000 != 0;
        let mode = (perm & 0x7FF) | 0o100000;
        let child = self.new_node(node.id, name, is_dir, mode, Vec::new(), &who);
        ch.qid = crate::chan::Qid::new(child.id, 0, if is_dir { qidtype::DIR } else { qidtype::FILE });
        nodes.push(child);
        Ok(())
    }

    fn symlink(&mut self, parent: &mut Chan, name: &str, target: &[u8]) -> Result<(), DevError> {
        self.create_symlink(parent.qid.path, name, target)
    }

    fn readlink(&mut self, ch: &mut Chan, buf: &mut [u8]) -> Result<usize, DevError> {
        self.read_symlink(ch.qid.path, buf)
    }

    fn read(&mut self, ch: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, DevError> {
        let who = Caller::current();
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, ch.qid.path).ok_or(DevError::Enoent)?;
        let access = if ch.mode & 3 == 3 { want::EXEC } else { want::READ };
        if !permitted(node, &who, access) {
            return Err(DevError::Eperm);
        }

        // Plan 9 directories are readable as a stream of entries.  This
        // prototype renders the names as newline-separated text so that
        // `ls` and LIST can consume it directly.
        if node.is_dir {
            let mut names: Vec<String> = nodes
                .iter()
                .filter(|n| n.parent == Some(node.id))
                .map(|n| n.name.clone())
                .collect();
            drop(nodes);
            names.extend(crate::vfs::mount_children(ch));
            names.sort();
            names.dedup();
            let mut text = String::new();
            for name in names {
                text.push_str(&name);
                text.push('\n');
            }
            return Ok(crate::dev::read_bytes(text.as_bytes(), buf, offset));
        }

        drop(nodes);
        crate::filemapping::sync_io((ch.dev, ch.qid.path), offset..offset.saturating_add(buf.len() as u64), false)?;
        self.mapped_read(ch.qid.path, buf, offset)
    }

    fn write(&mut self, ch: &mut Chan, buf: &[u8], offset: u64) -> Result<usize, DevError> {
        self.require_writable()?;
        let who = Caller::current();
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, ch.qid.path).ok_or(DevError::Enoent)?;
        if node.is_dir {
            return Err(DevError::Eisdir);
        }
        if !permitted(node, &who, want::WRITE) {
            return Err(DevError::Eperm);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let start = usize::try_from(offset).map_err(|_| DevError::Einval)?;
        let end = start.checked_add(buf.len()).ok_or(DevError::Einval)?;
        let changed = offset.min(node.data.len() as u64)..end as u64;
        drop(nodes);
        crate::filemapping::sync_io((ch.dev, ch.qid.path), changed, true)?;
        let mut nodes = self.nodes.lock();
        let node = nodes.iter_mut().find(|n| n.id == ch.qid.path).ok_or(DevError::Enoent)?;
        node.writable_data(end)?[start..end].copy_from_slice(buf);
        Ok(buf.len())
    }

    fn stat(&mut self, ch: &mut Chan) -> Result<DirEntry, DevError> {
        let nodes = self.nodes.lock();
        let node = Self::node(&nodes, ch.qid.path).ok_or(DevError::Enoent)?;
        Ok(self.dir_entry(node))
    }

    fn truncate(&mut self, ch: &mut Chan) -> Result<(), DevError> {
        self.require_writable()?;
        let who = Caller::current();
        let nodes = self.nodes.lock();
        let index = nodes.iter().position(|n| n.id == ch.qid.path).ok_or(DevError::Enoent)?;
        let node = &nodes[index];
        if node.is_dir {
            return Err(DevError::Eisdir);
        }
        if !permitted(node, &who, want::WRITE) {
            return Err(DevError::Eperm);
        }
        drop(nodes);
        crate::filemapping::sync_io((ch.dev, ch.qid.path), 0..u64::MAX, true)?;
        let mut nodes = self.nodes.lock();
        let node = nodes.iter_mut().find(|node| node.id == ch.qid.path).ok_or(DevError::Enoent)?;
        node.resize_data(0)
    }

    fn wstat(&mut self, ch: &mut Chan, dir: &DirEntry) -> Result<(), DevError> {
        self.require_writable()?;
        let who = Caller::current();
        let nodes = self.nodes.lock();
        let index = nodes.iter().position(|n| n.id == ch.qid.path).ok_or(DevError::Enoent)?;
        let node = &nodes[index];

        // Changing the mode or the file times requires ownership (or root);
        // Plan 9 additionally lets the directory owner *chmod* a file, but
        // ownership is enough for this prototype.
        let is_owner = who.uid == 0 || who.uid == node.uid;
        if !is_owner {
            return Err(DevError::Eperm);
        }
        // Only root may give a file away.
        if dir.uid != node.uid && who.uid != 0 {
            return Err(DevError::Eperm);
        }
        if dir.gid != node.gid && who.uid != 0 && !who.in_group(dir.gid) {
            return Err(DevError::Eperm);
        }

        let name = core::str::from_utf8(&dir.name).map_err(|_| DevError::Einval)?;
        let length = usize::try_from(dir.length).map_err(|_| DevError::Einval)?;
        if length != node.data.len() && (node.is_dir || !permitted(node, &who, want::WRITE)) {
            return Err(DevError::Eperm);
        }
        let rename = name != node.name;
        if rename {
            if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\n', '\0']) {
                return Err(DevError::Einval);
            }
            let parent = node.parent.and_then(|id| Self::node(&nodes, id)).ok_or(DevError::Eperm)?;
            if !permitted(parent, &who, want::WRITE | want::EXEC) {
                return Err(DevError::Eperm);
            }
            if Self::find_child(&nodes, parent.id, name).is_some() {
                return Err(DevError::Eexists);
            }
        }

        let previous_length = node.data.len();
        drop(nodes);
        if length != previous_length {
            let start = length.min(previous_length) as u64;
            crate::filemapping::sync_io((ch.dev, ch.qid.path), start..u64::MAX, true)?;
        }
        let mut nodes = self.nodes.lock();
        let n = nodes.iter_mut().find(|node| node.id == ch.qid.path).ok_or(DevError::Enoent)?;
        n.resize_data(length)?;
        if rename {
            n.name = name.to_string();
        }
        // The mode field carries the type bits when it comes from `stat`;
        // keep only the low nine permission bits.
        n.perm = (n.perm & !0o777) | (dir.mode & 0o777);
        n.uid = dir.uid;
        n.gid = dir.gid;
        n.atime = dir.atime;
        n.mtime = dir.mtime;
        Ok(())
    }

    fn remove(&mut self, ch: &mut Chan) -> Result<(), DevError> {
        self.remove_node(ch.qid.path, Some(&Caller::current()))
    }

    fn dev_char(&self) -> char {
        '/'
    }

    fn name(&self) -> &'static str {
        "rootfs"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn core::any::Any> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{Cow, RootFsDev};
    use crate::dev::Dev;

    #[test_case]
    fn boot_file_keeps_archive_bytes_until_written() {
        let mut root = RootFsDev::new();
        let archive = b"archive";
        let id = root.add_file_mode("/boot/test", Cow::Borrowed(archive), 0o600);
        {
            let mut nodes = root.nodes.lock();
            let node = nodes.iter_mut().find(|node| node.id == id).unwrap();
            node.resize_data(2).unwrap();
            assert!(matches!(&node.data, Cow::Borrowed(b"ar")));
        }
        let mut chan = root.attach(None).unwrap();
        root.walk(&mut chan, "boot").unwrap();
        root.walk(&mut chan, "test").unwrap();
        root.write(&mut chan, b"!", 4).unwrap();
        assert_eq!(root.read_file_data("/boot/test").unwrap(), b"ar\0\0!");
        assert_eq!(archive, b"archive");
        root.truncate(&mut chan).unwrap();
        assert!(root.read_file_data("/boot/test").unwrap().is_empty());
    }

    #[test_case]
    fn symlink_stores_and_reads_the_exact_target() {
        let mut root = RootFsDev::new();
        let mut parent = root.attach(None).unwrap();
        root.symlink(&mut parent, "link", b"../target file").unwrap();
        let mut link = parent.dup();
        assert!(root.walk(&mut link, "link").unwrap().is_some());
        assert_eq!(link.qid.type_ & crate::dev::qidtype::LINK, crate::dev::qidtype::LINK);
        let mut target = [0; 32];
        let count = root.readlink(&mut link, &mut target).unwrap();
        assert_eq!(&target[..count], b"../target file");
    }
}
