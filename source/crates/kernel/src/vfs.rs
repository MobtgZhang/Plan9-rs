//! Virtual File System
//!
//! Plan 9 style VFS layer that connects file systems and devices to the
//! system-call interface.  Provides `namec()` for path-to-channel
//! conversion, a mount table for bind/union mounts, and channel
//! reference management.
//!
//! The device table is owned by `crate::dev`; this module only borrows
//! devices through the small helpers exported there.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use crate::chan::Qid;
use crate::dev::{self, Chan, DirEntry, Error as DevError, devs_mut};
use crate::plan9_common::sync::{Mutex, Spinlock};
use crate::proc::Chan as _;
use core::sync::atomic::Ordering;
use crate::atomic::AtomicU64;

// ============================================================================
// Constants
// ============================================================================

/// Maximum mount points
pub const NMOUNT: usize = 32;

/// Maximum path components
pub const MAX_PATH_COMPONENTS: usize = 64;

/// Maximum file name length
pub const MAX_FILE_NAME: usize = 256;

/// Root device character
pub const ROOTDEV: char = '/';

const OCEXEC: u32 = 0x20;
const OEXCL: u32 = 0x1000;
pub(crate) const ORCLOSE: u32 = 0x40;
pub(crate) const OTRUNC: u32 = 0x10;
const OEXEC: u32 = 3;

pub(crate) fn check_native_open_mode(mode: u32, create: bool) -> crate::syscall::Result<()> {
    let flags = OCEXEC | ORCLOSE | OTRUNC | if create { OEXCL } else { 0 };
    if mode & !flags > OEXEC {
        return Err(crate::syscall::Error::Einval);
    }
    Ok(())
}

fn mark_remove_on_close(chan: &mut Chan, mode: u32, native: bool) {
    if native && mode & ORCLOSE != 0
        && (root_device_index() == Some(chan.dev) || dev::devs().find_by_char('e') == Some(chan.dev))
    {
        chan.flag |= crate::chan::chanflag::CRCLOSE;
    }
}

/// Mount flags (Plan 9 semantics)
pub const MBEFORE: u32 = 0x01;
pub const MAFTER: u32 = 0x02;
pub const MCREATE: u32 = 0x04;
pub const MCACHE: u32 = 0x08;
pub const MREPL: u32 = 0x10;
pub const MBIND: u32 = 0x20;
pub const MUNION: u32 = 0x40;

#[derive(Debug)]
pub(crate) struct MountEntry {
    root: Chan,
    create: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct MountKey {
    device: usize,
    instance: usize,
    path: u64,
}

impl MountKey {
    fn of(channel: &Chan) -> Self {
        Self {
            device: channel.dev,
            instance: crate::devmnt::mount_instance(channel).unwrap_or(0),
            path: channel.qid.path,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct NamespaceMounts(Vec<(MountKey, Vec<MountEntry>)>);

impl NamespaceMounts {
    pub(crate) fn try_copy(&self) -> Result<Self, alloc::collections::TryReserveError> {
        let mut mounts = Vec::new();
        mounts.try_reserve_exact(self.0.len())?;
        for (key, entries) in &self.0 {
            mounts.push((*key, copy_mount_entries(entries)?));
        }
        Ok(Self(mounts))
    }

    fn index(&self, key: MountKey) -> Result<usize, usize> {
        self.0.binary_search_by_key(&key, |(key, _)| *key)
    }

    fn get(&self, key: MountKey) -> Option<&[MountEntry]> {
        Some(&self.0[self.index(key).ok()?].1)
    }

    fn install(&mut self, key: MountKey, order: u32, entries: &mut Vec<MountEntry>, target: &mut Option<Chan>) -> Result<(), VfsError> {
        match self.index(key) {
            Ok(index) => {
                let current = &mut self.0[index].1;
                if order == 0 {
                    core::mem::swap(current, entries);
                } else {
                    let added = entries.len();
                    current.try_reserve(added).map_err(|_| VfsError::Enomem)?;
                    current.append(entries);
                    if order == MBEFORE {
                        current.rotate_right(added);
                    }
                }
            }
            Err(index) => {
                self.0.try_reserve(1).map_err(|_| VfsError::Enomem)?;
                if order != 0 {
                    entries.try_reserve(1).map_err(|_| VfsError::Enomem)?;
                    entries.push(MountEntry { root: target.take().ok_or(VfsError::Einval)?, create: false });
                    if order == MAFTER {
                        entries.rotate_right(1);
                    }
                }
                self.0.insert(index, (key, core::mem::take(entries)));
            }
        }
        Ok(())
    }
}

fn copy_mount_entries(entries: &[MountEntry]) -> Result<Vec<MountEntry>, alloc::collections::TryReserveError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(entries.len())?;
    for entry in entries {
        copy.push(MountEntry { root: entry.root.try_dup()?, create: entry.create });
    }
    Ok(copy)
}

#[cfg(test)]
#[test_case]
fn namespace_mount_heap_failure_preserves_existing_entries() {
    fn dir(path: u64) -> Chan {
        Chan::new(0, Qid::new(path, 0, dev::qidtype::DIR), 0)
    }

    let initial = crate::heap::stats().live_bytes;
    {
        let mut mounts = NamespaceMounts::default();
        let mut target = Some(dir(1));
        let key = MountKey::of(target.as_ref().unwrap());
        let mut entries = vec![MountEntry { root: dir(2), create: true }];

        let result = crate::heap::fail_allocation_on(1, || mounts.install(key, 0, &mut entries, &mut target));
        assert!(matches!(result, Err(VfsError::Enomem)));
        assert!(mounts.get(key).is_none());
        assert_eq!(entries[0].root.qid.path, 2);

        mounts.install(key, 0, &mut entries, &mut target).unwrap();
        entries.push(MountEntry { root: dir(3), create: false });
        let result = crate::heap::fail_allocation_on(1, || mounts.install(key, MBEFORE, &mut entries, &mut target));
        assert!(matches!(result, Err(VfsError::Enomem)));
        let current = mounts.get(key).unwrap();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].root.qid.path, 2);
        assert!(current[0].create);
        assert_eq!(entries[0].root.qid.path, 3);

        mounts.install(key, MBEFORE, &mut entries, &mut target).unwrap();
        let current = mounts.get(key).unwrap();
        assert_eq!(current.len(), 2);
        assert_eq!(current[0].root.qid.path, 3);
        assert_eq!(current[1].root.qid.path, 2);
    }
    assert_eq!(crate::heap::stats().live_bytes, initial);
}

#[cfg(test)]
#[test_case]
fn namespace_fork_heap_failure_preserves_parent_mounts() {
    use crate::proc::{Error, Pgrp};

    let mut parent = Pgrp::try_new(1).unwrap();
    let namespace = parent.namespace_mut().unwrap();
    let dir = |qid, path: &[u8]| {
        let mut chan = Chan::new(0, Qid::new(qid, 0, dev::qidtype::DIR), 0);
        chan.namespace_path = Some(path.to_vec());
        chan
    };
    namespace.root = Some(dir(1, b"/"));
    namespace.dot = Some(dir(2, b"/work"));
    namespace.noattach.store(true, Ordering::Relaxed);
    let target = dir(3, b"/work/target");
    let key = MountKey::of(&target);
    let mut entries = vec![MountEntry { root: dir(4, b"/source"), create: true }];
    namespace.mounts.lock().install(key, 0, &mut entries, &mut Some(target)).unwrap();

    let namespace = parent.namespace().unwrap();
    let initial = crate::heap::stats().live_bytes;
    // Mount index, union, three channel paths, two Arcs and three Boxes.
    for allocation in 1..=10 {
        let result = crate::heap::fail_allocation_on(allocation, || Pgrp::try_fork(&parent, 2));
        assert!(matches!(result, Err(Error::Enomem)));
        assert_eq!(crate::heap::stats().live_bytes, initial);
        assert_eq!(namespace.mounts.lock().get(key).unwrap()[0].root.qid.path, 4);
    }

    let child = Pgrp::try_fork(&parent, 2).unwrap();
    let child_namespace = child.namespace().unwrap();
    assert!(child_namespace.noattach.load(Ordering::Relaxed));
    assert_eq!(child_namespace.dot.as_ref().unwrap().namespace_path.as_deref(), Some(&b"/work"[..]));
    let mut replacement = vec![MountEntry { root: dir(5, b"/new-source"), create: false }];
    child_namespace.mounts.lock().install(key, 0, &mut replacement, &mut None).unwrap();
    assert_eq!(child_namespace.mounts.lock().get(key).unwrap()[0].root.qid.path, 5);
    assert_eq!(namespace.mounts.lock().get(key).unwrap()[0].root.qid.path, 4);
}

// ============================================================================
// Path helpers
// ============================================================================

fn path_components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/').filter(|component| !component.is_empty())
}

/// Last component of a path.
pub fn file_name(path: &[u8]) -> Option<&[u8]> {
    path_components(path).next_back()
}

pub(crate) fn copy_path_bytes(path: &[u8]) -> Result<Vec<u8>, VfsError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(path.len())?;
    copy.extend_from_slice(path);
    Ok(copy)
}

fn prepend_components(queue: &mut VecDeque<Vec<u8>>, path: &[u8]) -> Result<(), VfsError> {
    queue.try_reserve(path_components(path).count())?;
    for component in path_components(path).rev() {
        queue.push_front(copy_path_bytes(component)?);
    }
    Ok(())
}

fn parent_path(path: &[u8]) -> &[u8] {
    let Some(last) = path.iter().rposition(|byte| *byte != b'/') else { return b"/" };
    match path[..last].iter().rposition(|byte| *byte == b'/') {
        Some(index) if index > 0 => &path[..index],
        _ => b"/",
    }
}

#[cfg(test)]
#[test_case]
fn path_lookup_heap_failure_preserves_root() {
    fn resolve(path: &[u8]) -> Result<Chan, VfsError> {
        namec(path, NamecMode::Walk, 0, 0)
    }

    let root = resolve(b"/").unwrap();
    let device = resolve(b"/dev").unwrap();
    let initial = crate::heap::stats().live_bytes;
    for (path, allocations) in [(&b"///./../."[..], 6), (&b"/dev"[..], 5)] {
        for allocation in 1..=allocations {
            let result = crate::heap::fail_allocation_on(allocation, || resolve(path));
            assert!(matches!(result, Err(VfsError::Enomem)));
            assert_eq!(crate::heap::stats().live_bytes, initial);
        }
    }
    assert_eq!(resolve(b"///./../.").unwrap().qid.path, root.qid.path);
    assert_eq!(resolve(b"/dev/./../dev/").unwrap().qid.path, device.qid.path);
    assert_eq!(crate::heap::stats().live_bytes, initial);
}

fn parse_path_start(path: &[u8]) -> (PathStart, Option<&[u8]>) {
    if path.is_empty() {
        return (PathStart::Current, None);
    }
    if path[0] == b'/' {
        return (PathStart::Root, Some(&path[1..]));
    }
    if path[0] == b'#' && path.len() > 1 {
        let dev_char = path[1] as char;
        let rest = if path.len() > 2 { &path[2..] } else { &[] };
        return (PathStart::Special(dev_char), Some(rest));
    }
    (PathStart::Current, Some(path))
}

// ============================================================================
// Namec modes
// ============================================================================

/// Name to channel mode
#[derive(Debug, Clone, Copy)]
pub enum NamecMode {
    /// Open existing file
    Open(u32),
    /// Create new file
    Create(u32, u32),
    /// Walk path only
    Walk,
    /// Bind mount
    Bind(u32),
    /// Unmount
    Unmount,
    /// Remove file or directory
    Remove,
}

/// Path starting point
#[derive(Debug)]
enum PathStart {
    Root,
    Special(char),
    Current,
}

// ============================================================================
// Mount table
// ============================================================================

#[derive(Debug)]
pub struct MountPoint {
    /// Source (device or server)
    pub source: Vec<u8>,
    /// Mount point path
    pub path: Vec<u8>,
    /// File system type
    pub fs_type: Vec<u8>,
    /// Mount flags
    pub flags: u32,
    /// Root channel for this mount
    pub root: Option<Chan>,
    parent: Option<MountKey>,
    /// Next mount index in the static table
    pub next: Option<usize>,
}

impl MountPoint {
    pub fn new(source: &[u8], path: &[u8], fs_type: &[u8]) -> Self {
        Self {
            source: source.to_vec(),
            path: path.to_vec(),
            fs_type: fs_type.to_vec(),
            flags: 0,
            root: None,
            parent: None,
            next: None,
        }
    }
}

pub struct MountTable {
    entries: [Option<MountPoint>; NMOUNT],
    count: usize,
}

impl MountTable {
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; NMOUNT],
            count: 0,
        }
    }

    pub fn add(&mut self, mp: MountPoint) -> Option<usize> {
        for (i, slot) in self.entries.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(mp);
                self.count += 1;
                return Some(i);
            }
        }
        None
    }

    pub fn remove(&mut self, path: &[u8]) -> Option<MountPoint> {
        for slot in &mut self.entries {
            if let Some(mp) = slot {
                if mp.path == path {
                    self.count -= 1;
                    return slot.take();
                }
            }
        }
        None
    }

    /// Longest-prefix match; `find(b"")` returns the root mount.
    pub fn find(&self, path: &[u8]) -> Option<&MountPoint> {
        let mut best: Option<&MountPoint> = None;
        let mut best_len = 0usize;

        for slot in &self.entries {
            if let Some(mp) = slot {
                let mp_path = if mp.path.first() == Some(&b'/') {
                    &mp.path[1..]
                } else {
                    &mp.path[..]
                };
                let check = if path.first() == Some(&b'/') {
                    &path[1..]
                } else {
                    path
                };
                if check.starts_with(mp_path) && mp_path.len() > best_len {
                    best = Some(mp);
                    best_len = mp_path.len();
                }
            }
        }
        best
    }

    /// Exact mount-point match.  A mount point consumes exactly the
    /// component named by its path; paths *below* it must continue walking
    /// inside the mounted filesystem instead of being redirected again.
    pub fn find_exact(&self, path: &[u8]) -> Option<&MountPoint> {
        let check = if path.first() == Some(&b'/') {
            &path[1..]
        } else {
            path
        };
        let check = check.strip_suffix(b"/").unwrap_or(check);

        for slot in &self.entries {
            if let Some(mp) = slot {
                let mp_path = if mp.path.first() == Some(&b'/') {
                    &mp.path[1..]
                } else {
                    &mp.path[..]
                };
                let mp_path = mp_path.strip_suffix(b"/").unwrap_or(mp_path);
                if check == mp_path {
                    return Some(mp);
                }
            }
        }
        None
    }

    pub fn iter(&self) -> impl Iterator<Item = &MountPoint> {
        self.entries.iter().flatten()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut MountPoint> {
        self.entries.iter_mut().flatten()
    }
}

// ============================================================================
// Global VFS state
// ============================================================================

static MOUNTS: Mutex<MountTable> = Mutex::new(MountTable::new());
static ROOT_CHAN: Spinlock<Option<Chan>> = Spinlock::new(None);
static NEXT_QID: AtomicU64 = AtomicU64::new(0x1000);

/// Allocate a monotonically increasing Qid path for anonymous channels.
fn fresh_qid_path() -> u64 {
    NEXT_QID.fetch_add(1, Ordering::Relaxed)
}

// ============================================================================
// VFS errors
// ============================================================================

#[derive(Debug)]
pub enum VfsError {
    Ok,
    Enoent,
    Eperm,
    Erofs,
    Enoattach,
    Enomem,
    Ebadfd,
    Eio,
    Eintr,
    Eagain,
    Einval,
    Eisdir,
    Enotdir,
    Eexists,
    Enametoolong,
    Enotsup,
    Unknown,
    Remote(dev::RemoteError),
}

impl From<alloc::collections::TryReserveError> for VfsError {
    fn from(_: alloc::collections::TryReserveError) -> Self {
        Self::Enomem
    }
}

impl VfsError {
    pub fn to_isize(&self) -> isize {
        match self {
            VfsError::Ok => 0,
            VfsError::Enoent => -12,
            VfsError::Eperm | VfsError::Enoattach => -6,
            VfsError::Erofs => crate::syscall::Error::Erofs.to_isize(),
            VfsError::Enomem => -2,
            VfsError::Ebadfd => -4,
            VfsError::Eio => -3,
            VfsError::Eintr => crate::syscall::Error::Eintr.to_isize(),
            VfsError::Eagain => crate::syscall::Error::Eagain.to_isize(),
            VfsError::Einval => -10,
            VfsError::Eisdir => -9,
            VfsError::Enotdir => -8,
            VfsError::Eexists => -7,
            VfsError::Enametoolong => -11,
            VfsError::Enotsup => -13,
            VfsError::Unknown => -1,
            VfsError::Remote(error) => error.errno(),
        }
    }

    pub fn from_dev_error(err: DevError) -> Self {
        match err {
            DevError::Ok => VfsError::Ok,
            DevError::Enoent => VfsError::Enoent,
            DevError::Eperm => VfsError::Eperm,
            DevError::Erofs => VfsError::Erofs,
            DevError::Enomem => VfsError::Enomem,
            DevError::Ebadfd => VfsError::Ebadfd,
            DevError::Eio => VfsError::Eio,
            DevError::Eintr => VfsError::Eintr,
            DevError::Eagain => VfsError::Eagain,
            DevError::Einval => VfsError::Einval,
            DevError::Enotdir => VfsError::Enotdir,
            DevError::Eisdir => VfsError::Eisdir,
            DevError::Eexists => VfsError::Eexists,
            DevError::Enospace => VfsError::Enomem,
            DevError::Enotsup => VfsError::Enotsup,
            DevError::Remote(error) => VfsError::Remote(error),
            _ => VfsError::Unknown,
        }
    }

    fn is_not_found(&self) -> bool {
        matches!(self, Self::Enoent | Self::Remote(dev::RemoteError { kind: dev::RemoteErrorKind::NotFound, .. }))
    }
}

// ============================================================================
// Device helpers
// ============================================================================

/// Attach the device at `index` and produce a channel.
fn attach_device(index: usize, spec: Option<&str>, mode: u8) -> Result<Chan, VfsError> {
    match devs_mut().get_mut(index) {
        Some(dev) => dev.attach(spec).map_err(VfsError::from_dev_error),
        None => Err(VfsError::Enoent),
    }
    .map(|mut c| {
        // Device implementations use their Plan 9 device type in Chan::new,
        // but Chan.dev is a table index used by dev_read/dev_write/etc.
        // Always bind the channel to the actual registered slot.
        c.dev = index;
        c.mode = mode;
        c
    })
}

/// Find the root device index.
fn root_device_index() -> Option<usize> {
    dev::devs().find_by_char(ROOTDEV)
}

/// Current working directory, taken from the process namespace.
///
/// The authoritative working directory is `Proc.dot`, which CHDIR
/// maintains (and which fork inherits).  The namespace `dot` on the
/// process group is kept in sync as a fallback for code paths that only
/// populate the namespace.  Without bridging the two representations,
/// relative paths in `namec` kept resolving against the root — the
/// classic "ls always lists /" bug.
fn proc_namespace_dot() -> Result<Option<Chan>, VfsError> {
    let Some(proc) = crate::proc::curproc() else { return Ok(None) };
    if let Some(dot) = proc.dot.as_ref() {
        if let Some(chan) = dot.try_dev_chan()? {
            return Ok(Some(chan));
        }
    }
    let dot = proc.pgrp.as_ref().and_then(|pgrp| pgrp.namespace())
        .and_then(|ns| ns.dot.as_ref());
    Ok(dot.map(Chan::try_dup).transpose()?)
}

// ============================================================================
// namec()
// ============================================================================

pub fn namec(
    path: &[u8],
    amode: NamecMode,
    _omode: u32,
    _perm: u32,
) -> Result<Chan, VfsError> {
    let mut lookup = match amode {
        NamecMode::Remove => PathLookup::no_follow(path)?,
        _ => PathLookup::new(path)?,
    };
    if let NamecMode::Create(_, perm) = amode {
        lookup.creating(perm)?;
    }
    let mut chan = lookup.progress(false, false)?.ok_or(VfsError::Eio)?;
    match amode {
        NamecMode::Create(mode, perm) => {
            if let Some(name) = lookup.missing_name {
                create_on(&mut chan, &name, mode, perm)?;
            } else if mode & OEXCL != 0 {
                return Err(VfsError::Eexists);
            }
        }
        NamecMode::Remove => remove_on(&mut chan)?,
        _ => {}
    }
    Ok(chan)
}

fn create_on(chan: &mut Chan, name: &[u8], mode: u32, perm: u32) -> Result<(), VfsError> {
    let path = chan.namespace_path.take();
    let name = core::str::from_utf8(name).map_err(|_| VfsError::Einval)?;
    chan.create(name, mode as u8, perm)?;
    chan.namespace_path = path;
    Ok(())
}

fn remove_on(chan: &mut Chan) -> Result<(), VfsError> {
    let device = devs_mut().get_mut(chan.dev).ok_or(VfsError::Enoent)?;
    device.remove(chan).map_err(VfsError::from_dev_error)
}

fn append_component(path: &mut Vec<u8>, component: &[u8]) -> Result<(), VfsError> {
    let separator = path.as_slice() != b"/";
    path.try_reserve(component.len() + usize::from(separator))?;
    if separator {
        path.push(b'/');
    }
    path.extend_from_slice(component);
    Ok(())
}

fn path_start(path: &[u8], unmount_source: bool) -> Result<(Chan, Option<Vec<u8>>, Option<&[u8]>), VfsError> {
    if path.is_empty() {
        return Err(VfsError::Einval);
    }
    if path.len() > MAX_FILE_NAME * MAX_PATH_COMPONENTS {
        return Err(VfsError::Enametoolong);
    }

    let (start, mut rest) = parse_path_start(path);

    let (chan, current_path) = match start {
        PathStart::Root => {
            (namespace_root()?, Some(copy_path_bytes(b"/")?))
        }

        PathStart::Special(c) => {
            let idx = dev::devs().find_by_char(c).ok_or(VfsError::Enoent)?;
            let unmount_root = unmount_source && path.len() == 2;
            if !unmount_root && !matches!(c, '|' | 'd' | 'e' | 'c' | 'p') && attachments_restricted() {
                return Err(VfsError::Enoattach);
            }
            let suffix = rest.unwrap_or_default();
            let end = suffix.iter().position(|byte| *byte == b'/').unwrap_or(suffix.len());
            let spec = core::str::from_utf8(&suffix[..end]).map_err(|_| VfsError::Einval)?;
            rest = suffix.get(end + 1..);
            (attach_device(idx, (!spec.is_empty()).then_some(spec), 0)?, None)
        }

        PathStart::Current => {
            if let Some(dot) = proc_namespace_dot()? {
                let path = dot.namespace_path.as_deref().map(copy_path_bytes).transpose()?;
                (dot, path)
            } else {
                (namespace_root()?, Some(copy_path_bytes(b"/")?))
            }
        }
    };

    Ok((chan, current_path, rest))
}

pub(crate) struct PathLookup {
    components: VecDeque<Vec<u8>>,
    path: Option<Vec<u8>>,
    current: Option<Chan>,
    component: Option<(Vec<u8>, alloc::vec::IntoIter<Chan>)>,
    pending: Option<(Chan, crate::devmnt::PendingWalk)>,
    for_create: bool,
    create_parent: Option<Chan>,
    missing_name: Option<Vec<u8>>,
    walk_error: Option<VfsError>,
    must_be_directory: bool,
    follow_final_mount: bool,
    final_mounts: Option<Vec<MountEntry>>,
    follow_symlinks: bool,
    followed_symlinks: usize,
}

impl PathLookup {
    pub(crate) fn new(path: &[u8]) -> Result<Self, VfsError> {
        Self::start(path, false)
    }

    fn start(path: &[u8], unmount_source: bool) -> Result<Self, VfsError> {
        let must_be_directory = path.ends_with(b"/") || path.ends_with(b"/.");
        let (current, path, rest) = path_start(path, unmount_source)?;
        let mut components = VecDeque::new();
        prepend_components(&mut components, rest.unwrap_or_default())?;
        Ok(Self { components, path, current: Some(current), component: None, pending: None,
            for_create: false, create_parent: None, missing_name: None, walk_error: None, must_be_directory,
            follow_final_mount: true, final_mounts: None, follow_symlinks: true, followed_symlinks: 0 })
    }

    fn no_follow(path: &[u8]) -> Result<Self, VfsError> {
        let mut lookup = Self::new(path)?;
        lookup.follow_symlinks = false;
        Ok(lookup)
    }

    fn mount_target(path: &[u8]) -> Result<Self, VfsError> {
        let mut lookup = Self::new(path)?;
        lookup.follow_final_mount = false;
        Ok(lookup)
    }

    fn creating(&mut self, perm: u32) -> Result<(), VfsError> {
        if self.must_be_directory && perm & 0x8000_0000 == 0 {
            return Err(VfsError::Enotdir);
        }
        self.for_create = true;
        Ok(())
    }

    pub(crate) fn progress(&mut self, asynchronous: bool, interrupted: bool) -> Result<Option<Chan>, VfsError> {
        loop {
            if let Some((name, candidates)) = &mut self.component {
                let name = core::str::from_utf8(name).map_err(|_| VfsError::Einval)?;
                if let Some((candidate, walk)) = &mut self.pending {
                    match walk.progress(candidate, Some(name), interrupted).map_err(VfsError::from_dev_error) {
                        Ok(false) => return Ok(None),
                        Ok(true) => {
                            self.current = self.pending.take().map(|(chan, _)| chan);
                            self.component = None;
                            self.walk_error = None;
                        }
                        Err(error) if error.is_not_found() => {
                            self.walk_error = Some(error);
                            self.pending = None;
                        }
                        Err(error) => return Err(error),
                    }
                    continue;
                }
                let Some(mut candidate) = candidates.next() else {
                    if !self.for_create || !self.components.is_empty() || name == ".." {
                        return Err(self.walk_error.take().unwrap_or(VfsError::Enoent));
                    }
                    let mut parent = self.create_parent.take().ok_or(VfsError::Eperm)?;
                    parent.namespace_path = self.path.take();
                    self.missing_name = self.component.take().map(|(name, _)| name);
                    return Ok(Some(parent));
                };
                candidate.flag &= !dev::MOUNT_POINT;
                if self.path.is_some() {
                    if let Some(child) = boot_mount_child(&candidate, name.as_bytes())? {
                        self.current = Some(child);
                        self.component = None;
                        self.walk_error = None;
                        continue;
                    }
                }
                if let Some(walk) = asynchronous.then(|| crate::devmnt::PendingWalk::new(&candidate)).flatten() {
                    self.pending = Some((candidate, walk));
                    continue;
                }
                let parent = candidate.try_dup()?;
                match candidate.walk_to(name) {
                    Ok(Some(qid)) if qid.type_ & dev::qidtype::LINK != 0
                        && (self.follow_symlinks || !self.components.is_empty()) =>
                    {
                        self.followed_symlinks += 1;
                        if self.followed_symlinks > 40 {
                            return Err(VfsError::Einval);
                        }
                        let length = candidate.stat()?.length;
                        let length = usize::try_from(length).map_err(|_| VfsError::Enametoolong)?;
                        if length > 4096 {
                            return Err(VfsError::Enametoolong);
                        }
                        let mut target = Vec::new();
                        target.try_reserve_exact(length)?;
                        target.resize(length, 0);
                        let read = candidate.readlink(&mut target)?;
                        target.truncate(read);
                        let base = if target.starts_with(b"/") { namespace_root()? } else { parent };
                        prepend_components(&mut self.components, &target)?;
                        self.current = Some(base);
                        self.component = None;
                        self.pending = None;
                        self.path = None;
                        self.walk_error = None;
                    }
                    Ok(Some(_)) => {
                        self.current = Some(candidate);
                        self.component = None;
                        self.walk_error = None;
                    }
                    Ok(None) => {}
                    Err(error) if error.is_not_found() => self.walk_error = Some(error),
                    Err(error) => return Err(error),
                }
                continue;
            }

            let mut current = self.current.take().ok_or(VfsError::Eio)?;
            let Some(component) = self.components.pop_front() else {
                if self.follow_final_mount && self.path.is_some() {
                    if let Some(entries) = namespace_mounts(&current)? {
                        current = entries[0].root.try_dup()?;
                        current.flag |= dev::MOUNT_POINT;
                        self.final_mounts = Some(entries);
                    }
                }
                if self.must_be_directory && current.qid.type_ & dev::qidtype::DIR == 0 {
                    return Err(VfsError::Enotdir);
                }
                current.namespace_path = self.path.take();
                return Ok(Some(current));
            };
            if current.qid.type_ & dev::qidtype::DIR == 0 {
                return Err(VfsError::Enotdir);
            }
            if component == b"." {
                self.current = Some(current);
                continue;
            }
            if let Some(path) = self.path.as_ref().filter(|_| component == b"..") {
                prepend_components(&mut self.components, parent_path(path))?;
                self.path = Some(copy_path_bytes(b"/")?);
                self.current = Some(namespace_root()?);
                continue;
            }
            let mounts = if let Some(path) = &mut self.path {
                append_component(path, &component)?;
                namespace_mounts(&current)?
            } else {
                None
            };
            let can_create = self.for_create && self.components.is_empty();
            let mut candidates = Vec::new();
            candidates.try_reserve_exact(mounts.as_ref().map_or(1, Vec::len))?;
            if let Some(entries) = mounts {
                if can_create {
                    self.create_parent = entries.iter().find(|entry| entry.create)
                        .map(|entry| entry.root.try_dup()).transpose()?;
                }
                candidates.extend(entries.into_iter().map(|entry| entry.root));
            } else {
                if can_create {
                    self.create_parent = Some(current.try_dup()?);
                }
                candidates.push(current);
            }
            self.component = Some((component, candidates.into_iter()));
        }
    }
}

fn namespace_root() -> Result<Chan, VfsError> {
    if let Some(root) = ROOT_CHAN.lock().as_ref().map(Chan::try_dup).transpose()? {
        return Ok(root);
    }
    attach_device(root_device_index().ok_or(VfsError::Enoent)?, None, 0)
}

pub(crate) fn append_mount_children(parent: &Chan, names: &mut Vec<String>) -> Result<(), dev::Error> {
    let key = MountKey::of(parent);
    let mounts = MOUNTS.lock();
    let children = mounts.iter()
        .filter(|mount| mount.parent == Some(key) && mount.root.is_some())
        .filter_map(|mount| core::str::from_utf8(file_name(&mount.path)?).ok());
    for name in children {
        names.try_reserve(1).map_err(|_| dev::Error::Enomem)?;
        let mut child = String::new();
        child.try_reserve_exact(name.len()).map_err(|_| dev::Error::Enomem)?;
        child.push_str(name);
        names.push(child);
    }
    Ok(())
}

// ============================================================================
// Channel helpers
// ============================================================================

impl Chan {
    /// Duplicate a reference to the same channel.
    pub fn dup(&self) -> Self {
        self.clone()
    }

    pub fn parent(&mut self) -> Result<Chan, VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        if dev.walk(self, "..").is_err() {
            return Err(VfsError::Enoent);
        }
        Ok(self.dup())
    }

    pub fn walk_to(&mut self, name: &str) -> Result<Option<Qid>, VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        dev.walk(self, name).map_err(VfsError::from_dev_error)
    }

    pub fn open(&mut self, mode: u8) -> Result<(), VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        dev.open(self, mode).map_err(VfsError::from_dev_error)?;
        self.mode = mode;
        Ok(())
    }

    pub fn create(&mut self, name: &str, mode: u8, perm: u32) -> Result<(), VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        dev.create(self, name, mode, perm).map_err(VfsError::from_dev_error)
    }

    pub fn symlink(&mut self, name: &str, target: &[u8]) -> Result<(), VfsError> {
        let device = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        device.symlink(self, name, target).map_err(VfsError::from_dev_error)
    }

    pub fn readlink(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        let device = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        device.readlink(self, buf).map_err(VfsError::from_dev_error)
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        let result = dev.read(self, buf, self.offset).map_err(VfsError::from_dev_error)?;
        self.offset += result as u64;
        Ok(result)
    }

    pub fn write(&mut self, buf: &[u8]) -> Result<usize, VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        let result = dev.write(self, buf, self.offset).map_err(VfsError::from_dev_error)?;
        self.offset += result as u64;
        Ok(result)
    }

    pub fn seek(&mut self, offset: u64, whence: u8) -> Result<u64, VfsError> {
        match whence {
            0 => self.offset = offset,
            1 => self.offset = self.offset.saturating_add(offset),
            2 => {
                // Seek to end-of-file: ask the device for the file length.
                let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
                let len = dev
                    .stat(self)
                    .map(|d| d.length)
                    .map_err(|_| VfsError::Eio)?;
                self.offset = len;
            }
            _ => return Err(VfsError::Einval),
        }
        Ok(self.offset)
    }

    pub fn stat(&mut self) -> Result<DirEntry, VfsError> {
        let dev = devs_mut().get_mut(self.dev).ok_or(VfsError::Enoent)?;
        dev.stat(self).map_err(VfsError::from_dev_error)
    }
}

// ============================================================================
// Public operations
// ============================================================================

pub fn open(path: &[u8], mode: u32) -> Result<Chan, VfsError> {
    let mut chan = namec(path, NamecMode::Open(mode), 0, 0)?;
    chan.open(mode as u8)?;
    Ok(chan)
}

/// Adapter that exposes a kernel `dev::Chan` through the `proc::Chan` trait.
pub struct DevChanAdapter {
    chan: Chan,
    directory_records: Option<alloc::sync::Arc<[u8]>>,
    remove_on_publish: bool,
}

impl DevChanAdapter {
    pub fn new(chan: Chan) -> Self {
        Self { chan, directory_records: None, remove_on_publish: false }
    }

    fn defer_remove_on_close(&mut self) {
        // The device checked ORCLOSE permissions during open. Activate it
        // when userspace receives the descriptor.
        self.remove_on_publish = self.chan.flag & crate::chan::chanflag::CRCLOSE != 0;
        self.chan.flag &= !crate::chan::chanflag::CRCLOSE;
    }

    fn install(mut self, fd: crate::proc::PreparedDeviceFd, close_on_exec: bool) -> crate::syscall::Result<i32> {
        if let Some(id) = crate::procfs::fd_target(&self.chan) {
            return fd.install_other(crate::devfd::FdReport::process(self.chan, id)?, close_on_exec);
        }
        self.defer_remove_on_close();
        Ok(fd.install(self, close_on_exec))
    }

    fn into_file(mut self) -> crate::syscall::Result<alloc::boxed::Box<dyn crate::proc::Chan>> {
        if let Some(id) = crate::procfs::fd_target(&self.chan) {
            crate::devfd::FdReport::process(self.chan, id)
        } else {
            self.defer_remove_on_close();
            let storage = match alloc::boxed::Box::<Self>::try_new_uninit() {
                Ok(storage) => storage,
                Err(_) => {
                    crate::proc::Chan::close(&mut self);
                    return Err(crate::syscall::Error::Enomem);
                }
            };
            Ok(alloc::boxed::Box::write(storage, self))
        }
    }

    pub(crate) fn pending_names(&self, address: u64, size: usize) -> Result<Option<crate::devmnt::PendingIo>, dev::Error> {
        crate::devmnt::PendingIo::list(&self.chan, address, size)
    }

    fn read_channel(&mut self, buf: &mut [u8], interruptible: bool) -> crate::proc::Result<usize> {
        let count = self.read_channel_at(buf, self.chan.offset, interruptible)?;
        self.chan.offset += count as u64;
        Ok(count)
    }

    fn read_channel_at(&mut self, buf: &mut [u8], offset: u64, interruptible: bool) -> crate::proc::Result<usize> {
        let device = devs_mut().get_mut(self.chan.dev).ok_or(crate::proc::Error::Eio)?;
        let result = if interruptible {
            device.read_interruptible(&mut self.chan, buf, offset)
        } else {
            device.read(&mut self.chan, buf, offset)
        };
        result.map_err(|error| match error {
            DevError::Enoent => crate::proc::Error::Enoent,
            DevError::Eintr => crate::proc::Error::Eintr,
            DevError::Eagain => crate::proc::Error::Eagain,
            DevError::Remote(error) => crate::proc::Error::Remote(error),
            _ => crate::proc::Error::Eio,
        })
    }

    fn read_names(&mut self, buf: &mut [u8]) -> crate::proc::Result<usize> {
        let offset = self.chan.offset;
        let count = crate::devmnt::read_names(&mut self.chan, buf, offset).map_err(|error| match error {
            DevError::Eintr => crate::proc::Error::Eintr,
            DevError::Remote(error) => crate::proc::Error::Remote(error),
            _ => crate::proc::Error::Eio,
        })?;
        self.chan.offset += count as u64;
        Ok(count)
    }

    fn read_directory(&mut self, output: &mut [u8], interruptible: bool) -> crate::proc::Result<usize> {
        use crate::proc::Error;

        if dev::devs().find_by_char('M') == Some(self.chan.dev) {
            return self.read_channel(output, interruptible);
        }
        if output.is_empty() {
            return Ok(0);
        }
        if self.directory_records.is_none() {
            let records = if dev::devs().find_by_char('s') == Some(self.chan.dev) {
                crate::devsrv::directory_records(self.chan.dev).map_err(|_| Error::Eio)?
            } else {
                local_directory_records(&self.chan)?
            };
            self.directory_records = Some(records.into());
        }
        let offset = usize::try_from(self.chan.offset).map_err(|_| Error::Einval)?;
        let records = self.directory_records.as_deref().unwrap().get(offset..).ok_or(Error::Einval)?;
        let mut count = 0;
        while count < records.len() {
            let size = u16::from_le_bytes([records[count], records[count + 1]]) as usize + 2;
            if size > output.len() - count {
                if count == 0 {
                    return Err(Error::Einval);
                }
                break;
            }
            count += size;
        }
        output[..count].copy_from_slice(&records[..count]);
        self.chan.offset += count as u64;
        Ok(count)
    }
}

fn local_directory_records(chan: &Chan) -> crate::proc::Result<Vec<u8>> {
    use crate::proc::Error;

    let mut directory = chan.try_dup().map_err(|_| Error::Enomem)?;
    let mut names = Vec::new();
    let mut buffer = [0; 512];
    loop {
        let count = dev::dev_read(&mut directory, &mut buffer, names.len() as u64).map_err(|_| Error::Eio)?;
        if count == 0 {
            break;
        }
        names.try_reserve(count).map_err(|_| Error::Enomem)?;
        names.extend_from_slice(&buffer[..count]);
    }
    let mut records = Vec::new();
    for name in names.split(|byte| *byte == b'\n').filter(|name| !name.is_empty()) {
        let name = core::str::from_utf8(name).map_err(|_| Error::Eio)?;
        let path = chan.namespace_path.as_deref().map(|parent| {
            let mut path = copy_path_bytes(parent)?;
            append_component(&mut path, name.as_bytes())?;
            Ok::<_, VfsError>(path)
        }).transpose().map_err(|_| Error::Enomem)?;
        let mut child = match boot_mount_child(chan, name.as_bytes()).map_err(|_| Error::Enomem)? {
            Some(mounted) => mounted,
            None => {
                let mut child = chan.try_dup().map_err(|_| Error::Enomem)?;
                match child.walk_to(name) {
                    Ok(Some(_)) => namespace_mounts(&child).map_err(|_| Error::Enomem)?
                        .and_then(|entries| entries.into_iter().next().map(|entry| entry.root))
                        .unwrap_or(child),
                    Ok(None) => continue,
                    Err(error) if error.is_not_found() => continue,
                    Err(VfsError::Remote(error)) => return Err(Error::Remote(error)),
                    Err(_) => return Err(Error::Eio),
                }
            }
        };
        child.namespace_path = path;
        let record = crate::devmnt::stat_record(&mut child, true).map_err(|_| Error::Eio)?;
        records.try_reserve(record.len()).map_err(|_| Error::Enomem)?;
        records.extend(record);
    }
    Ok(records)
}

impl crate::proc::Chan for DevChanAdapter {
    fn access_mode(&self) -> u8 {
        match self.chan.mode & 3 {
            3 => 0,
            mode => mode,
        }
    }

    fn dev_chan(&self) -> Option<Chan> {
        let mut chan = self.chan.clone();
        chan.flag &= !crate::chan::chanflag::CRCLOSE;
        Some(chan)
    }

    fn try_dev_chan(&self) -> Result<Option<Chan>, alloc::collections::TryReserveError> {
        let mut chan = self.chan.try_dup()?;
        chan.flag &= !crate::chan::chanflag::CRCLOSE;
        Ok(Some(chan))
    }

    fn io_device_chan(&self) -> Option<Chan> {
        let mut chan = self.chan.dup_for_io();
        chan.flag &= !crate::chan::chanflag::CRCLOSE;
        Some(chan)
    }

    fn read(&mut self, buf: &mut [u8]) -> crate::proc::Result<usize> {
        if self.chan.qid.type_ & dev::qidtype::DIR != 0 {
            self.read_directory(buf, false)
        } else {
            self.read_channel(buf, false)
        }
    }

    fn read_interruptible(&mut self, buf: &mut [u8]) -> crate::proc::Result<usize> {
        if self.chan.qid.type_ & dev::qidtype::DIR != 0 {
            self.read_directory(buf, true)
        } else {
            self.read_channel(buf, true)
        }
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> crate::proc::Result<usize> {
        if self.chan.qid.type_ & dev::qidtype::DIR == 0 {
            return self.read_channel_at(buf, offset, false);
        }
        if offset == 0 {
            self.set_offset(0);
        } else if offset != self.chan.offset {
            return Err(crate::proc::Error::Edirseek);
        }
        self.read_directory(buf, false)
    }

    fn write(&mut self, buf: &[u8]) -> crate::proc::Result<usize> {
        let count = self.write_at(buf, self.chan.offset)?;
        self.chan.offset += count as u64;
        Ok(count)
    }

    fn write_at(&mut self, buf: &[u8], offset: u64) -> crate::proc::Result<usize> {
        let dev = match devs_mut().get_mut(self.chan.dev) {
            Some(d) => d,
            None => return Err(crate::proc::Error::Eio),
        };
        match dev.write(&mut self.chan, buf, offset) {
            Ok(count) => Ok(count),
            Err(DevError::Enoent) => Err(crate::proc::Error::Enoent),
            Err(DevError::Eintr) => Err(crate::proc::Error::Eintr),
            Err(DevError::Eagain) => Err(crate::proc::Error::Eagain),
            Err(DevError::Enomem) => Err(crate::proc::Error::Enomem),
            Err(DevError::Erofs) => Err(crate::proc::Error::Erofs),
            Err(DevError::Etoobig) => Err(crate::proc::Error::Etoobig),
            Err(DevError::Remote(error)) => Err(crate::proc::Error::Remote(error)),
            Err(_) => Err(crate::proc::Error::Eio),
        }
    }

    fn close(&mut self) {
        if let Some(dev) = devs_mut().get_mut(self.chan.dev) {
            dev.close(&mut self.chan);
        }
    }

    fn publish(&mut self) {
        if core::mem::take(&mut self.remove_on_publish) {
            self.chan.flag |= crate::chan::chanflag::CRCLOSE;
        }
    }

    fn pending_close(&mut self) -> Option<crate::devmnt::PendingClose> {
        crate::devmnt::PendingClose::start(&mut self.chan)
    }

    fn dev(&self) -> usize {
        self.chan.dev
    }

    fn offset(&self) -> u64 {
        self.chan.offset
    }

    fn set_offset(&mut self, offset: u64) {
        self.chan.offset = offset;
        if offset == 0 {
            self.directory_records = None;
        }
    }

    fn seek(&mut self, offset: i64, whence: u8) -> crate::proc::Result<i64> {
        if crate::devpipe::is_open_end(&self.chan) {
            return Err(crate::proc::Error::Eisstream);
        }
        if whence > 2 {
            return Err(crate::proc::Error::Einval);
        }
        if crate::procfs::is_memory_channel(&self.chan) {
            let position = match whence {
                0 => Some(offset as u64),
                1 => self.chan.offset.checked_add_signed(offset),
                _ => None,
            }.ok_or(crate::proc::Error::Einval)?;
            self.chan.offset = position;
            return Ok(position as i64);
        }
        if self.chan.qid.type_ & dev::qidtype::DIR != 0 && (whence != 0 || offset != 0) {
            return Err(crate::proc::Error::Eisdir);
        }
        let base = match whence {
            0 => 0,
            1 => self.chan.offset,
            2 => self.stat()?.length,
            _ => return Err(crate::proc::Error::Einval),
        };
        let position = base.checked_add_signed(offset).and_then(|value| i64::try_from(value).ok())
            .ok_or(crate::proc::Error::Enegoff)?;
        self.set_offset(position as u64);
        Ok(position)
    }

    fn try_dup(&self) -> crate::proc::Result<alloc::boxed::Box<dyn crate::proc::Chan>> {
        let mut chan = self.chan.try_dup().map_err(|_| crate::proc::Error::Enomem)?;
        chan.flag &= !crate::chan::chanflag::CRCLOSE;
        let copy = alloc::boxed::Box::try_new(Self {
            chan,
            directory_records: self.directory_records.clone(),
            remove_on_publish: false,
        }).map_err(|_| crate::proc::Error::Enomem)?;
        Ok(copy)
    }

    fn stat(&mut self) -> crate::proc::Result<crate::dev::DirEntry> {
        let dev = match devs_mut().get_mut(self.chan.dev) {
            Some(d) => d,
            None => return Err(crate::proc::Error::Eio),
        };
        match dev.stat(&mut self.chan) {
            Ok(s) => Ok(s),
            Err(_) => Err(crate::proc::Error::Eio),
        }
    }
}

fn fgrp() -> Option<&'static mut crate::proc::Fgrp> {
    crate::proc::curproc_mut()
        .and_then(|p| p.fgrp.as_mut())
        .map(|b| b.as_mut())
}

pub(crate) fn fd_channel(fd: i32) -> crate::proc::Result<Option<Box<dyn crate::proc::Chan>>> {
    fgrp().map(|group| group.get_channel(fd)).transpose().map(Option::flatten)
}

pub(crate) fn has_fd_channel(fd: i32) -> bool {
    fgrp().is_some_and(|group| group.has_channel(fd))
}

pub(crate) enum PathOperation {
    Open { mode: u32, destination: Option<i32> },
    Create { mode: u32, perm: u32, destination: Option<i32> },
    Remove,
    Rename(Vec<u8>),
    Stat(crate::syscall::StatOutput),
    Wstat(Vec<u8>),
    Permissions(PermissionChange),
    Acl { uid: u32, bits: u32, query: bool },
    List { address: u64, size: usize },
    Chdir(Vec<u8>),
    Bind { target: Vec<u8>, flags: u32 },
    Mount { file: Option<Box<dyn crate::proc::Chan>>, auth: Option<Chan>, flags: u32, spec: Vec<u8> },
    Unmount(Option<Vec<u8>>),
}

#[derive(Clone, Copy)]
pub(crate) enum PermissionChange {
    Mode(u32),
    Owner { uid: u32, gid: u32 },
}

impl PermissionChange {
    pub(crate) fn apply(self, proc: &crate::proc::Proc, mut entry: DirEntry) -> crate::syscall::Result<DirEntry> {
        use crate::syscall::Error;
        if proc.uid != 0 && proc.uid != entry.uid {
            return Err(Error::Eperm);
        }
        match self {
            Self::Mode(mode) => entry.mode = (entry.mode & !0o777) | (mode & 0o777),
            Self::Owner { uid, gid } => {
                if proc.uid != 0 && ((uid != u32::MAX && uid != entry.uid)
                    || (gid != u32::MAX && gid != entry.gid && !proc.groups.contains(&gid)))
                {
                    return Err(Error::Eperm);
                }
                if uid != u32::MAX { entry.uid = uid; }
                if gid != u32::MAX { entry.gid = gid; }
            }
        }
        Ok(entry)
    }
}

pub(crate) struct PendingPath {
    operation: PathOperation,
    lookup: Option<PathLookup>,
    resolved: Option<Chan>,
    bind_mounts: Option<Vec<MountEntry>>,
    mutation: Option<crate::devmnt::PendingOpen>,
    opening: Option<DirectoryOpens>,
    io: Option<crate::devmnt::PendingIo>,
    listing: Option<ListNames>,
    descriptor: Option<crate::proc::PreparedDeviceFd>,
}

impl PendingPath {
    pub(crate) fn new(path: &[u8], operation: PathOperation) -> Result<Self, VfsError> {
        let mut lookup = match operation {
            PathOperation::Mount { .. } | PathOperation::Unmount(_) | PathOperation::Chdir(_) => {
                PathLookup::mount_target(path)?
            }
            PathOperation::Remove | PathOperation::Rename(_) => PathLookup::no_follow(path)?,
            _ => PathLookup::new(path)?,
        };
        if let PathOperation::Create { perm, .. } = operation {
            lookup.creating(perm)?;
        }
        Ok(Self { operation, lookup: Some(lookup), resolved: None, bind_mounts: None, mutation: None,
            opening: None, io: None, listing: None, descriptor: None })
    }

    pub(crate) fn progress(&mut self, proc: &mut crate::proc::Proc) -> crate::syscall::Result<Option<usize>> {
        use crate::syscall::{self, Error};

        while let Some(lookup) = &mut self.lookup {
            let Some(mut chan) = lookup.progress(true, proc.has_pending_signals())? else { return Ok(None) };
            let missing_name = lookup.missing_name.take();
            let mounts = lookup.final_mounts.take();
            self.lookup = None;
            match &mut self.operation {
                PathOperation::Create { mode, perm, destination } => {
                    use crate::devmnt::{FidOperation, PendingOpen};

                    let clean_mode = *mode & !(OCEXEC | OEXCL);
                    let close_on_exec = *mode & OCEXEC != 0;
                    let directory = *perm & 0x8000_0000 != 0;
                    let native = proc.native_plan9 || destination.is_some();
                    if missing_name.is_none() && *mode & OEXCL != 0 {
                        return Err(VfsError::Eexists.into());
                    }
                    if native && clean_mode & 3 == OEXEC
                        && (directory || chan.qid.type_ & dev::qidtype::DIR != 0 && missing_name.is_none())
                    {
                        return Err(Error::Eexecdir);
                    }
                    let wire_mode = if native { clean_mode } else { clean_mode & !ORCLOSE };
                    let operation = if let Some(name) = &missing_name {
                        FidOperation::Create { mode: wire_mode as u8, perm: *perm, name: copy_path_bytes(name)? }
                    } else {
                        let remote_mode = if directory { wire_mode } else { wire_mode | OTRUNC };
                        FidOperation::Open(remote_mode as u8)
                    };
                    let descriptor = prepare_device_fd(proc, *destination)?;
                    match PendingOpen::start_operation(chan, operation) {
                        Ok(pending) => {
                            self.descriptor = Some(descriptor);
                            self.mutation = Some(pending);
                        }
                        Err(mut local) => {
                            mark_remove_on_close(&mut local, clean_mode, native);
                            if let Some(name) = &missing_name {
                                create_on(&mut local, name, clean_mode, *perm)?;
                            }
                            return finish_local_create(proc, local, clean_mode, directory, close_on_exec, descriptor)
                                .map(|fd| Some(fd as usize));
                        }
                    }
                }
                PathOperation::Remove => {
                    if proc.native_plan9 && chan.flag & dev::MOUNT_POINT != 0 {
                        return Err(Error::Eismtpt);
                    }
                    match crate::devmnt::PendingOpen::start_operation(chan, crate::devmnt::FidOperation::Remove) {
                        Ok(pending) => self.mutation = Some(pending),
                        Err(mut local) => {
                            remove_on(&mut local)?;
                            let _ = dev::dev_close(&mut local);
                            return Ok(Some(0));
                        }
                    }
                }
                PathOperation::Rename(target) => {
                    if let Some(source) = self.resolved.take() {
                        if source.dev != chan.dev {
                            return Err(Error::Enotsup);
                        }
                        let name = file_name(target).ok_or(Error::Einval)?;
                        let name = core::str::from_utf8(name).map_err(|_| Error::Einval)?;
                        let parent = if missing_name.is_some() {
                            chan
                        } else {
                            if chan.flag & dev::MOUNT_POINT != 0 {
                                return Err(Error::Eismtpt);
                            }
                            if MountKey::of(&source) != MountKey::of(&chan) {
                                return Err(Error::Eexists);
                            }
                            chan.parent()?
                        };
                        let device = devs_mut().get_mut(source.dev).ok_or(Error::Enoent)?;
                        return device.rename(&source, &parent, name).map(|()| Some(0)).map_err(Error::from);
                    }
                    if dev::devs().find_by_char('f') != Some(chan.dev) {
                        return Err(Error::Enotsup);
                    }
                    if chan.flag & dev::MOUNT_POINT != 0 {
                        return Err(Error::Eismtpt);
                    }
                    let mut lookup = PathLookup::no_follow(target)?;
                    let directory = chan.qid.type_ & dev::qidtype::DIR != 0;
                    lookup.creating(if directory { 0x8000_0000 } else { 0 })?;
                    self.resolved = Some(chan);
                    self.lookup = Some(lookup);
                }
                PathOperation::Chdir(path) => {
                    syscall::change_directory(proc, chan, path)?;
                    return Ok(Some(0));
                }
                PathOperation::Bind { target, flags } => {
                    if let Some(source) = self.resolved.take() {
                        install_mount(source, chan, *flags, self.bind_mounts.take())?;
                        return Ok(Some(0));
                    }
                    self.resolved = Some(chan);
                    self.bind_mounts = mounts;
                    self.lookup = Some(PathLookup::mount_target(target)?);
                }
                PathOperation::Mount { file, auth, flags, spec } => {
                    use crate::devmnt::{self, ConnectOperation, PendingConnect};

                    let file = file.take().ok_or(Error::Ebadfd)?;
                    let user = proc.uname.split(|byte| *byte == 0).next().unwrap_or_default();
                    if let Some(stream) = devmnt::mux_stream(file.as_ref()) {
                        let operation = ConnectOperation::Mount { target: chan, flags: *flags, auth: auth.take() };
                        self.io = Some(PendingConnect::start(file, stream, operation, user, spec)?);
                    } else {
                        let root = devmnt::attach_fd(file, auth.as_ref(), user, spec)?;
                        replace_mount(root, chan, *flags)?;
                        return Ok(Some(0));
                    }
                }
                PathOperation::Unmount(source) => {
                    if let Some(source) = source {
                        if let Some(target) = self.resolved.take() {
                            let transport = if crate::devsrv::is_service(&chan) {
                                crate::devsrv::open_service(&chan, 0)?.open_id()
                            } else if crate::devfd::is_descriptor(&chan) {
                                crate::devfd::reopen(&chan, 0, proc.native_plan9)?.open_id()
                            } else {
                                None
                            };
                            unmount_namespace(target, Some((chan, transport)))?;
                            return Ok(Some(0));
                        }
                        self.resolved = Some(chan);
                        self.lookup = Some(PathLookup::start(source, true)?);
                    } else {
                        unmount_namespace(chan, None)?;
                        return Ok(Some(0));
                    }
                }
                PathOperation::Open { mode, destination } => {
                    let clean_mode = *mode & !OCEXEC;
                    let close_on_exec = *mode & OCEXEC != 0;
                    let native = proc.native_plan9 || destination.is_some();
                    if native && clean_mode & 3 == OEXEC && chan.qid.type_ & dev::qidtype::DIR != 0 {
                        return Err(Error::Eexecdir);
                    }
                    if let Some(fd) = open_special(proc, &chan, clean_mode, close_on_exec, *destination)? {
                        return Ok(Some(fd as usize));
                    }
                    let opening = DirectoryOpens::new(chan, clean_mode as u8,
                        mounts.filter(|_| clean_mode == 0), native)?;
                    if !opening.union {
                        self.descriptor = Some(prepare_device_fd(proc, *destination)?);
                    }
                    self.opening = Some(opening);
                }
                PathOperation::List { .. } => {
                    if chan.qid.type_ & dev::qidtype::DIR == 0 {
                        return Err(Error::Enotdir);
                    }
                    self.opening = Some(DirectoryOpens::new(chan, 0, mounts, false)?);
                }
                PathOperation::Stat(output) => {
                    self.io = crate::devmnt::PendingIo::stat(&chan, *output, true)?;
                    if self.io.is_none() {
                        let result = crate::devmnt::stat_record(&mut chan, true);
                        let _ = dev::dev_close(&mut chan);
                        return output.write(proc, &result?).map(Some);
                    }
                }
                PathOperation::Wstat(stat) => {
                    if proc.native_plan9 {
                        crate::devmnt::check_mount_wstat(&chan, stat)?;
                    }
                    self.io = crate::devmnt::PendingIo::wstat(&chan, stat)?;
                    if self.io.is_none() {
                        crate::devmnt::wstat(&mut chan, stat)?;
                        return Ok(Some(stat.len()));
                    }
                }
                PathOperation::Permissions(change) => {
                    self.io = crate::devmnt::PendingIo::permissions(&chan, *change);
                    if self.io.is_none() {
                        let result = dev::dev_stat(&mut chan).map_err(Error::from)
                            .and_then(|entry| change.apply(proc, entry))
                            .and_then(|entry| dev::dev_wstat(&mut chan, &entry).map_err(Error::from));
                        let _ = dev::dev_close(&mut chan);
                        return result.map(|()| Some(0));
                    }
                }
                PathOperation::Acl { uid, bits, query } => {
                    return root_acl(proc, chan, *uid, *bits, *query).map(Some);
                }
            }
        }
        if let Some(mutation) = &mut self.mutation {
            let Some(chan) = mutation.open_channel(proc.has_pending_signals())? else { return Ok(None) };
            return match self.operation {
                PathOperation::Create { mode, .. } => {
                    let descriptor = self.descriptor.take().ok_or(Error::Eio)?;
                    DevChanAdapter::new(chan).install(descriptor, mode & OCEXEC != 0).map(|fd| Some(fd as usize))
                }
                PathOperation::Remove => Ok(Some(0)),
                _ => Err(Error::Eio),
            };
        }
        if let Some(io) = &mut self.io {
            return io.poll(proc).transpose();
        }
        if let Some(opening) = &mut self.opening {
            let Some(mut opened) = opening.progress(proc.has_pending_signals())? else { return Ok(None) };
            let union = opening.union;
            self.opening = None;
            if let PathOperation::Open { mode, destination } = self.operation {
                if !union {
                    let descriptor = self.descriptor.take().ok_or(Error::Eio)?;
                    let file = opened.pop().ok_or(Error::Eio)?;
                    return file.install(descriptor, mode & OCEXEC != 0).map(|fd| Some(fd as usize));
                }
                let channel = alloc::boxed::Box::try_new(UnionDirectory::try_new(opened)?).map_err(|_| Error::Enomem)?;
                return Ok(Some(install_open_channel(proc, channel, mode & OCEXEC != 0, destination)? as usize));
            }
            self.listing = Some(ListNames { directories: opened.into_iter(), pending: None, copied: 0 });
        }
        if let (Some(listing), PathOperation::List { address, size }) = (&mut self.listing, &self.operation) {
            return listing.progress(proc, *address, *size);
        }
        Err(Error::Eio)
    }
}

fn root_acl(proc: &crate::proc::Proc, mut chan: Chan, uid: u32, bits: u32, query: bool) -> crate::syscall::Result<usize> {
    use crate::syscall::Error;
    if dev::devs().find_by_char(ROOTDEV) != Some(chan.dev) {
        return Err(Error::Eperm);
    }
    let entry = dev::dev_stat(&mut chan);
    let _ = dev::dev_close(&mut chan);
    let entry = entry?;
    if proc.uid != 0 && proc.uid != entry.uid {
        return Err(Error::Eperm);
    }
    let root = devs_mut().get_mut(chan.dev).and_then(|device| device.as_any_mut())
        .and_then(|device| device.downcast_mut::<crate::rootfs::RootFsDev>()).ok_or(Error::Enoent)?;
    if query {
        return Ok(root.acl_bits(entry.qid.path, uid) as usize);
    }
    root.set_acl(entry.qid.path, uid, bits)?;
    Ok(0)
}

fn open_special(proc: &crate::proc::Proc, chan: &Chan, mode: u32, close_on_exec: bool, destination: Option<i32>) -> crate::syscall::Result<Option<i32>> {
    if let Some(image) = crate::procfs::open_exec_image(chan, mode) {
        let image = image.map_err(VfsError::from_dev_error)?;
        return install_open_channel(proc, DevChanAdapter::new(image).into_file()?, close_on_exec, destination).map(Some);
    }
    if crate::devfd::is_descriptor(chan) {
        return install_open_channel(proc, crate::devfd::reopen(chan, mode, proc.native_plan9)?, close_on_exec, destination).map(Some);
    }
    if crate::devsrv::is_service(chan) {
        let published = crate::devsrv::open_service(chan, mode).map_err(VfsError::from_dev_error)?;
        return install_open_channel(proc, published, close_on_exec, destination).map(Some);
    }
    Ok(None)
}

#[cfg(test)]
#[test_case]
fn proc_text_open_heap_failure_keeps_the_image_and_destination() {
    use crate::proc::{Proc, State};
    use crate::syscall::Error;

    let mut target = Proc::try_boxed(None).unwrap();
    target.state = State::Stopped;
    let mut image = Chan::new(0, Qid::new(19, 0, dev::qidtype::FILE), 0);
    image.namespace_path = Some(b"/bin/example".to_vec());
    target.exec_image = Some(image);
    let processes = crate::proc::proctable_mut();
    let pid = processes.assign_id(&mut target).unwrap();
    let path = target.id().qid_path(crate::procfs::ProcQid::Text as u8);
    assert_eq!(processes.add(target), Some(pid));
    let device = dev::devs().find_by_char('p').unwrap();
    let text = Chan::new(device, Qid::new(path, 0, dev::qidtype::FILE), 0);

    let mut reader = Proc::new();
    reader.fork_groups(None, 0).unwrap();
    let current = DevChanAdapter::new(Chan::new(0, Qid::new(11, 0, dev::qidtype::FILE), 0));
    assert!(reader.fgrp.as_deref().unwrap().set_fd(3, alloc::boxed::Box::new(current)));
    let read = |reader: &mut Proc| crate::proc::with_syscall_proc(reader, |reader| {
        open_special(reader, &text, 0, false, Some(3))
    });
    let initial = crate::heap::stats().live_bytes;
    // Image path, file adapter, shared channel owner and descriptor.
    for allocation in 1..=4 {
        let result = crate::heap::fail_allocation_on(allocation, || read(&mut reader));
        assert!(matches!(result, Err(Error::Enomem)));
        assert_eq!(crate::heap::stats().live_bytes, initial);
        let file = reader.fgrp.as_deref().unwrap().get_channel(3).unwrap().unwrap();
        assert_eq!(file.dev_chan().unwrap().qid.path, 11);
    }
    assert_eq!(read(&mut reader).unwrap(), Some(3));
    let target = crate::proc::proctable_mut().remove(pid).unwrap();
    assert_eq!(target.exec_image.as_ref().unwrap().namespace_path.as_deref(), Some(&b"/bin/example"[..]));
    let file = reader.fgrp.as_deref().unwrap().get_channel(3).unwrap().unwrap();
    assert_eq!(file.dev_chan().unwrap().qid.path, 19);
}

#[cfg(test)]
#[test_case]
fn device_fd_preparation_failure_releases_allocations_and_keeps_slots() {
    let group = crate::proc::Fgrp::try_new().unwrap();
    let before = crate::heap::stats().live_bytes;
    for allocation in 1..=3 {
        let result = crate::heap::fail_allocation_on(allocation, || group.prepare_device_fd(None));
        assert!(matches!(result, Err(crate::proc::Error::Enomem)));
        assert_eq!(crate::heap::stats().live_bytes, before);
    }
    let pending = group.prepare_device_fd(None).unwrap();
    let second = group.prepare_device_fd(None).unwrap();
    drop(pending);
    let chan = Chan::new(0, Qid::new(11, 0, dev::qidtype::FILE), 0);
    assert_eq!(group.prepare_device_fd(None).unwrap().install(DevChanAdapter::new(chan), false), 0);
    drop(second);
}

#[cfg(test)]
#[test_case]
fn local_remove_on_close_requires_a_published_descriptor() {
    use crate::proc::Proc;
    use crate::syscall::Error;

    let mut process = Proc::new();
    process.fork_groups(None, 0).unwrap();
    let device = dev::devs().find_by_char('e').unwrap();
    let root = || Chan::new(device, Qid::new(0, 0, dev::qidtype::DIR), 0);
    let name = "remove-on-close";
    crate::proc::with_syscall_proc(&mut process, |proc| {
        root().create(name, 0, 0o600).unwrap();
        let opened = || {
            let mut chan = root();
            chan.walk_to(name).unwrap().unwrap();
            mark_remove_on_close(&mut chan, ORCLOSE, true);
            chan.open(ORCLOSE as u8).unwrap();
            chan
        };
        let install = |chan| install_open_channel(proc, DevChanAdapter::new(chan).into_file()?, false, None);
        for allocation in 1..=3 {
            let chan = opened();
            let result = crate::heap::fail_allocation_on(allocation, || install(chan));
            assert!(matches!(result, Err(Error::Enomem)));
            assert!(root().walk_to(name).unwrap().is_some());
        }
        let fd = install(opened()).unwrap();
        drop(proc.fgrp.as_deref().unwrap().close_fd(fd).unwrap());
        assert!(matches!(root().walk_to(name), Err(VfsError::Enoent)));
    });
}

fn install_open_channel(proc: &crate::proc::Proc, chan: Box<dyn crate::proc::Chan>, close_on_exec: bool, destination: Option<i32>) -> crate::syscall::Result<i32> {
    match destination {
        Some(fd) => {
            let group = proc.fgrp.as_deref().ok_or(crate::syscall::Error::Ebadfd)?;
            Ok(group.replace_fd(fd, chan, close_on_exec)?)
        }
        None => alloc_channel(proc, chan, close_on_exec),
    }
}

pub(crate) fn prepare_device_fd(proc: &crate::proc::Proc, destination: Option<i32>) -> crate::syscall::Result<crate::proc::PreparedDeviceFd> {
    use crate::{proc::Error as ProcError, syscall::Error};
    let group = proc.fgrp.as_deref().ok_or(Error::Ebadfd)?;
    group.prepare_device_fd(destination).map_err(|error| match error {
        ProcError::Enofd if !proc.native_plan9 => Error::Enomem,
        error => Error::from(error),
    })
}

struct DirectoryOpens {
    channels: alloc::vec::IntoIter<Chan>,
    opened: Vec<DevChanAdapter>,
    active: Option<crate::devmnt::PendingOpen>,
    listener: Option<Chan>,
    mode: u8,
    union: bool,
    native: bool,
}

impl DirectoryOpens {
    fn new(chan: Chan, mode: u8, entries: Option<Vec<MountEntry>>, native: bool) -> Result<Self, VfsError> {
        let entries = entries.filter(|entries| entries.len() > 1 && chan.qid.type_ & dev::qidtype::DIR != 0);
        let union = entries.is_some();
        let count = entries.as_ref().map_or(1, Vec::len);
        let mut channels = Vec::new();
        let mut opened = Vec::new();
        channels.try_reserve_exact(count)?;
        opened.try_reserve_exact(count)?;
        if let Some(entries) = entries {
            for entry in entries {
                let mut root = entry.root;
                root.flag |= chan.flag & dev::MOUNT_POINT;
                root.namespace_path = chan.namespace_path.as_deref().map(copy_path_bytes).transpose()?;
                channels.push(root);
            }
        } else {
            channels.push(chan);
        }
        Ok(Self { channels: channels.into_iter(), opened, active: None, listener: None, mode, union, native })
    }

    fn progress(&mut self, interrupted: bool) -> Result<Option<Vec<DevChanAdapter>>, VfsError> {
        loop {
            let result = if let Some(listener) = &mut self.listener {
                if interrupted {
                    return Err(VfsError::Eintr);
                }
                if !crate::netfs::poll_listener(listener, self.mode).map_err(VfsError::from_dev_error)? {
                    return Ok(None);
                }
                Ok(self.listener.take())
            } else if let Some(active) = &mut self.active {
                let result = active.open_channel(interrupted).map_err(VfsError::from_dev_error);
                if matches!(result, Ok(None)) {
                    return Ok(None);
                }
                self.active = None;
                result
            } else if let Some(chan) = self.channels.next() {
                if crate::netfs::is_listener(&chan) {
                    self.listener = Some(chan);
                    continue;
                }
                let wire_mode = if self.native { self.mode } else { self.mode & !(ORCLOSE as u8) };
                match crate::devmnt::PendingOpen::start(chan, wire_mode) {
                    Ok(pending) => {
                        self.active = Some(pending);
                        continue;
                    }
                    Err(mut chan) => {
                        mark_remove_on_close(&mut chan, u32::from(self.mode), self.native);
                        chan.open(self.mode).map(|()| Some(chan))
                    }
                }
            } else if self.opened.is_empty() {
                return Err(VfsError::Eperm);
            } else {
                return Ok(Some(core::mem::take(&mut self.opened)));
            };
            match result {
                Ok(Some(chan)) => self.opened.push(DevChanAdapter::new(chan)),
                Err(error) if matches!(error, VfsError::Eintr | VfsError::Enomem) || !self.union => return Err(error),
                _ => {}
            }
        }
    }
}

impl Drop for DirectoryOpens {
    fn drop(&mut self) {
        for opened in &mut self.opened {
            crate::proc::Chan::close(opened);
        }
    }
}

struct ListNames {
    directories: alloc::vec::IntoIter<DevChanAdapter>,
    pending: Option<crate::devmnt::PendingIo>,
    copied: usize,
}

impl ListNames {
    fn progress(&mut self, proc: &mut crate::proc::Proc, address: u64, size: usize) -> crate::syscall::Result<Option<usize>> {
        while self.copied < size {
            if let Some(pending) = &mut self.pending {
                let Some(count) = pending.poll(proc).transpose()? else { return Ok(None) };
                self.pending = None;
                self.copied += count;
            } else if let Some(mut directory) = self.directories.next() {
                let remaining = size - self.copied;
                let destination = address + self.copied as u64;
                match directory.pending_names(destination, remaining) {
                    Ok(Some(pending)) => self.pending = Some(pending),
                    Err(error) => {
                        crate::proc::Chan::close(&mut directory);
                        return Err(error.into());
                    }
                    Ok(None) => {
                        let mut output = Vec::new();
                        if output.try_reserve_exact(remaining).is_err() {
                            crate::proc::Chan::close(&mut directory);
                            return Err(crate::syscall::Error::Enomem);
                        }
                        output.resize(remaining, 0);
                        let result = directory.read_names(&mut output);
                        crate::proc::Chan::close(&mut directory);
                        let count = result?;
                        crate::syscall::put_user_bytes(proc, destination, &output[..count])?;
                        self.copied += count;
                    }
                }
            } else {
                break;
            }
        }
        Ok(Some(self.copied))
    }
}

impl Drop for ListNames {
    fn drop(&mut self) {
        for mut directory in self.directories.by_ref() {
            crate::proc::Chan::close(&mut directory);
        }
    }
}

fn alloc_channel(proc: &crate::proc::Proc, chan: alloc::boxed::Box<dyn crate::proc::Chan>, close_on_exec: bool) -> crate::syscall::Result<i32> {
    use crate::syscall::Error;
    let group = proc.fgrp.as_deref().ok_or(Error::Eperm)?;
    let fd = group.try_alloc_fd_with_exec_mode(chan, close_on_exec)?;
    if fd < 0 {
        Err(if proc.native_plan9 { Error::Enofd } else { Error::Enomem })
    } else {
        Ok(fd)
    }
}

struct UnionCursor {
    directories: Vec<DevChanAdapter>,
    index: usize,
    offset: u64,
    busy: bool,
}

impl UnionCursor {
    fn rewind(&mut self) {
        self.offset = 0;
        self.index = 0;
        for directory in &mut self.directories {
            directory.set_offset(0);
        }
    }
}

impl Drop for UnionCursor {
    fn drop(&mut self) {
        for directory in &mut self.directories {
            directory.close();
        }
    }
}

#[doc(hidden)]
pub struct PendingUnionRead {
    cursor: Arc<Spinlock<UnionCursor>>,
    address: u64,
    size: usize,
    position: Option<u64>,
    claimed: bool,
    active: Option<crate::devmnt::PendingData>,
}

impl PendingUnionRead {
    pub(crate) fn progress(&mut self, proc: &crate::proc::Proc) -> crate::syscall::Result<Option<usize>> {
        use crate::syscall::{self, Error};

        if !self.claimed {
            if proc.has_pending_signals() {
                return Err(Error::Eintr);
            }
            let mut cursor = self.cursor.lock();
            if cursor.busy {
                return Ok(None);
            }
            if self.position == Some(0) {
                cursor.rewind();
            }
            cursor.busy = true;
            self.claimed = true;
        }
        loop {
            if let Some(active) = &mut self.active {
                let Some(count) = active.poll(proc).transpose()? else { return Ok(None) };
                self.active = None;
                let mut cursor = self.cursor.lock();
                if count != 0 {
                    let index = cursor.index;
                    cursor.directories[index].chan.offset += count as u64;
                    cursor.offset += count as u64;
                    return Ok(Some(count));
                }
                cursor.index += 1;
                continue;
            }
            if proc.has_pending_signals() {
                return Err(Error::Eintr);
            }
            let mut cursor = self.cursor.lock();
            let index = cursor.index;
            let Some(directory) = cursor.directories.get_mut(index) else { return Ok(Some(0)) };
            if let Ok(pending) = crate::devmnt::PendingData::start(directory.try_dup()?, self.address, self.size, false, None) {
                self.active = Some(pending);
                continue;
            }
            let capacity = self.size.min(u16::MAX as usize + 2);
            let mut output = Vec::new();
            output.try_reserve_exact(capacity).map_err(|_| Error::Enomem)?;
            output.resize(capacity, 0);
            let count = directory.read_directory(&mut output, true)?;
            if count != 0 {
                cursor.offset += count as u64;
                syscall::put_user_bytes(proc, self.address, &output[..count])?;
                return Ok(Some(count));
            }
            cursor.index += 1;
        }
    }
}

impl Drop for PendingUnionRead {
    fn drop(&mut self) {
        drop(self.active.take());
        if self.claimed {
            self.cursor.lock().busy = false;
        }
    }
}

struct UnionDirectory(Arc<Spinlock<UnionCursor>>);

impl UnionDirectory {
    fn try_new(directories: Vec<DevChanAdapter>) -> Result<Self, VfsError> {
        let cursor = UnionCursor { directories, index: 0, offset: 0, busy: false };
        Ok(Self(Arc::try_new(Spinlock::new(cursor)).map_err(|_| VfsError::Enomem)?))
    }
}

impl crate::proc::Chan for UnionDirectory {
    fn pending_union_read(&self, address: u64, size: usize, position: Option<u64>) -> Option<PendingUnionRead> {
        Some(PendingUnionRead { cursor: self.0.clone(), address, size, position, claimed: false, active: None })
    }

    fn read(&mut self, output: &mut [u8]) -> crate::proc::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let mut cursor = self.0.lock();
        if cursor.busy {
            return Err(crate::proc::Error::Eagain);
        }
        loop {
            let index = cursor.index;
            let Some(directory) = cursor.directories.get_mut(index) else { return Ok(0) };
            let count = directory.read_directory(output, true)?;
            if count > 0 {
                cursor.offset += count as u64;
                return Ok(count);
            }
            cursor.index += 1;
        }
    }

    fn write(&mut self, _input: &[u8]) -> crate::proc::Result<usize> {
        Err(crate::proc::Error::Eperm)
    }

    fn close(&mut self) {}

    fn dev(&self) -> usize { self.0.lock().directories[0].dev() }
    fn stat(&mut self) -> crate::proc::Result<DirEntry> { self.0.lock().directories[0].stat() }
    fn dev_chan(&self) -> Option<Chan> { self.0.lock().directories[0].dev_chan() }
    fn try_dev_chan(&self) -> Result<Option<Chan>, alloc::collections::TryReserveError> {
        self.0.lock().directories[0].try_dev_chan()
    }
    fn access_mode(&self) -> u8 { 0 }
    fn offset(&self) -> u64 { self.0.lock().offset }

    fn set_offset(&mut self, offset: u64) {
        let _ = self.seek(offset as i64, 0);
    }

    fn seek(&mut self, offset: i64, whence: u8) -> crate::proc::Result<i64> {
        if whence == 0 && offset == 0 {
            let mut cursor = self.0.lock();
            if cursor.busy {
                return Err(crate::proc::Error::Eagain);
            }
            cursor.rewind();
            Ok(0)
        } else {
            Err(if whence <= 2 { crate::proc::Error::Eisdir } else { crate::proc::Error::Einval })
        }
    }

    fn try_dup(&self) -> crate::proc::Result<alloc::boxed::Box<dyn crate::proc::Chan>> {
        let copy = alloc::boxed::Box::try_new(Self(self.0.clone())).map_err(|_| crate::proc::Error::Enomem)?;
        Ok(copy)
    }
}

fn finish_local_create(proc: &crate::proc::Proc, mut chan: Chan, mode: u32, directory: bool,
    close_on_exec: bool, descriptor: crate::proc::PreparedDeviceFd) -> crate::syscall::Result<i32> {
    if !directory && crate::devfd::is_descriptor(&chan) {
        let file = crate::devfd::reopen(&chan, mode, proc.native_plan9)?;
        return descriptor.install_other(file, close_on_exec);
    }
    if chan.flag & dev::CREATED_OPEN != 0 {
        return DevChanAdapter::new(chan).install(descriptor, close_on_exec);
    }
    chan.open(mode as u8)?;
    // Plan 9 `create` truncates an existing *file*.  Opening an existing
    // file goes through the walk path, so the truncation has to happen
    // here rather than in the device's create hook.  Directories are
    // never truncated — a DMDIR create would otherwise fail here after
    // the directory had already been created.
    if !directory {
        crate::dev::dev_truncate(&mut chan).map_err(VfsError::from_dev_error)?;
    }
    DevChanAdapter::new(chan).install(descriptor, close_on_exec)
}

pub fn sys_read(fd: i32, buf: &mut [u8]) -> Result<usize, VfsError> {
    let mut chan = fd_channel(fd).map_err(|_| VfsError::Enomem)?.ok_or(VfsError::Ebadfd)?;
    chan.read(buf).map_err(|_| VfsError::Eio)
}

pub fn sys_write(fd: i32, buf: &[u8]) -> Result<usize, VfsError> {
    let mut chan = fd_channel(fd).map_err(|_| VfsError::Enomem)?.ok_or(VfsError::Ebadfd)?;
    chan.write(buf).map_err(|_| VfsError::Eio)
}

pub fn sys_close(fd: i32) -> Result<(), VfsError> {
    let f = fgrp().ok_or(VfsError::Eperm)?;
    if f.close_fd(fd).is_none() {
        return Err(VfsError::Ebadfd);
    }
    Ok(())
}

pub fn sys_flock(_fd: i32, _operation: i32) -> Result<(), VfsError> {
    // Advisory locks are not implemented in the prototype.
    Err(VfsError::Enotsup)
}

pub fn symlink(target: &[u8], link: &[u8]) -> Result<(), VfsError> {
    let (parent, name) = match link.iter().rposition(|byte| *byte == b'/') {
        Some(0) => (&b"/"[..], &link[1..]),
        Some(index) => (&link[..index], &link[index + 1..]),
        None => (&b"."[..], link),
    };
    let name = core::str::from_utf8(name).map_err(|_| VfsError::Einval)?;
    if target.is_empty() || matches!(name, "." | "..") {
        return Err(VfsError::Einval);
    }
    let mut directory = namec(parent, NamecMode::Open(0), 0, 0)?;
    directory.symlink(name, target)
}

pub fn readlink(path: &[u8], buf: &mut [u8]) -> Result<usize, VfsError> {
    let mut channel = PathLookup::no_follow(path)?.progress(false, false)?.ok_or(VfsError::Eio)?;
    if channel.qid.type_ & dev::qidtype::LINK == 0 {
        return Err(VfsError::Einval);
    }
    channel.readlink(buf)
}

// ============================================================================
// Mount operations
// ============================================================================

pub fn init_vfs() {
    // Mount table starts empty; the root channel is installed during boot.
}

pub fn set_root_chan(chan: Chan) {
    *ROOT_CHAN.lock() = Some(chan);
}

pub fn mount(
    source: Option<&[u8]>,
    target: &[u8],
    fs_type: &[u8],
    flags: u32,
) -> Result<(), VfsError> {
    let src = source.unwrap_or(b"/");

    // A source such as `#p` names the device by the character after `#`.
    // A plain source such as `/` names the root device directly.
    let (dev_char, spec) = if src.len() >= 2 && src[0] == b'#' {
        (src[1] as char, core::str::from_utf8(&src[2..]).unwrap_or(""))
    } else {
        (src.first().copied().unwrap_or(b'#') as char,
         core::str::from_utf8(&src[1..]).unwrap_or(""))
    };

    let idx = dev::devs().find_by_char(dev_char).ok_or(VfsError::Enoent)?;
    let root = attach_device(idx, Some(spec), 0)?;

    let mut mp = MountPoint::new(src, target, fs_type);
    mp.flags = flags;
    mp.root = Some(root);
    let parent = parent_path(target);
    let mut absolute = Vec::new();
    let parent = if parent.starts_with(b"/") {
        parent
    } else {
        absolute.try_reserve_exact(1 + parent.len())?;
        absolute.push(b'/');
        absolute.extend_from_slice(parent);
        &absolute
    };
    let mut lookup = PathLookup::new(parent)?;
    let channel = lookup.progress(false, false)?.ok_or(VfsError::Eio)?;
    mp.parent = Some(MountKey::of(&channel));

    let mut mounts = MOUNTS.lock();
    if mounts.add(mp).is_none() {
        return Err(VfsError::Enomem);
    }
    Ok(())
}

pub fn unmount(target: &[u8]) -> Result<(), VfsError> {
    let mut mounts = MOUNTS.lock();
    if mounts.remove(target).is_none() {
        return Err(VfsError::Enoent);
    }
    Ok(())
}

fn boot_mount_child(parent: &Chan, name: &[u8]) -> Result<Option<Chan>, VfsError> {
    let key = MountKey::of(parent);
    let mounts = MOUNTS.lock();
    let root = mounts.iter().find(|mount| mount.parent == Some(key) && file_name(&mount.path) == Some(name))
        .and_then(|mount| mount.root.as_ref());
    let Some(root) = root else { return Ok(None) };
    let mut root = root.try_dup()?;
    root.flag |= dev::MOUNT_POINT;
    Ok(Some(root))
}

fn namespace() -> Option<&'static crate::proc::Namespace> {
    crate::proc::curproc()?.pgrp.as_ref()?.namespace()
}

pub(crate) fn attachments_restricted() -> bool {
    namespace().is_some_and(|ns| ns.noattach.load(Ordering::Relaxed))
}

fn namespace_mounts(channel: &Chan) -> Result<Option<Vec<MountEntry>>, VfsError> {
    let Some(namespace) = namespace() else { return Ok(None) };
    let mounts = namespace.mounts.lock();
    Ok(mounts.get(MountKey::of(channel)).map(copy_mount_entries).transpose()?)
}

pub(crate) fn replace_mount(source: Chan, target: Chan, flags: u32) -> Result<(), VfsError> {
    install_mount(source, target, flags, None)
}

fn install_mount(mut source: Chan, target: Chan, flags: u32, source_mounts: Option<Vec<MountEntry>>) -> Result<(), VfsError> {
    let order = flags & (MBEFORE | MAFTER);
    if flags & !(MREPL | MCACHE | MCREATE | MBEFORE | MAFTER) != 0
        || order == (MBEFORE | MAFTER) || (order != 0 && flags & MREPL != 0)
    {
        return Err(VfsError::Einval);
    }
    if (source.qid.type_ ^ target.qid.type_) & dev::qidtype::DIR != 0 {
        return Err(VfsError::Einval);
    }
    if order != 0 && target.qid.type_ & dev::qidtype::DIR == 0 {
        return Err(VfsError::Enotdir);
    }
    let key = MountKey::of(&target);
    let create = flags & MCREATE != 0;
    if flags & MCACHE != 0 {
        source.flag |= dev::MOUNT_CACHE;
    }
    if create && source_mounts.as_ref().is_some_and(|entries| entries.len() != 1 || !entries[0].create) {
        return Err(VfsError::Einval);
    }
    let count = source_mounts.as_ref().map_or(1, |entries| entries.len().max(1));
    let mut entries = Vec::new();
    entries.try_reserve_exact(count).map_err(|_| VfsError::Enomem)?;
    entries.push(MountEntry { root: source, create });
    if let Some(source_mounts) = source_mounts {
        entries.extend(source_mounts.into_iter().skip(1).map(|mut entry| {
            entry.create = false;
            entry
        }));
    }
    let ns = namespace().ok_or(VfsError::Eperm)?;
    let mut target = Some(target);
    // Replaced channels can clunk remote fids when dropped. Keep their owners
    // outside the namespace lock.
    ns.mounts.lock().install(key, order, &mut entries, &mut target)
}

fn unmount_namespace(target: Chan, candidate: Option<(Chan, Option<usize>)>) -> Result<(), VfsError> {
    let key = MountKey::of(&target);
    let removed_entry;
    let removed_union;
    {
        let mut mounts = namespace().ok_or(VfsError::Eperm)?.mounts.lock();
        let mount_index = mounts.index(key).map_err(|_| VfsError::Enoent)?;
        let mounted = &mut mounts.0[mount_index].1;
        if let Some((source, transport)) = candidate.as_ref() {
            let index = mounted.iter().position(|entry| {
                let root = &entry.root;
                if let Some(transport) = transport {
                    crate::devmnt::transport_id(root) == Some(*transport)
                } else {
                    MountKey::of(source) == MountKey::of(root)
                }
            }).ok_or(VfsError::Enoent)?;
            removed_entry = Some(mounted.remove(index));
            if mounted.is_empty() {
                mounts.0.remove(mount_index);
            }
            removed_union = None;
        } else {
            removed_entry = None;
            removed_union = Some(mounts.0.remove(mount_index));
        }
    }
    drop((removed_entry, removed_union));
    Ok(())
}

pub fn walk_chan(chan: &mut Chan, name: &str) -> Result<Option<Qid>, VfsError> {
    let dev = devs_mut().get_mut(chan.dev).ok_or(VfsError::Enoent)?;
    dev.walk(chan, name).map_err(VfsError::from_dev_error)
}

pub fn create_chan(chan: &mut Chan, name: &str, mode: u8, perm: u32) -> Result<(), VfsError> {
    let dev = devs_mut().get_mut(chan.dev).ok_or(VfsError::Enoent)?;
    dev.create(chan, name, mode, perm).map_err(VfsError::from_dev_error)
}

pub fn open_chan(chan: &mut Chan, mode: u8) -> Result<(), VfsError> {
    chan.open(mode)
}

pub fn read_chan(chan: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, VfsError> {
    let dev = devs_mut().get_mut(chan.dev).ok_or(VfsError::Enoent)?;
    dev.read(chan, buf, offset).map_err(VfsError::from_dev_error)
}

pub fn write_chan(chan: &mut Chan, buf: &[u8], offset: u64) -> Result<usize, VfsError> {
    let dev = devs_mut().get_mut(chan.dev).ok_or(VfsError::Enoent)?;
    dev.write(chan, buf, offset).map_err(VfsError::from_dev_error)
}

// ============================================================================
// VFS trait
// ============================================================================

/// File-system operations trait, implemented by concrete file systems.
pub trait Vfs: Send + Sync {
    fn init(&mut self) {}
    fn root(&mut self) -> Result<Chan, VfsError>;
    fn sync(&mut self) {}
}

// ============================================================================
// Mount-table syscall helpers
// ============================================================================

pub mod mount_table {
    use super::*;

    pub fn add(source: Chan, path: String, flags: u32) -> Result<(), VfsError> {
        let mut mp = MountPoint::new(path.as_bytes(), path.as_bytes(), b"bind");
        mp.flags = flags;
        mp.root = Some(source);

        let mut mounts = MOUNTS.lock();
        if mounts.add(mp).is_none() {
            return Err(VfsError::Enomem);
        }
        Ok(())
    }

    pub fn remove(path: &str) -> Result<(), VfsError> {
        let mut mounts = MOUNTS.lock();
        if mounts.remove(path.as_bytes()).is_none() {
            return Err(VfsError::Enoent);
        }
        Ok(())
    }
}
