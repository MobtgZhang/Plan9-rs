//! `#f` filesystem device.
//!
//! `#fsdN` attaches a read-only image, and `#fsdN,rw` attaches writable FAT32.
//! EXT2/3/4, NTFS, UFS, FAT32, and XFS are detected from the image header.
//!
//! Qid paths encode the SD unit and mount flags above the low 48-bit
//! filesystem node ID. Cloning a channel preserves its identity and flags.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::dev::{devtype, qidtype, Chan, Dev, DirEntry, Error as DevError, Qid};
use crate::plan9_common::sync::Mutex;
use plan9_fs::{
    fat::FatCodePage,
    be32, le16, plan9_mode, read_exact, ExtFilesystem, FatDevice, FatImage, Filesystem,
    FsBlockReader, NtfsFilesystem, UfsFilesystem, XfsFilesystem,
};

const FS_TOP: u64 = 0xFFFF_FFFF_FFFF_FFFF;
const UNIT_SHIFT: u64 = 48;
const WRITE_VIEW: u64 = 1u64 << 63;
const NOEXEC_VIEW: u64 = 1u64 << 62;
const VIEW_MASK: u64 = WRITE_VIEW | NOEXEC_VIEW;
const NODE_MASK: u64 = (1u64 << UNIT_SHIFT) - 1;

fn encode(unit: usize, node: u64) -> u64 {
    ((unit as u64) << UNIT_SHIFT) | (node & NODE_MASK)
}

fn decode(path: u64) -> (usize, u64) {
    (
        ((path & !VIEW_MASK) >> UNIT_SHIFT) as usize,
        path & NODE_MASK,
    )
}

/// Adapter from a kernel SD unit to the filesystem crate's byte reader.
struct SdBlock {
    unit: usize,
}

impl SdBlock {
    fn sd(&self) -> Option<&crate::devsd::SdUnit> {
        crate::devsd::SdDev::get_global().get_unit(self.unit)
    }

    fn block_size(&self) -> usize {
        self.sd().map(|u| u.block_size).unwrap_or(512)
    }
}

impl FsBlockReader for SdBlock {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, plan9_common::error::Error> {
        use crate::devsd::SdError;
        use plan9_common::error::Error;
        let disk = self.sd().ok_or(Error::Enoent)?;
        disk.read_bytes(0, disk.sectors, offset, buf)
            .map_err(|err| match err {
                SdError::NoMemory => Error::Enomem,
                _ => Error::Eio,
            })
    }

    fn total_bytes(&self) -> u64 {
        self.sd()
            .map(|u| u.sectors * self.block_size() as u64)
            .unwrap_or(0)
    }

    fn sector_size(&self) -> usize {
        self.block_size()
    }
}

impl FatDevice for SdBlock {
    fn read_sector(&self, sector: u32, buf: &mut [u8]) -> Result<(), plan9_common::error::Error> {
        let unit = match self.sd() {
            Some(u) => u,
            None => return Err(plan9_common::error::Error::Eio),
        };
        if buf.len() % unit.block_size != 0 {
            return Err(plan9_common::error::Error::Einval);
        }
        match unit.read(sector as u64, buf) {
            Ok(_) => Ok(()),
            Err(_) => Err(plan9_common::error::Error::Eio),
        }
    }

    fn write_sector(&self, sector: u32, buf: &[u8]) -> Result<(), plan9_common::error::Error> {
        use plan9_common::error::Error;
        let disk = self.sd().ok_or(Error::Enoent)?;
        disk.write(u64::from(sector), buf).map_err(|_| Error::Eio)?;
        Ok(())
    }

    fn flush(&self) -> Result<(), plan9_common::error::Error> {
        use plan9_common::error::Error;
        self.sd()
            .ok_or(Error::Enoent)?
            .flush()
            .map_err(|_| Error::Eio)
    }

    fn sector_size(&self) -> usize {
        self.block_size()
    }

    fn total_sectors(&self) -> u64 {
        self.sd().map(|u| u.sectors).unwrap_or(0)
    }
}

pub struct FsDev {
    units: Mutex<Vec<Option<Arc<dyn Filesystem>>>>,
    names: Mutex<Vec<(u64, Vec<u8>)>>,
}

impl FsDev {
    pub fn new() -> Self {
        Self {
            units: Mutex::new(Vec::new()),
            names: Mutex::new(Vec::new()),
        }
    }

    fn cache_name(&self, path: u64, name: &[u8]) -> Result<(), DevError> {
        let mut names = self.names.lock();
        match names.binary_search_by_key(&path, |(id, _)| *id) {
            Ok(index) if names[index].1 == name => Ok(()),
            Ok(index) => {
                names[index].1 = copy_name(name)?;
                Ok(())
            }
            Err(index) => {
                let name = copy_name(name)?;
                names.try_reserve(1).map_err(|_| DevError::Enomem)?;
                names.insert(index, (path, name));
                Ok(())
            }
        }
    }

    fn cached_name(&self, path: u64) -> Result<Vec<u8>, DevError> {
        let names = self.names.lock();
        match names.binary_search_by_key(&path, |(id, _)| *id) {
            Ok(index) => copy_name(&names[index].1),
            Err(_) => Ok(Vec::new()),
        }
    }

    fn parse_sd_spec(spec: &str) -> Option<usize> {
        let s = spec.trim().trim_start_matches('/');
        let digits = if s.starts_with("sd") { &s[2..] } else { s };
        if digits.is_empty() {
            return None;
        }
        digits
            .parse::<usize>()
            .ok()
            .filter(|n| *n < crate::devsd::SD_MAX_UNITS)
    }

    fn detect(
        unit: usize,
        code_page: FatCodePage,
    ) -> Result<Arc<dyn Filesystem>, plan9_common::error::Error> {
        use plan9_common::error::Error;
        let sd = crate::devsd::SdDev::get_global();
        let disk = sd.get_unit(unit).ok_or(Error::Enoent)?;
        if !disk.online.load(core::sync::atomic::Ordering::Acquire) {
            return Err(Error::Eio);
        }

        let source: Arc<dyn FsBlockReader> = Arc::try_new(SdBlock { unit }).map_err(|_| Error::Enomem)?;
        let mut boot = [0; 512];
        read_exact(source.as_ref(), 0, &mut boot)?;
        if &boot[3..11] == b"NTFS    " {
            return Ok(Arc::try_new(NtfsFilesystem::new(source)?).map_err(|_| Error::Enomem)?);
        }
        if be32(&boot, 0) == 0x5846_5342 {
            return Ok(Arc::try_new(XfsFilesystem::new(source)?).map_err(|_| Error::Enomem)?);
        }

        // EXT and UFS volumes may contain a boot signature in their
        // reserved boot area. Probe their superblocks before FAT.
        if source.total_bytes() >= 1082 {
            let mut magic = [0; 2];
            read_exact(source.as_ref(), 1080, &mut magic)?;
            if le16(&magic, 0) == 0xEF53 {
                return Ok(Arc::try_new(ExtFilesystem::new(source)?).map_err(|_| Error::Enomem)?);
            }
        }
        if let Some(fs) = UfsFilesystem::probe(source)? {
            return Ok(Arc::try_new(fs).map_err(|_| Error::Enomem)?);
        }
        if boot[510..] == [0x55, 0xAA] {
            let device = Box::try_new(SdBlock { unit }).map_err(|_| Error::Enomem)?;
            return Ok(Arc::try_new(FatImage::with_code_page(device, code_page)?)
                .map_err(|_| Error::Enomem)?);
        }
        Err(Error::Einval)
    }

    fn get_or_create(
        &self,
        unit: usize,
        code_page: Option<FatCodePage>,
    ) -> Result<Arc<dyn Filesystem>, plan9_common::error::Error> {
        {
            let units = self.units.lock();
            if let Some(Some(fs)) = units.get(unit) {
                Self::check_code_page(fs.as_ref(), code_page)?;
                return Ok(fs.clone());
            }
        }
        let fs = Self::detect(unit, code_page.unwrap_or_default())?;
        Self::check_code_page(fs.as_ref(), code_page)?;
        let mut units = self.units.lock();
        if unit >= units.len() {
            let extra = unit + 1 - units.len();
            units.try_reserve(extra).map_err(|_| plan9_common::error::Error::Enomem)?;
            units.resize_with(unit + 1, || None);
        }
        let fs = units[unit].get_or_insert(fs);
        Self::check_code_page(fs.as_ref(), code_page)?;
        Ok(fs.clone())
    }

    fn check_code_page(
        fs: &dyn Filesystem,
        code_page: Option<FatCodePage>,
    ) -> Result<(), plan9_common::error::Error> {
        if code_page.is_some_and(|code_page| fs.fat32().map(FatImage::code_page) != Some(code_page)) {
            return Err(plan9_common::error::Error::Einval);
        }
        Ok(())
    }

    fn root_qid(&self, unit: usize, fs: &Arc<dyn Filesystem>) -> Qid {
        Qid::new(encode(unit, fs.root_id()), 0, qidtype::DIR)
    }

    fn node_of(&self, ch: &Chan) -> Result<(usize, u64, Arc<dyn Filesystem>), DevError> {
        if ch.qid.path == FS_TOP {
            return Err(DevError::Erofs);
        }
        let (unit, node) = decode(ch.qid.path);
        let fs = self.get_or_create(unit, None).map_err(walk_error)?;
        Ok((unit, node, fs))
    }
}

fn copy_name(name: &[u8]) -> Result<Vec<u8>, DevError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(name.len()).map_err(|_| DevError::Enomem)?;
    copy.extend_from_slice(name);
    Ok(copy)
}

fn walk_error(error: plan9_common::error::Error) -> DevError {
    match error {
        plan9_common::error::Error::Enomem => DevError::Enomem,
        _ => DevError::Enoent,
    }
}

fn read_error(error: plan9_common::error::Error) -> DevError {
    match error {
        plan9_common::error::Error::Enomem => DevError::Enomem,
        _ => DevError::Eio,
    }
}

fn read_slice(text: &[u8], buf: &mut [u8], offset: u64) -> usize {
    let start = offset.min(text.len() as u64) as usize;
    let count = buf.len().min(text.len() - start);
    buf[..count].copy_from_slice(&text[start..start + count]);
    count
}

fn directory_text(entries: Vec<plan9_fs::FsNode>) -> Result<String, DevError> {
    let mut names = Vec::new();
    names.try_reserve_exact(entries.len()).map_err(|_| DevError::Enomem)?;
    let mut length = 0usize;
    for entry in entries {
        let name = match String::from_utf8(entry.name) {
            Ok(name) => name,
            Err(error) => {
                let bytes = error.as_bytes();
                let capacity = bytes.len().checked_mul(3).ok_or(DevError::Enomem)?;
                let mut name = String::new();
                name.try_reserve_exact(capacity).map_err(|_| DevError::Enomem)?;
                for chunk in bytes.utf8_chunks() {
                    name.push_str(chunk.valid());
                    if !chunk.invalid().is_empty() {
                        name.push('\u{fffd}');
                    }
                }
                name
            }
        };
        length = length.checked_add(name.len() + 1).ok_or(DevError::Enomem)?;
        names.push(name);
    }
    names.sort_unstable();
    let mut text = String::new();
    text.try_reserve_exact(length).map_err(|_| DevError::Enomem)?;
    for name in names {
        text.push_str(&name);
        text.push('\n');
    }
    Ok(text)
}

fn disk_error(error: plan9_common::error::Error) -> DevError {
    use plan9_common::error::Error;
    match error {
        Error::Enoent => DevError::Enoent,
        Error::Eperm | Error::Eacces | Error::Enotempty => DevError::Eperm,
        Error::Erofs => DevError::Erofs,
        Error::Einval => DevError::Einval,
        Error::Eexist => DevError::Eexists,
        Error::Eisdir => DevError::Eisdir,
        Error::Enotdir => DevError::Enotdir,
        Error::Enomem => DevError::Enomem,
        Error::Enospc => DevError::Enospace,
        Error::E2big | Error::Efbig => DevError::Etoobig,
        _ => DevError::Eio,
    }
}

fn host_owner() -> bool {
    crate::proc::curproc().is_none_or(|proc| proc.uid == 0)
}

fn fat_writer<'a>(ch: &Chan, fs: &'a dyn Filesystem) -> Result<&'a FatImage, DevError> {
    if ch.qid.path == FS_TOP || ch.qid.path & WRITE_VIEW == 0 || crate::rootdisk::rescue_active() {
        return Err(DevError::Erofs);
    }
    if !host_owner() {
        return Err(DevError::Eperm);
    }
    fs.fat32().ok_or(DevError::Erofs)
}

fn check_exec(ch: &Chan, mode: u8) -> Result<(), DevError> {
    if mode & 3 == 3 && ch.qid.path & NOEXEC_VIEW != 0 && ch.qid.path != FS_TOP {
        return Err(DevError::Eperm);
    }
    Ok(())
}

fn timestamp() -> u64 {
    crate::rtc::now_unix().unwrap_or(0).max(0) as u64
}

pub(crate) struct MappedFile {
    fs: Arc<dyn Filesystem>,
    node: u64,
    retained: bool,
}

impl FsDev {
    pub(crate) fn mapped_file(&self, ch: &Chan) -> Result<(u64, MappedFile), DevError> {
        let (_, node, fs) = self.node_of(ch)?;
        let retained = if let Some(fat) = fs.fat32() {
            fat.retain_mapping(node).map_err(disk_error)?;
            true
        } else {
            false
        };
        Ok((ch.qid.path & !VIEW_MASK, MappedFile { fs, node, retained }))
    }
}

impl MappedFile {
    pub(crate) fn release(&mut self) -> Result<(), DevError> {
        if self.retained {
            self.fs.fat32().unwrap().release_mapping(self.node).map_err(disk_error)?;
            self.retained = false;
        }
        Ok(())
    }

    pub(crate) fn read(&self, buf: &mut [u8], offset: u64) -> Result<usize, DevError> {
        self.fs.read_file(self.node, offset, buf).map_err(disk_error)
    }

    pub(crate) fn write(&self, buf: &[u8], offset: u64) -> Result<(), DevError> {
        if crate::rootdisk::rescue_active() {
            return Err(DevError::Erofs);
        }
        let fat = self.fs.fat32().ok_or(DevError::Erofs)?;
        let length = self.fs.node_info(self.node).map_err(disk_error)?.size;
        let count = (buf.len() as u64).min(length.saturating_sub(offset)) as usize;
        if count != 0 && fat.write(self.node, offset, &buf[..count], timestamp()).map_err(disk_error)? != count {
            return Err(DevError::Eio);
        }
        Ok(())
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

impl Dev for FsDev {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn attach(&mut self, spec: Option<&str>) -> Result<Chan, DevError> {
        if spec.is_none() || spec.unwrap_or("").is_empty() {
            return Ok(Chan::new(devtype::FS, Qid::new(FS_TOP, 0, qidtype::DIR), 0));
        }
        let mut options = spec.unwrap_or_default().split(',');
        let unit =
            Self::parse_sd_spec(options.next().unwrap_or_default()).ok_or(DevError::Enoent)?;
        let mut view = 0;
        let mut code_page = None;
        for option in options {
            let bit = match option {
                "rw" => WRITE_VIEW,
                "noexec" => NOEXEC_VIEW,
                _ => {
                    let requested = FatCodePage::from_mount_option(option).ok_or(DevError::Einval)?;
                    if code_page.replace(requested).is_some() {
                        return Err(DevError::Einval);
                    }
                    continue;
                }
            };
            if view & bit != 0 {
                return Err(DevError::Einval);
            }
            view |= bit;
        }
        let writable = view & WRITE_VIEW != 0;
        if (writable || code_page.is_some()) && !host_owner()
            || writable && crate::rootdisk::rescue_active()
        {
            return Err(DevError::Eperm);
        }
        let fs = self.get_or_create(unit, code_page).map_err(disk_error)?;
        let mut qid = self.root_qid(unit, &fs);
        qid.path |= view;
        if writable {
            let fat = fs.fat32().ok_or(DevError::Erofs)?;
            let disk = crate::devsd::SdDev::get_global()
                .get_unit(unit)
                .ok_or(DevError::Enoent)?;
            let newly_reserved = disk.reserve_filesystem();
            if let Err(error) = fat.check_writable() {
                if newly_reserved {
                    disk.release_filesystem();
                }
                return Err(disk_error(error));
            }
        } else if fs.fat32().is_none() {
            self.cache_name(qid.path, b"fs")?;
        }
        Ok(Chan::new(devtype::FS, qid, 0))
    }

    fn walk(&mut self, ch: &mut Chan, name: &str) -> Result<Option<Qid>, DevError> {
        if ch.qid.path == FS_TOP {
            if name == ".." || name == "." {
                return Ok(Some(ch.qid));
            }
            let unit = Self::parse_sd_spec(name).ok_or(DevError::Enoent)?;
            let fs = self.get_or_create(unit, None).map_err(walk_error)?;
            ch.qid = self.root_qid(unit, &fs);
            return Ok(Some(ch.qid));
        }

        let (unit, node, fs) = self.node_of(ch)?;

        if name == ".." {
            if node == fs.root_id() {
                ch.qid = Qid::new(FS_TOP, 0, qidtype::DIR);
            } else {
                let parent = fs.parent_id(node).map_err(disk_error)?;
                ch.qid = Qid::new(
                    encode(unit, parent) | (ch.qid.path & VIEW_MASK),
                    0,
                    qidtype::DIR,
                );
            }
            return Ok(Some(ch.qid));
        }
        if name == "." {
            return Ok(Some(ch.qid));
        }

        let id = fs.lookup(node, name.as_bytes()).map_err(disk_error)?;
        let info = fs.node_info(id).map_err(disk_error)?;
        let path = encode(unit, id) | (ch.qid.path & VIEW_MASK);
        if fs.fat32().is_none() {
            self.cache_name(path, name.as_bytes())?;
        }
        ch.qid = Qid::new(
            path,
            0,
            if info.is_dir {
                qidtype::DIR
            } else {
                qidtype::FILE
            },
        );
        Ok(Some(ch.qid))
    }

    fn open(&mut self, ch: &mut Chan, mode: u8) -> Result<(), DevError> {
        check_exec(ch, mode)?;
        let writing = matches!(mode & 3, 1 | 2) || mode & 0x10 != 0;
        if writing || mode & 0x40 != 0 {
            let (_, node, fs) = self.node_of(ch)?;
            let fat = fat_writer(ch, fs.as_ref())?;
            let info = fs.node_info(node).map_err(disk_error)?;
            if writing && info.is_dir {
                return Err(DevError::Eisdir);
            }
            if info.mode & 0o200 == 0 || mode & 0x40 != 0 && node == fs.root_id() {
                return Err(DevError::Eperm);
            }
            if mode & 0x10 != 0 {
                crate::filemapping::sync_io((ch.dev, ch.qid.path & !VIEW_MASK), 0..u64::MAX, true)?;
            }
            if mode & 0x10 != 0 && info.size != 0 {
                let (atime, _) = fat.times(node).map_err(disk_error)?;
                fat.wstat(
                    node,
                    core::str::from_utf8(&info.name).map_err(|_| DevError::Einval)?,
                    info.mode,
                    0,
                    atime,
                    timestamp() as u32,
                )
                .map_err(disk_error)?;
            }
            if mode & 0x40 != 0 {
                ch.flag |= crate::chan::chanflag::CRCLOSE;
            }
        }
        ch.mode = mode;
        Ok(())
    }

    fn close(&mut self, ch: &mut Chan) {
        if ch.flag & crate::chan::chanflag::CRCLOSE != 0 {
            ch.flag &= !crate::chan::chanflag::CRCLOSE;
            let _ = self.remove(ch);
        }
    }

    fn read(&mut self, ch: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, DevError> {
        if ch.qid.path == FS_TOP {
            let sd = crate::devsd::SdDev::get_global();
            let mut text = String::new();
            let line_capacity = 3 + crate::devsd::SD_MAX_UNITS.ilog10() as usize + 1;
            text.try_reserve_exact(crate::devsd::SD_MAX_UNITS * line_capacity)
                .map_err(|_| DevError::Enomem)?;
            for unit in 0..crate::devsd::SD_MAX_UNITS {
                if let Some(u) = sd.get_unit(unit) {
                    if u.online.load(core::sync::atomic::Ordering::SeqCst) {
                        writeln!(text, "sd{unit}").map_err(|_| DevError::Eio)?;
                    }
                }
            }
            return Ok(read_slice(text.as_bytes(), buf, offset));
        }

        let (_, node, fs) = self.node_of(ch)?;
        let info = fs.node_info(node).map_err(read_error)?;
        if info.is_dir {
            let entries = fs.list_dir(node).map_err(read_error)?;
            return Ok(read_slice(directory_text(entries)?.as_bytes(), buf, offset));
        }

        crate::filemapping::sync_io(
            (ch.dev, ch.qid.path & !VIEW_MASK),
            offset..offset.saturating_add(buf.len() as u64),
            false,
        )?;
        fs.read_file(node, offset, buf).map_err(read_error)
    }

    fn stat(&mut self, ch: &mut Chan) -> Result<DirEntry, DevError> {
        if ch.qid.path == FS_TOP {
            return Ok(DirEntry {
                dev: devtype::FS,
                qid: ch.qid,
                mode: 0o555 | 0o40000,
                atime: 0,
                mtime: 0,
                length: 0,
                name: copy_name(b"fs")?,
                uid: 0,
                gid: 0,
            });
        }
        let (_, node, fs) = self.node_of(ch)?;
        let info = fs.node_info(node).map_err(read_error)?;
        let mut mode = plan9_mode(&info);
        if !info.is_dir && ch.qid.path & NOEXEC_VIEW != 0 {
            mode &= !0o111;
        }
        if fs.fat32().is_some() && ch.qid.path & WRITE_VIEW == 0 {
            mode &= !0o222;
        }
        let (name, atime, mtime) = if let Some(fat) = fs.fat32() {
            let (atime, mtime) = fat.times(node).map_err(disk_error)?;
            (info.name, atime, mtime)
        } else {
            (self.cached_name(ch.qid.path)?, 0, 0)
        };
        Ok(DirEntry {
            dev: devtype::FS,
            qid: ch.qid,
            mode,
            atime,
            mtime,
            length: info.size,
            name,
            uid: 0,
            gid: 0,
        })
    }

    fn create(&mut self, ch: &mut Chan, name: &str, mode: u8, perm: u32) -> Result<(), DevError> {
        check_exec(ch, mode)?;
        let (unit, parent, fs) = self.node_of(ch)?;
        let fat = fat_writer(ch, fs.as_ref())?;
        let is_dir = perm & 0x8000_0000 != 0;
        if is_dir && (mode & 3 != 0 || mode & 0x10 != 0) {
            return Err(DevError::Eisdir);
        }
        // A newly created read-only file can be created with a write handle
        // only if that handle can actually write to the FAT attribute.
        if !is_dir && perm & 0o200 == 0 && (matches!(mode & 3, 1 | 2) || mode & 0x50 != 0) {
            return Err(DevError::Eperm);
        }
        let node = fat
            .create(parent, name, is_dir, perm, timestamp())
            .map_err(disk_error)?;
        ch.qid = Qid::new(
            encode(unit, node) | (ch.qid.path & VIEW_MASK),
            0,
            if is_dir { qidtype::DIR } else { qidtype::FILE },
        );
        Ok(())
    }

    fn write(&mut self, ch: &mut Chan, buf: &[u8], offset: u64) -> Result<usize, DevError> {
        if !matches!(ch.mode & 3, 1 | 2) {
            return Err(DevError::Eperm);
        }
        let (_, node, fs) = self.node_of(ch)?;
        let fat = fat_writer(ch, fs.as_ref())?;
        if buf.is_empty() {
            return Ok(0);
        }
        let length = fs.node_info(node).map_err(disk_error)?.size;
        crate::filemapping::sync_io(
            (ch.dev, ch.qid.path & !VIEW_MASK),
            offset.min(length)..offset.saturating_add(buf.len() as u64),
            true,
        )?;
        fat.write(node, offset, buf, timestamp()).map_err(disk_error)
    }

    fn truncate(&mut self, ch: &mut Chan) -> Result<(), DevError> {
        let mode = ch.mode;
        self.open(ch, mode | 0x10)?;
        ch.mode = mode;
        Ok(())
    }

    fn remove(&mut self, ch: &mut Chan) -> Result<(), DevError> {
        let (_, node, fs) = self.node_of(ch)?;
        let fat = fat_writer(ch, fs.as_ref())?;
        crate::filemapping::sync_io((ch.dev, ch.qid.path & !VIEW_MASK), 0..u64::MAX, true)?;
        fat.remove(node).map_err(disk_error)
    }

    fn rename(&mut self, source: &Chan, parent: &Chan, name: &str) -> Result<(), DevError> {
        let (unit, node, fs) = self.node_of(source)?;
        if parent.qid.path == FS_TOP || decode(parent.qid.path).0 != unit {
            return Err(DevError::Enotsup);
        }
        let fat = fat_writer(source, fs.as_ref())?;
        fat_writer(parent, fs.as_ref())?;
        fat.rename(node, decode(parent.qid.path).1, name).map_err(disk_error)
    }

    fn wstat(&mut self, ch: &mut Chan, dir: &DirEntry) -> Result<(), DevError> {
        let (_, node, fs) = self.node_of(ch)?;
        let fat = fat_writer(ch, fs.as_ref())?;
        if dir.uid != 0 || dir.gid != 0 {
            return Err(DevError::Enotsup);
        }
        let name = core::str::from_utf8(&dir.name).map_err(|_| DevError::Einval)?;
        let previous = fs.node_info(node).map_err(disk_error)?.size;
        if previous == dir.length {
            crate::filemapping::sync_io((ch.dev, ch.qid.path & !VIEW_MASK), 0..u64::MAX, false)?;
        } else {
            crate::filemapping::sync_io((ch.dev, ch.qid.path & !VIEW_MASK), previous.min(dir.length)..u64::MAX, true)?;
        }
        fat.wstat(node, name, dir.mode, dir.length, dir.atime, dir.mtime)
            .map_err(disk_error)
    }

    fn dev_char(&self) -> char {
        'f'
    }

    fn name(&self) -> &'static str {
        "fs"
    }
}

#[cfg(test)]
#[test_case]
fn name_cache_allocation_failure_preserves_entries() {
    let fs = FsDev::new();
    let insert = crate::heap::fail_allocation_on(2, || fs.cache_name(42, b"old"));
    assert!(matches!(insert, Err(DevError::Enomem)));
    assert!(fs.cached_name(42).unwrap().is_empty());

    fs.cache_name(42, b"old").unwrap();
    let rename = crate::heap::fail_allocation_on(1, || fs.cache_name(42, b"new"));
    assert!(matches!(rename, Err(DevError::Enomem)));
    assert_eq!(fs.cached_name(42).unwrap(), b"old");
    fs.cache_name(42, b"new").unwrap();
    assert_eq!(fs.cached_name(42).unwrap(), b"new");
}

#[cfg(test)]
#[test_case]
fn fat_lookup_recovers_from_each_allocation_failure() {
    use plan9_common::error::{Error, Result};
    use plan9_fs::fat::lfn_checksum;

    struct TestDisk;
    impl FatDevice for TestDisk {
        fn sector_size(&self) -> usize { 512 }
        fn total_sectors(&self) -> u64 { 70_000 }
        fn write_sector(&self, _: u32, _: &[u8]) -> Result<()> { Err(Error::Erofs) }
        fn flush(&self) -> Result<()> { Ok(()) }

        fn read_sector(&self, sector: u32, buf: &mut [u8]) -> Result<()> {
            buf.fill(0);
            match sector {
                0 => {
                    buf[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
                    buf[11..13].copy_from_slice(&512u16.to_le_bytes());
                    buf[13] = 1;
                    buf[14..16].copy_from_slice(&32u16.to_le_bytes());
                    buf[16] = 1;
                    buf[32..36].copy_from_slice(&70_000u32.to_le_bytes());
                    buf[36..40].copy_from_slice(&600u32.to_le_bytes());
                    buf[44..48].copy_from_slice(&2u32.to_le_bytes());
                    buf[510..512].copy_from_slice(&[0x55, 0xaa]);
                }
                32 => {
                    buf[4..8].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
                    buf[8..12].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
                }
                632 => {
                    let alias = b"LONGFI~1TXT";
                    buf[0] = 0x41;
                    buf[11] = 0x0f;
                    buf[13] = lfn_checksum(alias);
                    for (c, offset) in "Long file.txt".encode_utf16()
                        .zip([1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30])
                    {
                        buf[offset..offset + 2].copy_from_slice(&c.to_le_bytes());
                    }
                    buf[32..43].copy_from_slice(alias);
                    buf[64..75].copy_from_slice(b"SECOND  TXT");
                }
                _ => return Err(Error::Eio),
            }
            Ok(())
        }
    }

    for allocation in 1.. {
        let image = FatImage::new(Box::new(TestDisk)).unwrap();
        image.check_writable().unwrap();
        let root = image.root_id();
        let (result, failed) = crate::heap::with_allocation_failure(allocation, || {
            image.lookup(root, b"long file.txt")
        });
        if !failed {
            assert_eq!(result, Ok(2));
            return;
        }
        assert_eq!(result, Err(Error::Enomem));
        assert_eq!(image.lookup(root, b"long file.txt"), Ok(2));
        assert_eq!(image.lookup(root, b"LONGFI~1.TXT"), Ok(2));
        assert_eq!(image.lookup(root, b"second.txt"), Ok(3));
    }
}
