//! `#f` filesystem device.
//!
//! `#fsdN` attaches a read-only image, and `#fsdN,rw` attaches writable FAT32.
//! EXT2/3/4, NTFS, UFS, FAT32, and XFS are detected from the image header.
//!
//! Qid paths encode the SD unit and mount flags above the low 48-bit
//! filesystem node ID. Cloning a channel preserves its identity and flags.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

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
    names: Mutex<BTreeMap<u64, Vec<u8>>>,
}

impl FsDev {
    pub fn new() -> Self {
        Self {
            units: Mutex::new(Vec::new()),
            names: Mutex::new(BTreeMap::new()),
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

        let source: Arc<dyn FsBlockReader> = Arc::new(SdBlock { unit });
        let mut boot = [0; 512];
        read_exact(source.as_ref(), 0, &mut boot)?;
        if &boot[3..11] == b"NTFS    " {
            return Ok(Arc::new(NtfsFilesystem::new(source)?));
        }
        if be32(&boot, 0) == 0x5846_5342 {
            return Ok(Arc::new(XfsFilesystem::new(source)?));
        }

        // EXT and UFS volumes may contain a boot signature in their
        // reserved boot area. Probe their superblocks before FAT.
        if source.total_bytes() >= 1082 {
            let mut magic = [0; 2];
            read_exact(source.as_ref(), 1080, &mut magic)?;
            if le16(&magic, 0) == 0xEF53 {
                return Ok(Arc::new(ExtFilesystem::new(source)?));
            }
        }
        if let Some(fs) = UfsFilesystem::probe(source)? {
            return Ok(Arc::new(fs));
        }
        if boot[510..] == [0x55, 0xAA] {
            return Ok(Arc::new(FatImage::with_code_page(
                Box::new(SdBlock { unit }),
                code_page,
            )?));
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
        while units.len() <= unit {
            units.push(None);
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
        let fs = self.get_or_create(unit, None).map_err(|_| DevError::Enoent)?;
        Ok((unit, node, fs))
    }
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
        }
        qid.path |= view;
        self.names.lock().insert(qid.path, b"fs".to_vec());
        Ok(Chan::new(devtype::FS, qid, 0))
    }

    fn walk(&mut self, ch: &mut Chan, name: &str) -> Result<Option<Qid>, DevError> {
        if ch.qid.path == FS_TOP {
            if name == ".." || name == "." {
                return Ok(Some(ch.qid));
            }
            let unit = Self::parse_sd_spec(name).ok_or(DevError::Enoent)?;
            let fs = self.get_or_create(unit, None).map_err(|_| DevError::Enoent)?;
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
        ch.qid = Qid::new(
            path,
            0,
            if info.is_dir {
                qidtype::DIR
            } else {
                qidtype::FILE
            },
        );
        if fs.fat32().is_none() {
            self.names.lock().insert(path, name.as_bytes().to_vec());
        }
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
            for unit in 0..crate::devsd::SD_MAX_UNITS {
                if let Some(u) = sd.get_unit(unit) {
                    if u.online.load(core::sync::atomic::Ordering::SeqCst) {
                        text.push_str("sd");
                        text.push_str(&unit.to_string());
                        text.push('\n');
                    }
                }
            }
            let start = offset as usize;
            if start >= text.len() {
                return Ok(0);
            }
            let bytes = text.as_bytes();
            let end = core::cmp::min(start + buf.len(), bytes.len());
            let n = end - start;
            buf[..n].copy_from_slice(&bytes[start..end]);
            return Ok(n);
        }

        let (_, node, fs) = self.node_of(ch)?;
        let info = fs.node_info(node).map_err(|_| DevError::Eio)?;
        if info.is_dir {
            let entries = fs.list_dir(node).map_err(|_| DevError::Eio)?;
            let mut names: Vec<String> = entries
                .iter()
                .map(|e| String::from_utf8_lossy(&e.name).into_owned())
                .collect();
            names.sort();
            let mut text = String::new();
            for n in names {
                text.push_str(&n);
                text.push('\n');
            }
            let start = offset as usize;
            if start >= text.len() {
                return Ok(0);
            }
            let bytes = text.as_bytes();
            let end = core::cmp::min(start + buf.len(), bytes.len());
            let n = end - start;
            buf[..n].copy_from_slice(&bytes[start..end]);
            return Ok(n);
        }

        crate::filemapping::sync_io(
            (ch.dev, ch.qid.path & !VIEW_MASK),
            offset..offset.saturating_add(buf.len() as u64),
            false,
        )?;
        fs.read_file(node, offset, buf).map_err(|_| DevError::Eio)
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
                name: b"fs".to_vec(),
                uid: 0,
                gid: 0,
            });
        }
        let (_, node, fs) = self.node_of(ch)?;
        let info = fs.node_info(node).map_err(|_| DevError::Eio)?;
        let (name, atime, mtime) = if let Some(fat) = fs.fat32() {
            let (atime, mtime) = fat.times(node).map_err(disk_error)?;
            (info.name.clone(), atime, mtime)
        } else {
            (
                self.names
                    .lock()
                    .get(&ch.qid.path)
                    .cloned()
                    .unwrap_or_default(),
                0,
                0,
            )
        };
        let mut mode = plan9_mode(&info);
        if !info.is_dir && ch.qid.path & NOEXEC_VIEW != 0 {
            mode &= !0o111;
        }
        if fs.fat32().is_some() && ch.qid.path & WRITE_VIEW == 0 {
            mode &= !0o222;
        }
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
