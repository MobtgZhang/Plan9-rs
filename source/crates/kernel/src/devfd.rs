use alloc::{boxed::Box, format, string::ToString, sync::Arc, vec::Vec};

use crate::dev::{self, Chan, Dev, DirEntry, Error, Qid, qidtype};
use crate::plan9_common::sync::Spinlock;
use crate::proc::{self, Chan as File};
use crate::syscall::{self, Error as SysError};
use crate::vfs::{ORCLOSE, OTRUNC};

pub struct FdDev;

fn descriptor(path: u64) -> Option<(i32, bool)> {
    let slot = path.checked_sub(1)?;
    Some((i32::try_from(slot / 2).ok()?, slot % 2 != 0))
}

pub(crate) fn is_descriptor(chan: &Chan) -> bool {
    chan.qid.path != 0 && dev::devs().find_by_char('d') == Some(chan.dev)
}

pub(crate) fn reopen(chan: &Chan, mode: u32, native: bool) -> syscall::Result<Box<dyn File>> {
    if mode & ORCLOSE != 0 || (!native && mode & !OTRUNC > 2) {
        return Err(SysError::Eperm);
    }
    let (fd, control) = descriptor(chan.qid.path).ok_or(SysError::Ebadfd)?;
    let access = match mode as u8 & 3 { 3 => 0, access => access };
    let file = crate::vfs::fd_channel(fd)?.ok_or(SysError::Ebadfd)?;
    if control {
        let mut chan = chan.try_dup().map_err(|_| SysError::Enomem)?;
        chan.mode = access;
        return FdReport::open(chan, Report::Descriptor(fd));
    }
    let file_access = file.access_mode();
    if file_access != 2 && file_access != access {
        return Err(if native { SysError::Ebadusefd } else { SysError::Eperm });
    }
    Ok(file)
}

enum Report {
    Descriptor(i32),
    Process(proc::ProcId),
}

pub(crate) struct FdReport {
    chan: Chan,
    report: Report,
    offset: Spinlock<u64>,
}

pub(crate) fn describe(fd: i32, file: &dyn File, limit: usize) -> Vec<u8> {
    let mode = match file.access_mode() { 0 => "r ", 1 => "w ", 2 => "rw", _ => "  " };
    let dev = file.dev();
    let device = dev::devs().get(dev).map_or('?', |device| device.dev_char());
    let chan = file.dev_chan();
    let qid = chan.as_ref().map_or_else(|| Qid::new(0, 0, 0), |chan| chan.qid);
    let iounit = chan.as_ref().map_or(0, crate::devmnt::iounit);
    let offset = file.offset();
    let path = chan.as_ref().and_then(|chan| chan.namespace_path.as_deref()).unwrap_or(b"<nil path>");
    let mut line = format!("{fd:3} {mode} {device} {dev:4} ({:016x} {} {:02x}) {iounit:5} {offset:8} ",
        qid.path, qid.vers, qid.type_).into_bytes();
    line.extend_from_slice(&path[..path.len().min(limit.saturating_sub(line.len()))]);
    if line.len() < limit {
        line.push(b'\n');
    }
    line
}

impl FdReport {
    fn open(chan: Chan, report: Report) -> syscall::Result<Box<dyn File>> {
        let report = Arc::try_new(Self { chan, report, offset: Spinlock::new(0) })
            .map_err(|_| SysError::Enomem)?;
        Ok(Box::try_new(report).map_err(|_| SysError::Enomem)?)
    }

    pub(crate) fn process(chan: Chan, id: proc::ProcId) -> syscall::Result<Box<dyn File>> {
        Self::open(chan, Report::Process(id))
    }
}

impl File for Arc<FdReport> {
    fn read(&mut self, buf: &mut [u8]) -> proc::Result<usize> {
        loop {
            let start = self.offset();
            let count = self.read_at(buf, start)?;
            let mut offset = self.offset.lock();
            if *offset == start {
                *offset += count as u64;
                return Ok(count);
            }
        }
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> proc::Result<usize> {
        match self.report {
            Report::Descriptor(fd) => {
                let file = crate::vfs::fd_channel(fd)?.ok_or(proc::Error::Ebadfd)?;
                Ok(dev::read_bytes(&describe(fd, file.as_ref(), 255), buf, offset))
            }
        Report::Process(id) => crate::procfs::read_descriptors(id, buf, offset).map_err(|error| match error {
            Error::Enomem => proc::Error::Enomem,
            _ => proc::Error::Eio,
        }),
        }
    }

    fn write(&mut self, _buf: &[u8]) -> proc::Result<usize> { Err(proc::Error::Eperm) }
    fn write_at(&mut self, _buf: &[u8], _offset: u64) -> proc::Result<usize> { Err(proc::Error::Eperm) }
    fn close(&mut self) {}
    fn dev(&self) -> usize { self.chan.dev }
    fn offset(&self) -> u64 { *self.offset.lock() }
    fn set_offset(&mut self, offset: u64) { *self.offset.lock() = offset; }
    fn access_mode(&self) -> u8 {
        match self.chan.mode & 3 { 3 => 0, access => access }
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
    fn try_dup(&self) -> proc::Result<Box<dyn File>> {
        let duplicate = Box::try_new(self.clone()).map_err(|_| proc::Error::Enomem)?;
        Ok(duplicate)
    }
    fn is_shared(&self) -> bool { true }
    fn open_id(&self) -> Option<usize> { Some(Arc::as_ptr(self) as usize) }

    fn stat(&mut self) -> proc::Result<DirEntry> {
        dev::dev_stat(&mut self.chan.clone()).map_err(|_| proc::Error::Eio)
    }

    fn seek(&mut self, offset: i64, whence: u8) -> proc::Result<i64> {
        let mut current = self.offset.lock();
        let base = match whence {
            0 | 2 => 0,
            1 => *current,
            _ => return Err(proc::Error::Einval),
        };
        let position = base.checked_add_signed(offset).and_then(|value| i64::try_from(value).ok())
            .ok_or(proc::Error::Enegoff)?;
        *current = position as u64;
        Ok(position)
    }
}

impl Dev for FdDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> {
        Ok(Chan::new(dev::devtype::FD, Qid::new(0, 0, qidtype::DIR), 0))
    }

    fn walk(&mut self, chan: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        match name {
            "." => {},
            ".." => chan.qid = Qid::new(0, 0, qidtype::DIR),
            name if chan.qid.path == 0 => {
                let (number, control) = name.strip_suffix("ctl").map_or((name, false), |number| (number, true));
                let fd = number.parse::<i32>().map_err(|_| Error::Enoent)?;
                if fd.to_string() != number {
                    return Err(Error::Enoent);
                }
                if !crate::vfs::has_fd_channel(fd) {
                    return Err(Error::Enoent);
                }
                chan.qid = Qid::new(fd as u64 * 2 + u64::from(control) + 1, 0, qidtype::FILE);
            }
            _ => return Err(Error::Enotdir),
        }
        Ok(Some(chan.qid))
    }

    fn open(&mut self, chan: &mut Chan, mode: u8) -> Result<(), Error> {
        if chan.qid.path != 0 || u32::from(mode) & ORCLOSE != 0 {
            return Err(Error::Eperm);
        }
        if mode != 0 {
            return Err(Error::Eisdir);
        }
        Ok(())
    }

    fn read(&mut self, chan: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
        if chan.qid.path != 0 {
            return Err(Error::Eperm);
        }
        let mut entries = Vec::new();
        for fd in 0..proc::NFD as i32 {
            if crate::vfs::has_fd_channel(fd) {
                let name = fd.to_string();
                entries.extend_from_slice(name.as_bytes());
                entries.push(b'\n');
                entries.extend_from_slice(name.as_bytes());
                entries.extend_from_slice(b"ctl\n");
            }
        }
        Ok(dev::read_bytes(&entries, buf, offset))
    }

    fn stat(&mut self, chan: &mut Chan) -> Result<DirEntry, Error> {
        let (name, mode) = if let Some((fd, control)) = descriptor(chan.qid.path) {
            let file = crate::vfs::fd_channel(fd).map_err(|_| Error::Enomem)?.ok_or(Error::Enoent)?;
            if control {
                (format!("{fd}ctl").into_bytes(), 0o400)
            } else {
                let mode = match file.access_mode() { 0 => 0o400, 1 => 0o200, 2 => 0o600, _ => 0 };
                (fd.to_string().into_bytes(), mode)
            }
        } else {
            (b"fd".to_vec(), 0x8000_0000 | 0o555)
        };
        Ok(DirEntry { dev: chan.dev, qid: chan.qid, mode, atime: 0, mtime: 0,
            length: 0, name, uid: 0, gid: 0 })
    }

    fn dev_char(&self) -> char { 'd' }
    fn name(&self) -> &'static str { "fd" }
}
