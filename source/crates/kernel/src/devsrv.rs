use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::Ordering;
use crate::atomic::AtomicU64;

use crate::dev::{self, Chan, Dev, DirEntry, Error, Qid, qidtype};
use crate::plan9_common::sync::Spinlock;

static SERVICES: Spinlock<Vec<Service>> = Spinlock::new(Vec::new());
static NEXT_PATH: AtomicU64 = AtomicU64::new(1);

struct Service {
    path: u64,
    name: Vec<u8>,
    owner: u32,
    group: u32,
    perm: u32,
    channel: Option<Box<dyn crate::proc::Chan>>,
}

pub struct SrvDev;

impl SrvDev {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn is_service(chan: &Chan) -> bool {
    chan.qid.path != 0 && dev::devs().find_by_char('s') == Some(chan.dev)
}

pub(crate) fn directory_records(device: usize) -> Result<Vec<u8>, Error> {
    let services = SERVICES.lock();
    let mut records = Vec::new();
    for service in services.iter() {
        let record = crate::devmnt::encode_stat(&service.stat(device)?, 's')?;
        records.try_reserve(record.len()).map_err(|_| Error::Enomem)?;
        records.extend(record);
    }
    Ok(records)
}

fn copy_name(name: &[u8]) -> Result<Vec<u8>, Error> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(name.len()).map_err(|_| Error::Enomem)?;
    copy.extend_from_slice(name);
    Ok(copy)
}

impl Service {
    fn stat(&self, device: usize) -> Result<DirEntry, Error> {
        Ok(DirEntry { dev: device, qid: Qid::new(self.path, 0, 0), mode: self.perm, atime: 0, mtime: 0,
            length: 0, name: copy_name(&self.name)?, uid: self.owner, gid: self.group })
    }
}

pub(crate) fn open_service(chan: &Chan, mode: u32) -> Result<Box<dyn crate::proc::Chan>, Error> {
    let requested = match mode {
        0 => 4,
        1 => 2,
        2 => 6,
        _ => return Err(Error::Eperm),
    };
    let caller = crate::proc::curproc().ok_or(Error::Eperm)?;
    let (published, permissions) = {
        let services = SERVICES.lock();
        let service = services.iter().find(|entry| entry.path == chan.qid.path)
            .ok_or(Error::Enoent)?;
        let shift = if caller.uid == service.owner { 6 }
            else if caller.gid == service.group || caller.groups.contains(&service.group) { 3 }
            else { 0 };
        let permissions = service.perm >> shift;
        if caller.uid != 0 && permissions & requested != requested {
            return Err(Error::Eperm);
        }
        let published = service.channel.as_ref().ok_or(Error::Enoent)?.try_dup().map_err(|_| Error::Enomem)?;
        (published, permissions)
    };
    let actual = published.access_mode();
    if actual != 2 && u32::from(actual) != mode {
        return Err(Error::Eperm);
    }
    // A service open shares the published handle, including its access mode.
    if actual == 2 && caller.uid != 0 && permissions & 6 != 6 {
        return Err(Error::Eperm);
    }
    Ok(published)
}

impl Dev for SrvDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> {
        Ok(Chan::new(dev::devtype::SRV, Qid::new(0, 0, qidtype::DIR), 0))
    }

    fn walk(&mut self, chan: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        if name == ".." {
            chan.qid = Qid::new(0, 0, qidtype::DIR);
        } else if name != "." {
            if chan.qid.path != 0 {
                return Err(Error::Enotdir);
            }
            let services = SERVICES.lock();
            let service = services.iter().find(|entry| entry.name == name.as_bytes())
                .ok_or(Error::Enoent)?;
            chan.qid = Qid::new(service.path, 0, 0);
        }
        Ok(Some(chan.qid))
    }

    fn open(&mut self, chan: &mut Chan, mode: u8) -> Result<(), Error> {
        if chan.qid.path != 0 {
            return Err(Error::Eexists);
        }
        if mode != 0 {
            return Err(Error::Eisdir);
        }
        Ok(())
    }

    fn create(&mut self, chan: &mut Chan, name: &str, mode: u8, perm: u32) -> Result<(), Error> {
        if chan.qid.path != 0 || mode & 3 != 1 || perm & 0x8000_0000 != 0 || name.is_empty() {
            return Err(Error::Eperm);
        }
        let caller = crate::proc::curproc().ok_or(Error::Eperm)?;
        let mut services = SERVICES.lock();
        if services.iter().any(|entry| entry.name == name.as_bytes()) {
            return Err(Error::Eexists);
        }
        let name = copy_name(name.as_bytes())?;
        services.try_reserve(1).map_err(|_| Error::Enomem)?;
        let path = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        services.push(Service {
            path, name, owner: caller.uid, group: caller.gid,
            perm: perm & 0o777, channel: None,
        });
        chan.qid = Qid::new(path, 0, 0);
        chan.mode = mode;
        chan.flag |= dev::CREATED_OPEN;
        Ok(())
    }

    fn close(&mut self, chan: &mut Chan) {
        if chan.mode & 0x40 != 0 {
            let removed = {
                let mut services = SERVICES.lock();
                services.iter().position(|entry| entry.path == chan.qid.path && entry.name != b"boot")
                    .map(|index| services.remove(index))
            };
            drop(removed);
        }
    }

    fn read(&mut self, chan: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
        if chan.qid.path != 0 {
            return Err(Error::Eperm);
        }
        let mut listing = Vec::new();
        for entry in SERVICES.lock().iter() {
            listing.try_reserve(entry.name.len() + 1).map_err(|_| Error::Enomem)?;
            listing.extend_from_slice(&entry.name);
            listing.push(b'\n');
        }
        Ok(dev::read_bytes(&listing, buf, offset))
    }

    fn write(&mut self, chan: &mut Chan, buf: &[u8], offset: u64) -> Result<usize, Error> {
        if chan.flag & dev::CREATED_OPEN == 0 || offset != 0 || buf.len() >= 32 {
            return Err(Error::Eperm);
        }
        let fd = core::str::from_utf8(buf).map_err(|_| Error::Einval)?.trim()
            .parse::<i32>().map_err(|_| Error::Einval)?;
        let file = crate::vfs::fd_channel(fd).map_err(|_| Error::Enomem)?.ok_or(Error::Ebadfd)?;
        if file.dev() == chan.dev {
            return Err(Error::Eperm);
        }
        if let Some(raw) = file.try_dev_chan().map_err(|_| Error::Enomem)? {
            if raw.mode & 0x60 != 0 || raw.qid.type_ & 8 != 0 {
                return Err(Error::Eperm);
            }
        }
        let mut services = SERVICES.lock();
        let service = services.iter_mut().find(|entry| entry.path == chan.qid.path)
            .ok_or(Error::Enoent)?;
        if service.channel.is_some() {
            return Err(Error::Eexists);
        }
        service.channel = Some(file);
        Ok(buf.len())
    }

    fn stat(&mut self, chan: &mut Chan) -> Result<DirEntry, Error> {
        let services = SERVICES.lock();
        if chan.qid.path == 0 {
            Ok(DirEntry { dev: chan.dev, qid: chan.qid, mode: 0x8000_0000 | 0o777, atime: 0, mtime: 0,
                length: 0, name: copy_name(b"srv")?, uid: 0, gid: 0 })
        } else {
            let entry = services.iter().find(|entry| entry.path == chan.qid.path)
                .ok_or(Error::Enoent)?;
            entry.stat(chan.dev)
        }
    }

    fn wstat(&mut self, chan: &mut Chan, entry: &DirEntry) -> Result<(), Error> {
        let caller = crate::proc::curproc().ok_or(Error::Eperm)?;
        let mut services = SERVICES.lock();
        let index = services.iter().position(|service| service.path == chan.qid.path)
            .ok_or(Error::Enoent)?;
        let service = &services[index];
        if caller.uid != 0 && caller.uid != service.owner {
            return Err(Error::Eperm);
        }
        if entry.name.is_empty() || entry.name == b"." || entry.name == b".."
            || entry.name.contains(&b'/') || entry.name.contains(&0)
        {
            return Err(Error::Einval);
        }
        if entry.name != service.name {
            if service.name == b"boot" {
                return Err(Error::Eperm);
            }
            if services.iter().any(|other| other.name == entry.name) {
                return Err(Error::Eexists);
            }
        }
        let service = &mut services[index];
        if entry.name != service.name {
            service.name = copy_name(&entry.name)?;
        }
        service.owner = entry.uid;
        service.group = entry.gid;
        service.perm = entry.mode & 0o777;
        Ok(())
    }

    fn remove(&mut self, chan: &mut Chan) -> Result<(), Error> {
        let caller = crate::proc::curproc().ok_or(Error::Eperm)?;
        let removed = {
            let mut services = SERVICES.lock();
            let index = services.iter().position(|entry| entry.path == chan.qid.path)
                .ok_or(Error::Enoent)?;
            let entry = &services[index];
            if entry.name == b"boot" || caller.uid != 0 && caller.uid != entry.owner
                && (entry.owner == 0 || entry.perm & 7 != 7)
            {
                return Err(Error::Eperm);
            }
            services.remove(index)
        };
        drop(removed);
        Ok(())
    }

    fn dev_char(&self) -> char { 's' }
    fn name(&self) -> &'static str { "srv" }
}
