use alloc::{string::String, sync::Arc, vec::Vec};

use crate::chan::chanflag::CRCLOSE;
use crate::dev::{devtype, qidtype, read_bytes, Chan, Dev, DirEntry, Error, Qid};
use crate::plan9_common::sync::Mutex;

const MAX_GROUP_BYTES: usize = 1024 * 1024;
const MAX_VALUE: usize = MAX_GROUP_BYTES / 2;
const MAX_NAME: usize = 127;
const DMDIR: u32 = 0x8000_0000;

#[derive(Debug)]
struct Variable {
    id: u64,
    version: u32,
    value: Vec<u8>,
}

impl Variable {
    fn qid(&self) -> Qid {
        Qid::new(self.id, self.version, qidtype::FILE)
    }
}

#[derive(Debug, Default)]
struct Variables {
    next_id: u64,
    version: u32,
    used: usize,
    entries: Vec<(String, Variable)>,
}

impl Variables {
    fn entry_bytes(name: &str) -> usize {
        core::mem::size_of::<(String, Variable)>() + name.len() + 1
    }

    fn name_index(&self, name: &str) -> Result<usize, usize> {
        self.entries.binary_search_by(|(key, _)| key.as_str().cmp(name))
    }

    fn insert(&mut self, name: &str, value: Vec<u8>, limited: bool) -> Result<Qid, Error> {
        let index = match self.name_index(name) {
            Ok(_) => return Err(Error::Eexists),
            Err(index) => index,
        };
        let charge = Self::entry_bytes(name) + value.len();
        if limited && self.used + charge > MAX_GROUP_BYTES {
            return Err(Error::Enomem);
        }
        self.entries.try_reserve(1).map_err(|_| Error::Enomem)?;
        let name = copy_name(name)?;
        self.next_id += 1;
        let var = Variable { id: self.next_id, version: 0, value };
        let qid = var.qid();
        self.entries.insert(index, (name, var));
        self.used += charge;
        self.version = self.version.wrapping_add(1);
        Ok(qid)
    }

    fn truncate(&mut self, id: u64) -> Result<Qid, Error> {
        let var = self.variable_mut(id)?;
        let length = var.value.len();
        if length != 0 {
            var.value = Vec::new();
            var.version = var.version.wrapping_add(1);
        }
        let qid = var.qid();
        self.used -= length;
        Ok(qid)
    }

    fn variable_mut(&mut self, id: u64) -> Result<&mut Variable, Error> {
        self.entries.iter_mut().map(|(_, var)| var).find(|var| var.id == id).ok_or(Error::Enoent)
    }
}

#[derive(Debug)]
pub(crate) struct EnvGroup(Mutex<Variables>);

impl Default for EnvGroup {
    fn default() -> Self {
        Self(Mutex::new(Variables::default()))
    }
}

fn copy_name(name: &str) -> Result<String, Error> {
    let mut copy = String::new();
    copy.try_reserve_exact(name.len()).map_err(|_| Error::Enomem)?;
    copy.push_str(name);
    Ok(copy)
}

fn copy_value(value: &[u8]) -> Result<Vec<u8>, Error> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(value.len()).map_err(|_| Error::Enomem)?;
    copy.extend_from_slice(value);
    Ok(copy)
}

impl EnvGroup {
    pub(crate) fn try_copy(group: &Self) -> Result<Self, Error> {
        let source = group.0.lock();
        let mut entries = Vec::new();
        entries.try_reserve_exact(source.entries.len()).map_err(|_| Error::Enomem)?;
        for (name, var) in &source.entries {
            entries.push((copy_name(name)?, Variable { id: var.id, version: 0, value: copy_value(&var.value)? }));
        }
        Ok(Self(Mutex::new(Variables { next_id: source.next_id, used: source.used, version: 0, entries })))
    }

    pub(crate) fn set_boot_value(&self, name: &str, value: &[u8]) -> Result<(), Error> {
        self.0.lock().insert(name, copy_value(value)?, false)?;
        Ok(())
    }
}

pub(crate) const CPU_TYPE: &[u8] = if cfg!(target_arch = "x86_64") {
    b"amd64"
} else if cfg!(target_arch = "x86") {
    b"386"
} else if cfg!(target_arch = "aarch64") {
    b"arm64"
} else if cfg!(target_arch = "riscv64") {
    b"riscv64"
} else if cfg!(target_arch = "mips64") {
    b"mips64el"
} else if cfg!(target_arch = "sparc64") {
    b"sparc64"
} else if cfg!(target_arch = "powerpc64") {
    b"power64"
} else if cfg!(target_arch = "powerpc") {
    b"ppc32"
} else {
    b"loongarch64"
};

pub(crate) struct EnvDev {
    config: Arc<EnvGroup>,
}

impl EnvDev {
    pub(crate) fn new(boot_arch: Option<&str>) -> Self {
        let config = Arc::new(EnvGroup::default());
        config.set_boot_value("cputype", CPU_TYPE).expect("set boot CPU type");
        if let Some(boot_arch) = boot_arch {
            config.set_boot_value("bootarch", boot_arch.as_bytes()).expect("set boot architecture");
        }
        Self { config }
    }

    fn group(channel: &Chan) -> Result<Arc<EnvGroup>, Error> {
        if let Some(group) = &channel.aux {
            return group.clone().downcast().map_err(|_| Error::Einval);
        }
        crate::proc::curproc()
            .and_then(|proc| proc.egrp.as_deref())
            .map(|group| group.values.clone())
            .ok_or(Error::Eperm)
    }

    fn check_write(group: &Arc<EnvGroup>) -> Result<(), Error> {
        if crate::proc::curproc().is_some_and(|proc| {
            proc.uid != 0 && !Self::is_current_group(group)
        }) {
            return Err(Error::Eperm);
        }
        Ok(())
    }

    fn is_current_group(group: &Arc<EnvGroup>) -> bool {
        crate::proc::curproc().and_then(|proc| proc.egrp.as_deref())
            .is_some_and(|env| Arc::ptr_eq(group, &env.values))
    }

    fn remove_variable(group: &EnvGroup, id: u64) -> Result<(), Error> {
        let mut vars = group.0.lock();
        let index = vars.entries.iter().position(|(_, var)| var.id == id).ok_or(Error::Enoent)?;
        let (name, var) = vars.entries.remove(index);
        vars.used -= Variables::entry_bytes(&name) + var.value.len();
        vars.version = vars.version.wrapping_add(1);
        Ok(())
    }
}

impl Dev for EnvDev {
    fn attach(&mut self, spec: Option<&str>) -> Result<Chan, Error> {
        let mut channel = Chan::new(devtype::ENV, Qid::new(0, 0, qidtype::DIR), 0);
        match spec {
            None | Some("") => {}
            Some("c") => channel.aux = Some(self.config.clone()),
            _ => return Err(Error::Einval),
        }
        Ok(channel)
    }

    fn walk(&mut self, channel: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        if matches!(name, "." | "..") {
            return Ok(Some(channel.qid));
        }
        if channel.qid.path != 0 {
            return Err(Error::Enoent);
        }
        let group = Self::group(channel)?;
        let vars = group.0.lock();
        let index = vars.name_index(name).map_err(|_| Error::Enoent)?;
        channel.qid = vars.entries[index].1.qid();
        Ok(Some(channel.qid))
    }

    fn open(&mut self, channel: &mut Chan, mode: u8) -> Result<(), Error> {
        let group = Self::group(channel)?;
        if channel.qid.path == 0 {
            if mode & 0x13 != 0 || channel.flag & CRCLOSE != 0 {
                return Err(Error::Eperm);
            }
        } else {
            if mode & 0x13 != 0 || channel.flag & CRCLOSE != 0 {
                Self::check_write(&group)?;
            }
            let mut vars = group.0.lock();
            channel.qid = if mode & 0x10 != 0 {
                vars.truncate(channel.qid.path)?
            } else {
                vars.variable_mut(channel.qid.path)?.qid()
            };
        }
        channel.aux = Some(group);
        channel.mode = mode;
        Ok(())
    }

    fn create(&mut self, channel: &mut Chan, name: &str, mode: u8, perm: u32) -> Result<(), Error> {
        if channel.qid.path != 0 || perm & DMDIR != 0 || name.is_empty() || name.len() > MAX_NAME
            || name.bytes().any(|byte| matches!(byte, 0 | b'\n' | b'\r' | b'/'))
        {
            return Err(Error::Einval);
        }
        let group = Self::group(channel)?;
        Self::check_write(&group)?;
        channel.qid = group.0.lock().insert(name, Vec::new(), !Arc::ptr_eq(&group, &self.config))?;
        channel.mode = mode;
        channel.aux = Some(group);
        channel.flag |= crate::dev::CREATED_OPEN;
        Ok(())
    }

    fn close(&mut self, channel: &mut Chan) {
        if channel.flag & CRCLOSE != 0 {
            channel.flag &= !CRCLOSE;
            if let Ok(group) = Self::group(channel) {
                let _ = Self::remove_variable(&group, channel.qid.path);
            }
        }
    }

    fn read(&mut self, channel: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
        if channel.mode & 3 == 1 {
            return Err(Error::Eperm);
        }
        let group = Self::group(channel)?;
        let vars = group.0.lock();
        if channel.qid.path == 0 {
            let mut names = String::new();
            for (name, _) in &vars.entries {
                names.try_reserve(name.len() + 1).map_err(|_| Error::Enomem)?;
                names.push_str(name);
                names.push('\n');
            }
            return Ok(read_bytes(names.as_bytes(), buf, offset));
        }
        let var = vars.entries.iter().map(|(_, var)| var).find(|var| var.id == channel.qid.path).ok_or(Error::Enoent)?;
        Ok(read_bytes(&var.value, buf, offset))
    }

    fn write(&mut self, channel: &mut Chan, buf: &[u8], offset: u64) -> Result<usize, Error> {
        if !matches!(channel.mode & 3, 1 | 2) || channel.qid.path == 0 {
            return Err(Error::Eperm);
        }
        let start = usize::try_from(offset).map_err(|_| Error::Etoobig)?;
        let end = start.checked_add(buf.len()).filter(|end| *end <= MAX_VALUE).ok_or(Error::Etoobig)?;
        let group = Self::group(channel)?;
        let mut vars = group.0.lock();
        let used = vars.used;
        let var = vars.variable_mut(channel.qid.path)?;
        let growth = end.saturating_sub(var.value.len());
        if growth != 0 {
            if !Arc::ptr_eq(&group, &self.config) && used + growth > MAX_GROUP_BYTES {
                return Err(Error::Enomem);
            }
            var.value.try_reserve_exact(growth).map_err(|_| Error::Enomem)?;
            var.value.resize(end, 0);
        }
        var.value[start..end].copy_from_slice(buf);
        var.version = var.version.wrapping_add(1);
        channel.qid = var.qid();
        vars.used += growth;
        vars.version = vars.version.wrapping_add(1);
        Ok(buf.len())
    }

    fn truncate(&mut self, channel: &mut Chan) -> Result<(), Error> {
        let group = Self::group(channel)?;
        Self::check_write(&group)?;
        channel.qid = group.0.lock().truncate(channel.qid.path)?;
        Ok(())
    }

    fn remove(&mut self, channel: &mut Chan) -> Result<(), Error> {
        if channel.qid.path == 0 {
            return Err(Error::Eperm);
        }
        let group = Self::group(channel)?;
        Self::check_write(&group)?;
        Self::remove_variable(&group, channel.qid.path)
    }

    fn stat(&mut self, channel: &mut Chan) -> Result<DirEntry, Error> {
        let group = Self::group(channel)?;
        let vars = group.0.lock();
        let (name, length, mode) = if channel.qid.path == 0 {
            channel.qid.vers = vars.version;
            (copy_value(b"env")?, 0, DMDIR | 0o775)
        } else {
            let (name, var) = vars.entries.iter().find(|(_, var)| var.id == channel.qid.path)
                .ok_or(Error::Enoent)?;
            channel.qid = var.qid();
            let mode = if Self::is_current_group(&group) { 0o666 } else { 0o664 };
            (copy_value(name.as_bytes())?, var.value.len() as u64, mode)
        };
        Ok(DirEntry {
            dev: channel.dev, qid: channel.qid, mode, atime: 0, mtime: 0,
            length, name, uid: 0, gid: 0,
        })
    }

    fn dev_char(&self) -> char {
        'e'
    }

    fn name(&self) -> &'static str {
        "env"
    }
}
