//! User-space access to `/etc/passwd` and `/etc/group`.
//!
//! Every command that needs to turn a login name into a uid (or back) uses
//! this module.  It re-reads the files on each call so that a `useradd`
//! performed moments earlier is immediately visible, with no daemon and no
//! cached state to invalidate.

/// One parsed `/etc/passwd` record.
#[derive(Clone, Copy)]
pub struct UserInfo {
    pub name: [u8; 32],
    pub name_len: usize,
    pub uid: u32,
    pub gid: u32,
    pub home: [u8; 128],
    pub home_len: usize,
    pub shell: [u8; 64],
    pub shell_len: usize,
    pub gecos: [u8; 64],
    pub gecos_len: usize,
}

impl UserInfo {
    const fn empty() -> Self {
        Self {
            name: [0u8; 32],
            name_len: 0,
            uid: 0,
            gid: 0,
            home: [0u8; 128],
            home_len: 0,
            shell: [0u8; 64],
            shell_len: 0,
            gecos: [0u8; 64],
            gecos_len: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }

    pub fn home_str(&self) -> &str {
        core::str::from_utf8(&self.home[..self.home_len]).unwrap_or("")
    }

    pub fn shell_str(&self) -> &str {
        core::str::from_utf8(&self.shell[..self.shell_len]).unwrap_or("")
    }

    pub fn gecos_str(&self) -> &str {
        core::str::from_utf8(&self.gecos[..self.gecos_len]).unwrap_or("")
    }
}

/// One parsed `/etc/group` record.
#[derive(Clone, Copy)]
pub struct GroupInfo {
    pub name: [u8; 32],
    pub name_len: usize,
    pub gid: u32,
}

impl GroupInfo {
    const fn empty() -> Self {
        Self {
            name: [0u8; 32],
            name_len: 0,
            gid: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

pub(crate) fn account_record(
    name: &str,
    uid: u32,
    gid: u32,
    comment: &str,
    home: &str,
    shell: &str,
) -> Option<[u8; 384]> {
    let mut uid_buffer = [0; 10];
    let mut gid_buffer = [0; 10];
    let fields = [
        name,
        "x",
        crate::utoa(uid as u64, &mut uid_buffer),
        crate::utoa(gid as u64, &mut gid_buffer),
        comment,
        home,
        shell,
    ];
    let mut record = [0; 384];
    let mut offset = 0;
    for (index, field) in fields.into_iter().enumerate() {
        if field.contains(['\0', ':', '\n', '\r']) || offset + field.len() >= record.len() {
            return None;
        }
        if index != 0 {
            record[offset - 1] = b':';
        }
        record[offset..offset + field.len()].copy_from_slice(field.as_bytes());
        offset += field.len() + 1;
    }
    Some(record)
}

fn copy_into(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

pub(crate) fn parse_id(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub(crate) fn resolve_gid(text: &str) -> Option<u32> {
    parse_id(text).or_else(|| lookup_group(text).map(|group| group.gid))
}

fn parse_user(line: &[u8]) -> Option<UserInfo> {
    let text = core::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let mut fields = text.split(':');
    let name = fields.next()?;
    fields.next()?;
    let uid = parse_id(fields.next()?)?;
    let gid = parse_id(fields.next()?)?;
    let gecos = fields.next()?;
    let home = fields.next()?;
    let shell = fields.next()?;
    let mut user = UserInfo::empty();
    if name.is_empty()
        || text.trim_start().starts_with('#')
        || fields.next().is_some()
        || name.len() > user.name.len()
        || gecos.len() > user.gecos.len()
        || home.len() > user.home.len()
        || shell.len() > user.shell.len()
    {
        return None;
    }
    user.name_len = copy_into(&mut user.name, name.as_bytes());
    user.uid = uid;
    user.gid = gid;
    user.gecos_len = copy_into(&mut user.gecos, gecos.as_bytes());
    user.home_len = copy_into(&mut user.home, home.as_bytes());
    user.shell_len = copy_into(&mut user.shell, shell.as_bytes());
    Some(user)
}

fn parse_group(line: &[u8], complete: bool) -> Option<GroupInfo> {
    let mut fields = line.splitn(4, |&byte| byte == b':');
    let name = core::str::from_utf8(fields.next()?).ok()?.trim_start();
    fields.next()?;
    let gid = core::str::from_utf8(fields.next()?)
        .ok()?
        .trim_end_matches('\r');
    let mut group = GroupInfo::empty();
    if name.is_empty()
        || name.starts_with('#')
        || name.len() > group.name.len()
        || (!complete && fields.next().is_none())
    {
        return None;
    }
    group.gid = parse_id(gid)?;
    group.name_len = copy_into(&mut group.name, name.as_bytes());
    Some(group)
}

fn find_record<T>(path: &str, mut match_line: impl FnMut(&[u8], bool) -> Option<T>) -> Option<T> {
    let cs = crate::syscall::make_cstr(path);
    let fd = crate::syscall::open(cs.as_ptr(), crate::syscall::OREAD);
    if fd < 0 {
        return None;
    }
    let mut chunk = [0; 512];
    let mut line = [0; 384];
    let mut length = 0;
    let mut complete = true;
    let result = 'read: loop {
        let count = crate::syscall::read(fd, chunk.as_mut_ptr(), chunk.len());
        if count <= 0 {
            break (count == 0 && length != 0)
                .then(|| match_line(&line[..length], complete))
                .flatten();
        }
        for &byte in &chunk[..count as usize] {
            if byte == b'\n' {
                if let Some(record) = match_line(&line[..length], complete) {
                    break 'read Some(record);
                }
                length = 0;
                complete = true;
            } else if length < line.len() {
                line[length] = byte;
                length += 1;
            } else {
                complete = false;
            }
        }
    };
    crate::syscall::close(fd);
    result
}

/// Look a user up by login name.
pub fn lookup_name(name: &str) -> Option<UserInfo> {
    find_record("/etc/passwd", |line, complete| {
        if !complete {
            return None;
        }
        parse_user(line).filter(|user| user.name_str() == name)
    })
}

/// Look a user up by uid.
pub fn lookup_uid(uid: u32) -> Option<UserInfo> {
    find_record("/etc/passwd", |line, complete| {
        if !complete {
            return None;
        }
        parse_user(line).filter(|user| user.uid == uid)
    })
}

/// Look a group up by name.
pub fn lookup_group(name: &str) -> Option<GroupInfo> {
    find_record("/etc/group", |line, complete| {
        parse_group(line, complete).filter(|group| group.name_str() == name)
    })
}

/// Look a group up by gid.
pub fn lookup_gid(gid: u32) -> Option<GroupInfo> {
    find_record("/etc/group", |line, complete| {
        parse_group(line, complete).filter(|group| group.gid == gid)
    })
}

pub(crate) fn report_error(command: &str) -> i32 {
    let mut message = [0; 128];
    crate::syscall::errstr(&mut message);
    let end = message
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(message.len());
    crate::out_str(command);
    crate::out_str(": ");
    crate::outln(core::str::from_utf8(&message[..end]).unwrap_or("database update failed"));
    1
}

/// Render an integer as decimal into `buf`, returning the slice.
pub fn num(v: u32, buf: &mut [u8; 10]) -> &str {
    crate::utoa(v as u64, buf)
}
