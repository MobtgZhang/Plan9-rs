//! User and group database.
//!
//! Plan 9 keeps identity in `/adm/users`; this prototype follows the more
//! familiar `/etc/passwd` and `/etc/group` layout so that `useradd`,
//! `usermod`, `groupadd` and friends have a natural place to store their
//! data. The authoritative files live in the local root file system.
//!
//! Two storage layers exist:
//!
//! * the on-disk text files (`/etc/passwd`, `/etc/group`, `/etc/shadow`),
//!   which are the authoritative source of truth, and
//! * nothing else: every lookup re-parses the file, so an edit made by one
//!   process is immediately visible to the next.
//!
//! New passwords use salted PBKDF2-HMAC-SHA256. Existing `$p9$` records
//! remain readable so users can change their passwords in place.

use alloc::string::String;
use alloc::vec::Vec;
use crate::dev::Error;
use crate::rootfs::{AccountHome, RootFileUpdate, RootFsDev};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Where the identity files live.
pub const PASSWD_PATH: &str = "/etc/passwd";
pub const GROUP_PATH: &str = "/etc/group";
pub const SHADOW_PATH: &str = "/etc/shadow";

/// One `/etc/passwd` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserEntry {
    /// Login name.
    pub name: String,
    /// Numeric user id.
    pub uid: u32,
    /// Numeric primary group id.
    pub gid: u32,
    /// Real name / comment field.
    pub gecos: String,
    /// Home directory.
    pub home: String,
    /// Login shell.
    pub shell: String,
}

/// One `/etc/group` line.
#[derive(Clone, Debug)]
pub struct GroupEntry {
    /// Group name.
    pub name: String,
    /// Numeric group id.
    pub gid: u32,
    /// Member login names.
    pub members: Vec<String>,
}

// ---------------------------------------------------------------------------
// File access helpers
// ---------------------------------------------------------------------------

/// Read a whole identity file into memory.  Returns an empty vector when the
/// file does not exist yet, which makes first-boot creation straightforward.
fn root_fs() -> Option<&'static RootFsDev> {
    let devices = crate::dev::devs();
    devices.get(devices.find_by_char('/')?)?.as_any().downcast_ref()
}

fn read_file(path: &str) -> Vec<u8> {
    root_fs().and_then(|fs| fs.read_file_data(path)).unwrap_or_default()
}

/// Create (truncating) an identity file and write `data`.
fn write_file(path: &str, data: &[u8]) -> bool {
    let Some(fs) = root_fs() else { return false };
    let perm = if matches!(path, PASSWD_PATH | GROUP_PATH) { 0o644 } else { 0o600 };
    let previous = fs.read_file_data(path);
    fs.replace_root_file(path, previous.as_deref(), data.to_vec(), perm).is_ok()
}

// ---------------------------------------------------------------------------
// Parsing / serialising
// ---------------------------------------------------------------------------

fn split_colon(line: &str) -> Vec<&str> {
    line.split(':').collect()
}

/// Parse the textual passwd file.
pub fn parse_passwd(text: &[u8]) -> Vec<UserEntry> {
    let mut out = Vec::new();
    let s = core::str::from_utf8(text).unwrap_or("");
    for line in s.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let f = split_colon(line);
        if f.len() < 7 {
            continue;
        }
        let (uid, gid) = match (f[2].parse::<u32>(), f[3].parse::<u32>()) {
            (Ok(u), Ok(g)) => (u, g),
            _ => continue,
        };
        out.push(UserEntry {
            name: String::from(f[0]),
            uid,
            gid,
            gecos: String::from(f[4]),
            home: String::from(f[5]),
            shell: String::from(f[6]),
        });
    }
    out
}

/// Parse the textual group file.
pub fn parse_group(text: &[u8]) -> Vec<GroupEntry> {
    let mut out = Vec::new();
    let s = core::str::from_utf8(text).unwrap_or("");
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f = split_colon(line);
        if f.len() < 3 {
            continue;
        }
        let gid = match f[2].parse::<u32>() {
            Ok(g) => g,
            Err(_) => continue,
        };
        let members = if f.len() > 3 && !f[3].is_empty() {
            f[3].split(',').map(String::from).collect()
        } else {
            Vec::new()
        };
        out.push(GroupEntry {
            name: String::from(f[0]),
            gid,
            members,
        });
    }
    out
}

fn render_group(groups: &[GroupEntry]) -> String {
    let mut s = String::new();
    for g in groups {
        s.push_str(&g.name);
        s.push(':');
        s.push_str("x:");
        s.push_str(&u32_str(g.gid));
        s.push(':');
        for (i, m) in g.members.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(m);
        }
        s.push('\n');
    }
    s
}

/// Render a `u32` without pulling in `alloc::format!`.
pub fn u32_str(v: u32) -> String {
    let mut buf = [0u8; 10];
    let mut n = 0usize;
    let mut v = v;
    if v == 0 {
        return String::from("0");
    }
    while v > 0 {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let mut s = String::new();
    for i in (0..n).rev() {
        s.push(buf[i] as char);
    }
    s
}

// ---------------------------------------------------------------------------
// Public database API
// ---------------------------------------------------------------------------

/// All users from `/etc/passwd`.
pub fn users() -> Vec<UserEntry> {
    parse_passwd(&read_file(PASSWD_PATH))
}

/// All groups from `/etc/group`.
pub fn groups() -> Vec<GroupEntry> {
    parse_group(&read_file(GROUP_PATH))
}

/// Look a user up by name.
pub fn user_by_name(name: &str) -> Option<UserEntry> {
    users().into_iter().find(|u| u.name == name)
}

/// Look a user up by uid.
pub fn user_by_uid(uid: u32) -> Option<UserEntry> {
    users().into_iter().find(|u| u.uid == uid)
}

/// Look a group up by name.
pub fn group_by_name(name: &str) -> Option<GroupEntry> {
    groups().into_iter().find(|g| g.name == name)
}

/// Look a group up by gid.
pub fn group_by_gid(gid: u32) -> Option<GroupEntry> {
    groups().into_iter().find(|g| g.gid == gid)
}

/// Groups a user belongs to: the primary gid plus every group listing the
/// user as a member.
pub fn groups_of(user: &UserEntry) -> Vec<u32> {
    let mut out = Vec::new();
    out.push(user.gid);
    for g in groups() {
        if g.gid != user.gid && g.members.iter().any(|m| m == &user.name) {
            out.push(g.gid);
        }
    }
    out
}

pub fn update_account(previous: Option<&str>, record: &str, prepare_home: bool) -> Result<(), Error> {
    let entry = account_record(record)?;
    let fs = root_fs().ok_or(Error::Enoent)?;
    let passwords = fs.read_file_data(PASSWD_PATH).ok_or(Error::Enoent)?;
    let group_file = fs.read_file_data(GROUP_PATH).ok_or(Error::Enoent)?;
    let shadow = fs.read_file_data(SHADOW_PATH);
    let passwd_text = core::str::from_utf8(&passwords).map_err(|_| Error::Einval)?;
    let group_text = core::str::from_utf8(&group_file).map_err(|_| Error::Einval)?;
    let shadow_text = core::str::from_utf8(shadow.as_deref().unwrap_or_default()).map_err(|_| Error::Einval)?;
    let users = parse_passwd(&passwords);
    let previous = match previous {
        Some(previous) => {
            let old = account_record(previous)?;
            if !users.iter().any(|candidate| candidate == &old) {
                return Err(Error::Eagain);
            }
            if (old.uid == 0) != (entry.uid == 0) {
                return Err(Error::Eperm);
            }
            Some(old)
        }
        None => None,
    };
    let old_name = previous.as_ref().map(|old| old.name.as_str());
    if previous.as_ref().is_some_and(|old| old.gid != entry.gid)
        && !parse_group(&group_file).iter().any(|group| group.gid == entry.gid) {
        return Err(Error::Enoent);
    }
    if users.iter().any(|user| Some(user.name.as_str()) != old_name && (user.uid == entry.uid || user.name == entry.name)) {
        return Err(Error::Eexists);
    }
    let mut passwd = String::new();
    for line in passwd_text.lines() {
        let name = line.split_once(':').map(|(name, _)| name);
        if old_name.is_some() && name == old_name {
            passwd.push_str(record);
        } else {
            passwd.push_str(line);
        }
        passwd.push('\n');
    }
    if old_name.is_none() {
        passwd.push_str(record);
        passwd.push('\n');
    }

    let groups = account_groups(group_text, previous.as_ref(), &entry)?;
    let new_shadow = if old_name == Some(entry.name.as_str()) {
        None
    } else {
        let mut updated = String::new();
        let mut migrated = false;
        for line in shadow_text.lines() {
            match line.split_once(':') {
                Some((name, _)) if name == entry.name => continue,
                Some((name, hash)) if Some(name) == old_name => {
                    if migrated {
                        return Err(Error::Einval);
                    }
                    migrated = true;
                    updated.push_str(&entry.name);
                    updated.push(':');
                    updated.push_str(hash);
                }
                _ => updated.push_str(line),
            }
            updated.push('\n');
        }
        Some((updated.into_bytes(), 0o600))
    };
    let home = prepare_home.then_some(AccountHome { path: &entry.home, uid: entry.uid, gid: entry.gid, initialize: previous.is_none() });
    fs.update_root_files_and_home("/etc", [
        RootFileUpdate { name: "passwd", expected: Some(&passwords), replacement: Some((passwd.into_bytes(), 0o644)) },
        RootFileUpdate { name: "group", expected: Some(&group_file), replacement: groups },
        RootFileUpdate { name: "shadow", expected: shadow.as_deref(), replacement: new_shadow },
    ], home)
}

pub(crate) enum GroupChange<'a> {
    Create(u32),
    Delete,
    Member { name: &'a str, add: bool },
}

pub(crate) fn update_group(name: &str, change: GroupChange<'_>) -> Result<(), Error> {
    if name.is_empty() || name.len() > 31 || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')) {
        return Err(Error::Einval);
    }
    let fs = root_fs().ok_or(Error::Enoent)?;
    let passwords = fs.read_file_data(PASSWD_PATH).ok_or(Error::Enoent)?;
    let groups = fs.read_file_data(GROUP_PATH).ok_or(Error::Enoent)?;
    let text = core::str::from_utf8(&groups).map_err(|_| Error::Einval)?;
    let parsed = parse_group(&groups);
    let target = parsed.iter().find(|entry| entry.name == name);
    let updated = match change {
        GroupChange::Create(gid) => {
            if target.is_some() || parsed.iter().any(|entry| entry.gid == gid) {
                return Err(Error::Eexists);
            }
            let mut text = String::from(text);
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&render_group(&[GroupEntry { name: name.into(), gid, members: Vec::new() }]));
            text
        }
        _ => {
            let target = target.ok_or(Error::Enoent)?;
            if parsed.iter().filter(|entry| entry.name == name).count() != 1 {
                return Err(Error::Einval);
            }
            let users = parse_passwd(&passwords);
            let replacement = match change {
                GroupChange::Delete => {
                    if users.iter().any(|user| user.gid == target.gid) {
                        return Err(Error::Eperm);
                    }
                    None
                }
                GroupChange::Member { name: member, add } => {
                    if !users.iter().any(|user| user.name == member) {
                        return Err(Error::Enoent);
                    }
                    let mut entry = target.clone();
                    entry.members.retain(|existing| existing != member);
                    if add {
                        entry.members.push(member.into());
                    }
                    Some(render_group(&[entry]))
                }
                GroupChange::Create(_) => unreachable!(),
            };
            let mut updated = String::new();
            for line in text.lines() {
                if line.trim().split_once(':').is_some_and(|(group, _)| group == name) {
                    updated.push_str(replacement.as_deref().unwrap_or_default());
                } else {
                    updated.push_str(line);
                    updated.push('\n');
                }
            }
            updated
        }
    };
    fs.update_root_files("/etc", [
        RootFileUpdate { name: "passwd", expected: Some(&passwords), replacement: None },
        RootFileUpdate { name: "group", expected: Some(&groups), replacement: Some((updated.into_bytes(), 0o644)) },
    ])
}

fn account_record(record: &str) -> Result<UserEntry, Error> {
    if record.contains(['\0', '\n', '\r']) || record.split(':').count() != 7 {
        return Err(Error::Einval);
    }
    let entry = parse_passwd(record.as_bytes()).pop().ok_or(Error::Einval)?;
    if entry.name.is_empty() || entry.name.len() > 31 || entry.name.as_bytes()[0].is_ascii_digit()
        || entry.name.starts_with('-') || !entry.name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        || !entry.home.starts_with('/') || entry.home.len() > 127
        || !entry.shell.starts_with('/') || entry.shell.len() > 64 || entry.gecos.len() > 64 {
        return Err(Error::Einval);
    }
    Ok(entry)
}

fn account_groups(text: &str, previous: Option<&UserEntry>, entry: &UserEntry) -> Result<Option<(Vec<u8>, u32)>, Error> {
    let old_name = previous.map(|old| old.name.as_str());
    if old_name == Some(entry.name.as_str()) {
        return Ok(None);
    }
    let groups = parse_group(text.as_bytes());
    let rename_private_group = previous.is_some_and(|old| groups.iter().any(|group| group.name == old.name && group.gid == old.gid));
    let name_taken = groups.iter().any(|group| group.name == entry.name);
    if rename_private_group && name_taken {
        return Err(Error::Eexists);
    }
    let mut updated = String::new();
    let mut primary = false;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() == 4 && !line.trim_start().starts_with('#') {
            let mut members: Vec<_> = fields[3].split(',').filter(|member| !member.is_empty() && *member != entry.name).collect();
            let rename = old_name.is_some_and(|name| members.contains(&name));
            if rename {
                members.retain(|member| Some(*member) != old_name);
            }
            let new_primary = old_name.is_none() && fields[2].parse::<u32>() == Ok(entry.gid);
            primary |= new_primary;
            if rename || new_primary {
                members.push(&entry.name);
            }
            let group_name = if rename_private_group && Some(fields[0]) == old_name { &entry.name } else { fields[0] };
            updated.push_str(group_name);
            updated.push(':');
            updated.push_str(fields[1]);
            updated.push(':');
            updated.push_str(fields[2]);
            updated.push(':');
            updated.push_str(&members.join(","));
        } else {
            updated.push_str(line);
        }
        updated.push('\n');
    }
    if old_name.is_none() && !primary {
        if name_taken {
            return Err(Error::Eexists);
        }
        updated.push_str(&render_group(&[GroupEntry {
            name: entry.name.clone(), gid: entry.gid, members: alloc::vec![entry.name.clone()],
        }]));
    }
    Ok(Some((updated.into_bytes(), 0o644)))
}

// ---------------------------------------------------------------------------
// Shadow passwords
// ---------------------------------------------------------------------------

const PASSWORD_ROUNDS: u32 = 600_000;
const SALT_SIZE: usize = 16;
const DIGEST_SIZE: usize = 32;

fn legacy_hash(salt: u32, password: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in salt.to_le_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for b in password {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn push_hex(output: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0xf)] as char);
    }
}

fn decode_hex<const SIZE: usize>(source: &str) -> Option<[u8; SIZE]> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    if source.len() != SIZE * 2 {
        return None;
    }
    let mut result = [0; SIZE];
    for (target, pair) in result.iter_mut().zip(source.as_bytes().chunks_exact(2)) {
        *target = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(result)
}

fn password_salt() -> Result<[u8; SALT_SIZE], Error> {
    let mut salt = [0; SALT_SIZE];
    crate::krandom::fill(&mut salt)?;
    Ok(salt)
}

fn verify_record(record: &str, password: &[u8]) -> Option<bool> {
    if password.is_empty() {
        return Some(false);
    }
    if let Some(fields) = record.strip_prefix("$p9pbkdf2$") {
        let (rounds, rest) = fields.split_once('$')?;
        let (salt, digest) = rest.split_once('$')?;
        let rounds = rounds.parse::<u32>().ok()?;
        if rounds != PASSWORD_ROUNDS {
            return Some(false);
        }
        let salt = decode_hex::<SALT_SIZE>(salt)?;
        let digest = decode_hex::<DIGEST_SIZE>(digest)?;
        let computed = Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, DIGEST_SIZE>(password, &salt, rounds));
        return Some(bool::from(computed.ct_eq(&digest)));
    }
    let (salt, digest) = record.strip_prefix("$p9$")?.split_once('$')?;
    let salt = u32::from_str_radix(salt, 16).ok()?;
    let digest = decode_hex::<8>(digest)?;
    Some(bool::from(legacy_hash(salt, password).to_be_bytes().ct_eq(&digest)))
}

fn verify_shadow(text: &str, name: &str, password: &[u8]) -> bool {
    let mut entries = text.lines().filter_map(|line| {
        let (user, record) = line.split_once(':')?;
        (user == name).then_some(record)
    });
    let entry = entries.next();
    entry.is_some_and(|record| entries.next().is_none() && verify_record(record, password) == Some(true))
}

pub fn verify_password(name: &str, password: &[u8]) -> bool {
    let text = read_file(SHADOW_PATH);
    core::str::from_utf8(&text).is_ok_and(|text| verify_shadow(text, name, password))
}

pub fn change_password(name: &str, caller_uid: u32, previous_password: Option<&[u8]>, password: &[u8]) -> Result<(), Error> {
    if name.is_empty() || name.contains([':', '\n', '\r']) || !(1..=127).contains(&password.len()) {
        return Err(Error::Einval);
    }
    let fs = root_fs().ok_or(Error::Enoent)?;
    let passwd = fs.read_file_data(PASSWD_PATH).ok_or(Error::Enoent)?;
    let entry = parse_passwd(&passwd).into_iter().find(|entry| entry.name == name).ok_or(Error::Enoent)?;
    if caller_uid != 0 && (caller_uid != entry.uid || previous_password.is_none()) {
        return Err(Error::Eperm);
    }
    let previous_file = fs.read_file_data(SHADOW_PATH);
    let text = core::str::from_utf8(previous_file.as_deref().unwrap_or_default()).map_err(|_| Error::Einval)?;
    if previous_password.is_some_and(|secret| !verify_shadow(text, name, secret)) {
        return Err(Error::Eperm);
    }
    let salt = password_salt()?;
    let digest = Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, DIGEST_SIZE>(password, &salt, PASSWORD_ROUNDS));
    let mut updated = String::new();
    for line in text.lines().filter(|line| !line.split_once(':').is_some_and(|(user, _)| user == name)) {
        updated.push_str(line);
        updated.push('\n');
    }
    updated.push_str(name);
    updated.push_str(":$p9pbkdf2$");
    updated.push_str(&u32_str(PASSWORD_ROUNDS));
    updated.push('$');
    push_hex(&mut updated, &salt);
    updated.push('$');
    push_hex(&mut updated, &digest[..]);
    updated.push('\n');
    fs.update_root_files("/etc", [
        RootFileUpdate { name: "passwd", expected: Some(&passwd), replacement: None },
        RootFileUpdate { name: "shadow", expected: previous_file.as_deref(), replacement: Some((updated.into_bytes(), 0o600)) },
    ])
}

/// Create `path` and every missing parent directory.
pub fn mkdir_all(path: &str) {
    if path.is_empty() || path == "/" {
        return;
    }
    let mut prefix = String::new();
    for comp in path.split('/').filter(|s| !s.is_empty()) {
        prefix.push('/');
        prefix.push_str(comp);
        let mut chan = match crate::vfs::namec(
            prefix.as_bytes(),
            crate::vfs::NamecMode::Create(0, 0x8000_0000u32 | 0o755),
            0,
            0x8000_0000u32 | 0o755,
        ) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let _ = crate::dev::dev_close(&mut chan);
    }
}

/// Populate the initial identity files on first boot.
///
/// The layout mirrors a conventional Unix system: `root` is uid 0, the
/// regular user `glenda` (Plan 9's mascot) is uid 1000, and the usual
/// groups exist so that `ls -l` output is meaningful from the start.
pub fn bootstrap() {
    // Only seed an empty database.
    if !users().is_empty() {
        return;
    }

    let initial_users = "root:x:0:0:root:/usr/root:/bin/rc\n\
glenda:x:1000:1000:Glenda the Plan 9 Bunny:/usr/glenda:/bin/rc\n";
    let initial_groups = "root:x:0:\n\
wheel:x:10:root\n\
users:x:100:glenda\n\
glenda:x:1000:glenda\n";
    write_file(PASSWD_PATH, initial_users.as_bytes());
    write_file(GROUP_PATH, initial_groups.as_bytes());
    write_file(SHADOW_PATH, b"root:\nglenda:\n");

    mkdir_all("/usr/root");
    mkdir_all("/usr/glenda");
    let devices = crate::dev::devs();
    if let Some(fs) = devices.find_by_char('/')
        .and_then(|index| devices.get(index))
        .and_then(|dev| dev.as_any().downcast_ref::<crate::rootfs::RootFsDev>())
    {
        for path in ["/usr/glenda", "/usr/glenda/lib", "/usr/glenda/lib/profile"] {
            if let Some(id) = fs.lookup_path(path) {
                fs.set_owner(id, 1000, 1000);
            }
        }
    }
}
