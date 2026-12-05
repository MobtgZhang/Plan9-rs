//! `useradd` — create a user account.
//!
//! Usage:
//! ```text
//! useradd [-u uid] [-g group] [-c comment] [-d home] [-s shell] [-M] name
//! ```
//!
//! The account is written to `/etc/passwd`, a same-named group is created in
//! `/etc/group`, the home directory is created and populated with a starter
//! `lib/profile`. The new account starts without a password.

use crate::passwd;

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut comment: &str = "";
    let mut home_arg: Option<&str> = None;
    let mut shell = "/bin/rc";
    let mut name: Option<&str> = None;
    let mut create_home = true;
    let mut system = false;

    let mut i = 1usize;
    while i < argc {
        let Some(a) = crate::arg(argc, argv, i) else {
            return usage();
        };
        match a {
            "-u" | "-g" | "-c" | "-d" | "-s" => {
                i += 1;
                let Some(value) = crate::arg(argc, argv, i) else {
                    return usage();
                };
                match a {
                    "-u" => {
                        uid = passwd::parse_id(value);
                        if uid.is_none() {
                            crate::outln("useradd: invalid uid");
                            return 1;
                        }
                    }
                    "-g" => {
                        gid = passwd::resolve_gid(value);
                        if gid.is_none() {
                            crate::outln("useradd: invalid gid or unknown group");
                            return 1;
                        }
                    }
                    "-c" => comment = value,
                    "-d" => home_arg = Some(value),
                    "-s" => shell = value,
                    _ => unreachable!(),
                }
            }
            "-M" => create_home = false,
            "-m" => create_home = true,
            "-r" => system = true,
            other if !other.starts_with('-') && name.is_none() => name = Some(other),
            _ => return usage(),
        }
        i += 1;
    }

    let Some(name) = name else { return usage() };

    if crate::syscall::getuid() != 0 {
        crate::outln("useradd: permission denied (must be root)");
        return 1;
    }
    if !valid_name(name) {
        crate::out_str("useradd: invalid user name: ");
        crate::outln(name);
        return 1;
    }
    if passwd::lookup_name(name).is_some() {
        crate::out_str("useradd: user exists: ");
        crate::outln(name);
        return 1;
    }

    let uid = match uid {
        Some(u) => u,
        None => match free_uid(if system { 100 } else { 1000 }) {
            Some(u) => u,
            None => {
                crate::outln("useradd: no free uid");
                return 1;
            }
        },
    };
    if passwd::lookup_uid(uid).is_some() {
        crate::out_str("useradd: uid already in use: ");
        let mut b = [0u8; 10];
        crate::outln(crate::utoa(uid as u64, &mut b));
        return 1;
    }

    let gid = match gid {
        Some(g) => g,
        None => match passwd::lookup_group(name) {
            Some(g) => g.gid,
            None => free_gid(1000).unwrap_or(uid),
        },
    };

    // Default home directory: /usr/<name>.
    let mut home_buf = [0u8; 128];
    let home: &[u8] = match home_arg {
        Some(h) => h.as_bytes(),
        None => {
            let mut n = 0usize;
            for &b in b"/usr/" {
                home_buf[n] = b;
                n += 1;
            }
            for &b in name.as_bytes() {
                if n < 127 {
                    home_buf[n] = b;
                    n += 1;
                }
            }
            &home_buf[..n]
        }
    };

    let home_str = core::str::from_utf8(home).unwrap_or("");
    let Some(record) = passwd::account_record(name, uid, gid, comment, home_str, shell) else {
        crate::outln("useradd: invalid account fields");
        return 1;
    };
    if crate::syscall::update_account(core::ptr::null(), record.as_ptr(), create_home) < 0 {
        return passwd::report_error("useradd");
    }

    crate::out_str("useradd: created ");
    crate::outln(name);
    0
}

fn usage() -> i32 {
    crate::outln(
        "usage: useradd [-u uid] [-g group] [-c comment] [-d home] [-s shell] [-m|-M] [-r] name",
    );
    1
}

// ---------------------------------------------------------------------------
// Validation and allocation
// ---------------------------------------------------------------------------

fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 31 {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes[0].is_ascii_digit() || bytes[0] == b'-' || bytes[0] == b'.' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn free_uid(base: u32) -> Option<u32> {
    let mut candidate = base;
    while candidate < base + 2000 {
        if passwd::lookup_uid(candidate).is_none() {
            return Some(candidate);
        }
        candidate += 1;
    }
    None
}

fn free_gid(base: u32) -> Option<u32> {
    let mut candidate = base;
    while candidate < base + 2000 {
        if passwd::lookup_gid(candidate).is_none() {
            return Some(candidate);
        }
        candidate += 1;
    }
    None
}
