//! Modify an account or its membership in a supplementary group.

use crate::passwd;

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    let mut new_name = None;
    let mut new_uid = None;
    let mut new_gid = None;
    let mut new_comment = None;
    let mut new_home = None;
    let mut new_shell = None;
    let mut group = None;
    let mut group_direction = None;
    let mut remove = false;
    let mut explicit_direction = false;
    let mut account_edit = false;
    let mut name = None;
    let mut index = 1;
    while index < argc {
        let Some(option) = crate::arg(argc, argv, index) else {
            return usage();
        };
        match option {
            "-l" | "-u" | "-g" | "-c" | "-d" | "-s" => {
                account_edit = true;
                index += 1;
                let Some(value) = crate::arg(argc, argv, index) else {
                    return usage();
                };
                match option {
                    "-l" => new_name = Some(value),
                    "-u" => {
                        new_uid = passwd::parse_id(value);
                        if new_uid.is_none() {
                            crate::outln("usermod: invalid uid");
                            return 1;
                        }
                    }
                    "-g" => {
                        new_gid = passwd::resolve_gid(value);
                        if new_gid.is_none() {
                            crate::outln("usermod: invalid gid or unknown group");
                            return 1;
                        }
                    }
                    "-c" => new_comment = Some(value),
                    "-d" => new_home = Some(value),
                    "-s" => new_shell = Some(value),
                    _ => unreachable!(),
                }
            }
            "-G" | "-aG" | "-rG" if group.is_none() => {
                index += 1;
                let Some(value) = crate::arg(argc, argv, index) else {
                    return usage();
                };
                if value.is_empty() || value.starts_with('-') {
                    return usage();
                }
                group = Some(value);
                group_direction = match option {
                    "-aG" => Some(true),
                    "-rG" => Some(false),
                    _ => None,
                };
            }
            "-a" | "-r" if !explicit_direction => {
                explicit_direction = true;
                remove = option == "-r";
            }
            other if !other.starts_with('-') && name.is_none() => name = Some(other),
            _ => return usage(),
        }
        index += 1;
    }
    let Some(name) = name else { return usage() };
    if (account_edit && group.is_some())
        || (!account_edit && group.is_none())
        || (explicit_direction && (group.is_none() || group_direction.is_some()))
    {
        return usage();
    }
    if crate::syscall::getuid() != 0 {
        crate::outln("usermod: permission denied (must be root)");
        return 1;
    }
    if let Some(group) = group {
        let add = group_direction.unwrap_or(!remove);
        return crate::group::change_member("usermod", group, name, add);
    }
    let Some(user) = passwd::lookup_name(name) else {
        crate::out_str("usermod: no such user: ");
        crate::outln(name);
        return 1;
    };
    let previous = passwd::account_record(
        name,
        user.uid,
        user.gid,
        user.gecos_str(),
        user.home_str(),
        user.shell_str(),
    );
    let record = passwd::account_record(
        new_name.unwrap_or(name),
        new_uid.unwrap_or(user.uid),
        new_gid.unwrap_or(user.gid),
        new_comment.unwrap_or_else(|| user.gecos_str()),
        new_home.unwrap_or_else(|| user.home_str()),
        new_shell.unwrap_or_else(|| user.shell_str()),
    );
    let (Some(previous), Some(record)) = (previous, record) else {
        crate::outln("usermod: invalid account fields");
        return 1;
    };
    if crate::syscall::update_account(previous.as_ptr(), record.as_ptr(), new_home.is_some()) < 0 {
        return passwd::report_error("usermod");
    }

    crate::out_str("usermod: updated ");
    crate::outln(name);
    0
}

fn usage() -> i32 {
    crate::outln(
        "usage: usermod [-l newname] [-u uid] [-g group] [-c comment] [-d home] [-s shell] name",
    );
    crate::outln("       usermod -aG group name | usermod -rG group name");
    1
}
