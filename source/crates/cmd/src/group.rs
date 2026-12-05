//! Inspect and modify the local group database.

use crate::{passwd, syscall};

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    let arg = |index| crate::arg(argc, argv, index);
    match (argc, arg(1), arg(2), arg(3), arg(4)) {
        (1, None, _, _, _) | (2, Some("list" | "-l"), _, _, _) => list(),
        (3, Some("show"), Some(name), _, _) => show(name),
        (3, Some("add"), Some(name), _, _) => create(name, None),
        (5, Some("add"), Some("-g"), Some(gid), Some(name)) => {
            let Some(gid) = passwd::parse_id(gid) else {
                crate::outln("group: invalid gid");
                return 1;
            };
            create(name, Some(gid))
        }
        (3, Some("del" | "remove" | "rm"), Some(name), _, _) => delete(name),
        (
            4,
            Some(operation @ ("add-user" | "adduser" | "del-user" | "deluser")),
            Some(group),
            Some(user),
            _,
        ) => change_member(
            "group",
            group,
            user,
            matches!(operation, "add-user" | "adduser"),
        ),
        (2, Some("-h" | "--help"), _, _, _) => {
            usage();
            0
        }
        _ => {
            usage();
            1
        }
    }
}

fn usage() {
    crate::outln("usage: group [list | show name | add [-g gid] name | del name]");
    crate::outln("       group add-user group user | group del-user group user");
}

fn show(name: &str) -> i32 {
    let Some(group) = passwd::lookup_group(name) else {
        crate::out_str("group: no such group: ");
        crate::outln(name);
        return 1;
    };
    let mut number = [0; 10];
    crate::out_str(group.name_str());
    crate::out_str(" (gid ");
    crate::out_str(passwd::num(group.gid, &mut number));
    crate::outln(")");
    0
}

fn list() -> i32 {
    let fd = syscall::open(c"/etc/group".as_ptr().cast(), syscall::OREAD);
    if fd < 0 {
        return passwd::report_error("group");
    }
    let mut bytes = [0; 512];
    let result = loop {
        let count = syscall::read(fd, bytes.as_mut_ptr(), bytes.len());
        if count < 0 {
            break passwd::report_error("group");
        }
        if count == 0 {
            break 0;
        }
        crate::out(&bytes[..count as usize]);
    };
    syscall::close(fd);
    result
}

fn create(name: &str, gid: Option<u32>) -> i32 {
    let group = syscall::make_cstr(name);
    let Some(gid) = gid.or_else(|| (1000..3000).find(|gid| passwd::lookup_gid(*gid).is_none()))
    else {
        crate::outln("group: no free gid");
        return 1;
    };
    if syscall::create_group(group.as_ptr(), gid) < 0 {
        return passwd::report_error("group");
    }
    crate::out_str("group: created ");
    crate::outln(name);
    0
}

fn delete(name: &str) -> i32 {
    let group = syscall::make_cstr(name);
    if syscall::delete_group(group.as_ptr()) < 0 {
        return passwd::report_error("group");
    }
    crate::out_str("group: deleted ");
    crate::outln(name);
    0
}

pub(crate) fn change_member(command: &str, group: &str, user: &str, add: bool) -> i32 {
    let group_arg = syscall::make_cstr(group);
    let user_arg = syscall::make_cstr(user);
    if syscall::change_group_member(group_arg.as_ptr(), user_arg.as_ptr(), add) < 0 {
        return passwd::report_error(command);
    }
    crate::out_str(command);
    crate::out_str(if add { ": added " } else { ": removed " });
    crate::out_str(user);
    crate::out_str(if add { " to " } else { " from " });
    crate::outln(group);
    0
}
