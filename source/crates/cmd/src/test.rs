//! `test` — evaluate a simple expression (Plan 9 test supports many
//! primaries; this port covers file tests, string and integer compares).

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    i32::from(!eval(argc.saturating_sub(1), |i| crate::arg(argc, argv, i + 1).unwrap_or("")))
}

pub fn bash(mut args: &[impl AsRef<str>]) -> bool {
    let mut negated = false;
    while let [first, rest @ ..] = args {
        if first.as_ref() != "!" || rest.is_empty() || matches!(rest, [op, _]
            if matches!(op.as_ref(), "=" | "==" | "!=" | "-eq" | "-ne" | "-gt" | "-lt" | "-ge" | "-le"))
        {
            break;
        }
        negated = !negated;
        args = rest;
    }
    eval(args.len(), |i| args[i].as_ref()) != negated
}

fn eval<'a>(count: usize, arg: impl Fn(usize) -> &'a str) -> bool {
    match count {
        1 => !arg(0).is_empty(),
        2 => match arg(0) {
            "-e" => stat_mode(arg(1)).is_some(),
            "-f" => stat_mode(arg(1)).is_some_and(|mode| mode & crate::syscall::DMDIR == 0),
            "-d" => stat_mode(arg(1)).is_some_and(|mode| mode & crate::syscall::DMDIR != 0),
            "-r" => {
                let fd = crate::open_read(arg(1));
                if fd < 0 { return false; }
                crate::syscall::close(fd);
                true
            }
            "-n" => !arg(1).is_empty(),
            "-z" => arg(1).is_empty(),
            _ => false,
        },
        3 => {
            let (left, right) = (arg(0), arg(2));
            match arg(1) {
                "=" | "==" => left == right,
                "!=" => left != right,
                op => {
                    let (Some(left), Some(right)) = (crate::parse_i64(left), crate::parse_i64(right)) else {
                        return false;
                    };
                    match op {
                        "-eq" => left == right,
                        "-ne" => left != right,
                        "-gt" => left > right,
                        "-lt" => left < right,
                        "-ge" => left >= right,
                        "-le" => left <= right,
                        _ => false,
                    }
                }
            }
        }
        _ => false,
    }
}

fn stat_mode(path: &str) -> Option<u32> {
    let mut c_path = [0; 256];
    let used = c_path.get_mut(..=path.len())?;
    used[..path.len()].copy_from_slice(path.as_bytes());
    let mut stat = [0; 512];
    let size = usize::try_from(crate::syscall::stat(c_path.as_ptr(), stat.as_mut_ptr(), stat.len())).ok()?;
    Some(u32::from_le_bytes(stat.get(..size)?.get(21..25)?.try_into().ok()?))
}
