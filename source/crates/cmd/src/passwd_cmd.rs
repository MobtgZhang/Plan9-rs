//! Change an account password using the kernel identity database.

use crate::syscall;
use zeroize::Zeroizing;

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    if argc > 2 {
        crate::outln("usage: passwd [user]");
        return 1;
    }
    let uid = syscall::getuid();
    let mut own = [0u8; 64];
    let len = syscall::getuser(&mut own).max(0) as usize;
    let own_name = core::str::from_utf8(&own[..len]).unwrap_or_default();
    let target = crate::arg(argc, argv, 1).unwrap_or(own_name);
    if target.is_empty() || target.len() >= 256 {
        crate::outln("passwd: invalid account name");
        return 1;
    }
    if uid != 0 && target != own_name {
        crate::outln("passwd: permission denied");
        return 1;
    }

    let mut previous = Zeroizing::new([0u8; 128]);
    let mut secret = Zeroizing::new([0u8; 128]);
    let mut confirmation = Zeroizing::new([0u8; 128]);
    if (uid != 0 && read_secret("Old password: ", &mut previous).is_none())
        || read_secret("New password: ", &mut secret).is_none()
        || read_secret("Retype new password: ", &mut confirmation).is_none()
    {
        crate::outln("passwd: invalid or incomplete password input");
        return 1;
    }
    if *secret != *confirmation {
        crate::outln("passwd: passwords do not match");
        return 1;
    }

    let target = syscall::make_cstr(target);
    let old = if uid == 0 { core::ptr::null() } else { previous.as_ptr() };
    if syscall::change_password(target.as_ptr(), old, secret.as_ptr()) < 0 {
        let mut error = [0; 128];
        let len = syscall::errstr(&mut error);
        crate::out_str("passwd: ");
        if len >= 0 {
            let end = error.iter().position(|byte| *byte == 0).unwrap_or(error.len());
            crate::out(&error[..end]);
            crate::out(b"\n");
        } else {
            crate::outln("cannot change password");
        }
        return 1;
    }
    crate::outln("passwd: password updated");
    0
}

pub fn login(argc: usize, argv: *const *const u8) -> i32 {
    let Some(user) = crate::arg(argc, argv, 1).filter(|user| {
        argc == 2 && !user.is_empty() && user.len() < 256 && !user.starts_with('-')
    }) else {
        syscall::write_all(2, b"usage: auth/login user\n");
        return 1;
    };
    let user = syscall::make_cstr(user);
    let mut password = Zeroizing::new([0; 128]);
    let authenticated = read_secret("Password: ", &mut password).is_some()
        && syscall::auth(user.as_ptr(), password.as_ptr()) == 0
        && syscall::login(user.as_ptr(), password.as_ptr()) == 0;
    drop(password);
    if !authenticated {
        syscall::write_all(2, b"login: incorrect login\n");
        return 1;
    }

    let groups = syscall::RFCENVG | syscall::RFCNAMEG | syscall::RFFDG | syscall::RFNOTEG;
    if syscall::rfork(groups) < 0 || syscall::chdir(c"/".as_ptr().cast()) < 0 {
        return crate::passwd::report_error("login");
    }
    let mut descriptors = [0; 512];
    let count = crate::list_dir("#d", &mut descriptors);
    let Ok(count) = usize::try_from(count) else {
        return crate::passwd::report_error("login");
    };
    if count >= descriptors.len() {
        syscall::write_all(2, b"login: incomplete descriptor list\n");
        return 1;
    }
    let Ok(names) = core::str::from_utf8(&descriptors[..count]) else {
        syscall::write_all(2, b"login: invalid descriptor list\n");
        return 1;
    };
    for fd in names.lines().filter_map(|name| name.parse::<i64>().ok()) {
        if fd > 2 {
            syscall::close(fd);
        }
    }
    let service = syscall::create3(c"#e/service".as_ptr().cast(), syscall::OWRITE, 0o664);
    if service < 0 {
        return crate::passwd::report_error("login");
    }
    let written = syscall::write(service, b"con\0".as_ptr(), 4);
    syscall::close(service);
    if written != 4 {
        return crate::passwd::report_error("login");
    }

    let args = [b"/bin/auth/newns\0".as_ptr(), b"/bin/rc\0".as_ptr(), b"-l\0".as_ptr(), core::ptr::null()];
    syscall::exec(args[0], args.as_ptr());
    crate::passwd::report_error("login")
}

pub(crate) fn read_secret(prompt: &str, buf: &mut [u8; 128]) -> Option<()> {
    syscall::write_all(1, prompt.as_bytes());
    let result = read_input_line(0, buf, stdin_is_console(), false);
    syscall::write_all(1, b"\n");
    result.map(|_| ())
}

pub fn stdin_is_console() -> bool {
    is_console(0)
}

pub fn is_console(fd: i64) -> bool {
    let mut stat = [0; 256];
    let stat_size = syscall::fstat(fd, &mut stat);
    stat_size >= 43
        && stat[2..4] == u16::from(b'c').to_le_bytes()
        && stat[13..21] == 1u64.to_le_bytes()
}

/// Read without echo from the local console and write the prompt to stderr.
pub fn read_console_secret(prompt: &str, buf: &mut [u8; 128]) -> Option<usize> {
    read_console_line(0, prompt, buf, false)
}

/// Read and echo a short printable response on the local console.
pub fn read_console_response(prompt: &str, buf: &mut [u8; 128]) -> Option<usize> {
    read_console_line(0, prompt, buf, true)
}

pub fn read_console_line(fd: i64, prompt: &str, buf: &mut [u8; 128], echo: bool) -> Option<usize> {
    if !is_console(fd) {
        return None;
    }
    syscall::write_all(2, prompt.as_bytes());
    let result = read_input_line(fd, buf, true, echo);
    syscall::write_all(2, b"\n");
    result
}

fn read_input_line(fd: i64, buf: &mut [u8; 128], console: bool, echo: bool) -> Option<usize> {
    let mut len = 0usize;
    let mut byte = Zeroizing::new(0u8);
    loop {
        match syscall::read(fd, &mut *byte, 1) {
            1 => {}
            0 if console => {
                syscall::yield_cpu();
                continue;
            }
            syscall::EINTR | syscall::EAGAIN => continue,
            _ => return None,
        }
        match *byte {
            b'\n' | b'\r' => return (1..buf.len()).contains(&len).then_some(len),
            0 | 3 | 4 => return None,
            0x7f | 0x08 if len != 0 => {
                len -= 1;
                if len < buf.len() {
                    buf[len] = 0;
                }
                if echo && len < buf.len() - 1 {
                    syscall::write_all(2, b"\x08 \x08");
                }
            }
            0x7f | 0x08 => {}
            value if echo && !(value.is_ascii_graphic() || value == b' ') => return None,
            value => {
                if len < buf.len() - 1 {
                    buf[len] = value;
                    if echo {
                        syscall::write_all(2, &[value]);
                    }
                }
                len = len.saturating_add(1);
            }
        }
    }
}
