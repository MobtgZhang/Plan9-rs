//! `su` — run a shell as another user.
//!
//! ```text
//! su [user]           switch to `user` (default: root)
//! su -c "cmd" user    not supported yet; the shell is always interactive
//! ```
//!
//! The password is read from the console with echo disabled (the line editor
//! is not used here, so characters are simply not echoed).

use crate::passwd;

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    let mut target = "root";
    for i in 1..argc {
        if let Some(a) = crate::arg(argc, argv, i) {
            if !a.starts_with('-') {
                target = a;
            }
        }
    }

    let user = match passwd::lookup_name(target) {
        Some(u) => u,
        None => {
            crate::out_str("su: no such user: ");
            crate::outln(target);
            return 1;
        }
    };

    let current = crate::syscall::getuid();
    // Root switching to another account needs no password.
    let needs_password = current != 0 && (current as u32) != user.uid;

    let mut pass = zeroize::Zeroizing::new([0u8; 128]);
    let pass_ptr = if needs_password {
        if crate::passwd_cmd::read_secret("password: ", &mut pass).is_none() {
            crate::outln("su: cancelled");
            return 1;
        }
        pass.as_ptr()
    } else {
        core::ptr::null()
    };

    let name_c = crate::syscall::make_cstr(target);
    let result = crate::syscall::login(name_c.as_ptr(), pass_ptr);
    drop(pass);
    if result < 0 {
        crate::outln("su: authentication failed");
        return 1;
    }
    if crate::syscall::rfork(crate::syscall::RFCENVG) < 0 {
        crate::outln("su: cannot create login environment");
        return 1;
    }

    // Replace this process with a fresh shell so the previous identity is
    // gone for good.
    let rc = crate::syscall::make_cstr("/rc/bin/rc");
    let login = crate::syscall::make_cstr("-l");
    let argv = [rc.as_ptr(), login.as_ptr(), core::ptr::null()];
    let _ = crate::syscall::exec(rc.as_ptr(), argv.as_ptr());
    crate::outln("su: cannot start shell");
    1
}

