//! `ln -s` creates a symbolic link. The legacy copy mode is available without `-s`.

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    if crate::arg(argc, argv, 1) == Some("-s") {
        if argc != 4 {
            crate::outln("usage: ln -s target link");
            return 1;
        }
        let (target, link) = unsafe { (*argv.add(2), *argv.add(3)) };
        return if crate::syscall::symlink(target, link) == 0 {
            0
        } else {
            crate::passwd::report_error("ln")
        };
    }
    let mut targets: [&str; 2] = [""; 2];
    let mut n = 0usize;
    for i in 1..argc {
        match crate::arg(argc, argv, i) {
            Some(a) => {
                if n < 2 {
                    targets[n] = a;
                    n += 1;
                }
            }
            None => {}
        }
    }
    if n < 2 {
        crate::outln("usage: ln [-s] source destination");
        return 1;
    }
    if crate::copy_path(targets[0], targets[1]) {
        0
    } else {
        crate::outln("ln: cannot link");
        1
    }
}
