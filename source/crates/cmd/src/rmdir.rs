//! `rmdir` — remove empty directories.

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    const QTDIR: u8 = 0x80;

    if argc < 2 {
        crate::outln("usage: rmdir dir...");
        return 1;
    }
    let mut status = 0;
    for i in 1..argc {
        let path = match crate::arg(argc, argv, i) {
            Some(p) => p,
            None => continue,
        };
        if path.len() >= 256 {
            crate::out_str("rmdir: path too long: ");
            crate::outln(path);
            status = 1;
            continue;
        }
        let cs = crate::syscall::make_cstr(path);
        let mut stat = [0; 1024];
        let count = crate::syscall::stat(cs.as_ptr(), stat.as_mut_ptr(), stat.len());
        if count <= 8 || stat[8] & QTDIR == 0 {
            crate::out_str("rmdir: not a directory: ");
            crate::out_str(path);
            crate::out(b"\n");
            status = 1;
            continue;
        }
        if crate::syscall::remove(cs.as_ptr()) < 0 {
            crate::out_str("rmdir: can't remove ");
            crate::out_str(path);
            crate::out(b"\n");
            status = 1;
        }
    }
    status
}
