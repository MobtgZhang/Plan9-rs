//! `mv` — move an entry in place, with a file copy fallback.

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    if argc < 3 {
        crate::outln("usage: mv source destination");
        return 1;
    }
    let src = crate::arg(argc, argv, 1).unwrap_or("");
    let dst = crate::arg(argc, argv, 2).unwrap_or("");
    if src.len() < 256 && dst.len() < 256 {
        let source = crate::syscall::make_cstr(src);
        let destination = crate::syscall::make_cstr(dst);
        match crate::syscall::rename(source.as_ptr(), destination.as_ptr()) {
            0 => return 0,
            crate::syscall::ENOTSUP if src == dst => {
                let mut record = [0; 1024];
                if crate::syscall::stat(source.as_ptr(), record.as_mut_ptr(), record.len()) > 0 {
                    return 0;
                }
            }
            crate::syscall::ENOTSUP if crate::copy_path(src, dst) => {
                if crate::syscall::remove(source.as_ptr()) < 0 {
                    crate::out_str("mv: can't remove ");
                    crate::out_str(src);
                    crate::out(b"\n");
                    return 1;
                }
                return 0;
            }
            _ => {}
        }
    }
    crate::out_str("mv: can't move ");
    crate::out_str(src);
    crate::out(b"\n");
    1
}
