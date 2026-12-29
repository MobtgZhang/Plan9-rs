use core::ffi::{c_char, c_void};
use plan9_elf_abi::error::EBADFD;

fn valid_fd(fd: i64) -> bool {
    (0..=i64::from(i32::MAX)).contains(&fd)
}

#[no_mangle]
pub extern "C" fn plan9_sys_abi_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn plan9_getpid() -> i64 {
    crate::getpid()
}

#[no_mangle]
pub extern "C" fn plan9_open(path: *const c_char, mode: u32) -> i64 {
    crate::open(path.cast(), mode)
}

#[no_mangle]
pub extern "C" fn plan9_create(path: *const c_char, mode: u32, permissions: u32) -> i64 {
    crate::create3(path.cast(), mode, permissions)
}

#[no_mangle]
pub extern "C" fn plan9_read(fd: i64, data: *mut c_void, size: usize) -> i64 {
    if !valid_fd(fd) {
        return EBADFD;
    }
    crate::read(fd, data.cast(), size)
}

#[no_mangle]
pub extern "C" fn plan9_write(fd: i64, data: *const c_void, size: usize) -> i64 {
    if !valid_fd(fd) {
        return EBADFD;
    }
    crate::write(fd, data.cast(), size)
}

#[no_mangle]
pub extern "C" fn plan9_close(fd: i64) -> i64 {
    if !valid_fd(fd) {
        return EBADFD;
    }
    crate::close(fd)
}

#[no_mangle]
pub extern "C" fn plan9_exit(status: i32) -> ! {
    crate::exit(status)
}
