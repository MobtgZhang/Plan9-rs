#![no_std]
#![no_main]
#![cfg_attr(
    any(target_arch = "mips64", target_arch = "sparc64"),
    feature(asm_experimental_arch)
)]

use core::ffi::CStr;
use core::sync::atomic::{AtomicBool, Ordering};
use plan9_libsys as sys;

include!("../../../crates/elf-start.rs");

unsafe extern "C" {
    fn plan9_c_probe() -> core::ffi::c_int;
}

const FILE: &CStr = c"/tmp/libsys-source/probe";
const BOUND_FILE: &CStr = c"/tmp/libsys-target/probe";
static ALARM_DELIVERED: AtomicBool = AtomicBool::new(false);

fn check(condition: bool, message: &str) {
    if !condition {
        sys::write_all(2, message.as_bytes());
        sys::write_all(2, b"\n");
        sys::exit(1);
    }
}

extern "C" fn on_note(_registers: *mut u8, message: *const u8) {
    let message = unsafe { CStr::from_ptr(message.cast()) };
    check(message == c"alarm", "unexpected note");
    ALARM_DELIVERED.store(true, Ordering::Relaxed);
    sys::noted(0);
    sys::exit(1);
}

#[unsafe(no_mangle)]
pub extern "C" fn cmd_main(_argc: u64, _argv: u64) -> i32 {
    // SAFETY: The linked C probe takes no arguments and owns its buffers.
    check(unsafe { plan9_c_probe() } == 0, "C system library ABI");
    check(sys::remove(c"/tmp/libsys-source/c-probe".as_ptr().cast()) == 0, "remove C probe file");
    let missing = c"/tmp/libsys-source/missing";
    check(
        sys::open(missing.as_ptr().cast(), sys::OREAD) == sys::ENOENT,
        "open missing file",
    );
    let mut error = [0; 128];
    check(
        sys::errstr(&mut error) == 0 && error[0] != 0,
        "read error string",
    );

    let fd = sys::create3(FILE.as_ptr().cast(), sys::OWRITE, 0o600);
    check(fd >= 0, "create file");
    let data = b"libsys";
    check(
        sys::write(fd, data.as_ptr(), data.len()) == data.len() as i64,
        "write file",
    );
    check(sys::close(fd) == 0, "close file after write");

    let parent = sys::getpid();
    check(parent > 0, "get parent pid");
    let child = sys::rfork(sys::RFPROC | sys::RFNAMEG | sys::RFFDG);
    check(child >= 0, "fork private namespace and descriptors");
    if child == 0 {
        check(sys::getpid() != parent, "get child pid");
        check(
            sys::bind(
                c"/tmp/libsys-source".as_ptr().cast(),
                c"/tmp/libsys-target".as_ptr().cast(),
                0,
            ) == 0,
            "bind child namespace",
        );
        let fd = sys::open(BOUND_FILE.as_ptr().cast(), sys::OREAD);
        check(fd >= 0, "open file through child bind");
        let mut read_back = [0; 6];
        check(
            sys::read(fd, read_back.as_mut_ptr(), read_back.len()) == read_back.len() as i64
                && &read_back == data,
            "read file through child bind",
        );
        check(sys::close(fd) == 0, "close file after read");

        check(sys::notify(Some(on_note)) == 0, "register note handler");
        sys::alarm(20);
        let _ = sys::sleep_ms(500);
        check(
            ALARM_DELIVERED.load(Ordering::Relaxed),
            "deliver alarm and resume",
        );
        check(sys::notify(None) == 0, "unregister note handler");
        sys::exit(0);
    }
    check(sys::wait(child as i32) == 0, "wait for child");
    check(
        sys::open(BOUND_FILE.as_ptr().cast(), sys::OREAD) == sys::ENOENT,
        "preserve parent namespace",
    );
    check(sys::remove(FILE.as_ptr().cast()) == 0, "remove file");
    sys::write_all(1, b"libsys-elf-smoke-ok\n");
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    sys::exit(1)
}
