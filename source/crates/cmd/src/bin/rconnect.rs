#![no_std]
#![no_main]

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use cmd::{arg, syscall};
use core::ptr;
use linked_list_allocator::LockedHeap;

const USAGE: &str = "usage: rconnect [-u user] [-k keypattern] [-p] [-t seconds] host remotescript localcommand [args...]";
const SCRIPT_LIMIT: usize = 24 * 1024;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; 128 * 1024] = [0; 128 * 1024];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe {
        ALLOCATOR.lock().init(ptr::addr_of_mut!(HEAP).cast(), 128 * 1024);
    }
    let error = run(argc as usize, argv as *const *const u8);
    syscall::write_all(2, format!("rconnect: {error}\n").as_bytes());
    syscall::exits(error)
}

fn run(argc: usize, argv: *const *const u8) -> &'static str {
    if arg(argc, argv, 1) == Some("--send-script") {
        return match arg(argc, argv, 2) {
            Some(path) if argc >= 4 => send_script(path, argc, argv),
            _ => USAGE,
        };
    }

    let mut position = 1;
    let mut keys = String::new();
    let mut persistent = false;
    let mut timeout = "86400";
    while let Some(option) = arg(argc, argv, position).filter(|value| value.starts_with('-')) {
        position += 1;
        match option {
            "--" => break,
            "-p" => persistent = true,
            "-u" | "-k" | "-t" => {
                let Some(value) = arg(argc, argv, position) else { return USAGE };
                position += 1;
                match option {
                    "-t" if value.parse::<u32>().is_ok_and(|seconds| seconds != 0) => timeout = value,
                    "-t" => return USAGE,
                    "-u" => {
                        keys.push_str(" user='");
                        keys.push_str(&value.replace('\'', "''"));
                        keys.push('\'');
                    }
                    _ => {
                        keys.push(' ');
                        keys.push_str(value);
                    }
                }
            }
            _ => return USAGE,
        }
    }
    let Some(host) = arg(argc, argv, position).filter(|host| !host.is_empty()) else {
        return USAGE;
    };
    if argc - position < 3 {
        return USAGE;
    }
    let address = match host.matches('!').count() {
        0 => format!("net!{host}!17019\0"),
        1 => format!("{host}!17019\0"),
        _ => format!("{host}\0"),
    };
    keys.push('\0');
    let timeout = syscall::make_cstr(timeout);
    let mut command = vec![
        b"/bin/tlsclient\0".as_ptr(),
        b"-a\0".as_ptr(),
        b"-k\0".as_ptr(),
        keys.as_ptr(),
    ];
    if persistent {
        command.extend([b"-p\0".as_ptr(), timeout.as_ptr()]);
    }
    command.extend([
        address.as_ptr(),
        b"/bin/rconnect\0".as_ptr(),
        b"--send-script\0".as_ptr(),
    ]);
    command.extend((position + 1..argc).map(|index| unsafe { argv.add(index).read() }));
    command.push(ptr::null());
    syscall::exec(command[0], command.as_ptr());
    "cannot execute tlsclient"
}

fn send_script(path: &str, argc: usize, argv: *const *const u8) -> &'static str {
    let name = syscall::make_cstr(path);
    if path.len() >= name.len() {
        return "script path too long";
    }
    let fd = syscall::open(name.as_ptr(), syscall::OREAD | syscall::OCEXEC);
    if fd < 0 {
        return "cannot open remote script";
    }
    let mut script = Vec::new();
    let mut buffer = [0; 1024];
    let result = loop {
        match syscall::read(fd, buffer.as_mut_ptr(), buffer.len()) {
            syscall::EINTR => continue,
            0 if script.is_empty() => break Err("remote script is empty"),
            0 => break Ok(()),
            count if count < 0 => break Err("cannot read remote script"),
            count if script.len() + count as usize > SCRIPT_LIMIT => break Err("remote script too large"),
            count => script.extend_from_slice(&buffer[..count as usize]),
        }
    };
    syscall::close(fd);
    if let Err(error) = result {
        return error;
    }
    if !write_all(1, format!("{}\n", script.len()).as_bytes()) || !write_all(1, &script) {
        return "cannot send remote script";
    }
    let mut command = vec![b"/bin/rc\0".as_ptr(), b"-c\0".as_ptr(), b"exec $*\0".as_ptr()];
    command.extend((3..argc).map(|index| unsafe { argv.add(index).read() }));
    command.push(ptr::null());
    syscall::exec(command[0], command.as_ptr());
    "cannot execute local command"
}

fn write_all(fd: i64, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match syscall::write(fd, bytes.as_ptr(), bytes.len()) {
            syscall::EINTR => continue,
            count if count > 0 => bytes = &bytes[count as usize..],
            _ => return false,
        }
    }
    true
}
