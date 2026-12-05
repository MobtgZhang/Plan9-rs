#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use cmd::syscall;
use linked_list_allocator::LockedHeap;
use plan9_libplumb::{plumbpack, PlumbError, Plumbmsg, MAX_MESSAGE_SIZE, PLUMB_MOUNT_POINT};

const HEAP_SIZE: usize = 128 * 1024;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe {
        ALLOCATOR
            .lock()
            .init(core::ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE);
    }
    match send(argc as usize, argv as *const *const u8) {
        Ok(()) => syscall::exit(0),
        Err(error) => {
            syscall::write_all(2, b"plumb: ");
            syscall::write_all(2, error.as_str().as_bytes());
            syscall::write_all(2, b"\n");
            syscall::exits("plumb");
        }
    }
}

fn send(argc: usize, argv: *const *const u8) -> Result<(), PlumbError> {
    let mut msg = Plumbmsg::new("plumb", "", "text");
    let mut cwd = [0; 1024];
    let len = syscall::getcwd(&mut cwd);
    if len >= 0 {
        if let Ok(cwd) = core::str::from_utf8(&cwd[..len as usize]) {
            msg.set_wdir(cwd.trim_end_matches('\0'));
        }
    }
    let mut path = PLUMB_MOUNT_POINT;
    let mut read_input = false;
    let mut index = 1;
    while let Some(option) = cmd::arg(argc, argv, index) {
        match option {
            "--" => {
                index += 1;
                break;
            }
            "-i" => read_input = true,
            "-a" | "-d" | "-t" | "-k" | "-p" | "-s" | "-w" => {
                index += 1;
                let value = cmd::arg(argc, argv, index).ok_or_else(usage)?;
                match option {
                    "-a" => {
                        let attrs = plan9_libplumb::unpack::unpack_attr(value)?;
                        let mut attr = attrs.as_deref();
                        while let Some(node) = attr {
                            msg.add_attr(&node.name, &node.value);
                            attr = node.next.as_deref();
                        }
                    }
                    "-d" => msg.dst = value.into(),
                    "-t" | "-k" => msg.mtype = value.into(),
                    "-p" => path = value,
                    "-s" => msg.src = value.into(),
                    "-w" => msg.set_wdir(value),
                    _ => unreachable!(),
                }
            }
            unknown if unknown.starts_with('-') => return Err(usage()),
            _ => break,
        }
        index += 1;
    }
    if index > argc || (index == argc) != read_input || path.len() >= 256 {
        return Err(usage());
    }
    let path = syscall::make_cstr(path);
    let fd = syscall::open(path.as_ptr(), syscall::OWRITE | syscall::OCEXEC);
    if fd < 0 {
        return Err(PlumbError::PortNotFound);
    }
    let result = if read_input {
        send_input(fd, &mut msg)
    } else {
        (index..argc).try_for_each(|arg| {
            let data = cmd::arg(argc, argv, arg).ok_or_else(usage)?;
            msg.set_data(data.as_bytes());
            send_message(fd, &msg)
        })
    };
    syscall::close(fd);
    result
}

fn send_input(fd: i64, msg: &mut Plumbmsg) -> Result<(), PlumbError> {
    let mut data = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        match syscall::read(0, chunk.as_mut_ptr(), chunk.len()) {
            0 => break,
            syscall::EINTR => continue,
            count if count > 0 => {
                let count = count as usize;
                if data.len() + count > MAX_MESSAGE_SIZE {
                    return Err(PlumbError::PackError);
                }
                data.extend_from_slice(&chunk[..count]);
            }
            _ => return Err(PlumbError::IoError),
        }
    }
    if msg.get_attr("action").is_none() {
        msg.add_attr("action", "showdata");
    }
    msg.ndata = data.len();
    msg.data = data;
    send_message(fd, msg)
}

fn send_message(fd: i64, msg: &Plumbmsg) -> Result<(), PlumbError> {
    let bytes = plumbpack(msg)?;
    if bytes.len() > MAX_MESSAGE_SIZE {
        return Err(PlumbError::PackError);
    }
    if syscall::write(fd, bytes.as_ptr(), bytes.len()) != bytes.len() as i64 {
        return Err(PlumbError::IoError);
    }
    Ok(())
}

fn usage() -> PlumbError {
    PlumbError::InvalidMessage("usage: plumb [-a attrs] [-d dst] [-p file] [-s src] [-t type] [-w dir] [-i | data ...]".into())
}
