#![no_std]
#![no_main]

use cmd::{arg, syscall};
use core::{ptr, str};
use linked_list_allocator::LockedHeap;
use plan9_servers::p9server::{run_connection, P9Connection, P9ServerConfig, P9ServerImpl, P9Transport, ServerError};
use plan9_servers::tree::{set_current_time, Tree};

const HEAP_SIZE: usize = 4 * 1024 * 1024;
const MAX_NODES: usize = 64;
const MAX_FIDS: usize = 48;
const MAX_NAME: usize = 120;
const MAX_FILE_SIZE: usize = 32 * 1024;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    let argv = argv as *const *const u8;
    let result = match (argc, arg(argc as usize, argv, 1)) {
        (2, Some("-s")) => serve(),
        (2, Some(path)) if !path.is_empty() && !path.starts_with('-') => {
            mount(unsafe { *argv.add(1) })
        }
        _ => Err("usage: ramfs mountpoint | ramfs -s"),
    };
    match result {
        Ok(()) => syscall::exit(0),
        Err(message) => {
            syscall::write_all(2, b"ramfs: ");
            syscall::write_all(2, message.as_bytes());
            syscall::write_all(2, b"\n");
            syscall::exits(message);
        }
    }
}

fn mount(target: *const u8) -> Result<(), &'static str> {
    let mut transport = [-1; 2];
    if syscall::pipe(&mut transport) < 0 {
        return Err("cannot open transport pipe");
    }
    let [client, server] = transport;
    let pid = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOWAIT);
    if pid == 0 {
        syscall::close(client);
        if syscall::dup2(server, 0) != 0 || syscall::dup2(server, 1) != 1 {
            return Err("cannot redirect transport pipe");
        }
        return serve();
    }
    syscall::close(server);
    let result = if pid < 0 {
        Err("cannot start server process")
    } else if syscall::mount(client, -1, target, syscall::MCREATE, ptr::null()) < 0 {
        Err("cannot mount file server")
    } else {
        Ok(())
    };
    syscall::close(client);
    result
}

fn serve() -> Result<(), &'static str> {
    // A stranded descriptor could keep an unrelated pipe or mount alive after its client exits.
    let mut descriptors = [0; 2048];
    let count = usize::try_from(cmd::list_dir("#d", &mut descriptors)).map_err(|_| "cannot list descriptors")?;
    if count >= descriptors.len() {
        return Err("incomplete descriptor list");
    }
    let names = str::from_utf8(&descriptors[..count]).map_err(|_| "invalid descriptor list")?;
    for fd in names.lines().filter_map(|name| name.parse::<i64>().ok()) {
        if fd > 2 {
            syscall::close(fd);
        }
    }
    // Drop inherited mounts even when started by an explicit stdio supervisor.
    if syscall::rfork(syscall::RFCNAMEG | syscall::RFNOMNT | syscall::RFNOTEG) < 0
        || syscall::chdir(c"/".as_ptr().cast()) < 0
    {
        return Err("cannot isolate server namespace");
    }
    let mut username = [0; 64];
    let len = usize::try_from(syscall::getuser(&mut username)).map_err(|_| "cannot read server identity")?;
    let owner = username.get(..len).and_then(|bytes| str::from_utf8(bytes).ok())
        .filter(|name| !name.is_empty()).ok_or("invalid server identity")?;

    unsafe { ALLOCATOR.lock().init(ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE) };
    set_current_time(syscall::time(0).clamp(0, i64::from(u32::MAX)) as u32);
    let tree = Tree::bounded(owner, owner, 0o700, MAX_NODES, MAX_NAME);
    let config = P9ServerConfig {
        max_msize: 8192,
        default_user: owner.into(),
        fixed_user: true,
        max_fids: MAX_FIDS,
        max_file_size: MAX_FILE_SIZE,
        ..P9ServerConfig::default()
    };
    let connection = P9Connection::with_server(P9ServerImpl::with_tree(config, tree));
    run_connection(&mut Stdio, connection).map_err(|_| "9P transport failed")
}

struct Stdio;

impl P9Transport for Stdio {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ServerError> {
        loop {
            match syscall::read(0, buf.as_mut_ptr(), buf.len()) {
                syscall::EINTR => continue,
                count => {
                    set_current_time(syscall::time(0).clamp(0, i64::from(u32::MAX)) as u32);
                    return usize::try_from(count).map_err(|_| ServerError::IoError);
                }
            }
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, ServerError> {
        loop {
            match syscall::write(1, buf.as_ptr(), buf.len()) {
                syscall::EINTR => continue,
                count => return usize::try_from(count).map_err(|_| ServerError::IoError),
            }
        }
    }
}
