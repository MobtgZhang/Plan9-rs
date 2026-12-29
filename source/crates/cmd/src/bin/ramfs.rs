#![no_std]
#![no_main]

extern crate alloc;

#[path = "ramfs/persistent.rs"]
mod persistent;

use cmd::{arg, syscall};
use core::{ptr, str, sync::atomic::{AtomicBool, AtomicI32, Ordering}};
use linked_list_allocator::LockedHeap;
use plan9_servers::p9server::{P9Connection, P9ServerConfig, P9ServerImpl, P9Transport, ServerError};
use plan9_servers::tree::{set_current_time, Tree};

const HEAP_SIZE: usize = 4 * 1024 * 1024;
const MAX_NODES: usize = 64;
const MAX_FIDS: usize = 48;
const MAX_NAME: usize = 120;
const MAX_FILE_SIZE: usize = 32 * 1024;
const ORCLOSE: u32 = 0x40;
const MAX_DEPENDENCIES: usize = 8;
const DEPENDENCY_POLL_MS: u64 = 250;
const USAGE: &str = "usage: ramfs [-p] [-u account] [-d /srv/dependency] /srv/name mountpoint backing-file | ramfs -s backing-file";

static STOP: AtomicBool = AtomicBool::new(false);
static SUPERVISED_PIPE: AtomicI32 = AtomicI32::new(-1);

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    let argv = argv as *const *const u8;
    let result = run(argc as usize, argv);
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

fn run(argc: usize, argv: *const *const u8) -> Result<(), &'static str> {
    if argc == 3 && arg(argc, argv, 1) == Some("-s") {
        let backing = persistent::Backing::open(unsafe { *argv.add(2) })?;
        return serve(&backing);
    }
    let mut paths = [ptr::null(); MAX_DEPENDENCIES];
    let mut count = 0;
    let mut account = None;
    let mut index = 1;
    if arg(argc, argv, index) == Some("-p") {
        index += 1;
    }
    while let Some(option @ ("-d" | "-u")) = arg(argc, argv, index) {
        let value = arg(argc, argv, index + 1).ok_or(USAGE)?;
        let raw = unsafe { *argv.add(index + 1) };
        match option {
            "-d" if count < paths.len() && service_path(value) => {
                paths[count] = raw;
                count += 1;
            }
            "-u" if account.is_none() && !value.is_empty() => account = Some(raw),
            _ => return Err(USAGE),
        }
        index += 2;
    }
    if argc != index + 3 || !arg(argc, argv, index).is_some_and(service_path) {
        return Err(USAGE);
    }
    let (service, target, file) = unsafe { (*argv.add(index), *argv.add(index + 1), *argv.add(index + 2)) };
    let dependencies = &paths[..count];
    let service_name = unsafe { core::ffi::CStr::from_ptr(service.cast()) };
    if dependencies.iter().any(|path| unsafe { core::ffi::CStr::from_ptr(path.cast()) } == service_name) {
        return Err("a service cannot depend on itself");
    }
    if let Some(account) = account {
        if syscall::login(account, ptr::null()) < 0 {
            return Err("cannot assume service account");
        }
    }
    let backing = persistent::Backing::open(file)?;
    supervise(service, target, backing, dependencies)
}

fn service_path(path: &str) -> bool {
    path.strip_prefix("/srv/")
        .is_some_and(|name| !matches!(name, "" | "." | "..") && !name.contains('/'))
}

fn service_generation(path: *const u8) -> Option<u64> {
    let read_generation = || {
        let mut record = [0; 384];
        let size = syscall::stat(path, record.as_mut_ptr(), record.len());
        (size >= 43 && record[2..4] == (b's' as u16).to_le_bytes())
            .then(|| u64::from_le_bytes(record[13..21].try_into().unwrap()))
    };
    let generation = read_generation()?;
    // A reserved name is listed in /srv before it has a ready transport.
    let fd = syscall::open(path, syscall::ORDWR);
    if fd < 0 {
        return None;
    }
    syscall::close(fd);
    (read_generation()? == generation).then_some(generation)
}

fn start_server(backing: &persistent::Backing) -> Result<(i64, i64), &'static str> {
    let mut transport = [-1; 2];
    if syscall::pipe(&mut transport) < 0 {
        return Err("cannot open transport pipe");
    }
    let [client, server] = transport;
    let pid = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG);
    if pid == 0 {
        syscall::notify(None);
        syscall::close(client);
        if syscall::dup2(server, 0) != 0 || syscall::dup2(server, 1) != 1 {
            syscall::exits("cannot redirect transport pipe");
        }
        if server > 1 {
            syscall::close(server);
        }
        match serve(backing) {
            Ok(()) => syscall::exit(0),
            Err(message) => syscall::exits(message),
        }
    }
    syscall::close(server);
    if pid < 0 {
        syscall::close(client);
        return Err("cannot start server process");
    }
    Ok((pid, client))
}

extern "C" fn stop_supervisor(_registers: *mut u8, message: *const u8) {
    let message = unsafe { core::ffi::CStr::from_ptr(message.cast()) };
    match message.to_bytes() {
        b"interrupt" => {
            STOP.store(true, Ordering::Relaxed);
            let fd = SUPERVISED_PIPE.load(Ordering::Relaxed);
            if fd >= 0 {
                syscall::pipe_shutdown_write(i64::from(fd));
            }
        }
        b"alarm" => {}
        _ => {
            syscall::noted(1);
            return;
        }
    }
    syscall::noted(0);
}

fn supervise(
    service: *const u8, target: *const u8, backing: persistent::Backing, dependencies: &[*const u8],
) -> Result<(), &'static str> {
    if syscall::rfork(syscall::RFNOTEG) < 0 || syscall::notify(Some(stop_supervisor)) < 0 {
        return Err("cannot install supervisor note handler");
    }
    let mut retry_ms = 250;
    let mut generations = [0; MAX_DEPENDENCIES];
    while !STOP.load(Ordering::Relaxed) {
        let dependencies_ready = dependencies.iter().zip(&mut generations).all(|(&path, generation)| {
            let Some(current) = service_generation(path) else { return false };
            *generation = current;
            true
        });
        if !dependencies_ready {
            syscall::sleep_ms(DEPENDENCY_POLL_MS);
            continue;
        }
        let same_dependencies = || dependencies.iter().zip(&generations)
            .all(|(&path, &generation)| service_generation(path) == Some(generation));
        let started = syscall::time(1);
        if let Ok((pid, client)) = start_server(&backing) {
            SUPERVISED_PIPE.store(client as i32, Ordering::Relaxed);
            let mut publication = syscall::create3(service, syscall::OWRITE | syscall::OEXCL | ORCLOSE, 0o600);
            let mut number = [0; 24];
            let text = cmd::itoa(client, &mut number).as_bytes();
            let mut source = [0u8; 28];
            source[..3].copy_from_slice(b"#d/");
            source[3..3 + text.len()].copy_from_slice(text);
            // Reserve the name first. An open can obtain the published pipe
            // only after the worker has completed 9P version and attach.
            let mounted = publication >= 0 && !STOP.load(Ordering::Relaxed)
                && syscall::mount(client, -1, target, syscall::MCREATE, ptr::null()) == 0;
            let ready = mounted && !STOP.load(Ordering::Relaxed) && same_dependencies()
                && syscall::write(publication, text.as_ptr(), text.len()) == text.len() as i64;
            if ready {
                cmd::outln(cmd::itoa(pid, &mut number));
            } else {
                syscall::pipe_shutdown_write(client);
                syscall::write_all(2, b"ramfs: service generation failed to start\n");
            }
            if ready && !dependencies.is_empty() {
                loop {
                    syscall::alarm(DEPENDENCY_POLL_MS);
                    let status = syscall::wait(pid as i32);
                    syscall::alarm(0);
                    if status != syscall::EINTR {
                        break;
                    }
                    if STOP.load(Ordering::Relaxed) || !same_dependencies() {
                        // Revoke discoverability before draining the worker.
                        syscall::close(publication);
                        publication = -1;
                        syscall::pipe_shutdown_write(client);
                        while syscall::wait(pid as i32) == syscall::EINTR {}
                        break;
                    }
                }
            } else {
                while syscall::wait(pid as i32) == syscall::EINTR {}
            }
            SUPERVISED_PIPE.store(-1, Ordering::Relaxed);
            if publication >= 0 {
                syscall::close(publication);
            }
            if mounted {
                // Use the original transport even if the name was removed or
                // reused, so cleanup cannot detach another worker's mount.
                loop {
                    match syscall::unmount(source.as_ptr(), target) {
                        0 | syscall::ENOENT => break,
                        syscall::EINTR | syscall::ENOMEM => {
                            syscall::sleep_ms(DEPENDENCY_POLL_MS);
                        }
                        _ => return Err("cannot detach service generation"),
                    }
                }
            }
            syscall::close(client);
        } else {
            syscall::write_all(2, b"ramfs: cannot start service generation\n");
        }
        if started >= 0 && syscall::time(1).saturating_sub(started) >= 10_000 {
            retry_ms = 250;
        }
        if !STOP.load(Ordering::Relaxed) {
            syscall::sleep_ms(retry_ms);
            retry_ms = (retry_ms * 2).min(8_000);
        }
    }
    Ok(())
}

fn serve(backing: &persistent::Backing) -> Result<(), &'static str> {
    // A stranded descriptor could keep an unrelated pipe or mount alive after its client exits.
    let mut descriptors = [0; 2048];
    let count = usize::try_from(cmd::list_dir("#d", &mut descriptors)).map_err(|_| "cannot list descriptors")?;
    if count >= descriptors.len() {
        return Err("incomplete descriptor list");
    }
    let names = str::from_utf8(&descriptors[..count]).map_err(|_| "invalid descriptor list")?;
    for fd in names.lines().filter_map(|name| name.parse::<i64>().ok()) {
        if fd > 2 && !backing.keeps(fd) {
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
    backing.restore(&tree)?;
    let config = P9ServerConfig {
        max_msize: 8192,
        default_user: owner.into(),
        fixed_user: true,
        max_fids: MAX_FIDS,
        max_file_size: MAX_FILE_SIZE,
        ..P9ServerConfig::default()
    };
    let connection = P9Connection::with_server(P9ServerImpl::with_tree(config, tree.clone()));
    backing.serve(connection, &tree)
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
