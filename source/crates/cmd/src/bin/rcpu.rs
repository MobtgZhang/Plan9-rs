#![no_std]
#![no_main]

extern crate alloc;

use alloc::{format, string::String, vec};
use cmd::{arg, syscall};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};
use linked_list_allocator::LockedHeap;

const USAGE: &str = "usage: rcpu [-u user] [-k keypattern] [-P patternfile] [-p] [-t seconds] [-h host] [-c command [args...]]";
const SCRIPT: &str = "/env/rscript";
const STATUS: &[u8] = b"/env/rstatus\0";
const DISCONNECTED: &str = "remote session closed before reporting status";
const SERVER: &str = "\
{
rfork n
mount -nc /fd/0 /mnt/term || exit 'cannot mount terminal namespace'
bind /mnt/term/dev/cons /dev/cons >/dev/null >[2]/dev/null
< /mnt/term/fd/10 > /mnt/term/fd/11 >[2] /mnt/term/fd/12 {
    cd $dir || echo 'cannot change directory:' $dir >[1=2]
    service=cpu
    switch($#cmd){
    case 0
        exec /bin/rc -li
    case 1
        exec /bin/rc -lc $cmd
    case *
        exec /bin/rc -lc '$*' $cmd
    }
} &
mainproc=$apid
if(test -d /mnt/term/mnt/cpunote){
    {cat; echo -n hangup} </mnt/term/mnt/cpunote/data >/proc/$mainproc/notepg &
    noteproc=$apid
}
wait $mainproc
echo -n $status >/mnt/term/env/rstatus >[2]/dev/null
if(! ~ $#noteproc 0)
    echo -n hangup >/proc/$noteproc/notepg >[2]/dev/null
} >/dev/null >[2]/dev/console
";

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; 128 * 1024] = [0; 128 * 1024];
static NOTE_FD: AtomicI32 = AtomicI32::new(-1);

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe {
        ALLOCATOR
            .lock()
            .init(ptr::addr_of_mut!(HEAP).cast(), 128 * 1024)
    };
    let argv = argv as *const *const u8;
    let argc = argc as usize;
    if matches!(argc, 2 | 3) && arg(argc, argv, 1) == Some("--client") {
        match client(arg(argc, argv, 2)) {
            Ok(status) if status.is_empty() => syscall::exit(0),
            Ok(status) => syscall::exits(&status),
            Err(error) => syscall::exits(error),
        }
    }
    if let Err(error) = connect(argc, argv) {
        syscall::write_all(2, format!("rcpu: {error}\n").as_bytes());
        syscall::exits(error);
    }
    syscall::exit(0)
}

fn connect(argc: usize, argv: *const *const u8) -> Result<(), &'static str> {
    let mut host = None;
    let mut pattern = None;
    let mut position = 1;
    let mut command = vec![b"/bin/rconnect\0".as_ptr()];
    while let Some(option) = arg(argc, argv, position) {
        position += 1;
        match option {
            "-c" => break,
            "-h" => {
                host = Some(arg(argc, argv, position).ok_or(USAGE)?);
                position += 1;
            }
            "-u" | "-k" | "-t" => {
                arg(argc, argv, position).ok_or(USAGE)?;
                command.extend(
                    (position - 1..=position).map(|index| unsafe { argv.add(index).read() }),
                );
                position += 1;
            }
            "-p" => command.push(b"-p\0".as_ptr()),
            "-P" => {
                pattern = Some(unsafe { argv.add(position).read() });
                arg(argc, argv, position).ok_or(USAGE)?;
                position += 1;
            }
            _ => return Err(USAGE),
        }
    }
    let configured = read_path(b"/env/cpu\0").ok();
    let host = host
        .or(configured.as_deref())
        .filter(|host| !host.is_empty())
        .ok_or(USAGE)?;
    if host.len() >= 256 {
        return Err(USAGE);
    }
    let mut cwd = [0; 256];
    let count = syscall::getcwd(&mut cwd);
    let cwd = usize::try_from(count)
        .ok()
        .and_then(|count| cwd.get(..count))
        .and_then(|path| core::str::from_utf8(path).ok())
        .ok_or("cannot read working directory")?;
    let mut script = String::new();
    writeln!(script, "dir={}", quote(cwd)).unwrap();
    script.push_str("cmd=(");
    for index in position..argc {
        write!(script, "{} ", quote(arg(argc, argv, index).ok_or(USAGE)?)).unwrap();
    }
    script.push_str(")\n");
    script.push_str(SERVER);
    if syscall::rfork(syscall::RFENVG | syscall::RFFDG) < 0 {
        return Err("cannot isolate session environment");
    }
    save_path(&syscall::make_cstr(SCRIPT), script.as_bytes())?;
    save_path(STATUS, DISCONNECTED.as_bytes())?;
    for fd in 0..=2 {
        if syscall::dup2(fd, 10 + fd) < 0 {
            return Err("cannot duplicate terminal descriptors");
        }
    }
    let host = syscall::make_cstr(host);
    let script = syscall::make_cstr(SCRIPT);
    command.extend([
        host.as_ptr(),
        script.as_ptr(),
        b"/bin/rcpu\0".as_ptr(),
        b"--client\0".as_ptr(),
    ]);
    command.extend(pattern);
    command.push(ptr::null());
    syscall::exec(command[0], command.as_ptr());
    Err("cannot execute rconnect")
}

fn client(pattern: Option<&str>) -> Result<String, &'static str> {
    let pattern_path = match pattern {
        Some(path) if path.len() < 256 => Some(syscall::make_cstr(path)),
        Some(_) => return Err("export patterns path is too long"),
        None => None,
    };
    if syscall::rfork(syscall::RFNAMEG) < 0
        || syscall::bind(b"#|\0".as_ptr(), b"/mnt/cpunote\0".as_ptr(), 0) < 0
    {
        return Err("cannot bind CPU note pipe");
    }
    let note = syscall::open(
        b"/mnt/cpunote/data1\0".as_ptr(),
        syscall::OWRITE | syscall::OCEXEC,
    );
    if note < 0 {
        return Err("cannot open CPU note pipe");
    }
    let worker = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG);
    match worker {
        0 => {
            let mut command = vec![
                b"/bin/exportfs\0".as_ptr(),
                b"-r\0".as_ptr(),
                b"/\0".as_ptr(),
            ];
            if let Some(path) = pattern_path.as_ref() {
                command.extend([b"-P\0".as_ptr(), path.as_ptr()]);
            }
            command.push(ptr::null());
            syscall::exec(command[0], command.as_ptr());
            syscall::exits("cannot execute exportfs");
        }
        worker if worker < 0 => return Err("cannot fork exportfs"),
        _ => {}
    }
    syscall::close(0);
    syscall::close(1);
    NOTE_FD.store(note as i32, Ordering::Relaxed);
    syscall::notify(Some(forward_note));
    let mut status = [0; 256];
    loop {
        match syscall::wait_status(worker as i32, &mut status) {
            syscall::EINTR => continue,
            count if count > 0 => {
                return Ok(String::from_utf8_lossy(&status[..count as usize]).into_owned())
            }
            0 => break,
            _ => return Err("cannot wait for exportfs"),
        }
    }
    syscall::close(note);
    read_path(STATUS)
}

extern "C" fn forward_note(_registers: *mut u8, message: *const u8) {
    for note in [b"interrupt\0".as_slice(), b"hangup\0", b"kill\0"] {
        if note
            .iter()
            .enumerate()
            .all(|(index, byte)| unsafe { message.add(index).read() } == *byte)
        {
            let fd = i64::from(NOTE_FD.load(Ordering::Relaxed));
            syscall::write(fd, note.as_ptr(), note.len() - 1);
            syscall::noted(0);
            return;
        }
    }
    syscall::noted(1);
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn read_path(path: &[u8]) -> Result<String, &'static str> {
    let fd = syscall::open(path.as_ptr(), syscall::OREAD);
    if fd < 0 {
        return Err("cannot open session environment variable");
    }
    let mut data = [0; 256];
    let count = syscall::read(fd, data.as_mut_ptr(), data.len());
    syscall::close(fd);
    let value = usize::try_from(count)
        .ok()
        .and_then(|count| data.get(..count))
        .and_then(|data| core::str::from_utf8(data.split(|byte| *byte == 0).next().unwrap()).ok())
        .ok_or("cannot read session environment variable")?;
    Ok(value.into())
}

fn save_path(path: &[u8], bytes: &[u8]) -> Result<(), &'static str> {
    let fd = syscall::create3(path.as_ptr(), syscall::OWRITE | 0x10, 0o600);
    if fd < 0 {
        return Err("cannot create session environment variable");
    }
    let count = syscall::write(fd, bytes.as_ptr(), bytes.len());
    syscall::close(fd);
    if count == bytes.len() as i64 {
        Ok(())
    } else {
        Err("cannot write session environment variable")
    }
}
