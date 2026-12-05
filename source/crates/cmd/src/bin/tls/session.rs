extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use cmd::namespace::{self, AuthRole};
use cmd::{arg, network, syscall};
use linked_list_allocator::LockedHeap;
use plan9_security::tls::{
    psk_handshake, PskReader, PskWriter, Role, TlsError, TlsRead, TlsResult, TlsWrite,
};
use zeroize::Zeroizing;

const HEAP_SIZE: usize = 384 * 1024;
const SCRIPT_LIMIT: usize = 24 * 1024;
const IO_CHUNK: usize = 4096;
const PERSIST_REQUEST: &[u8] = b"0\nplan9rs-aan ";
const PERSIST_RESPONSE: &[u8] = b"plan9rs-aan ";

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

pub fn main(role: Role, argc: usize, argv: *const *const u8) -> ! {
    unsafe {
        ALLOCATOR
            .lock()
            .init(core::ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE)
    };
    match run(role, argc, argv) {
        Ok(status) if status.is_empty() => syscall::exit(0),
        Ok(status) => syscall::exits(&status),
        Err(error) => {
            let name = match role {
                Role::Client => "tlsclient",
                Role::Server => "tlssrv",
            };
            syscall::write_all(2, format!("{name}: {error}\n").as_bytes());
            syscall::exits(error);
        }
    }
}

struct File(i64);

impl File {
    fn new(fd: i64) -> Result<Self, &'static str> {
        if fd < 0 {
            Err("cannot open descriptor")
        } else {
            Ok(Self(fd))
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        syscall::close(self.0);
    }
}

struct Stream(i64);

impl TlsRead for Stream {
    fn read_exact(&mut self, mut bytes: &mut [u8]) -> TlsResult<()> {
        while !bytes.is_empty() {
            match syscall::read(self.0, bytes.as_mut_ptr(), bytes.len()) {
                syscall::EINTR => continue,
                count if count > 0 => bytes = &mut bytes[count as usize..],
                _ => return Err(TlsError::ConnectionClosed),
            }
        }
        Ok(())
    }
}

impl TlsWrite for Stream {
    fn write_all(&mut self, mut bytes: &[u8]) -> TlsResult<()> {
        while !bytes.is_empty() {
            match syscall::write(self.0, bytes.as_ptr(), bytes.len()) {
                syscall::EINTR => continue,
                count if count > 0 => bytes = &bytes[count as usize..],
                _ => return Err(TlsError::ConnectionClosed),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Command {
    Script,
    Exec,
    Copy,
}

fn run(role: Role, argc: usize, argv: *const *const u8) -> Result<String, &'static str> {
    let usage = match role {
        Role::Client => "usage: tlsclient -a [-k attrs] [-o | -p seconds] address [command [args...]]",
        Role::Server => "usage: tlssrv -a [-k attrs] [-l address] [-r | command [args...]]",
    };
    let mut auth = false;
    let mut dial_file = false;
    let mut script = false;
    let mut listener = None;
    let mut persistent = None;
    let mut keys = "";
    let mut position = 1;
    while let Some(option) = arg(argc, argv, position).filter(|value| value.starts_with('-')) {
        position += 1;
        match option {
            "-a" => auth = true,
            "-o" if role == Role::Client => dial_file = true,
            "-p" if role == Role::Client => {
                let timeout = arg(argc, argv, position).ok_or(usage)?;
                persistent = Some(parse_timeout(timeout.as_bytes()).ok_or(usage)?);
                position += 1;
            }
            "-r" if role == Role::Server => script = true,
            "-l" if role == Role::Server => {
                listener = Some(arg(argc, argv, position).ok_or(usage)?);
                position += 1;
            }
            "-k" => {
                keys = arg(argc, argv, position).ok_or(usage)?;
                position += 1;
            }
            "--" => break,
            _ => return Err(usage),
        }
    }
    if !auth || dial_file && persistent.is_some() {
        return Err(usage);
    }

    let rpc = File::new(syscall::open(
        namespace::FACTOTUM_RPC.as_ptr(),
        syscall::ORDWR | syscall::OCEXEC,
    ))
    .map_err(|_| "cannot open factotum RPC")?;
    let random = File::new(syscall::open(
        b"/dev/random\0".as_ptr(),
        syscall::OREAD | syscall::OCEXEC,
    ))
    .map_err(|_| "cannot open /dev/random")?;
    let mut nonce = [0; 32];
    Stream(random.0)
        .read_exact(&mut nonce)
        .map_err(|_| "secure random source unavailable")?;
    drop(random);

    let mut destination = None;
    let connection = match role {
        Role::Server if listener.is_some() => {
            File::new(network::open_tcp(listener.ok_or(usage)?, true)?)?
        }
        Role::Server => File::new(syscall::dup(0))?,
        Role::Client => {
            let address = arg(argc, argv, position).ok_or(usage)?;
            destination = Some(address);
            position += 1;
            if dial_file {
                let path = syscall::make_cstr(address);
                if address.len() >= path.len() {
                    return Err(usage);
                }
                File::new(syscall::open(
                    path.as_ptr(),
                    syscall::ORDWR | syscall::OCEXEC,
                ))?
            } else {
                File::new(network::open_tcp(address, false)?)?
            }
        }
    };
    let command = match (role, script, position < argc) {
        (Role::Server, true, false) => Command::Script,
        (_, false, true) => Command::Exec,
        (Role::Client, false, false) => Command::Copy,
        _ => return Err(usage),
    };

    let mut response = Zeroizing::new([0; namespace::RPC_MAX]);
    let auth_role = match role {
        Role::Client => AuthRole::Client,
        Role::Server => AuthRole::Server,
    };
    syscall::alarm(30_000);
    let auth = namespace::proxy_auth(connection.0, rpc.0, keys, auth_role, &mut response)
        .ok_or("p9any authentication failed")?;
    drop(rpc);
    let (mut reader, mut writer) = psk_handshake(
        &mut Stream(connection.0),
        role,
        b"p9secret",
        auth.secret,
        nonce,
    )
    .map_err(|error| {
        syscall::write_all(2, format!("TLS handshake: {error}\n").as_bytes());
        "TLS handshake failed"
    })?;
    syscall::alarm(0);
    if role == Role::Server {
        let name = core::str::from_utf8(auth.client)
            .ok()
            .filter(|name| !name.is_empty() && name.len() < 32 && !name.contains('\0'))
            .ok_or("invalid authenticated identity")?;
        isolate_server(connection.0)?;
        let target = b"/mnt/factotum\0";
        while syscall::unmount(core::ptr::null(), target.as_ptr()) >= 0 {}
        let name = syscall::make_cstr(name);
        syscall::chdir(b"/\0".as_ptr());
        if syscall::login(name.as_ptr(), core::ptr::null()) < 0 {
            return Err("cannot assume authenticated identity");
        }
        if syscall::getuid() == 0 {
            return Err("remote root access is disabled");
        }
    }
    drop(response);

    let mut prefetched = None;
    let persistent_transport = match role {
        Role::Client => persistent.map(|timeout| {
            let destination = destination.ok_or(usage)?;
            let (host, _) = destination.rsplit_once('!').ok_or(usage)?;
            let mut stream = Stream(connection.0);
            let mut request = PERSIST_REQUEST.to_vec();
            request.extend_from_slice(format!("{timeout}\n").as_bytes());
            syscall::alarm(30_000);
            let response = writer.send(&mut stream, &request)
                .and_then(|()| reader.receive(&mut stream));
            syscall::alarm(0);
            let response = response.map_err(|_| "cannot negotiate persistent TLS")?
                .ok_or("server closed before persistent TLS negotiation")?;
            let port = response.strip_prefix(PERSIST_RESPONSE)
                .and_then(|bytes| core::str::from_utf8(bytes).ok())
                .and_then(|text| text.strip_suffix('\n')?.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or("invalid persistent TLS listener")?;
            Aan::start(connection.0, &format!("{host}!{port}"), timeout, None)
        }).transpose()?,
        Role::Server if script => {
            syscall::alarm(30_000);
            let first = reader.receive(&mut Stream(connection.0));
            syscall::alarm(0);
            let first = first.map_err(|_| "cannot read session script")?
                .ok_or("missing session script")?;
            if let Some(request) = first.strip_prefix(PERSIST_REQUEST) {
                let seconds = request.strip_suffix(b"\n").and_then(parse_timeout)
                    .ok_or("invalid persistent TLS timeout")?;
                let (listener, path, port) = announce()?;
                let transport = Aan::start(connection.0, &path, seconds, Some(listener.0))?;
                let mut response = PERSIST_RESPONSE.to_vec();
                response.extend_from_slice(format!("{port}\n").as_bytes());
                writer.send(&mut Stream(connection.0), &response)
                    .map_err(|_| "cannot publish persistent TLS listener")?;
                Some(transport)
            } else {
                prefetched = Some(first);
                None
            }
        }
        Role::Server => None,
    };
    let connection = match persistent_transport.as_ref() {
        Some(transport) => {
            drop(connection);
            &transport.stream
        }
        None => &connection,
    };
    let status = if matches!(command, Command::Copy) {
        transfer_stdio(connection, reader, writer)
    } else {
        let arguments = unsafe { argv.add(position) };
        transfer_command(connection, reader, writer, command, arguments, role, prefetched)
    }?;
    if let Some(transport) = persistent_transport {
        transport.drain()?;
    }
    Ok(status)
}

fn parse_timeout(bytes: &[u8]) -> Option<u32> {
    core::str::from_utf8(bytes).ok()?.parse().ok().filter(|seconds| *seconds != 0)
}

fn announce() -> Result<(File, String, u16), &'static str> {
    let listener = File::new(syscall::open(b"/net/tcp/clone\0".as_ptr(), syscall::ORDWR))?;
    let mut bytes = [0; 64];
    let id = read_text(listener.0, &mut bytes)?.parse::<u32>()
        .map_err(|_| "invalid persistent TCP conversation")?;
    Stream(listener.0).write_all(b"announce *!0").map_err(|_| "cannot announce persistent TLS")?;
    let path = format!("/net/tcp/{id}");
    let name = format!("{path}/local\0");
    let local = File::new(syscall::open(name.as_ptr(), syscall::OREAD | syscall::OCEXEC))?;
    let (_, port) = read_text(local.0, &mut bytes)?.rsplit_once('!').ok_or("invalid TCP address")?;
    let port = port.parse::<u16>().ok().filter(|port| *port != 0).ok_or("invalid TCP port")?;
    Ok((listener, path, port))
}

fn read_text<'a>(fd: i64, bytes: &'a mut [u8]) -> Result<&'a str, &'static str> {
    let count = usize::try_from(syscall::read(fd, bytes.as_mut_ptr(), bytes.len()))
        .map_err(|_| "cannot read TCP control file")?;
    core::str::from_utf8(&bytes[..count]).map(str::trim).map_err(|_| "invalid TCP control file")
}

struct Aan {
    stream: File,
    pid: Option<i64>,
}

impl Aan {
    fn start(old_socket: i64, address: &str, timeout: u32, listener: Option<i64>) -> Result<Self, &'static str> {
        let mut ends = [-1; 2];
        if syscall::pipe(&mut ends) < 0 {
            return Err("cannot create persistent TLS pipe");
        }
        let [stream, worker] = ends.map(File);
        let pid = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG);
        if pid < 0 {
            return Err("cannot fork aan");
        }
        if pid == 0 {
            drop(stream);
            if old_socket > 1 {
                syscall::close(old_socket);
            }
            if syscall::dup2(worker.0, 0) < 0 || syscall::dup2(worker.0, 1) < 0 {
                syscall::exits("cannot redirect aan");
            }
            drop(worker);
            let address = format!("{address}\0");
            let timeout = format!("{timeout}\0");
            let mut argv = Vec::from([b"/bin/aan\0".as_ptr()]);
            if listener.is_none() {
                argv.push(b"-c\0".as_ptr());
            }
            argv.extend([b"-r\0".as_ptr(), b"-m\0".as_ptr(), timeout.as_ptr(), address.as_ptr(), core::ptr::null()]);
            syscall::exec(argv[0], argv.as_ptr());
            syscall::exits("cannot execute aan");
        }
        Ok(Self { stream, pid: Some(pid) })
    }

    fn drain(mut self) -> Result<(), &'static str> {
        if syscall::pipe_shutdown_write(self.stream.0) < 0 {
            return Err("cannot close persistent TLS input");
        }
        let mut buffer = [0; IO_CHUNK];
        loop {
            match syscall::read(self.stream.0, buffer.as_mut_ptr(), buffer.len()) {
                syscall::EINTR => continue,
                0 => break,
                count if count > 0 => continue,
                _ => return Err("cannot drain persistent TLS transport"),
            }
        }
        if reap(self.pid.take().unwrap()).is_empty() {
            Ok(())
        } else {
            Err("persistent TLS transport failed")
        }
    }
}

impl Drop for Aan {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            stop_command(pid);
            reap(pid);
        }
    }
}

fn isolate_server(connection: i64) -> Result<(), &'static str> {
    let groups = syscall::RFNAMEG | syscall::RFCENVG | syscall::RFNOTEG | syscall::RFFDG;
    if syscall::rfork(groups) < 0 {
        return Err("cannot isolate server session");
    }
    let mut entries = [0; 2048];
    let count = cmd::list_dir("#d", &mut entries);
    if count < 0 || count as usize >= entries.len() {
        return Err("cannot enumerate descriptors");
    }
    let entries = core::str::from_utf8(&entries[..count as usize])
        .map_err(|_| "invalid descriptor entry")?;
    for name in entries.lines() {
        if let Ok(fd) = name.parse::<i64>() {
            if fd > 2 && fd != connection && syscall::close(fd) < 0 {
                return Err("cannot close inherited descriptor");
            }
        }
    }
    Ok(())
}

fn fork() -> Result<i64, &'static str> {
    let pid = syscall::fork();
    if pid < 0 {
        Err("cannot fork TLS process")
    } else {
        Ok(pid)
    }
}

fn transfer_stdio(
    connection: &File,
    reader: PskReader,
    writer: PskWriter,
) -> Result<String, &'static str> {
    let outgoing = fork()?;
    if outgoing == 0 {
        drop(reader);
        finish(copy_to_tls(writer, connection.0, 0));
    }
    drop(writer);
    let incoming = match fork() {
        Ok(pid) => pid,
        Err(error) => {
            cancel(outgoing);
            return Err(error);
        }
    };
    if incoming == 0 {
        finish(copy_from_tls(reader, connection.0, 1, None));
    }
    drop(reader);
    supervise(None, incoming, outgoing)
}

fn transfer_command(
    connection: &File,
    reader: PskReader,
    writer: PskWriter,
    command: Command,
    arguments: *const *const u8,
    role: Role,
    prefetched: Option<Vec<u8>>,
) -> Result<String, &'static str> {
    let mut pipe = [-1; 2];
    if syscall::pipe(&mut pipe) < 0 {
        return Err("cannot create TLS pipe");
    }
    let remote = File(pipe[0]);
    let local = File(pipe[1]);
    let program = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG);
    if program < 0 {
        return Err("cannot fork TLS command");
    }
    if program == 0 {
        drop(reader);
        drop(writer);
        syscall::close(connection.0);
        drop(remote);
        if syscall::dup2(local.0, 0) < 0 || syscall::dup2(local.0, 1) < 0 {
            syscall::exits("cannot redirect command");
        }
        if role == Role::Server && syscall::dup2(local.0, 2) < 0 {
            syscall::exits("cannot redirect command stderr");
        }
        drop(local);
        match command {
            Command::Script => finish(run_script()),
            Command::Exec => {
                let path = unsafe { arguments.read() };
                syscall::exec(path, arguments);
                syscall::exits("cannot execute command");
            }
            Command::Copy => syscall::exits("missing command"),
        }
    }
    drop(local);
    let incoming = match fork() {
        Ok(pid) => pid,
        Err(error) => {
            stop_command(program);
            reap(program);
            return Err(error);
        }
    };
    if incoming == 0 {
        drop(writer);
        syscall::notify(Some(pipe_note));
        let result = copy_from_tls(reader, connection.0, remote.0, prefetched);
        syscall::pipe_shutdown_write(remote.0);
        finish(result);
    }
    drop(reader);
    let outgoing = match fork() {
        Ok(pid) => pid,
        Err(error) => {
            stop_command(program);
            cancel(incoming);
            reap(program);
            return Err(error);
        }
    };
    if outgoing == 0 {
        finish(copy_to_tls(writer, connection.0, remote.0));
    }
    drop(writer);
    drop(remote);
    supervise(Some(program), incoming, outgoing)
}

fn await_process() -> Result<(i64, String), &'static str> {
    let mut output = [0; 640];
    let count = loop {
        match syscall::await_child(&mut output) {
            syscall::EINTR => continue,
            count if count > 0 => break count as usize,
            _ => return Err("cannot wait for TLS process"),
        }
    };
    let error = "invalid TLS wait record";
    let record = core::str::from_utf8(&output[..count]).map_err(|_| error)?;
    let (fields, status) = record.split_once(" '").ok_or(error)?;
    let pid = fields.split(' ').next().ok_or(error)?.parse().map_err(|_| error)?;
    let status = status.strip_suffix('\'').ok_or(error)?.replace("''", "'");
    Ok((pid, status))
}

fn supervise(program: Option<i64>, incoming: i64, outgoing: i64) -> Result<String, &'static str> {
    let mut live_program = program;
    let mut live_incoming = Some(incoming);
    let mut live_outgoing = Some(outgoing);
    let mut command_status = String::new();
    let result = loop {
        let (pid, status) = match await_process() {
            Ok(result) => result,
            Err(error) => break Err(error),
        };
        if Some(pid) == live_program {
            live_program = None;
            command_status = status;
        } else if Some(pid) == live_incoming {
            live_incoming = None;
            if !status.is_empty() {
                break Ok(status);
            }
        } else if Some(pid) == live_outgoing {
            live_outgoing = None;
            if !status.is_empty() {
                break Ok(status);
            }
        }

        if program.is_none() && live_incoming.is_none() {
            break Ok(live_outgoing.take().map(cancel).unwrap_or_default());
        }
        if live_program.is_none() && live_outgoing.is_none() && program.is_some() {
            let status = live_incoming.take().map(cancel).unwrap_or_default();
            break Ok(if status.is_empty() { command_status } else { status });
        }
    };
    if let Some(pid) = live_program {
        stop_command(pid);
    }
    for pid in [live_incoming, live_outgoing].into_iter().flatten() {
        cancel(pid);
    }
    if let Some(pid) = live_program {
        reap(pid);
    }
    result
}

extern "C" fn pipe_note(_registers: *mut u8, message: *const u8) {
    const CLOSED: &[u8] = b"sys: write on closed pipe\0";
    if unsafe { core::slice::from_raw_parts(message, CLOSED.len()) } == CLOSED {
        syscall::exit(0);
    }
    syscall::noted(1);
}

fn run_script() -> Result<(), &'static str> {
    let mut header = Vec::new();
    let mut input = Stream(0);
    loop {
        let mut byte = [0];
        input
            .read_exact(&mut byte)
            .map_err(|_| "truncated script header")?;
        if byte == [b'\n'] {
            break;
        }
        if header.len() >= 24 || (!byte[0].is_ascii_digit() && byte != [b' ']) {
            return Err("invalid script length");
        }
        header.push(byte[0]);
    }
    let length = core::str::from_utf8(&header)
        .ok()
        .and_then(|header| header.trim().parse::<usize>().ok())
        .filter(|&length| (1..=SCRIPT_LIMIT).contains(&length))
        .ok_or("invalid script length")?;
    let path = b"#e/rcpu-script\0";
    let script = File::new(syscall::create3(
        path.as_ptr(),
        syscall::OWRITE | syscall::OEXCL,
        0o600,
    ))?;
    let mut buffer = [0; IO_CHUNK];
    let mut left = length;
    while left != 0 {
        let count = left.min(buffer.len());
        input
            .read_exact(&mut buffer[..count])
            .map_err(|_| "truncated script")?;
        Stream(script.0)
            .write_all(&buffer[..count])
            .map_err(|_| "cannot save session script")?;
        left -= count;
    }
    drop(script);
    let argv = [b"/bin/rc\0".as_ptr(), path.as_ptr(), core::ptr::null()];
    syscall::exec(argv[0], argv.as_ptr());
    Err("cannot execute session script")
}

fn copy_from_tls(mut reader: PskReader, fd: i64, output: i64, prefetched: Option<Vec<u8>>) -> Result<(), &'static str> {
    let mut transport = Stream(fd);
    if let Some(data) = prefetched {
        Stream(output).write_all(&data).map_err(|_| "cannot write session output")?;
    }
    while let Some(data) = reader
        .receive(&mut transport)
        .map_err(|_| "TLS receive failed")?
    {
        Stream(output)
            .write_all(&data)
            .map_err(|_| "cannot write session output")?;
    }
    Ok(())
}

fn copy_to_tls(mut writer: PskWriter, fd: i64, input: i64) -> Result<(), &'static str> {
    let mut transport = Stream(fd);
    let mut buffer = [0; IO_CHUNK];
    loop {
        match syscall::read(input, buffer.as_mut_ptr(), buffer.len()) {
            0 => return writer.close(&mut transport).map_err(|_| "TLS close failed"),
            syscall::EINTR => continue,
            count if count > 0 => writer
                .send(&mut transport, &buffer[..count as usize])
                .map_err(|_| "TLS write failed")?,
            _ => return Err("cannot read session output"),
        }
    }
}

fn stop(pid: i64) {
    let path = syscall::make_cstr(&format!("/proc/{pid}/ctl"));
    if let Ok(file) = File::new(syscall::open(path.as_ptr(), syscall::OWRITE)) {
        syscall::write(file.0, b"kill".as_ptr(), 4);
    }
}

fn reap(pid: i64) -> String {
    let mut status = [0; 256];
    loop {
        match syscall::wait_status(pid as i32, &mut status) {
            syscall::EINTR => continue,
            count if count >= 0 => return String::from_utf8_lossy(&status[..count as usize]).into_owned(),
            _ => return String::from("cannot reap TLS process"),
        }
    }
}

fn cancel(pid: i64) -> String {
    stop(pid);
    let status = reap(pid);
    if status == "killed" { String::new() } else { status }
}

fn stop_command(pid: i64) {
    let path = syscall::make_cstr(&format!("/proc/{pid}/notepg"));
    if let Ok(file) = File::new(syscall::open(path.as_ptr(), syscall::OWRITE)) {
        syscall::write(file.0, b"hangup".as_ptr(), 6);
    }
    stop(pid);
}

fn finish(result: Result<(), &'static str>) -> ! {
    match result {
        Ok(()) => syscall::exit(0),
        Err(error) => syscall::exits(error),
    }
}
