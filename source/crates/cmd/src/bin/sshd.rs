#![no_std]
#![no_main]

// SSH protocol integration uses the pinned Sunset crate (0BSD). This file is
// Plan 9-rs glue code and does not copy code from openssh-rust/openssh.

extern crate alloc;

#[path = "ssh/common.rs"]
mod common;
#[path = "ssh/config.rs"]
mod config;
#[path = "ssh/client_config.rs"]
mod client_config;
#[path = "ssh/keys.rs"]
mod keys;

use alloc::{format, string::String, vec::Vec};
use cmd::{arg, env, network::TcpListener, passwd, syscall};
use common::{
    c_string, create, main, pipe, protocol, random, read_contents, read_optional_file,
    secure, timed_read, timed_write, write_all, Buffer, File,
    Result, Transport,
};
use sunset::{
    ssh_key::PublicKey, ChanData, ChanFail, ChanHandle, Event, Runner, ServEvent, Server, SignKey,
};
use zeroize::Zeroizing;

const CONFIG: &str = "/etc/ssh/sshd_config";
const PID_FILE: &str = "/run/sshd.pid";
const DETACH: u32 = syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG | syscall::RFNOWAIT;

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    main("sshd", || {
        let args: Vec<_> = (1..argc as usize)
            .filter_map(|i| arg(argc as usize, argv as _, i))
            .collect();
        run(&args)
    })
}

fn run(mut args: &[&str]) -> Result<i32> {
    if syscall::getuid() != 0 {
        return Err("root privileges required".into());
    }
    if args == ["--stop"] {
        return stop_daemon();
    }
    if args == ["--status"] {
        return Ok(if daemon_running()?.is_some() { 0 } else { 3 });
    }
    let mut listen = None;
    let mut key_path = None;
    let mut config_path = None;
    let mut daemon = false;
    let mut print_key = false;
    let mut test_config = false;
    let mut password_auth = false;
    while let Some((&option, rest)) = args.split_first() {
        args = rest;
        match option {
            "-b" => daemon = true,
            "-D" => daemon = false,
            "-K" => print_key = true,
            "-t" => test_config = true,
            "-P" => password_auth = true,
            "-l" | "-k" | "-f" => {
                let (&value, rest) = args.split_first().ok_or("missing sshd option argument")?;
                args = rest;
                match option {
                    "-l" => listen = Some(value),
                    "-k" => key_path = Some(value),
                    _ => config_path = Some(value),
                }
            }
            _ => {
                return Err(
                    "usage: sshd [-b|-D|-K|-t] [-P] [-l host!port] [-k host_key] [-f config] | sshd --stop | sshd --status"
                        .into(),
                )
            }
        }
    }
    let config = ServerConfig::load(config_path.unwrap_or(CONFIG), config_path.is_some())?;
    let listen = listen.map(String::from).unwrap_or_else(|| {
        let host = config.listen_address.as_deref().unwrap_or("*");
        format!("{host}!{}", config.port.unwrap_or(22))
    });
    let key_path = key_path.or(config.host_key.as_deref());
    let password_auth = password_auth || config.password_auth.unwrap_or(false);
    let pubkey_auth = config.pubkey_auth.unwrap_or(true);
    if !password_auth && !pubkey_auth && !print_key {
        return Err("all SSH authentication methods are disabled".into());
    }
    if daemon && !print_key && daemon_running()?.is_some() {
        return Err("sshd is already running".into());
    }
    let key = match key_path {
        Some(path) if path != keys::HOST_KEY => {
            SignKey::try_from(keys::read_private(path)?).map_err(|_| "unsupported host key")?
        }
        _ => keys::host_key()?,
    };
    if test_config {
        return Ok(0);
    }
    if print_key {
        let key = protocol(PublicKey::try_from(&key.pubkey()))?;
        cmd::outln(&key.to_openssh().map_err(|_| "cannot encode public key")?);
        return Ok(0);
    }
    random(&mut [0; 1])?;
    let listener = TcpListener::bind(&listen)?;
    if daemon {
        let (ready, child_ready) = pipe()?;
        match syscall::rfork(DETACH) {
            n if n < 0 => return Err("cannot start sshd daemon".into()),
            0 => {
                drop(ready);
                record_daemon()?;
                let null = File::open("/dev/null", syscall::ORDWR)?;
                for fd in 0..=2 {
                    if syscall::dup2(null.0, fd) < 0 {
                        return Err("cannot detach sshd console".into());
                    }
                }
                drop(null);
                write_all(child_ready.0, b"1")?;
                drop(child_ready);
            }
            _ => {
                drop(child_ready);
                let mut reply = [0];
                if timed_read(ready.0, &mut reply, 5000)? == Some(1) && reply == *b"1" {
                    return Ok(0);
                }
                return Err("sshd daemon failed to start".into());
            }
        }
    }
    accept_connections(listener, key, password_auth, pubkey_auth, &config)
}

#[derive(Default)]
struct ServerConfig {
    listen_address: Option<String>,
    port: Option<u16>,
    host_key: Option<String>,
    authorized_keys: Option<Vec<String>>,
    strict_modes: Option<bool>,
    sftp: bool,
    password_auth: Option<bool>,
    pubkey_auth: Option<bool>,
}

impl ServerConfig {
    fn load(path: &str, required: bool) -> Result<Self> {
        let mut config = Self::default();
        config::read(path, required, "/etc/ssh", None, |name, value, _| {
            let name = name.to_ascii_lowercase();
            match name.as_str() {
                "authorizedkeysfile" => {
                    let paths = config::words(value)?;
                    config.authorized_keys.get_or_insert_with(|| paths.into_iter().map(String::from).collect());
                    return Ok(());
                }
                "subsystem" => {
                    if config::words(value)?.as_slice() != ["sftp", "/usr/libexec/sftp-server"] {
                        return Err("expected Subsystem sftp /usr/libexec/sftp-server".into());
                    }
                    config.sftp = true;
                    return Ok(());
                }
                _ => {}
            }
            let value = config::value(value)?;
            match name.as_str() {
                "port" => {
                    config.port.get_or_insert(config::parse_port(value)?);
                }
                "listenaddress" if !value.contains('!') => {
                    let host = value.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(value);
                    config.listen_address.get_or_insert_with(|| host.into());
                }
                "hostkey" if value.starts_with('/') => {
                    config.host_key.get_or_insert_with(|| value.into());
                }
                "passwordauthentication" => {
                    config.password_auth.get_or_insert(config::parse_bool(value)?);
                }
                "pubkeyauthentication" => {
                    config.pubkey_auth.get_or_insert(config::parse_bool(value)?);
                }
                "strictmodes" => {
                    config.strict_modes.get_or_insert(config::parse_bool(value)?);
                }
                "permitrootlogin" if !config::parse_bool(value)? => {}
                _ => return Err(format!("unsupported or invalid sshd option {name}")),
            }
            Ok(())
        })?;
        Ok(config)
    }
}

fn daemon_running() -> Result<Option<i32>> {
    let Some(data) = read_optional_file(PID_FILE, 32)? else {
        return Ok(None);
    };
    let pid = core::str::from_utf8(&data)
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|pid| *pid > 1)
        .ok_or("invalid sshd PID file")?;
    let Some(status) = read_optional_file(&format!("/proc/{pid}/status"), 512)? else {
        return Ok(None);
    };
    let mut fields = status
        .split(|b| b.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    Ok((fields.next() == Some(b"sshd")
        && fields.next() == Some(b"root")
        && !matches!(fields.next(), Some(b"Broken" | b"Dead" | b"Moribund"))).then_some(pid))
}

fn record_daemon() -> Result<()> {
    if daemon_running()?.is_some() {
        return Err("sshd is already running".into());
    }
    syscall::remove(c_string(PID_FILE)?.as_ptr());
    let file = create(PID_FILE, syscall::OWRITE | syscall::OEXCL, 0o600)?;
    write_all(file.0, format!("{}", syscall::getpid()).as_bytes())
}

fn stop_daemon() -> Result<i32> {
    if let Some(pid) = daemon_running()? {
        let ctl = File::open(&format!("/proc/{pid}/ctl"), syscall::OWRITE)?;
        write_all(ctl.0, b"kill")?;
        drop(ctl);
        let deadline = syscall::time(1) + 5000;
        while daemon_running()?.is_some() {
            if syscall::time(1) >= deadline {
                return Err("sshd did not stop".into());
            }
            syscall::sleep_ms(20);
        }
    }
    syscall::remove(c_string(PID_FILE)?.as_ptr());
    Ok(0)
}

fn accept_connections(
    listener: TcpListener,
    key: SignKey,
    password_auth: bool,
    pubkey_auth: bool,
    config: &ServerConfig,
) -> Result<i32> {
    let mut workers = Vec::new();
    loop {
        let connection = File(listener.accept()?);
        workers.retain(|pid| {
            let path = syscall::make_cstr(&format!("/proc/{pid}"));
            let mut stat = [0; 192];
            syscall::stat(path.as_ptr(), stat.as_mut_ptr(), stat.len()) >= 0
        });
        if workers.len() >= 16 {
            continue;
        }
        match syscall::rfork(DETACH | syscall::RFNAMEG | syscall::RFCENVG) {
            pid if pid < 0 => syscall::write_all(2, b"sshd: cannot start session worker\n"),
            0 => {
                drop(listener);
                return serve(connection, &key, password_auth, pubkey_auth, config);
            }
            pid => workers.push(pid),
        }
    }
}

fn login_account(user: &str) -> Option<passwd::UserInfo> {
    if user.is_empty()
        || user.len() > 31
        || user.starts_with('.')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return None;
    }
    passwd::lookup_name(user).filter(|account| account.uid != 0)
}

fn allowed(user: &str, key: &sunset::PubKey<'_>, config: &ServerConfig) -> Option<passwd::UserInfo> {
    let account = login_account(user)?;
    let offered = PublicKey::try_from(key).ok()?;
    let defaults = [".ssh/authorized_keys", "/etc/ssh/authorized_keys/%u"];
    let paths = config.authorized_keys.as_ref().map(|paths| paths.iter().map(String::as_str));
    let strict = config.strict_modes.unwrap_or(true);
    let matches = |path: &str| -> Option<bool> {
        if path.eq_ignore_ascii_case("none") {
            return Some(false);
        }
        let home = account.home_str();
        let path = path.replace("%%", "\0").replace("%u", user).replace("%h", home).replace('\0', "%");
        let under_home = !path.starts_with('/') || path.strip_prefix(home).is_some_and(|tail| tail.starts_with('/'));
        let path = if path.starts_with('/') { path } else { format!("{home}/{path}") };
        let file = File::open(&path, syscall::OREAD).ok()?;
        if strict {
            secure(&file, user, 0o022, false).ok()?;
            let parent = path.rsplit_once('/')?.0;
            let mut directory = if parent.is_empty() { "/" } else { parent };
            loop {
                secure(&File::open(directory, syscall::OREAD).ok()?, user, 0o022, true).ok()?;
                if !under_home || directory == home || directory == "/" {
                    break;
                }
                directory = directory.rsplit_once('/')?.0;
                if directory.is_empty() {
                    directory = "/";
                }
            }
        }
        let contents = read_contents(&file, &path, 64 * 1024).ok()?;
        Some(core::str::from_utf8(&contents).ok()?.lines()
            .filter_map(|line| PublicKey::from_openssh(line.trim()).ok())
            .any(|key| key.key_data() == offered.key_data()))
    };
    let accepted = match paths {
        Some(mut paths) => paths.any(|path| matches(path) == Some(true)),
        None => defaults.into_iter().any(|path| matches(path) == Some(true)),
    };
    accepted.then_some(account)
}

fn verify_password(user: &str, password: &str) -> Option<passwd::UserInfo> {
    let account = login_account(user)?;
    let mut secret = Zeroizing::new([0; 128]);
    if password.is_empty() || password.len() >= secret.len() || password.as_bytes().contains(&0) {
        return None;
    }
    secret[..password.len()].copy_from_slice(password.as_bytes());
    let name = syscall::make_cstr(user);
    (syscall::auth(name.as_ptr(), secret.as_ptr()) == 0).then_some(account)
}

fn count_auth_attempt(attempts: &mut u8) -> Result<()> {
    *attempts += 1;
    if *attempts > 12 {
        return Err("too many authentication attempts".into());
    }
    Ok(())
}

fn serve(connection: File, key: &SignKey, password_auth: bool, pubkey_auth: bool, config: &ServerConfig) -> Result<i32> {
    let mut transport = Transport::new(connection);
    let mut runner = Runner::new_server_owned();
    let mut account = None;
    let mut authenticated = false;
    let mut channel = None;
    let mut session = None;
    let mut tty = false;
    let mut attempts = 0;
    let deadline = syscall::time(1) + 30_000;
    loop {
        if session.is_none() && syscall::time(1) >= deadline {
            return Err("SSH session setup timed out".into());
        }
        let mut idle = false;
        {
        match protocol(runner.progress())? {
                Event::Serv(ServEvent::Hostkeys(request)) => protocol(request.hostkeys(&[key]))?,
                Event::Serv(ServEvent::FirstAuth(mut request)) => {
                    protocol(request.set_auth_methods(password_auth, pubkey_auth))?;
                    protocol(request.reject())?;
                }
                Event::Serv(ServEvent::PasswordAuth(request)) => {
                count_auth_attempt(&mut attempts)?;
                    account = if password_auth {
                        request
                            .username()
                            .ok()
                            .zip(request.password().ok())
                            .and_then(|(user, password)| verify_password(user, password))
                    } else {
                        None
                    };
                    if account.is_some() {
                        protocol(request.allow())?;
                    } else {
                        protocol(request.reject())?;
                    }
                }
                Event::Serv(ServEvent::PubkeyAuth(request)) => {
                count_auth_attempt(&mut attempts)?;
                    account = if pubkey_auth {
                        request.username().ok().zip(request.pubkey().ok())
                            .and_then(|(user, key)| allowed(user, &key, config))
                    } else {
                        None
                    };
                    if account.is_some() {
                        protocol(request.allow())?;
                    } else {
                        protocol(request.reject())?;
                    }
                }
                Event::Serv(ServEvent::Authenticated) => {
                    assume_account(account.as_ref().ok_or("missing authenticated user")?)?;
                    authenticated = true;
                }
                Event::Serv(ServEvent::OpenSession(request)) => {
                    if authenticated && channel.is_none() {
                        channel = Some(protocol(request.accept())?);
                    } else {
                        protocol(request.reject(ChanFail::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED))?;
                    }
                }
                Event::Serv(ServEvent::SessionShell(request)) => {
                    if session.is_none()
                        && channel
                            .as_ref()
                            .is_some_and(|c| c.num() == request.channel())
                    {
                        session = Some(Session::start(
                            account.as_ref().ok_or("missing authenticated user")?,
                            None,
                            tty,
                            false,
                        )?);
                        protocol(request.succeed())?;
                    } else {
                        protocol(request.fail())?;
                    }
                }
                Event::Serv(ServEvent::SessionExec(request)) => {
                    if session.is_none()
                        && channel
                            .as_ref()
                            .is_some_and(|c| c.num() == request.channel())
                    {
                        let command = protocol(request.command())?;
                        session = Some(Session::start(
                            account.as_ref().ok_or("missing authenticated user")?,
                            Some(command),
                            tty,
                            false,
                        )?);
                        protocol(request.succeed())?;
                    } else {
                        protocol(request.fail())?;
                    }
                }
                Event::Serv(ServEvent::SessionPty(request)) => {
                    if session.is_none()
                        && channel
                            .as_ref()
                            .is_some_and(|c| c.num() == request.channel())
                    {
                        tty = true;
                        protocol(request.succeed())?;
                    } else {
                        protocol(request.fail())?;
                    }
                }
                Event::Serv(ServEvent::SessionSubsystem(request)) => {
                    if config.sftp && session.is_none()
                        && channel.as_ref().is_some_and(|c| c.num() == request.channel())
                        && protocol(request.command())? == "sftp"
                    {
                        session = Some(Session::start(
                            account.as_ref().ok_or("missing authenticated user")?,
                            None,
                            false,
                            true,
                        )?);
                        protocol(request.succeed())?;
                    } else {
                        protocol(request.fail())?;
                    }
                }
                Event::Serv(ServEvent::SessionEnv(request)) => protocol(request.fail())?,
                Event::Serv(ServEvent::Disconnected(_)) | Event::Serv(ServEvent::Defunct) => {
                    return Ok(0)
                }
                Event::None => idle = true,
                _ => {}
            }
        }
        if idle {
            if let Some((session, channel)) = session.as_mut().zip(channel.as_ref()) {
                if runner.is_channel_closed(channel) {
                    return Ok(0);
                }
                if session.transfer(&mut runner, channel)? {
                    transport.flush(&mut runner)?;
                    protocol(runner.channel_send_eof(channel))?;
                    protocol(runner.channel_exit_status(channel, session.reap()?))?;
                    protocol(runner.close_channel(channel))?;
                    transport.flush(&mut runner)?;
                    return Ok(0);
                }
            }
            transport.flush(&mut runner)?;
            if !transport.receive(&mut runner, 15)? {
                return Ok(0);
            }
            continue;
        }
        transport.flush(&mut runner)?;
    }
}

fn assume_account(account: &passwd::UserInfo) -> Result<()> {
    let name = c_string(account.name_str())?;
    let root = c_string("/")?;
    let factotum = c_string("/mnt/factotum")?;
    while syscall::unmount(core::ptr::null(), factotum.as_ptr()) >= 0 {}
    if syscall::chdir(root.as_ptr()) < 0
        || syscall::login(name.as_ptr(), core::ptr::null()) < 0
        || syscall::getuid() != i64::from(account.uid)
    {
        return Err("cannot assume authenticated account".into());
    }
    for (name, value) in [
        ("user", account.name_str()),
        ("home", account.home_str()),
        ("HOME", account.home_str()),
        ("USER", account.name_str()),
        ("SHELL", account.shell_str()),
    ] {
        if !env::set_value(name, value.as_bytes()) {
            return Err("cannot set SSH session environment".into());
        }
    }
    let cwd = c_string(account.home_str())?;
    if syscall::chdir(cwd.as_ptr()) < 0 {
        return Err("cannot enter account home".into());
    }
    Ok(())
}

struct Session {
    pid: Option<i32>,
    io: File,
    err: File,
    stdin: Buffer,
    stdout: Buffer,
    stderr: Buffer,
    stdin_closed: bool,
    stdout_eof: bool,
    stderr_eof: bool,
    tty: bool,
}

impl Session {
    fn start(account: &passwd::UserInfo, command: Option<&str>, tty: bool, sftp: bool) -> Result<Self> {
        let shell = c_string(account.shell_str())?;
        if account.shell_str().is_empty() || !account.shell_str().starts_with('/') {
            return Err("invalid account shell".into());
        }
        let command = command.map(c_string).transpose()?;
        let (io, child) = pipe()?;
        let (err, child_err) = pipe()?;
        let pid =
            syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG | syscall::RFENVG);
        if pid < 0 {
            return Err("cannot fork SSH shell".into());
        }
        if pid == 0 {
            drop(io);
            drop(err);
            if syscall::dup2(child.0, 0) < 0
                || syscall::dup2(child.0, 1) < 0
                || syscall::dup2(child_err.0, 2) < 0
            {
                syscall::exit(126);
            }
            drop(child);
            drop(child_err);
            if sftp {
                let program = c_string("/usr/libexec/sftp-server")?;
                syscall::exec(program.as_ptr(), [program.as_ptr(), core::ptr::null()].as_ptr());
                syscall::exit(127);
            }
            let login = c_string(if command.is_none() && tty {
                "-li"
            } else {
                "-l"
            })?;
            let exec = c_string("-c")?;
            let mut args = [
                shell.as_ptr(),
                login.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            ];
            if let Some(command) = &command {
                args[2] = exec.as_ptr();
                args[3] = command.as_ptr();
            }
            syscall::exec(shell.as_ptr(), args.as_ptr());
            syscall::write_all(2, b"sshd: cannot start account shell\n");
            syscall::exit(127);
        }
        Ok(Self {
            pid: Some(pid as i32),
            io,
            err,
            stdin: Buffer::default(),
            stdout: Buffer::default(),
            stderr: Buffer::default(),
            stdin_closed: false,
            stdout_eof: false,
            stderr_eof: false,
            tty,
        })
    }

    fn transfer(&mut self, runner: &mut Runner<'_, Server>, channel: &ChanHandle) -> Result<bool> {
        if self.stdin.empty() && runner.read_channel_ready().is_some() {
            self.stdin.refill(|data| {
                protocol(runner.read_channel(channel, ChanData::Normal, data)).map(Some)
            })?;
        }
        if !self.stdin.empty() {
            match timed_write(self.io.0, self.stdin.pending(), 5) {
                Ok(count) => self.stdin.consume(count),
                Err(_) => {
                    self.stdin.consume(self.stdin.pending().len());
                    self.stdin_closed = true;
                }
            }
        }
        if self.stdin.empty() && !self.stdin_closed && runner.is_channel_eof(channel) {
            syscall::pipe_shutdown_write(self.io.0);
            self.stdin_closed = true;
        }
        for (buffer, fd, eof, stream) in [
            (
                &mut self.stdout,
                self.io.0,
                &mut self.stdout_eof,
                ChanData::Normal,
            ),
            (
                &mut self.stderr,
                self.err.0,
                &mut self.stderr_eof,
                if self.tty {
                    ChanData::Normal
                } else {
                    ChanData::Stderr
                },
            ),
        ] {
            if !*eof && buffer.empty() {
                *eof = buffer.refill(|data| timed_read(fd, data, 5))? == Some(0);
            }
            if !buffer.empty() {
                buffer.consume(protocol(runner.write_channel(
                    channel,
                    stream,
                    buffer.pending(),
                ))?);
            }
        }
        Ok(self.stdout_eof && self.stderr_eof)
    }

    fn reap(&mut self) -> Result<u32> {
        let pid = self.pid.take().ok_or("missing SSH child")?;
        loop {
            match syscall::wait(pid) {
                syscall::EINTR => continue,
                code if code >= 0 => return Ok(code.min(255) as u32),
                _ => return Err("cannot read SSH child exit status".into()),
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            if let Ok(note) = File::open(&format!("/proc/{pid}/notepg"), syscall::OWRITE) {
                let _ = write_all(note.0, b"hangup");
            }
            if let Ok(ctl) = File::open(&format!("/proc/{pid}/ctl"), syscall::OWRITE) {
                let _ = write_all(ctl.0, b"kill");
            }
            let _ = self.reap();
        }
    }
}
