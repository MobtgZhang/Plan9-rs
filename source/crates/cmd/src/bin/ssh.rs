#![no_std]
#![no_main]

// SSH transport and authentication use the pinned Sunset crate (0BSD).

extern crate alloc;

#[path = "ssh/openssh/builder.rs"]
mod builder;
#[path = "ssh/agent.rs"]
mod agent;
#[path = "ssh/wire.rs"]
mod wire;
#[path = "ssh/keys.rs"]
mod keys;
#[path = "ssh/client_config.rs"]
mod client_config;
#[path = "ssh/common.rs"]
mod common;
#[path = "ssh/config.rs"]
mod config;
#[path = "ssh/known_hosts.rs"]
mod known_hosts;

use alloc::{format, vec::Vec};
use builder::StrictHostKeyChecking;
use cmd::{arg, network, passwd, passwd_cmd, syscall};
use common::{
    main, protocol, random, read_file, timed_read, write_all, Buffer, File,
    Result, Transport,
};
use known_hosts::KnownHosts;
use sunset::{ChanData, CliEvent, CliSessionExit, Event, Runner, SignKey};
use zeroize::Zeroizing;

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    main("ssh", || {
        let args: Vec<_> = (1..argc as usize)
            .filter_map(|i| arg(argc as usize, argv as _, i))
            .collect();
        run(&args)
    })
}

fn run(mut args: &[&str]) -> Result<i32> {
    const USAGE: &str = "usage: ssh [-F config] [-p port] [-l user] [-i identity] [-o option] [-T|-t] [-G] [-s] [user@]host [command ...]";
    let account =
        passwd::lookup_uid(syscall::getuid() as u32).ok_or("cannot find local account")?;
    let home = account.home_str();
    let mut options = builder::SessionBuilder::default();
    let interactive = passwd_cmd::stdin_is_console();
    let mut request_pty = None;
    let mut console_fd = interactive.then_some(0);
    let mut subsystem = false;
    let mut print_config = false;
    while let Some((&option, rest)) = args.split_first() {
        match option {
            "--" => {
                args = rest;
                break;
            }
            "-T" | "-t" => {
                request_pty = Some(option == "-t");
                args = rest;
            }
            "-s" => {
                subsystem = true;
                args = rest;
            }
            "-G" => {
                print_config = true;
                args = rest;
            }
            "-F" | "-p" | "-l" | "-i" | "-o" | "--console-fd" => {
                let (&value, rest) = rest.split_first().ok_or(USAGE)?;
                args = rest;
                match option {
                    "-F" => options.config_file = Some(client_config::expand_home(value, home)),
                    "-p" => options.port = Some(config::parse_port(value)?),
                    "-l" => options.user = Some(value.into()),
                    "-i" => options.keyfile = Some(value.into()),
                    "--console-fd" => {
                        let fd = value.parse().map_err(|_| "invalid console descriptor")?;
                        if !passwd_cmd::is_console(fd) {
                            return Err("authentication input is not a console".into());
                        }
                        console_fd = Some(fd);
                    }
                    _ => {
                        let (name, value) = config::directive(value);
                        options.option(name, config::value(value)?)?;
                    }
                }
            }
            _ if option.starts_with('-') => return Err(USAGE.into()),
            _ => break,
        }
    }

    let (&destination, command) = args.split_first().ok_or(USAGE)?;
    let alias = options.resolve(destination)?;
    let config_file = options.config_file.clone();
    let mut load_config = |path: &str, required, base: &str, home| {
        config::read(path, required, base, home, |name, value, applies| {
            if name.eq_ignore_ascii_case("host") {
                *applies = client_config::matches_list(config::words(value)?.into_iter(), alias);
            } else if name.eq_ignore_ascii_case("match") {
                return Err(format!("unsupported SSH option {name}"));
            } else if *applies {
                options.option(name, config::value(value)?)?;
            }
            Ok(())
        })
    };
    let user_config = format!("{home}/.ssh");
    if let Some(path) = config_file {
        load_config(&path, true, &user_config, Some(home))?;
    } else {
        load_config(&format!("{user_config}/config"), false, &user_config, Some(home))?;
        load_config("/etc/ssh/ssh_config", false, "/etc/ssh", None)?;
    }

    let user = options.user.as_deref().unwrap_or(account.name_str());
    if user.is_empty()
        || user
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("invalid SSH username".into());
    }
    let host = options.host_name.as_deref().unwrap_or(alias);
    let port = options.port.unwrap_or(22);
    if print_config {
        cmd::outln(&format!("host {alias}\nhostname {host}\nuser {user}\nport {port}"));
        return Ok(0);
    }
    if subsystem && command.len() != 1 {
        return Err(USAGE.into());
    }
    let interactive_auth = console_fd.filter(|_| !options.batch_mode.unwrap_or(false));
    let ask = interactive_auth.filter(|_| matches!(
            options.strict_host_key_checking.unwrap_or_default(),
            StrictHostKeyChecking::Ask
        ));
    let known_hosts = KnownHosts::new(
        home,
        options.user_known_hosts_file.as_deref(),
        host,
        port,
        ask,
    );
    let identity = options
        .keyfile
        .as_deref()
        .map(|path| client_config::expand_home(path, home));
    let identity_path = format!("{home}/.ssh/id_ed25519");
    let password_auth = interactive_auth.filter(|_| options.password_authentication.unwrap_or(true));
    let pubkey_auth = options.public_key_authentication.unwrap_or(true);

    connect(
        user,
        host,
        port,
        &known_hosts,
        identity.as_deref(),
        &identity_path,
        request_pty.unwrap_or(interactive && command.is_empty()),
        password_auth,
        pubkey_auth,
        command,
        subsystem,
    )
}

fn connect(
    user: &str,
    host: &str,
    port: u16,
    known_hosts: &KnownHosts,
    identity: Option<&str>,
    identity_path: &str,
    request_pty: bool,
    prompt_password: Option<i64>,
    pubkey_auth: bool,
    command: &[&str],
    subsystem: bool,
) -> Result<i32> {
    random(&mut [0; 1])?;
    let mut identity = pubkey_auth.then_some(identity);
    let mut agent_identities = None;
    let fd = File(network::open_tcp(&format!("{host}!{port}"), false)?);
    let mut transport = Transport::new(fd);
    let mut runner = Runner::new_client_owned();
    let mut channel = None;
    let mut session_open = false;
    let mut exit = None;
    let mut input = Buffer::default();
    let mut eof = false;
    let interactive_input = passwd_cmd::stdin_is_console();
    let mut password_attempts = 0;
    let mut sent_username = false;
    let mut confirmed_key = None;
    let mut deadline = syscall::time(1) + 30_000;
    loop {
        if !session_open && syscall::time(1) >= deadline {
            return Err("SSH session setup timed out".into());
        }
        let mut open = false;
        let mut idle = false;
        match protocol(runner.progress())? {
            Event::Cli(CliEvent::Hostkey(check)) => {
                let offered = protocol(check.hostkey())?;
                let started = syscall::time(1);
                confirmed_key = known_hosts.check(&offered, !sent_username)?;
                protocol(check.accept())?;
                deadline += syscall::time(1) - started;
            }
            Event::Cli(CliEvent::Username(request)) => {
                // A username is requested only after Sunset completes key exchange.
                if let Some(key) = confirmed_key.take() {
                    known_hosts.record(&key)?;
                }
                protocol(request.username(user))?;
                sent_username = true;
            }
            Event::Cli(CliEvent::Password(request)) => {
                let Some(prompt_fd) = prompt_password.filter(|_| password_attempts < 3) else {
                    protocol(request.skip())?;
                    continue;
                };
                if password_attempts != 0 {
                    write_all(2, b"Permission denied, try again.\n")?;
                }
                let mut password = Zeroizing::new([0; 128]);
                let prompt = format!("{user}@{host}'s password: ");
                let started = syscall::time(1);
                let len = passwd_cmd::read_console_line(prompt_fd, &prompt, &mut password, false)
                    .ok_or("password input cancelled or invalid")?;
                deadline += syscall::time(1) - started;
                let password = core::str::from_utf8(&password[..len])
                    .map_err(|_| "password must be valid UTF-8")?;
                password_attempts += 1;
                protocol(request.password(password))?;
            }
            Event::Cli(CliEvent::Pubkey(request)) => {
                let key = identity.take().and_then(|explicit| {
                    match load_identity(explicit, identity_path) {
                        Ok(key) => key,
                        Err(error) => {
                            let _ = write_all(2, format!("ssh: {error}\n").as_bytes());
                            None
                        }
                    }
                });
                let key = if key.is_none() && pubkey_auth && agent::available() {
                    let keys = agent_identities.get_or_insert_with(|| {
                        agent::list().unwrap_or_default().into_iter()
                    });
                    keys.find_map(|key| {
                        let key = key.key_data().ed25519()?;
                        sunset::ed25519_dalek::VerifyingKey::from_bytes(&key.0).ok().map(SignKey::AgentEd25519)
                    })
                } else {
                    key
                };
                if let Some(key) = key {
                    protocol(request.pubkey(key))?;
                } else {
                    protocol(request.skip())?;
                }
            }
            Event::Cli(CliEvent::AgentSign(request)) => {
                match agent::sign(protocol(request.key())?, &protocol(request.message())?) {
                    Ok(signature) => protocol(request.signed(&signature))?,
                    Err(error) => {
                        write_all(2, format!("ssh: {error}\n").as_bytes())?;
                        protocol(request.skip())?;
                    }
                }
            }
            Event::Cli(CliEvent::Banner(banner)) => {
                if let Ok(text) = banner.banner() {
                    write_all(2, text.as_bytes())?;
                }
            }
            Event::Cli(CliEvent::Authenticated) => {
                open = true;
            }
            Event::Cli(CliEvent::SessionOpened(mut session)) => {
                session_open = true;
                if request_pty {
                    let dimensions = terminal_dimensions(interactive_input);
                    let (cols, rows) = dimensions.unwrap_or((80, 24));
                    let mut term_buffer = [0; sunset::config::MAX_TERM + 2];
                    let default_term = if dimensions.is_some() { "xterm-256color" } else { "vt100" };
                    let term = terminal_name(&mut term_buffer).unwrap_or(default_term);
                    let pty = sunset::Pty {
                        term: term.try_into().map_err(|_| "invalid terminal name")?,
                        cols,
                        rows,
                        width: 0,
                        height: 0,
                        modes: Default::default(),
                    };
                    protocol(session.pty(pty))?;
                }
                if subsystem {
                    protocol(session.subsystem(command[0]))?;
                } else if command.is_empty() {
                    protocol(session.shell())?;
                } else {
                    protocol(session.exec(command.join(" ")))?;
                }
            }
            Event::Cli(CliEvent::SessionExit(status)) => {
                exit = Some(match status {
                    CliSessionExit::Status(code) => code.min(255) as i32,
                    CliSessionExit::Signal(_) => 255,
                });
            }
            Event::Cli(CliEvent::Disconnected(_)) | Event::Cli(CliEvent::Defunct) => {
                return exit.ok_or_else(|| "connection closed before remote exit status".into());
            }
            Event::None => idle = true,
            _ => {}
        }
        if idle {
            if let Some(chan) = channel.as_ref().filter(|_| session_open) {
                let mut data = [0; 4096];
                let (count, stream) = protocol(runner.read_channel_either(chan, &mut data))?;
                if count > 0 {
                    write_all(
                        if stream == ChanData::Stderr { 2 } else { 1 },
                        &data[..count],
                    )?;
                    continue;
                }
                if runner.is_channel_closed(chan) {
                    transport.flush(&mut runner)?;
                    return exit.ok_or_else(|| "session closed before remote exit status".into());
                }
                if !eof
                    && protocol(runner.write_channel_ready(chan, ChanData::Normal))?
                        .is_some_and(|len| len > 0)
                {
                    if input.empty()
                        && input.refill(|buffer| timed_read(0, buffer, 10))? == Some(0)
                        && !interactive_input
                    {
                        protocol(runner.channel_send_eof(chan))?;
                        eof = true;
                    }
                    if !input.empty() {
                        input.consume(protocol(runner.write_channel(
                            chan,
                            ChanData::Normal,
                            input.pending(),
                        ))?);
                    }
                }
            }
            transport.flush(&mut runner)?;
            if !transport.receive(&mut runner, 20)? {
                return exit.ok_or_else(|| "connection closed before remote exit status".into());
            }
            continue;
        }
        if open {
            channel = Some(protocol(runner.open_client_session())?);
        }
        transport.flush(&mut runner)?;
    }
}

fn load_identity(explicit: Option<&str>, fallback: &str) -> Result<Option<SignKey>> {
    let path = explicit.unwrap_or(fallback);
    if explicit.is_none() {
        let raw = common::c_string(path)?;
        let fd = syscall::open(raw.as_ptr(), syscall::OREAD | syscall::OCEXEC);
        if fd == syscall::ENOENT {
            return Ok(None);
        }
        if fd < 0 {
            return Err(format!("cannot open {path}"));
        }
        drop(File(fd));
    }
    SignKey::try_from(keys::read_private(path)?).map(Some).map_err(|_| format!("unsupported SSH identity {path}"))
}

fn terminal_dimensions(console: bool) -> Option<(u32, u32)> {
    if !console {
        return None;
    }
    let data = read_file("/dev/winsize", 64).ok()?;
    let mut words = core::str::from_utf8(&data).ok()?.split_ascii_whitespace();
    let cols = words.next()?.parse().ok()?;
    let rows = words.next()?.parse().ok()?;
    (cols > 0 && rows > 0).then_some((cols, rows))
}

fn terminal_name(buffer: &mut [u8]) -> Option<&str> {
    let len = cmd::env::read_value("TERM", buffer)?;
    let bytes = buffer.get(..len)?;
    let name = bytes.strip_suffix(b"\0").unwrap_or(bytes);
    if name.is_empty()
        || name.len() > sunset::config::MAX_TERM
        || !name.iter().all(|b| b.is_ascii_alphanumeric() || b"-+_.".contains(b))
    {
        return None;
    }
    core::str::from_utf8(name).ok()
}
