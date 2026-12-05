use plan9_userspace::auth::{dp9ik, p9sk1};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(5);

fn response(stream: &mut TcpStream) -> io::Result<()> {
    let mut status = [0];
    stream.read_exact(&mut status)?;
    match status[0] {
        p9sk1::AUTH_OK => Ok(()),
        p9sk1::AUTH_ERR => {
            let mut message = [0; 64];
            stream.read_exact(&mut message)?;
            let end = message
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(message.len());
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                String::from_utf8_lossy(&message[..end]).into_owned(),
            ))
        }
        _ => Err(io::Error::other("unexpected authentication response")),
    }
}

fn change_password(
    address: SocketAddr,
    user: &str,
    domain: &str,
    old: &[u8],
    new: &[u8],
    secret: Option<&[u8]>,
    legacy: bool,
) -> io::Result<()> {
    if user.is_empty()
        || user.len() >= p9sk1::NAMELEN
        || user.contains('\0')
        || domain.len() >= p9sk1::DOMLEN
        || domain.contains('\0')
        || [old, new]
            .iter()
            .any(|field| field.len() >= dp9ik::PASSWORD_LEN || field.contains(&0))
        || secret.is_some_and(|field| field.len() >= 32 || field.contains(&0))
        || (new.is_empty() && secret.is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid user, domain, or password length",
        ));
    }
    let mut challenge = [0; p9sk1::CHALLEN];
    plan9_security::random::fill_secure(&mut challenge)
        .map_err(|_| io::Error::other("random source unavailable"))?;
    let mut request = [0; p9sk1::TICKREQLEN];
    request[0] = p9sk1::AUTH_PASS;
    request[29..29 + domain.len()].copy_from_slice(domain.as_bytes());
    request[77..85].copy_from_slice(&challenge);
    request[113..113 + user.len()].copy_from_slice(user.as_bytes());

    let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;

    let mut body = Zeroizing::new([0; dp9ik::PASSWORD_REQUEST_BODY]);
    body[..old.len()].copy_from_slice(old);
    body[dp9ik::PASSWORD_LEN..dp9ik::PASSWORD_LEN + new.len()].copy_from_slice(new);
    if let Some(secret) = secret {
        let offset = 2 * dp9ik::PASSWORD_LEN;
        body[offset] = 1;
        body[offset + 1..offset + 1 + secret.len()].copy_from_slice(secret);
    }
    if legacy {
        use plan9_userspace::auth::crypto::passtokey;
        stream.write_all(&request)?;
        response(&mut stream)?;
        let mut wire = [0; p9sk1::TICKETLEN];
        stream.read_exact(&mut wire)?;
        let key = Zeroizing::new(passtokey(old));
        let ticket = p9sk1::verify_ticket(&key, p9sk1::AUTH_TP, &challenge, wire)
            .ok()
            .filter(|ticket| ticket.client == user && ticket.server == user)
            .ok_or_else(invalid_password)?;
        let session = Zeroizing::new(ticket.session_key);
        stream.write_all(p9sk1::seal_password_request(&session, &body).as_ref())?;
        return response(&mut stream);
    }

    request[0] = dp9ik::AUTH_PAK;
    let key = Zeroizing::new(dp9ik::password_key(old));
    let pak = dp9ik::Pak::start(user, &key, true).map_err(io::Error::other)?;
    stream.write_all(&request)?;
    stream.write_all(pak.public())?;
    response(&mut stream)?;
    let mut peer = [0; dp9ik::PAK_PUBLIC_LEN];
    stream.read_exact(&mut peer)?;
    let key = pak.finish(&peer).map_err(io::Error::other)?;
    request[0] = p9sk1::AUTH_PASS;
    stream.write_all(&request)?;
    response(&mut stream)?;
    let mut wire = [0; dp9ik::TICKET_LEN];
    stream.read_exact(&mut wire)?;
    let ticket = dp9ik::Ticket::open(&key, p9sk1::AUTH_TP, &challenge, wire)
        .ok()
        .filter(|ticket| ticket.user == user && ticket.server_user == user)
        .ok_or_else(invalid_password)?;
    let request = dp9ik::seal_password_request(&ticket.key, &body).map_err(io::Error::other)?;
    stream.write_all(&request)?;
    response(&mut stream)
}

fn invalid_password() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "authentication failed")
}

#[cfg(unix)]
fn without_echo(
    fd: std::os::fd::RawFd,
    read: impl FnOnce() -> io::Result<usize>,
) -> io::Result<usize> {
    let mut previous = std::mem::MaybeUninit::uninit();
    if unsafe { libc::tcgetattr(fd, previous.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let previous = unsafe { previous.assume_init() };
    let mut settings = previous;
    settings.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let result = read();
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &previous) } != 0 {
        return Err(io::Error::last_os_error());
    }
    eprintln!();
    result
}

fn read_password(input: &mut io::StdinLock<'_>, prompt: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut password = Zeroizing::new(Vec::new());
    let size = if input.is_terminal() {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            eprint!("{prompt}");
            io::stderr().flush()?;
            without_echo(input.as_raw_fd(), || {
                input.take(64).read_until(b'\n', &mut password)
            })?
        }
        #[cfg(not(unix))]
        return Err(io::Error::other("read passwords from redirected stdin"));
    } else {
        input.take(64).read_until(b'\n', &mut password)?
    };
    if size == 0 || size == 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing or overlong password",
        ));
    }
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    Ok(password)
}

fn run(arguments: &[String]) -> io::Result<()> {
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, "usage: passwd [-1] [-s] ADDRESS USER [DOMAIN]");
    let mut arguments = arguments;
    let mut legacy = false;
    let mut change_secret = false;
    while let Some((option, remaining)) = arguments.split_first().filter(|(option, _)| option.starts_with('-')) {
        match option.as_str() {
            "-1" if !legacy => legacy = true,
            "-s" if !change_secret => change_secret = true,
            _ => return Err(usage()),
        }
        arguments = remaining;
    }
    let [address, user, options @ ..] = arguments else { return Err(usage()) };
    if options.len() > 1 { return Err(usage()); }
    let address = address.parse().map_err(io::Error::other)?;
    let mut input = io::stdin().lock();
    let old = read_password(&mut input, "Old password: ")?;
    let new = read_password(&mut input, "New password: ")?;
    if input.is_terminal() && *new != *read_password(&mut input, "Confirm password: ")? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passwords do not match",
        ));
    }
    let secret = if change_secret {
        let secret = read_password(&mut input, "New Inferno/POP secret: ")?;
        if input.is_terminal() && *secret != *read_password(&mut input, "Confirm Inferno/POP secret: ")? {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "secrets do not match"));
        }
        Some(secret)
    } else {
        None
    };
    change_password(
        address,
        user,
        options.first().map_or("", String::as_str),
        &old,
        &new,
        secret.as_ref().map(|secret| secret.as_slice()),
        legacy,
    )
}

pub fn main() {
    if let Err(error) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("passwd: {error}");
        std::process::exit(1);
    }
}
