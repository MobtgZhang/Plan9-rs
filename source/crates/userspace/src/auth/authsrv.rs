use plan9_userspace::auth::crypto::{passtokey, DesKey};
use plan9_userspace::auth::dp9ik::{self, Pak, SessionKey, AUTH_PAK, PAK_PUBLIC_LEN};
use plan9_userspace::auth::p9sk1::{
    self, create_ticket, Credential, KeyFile, Ticket, TicketRequest, AUTH_ERR, AUTH_OK, AUTH_PASS, AUTH_TC,
    AUTH_TP, AUTH_TREQ, AUTH_TS, NAMELEN, TICKETLEN, TICKREQLEN,
};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[path = "authsrv/store.rs"]
mod store;
#[path = "authsrv/mail.rs"]
mod mail;
use store::KeyStore;

const MAX_CONNECTIONS: usize = 32;
type Credentials = HashMap<String, Credential>;

#[derive(Default)]
struct Delegation {
    allow: HashSet<String>,
    deny: HashSet<String>,
}

#[derive(Default)]
struct TicketPolicy {
    domain: Option<String>,
    delegation: HashMap<String, Delegation>,
}

impl TicketPolicy {
    fn load(domain: Option<String>, path: Option<&str>) -> io::Result<Self> {
        let mut policy = Self {
            domain,
            ..Self::default()
        };
        if let Some(path) = path {
            let file = File::open(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.mode() & 0o022 != 0
                || metadata.uid() != unsafe { libc::geteuid() }
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "delegation file must be owned by the server user and writable only by its owner",
                ));
            }
            policy.delegation = Self::parse_delegation(BufReader::new(file))?;
        }
        Ok(policy)
    }

    fn parse_delegation(input: impl BufRead) -> io::Result<HashMap<String, Delegation>> {
        let mut rules = HashMap::<String, Delegation>::new();
        let mut speaker: Option<String> = None;
        for (index, line) in input.lines().enumerate() {
            let line = line?;
            let content = line.split_once('#').map_or(line.as_str(), |(text, _)| text);
            let mut fields = content.split_whitespace().peekable();
            if fields.peek().is_none() {
                continue;
            }
            let invalid = || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid delegation entry at line {}", index + 1),
                )
            };
            let valid_name = |name: &str| {
                !name.is_empty()
                    && name.len() < NAMELEN
                    && !name.contains(['\0', '\'', '"', '=', '*', '!'])
            };
            if !content.starts_with(char::is_whitespace) {
                let name = fields
                    .next()
                    .unwrap()
                    .strip_prefix("hostid=")
                    .filter(|name| valid_name(name))
                    .ok_or_else(invalid)?;
                speaker = Some(name.to_owned());
            }
            let rule = rules
                .entry(speaker.clone().ok_or_else(invalid)?)
                .or_default();
            for field in fields {
                let user = field.strip_prefix("uid=").ok_or_else(invalid)?;
                if let Some(denied) = user.strip_prefix('!') {
                    if !valid_name(denied) {
                        return Err(invalid());
                    }
                    rule.deny.insert(denied.to_owned());
                } else {
                    if user != "*" && !valid_name(user) {
                        return Err(invalid());
                    }
                    rule.allow.insert(user.to_owned());
                }
            }
        }
        Ok(rules)
    }

    fn authorizes(&self, request: &TicketRequest<'_>) -> bool {
        self.domain
            .as_deref()
            .is_none_or(|domain| request.domain == domain)
            && (request.host_id == request.user
                || self.delegation.get(request.host_id).is_some_and(|rule| {
                    !rule.deny.contains(request.user)
                        && (rule.allow.contains("*") || rule.allow.contains(request.user))
                }))
    }
}

fn random<const SIZE: usize>() -> io::Result<Zeroizing<[u8; SIZE]>> {
    let mut material = Zeroizing::new([0; SIZE]);
    plan9_security::random::fill_secure(material.as_mut())
        .map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(material)
}

fn issue_tickets(
    request: TicketRequest<'_>,
    keys: &Credentials,
    policy: &TicketPolicy,
) -> io::Result<[u8; 1 + 2 * TICKETLEN]> {
    let material = random::<21>()?;
    let des_key = |user| keys.get(user).and_then(|key| key.des.as_deref());
    let (server_key, client_key): (&DesKey, &DesKey) = match (
        policy.authorizes(&request),
        des_key(request.auth_id),
        des_key(request.host_id),
    ) {
        (true, Some(server), Some(client)) => (server, client),
        _ => (
            material[..7].try_into().unwrap(),
            material[7..14].try_into().unwrap(),
        ),
    };
    let ticket = Ticket {
        challenge: request.challenge,
        client: request.user.into(),
        server: request.user.into(),
        session_key: material[14..].try_into().unwrap(),
    };
    let mut response = [0; 1 + 2 * TICKETLEN];
    response[0] = AUTH_OK;
    let client = create_ticket(client_key, AUTH_TC, &ticket).map_err(io::Error::other)?;
    let server = create_ticket(server_key, AUTH_TS, &ticket).map_err(io::Error::other)?;
    response[1..1 + TICKETLEN].copy_from_slice(&client);
    response[1 + TICKETLEN..].copy_from_slice(&server);
    Ok(response)
}

fn exchange_pak(
    stream: &mut TcpStream,
    user: &str,
    credentials: &Credentials,
    allowed: bool,
) -> io::Result<Zeroizing<SessionKey>> {
    let synthetic = random::<16>()?;
    let configured = credentials.get(user).and_then(|key| key.aes.as_deref());
    let key = match (allowed, configured) {
        (true, Some(key)) => key,
        _ => &synthetic,
    };
    let pak = Pak::start(user, key, false).map_err(io::Error::other)?;
    stream.write_all(pak.public())?;
    let mut peer = [0; PAK_PUBLIC_LEN];
    stream.read_exact(&mut peer)?;
    pak.finish(&peer).map_err(io::Error::other)
}

fn reply_error(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let mut response = [0; 65];
    response[0] = AUTH_ERR;
    response[1..1 + message.len()].copy_from_slice(message);
    stream.write_all(&response)
}

fn issue_dp9ik(
    stream: &mut TcpStream,
    request: TicketRequest<'_>,
    keys: &Credentials,
    policy: &TicketPolicy,
) -> io::Result<()> {
    let available = |user| keys.get(user).is_some_and(|key| key.aes.is_some());
    let allowed =
        policy.authorizes(&request) && available(request.auth_id) && available(request.host_id);
    stream.write_all(&[AUTH_OK])?;
    let server = exchange_pak(stream, request.auth_id, keys, allowed)?;
    let client = exchange_pak(stream, request.host_id, keys, allowed)?;
    let mut followup = [0; TICKREQLEN];
    stream.read_exact(&mut followup)?;
    if TicketRequest::decode(&followup).as_ref() != Ok(&request) {
        return reply_error(stream, b"ticket request does not match AuthPAK exchange");
    }
    let ticket = dp9ik::Ticket {
        user: request.user.into(),
        server_user: request.user.into(),
        key: random()?,
    };
    let client = ticket
        .seal(&client, AUTH_TC, &request.challenge)
        .map_err(io::Error::other)?;
    let server = ticket
        .seal(&server, AUTH_TS, &request.challenge)
        .map_err(io::Error::other)?;
    let mut response = [0; 1 + 2 * dp9ik::TICKET_LEN];
    response[0] = AUTH_OK;
    response[1..1 + dp9ik::TICKET_LEN].copy_from_slice(&client);
    response[1 + dp9ik::TICKET_LEN..].copy_from_slice(&server);
    stream.write_all(&response)
}

fn password_identity<'wire>(
    wire: &'wire [u8; TICKREQLEN],
    policy: &TicketPolicy,
) -> Option<(&'wire str, [u8; 8])> {
    fn field(bytes: &[u8]) -> Option<&str> {
        let end = bytes.iter().position(|&byte| byte == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }

    let domain = field(&wire[29..77])?;
    let account = field(&wire[113..])?;
    if wire[1] != 0
        || wire[85] != 0
        || account.is_empty()
        || (!domain.is_empty()
            && policy
                .domain
                .as_deref()
                .is_some_and(|expected| domain != expected))
    {
        return None;
    }
    Some((account, wire[77..85].try_into().unwrap()))
}

fn change_password(
    stream: &mut TcpStream,
    original: &[u8; TICKREQLEN],
    snapshot: &KeyFile,
    store: &KeyStore,
    policy: &TicketPolicy,
) -> io::Result<()> {
    let Some((user, challenge)) = password_identity(original, policy) else {
        return reply_error(stream, b"invalid password change request");
    };
    let previous = snapshot.keys.get(user);
    let session = if original[0] == AUTH_PAK {
        stream.write_all(&[AUTH_OK])?;
        let pak = exchange_pak(stream, user, &snapshot.keys, true)?;
        let mut followup = [0; TICKREQLEN];
        stream.read_exact(&mut followup)?;
        if followup[0] != AUTH_PASS || followup[1..] != original[1..] {
            return reply_error(stream, b"password request does not match AuthPAK exchange");
        }
        let ticket = dp9ik::Ticket {
            user: user.into(),
            server_user: user.into(),
            key: random()?,
        };
        let wire = ticket.seal(&pak, AUTH_TP, &challenge).map_err(io::Error::other)?;
        stream.write_all(&[AUTH_OK])?;
        stream.write_all(&wire)?;
        PasswordSession::Dp9ik(ticket.key)
    } else {
        let synthetic = random::<7>()?;
        let key = previous.and_then(|key| key.des.as_deref()).unwrap_or(&synthetic);
        let session = random::<7>()?;
        let ticket = Ticket {
            challenge,
            client: user.into(),
            server: user.into(),
            session_key: *session,
        };
        let wire = create_ticket(key, AUTH_TP, &ticket).map_err(io::Error::other)?;
        stream.write_all(&[AUTH_OK])?;
        stream.write_all(&wire)?;
        PasswordSession::Legacy(session)
    };

    loop {
        let Some(body) = session.read_request(stream)? else {
            return reply_error(stream, b"invalid password proof");
        };
        let read_password = |offset| {
            let field: &[u8] = &body[offset..offset + dp9ik::PASSWORD_LEN - 1];
            &field[..field
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(field.len())]
        };
        let old = read_password(0);
        let Some(previous) = previous.filter(|credential| {
            let configured = match session {
                PasswordSession::Dp9ik(_) => credential.aes.is_some(),
                PasswordSession::Legacy(_) => credential.des.is_some(),
            };
            let aes_matches = credential.aes.as_deref().is_none_or(|key| {
                bool::from(key.ct_eq(&*Zeroizing::new(dp9ik::password_key(old))))
            });
            let des_matches = credential.des.as_deref().is_none_or(|key| {
                bool::from(key.ct_eq(&*Zeroizing::new(passtokey(old))))
            });
            configured && aes_matches && des_matches
        }) else {
            return reply_error(stream, b"invalid password proof");
        };
        let secret_offset = 2 * dp9ik::PASSWORD_LEN;
        let secret = (body[secret_offset] != 0).then(|| {
            let field = &body[secret_offset + 1..][..31];
            let length = field.iter().position(|&byte| byte == 0).unwrap_or(field.len());
            let mut secret = Zeroizing::new([0; 32]);
            secret[..length].copy_from_slice(&field[..length]);
            secret
        });
        let new = read_password(dp9ik::PASSWORD_LEN);
        if new.is_empty() && secret.is_none() {
            return stream.write_all(&[AUTH_OK]);
        }
        let mut minimum = new.len();
        while minimum > 0 && new[minimum - 1] == b' ' {
            minimum -= 1;
        }
        if !new.is_empty() && minimum < 8 {
            reply_error(stream, b"password must be at least 8 bytes")?;
            continue;
        }
        let trimmed = &new[..minimum];
        if [b"change me".as_slice(), b"no passwd", b"anonymous"]
            .into_iter()
            .any(|trivial| trimmed == trivial || trimmed.iter().rev().eq(trivial.iter()))
        {
            reply_error(stream, b"trivial password")?;
            continue;
        }
        let replacement = if new.is_empty() {
            previous.clone()
        } else {
            Credential {
                des: previous.des.as_ref().map(|_| Zeroizing::new(passtokey(new))),
                aes: Some(Zeroizing::new(dp9ik::password_key(new))),
            }
        };
        match store.replace(user, snapshot, replacement, secret) {
            Ok(true) => return stream.write_all(&[AUTH_OK]),
            Ok(false) => return reply_error(stream, b"password changed during request"),
            Err(error) => {
                reply_error(stream, b"cannot save password")?;
                return Err(error);
            }
        }
    }
}

enum PasswordSession {
    Dp9ik(Zeroizing<SessionKey>),
    Legacy(Zeroizing<DesKey>),
}

impl PasswordSession {
    fn read_request(&self, stream: &mut TcpStream) -> io::Result<Option<Zeroizing<[u8; dp9ik::PASSWORD_REQUEST_BODY]>>> {
        match self {
            Self::Dp9ik(key) => {
                let mut wire = [0; dp9ik::PASSWORD_REQUEST_LEN];
                stream.read_exact(&mut wire)?;
                Ok(dp9ik::open_password_request(key, wire).ok())
            }
            Self::Legacy(key) => {
                let mut wire = Zeroizing::new([0; p9sk1::PASSWORD_REQUEST_LEN]);
                stream.read_exact(wire.as_mut())?;
                Ok(p9sk1::open_password_request(key, &mut wire).ok().map(|body| Zeroizing::new(*body)))
            }
        }
    }
}

fn serve(mut stream: TcpStream, store: &KeyStore, policy: &TicketPolicy) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    loop {
        let mut wire = [0; TICKREQLEN];
        stream.read_exact(&mut wire)?;
        let keys = store.snapshot()?;
        if wire[0] == AUTH_PASS || (wire[0] == AUTH_PAK && wire[1] == 0 && wire[85] == 0) {
            return change_password(&mut stream, &wire, &keys, store, policy);
        }
        let request = match wire[0] {
            mail::AUTH_APOP | mail::AUTH_CHAP | mail::AUTH_CRAM | mail::AUTH_CHAL | mail::AUTH_VNC => {
                TicketRequest::decode_mail(&wire, wire[0])
            }
            AUTH_PAK if wire[1] == 0 => TicketRequest::decode_mail(&wire, AUTH_PAK),
            kind => TicketRequest::decode_with_kind(&wire, kind),
        };
        match (wire[0], request) {
            (AUTH_TREQ, Ok(request)) => {
                stream.write_all(&issue_tickets(request, &keys.keys, policy)?)?
            }
            (AUTH_PAK, Ok(request)) if request.auth_id.is_empty() => {
                return mail::with_pak(&mut stream, &request, &keys, store, policy);
            }
            (AUTH_PAK, Ok(request)) => {
                return issue_dp9ik(&mut stream, request, &keys.keys, policy);
            }
            (mail::AUTH_APOP | mail::AUTH_CHAP | mail::AUTH_CRAM, Ok(request)) => {
                return mail::serve(&mut stream, wire[0], &request, store, policy, None);
            }
            (mail::AUTH_CHAL | mail::AUTH_VNC, Ok(request)) => {
                return mail::serve_network(&mut stream, wire[0], &request, &keys, policy, None);
            }
            _ => return reply_error(&mut stream, b"invalid or unsupported ticket request"),
        }
    }
}

fn run(arguments: &[String]) -> io::Result<()> {
    match arguments {
        [command, protocol @ ..]
            if command == "key" && (protocol.is_empty() || protocol == ["dp9ik"]) =>
        {
            let mut password = Zeroizing::new(String::new());
            io::stdin().lock().read_line(&mut password)?;
            let password = password.trim_end_matches(['\r', '\n']).as_bytes();
            let key = if protocol.is_empty() {
                passtokey(password).to_vec()
            } else {
                dp9ik::password_key(password).to_vec()
            };
            for byte in Zeroizing::new(key).iter() {
                print!("{byte:02x}");
            }
            println!();
            Ok(())
        }
        [command, address, key_file, options @ ..] if command == "server" => {
            let (positionals, delegation) = match options {
                [positionals @ .., flag, path] if flag == "--speaks-for" => {
                    (positionals, Some(path.as_str()))
                }
                positionals => (positionals, None),
            };
            if positionals.len() > 1
                || positionals
                    .first()
                    .is_some_and(|value| value.starts_with('-'))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "see authsrv --help",
                ));
            }
            let keys = Arc::new(KeyStore::open(key_file)?);
            let policy = Arc::new(TicketPolicy::load(
                positionals.first().cloned(),
                delegation,
            )?);
            let connections = Arc::new(AtomicUsize::new(0));
            let listener = TcpListener::bind(address)?;
            println!("{}", listener.local_addr()?);
            io::stdout().flush()?;
            for stream in listener.incoming() {
                let stream = stream?;
                if connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    continue;
                }
                connections.fetch_add(1, Ordering::Relaxed);
                let active = Arc::clone(&connections);
                let keys = Arc::clone(&keys);
                let policy = Arc::clone(&policy);
                if let Err(error) = std::thread::Builder::new().spawn(move || {
                    let result = serve(stream, &keys, &policy);
                    active.fetch_sub(1, Ordering::Relaxed);
                    if let Err(error) = result {
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::WouldBlock
                        ) {
                            eprintln!("authsrv: {error}");
                        }
                    }
                }) {
                    connections.fetch_sub(1, Ordering::Relaxed);
                    eprintln!("authsrv: {error}");
                }
            }
            Ok(())
        }
        arguments if arguments.is_empty() || arguments == ["--help"] => {
            println!("usage: authsrv server ADDRESS KEYFILE [DOMAIN] [--speaks-for FILE] | authsrv key [dp9ik]");
            println!("KEYFILE lines contain a user followed by its 14-digit p9sk1 and/or 32-digit dp9ik hexadecimal keys. authsrv key reads a password from stdin.");
            println!("Delegation entries have the form hostid=SPEAKER uid=USER uid=* uid=!DENIED.");
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "see authsrv --help",
        )),
    }
}

fn main() -> std::process::ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("authsrv: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plan9_userspace::auth::p9sk1::verify_ticket;

    #[test]
    fn delegation_filters_tickets_for_both_ends() {
        let policy = TicketPolicy {
            domain: Some("example".into()),
            delegation: TicketPolicy::parse_delegation(
                &b"hostid=relay uid=*\n  uid=!root\nhostid=build uid=worker # exact match\n"[..],
            )
            .unwrap(),
        };
        let keys = [("relay", 1), ("build", 2), ("files", 3)]
            .into_iter()
            .map(|(user, byte)| {
                (
                    user.to_owned(),
                    Credential {
                        des: Some(Zeroizing::new([byte; 7])),
                        aes: None,
                    },
                )
            })
            .collect();
        for (host_id, user, domain, allowed) in [
            ("relay", "relay", "example", true),
            ("relay", "worker", "example", true),
            ("relay", "root", "example", false),
            ("relay", "worker", "other", false),
            ("build", "worker", "example", true),
            ("build", "visitor", "example", false),
        ] {
            let challenge = [5; 8];
            let request = TicketRequest {
                auth_id: "files",
                domain,
                challenge,
                host_id,
                user,
            };
            assert_eq!(policy.authorizes(&request), allowed);
            let tickets = issue_tickets(request, &keys, &policy).unwrap();
            for (identity, kind, wire) in [
                (host_id, AUTH_TC, &tickets[1..1 + TICKETLEN]),
                ("files", AUTH_TS, &tickets[1 + TICKETLEN..]),
            ] {
                let key = keys[identity].des.as_deref().unwrap();
                let ticket = verify_ticket(key, kind, &challenge, wire.try_into().unwrap());
                if allowed {
                    let ticket = ticket.unwrap();
                    assert_eq!(ticket.client, user);
                    assert_eq!(ticket.server, user);
                } else {
                    assert!(ticket.is_err());
                }
            }
        }
    }

    #[test]
    fn malformed_delegation_entries_are_errors() {
        for malformed in [
            "  uid=*",
            "hostid= uid=*",
            "hostid=relay uid=!",
            "hostid=relay user=*",
        ] {
            assert!(TicketPolicy::parse_delegation(malformed.as_bytes()).is_err());
        }
    }
}
