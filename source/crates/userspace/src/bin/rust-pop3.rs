use base64ct::{Base64, Encoding};
use plan9_security::md5::MD5;
use plan9_userspace::auth::dp9ik;
use plan9_userspace::auth::p9sk1::{decode_hex_key, load_key_file, NAMELEN};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const COMMAND_LIMIT: u64 = 512;
const MESSAGE_LIMIT: u64 = 32 * 1024 * 1024;
const MAILBOX_LIMIT: u64 = 512 * 1024 * 1024;
const MESSAGE_COUNT_LIMIT: usize = 4096;
const AUTH_ATTEMPT_LIMIT: usize = 5;

struct Stdio<'a> {
    input: io::StdinLock<'a>,
    output: File,
}

impl Read for Stdio<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl Write for Stdio<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.output.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

struct SessionStream<T>(BufReader<T>);

impl<T: Read> Read for SessionStream<T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl<T: Read> BufRead for SessionStream<T> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }

    fn consume(&mut self, count: usize) {
        self.0.consume(count);
    }
}

impl<T: Write> Write for SessionStream<T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.get_mut().write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.get_mut().flush()
    }
}

struct SessionState {
    attempts: usize,
    allow_password: bool,
    offer_stls: bool,
}

#[derive(PartialEq, Eq)]
enum SessionEnd {
    Closed,
    StartTls,
}

struct Message {
    uid: String,
    octets: u64,
    deleted: bool,
}

struct Mailbox {
    path: PathBuf,
    directory: File,
    messages: Vec<Message>,
}

fn open_private(path: &Path, directory: bool) -> io::Result<File> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(if directory {
            flags | libc::O_DIRECTORY
        } else {
            flags
        })
        .open(path)?;
    let metadata = file.metadata()?;
    if (!directory && !metadata.is_file())
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mail storage is not private",
        ));
    }
    Ok(file)
}

fn read_message(file: File, mut visit: impl FnMut(&[u8]) -> io::Result<bool>) -> io::Result<()> {
    if file.metadata()?.len() > MESSAGE_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message exceeds size limit",
        ));
    }
    let mut input = BufReader::new(file.take(MESSAGE_LIMIT + 1));
    let mut consumed = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let count = input.read_until(b'\n', &mut line)?;
        if count == 0 {
            return Ok(());
        }
        consumed += count as u64;
        if consumed > MESSAGE_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message exceeds size limit",
            ));
        }
        let content = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(&line);
        if !visit(content)? {
            return Ok(());
        }
    }
}

impl Mailbox {
    fn open(path: PathBuf) -> io::Result<Self> {
        let directory = open_private(&path, true)?;
        if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut messages = Vec::new();
        let mut total_octets = 0;
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry.file_name();
            if Path::new(&name).extension() != Some(OsStr::new("eml"))
                || name.as_encoded_bytes().starts_with(b".")
            {
                continue;
            }
            let uid = name
                .into_string()
                .map_err(|_| io::Error::other("invalid message UID"))?;
            if uid.len() > 70 || !uid.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err(io::Error::other("invalid message UID"));
            }
            if messages.len() == MESSAGE_COUNT_LIMIT {
                return Err(io::Error::other("mailbox has too many messages"));
            }
            let mut octets = 0;
            read_message(open_private(&entry.path(), false)?, |line| {
                octets += line.len() as u64 + 2;
                Ok(true)
            })?;
            total_octets += octets;
            if total_octets > MAILBOX_LIMIT {
                return Err(io::Error::other("mailbox exceeds size limit"));
            }
            messages.push(Message {
                uid,
                octets,
                deleted: false,
            });
        }
        messages.sort_unstable_by(|left, right| left.uid.cmp(&right.uid));
        Ok(Self {
            path,
            directory,
            messages,
        })
    }

    fn get(&self, number: usize) -> Option<&Message> {
        self.messages
            .get(number.checked_sub(1)?)
            .filter(|message| !message.deleted)
    }

    fn active(&self) -> impl Iterator<Item = (usize, &Message)> {
        self.messages
            .iter()
            .enumerate()
            .filter_map(|(index, message)| (!message.deleted).then_some((index + 1, message)))
    }

    fn totals(&self) -> (usize, u64) {
        self.active().fold((0, 0), |(count, octets), (_, message)| {
            (count + 1, octets + message.octets)
        })
    }

    fn update(&self) -> io::Result<()> {
        let mut result = Ok(());
        for message in self.messages.iter().filter(|message| message.deleted) {
            if let Err(error) = fs::remove_file(self.path.join(&message.uid)) {
                result = Err(error);
            }
        }
        self.directory.sync_all().and(result)
    }

    fn list(&self, output: &mut impl Write, args: &[&str], uidl: bool) -> io::Result<()> {
        let entry = |output: &mut dyn Write, number, message: &Message| {
            if uidl {
                write!(output, "{number} {}\r\n", message.uid)
            } else {
                write!(output, "{number} {}\r\n", message.octets)
            }
        };
        match args {
            [] => {
                output.write_all(b"+OK\r\n")?;
                for (number, message) in self.active() {
                    entry(output, number, message)?;
                }
                output.write_all(b".\r\n")
            }
            [number] => {
                if let Some((number, message)) =
                    parse_number(number).and_then(|number| Some((number, self.get(number)?)))
                {
                    output.write_all(b"+OK ")?;
                    entry(output, number, message)
                } else {
                    output.write_all(b"-ERR no such message\r\n")
                }
            }
            _ => output.write_all(b"-ERR expected at most one message number\r\n"),
        }
    }

    fn retrieve(
        &self,
        output: &mut impl Write,
        number: &str,
        mut body_lines: Option<usize>,
    ) -> io::Result<()> {
        let Some(message) = parse_number(number).and_then(|number| self.get(number)) else {
            return output.write_all(b"-ERR no such message\r\n");
        };
        let Ok(file) = open_private(&self.path.join(&message.uid), false) else {
            return output.write_all(b"-ERR cannot open message\r\n");
        };
        if body_lines.is_some() {
            output.write_all(b"+OK\r\n")?;
        } else {
            write!(output, "+OK {} octets\r\n", message.octets)?;
        }
        let mut header = true;
        read_message(file, |line| {
            if !header {
                if let Some(remaining) = &mut body_lines {
                    if *remaining == 0 {
                        return Ok(false);
                    }
                    *remaining -= 1;
                }
            } else if line.is_empty() {
                header = false;
            }
            if line.starts_with(b".") {
                output.write_all(b".")?;
            }
            output.write_all(line)?;
            output.write_all(b"\r\n")?;
            Ok(true)
        })?;
        output.write_all(b".\r\n")
    }

    fn execute(&mut self, command: &str, args: &[&str], output: &mut impl Write) -> io::Result<()> {
        match (command, args) {
            ("STAT", []) => {
                let (count, octets) = self.totals();
                write!(output, "+OK {count} {octets}\r\n")
            }
            ("LIST", _) => self.list(output, args, false),
            ("UIDL", _) => self.list(output, args, true),
            ("RETR", [number]) => self.retrieve(output, number, None),
            ("TOP", [number, lines]) => match parse_number(lines) {
                Some(lines) => self.retrieve(output, number, Some(lines)),
                None => output.write_all(b"-ERR invalid line count\r\n"),
            },
            ("DELE", [number]) => {
                let index = parse_number(number).and_then(|number| number.checked_sub(1));
                let message = index.and_then(|index| self.messages.get_mut(index));
                if let Some(message) = message.filter(|message| !message.deleted) {
                    message.deleted = true;
                    output.write_all(b"+OK marked for deletion\r\n")
                } else {
                    output.write_all(b"-ERR no such message\r\n")
                }
            }
            ("RSET", []) => {
                for message in &mut self.messages {
                    message.deleted = false;
                }
                output.write_all(b"+OK deletion marks cleared\r\n")
            }
            ("NOOP", []) => output.write_all(b"+OK\r\n"),
            _ => output.write_all(b"-ERR unsupported command or invalid arguments\r\n"),
        }
    }
}

fn parse_number(value: &str) -> Option<usize> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() < NAMELEN
        && !matches!(user, "." | "..")
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn digest(challenge: &[u8], secret: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut hash = MD5::new();
    hash.update(challenge);
    hash.update(secret);
    Zeroizing::new(hash.finalize())
}

fn authenticate(
    output: &mut impl Write,
    root: &Path,
    user: &str,
    valid: bool,
) -> io::Result<Option<Mailbox>> {
    if !valid {
        output.write_all(b"-ERR authentication failed\r\n")?;
        return Ok(None);
    }
    match Mailbox::open(root.join(user)) {
        Ok(mailbox) => {
            output.write_all(b"+OK mailbox opened\r\n")?;
            Ok(Some(mailbox))
        }
        Err(_) => {
            output.write_all(b"-ERR mailbox unavailable\r\n")?;
            Ok(None)
        }
    }
}

fn verify_password(
    key_file: &Path,
    user: &str,
    password: &[u8],
    synthetic: &[u8; 32],
) -> io::Result<bool> {
    let keys = load_key_file(key_file)?;
    let key = keys.keys.get(user).and_then(|key| key.aes.as_deref());
    let expected = key.map_or(&synthetic[..16], <[u8; 16]>::as_slice);
    let actual = Zeroizing::new(dp9ik::password_key(password));
    Ok(bool::from(expected.ct_eq(actual.as_slice())) && key.is_some() && !password.is_empty())
}

fn sasl_plain(
    output: &mut impl Write,
    root: &Path,
    key_file: &Path,
    response: &str,
    synthetic: &[u8; 32],
) -> io::Result<Option<Mailbox>> {
    if response == "*" {
        output.write_all(b"-ERR authentication cancelled\r\n")?;
        return Ok(None);
    }
    if let Ok(decoded) = Base64::decode_vec(response) {
        let decoded = Zeroizing::new(decoded);
        let fields: Vec<_> = decoded.split(|&byte| byte == 0).collect();
        if let [authorization_id, authentication_id, password] = fields.as_slice() {
            if let Ok(user) = std::str::from_utf8(authentication_id) {
                if valid_user(user) && std::str::from_utf8(password).is_ok() {
                    let valid = verify_password(key_file, user, password, synthetic)?;
                    let authorized =
                        authorization_id.is_empty() || authorization_id == authentication_id;
                    return authenticate(output, root, user, valid && authorized);
                }
            }
        }
    }
    output.write_all(b"-ERR authentication failed\r\n")?;
    Ok(None)
}

fn session(
    mut stream: impl BufRead + Write,
    root: &Path,
    key_file: &Path,
    challenge: &str,
    synthetic: &[u8; 32],
    state: &mut SessionState,
) -> io::Result<SessionEnd> {
    let mut mailbox: Option<Mailbox> = None;
    let mut pending_user = None;
    let mut pending_plain = false;
    let mut line = Zeroizing::new(Vec::new());
    loop {
        stream.flush()?;
        line.zeroize();
        if Read::by_ref(&mut stream)
            .take(COMMAND_LIMIT + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(SessionEnd::Closed);
        }
        if line.len() as u64 > COMMAND_LIMIT || !line.ends_with(b"\r\n") {
            stream.write_all(b"-ERR invalid command line\r\n")?;
            stream.flush()?;
            return Ok(SessionEnd::Closed);
        }
        let text = std::str::from_utf8(&line[..line.len() - 2]).ok();
        if std::mem::take(&mut pending_plain) {
            state.attempts += 1;
            mailbox = sasl_plain(
                &mut stream,
                root,
                key_file,
                text.unwrap_or_default(),
                synthetic,
            )?;
            if mailbox.is_none() && state.attempts >= AUTH_ATTEMPT_LIMIT {
                stream.flush()?;
                return Ok(SessionEnd::Closed);
            }
            continue;
        }
        let Some(text) = text.filter(|text| {
            text.bytes()
                .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        }) else {
            stream.write_all(b"-ERR invalid command\r\n")?;
            continue;
        };
        let mut words = text.split_ascii_whitespace();
        let command = words.next().unwrap_or_default().to_ascii_uppercase();
        let args: Vec<_> = words.collect();
        if command != "PASS" && command != "USER" {
            pending_user = None;
        }
        match (command.as_str(), args.as_slice()) {
            ("QUIT", []) => {
                let success = mailbox
                    .as_ref()
                    .is_none_or(|mailbox| mailbox.update().is_ok());
                if success {
                    stream.write_all(b"+OK goodbye\r\n")?;
                } else {
                    stream.write_all(b"-ERR mailbox update failed\r\n")?;
                }
                stream.flush()?;
                return Ok(SessionEnd::Closed);
            }
            ("CAPA", []) => {
                stream.write_all(b"+OK capability list follows\r\nTOP\r\nUIDL\r\n")?;
                if state.offer_stls && mailbox.is_none() {
                    stream.write_all(b"STLS\r\n")?;
                }
                if state.allow_password && mailbox.is_none() {
                    stream.write_all(b"USER\r\nSASL PLAIN\r\n")?;
                }
                stream.write_all(b".\r\n")?;
            }
            ("STLS", []) if state.offer_stls && mailbox.is_none() => {
                stream.write_all(b"+OK begin TLS negotiation\r\n")?;
                stream.flush()?;
                return Ok(SessionEnd::StartTls);
            }
            ("AUTH", [mechanism])
                if state.allow_password
                    && mailbox.is_none()
                    && mechanism.eq_ignore_ascii_case("PLAIN") =>
            {
                pending_plain = true;
                stream.write_all(b"+ \r\n")?;
            }
            ("AUTH", [mechanism, response])
                if state.allow_password
                    && mailbox.is_none()
                    && mechanism.eq_ignore_ascii_case("PLAIN") =>
            {
                state.attempts += 1;
                mailbox = sasl_plain(&mut stream, root, key_file, response, synthetic)?;
            }
            ("USER", [user]) if state.allow_password && mailbox.is_none() => {
                pending_user = None;
                if valid_user(user) {
                    pending_user = Some((*user).to_owned());
                    stream.write_all(b"+OK send password\r\n")?;
                } else {
                    stream.write_all(b"-ERR invalid username\r\n")?;
                }
            }
            ("USER", _) if state.allow_password && mailbox.is_none() => {
                pending_user = None;
                stream.write_all(b"-ERR invalid username\r\n")?;
            }
            ("PASS", _) if state.allow_password && mailbox.is_none() => {
                let (Some(user), Some((_, password))) = (
                    pending_user.take(),
                    text.trim_start_matches(' ').split_once(' '),
                ) else {
                    stream.write_all(b"-ERR send USER followed by PASS\r\n")?;
                    continue;
                };
                state.attempts += 1;
                let valid = verify_password(key_file, &user, password.as_bytes(), synthetic)?;
                mailbox = authenticate(&mut stream, root, &user, valid)?;
            }
            ("APOP", [user, response]) if mailbox.is_none() => {
                state.attempts += 1;
                let keys = load_key_file(key_file)?;
                let secret = keys
                    .secrets
                    .get(*user)
                    .filter(|secret| valid_user(user) && secret[0] != 0);
                let material = secret.map_or(synthetic.as_slice(), |secret| {
                    let length = secret
                        .iter()
                        .position(|&byte| byte == 0)
                        .unwrap_or(secret.len());
                    &secret[..length]
                });
                let expected = digest(challenge.as_bytes(), material);
                let valid = decode_hex_key::<16>(response)
                    .is_some_and(|response| bool::from(response.ct_eq(&*expected)));
                mailbox = authenticate(&mut stream, root, user, valid && secret.is_some())?;
            }
            _ => match &mut mailbox {
                Some(mailbox) => mailbox.execute(&command, &args, &mut stream)?,
                None => stream.write_all(b"-ERR authenticate first\r\n")?,
            },
        }
        if mailbox.is_none() && state.attempts >= AUTH_ATTEMPT_LIMIT {
            stream.flush()?;
            return Ok(SessionEnd::Closed);
        }
    }
}

fn tls_config(certificate: &Path, private_key: &Path) -> io::Result<Arc<ServerConfig>> {
    let certificates = CertificateDer::pem_file_iter(certificate)
        .map_err(io::Error::other)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let private_key = PrivateKeyDer::from_pem_reader(open_private(private_key, false)?)
        .map_err(io::Error::other)?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .map_err(io::Error::other)?;
    Ok(Arc::new(config))
}

fn run() -> io::Result<()> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let (allow_password, tls, root, keys, host) = match arguments.as_slice() {
        [option, root, keys, host] if option == "--trusted-transport" => (true, None, root, keys, host),
        [option, certificate, key, root, keys, host] if option == "--stls" => (
            false, Some(tls_config(Path::new(certificate), Path::new(key))?), root, keys, host,
        ),
        [root, keys, host] => (false, None, root, keys, host),
        _ => {
            return Err(io::Error::other(
                "usage: rust-pop3 [--trusted-transport | --stls CERT_PEM KEY_PEM] MAIL_ROOT AUTH_KEY_FILE HOSTNAME",
            ))
        }
    };
    let hostname = host
        .to_str()
        .filter(|host| {
            !host.is_empty()
                && host.len() <= 253
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        })
        .ok_or_else(|| io::Error::other("invalid POP3 hostname"))?;
    let root = Path::new(root);
    open_private(root, true)?;
    let mut random = Zeroizing::new([0u8; 48]);
    plan9_security::random::fill_secure(random.as_mut())
        .map_err(|_| io::Error::other("random source unavailable"))?;
    let (nonce, synthetic) = random.split_at(16);
    let nonce = u128::from_be_bytes(nonce.try_into().map_err(io::Error::other)?);
    let challenge = format!("<{nonce:032x}@{hostname}>");
    let keys = Path::new(keys);
    let synthetic = synthetic.try_into().map_err(io::Error::other)?;
    let mut plain = SessionStream(BufReader::new(Stdio {
        input: io::stdin().lock(),
        output: File::from(io::stdout().as_fd().try_clone_to_owned()?),
    }));
    let mut state = SessionState {
        attempts: 0,
        allow_password,
        offer_stls: tls.is_some(),
    };
    write!(plain, "+OK Plan 9 Rust POP3 {challenge}\r\n")?;
    if session(&mut plain, root, keys, &challenge, synthetic, &mut state)? == SessionEnd::StartTls {
        let tls = tls.ok_or_else(|| io::Error::other("TLS configuration unavailable"))?;
        let mut connection = ServerConnection::new(tls).map_err(io::Error::other)?;
        connection.complete_io(&mut plain)?;
        let mut secure = SessionStream(BufReader::new(StreamOwned::new(connection, plain)));
        state.allow_password = true;
        state.offer_stls = false;
        if let Err(error) = session(&mut secure, root, keys, &challenge, synthetic, &mut state) {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(());
            }
            return Err(error);
        }
        secure.0.get_mut().conn.send_close_notify();
        secure.flush()?;
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rust-pop3: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
