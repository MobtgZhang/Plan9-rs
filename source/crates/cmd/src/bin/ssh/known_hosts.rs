use alloc::{format, string::String};
use base64ct::{Base64, Encoding};
use cmd::{passwd_cmd, syscall};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sunset::ssh_key::{HashAlg, PublicKey};
use sunset::PubKey;

use super::client_config::{expand_home, matches_list};
use super::common::{c_string, protocol, read_optional_file, write_all, File, Result};

const MAX_BYTES: usize = 128 * 1024;

#[derive(PartialEq, Eq)]
enum Status {
    Trusted,
    Unknown,
    Changed,
    Revoked,
}

pub struct KnownHosts {
    path: String,
    default_dir: Option<String>,
    host: String,
    prompt_fd: Option<i64>,
}

impl KnownHosts {
    pub fn new(home: &str, path: Option<&str>, host: &str, port: u16, prompt_fd: Option<i64>) -> Self {
        let directory = format!("{home}/.ssh");
        let default_path = format!("{directory}/known_hosts");
        let path = path.map_or_else(|| default_path.clone(), |path| expand_home(path, home));
        let default_dir = (path == default_path).then_some(directory);
        let host = host.to_ascii_lowercase();
        let host = if port == 22 {
            host
        } else {
            format!("[{host}]:{port}")
        };
        Self {
            path,
            default_dir,
            host,
            prompt_fd,
        }
    }

    /// Return a locally confirmed key that still needs proof of possession before saving.
    pub fn check(&self, key: &PubKey<'_>, initial_exchange: bool) -> Result<Option<PublicKey>> {
        let public_key = protocol(PublicKey::try_from(key))?;
        let contents = self.read()?;
        let status = classify(
            contents.as_deref().unwrap_or_default(),
            &self.host,
            &public_key,
        )?;
        if status == Status::Trusted {
            return Ok(None);
        }
        let fingerprint = format!("{}", public_key.fingerprint(HashAlg::Sha256));
        let Some(fd) = self.prompt_fd.filter(|_| status == Status::Unknown && initial_exchange) else {
            return Err(self.diagnostic(status, &fingerprint));
        };
        drop(contents);

        let prompt = format!(
            concat!(
                "The authenticity of host {} cannot be established.\n",
                "Server host key fingerprint is {}.\n",
                "Verify the fingerprint with the server administrator.\n",
                "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            ),
            self.host, fingerprint
        );
        let mut response = [0; 128];
        let length = passwd_cmd::read_console_line(fd, &prompt, &mut response, true)
            .ok_or("host key confirmation cancelled")?;
        let response = core::str::from_utf8(&response[..length])
            .unwrap_or_default()
            .trim();
        if response != "yes" && response != fingerprint.as_str() {
            return Err("host key confirmation declined".into());
        }
        Ok(Some(public_key))
    }

    fn read(&self) -> Result<Option<String>> {
        read_optional_file(&self.path, MAX_BYTES)?
            .map(|data| String::from_utf8(data).map_err(|_| format!("invalid file {}", self.path)))
            .transpose()
    }

    fn diagnostic(&self, status: Status, fingerprint: &str) -> String {
        let reason = match status {
            Status::Changed => "does not match the recorded host key",
            Status::Revoked => "is revoked",
            _ => "is not trusted",
        };
        format!(
            "host key {fingerprint} {reason} for {} in {}",
            self.host, self.path
        )
    }

    pub fn record(&self, key: &PublicKey) -> Result<()> {
        let path = c_string(&self.path)?;
        if let Some(directory) = &self.default_dir {
            let name = c_string(directory)?;
            let fd = syscall::create3(
                name.as_ptr(),
                syscall::OREAD | syscall::OEXCL | syscall::OCEXEC,
                syscall::DMDIR | 0o700,
            );
            if fd >= 0 {
                syscall::close(fd);
            } else if fd != syscall::EEXIST {
                return Err(format!("cannot create SSH directory {directory}"));
            }
        }

        let _lock = lock(&self.path)?;
        let contents = self.read()?;
        let existing = contents.as_deref().unwrap_or_default();
        let status = classify(existing, &self.host, key)?;
        match status {
            Status::Trusted => return Ok(()),
            Status::Unknown => {}
            _ => {
                let fingerprint = format!("{}", key.fingerprint(HashAlg::Sha256));
                return Err(self.diagnostic(status, &fingerprint));
            }
        }

        let separator = if existing.is_empty() || existing.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        let key = key.to_openssh().map_err(|error| format!("{error}"))?;
        let entry = format!("{separator}{} {key}\n", self.host);
        if existing.len() + entry.len() > MAX_BYTES {
            return Err(format!("{} exceeds the known_hosts size limit", self.path));
        }

        let file = if contents.is_some() {
            File::open(&self.path, syscall::OWRITE)?
        } else {
            let fd = syscall::create3(
                path.as_ptr(),
                syscall::OWRITE | syscall::OEXCL | syscall::OCEXEC,
                0o600,
            );
            if fd < 0 {
                return Err(format!("cannot create {}", self.path));
            }
            File(fd)
        };
        if syscall::seek(file.0, 0, 2) != existing.len() as i64 {
            return Err(format!("{} changed while adding its host key", self.path));
        }
        write_all(file.0, entry.as_bytes()).map_err(|_| format!("cannot update {}", self.path))?;
        write_all(
            2,
            format!("Added host key for {} to {}.\n", self.host, self.path).as_bytes(),
        )
    }
}

fn lock(path: &str) -> Result<File> {
    let name = c_string(&format!("{path}.lock"))?;
    // create_into uses native Plan 9 modes, including removal when the descriptor closes.
    let file = File::open("/dev/null", syscall::OREAD)?;
    let mode = syscall::OWRITE | syscall::OEXCL | syscall::OCEXEC | syscall::ORCLOSE;
    for _ in 0..50 {
        match syscall::create_into(name.as_ptr(), mode, 0o600, file.0) {
            syscall::EEXIST => {
                syscall::sleep_ms(10);
            }
            fd if fd >= 0 => return Ok(file),
            _ => break,
        }
    }
    Err(format!("cannot lock {path} to save the host key"))
}

fn classify(contents: &str, host: &str, offered: &PublicKey) -> Result<Status> {
    let mut status = Status::Unknown;
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(2, char::is_whitespace);
        let first = fields.next().unwrap_or_default();
        let rest = fields.next().unwrap_or_default().trim_start();
        let (marker, hosts, key) = if first.starts_with('@') {
            let (hosts, key) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            (Some(first), hosts, key)
        } else {
            (None, first, rest)
        };
        if !matches_host(hosts, host)? {
            continue;
        }
        let mut key_fields = key.split_ascii_whitespace();
        let algorithm = key_fields.next().unwrap_or_default();
        let encoded = key_fields.next().unwrap_or_default();
        let parsed = PublicKey::from_openssh(&format!("{algorithm} {encoded}"));
        let same_key = parsed
            .as_ref()
            .is_ok_and(|key| key.key_data() == offered.key_data());
        if marker == Some("@revoked") && (same_key || parsed.is_err()) {
            return Ok(Status::Revoked);
        }
        if marker.is_none() && same_key {
            status = Status::Trusted;
        } else if status == Status::Unknown {
            status = Status::Changed;
        }
    }
    Ok(status)
}

fn matches_host(patterns: &str, host: &str) -> Result<bool> {
    if !patterns.contains('|') {
        return Ok(matches_list(patterns.split(','), host));
    }
    // OpenSSH's |1| records hash the exact host field with HMAC-SHA1.
    let invalid = "invalid hashed hostname in known_hosts";
    let (salt, hash) = patterns
        .strip_prefix("|1|")
        .and_then(|hashed| hashed.split_once('|'))
        .ok_or(invalid)?;
    let (mut salt_buf, mut hash_buf) = ([0; 20], [0; 20]);
    let salt = Base64::decode(salt, &mut salt_buf).map_err(|_| invalid)?;
    let hash = Base64::decode(hash, &mut hash_buf).map_err(|_| invalid)?;
    if salt.len() != 20 || hash.len() != 20 {
        return Err(invalid.into());
    }
    let mut mac = Hmac::<Sha1>::new_from_slice(salt).map_err(|_| invalid)?;
    mac.update(host.as_bytes());
    Ok(mac.verify_slice(hash).is_ok())
}
