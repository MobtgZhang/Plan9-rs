//! Host-side namespace, NVRAM and authentication server helpers.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::os::fd::IntoRawFd;

use crate::auth::auth_proxy::{auth_proxy_full, open_local_rpc};
use crate::auth::{AuthError, AuthInfo, AuthRpc};

pub const NVREADMAX: usize = 8 * 1024;
const TICKET_PORT: u16 = 567;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewnsResult {
    pub fd: i32,
    pub orig_fd: i32,
}

/// Plan 9 namespace file operations require a native kernel.
pub fn newns(user: &str, _namespace_file: Option<&str>) -> Result<NewnsResult, AuthError> {
    if user.is_empty() || user.contains('\0') {
        return Err(AuthError::InvalidFormat);
    }
    Err(AuthError::Unsupported)
}

/// Read up to one NVRAM chunk from an actual file or device.
pub fn readnvram(path: &str, buffer: &mut [u8]) -> Result<usize, AuthError> {
    if path.is_empty() || path.contains('\0') {
        return Err(AuthError::InvalidFormat);
    }
    let size = buffer.len().min(NVREADMAX);
    let mut file = File::open(path).map_err(|_| AuthError::IoError)?;
    let mut read = 0;
    while read < size {
        match file.read(&mut buffer[read..size]) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(AuthError::IoError),
        }
    }
    Ok(read)
}

/// Connect to `tcp!host[!port]`, or use the `p9auth.<domain>` DNS fallback.
/// The caller owns the returned descriptor.
pub fn authdial(address: Option<&str>, domain: &str) -> Result<i32, AuthError> {
    let host;
    let (destination, port) = match address {
        Some(address) => {
            let mut fields = address.split('!');
            if fields.next() != Some("tcp") {
                return Err(AuthError::InvalidFormat);
            }
            let destination = fields.next().filter(|name| !name.is_empty())
                .ok_or(AuthError::InvalidFormat)?;
            let port = match fields.next() {
                None | Some("ticket") => TICKET_PORT,
                Some(port) => port.parse::<u16>().ok().filter(|&port| port != 0)
                    .ok_or(AuthError::InvalidFormat)?,
            };
            if fields.next().is_some() {
                return Err(AuthError::InvalidFormat);
            }
            (destination, port)
        }
        None => {
            if domain.is_empty() || !domain.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
            }) {
                return Err(AuthError::InvalidFormat);
            }
            host = format!("p9auth.{domain}");
            (host.as_str(), TICKET_PORT)
        }
    };
    TcpStream::connect((destination, port)).map(IntoRawFd::into_raw_fd)
        .map_err(|_| AuthError::IoError)
}

/// Format a NUL-terminated Plan 9 attribute list.
pub fn userpasswd(user: &str, password: Option<&str>, domain: &str) -> Result<Vec<u8>, AuthError> {
    if user.is_empty() || [user, password.unwrap_or(""), domain].iter().any(|part| part.contains('\0')) {
        return Err(AuthError::InvalidFormat);
    }
    let domain = if domain.is_empty() { "plan9" } else { domain };
    let mut key = format!("proto=p9any role=client user={} dom={}", quote(user), quote(domain));
    if let Some(password) = password {
        key.push_str(" !password=");
        key.push_str(&quote(password));
    }
    key.push('\0');
    Ok(key.into_bytes())
}

fn quote(value: &str) -> String {
    if value.is_empty() || value.chars().any(|character| character.is_whitespace() || character == '\'') {
        format!("'{}'", value.replace('\'', "''"))
    } else {
        value.to_owned()
    }
}

pub fn userpasswd_default(user: &str, password: Option<&str>) -> Result<Vec<u8>, AuthError> {
    userpasswd(user, password, "plan9")
}

pub fn factotum_rpc() -> Result<AuthRpc, AuthError> {
    open_local_rpc()
}

pub fn auth_via_factotum(params: &str) -> Result<AuthInfo, AuthError> {
    auth_proxy_full::<fn(&[u8]) -> i32>(-1, None, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::os::fd::FromRawFd;

    #[test]
    fn reports_unsupported_host_namespace() {
        assert_eq!(newns("glenda", None), Err(AuthError::Unsupported));
        assert_eq!(newns("", None), Err(AuthError::InvalidFormat));
    }

    #[test]
    fn reads_real_nvram_bytes_and_eof() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let expected = std::fs::read(path).unwrap();
        let mut buffer = [0; NVREADMAX * 2];
        let read = readnvram(path, &mut buffer).unwrap();
        assert_eq!(read, expected.len().min(NVREADMAX));
        assert_eq!(&buffer[..read], &expected[..read]);
        assert_eq!(readnvram("", &mut buffer), Err(AuthError::InvalidFormat));
        assert_eq!(readnvram("/dev/null", &mut buffer), Ok(0));
    }

    #[test]
    fn authdial_opens_tcp_and_returns_owned_descriptor() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("tcp!127.0.0.1!{}", listener.local_addr().unwrap().port());
        let mut client = unsafe { TcpStream::from_raw_fd(authdial(Some(&address), "").unwrap()) };
        listener.accept().unwrap().0.write_all(b"hello").unwrap();
        let mut message = [0; 5];
        client.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"hello");
        assert_eq!(authdial(Some("tcp!host!0"), ""), Err(AuthError::InvalidFormat));
    }

    #[test]
    fn quotes_attributes_without_exposing_the_password_as_public() {
        assert_eq!(
            userpasswd("a b", Some("it's a secret"), "domain").unwrap(),
            b"proto=p9any role=client user='a b' dom=domain !password='it''s a secret'\0",
        );
        assert_eq!(userpasswd_default("glenda", None).unwrap(),
                   b"proto=p9any role=client user=glenda dom=plan9\0");
        assert_eq!(userpasswd("user\0", None, ""), Err(AuthError::InvalidFormat));
    }
}
