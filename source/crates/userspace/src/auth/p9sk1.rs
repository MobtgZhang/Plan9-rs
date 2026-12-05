use crate::auth::crypto::{decrypt, encrypt, DesKey};
use crate::auth::AuthError;

pub const CHALLEN: usize = 8;
pub const NAMELEN: usize = 28;
pub const DOMLEN: usize = 48;
pub const TICKREQLEN: usize = 141;
pub const TICKETLEN: usize = 72;
pub const AUTHENTLEN: usize = 13;
pub const NETCHLEN: usize = 16;
pub const VNC_CHALLENGE_LEN: usize = 16;
pub const AUTH_TREQ: u8 = 1;
pub const AUTH_CHAL: u8 = 2;
pub const AUTH_PASS: u8 = 3;
pub const AUTH_OK: u8 = 4;
pub const AUTH_ERR: u8 = 5;
pub const AUTH_APOP: u8 = 7;
pub const AUTH_OK_VAR: u8 = 9;
pub const AUTH_CHAP: u8 = 10;
pub const AUTH_CRAM: u8 = 12;
pub const AUTH_VNC: u8 = 14;
pub const AUTH_TS: u8 = 64;
pub const AUTH_TC: u8 = 65;
pub const AUTH_AS: u8 = 66;
pub const AUTH_AC: u8 = 67;
pub const AUTH_TP: u8 = 68;
pub const PASSWORD_REQUEST_LEN: usize = 1 + super::dp9ik::PASSWORD_REQUEST_BODY;

#[derive(PartialEq, Eq)]
pub struct TicketRequest<'a> {
    pub auth_id: &'a str,
    pub domain: &'a str,
    pub challenge: [u8; CHALLEN],
    pub host_id: &'a str,
    pub user: &'a str,
}

impl<'a> TicketRequest<'a> {
    pub fn from_server(wire: &'a [u8; TICKREQLEN], user: &'a str) -> Result<Self, AuthError> {
        Self::from_server_with_kind(wire, user, AUTH_TREQ)
    }

    pub fn from_server_with_kind(
        wire: &'a [u8; TICKREQLEN],
        user: &'a str,
        kind: u8,
    ) -> Result<Self, AuthError> {
        if wire[0] != kind {
            return Err(AuthError::InvalidFormat);
        }
        Ok(Self {
            auth_id: decode_name(&wire[1..29])?,
            domain: decode_name(&wire[29..77])?,
            challenge: wire[77..85].try_into().unwrap(),
            host_id: user,
            user,
        })
    }

    pub fn decode(wire: &'a [u8; TICKREQLEN]) -> Result<Self, AuthError> {
        Self::decode_with_kind(wire, AUTH_TREQ)
    }

    pub fn decode_with_kind(wire: &'a [u8; TICKREQLEN], kind: u8) -> Result<Self, AuthError> {
        Self::decode_fields(wire, kind, decode_name)
    }

    pub fn decode_mail(wire: &'a [u8; TICKREQLEN], kind: u8) -> Result<Self, AuthError> {
        Self::decode_fields(wire, kind, |field| {
            if field.first() == Some(&0) {
                Ok("")
            } else {
                decode_name(field)
            }
        })
    }

    fn decode_fields(
        wire: &'a [u8; TICKREQLEN],
        kind: u8,
        decode: impl Fn(&'a [u8]) -> Result<&'a str, AuthError>,
    ) -> Result<Self, AuthError> {
        if wire[0] != kind {
            return Err(AuthError::ProtocolError);
        }
        Ok(Self {
            auth_id: decode(&wire[1..29])?,
            domain: decode(&wire[29..77])?,
            challenge: wire[77..85].try_into().unwrap(),
            host_id: decode(&wire[85..113])?,
            user: decode(&wire[113..141])?,
        })
    }

    pub fn encode_server(
        auth_id: &str,
        domain: &str,
        challenge: &[u8; CHALLEN],
    ) -> Result<[u8; TICKREQLEN], AuthError> {
        let mut wire = [0; TICKREQLEN];
        wire[0] = AUTH_TREQ;
        encode_name(&mut wire[1..29], auth_id)?;
        encode_name(&mut wire[29..77], domain)?;
        wire[77..85].copy_from_slice(challenge);
        Ok(wire)
    }

    pub fn encode(&self) -> Result<[u8; TICKREQLEN], AuthError> {
        let mut wire = Self::encode_server(self.auth_id, self.domain, &self.challenge)?;
        encode_name(&mut wire[85..113], self.host_id)?;
        encode_name(&mut wire[113..141], self.user)?;
        Ok(wire)
    }

    pub fn encode_mail(&self, kind: u8) -> Result<[u8; TICKREQLEN], AuthError> {
        if !matches!(kind, AUTH_APOP | AUTH_CHAP | AUTH_CRAM | AUTH_CHAL | AUTH_VNC | super::dp9ik::AUTH_PAK)
            || !self.auth_id.is_empty()
        {
            return Err(AuthError::InvalidFormat);
        }
        let mut wire = [0; TICKREQLEN];
        wire[0] = kind;
        encode_name(&mut wire[29..77], self.domain)?;
        wire[77..85].copy_from_slice(&self.challenge);
        encode_name(&mut wire[85..113], self.host_id)?;
        if !self.user.is_empty() {
            encode_name(&mut wire[113..141], self.user)?;
        }
        Ok(wire)
    }
}

pub fn network_response(key: &DesKey, challenge: u32) -> Option<[u8; 8]> {
    let text = challenge.to_string();
    if text.len() >= 8 {
        return None;
    }
    let mut block = [0; 8];
    block[..text.len()].copy_from_slice(text.as_bytes());
    encrypt(key, &mut block);
    let hex = b"0123456789abcdef";
    Some(core::array::from_fn(|index| {
        let byte = block[index / 2];
        hex[(if index % 2 == 0 { byte >> 4 } else { byte & 0xf }) as usize]
    }))
}

pub fn vnc_response(password: &[u8], challenge: &[u8; VNC_CHALLENGE_LEN]) -> [u8; VNC_CHALLENGE_LEN] {
    let mut key = zeroize::Zeroizing::new([0; 8]);
    for (byte, source) in key.iter_mut().zip(password) {
        *byte = source.reverse_bits();
    }
    let cipher = plan9_security::des::DesCipher::new(&key);
    let mut result = [0; VNC_CHALLENGE_LEN];
    for (source, destination) in challenge.chunks_exact(8).zip(result.chunks_exact_mut(8)) {
        cipher.encrypt_block(source.try_into().unwrap(), destination.try_into().unwrap());
    }
    result
}

pub fn chap_digest(id: u8, secret: &[u8], challenge: &[u8; CHALLEN]) -> [u8; 16] {
    let mut digest = plan9_security::md5::MD5::new();
    digest.update(&[id]);
    digest.update(secret);
    digest.update(challenge);
    digest.finalize()
}

pub fn create_authenticator(key: &DesKey, kind: u8, challenge: &[u8; CHALLEN]) -> [u8; AUTHENTLEN] {
    let mut wire = [0; AUTHENTLEN];
    wire[0] = kind;
    wire[1..1 + CHALLEN].copy_from_slice(challenge);
    encrypt(key, &mut wire);
    wire
}

pub fn verify_authenticator(
    key: &DesKey,
    kind: u8,
    challenge: &[u8; CHALLEN],
    wire: &[u8; AUTHENTLEN],
) -> bool {
    difference(wire, &create_authenticator(key, kind, challenge)) == 0
}

#[cfg(unix)]
#[derive(Clone)]
pub struct Credential {
    pub des: Option<zeroize::Zeroizing<DesKey>>,
    pub aes: Option<zeroize::Zeroizing<super::dp9ik::AesKey>>,
}

#[cfg(unix)]
pub fn decode_hex_key<const SIZE: usize>(encoded: &str) -> Option<zeroize::Zeroizing<[u8; SIZE]>> {
    if encoded.len() != SIZE * 2 || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = zeroize::Zeroizing::new([0; SIZE]);
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(key)
}

#[cfg(unix)]
pub fn load_keys(
    path: impl AsRef<std::path::Path>,
) -> std::io::Result<std::collections::HashMap<String, Credential>> {
    load_key_file(path).map(|file| file.keys)
}

#[cfg(unix)]
#[derive(Clone)]
pub struct KeyFile {
    pub keys: std::collections::HashMap<String, Credential>,
    pub secrets: std::collections::HashMap<String, zeroize::Zeroizing<[u8; 32]>>,
}

#[cfg(unix)]
pub fn load_key_file(path: impl AsRef<std::path::Path>) -> std::io::Result<KeyFile> {
    read_key_file(std::fs::File::open(path)?)
}

#[cfg(unix)]
pub fn read_key_file(file: std::fs::File) -> std::io::Result<KeyFile> {
    use std::collections::HashMap;
    use std::io::{self, BufRead, BufReader};
    use std::os::unix::fs::MetadataExt;
    use zeroize::Zeroizing;

    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "key file must be private and owned by the server user",
        ));
    }
    let mut keys = HashMap::new();
    let mut secrets = HashMap::new();
    for line in BufReader::new(file).lines() {
        let line = Zeroizing::new(line?);
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected unique user, 14 or 32 hex digits per key, and optional secret=",
            )
        };
        let name = fields.next().ok_or_else(invalid)?;
        let encoded = fields.next().ok_or_else(invalid)?;
        if name.len() >= NAMELEN || name.contains(['\0', '\'']) {
            return Err(invalid());
        }
        let mut credential = Credential {
            des: None,
            aes: None,
        };
        for encoded in std::iter::once(encoded).chain(fields) {
            if let Some(encoded) = encoded.strip_prefix("secret=") {
                let secret = decode_hex_key::<32>(encoded).ok_or_else(invalid)?;
                if secret[31] != 0 || secrets.insert(name.into(), secret).is_some() {
                    return Err(invalid());
                }
                continue;
            }
            match encoded.len() {
                14 if credential.des.is_none() => {
                    credential.des = Some(decode_hex_key(encoded).ok_or_else(invalid)?)
                }
                32 if credential.aes.is_none() => {
                    let key = decode_hex_key(encoded).ok_or_else(invalid)?;
                    if *key == [0; 16] {
                        return Err(invalid());
                    }
                    credential.aes = Some(key);
                }
                _ => return Err(invalid()),
            }
        }
        if (credential.des.is_none() && credential.aes.is_none())
            || keys.insert(name.into(), credential).is_some()
        {
            return Err(invalid());
        }
    }
    if keys.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "key file is empty",
        ));
    }
    Ok(KeyFile { keys, secrets })
}

pub struct Ticket {
    pub challenge: [u8; CHALLEN],
    pub client: String,
    pub server: String,
    pub session_key: DesKey,
}

pub fn create_ticket(
    key: &DesKey,
    kind: u8,
    ticket: &Ticket,
) -> Result<[u8; TICKETLEN], AuthError> {
    if !matches!(kind, AUTH_TC | AUTH_TS | AUTH_TP) {
        return Err(AuthError::InvalidFormat);
    }
    let mut wire = [0; TICKETLEN];
    wire[0] = kind;
    wire[1..9].copy_from_slice(&ticket.challenge);
    encode_name(&mut wire[9..37], &ticket.client)?;
    encode_name(&mut wire[37..65], &ticket.server)?;
    wire[65..].copy_from_slice(&ticket.session_key);
    encrypt(key, &mut wire);
    Ok(wire)
}

pub fn verify_ticket(
    key: &DesKey,
    expected_kind: u8,
    expected_challenge: &[u8; CHALLEN],
    mut wire: [u8; TICKETLEN],
) -> Result<Ticket, AuthError> {
    decrypt(key, &mut wire);
    if !matches!(expected_kind, AUTH_TC | AUTH_TS | AUTH_TP)
        || (wire[0] ^ expected_kind) | difference(&wire[1..9], expected_challenge) != 0
    {
        return Err(AuthError::AuthFailed);
    }
    Ok(Ticket {
        challenge: *expected_challenge,
        client: decode_name(&wire[9..37])?.into(),
        server: decode_name(&wire[37..65])?.into(),
        session_key: wire[65..].try_into().unwrap(),
    })
}

pub fn seal_password_request(
    key: &DesKey,
    body: &[u8; super::dp9ik::PASSWORD_REQUEST_BODY],
) -> zeroize::Zeroizing<[u8; PASSWORD_REQUEST_LEN]> {
    let mut wire = zeroize::Zeroizing::new([0; PASSWORD_REQUEST_LEN]);
    wire[0] = AUTH_PASS;
    wire[1..].copy_from_slice(body);
    encrypt(key, wire.as_mut());
    wire
}

pub fn open_password_request<'wire>(
    key: &DesKey,
    wire: &'wire mut [u8; PASSWORD_REQUEST_LEN],
) -> Result<&'wire [u8; super::dp9ik::PASSWORD_REQUEST_BODY], AuthError> {
    decrypt(key, wire);
    if wire[0] != AUTH_PASS {
        return Err(AuthError::AuthFailed);
    }
    Ok(wire[1..].try_into().unwrap())
}

pub(crate) fn difference(left: &[u8], right: &[u8]) -> u8 {
    left.iter()
        .zip(right)
        .fold(0, |diff, (left, right)| diff | (left ^ right))
}

pub(crate) fn decode_name(field: &[u8]) -> Result<&str, AuthError> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(AuthError::InvalidFormat)?;
    if end == 0 {
        return Err(AuthError::InvalidFormat);
    }
    std::str::from_utf8(&field[..end]).map_err(|_| AuthError::InvalidFormat)
}

pub(crate) fn encode_name(field: &mut [u8], name: &str) -> Result<(), AuthError> {
    if name.is_empty() || name.len() >= field.len() || name.contains('\0') {
        return Err(AuthError::InvalidFormat);
    }
    field[..name.len()].copy_from_slice(name.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::crypto::passtokey;

    #[test]
    fn plan9port_des_password_vectors() {
        for (password, expected) in [
            (&b""[..], [0x00, 0x10, 0x08, 0x04, 0x02, 0x81, 0x40]),
            (b"abcdefghijk", [0xdb, 0x15, 0x3e, 0x4b, 0xc0, 0x99, 0xe8]),
            (
                b"ticket-long-password",
                [0x84, 0x4c, 0x19, 0x7d, 0x36, 0x5c, 0xe7],
            ),
            (
                b"01234567890123456789012345678",
                [0x7a, 0xf5, 0x87, 0xe6, 0xa8, 0xa9, 0x32],
            ),
        ] {
            assert_eq!(passtokey(password), expected);
        }
    }

    #[test]
    fn plan9port_encrypted_ticket_vector() {
        let key = passtokey(b"ticket-long-password");
        let ticket = Ticket {
            challenge: *b"12345678",
            client: "alice".into(),
            server: "bob".into(),
            session_key: *b"ABCDEFG",
        };
        let wire = create_ticket(&key, AUTH_TS, &ticket).unwrap();
        let hex: String = wire.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            concat!(
                "9544f5409125db61dc5d66c39a7d113e4ad45937141338242451c4c0d5cc1f162",
                "15ca86ca9ae177f8391849b42786a0195367420209ad5356bd55188ab3b74eae30",
                "c8b1f6090be19",
            )
        );
        let decoded = verify_ticket(&key, AUTH_TS, &ticket.challenge, wire).unwrap();
        assert_eq!(decoded.client, ticket.client);
        assert_eq!(decoded.server, ticket.server);
        assert_eq!(decoded.session_key, ticket.session_key);
        assert!(verify_ticket(&key, AUTH_TS, b"87654321", wire).is_err());
    }
}
