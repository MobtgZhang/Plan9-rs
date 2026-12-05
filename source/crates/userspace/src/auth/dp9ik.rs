mod pak;

use super::p9sk1::{
    decode_name, encode_name, AUTH_AC, AUTH_AS, AUTH_PASS, AUTH_TC, AUTH_TP, AUTH_TS, CHALLEN,
};
use super::AuthError;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use plan9_security::hkdf::{hkdf, HashType};
use std::sync::atomic::{AtomicU32, Ordering};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use pak::{Pak, PAK_PUBLIC_LEN};

pub const AUTH_PAK: u8 = 19;
pub const NONCE_LEN: usize = 32;
const HEADER_LEN: usize = 12;
const TAG_LEN: usize = 16;
const TICKET_BODY: usize = CHALLEN + 2 * super::p9sk1::NAMELEN + NONCE_LEN;
const AUTHENTICATOR_BODY: usize = CHALLEN + NONCE_LEN;
pub const TICKET_LEN: usize = HEADER_LEN + TICKET_BODY + TAG_LEN;
pub const AUTHENTICATOR_LEN: usize = HEADER_LEN + AUTHENTICATOR_BODY + TAG_LEN;
pub const PASSWORD_LEN: usize = 28;
pub const PASSWORD_REQUEST_BODY: usize = 2 * PASSWORD_LEN + 1 + 32;
pub const PASSWORD_REQUEST_LEN: usize = HEADER_LEN + PASSWORD_REQUEST_BODY + TAG_LEN;
pub type AesKey = [u8; 16];
pub type SessionKey = [u8; 32];

pub fn password_key(password: &[u8]) -> AesKey {
    let mut key = [0; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, b"Plan 9 key derivation", 9001, &mut key);
    key
}

fn signature(kind: u8) -> Result<&'static [u8; 8], AuthError> {
    match kind {
        AUTH_TC => Ok(b"form1 Tc"),
        AUTH_TS => Ok(b"form1 Ts"),
        AUTH_AC => Ok(b"form1 Ac"),
        AUTH_AS => Ok(b"form1 As"),
        AUTH_TP => Ok(b"form1 Tp"),
        AUTH_PASS => Ok(b"form1 PR"),
        _ => Err(AuthError::InvalidFormat),
    }
}

fn seal(key: &SessionKey, kind: u8, wire: &mut [u8]) -> Result<(), AuthError> {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let (nonce, rest) = wire.split_at_mut(HEADER_LEN);
    let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
    nonce[..8].copy_from_slice(signature(kind)?);
    nonce[8..].copy_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let digest = ChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached((&*nonce).into(), &[], body)
        .map_err(|_| AuthError::InvalidFormat)?;
    tag.copy_from_slice(&digest);
    Ok(())
}

fn open(key: &SessionKey, kind: u8, wire: &mut [u8]) -> Result<(), AuthError> {
    let (nonce, rest) = wire.split_at_mut(HEADER_LEN);
    if &nonce[..8] != signature(kind)? {
        return Err(AuthError::AuthFailed);
    }
    let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached((&*nonce).into(), &[], body, (&*tag).into())
        .map_err(|_| AuthError::AuthFailed)
}

pub fn seal_password_request(
    key: &SessionKey,
    body: &[u8; PASSWORD_REQUEST_BODY],
) -> Result<[u8; PASSWORD_REQUEST_LEN], AuthError> {
    let mut wire = Zeroizing::new([0; PASSWORD_REQUEST_LEN]);
    wire[HEADER_LEN..HEADER_LEN + PASSWORD_REQUEST_BODY].copy_from_slice(body);
    seal(key, AUTH_PASS, wire.as_mut())?;
    Ok(*wire)
}

pub fn open_password_request(
    key: &SessionKey,
    wire: [u8; PASSWORD_REQUEST_LEN],
) -> Result<Zeroizing<[u8; PASSWORD_REQUEST_BODY]>, AuthError> {
    let mut wire = Zeroizing::new(wire);
    open(key, AUTH_PASS, wire.as_mut())?;
    Ok(Zeroizing::new(
        wire[HEADER_LEN..HEADER_LEN + PASSWORD_REQUEST_BODY]
            .try_into()
            .unwrap(),
    ))
}

pub struct Ticket {
    pub user: String,
    pub server_user: String,
    pub key: Zeroizing<SessionKey>,
}

impl Ticket {
    pub fn seal(
        &self,
        key: &SessionKey,
        kind: u8,
        challenge: &[u8; CHALLEN],
    ) -> Result<[u8; TICKET_LEN], AuthError> {
        let mut wire = Zeroizing::new([0; TICKET_LEN]);
        let body = &mut wire[HEADER_LEN..HEADER_LEN + TICKET_BODY];
        body[..8].copy_from_slice(challenge);
        encode_name(&mut body[8..36], &self.user)?;
        encode_name(&mut body[36..64], &self.server_user)?;
        body[64..].copy_from_slice(self.key.as_ref());
        seal(key, kind, wire.as_mut())?;
        Ok(*wire)
    }

    pub fn open(
        key: &SessionKey,
        kind: u8,
        challenge: &[u8; CHALLEN],
        wire: [u8; TICKET_LEN],
    ) -> Result<Self, AuthError> {
        let mut wire = Zeroizing::new(wire);
        open(key, kind, wire.as_mut())?;
        let body = &wire[HEADER_LEN..HEADER_LEN + TICKET_BODY];
        if !bool::from(body[..CHALLEN].ct_eq(challenge)) {
            return Err(AuthError::AuthFailed);
        }
        Ok(Self {
            user: decode_name(&body[8..36])?.into(),
            server_user: decode_name(&body[36..64])?.into(),
            key: Zeroizing::new(body[64..].try_into().unwrap()),
        })
    }
}

pub fn seal_authenticator(
    key: &SessionKey,
    kind: u8,
    challenge: &[u8; CHALLEN],
    random: &[u8; NONCE_LEN],
) -> Result<[u8; AUTHENTICATOR_LEN], AuthError> {
    let mut wire = Zeroizing::new([0; AUTHENTICATOR_LEN]);
    let body = &mut wire[HEADER_LEN..HEADER_LEN + AUTHENTICATOR_BODY];
    body[..CHALLEN].copy_from_slice(challenge);
    body[CHALLEN..].copy_from_slice(random);
    seal(key, kind, wire.as_mut())?;
    Ok(*wire)
}

pub fn open_authenticator(
    key: &SessionKey,
    kind: u8,
    challenge: &[u8; CHALLEN],
    wire: [u8; AUTHENTICATOR_LEN],
) -> Result<[u8; NONCE_LEN], AuthError> {
    let mut wire = Zeroizing::new(wire);
    open(key, kind, wire.as_mut())?;
    let body = &wire[HEADER_LEN..HEADER_LEN + AUTHENTICATOR_BODY];
    if !bool::from(body[..CHALLEN].ct_eq(challenge)) {
        return Err(AuthError::AuthFailed);
    }
    Ok(body[CHALLEN..].try_into().unwrap())
}

pub fn session_secret(
    key: &SessionKey,
    client: &[u8; NONCE_LEN],
    server: &[u8; NONCE_LEN],
) -> Zeroizing<Vec<u8>> {
    let mut salt = [0; 2 * NONCE_LEN];
    salt[..NONCE_LEN].copy_from_slice(client);
    salt[NONCE_LEN..].copy_from_slice(server);
    Zeroizing::new(hkdf(
        HashType::Sha256,
        Some(&salt),
        key,
        b"Plan 9 session secret",
        256,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_bigint::U256;

    #[test]
    fn password_key_matches_pbkdf2_vector() {
        assert_eq!(
            password_key(b"test password"),
            [
                0x8b, 0xe8, 0xa0, 0x0b, 0x70, 0xa4, 0x65, 0xdb, 0x83, 0x8f, 0x23, 0x7f, 0x85, 0xe9,
                0xa2, 0xdd,
            ]
        );
    }

    fn reference_bytes<const SIZE: usize>(hex: &str) -> [u8; SIZE] {
        assert_eq!(hex.len(), 2 * SIZE);
        core::array::from_fn(|index| {
            u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap()
        })
    }

    #[test]
    fn form1_and_session_secret_match_9front_drawterm_c() {
        let key =
            U256::from_be_hex("6f0a28f679276e49b768f87454d721795d57c322c3bd65c30d8344b8b696165b")
                .to_be_bytes();
        let ticket = Ticket::open(&key, AUTH_TS, &[13; CHALLEN], reference_bytes(concat!(
            "666f726d3120547300000000e471b3875b2b7a49190f8006ecd8a7b99514927a1fb27340f7aaeac9b7d38a92",
            "eb2dc3a96d9113780abf646a6aedba2f76d76db69835ef618bdf2f8dd18442f2e0e61a35d91e9322d85bec46911073bcd",
            "258882f9f3b9601afeb1d25d755d1935368fc3179c743b447300ff7e5384f14",
        ))).unwrap();
        assert_eq!(ticket.user, "glenda");
        assert_eq!(ticket.server_user, "glenda");
        assert_eq!(*ticket.key, [17; 32]);
        let client = open_authenticator(&ticket.key, AUTH_AC, &[13; CHALLEN], reference_bytes(concat!(
            "666f726d31204163010000002405d7cc47d1c18c342b1acba4addcc208c7177326cf2ea1ee8d0f016eab666f",
            "71b8a98ebb469dfc2862d565d26b8fa88fd5f281b231c8ed",
        ))).unwrap();
        assert_eq!(client, [29; NONCE_LEN]);
        let secret = session_secret(&ticket.key, &client, &[31; NONCE_LEN]);
        assert_eq!(secret.len(), 256);
        assert_eq!(
            plan9_security::hash::sha256::hash(&secret),
            reference_bytes("8469f04f8c833cb28f4757ecb97a20a8099295d9ed170fab42e3121d9a3b20a0",)
        );
    }
}
