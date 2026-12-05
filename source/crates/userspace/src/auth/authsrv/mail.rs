use super::{exchange_pak, random, reply_error, KeyFile, KeyStore, TicketPolicy, TicketRequest};
use plan9_security::md5::{hmac_md5, MD5};
use plan9_userspace::auth::dp9ik::{self, SessionKey};
use plan9_userspace::auth::p9sk1::{
    self, create_ticket, Ticket, AUTH_AC, AUTH_OK, AUTH_TS, TICKREQLEN,
};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) const AUTH_APOP: u8 = 7;
pub(super) const AUTH_CRAM: u8 = 12;
const AUTH_OK_VAR: u8 = 9;

pub(super) fn with_pak(
    stream: &mut TcpStream,
    initial: &TicketRequest<'_>,
    keys: &KeyFile,
    store: &KeyStore,
    policy: &TicketPolicy,
) -> io::Result<()> {
    if !valid_initial(initial, policy) {
        return reply_error(stream, b"invalid mail authentication request");
    }
    stream.write_all(&[AUTH_OK])?;
    let pak = exchange_pak(stream, initial.host_id, &keys.keys, true)?;
    let mut wire = [0; TICKREQLEN];
    stream.read_exact(&mut wire)?;
    let kind = wire[0];
    let Ok(request) = TicketRequest::decode_mail(&wire, kind) else {
        return reply_error(stream, b"invalid mail authentication request");
    };
    if !matches!(kind, AUTH_APOP | AUTH_CRAM)
        || !same_host(initial, &request)
        || !valid_initial(&request, policy)
    {
        return reply_error(stream, b"mail request does not match AuthPAK exchange");
    }
    serve(stream, kind, &request, store, policy, Some(&pak))
}

fn valid_initial(request: &TicketRequest<'_>, policy: &TicketPolicy) -> bool {
    request.auth_id.is_empty()
        && !request.host_id.is_empty()
        && request.user.is_empty()
        && request.domain.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        && policy.domain.as_deref().is_none_or(|domain| domain == request.domain)
}

fn same_host(initial: &TicketRequest<'_>, request: &TicketRequest<'_>) -> bool {
    request.auth_id.is_empty()
        && request.host_id == initial.host_id
        && request.domain == initial.domain
}

pub(super) fn serve(
    stream: &mut TcpStream,
    kind: u8,
    initial: &TicketRequest<'_>,
    store: &KeyStore,
    policy: &TicketPolicy,
    pak: Option<&SessionKey>,
) -> io::Result<()> {
    if !valid_initial(initial, policy) {
        return reply_error(stream, b"invalid mail authentication request");
    }
    let domain = if initial.domain.is_empty() { "localhost" } else { initial.domain };
    let challenge = format!("<{:032x}@{domain}>", u128::from_be_bytes(*random()?));
    stream.write_all(&[AUTH_OK_VAR])?;
    stream.write_all(format!("{:<5}", challenge.len()).as_bytes())?;
    stream.write_all(challenge.as_bytes())?;

    let synthetic = random::<32>()?;
    for _ in 0..5 {
        let mut wire = [0; TICKREQLEN];
        stream.read_exact(&mut wire)?;
        let Ok(request) = TicketRequest::decode_mail(&wire, kind) else {
            return reply_error(stream, b"invalid mail authentication reply");
        };
        if !same_host(initial, &request) || request.user.is_empty() {
            return reply_error(stream, b"invalid mail authentication reply");
        }
        let mut encoded = Zeroizing::new([0; 32]);
        stream.read_exact(encoded.as_mut())?;
        let digest = core::str::from_utf8(encoded.as_ref()).ok().and_then(p9sk1::decode_hex_key::<16>);
        let keys = store.snapshot()?;
        let secret = keys.secrets.get(request.user).filter(|secret| secret[0] != 0);
        let material = if let Some(secret) = secret {
            let length = secret.iter().position(|&byte| byte == 0).unwrap_or(secret.len());
            &secret[..length]
        } else {
            synthetic.as_ref()
        };
        let expected = Zeroizing::new(match kind {
            AUTH_CRAM => hmac_md5(material, challenge.as_bytes()),
            _ => {
                let mut hash = MD5::new();
                hash.update(challenge.as_bytes());
                hash.update(material);
                hash.finalize()
            }
        });
        let host = keys.keys.get(request.host_id);
        let valid = digest.is_some_and(|digest| bool::from(digest.ct_eq(&*expected))) && secret.is_some();
        if valid {
            if let Some(pak) = pak.filter(|_| host.is_some_and(|key| key.aes.is_some())) {
                let ticket = dp9ik::Ticket {
                    user: request.user.into(),
                    server_user: request.user.into(),
                    key: random()?,
                };
                let encrypted = ticket.seal(pak, AUTH_TS, &request.challenge).map_err(io::Error::other)?;
                let auth = dp9ik::seal_authenticator(&ticket.key, AUTH_AC, &request.challenge, &*random()?)
                    .map_err(io::Error::other)?;
                stream.write_all(&[AUTH_OK])?;
                stream.write_all(&encrypted)?;
                return stream.write_all(&auth);
            }
            if let Some(key) = host.and_then(|key| key.des.as_deref()).filter(|_| pak.is_none()) {
                let ticket = Ticket {
                    challenge: request.challenge,
                    client: request.user.into(),
                    server: request.user.into(),
                    session_key: *random()?,
                };
                let encrypted = create_ticket(key, AUTH_TS, &ticket).map_err(io::Error::other)?;
                let auth = p9sk1::create_authenticator(&ticket.session_key, AUTH_AC, &request.challenge);
                stream.write_all(&[AUTH_OK])?;
                stream.write_all(&encrypted)?;
                return stream.write_all(&auth);
            }
        }
        reply_error(stream, b"invalid mail authentication proof")?;
    }
    Ok(())
}
