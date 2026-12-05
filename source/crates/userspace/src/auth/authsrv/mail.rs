use super::{exchange_pak, random, reply_error, KeyFile, KeyStore, TicketPolicy, TicketRequest};
use plan9_security::md5::{hmac_md5, MD5};
use plan9_userspace::auth::dp9ik::{self, SessionKey};
use plan9_userspace::auth::p9sk1::{
    self, chap_digest, create_ticket, Ticket, AUTH_AC, AUTH_OK, AUTH_OK_VAR, AUTH_TS, CHALLEN,
    NAMELEN, NETCHLEN, TICKREQLEN, VNC_CHALLENGE_LEN,
};
pub(super) use plan9_userspace::auth::p9sk1::{AUTH_APOP, AUTH_CHAL, AUTH_CHAP, AUTH_CRAM, AUTH_VNC};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) fn with_pak(
    stream: &mut TcpStream,
    initial: &TicketRequest<'_>,
    keys: &KeyFile,
    store: &KeyStore,
    policy: &TicketPolicy,
) -> io::Result<()> {
    if !valid_host(initial, policy) {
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
    if !same_host(initial, &request) || request.user != initial.user {
        return reply_error(stream, b"challenge request does not match AuthPAK exchange");
    }
    match kind {
        AUTH_APOP | AUTH_CHAP | AUTH_CRAM => serve(stream, kind, &request, store, policy, Some(&pak)),
        AUTH_CHAL | AUTH_VNC if request.challenge == initial.challenge => {
            serve_network(stream, kind, &request, keys, policy, Some(&pak))
        }
        _ => reply_error(stream, b"unsupported challenge request after AuthPAK"),
    }
}

fn valid_host(request: &TicketRequest<'_>, policy: &TicketPolicy) -> bool {
    request.auth_id.is_empty()
        && !request.host_id.is_empty()
        && request
            .domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        && policy
            .domain
            .as_deref()
            .is_none_or(|domain| domain == request.domain)
}

pub(super) fn serve_network(
    stream: &mut TcpStream,
    kind: u8,
    request: &TicketRequest<'_>,
    keys: &KeyFile,
    policy: &TicketPolicy,
    pak: Option<&SessionKey>,
) -> io::Result<()> {
    if request.user.is_empty() || !valid_host(request, policy) {
        return reply_error(stream, b"invalid network challenge request");
    }
    let valid = if kind == AUTH_CHAL {
        let number = u32::from_be_bytes(*random()?) % 100_000;
        let text = number.to_string();
        let mut challenge = [0; 1 + NETCHLEN];
        challenge[0] = AUTH_OK;
        challenge[1..1 + text.len()].copy_from_slice(text.as_bytes());
        stream.write_all(&challenge)?;
        let mut proof = Zeroizing::new([0; NETCHLEN]);
        stream.read_exact(proof.as_mut())?;
        let credential = keys.keys.get(request.user).and_then(|key| key.des.as_deref());
        let synthetic = random()?;
        let expected = Zeroizing::new(
            p9sk1::network_response(credential.unwrap_or(&synthetic), number)
                .ok_or_else(|| io::Error::other("invalid p9cr challenge"))?,
        );
        let decimal = Zeroizing::new(expected.map(|byte| match byte {
            b'a'..=b'c' => b'2',
            b'd'..=b'f' => b'3',
            _ => byte,
        }));
        proof[..8].make_ascii_lowercase();
        let tail_valid = matches!(proof[8], 0 | b'\n');
        bool::from(expected.ct_eq(&proof[..8]) | decimal.ct_eq(&proof[..8]))
            && tail_valid
            && credential.is_some()
    } else {
        let challenge = random::<VNC_CHALLENGE_LEN>()?;
        stream.write_all(b"\x0916   ")?;
        stream.write_all(challenge.as_ref())?;
        let mut proof = Zeroizing::new([0; VNC_CHALLENGE_LEN]);
        stream.read_exact(proof.as_mut())?;
        let secret = keys.secrets.get(request.user).filter(|secret| secret[0] != 0);
        let synthetic = random::<32>()?;
        let expected = Zeroizing::new(p9sk1::vnc_response(
            secret.unwrap_or(&synthetic).as_ref(),
            &challenge,
        ));
        bool::from(expected.ct_eq(proof.as_ref())) && secret.is_some()
    };
    if valid && issue_challenge_ticket(stream, request, keys, pak)? {
        return Ok(());
    }
    reply_error(stream, b"invalid challenge response")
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
    if !initial.user.is_empty() || !valid_host(initial, policy) {
        return reply_error(stream, b"invalid mail authentication request");
    }
    let mut chap_challenge = [0; CHALLEN];
    let mut mail_challenge = String::new();
    if kind == AUTH_CHAP {
        chap_challenge = *random()?;
        stream.write_all(&chap_challenge)?;
    } else {
        let domain = if initial.domain.is_empty() {
            "localhost"
        } else {
            initial.domain
        };
        mail_challenge = format!("<{:032x}@{domain}>", u128::from_be_bytes(*random()?));
        stream.write_all(&[AUTH_OK_VAR])?;
        stream.write_all(format!("{:<5}", mail_challenge.len()).as_bytes())?;
        stream.write_all(mail_challenge.as_bytes())?;
    }

    let synthetic = random::<32>()?;
    for _ in 0..5 {
        let mut wire = [0; TICKREQLEN];
        let mut encoded = Zeroizing::new([0; 32]);
        let mut proof = Zeroizing::new([0; 1 + NAMELEN + 16]);
        let (request, id, digest) = if kind == AUTH_CHAP {
            stream.read_exact(proof.as_mut())?;
            let name = &proof[1..1 + NAMELEN];
            let Some(user) = name
                .iter()
                .position(|&byte| byte == 0)
                .and_then(|end| core::str::from_utf8(&name[..end]).ok())
                .filter(|name| !name.is_empty())
            else {
                return reply_error(stream, b"invalid CHAP user");
            };
            (
                TicketRequest { user, ..*initial },
                proof[0],
                Some(Zeroizing::new(proof[1 + NAMELEN..].try_into().unwrap())),
            )
        } else {
            stream.read_exact(&mut wire)?;
            let Ok(request) = TicketRequest::decode_mail(&wire, kind) else {
                return reply_error(stream, b"invalid mail authentication reply");
            };
            if !same_host(initial, &request) || request.user.is_empty() {
                return reply_error(stream, b"invalid mail authentication reply");
            }
            stream.read_exact(encoded.as_mut())?;
            let digest = core::str::from_utf8(encoded.as_ref())
                .ok()
                .and_then(p9sk1::decode_hex_key::<16>);
            (request, 0, digest)
        };
        let keys = store.snapshot()?;
        let secret = keys
            .secrets
            .get(request.user)
            .filter(|secret| secret[0] != 0);
        let material = if let Some(secret) = secret {
            let length = secret
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(secret.len());
            &secret[..length]
        } else {
            synthetic.as_ref()
        };
        let expected = Zeroizing::new(match kind {
            AUTH_CHAP => chap_digest(id, material, &chap_challenge),
            AUTH_CRAM => hmac_md5(material, mail_challenge.as_bytes()),
            _ => {
                let mut hash = MD5::new();
                hash.update(mail_challenge.as_bytes());
                hash.update(material);
                hash.finalize()
            }
        });
        let valid =
            digest.is_some_and(|digest| bool::from(digest.ct_eq(&*expected))) && secret.is_some();
        if valid && issue_challenge_ticket(stream, &request, &keys, pak)? {
            return Ok(());
        }
        reply_error(stream, b"invalid challenge response")?;
    }
    Ok(())
}

fn issue_challenge_ticket(
    stream: &mut TcpStream,
    request: &TicketRequest<'_>,
    keys: &KeyFile,
    pak: Option<&SessionKey>,
) -> io::Result<bool> {
    let host = keys.keys.get(request.host_id);
    if let Some(pak) = pak {
        if !host.is_some_and(|key| key.aes.is_some()) {
            return Ok(false);
        }
        let ticket = dp9ik::Ticket {
            user: request.user.into(),
            server_user: request.user.into(),
            key: random()?,
        };
        let encrypted = ticket
            .seal(pak, AUTH_TS, &request.challenge)
            .map_err(io::Error::other)?;
        let auth = dp9ik::seal_authenticator(&ticket.key, AUTH_AC, &request.challenge, &*random()?)
            .map_err(io::Error::other)?;
        stream.write_all(&[AUTH_OK])?;
        stream.write_all(&encrypted)?;
        stream.write_all(&auth)?;
    } else if let Some(key) = host.and_then(|key| key.des.as_deref()) {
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
        stream.write_all(&auth)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}
