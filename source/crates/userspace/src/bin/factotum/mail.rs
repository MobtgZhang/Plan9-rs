use super::{random, Agent, AuthInfo, Protocol, TIMEOUT};
use plan9_userspace::auth::dp9ik::{self, SessionKey, AUTH_PAK, PAK_PUBLIC_LEN};
use plan9_userspace::auth::p9sk1::{
    verify_authenticator, verify_ticket, TicketRequest, AUTHENTLEN, AUTH_AC, AUTH_APOP, AUTH_CHAP,
    AUTH_CHAL, AUTH_CRAM, AUTH_ERR, AUTH_OK, AUTH_OK_VAR, AUTH_TS, AUTH_VNC, CHALLEN, NAMELEN,
    NETCHLEN, TICKETLEN, VNC_CHALLENGE_LEN,
};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Exchange {
    stream: TcpStream,
    kind: u8,
    key: Option<Zeroizing<SessionKey>>,
    challenge: [u8; CHALLEN],
    attempts: u8,
}

impl Exchange {
    pub(super) fn start(agent: &Agent, protocol: Protocol, user: &str) -> io::Result<(Self, Vec<u8>)> {
        let kind = match protocol {
            Protocol::Apop => AUTH_APOP,
            Protocol::Chap => AUTH_CHAP,
            Protocol::Cram => AUTH_CRAM,
            Protocol::P9Cr => AUTH_CHAL,
            Protocol::Vnc => AUTH_VNC,
            _ => return Err(io::Error::other("not a challenge protocol")),
        };
        let address = agent
            .auth_server
            .ok_or_else(|| io::Error::other("no auth server"))?;
        let request = TicketRequest {
            auth_id: "",
            domain: &agent.domain,
            challenge: random().map_err(io::Error::other)?,
            host_id: &agent.user,
            user,
        };
        let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let key = if agent.key.aes.is_some() {
            let pak = agent.start_pak(true).map_err(io::Error::other)?;
            stream.write_all(&request.encode_mail(AUTH_PAK).map_err(io::Error::other)?)?;
            if status(&mut stream)? != AUTH_OK {
                return Err(io::Error::other("challenge AuthPAK rejected"));
            }
            let mut peer = [0; PAK_PUBLIC_LEN];
            stream.read_exact(&mut peer)?;
            stream.write_all(pak.public())?;
            Some(pak.finish(&peer).map_err(io::Error::other)?)
        } else {
            agent.des_key().map_err(io::Error::other)?;
            None
        };
        stream.write_all(&request.encode_mail(kind).map_err(io::Error::other)?)?;
        let challenge = match kind {
            AUTH_CHAP => {
                let mut bytes = vec![0; CHALLEN];
                stream.read_exact(&mut bytes)?;
                bytes
            }
            AUTH_CHAL => {
                if status(&mut stream)? != AUTH_OK {
                    return Err(io::Error::other("p9cr challenge rejected"));
                }
                let mut bytes = [0; NETCHLEN];
                stream.read_exact(&mut bytes)?;
                let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(NETCHLEN);
                let text = &bytes[..end];
                if !(1..=7).contains(&end) || !text.iter().all(u8::is_ascii_digit) {
                    return Err(io::Error::other("invalid p9cr challenge"));
                }
                text.to_vec()
            }
            AUTH_VNC => read_variable_challenge(&mut stream, VNC_CHALLENGE_LEN..=VNC_CHALLENGE_LEN)?,
            _ => {
                let bytes = read_variable_challenge(&mut stream, 6..=256)?;
                if !bytes.iter().all(u8::is_ascii_graphic) {
                    return Err(io::Error::other("invalid mail challenge"));
                }
                bytes
            }
        };
        Ok((
            Self {
                stream,
                kind,
                key,
                challenge: request.challenge,
                attempts: 0,
            },
            challenge,
        ))
    }

    pub(super) fn valid_proof(&self, proof: &[u8]) -> bool {
        match self.kind {
            AUTH_CHAP => proof.len() == 17,
            AUTH_CHAL => proof.len() == 8 && proof.iter().all(u8::is_ascii_hexdigit),
            AUTH_VNC => proof.len() == VNC_CHALLENGE_LEN,
            _ => proof.len() == 32 && proof.iter().all(u8::is_ascii_hexdigit),
        }
    }

    pub(super) fn verify(
        &mut self,
        agent: &Agent,
        user: &str,
        proof: &[u8],
    ) -> io::Result<Option<AuthInfo>> {
        let request = TicketRequest {
            auth_id: "",
            domain: &agent.domain,
            challenge: if matches!(self.kind, AUTH_CHAP | AUTH_CHAL | AUTH_VNC) {
                self.challenge
            } else {
                random().map_err(io::Error::other)?
            },
            host_id: &agent.user,
            user,
        };
        self.attempts += 1;
        let wire = request.encode_mail(self.kind).map_err(io::Error::other)?;
        match self.kind {
            AUTH_CHAP => {
                self.stream.write_all(&proof[..1])?;
                self.stream.write_all(&wire[wire.len() - NAMELEN..])?;
                self.stream.write_all(&proof[1..])?;
            }
            AUTH_CHAL => {
                let mut padded = Zeroizing::new([0; NETCHLEN]);
                padded[..proof.len()].copy_from_slice(proof);
                self.stream.write_all(padded.as_ref())?;
            }
            AUTH_VNC => self.stream.write_all(proof)?,
            _ => {
                self.stream.write_all(&wire)?;
                self.stream.write_all(proof)?;
            }
        }
        match status(&mut self.stream)? {
            AUTH_OK => {}
            AUTH_ERR if !matches!(self.kind, AUTH_CHAL | AUTH_VNC) && self.attempts < 5 => {
                let mut diagnostic = [0; 64];
                self.stream.read_exact(&mut diagnostic)?;
                return Ok(None);
            }
            _ => return Err(io::Error::other("mail proof rejected")),
        }
        let (client, server) = if let Some(key) = &self.key {
            let (mut ticket, mut auth) = ([0; dp9ik::TICKET_LEN], [0; dp9ik::AUTHENTICATOR_LEN]);
            self.stream.read_exact(&mut ticket)?;
            self.stream.read_exact(&mut auth)?;
            let ticket = dp9ik::Ticket::open(key, AUTH_TS, &request.challenge, ticket)
                .map_err(io::Error::other)?;
            dp9ik::open_authenticator(&ticket.key, AUTH_AC, &request.challenge, auth)
                .map_err(io::Error::other)?;
            (ticket.user, ticket.server_user)
        } else {
            let (mut ticket, mut auth) = ([0; TICKETLEN], [0; AUTHENTLEN]);
            self.stream.read_exact(&mut ticket)?;
            self.stream.read_exact(&mut auth)?;
            let mut ticket = verify_ticket(
                agent.des_key().map_err(io::Error::other)?,
                AUTH_TS,
                &request.challenge,
                ticket,
            )
            .map_err(io::Error::other)?;
            let valid =
                verify_authenticator(&ticket.session_key, AUTH_AC, &request.challenge, &auth);
            ticket.session_key.zeroize();
            if !valid {
                return Err(io::Error::other("invalid mail authenticator"));
            }
            (ticket.client, ticket.server)
        };
        if client != user || server != user {
            return Err(io::Error::other("mail ticket identity mismatch"));
        }
        Ok(Some(AuthInfo {
            client,
            server,
            secret: Zeroizing::new(Vec::new()),
        }))
    }
}

fn read_variable_challenge(
    stream: &mut TcpStream,
    allowed: std::ops::RangeInclusive<usize>,
) -> io::Result<Vec<u8>> {
    if status(stream)? != AUTH_OK_VAR {
        return Err(io::Error::other("mail challenge request rejected"));
    }
    let mut length = [0; 5];
    stream.read_exact(&mut length)?;
    let length: usize = std::str::from_utf8(&length)
        .ok()
        .and_then(|length| length.trim().parse().ok())
        .filter(|length| allowed.contains(length))
        .ok_or_else(|| io::Error::other("invalid mail challenge length"))?;
    let mut challenge = vec![0; length];
    stream.read_exact(&mut challenge)?;
    Ok(challenge)
}

fn status(stream: &mut TcpStream) -> io::Result<u8> {
    let mut status = [0];
    stream.read_exact(&mut status)?;
    Ok(status[0])
}
