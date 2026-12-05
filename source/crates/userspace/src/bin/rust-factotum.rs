use plan9_security::md5::{hmac_md5, MD5};
use plan9_servers::p9server::{P9Connection, P9Server, P9ServerConfig, ServerError};
use plan9_servers::p9session::OpenMode;
use plan9_servers::{P9Msg, Tree};
use plan9_userspace::auth::crypto::{expand_key, DesKey};
use plan9_userspace::auth::dp9ik::{self, Pak, SessionKey, AUTH_PAK, NONCE_LEN, PAK_PUBLIC_LEN};
use plan9_userspace::auth::p9sk1::{
    chap_digest, create_authenticator, create_ticket, load_keys, network_response,
    verify_authenticator, verify_ticket, vnc_response, Credential, Ticket, TicketRequest,
    AUTHENTLEN, AUTH_AC, AUTH_AS, AUTH_OK, AUTH_TC, AUTH_TS, CHALLEN, TICKETLEN, TICKREQLEN,
};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

#[path = "factotum/keyring.rs"]
mod keyring;
#[path = "factotum/mail.rs"]
mod mail;
#[path = "factotum/wpapsk.rs"]
mod wpapsk;
use keyring::{attributes, valid_domain, Keyring};

const MSIZE: u32 = 8192;
const AUTH_RPC_MAX: usize = 4096;
const RPC_WRITE_PREFIX: &[u8] = b"write ";
const PROTOCOLS: &[u8] = b"p9any\np9sk1\ndp9ik\npass\napop\nchap\ncram\nhttpdigest\nwpapsk\np9cr\nvnc\n";
const MAX_CONNECTIONS: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Agent {
    domain: String,
    user: String,
    key: Credential,
    password: Option<Arc<Zeroizing<String>>>,
    realm: Option<String>,
    wpa_pmk: Option<Arc<wpapsk::Pmk>>,
    role: Role,
    auth_server: Option<SocketAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Protocol {
    P9Any,
    P9Sk1,
    Dp9ik,
    Pass,
    Apop,
    Chap,
    Cram,
    HttpDigest,
    WpaPsk,
    P9Cr,
    Vnc,
}

impl Protocol {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "p9any" => Some(Self::P9Any),
            "p9sk1" => Some(Self::P9Sk1),
            "dp9ik" => Some(Self::Dp9ik),
            "pass" => Some(Self::Pass),
            "apop" => Some(Self::Apop),
            "chap" => Some(Self::Chap),
            "cram" => Some(Self::Cram),
            "httpdigest" => Some(Self::HttpDigest),
            "wpapsk" => Some(Self::WpaPsk),
            "p9cr" => Some(Self::P9Cr),
            "vnc" => Some(Self::Vnc),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::P9Any => "p9any",
            Self::P9Sk1 => "p9sk1",
            Self::Dp9ik => "dp9ik",
            Self::Pass => "pass",
            Self::Apop => "apop",
            Self::Chap => "chap",
            Self::Cram => "cram",
            Self::HttpDigest => "httpdigest",
            Self::WpaPsk => "wpapsk",
            Self::P9Cr => "p9cr",
            Self::Vnc => "vnc",
        }
    }

    fn uses_password(self) -> bool {
        matches!(self, Self::Pass | Self::Apop | Self::Chap | Self::Cram | Self::HttpDigest | Self::WpaPsk | Self::Vnc)
    }
}

struct Pattern<'a> {
    protocol: Protocol,
    role: Option<&'a str>,
    user: Option<&'a str>,
    domain: Option<&'a str>,
    server: Option<&'a str>,
    service: Option<&'a str>,
    realm: Option<&'a str>,
    essid: Option<&'a str>,
}

impl Pattern<'_> {
    fn challenge_server(&self) -> bool {
        matches!(self.protocol, Protocol::Apop | Protocol::Chap | Protocol::Cram | Protocol::P9Cr | Protocol::Vnc)
            && self.role == Some("server")
    }
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

type TicketPair = ([u8; TICKETLEN], [u8; TICKETLEN]);
type Dp9ikTickets = ([u8; PAK_PUBLIC_LEN], dp9ik::Ticket, [u8; dp9ik::TICKET_LEN]);

impl Agent {
    fn supports(&self, protocol: Protocol) -> bool {
        match protocol {
            Protocol::P9Any => self.key.des.is_some() || self.key.aes.is_some(),
            Protocol::P9Sk1 | Protocol::P9Cr => self.key.des.is_some(),
            Protocol::Dp9ik => self.key.aes.is_some(),
            Protocol::Pass | Protocol::Apop | Protocol::Chap | Protocol::Cram | Protocol::Vnc => self.password.is_some(),
            Protocol::HttpDigest => self.password.is_some() && self.realm.is_some(),
            Protocol::WpaPsk => self.wpa_pmk.is_some(),
        }
    }

    fn des_key(&self) -> Result<&DesKey, &'static str> {
        self.key.des.as_deref().ok_or("missing p9sk1 key")
    }

    fn start_pak(&self, client: bool) -> Result<Pak, &'static str> {
        let key = self.key.aes.as_deref().ok_or("missing dp9ik key")?;
        Pak::start(&self.user, key, client).map_err(|_| "cannot start AuthPAK exchange")
    }

    fn tickets(&self, request: &TicketRequest<'_>) -> Result<TicketPair, &'static str> {
        if let Some(address) = self.auth_server {
            let result = || -> io::Result<TicketPair> {
                let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                stream.write_all(&request.encode().map_err(io::Error::other)?)?;
                let mut status = [0];
                stream.read_exact(&mut status)?;
                if status[0] != AUTH_OK {
                    return Err(io::Error::other("ticket request rejected"));
                }
                let (mut client, mut server) = ([0; TICKETLEN], [0; TICKETLEN]);
                stream.read_exact(&mut client)?;
                stream.read_exact(&mut server)?;
                Ok((client, server))
            };
            return result().map_err(|_| "cannot obtain tickets from auth server");
        }
        if request.auth_id != self.user {
            return Err("different client and server identities require an auth server");
        }
        let ticket = Ticket {
            challenge: request.challenge,
            client: self.user.clone(),
            server: self.user.clone(),
            session_key: random()?,
        };
        Ok((
            create_ticket(self.des_key()?, AUTH_TC, &ticket)
                .map_err(|_| "invalid client ticket")?,
            create_ticket(self.des_key()?, AUTH_TS, &ticket)
                .map_err(|_| "invalid server ticket")?,
        ))
    }

    fn dp9ik_tickets(
        &self,
        request: &TicketRequest<'_>,
        server_public: &[u8; PAK_PUBLIC_LEN],
    ) -> Result<Dp9ikTickets, &'static str> {
        if let Some(address) = self.auth_server {
            let exchange = || -> io::Result<Dp9ikTickets> {
                let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                let mut wire = request.encode().map_err(io::Error::other)?;
                let ticket_request = wire[0];
                wire[0] = AUTH_PAK;
                let pak = self.start_pak(true).map_err(io::Error::other)?;
                stream.write_all(&wire)?;
                stream.write_all(server_public)?;
                stream.write_all(pak.public())?;
                let mut status = [0];
                let mut relay = [0; PAK_PUBLIC_LEN];
                let mut peer = [0; PAK_PUBLIC_LEN];
                stream.read_exact(&mut status)?;
                if status[0] != AUTH_OK {
                    return Err(io::Error::other("AuthPAK request rejected"));
                }
                stream.read_exact(&mut relay)?;
                stream.read_exact(&mut peer)?;
                let key = pak.finish(&peer).map_err(io::Error::other)?;
                wire[0] = ticket_request;
                stream.write_all(&wire)?;
                stream.read_exact(&mut status)?;
                if status[0] != AUTH_OK {
                    return Err(io::Error::other("ticket request rejected"));
                }
                let mut client = [0; dp9ik::TICKET_LEN];
                let mut server = [0; dp9ik::TICKET_LEN];
                stream.read_exact(&mut client)?;
                stream.read_exact(&mut server)?;
                let ticket = dp9ik::Ticket::open(&key, AUTH_TC, &request.challenge, client)
                    .map_err(io::Error::other)?;
                Ok((relay, ticket, server))
            };
            return exchange().map_err(|_| "cannot obtain dp9ik tickets from auth server");
        }
        if request.auth_id != self.user {
            return Err("different client and server identities require an auth server");
        }
        let pak = self.start_pak(false)?;
        let relay = *pak.public();
        let key = pak
            .finish(server_public)
            .map_err(|_| "invalid AuthPAK public value")?;
        let ticket = dp9ik::Ticket {
            user: self.user.clone(),
            server_user: self.user.clone(),
            key: Zeroizing::new(random()?),
        };
        let server = ticket
            .seal(&key, AUTH_TS, &request.challenge)
            .map_err(|_| "invalid server ticket")?;
        Ok((relay, ticket, server))
    }
}

struct AuthInfo {
    client: String,
    server: String,
    secret: Zeroizing<Vec<u8>>,
}

impl From<Ticket> for AuthInfo {
    fn from(ticket: Ticket) -> Self {
        Self {
            client: ticket.client,
            server: ticket.server,
            secret: Zeroizing::new(expand_key(&ticket.session_key).to_vec()),
        }
    }
}

impl AuthInfo {
    fn dp9ik(ticket: dp9ik::Ticket, client: &[u8; NONCE_LEN], server: &[u8; NONCE_LEN]) -> Self {
        Self {
            secret: dp9ik::session_secret(&ticket.key, client, server),
            client: ticket.user,
            server: ticket.server_user,
        }
    }
}

enum Phase {
    Idle,
    HavePass,
    MailChallenge(Protocol),
    ChapChallenge,
    ChapResponse(Zeroizing<[u8; 16]>),
    NetworkChallenge(Protocol),
    NetworkResponse(Zeroizing<Vec<u8>>),
    HttpDigestChallenge,
    WpaChallenge,
    WpaResponse(Zeroizing<[u8; 64]>),
    DigestResponse(Zeroizing<[u8; 32]>),
    DigestDone,
    MailUser(Box<mail::Exchange>, Option<String>),
    MailProof(Box<mail::Exchange>, Option<String>, String),
    Offer(Vec<Arc<Agent>>),
    Choice(Vec<Arc<Agent>>),
    Send(Vec<u8>, Box<Phase>),
    Ack(Protocol),
    TicketRequest([u8; CHALLEN]),
    Authenticator([u8; CHALLEN], Ticket),
    ClientChallenge,
    ClientProof {
        client_challenge: [u8; CHALLEN],
        server_challenge: [u8; CHALLEN],
    },
    Dp9ikRequest([u8; CHALLEN]),
    Dp9ikServerChallenge,
    Dp9ikServerPak {
        pak: Box<Pak>,
        client_challenge: [u8; CHALLEN],
        server_challenge: [u8; CHALLEN],
    },
    Dp9ikClientProof {
        key: Zeroizing<SessionKey>,
        client_challenge: [u8; CHALLEN],
        server_challenge: [u8; CHALLEN],
    },
    Dp9ikServerProof {
        ticket: dp9ik::Ticket,
        challenge: [u8; CHALLEN],
        nonce: [u8; NONCE_LEN],
    },
    Done(AuthInfo),
    Failed,
}

struct Rpc {
    phase: Phase,
    reply: Option<Zeroizing<Vec<u8>>>,
    agent: Option<Arc<Agent>>,
    public: Vec<u8>,
}

impl Rpc {
    fn new() -> Self {
        Self {
            phase: Phase::Idle,
            reply: None,
            agent: None,
            public: Vec::new(),
        }
    }

    #[cfg(test)]
    fn command(&mut self, agent: &Agent, request: &[u8]) -> Vec<u8> {
        self.command_with_keys(request, |pattern| {
            pattern
                .user
                .is_none_or(|user| user == agent.user)
                .then(|| Arc::new(agent.clone()))
                .into_iter()
                .collect()
        })
    }

    fn command_with_keys(
        &mut self,
        request: &[u8],
        select: impl FnOnce(&Pattern<'_>) -> Vec<Arc<Agent>>,
    ) -> Vec<u8> {
        let separator = request
            .iter()
            .position(|byte| *byte == b' ')
            .unwrap_or(request.len());
        let argument = request.get(separator + 1..).unwrap_or_default();
        match &request[..separator] {
            b"start" => {
                self.phase = Phase::Idle;
                self.agent = None;
                self.public.clear();
                let Some(start) = start_protocol(argument, select) else {
                    return b"error unsupported protocol or key pattern".to_vec();
                };
                let phase = if start.protocol == Protocol::P9Any {
                    start_p9any(start.agent.role, start.candidates)
                } else {
                    start_phase(start.protocol, &start.agent, start.mail_user)
                };
                self.phase = match phase {
                    Ok(phase) => phase,
                    Err(error) => return response(b"error ", error.as_bytes()),
                };
                self.agent = Some(start.agent);
                self.public = start.public;
                b"ok".to_vec()
            }
            b"attr" if self.agent.is_some() => response(b"ok ", &self.public),
            b"read" => match &self.phase {
                Phase::HavePass => {
                    let agent = self.agent.as_ref().unwrap();
                    let mut output = b"ok ".to_vec();
                    quote_field(&mut output, &agent.user);
                    output.push(b' ');
                    quote_field(&mut output, agent.password.as_ref().unwrap());
                    output
                }
                Phase::Send(..) => {
                    let Phase::Send(bytes, next) =
                        std::mem::replace(&mut self.phase, Phase::Failed)
                    else {
                        unreachable!()
                    };
                    self.phase = *next;
                    response(b"ok ", &bytes)
                }
                Phase::DigestResponse(digest) => {
                    let reply = response(b"ok ", digest.as_ref());
                    self.phase = Phase::DigestDone;
                    reply
                }
                Phase::ChapResponse(digest) => {
                    let reply = response(b"ok ", digest.as_ref());
                    self.phase = Phase::DigestDone;
                    reply
                }
                Phase::NetworkResponse(proof) => {
                    let reply = response(b"ok ", proof);
                    self.phase = Phase::DigestDone;
                    reply
                }
                Phase::WpaResponse(key) => {
                    let reply = response(b"ok ", key.as_ref());
                    self.phase = Phase::DigestDone;
                    reply
                }
                Phase::DigestDone => b"done".to_vec(),
                Phase::Done(_) => b"done haveai".to_vec(),
                Phase::Idle | Phase::Failed => b"error no active conversation".to_vec(),
                _ => b"phase read while protocol expects write".to_vec(),
            },
            b"write" => match self.agent.clone() {
                Some(agent) => self.input(&agent, argument),
                None => b"error no active conversation".to_vec(),
            },
            b"authinfo" => match &self.phase {
                Phase::Done(ticket) => {
                    let mut output = b"ok ".to_vec();
                    for field in [
                        ticket.client.as_bytes(),
                        ticket.server.as_bytes(),
                        &[],
                        &ticket.secret,
                    ] {
                        output.extend_from_slice(&(field.len() as u16).to_le_bytes());
                        output.extend_from_slice(field);
                    }
                    output
                }
                _ => b"error authentication incomplete".to_vec(),
            },
            _ => b"error unknown rpc operation".to_vec(),
        }
    }

    fn input(&mut self, agent: &Agent, input: &[u8]) -> Vec<u8> {
        if matches!(self.phase, Phase::WpaChallenge) {
            let Ok(challenge) = <&[u8; 76]>::try_from(input) else {
                return b"error invalid WPA challenge".to_vec();
            };
            let Some(pmk) = &agent.wpa_pmk else {
                return b"error missing WPA key".to_vec();
            };
            self.phase = Phase::WpaResponse(wpapsk::pairwise_key(pmk, challenge));
            return b"ok".to_vec();
        }
        if let Phase::NetworkChallenge(protocol) = self.phase {
            let proof = if protocol == Protocol::P9Cr {
                let challenge = std::str::from_utf8(input)
                    .ok()
                    .filter(|text| {
                        (1..=7).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|text| text.parse().ok());
                let Some(proof) = challenge
                    .and_then(|number| network_response(agent.key.des.as_deref()?, number))
                else {
                    return b"error invalid p9cr challenge".to_vec();
                };
                proof.to_vec()
            } else {
                let (Some(secret), Ok(challenge)) = (&agent.password, input.try_into()) else {
                    return b"error invalid VNC challenge".to_vec();
                };
                vnc_response(secret.as_bytes(), challenge).to_vec()
            };
            self.phase = Phase::NetworkResponse(Zeroizing::new(proof));
            return b"ok".to_vec();
        }
        if matches!(self.phase, Phase::ChapChallenge) {
            let [id, challenge @ ..] = input else {
                return b"error invalid CHAP challenge".to_vec();
            };
            let Ok(challenge) = <&[u8; CHALLEN]>::try_from(challenge) else {
                return b"error invalid CHAP challenge".to_vec();
            };
            let Some(secret) = agent.password.as_ref() else {
                return b"error missing CHAP key".to_vec();
            };
            self.phase = Phase::ChapResponse(Zeroizing::new(chap_digest(
                *id,
                secret.as_bytes(),
                challenge,
            )));
            return b"ok".to_vec();
        }
        if matches!(self.phase, Phase::HttpDigestChallenge) {
            let Some((realm, password)) = agent.realm.as_deref().zip(agent.password.as_ref()) else {
                return b"error missing HTTP digest key".to_vec();
            };
            let Some(fields) = std::str::from_utf8(input)
                .ok()
                .and_then(|text| attributes(text).ok())
            else {
                return b"error invalid HTTP digest challenge".to_vec();
            };
            let [nonce, method, uri] = fields.as_slice() else {
                return b"error invalid HTTP digest challenge".to_vec();
            };
            if [nonce, method, uri].iter().any(|field| {
                field.is_empty() || field.chars().any(char::is_control)
            }) {
                return b"error invalid HTTP digest challenge".to_vec();
            }
            let ha1 = digest_fields(&[
                agent.user.as_bytes(),
                realm.as_bytes(),
                password.as_bytes(),
            ]);
            let ha2 = digest_fields(&[method.as_bytes(), uri.as_bytes()]);
            self.phase = Phase::DigestResponse(digest_fields(&[
                ha1.as_ref(),
                nonce.as_bytes(),
                ha2.as_ref(),
            ]));
            return b"ok".to_vec();
        }
        if let Phase::MailChallenge(protocol) = self.phase {
            if input.is_empty()
                || input.len() > AUTH_RPC_MAX
                || (protocol == Protocol::Apop && !input.iter().all(u8::is_ascii_graphic))
            {
                return b"error invalid mail challenge".to_vec();
            }
            let Some(secret) = agent.password.as_ref() else {
                return b"error missing mail key".to_vec();
            };
            let digest = Zeroizing::new(if protocol == Protocol::Apop {
                let mut md5 = MD5::new();
                md5.update(input);
                md5.update(secret.as_bytes());
                md5.finalize()
            } else {
                hmac_md5(secret.as_bytes(), input)
            });
            self.phase = Phase::DigestResponse(encode_digest(&digest));
            return b"ok".to_vec();
        }
        if matches!(self.phase, Phase::MailUser(..) | Phase::MailProof(..)) {
            let stage = std::mem::replace(&mut self.phase, Phase::Failed);
            match stage {
                Phase::MailUser(exchange, expected) => {
                    let user = std::str::from_utf8(input).ok().filter(|user| {
                        keyring::valid_user(user)
                            && expected.as_deref().is_none_or(|name| name == *user)
                    });
                    if let Some(user) = user {
                        self.phase = Phase::MailProof(exchange, expected, user.to_owned());
                        return b"ok".to_vec();
                    }
                    self.phase = Phase::MailUser(exchange, expected);
                    return b"error invalid mail identity".to_vec();
                }
                Phase::MailProof(mut exchange, expected, user) => {
                    if !exchange.valid_proof(input) {
                        self.phase = Phase::MailProof(exchange, expected, user);
                        return b"error invalid challenge response format".to_vec();
                    }
                    match exchange.verify(agent, &user, input) {
                        Ok(Some(info)) => {
                            if expected.is_none() {
                                append_attr(&mut self.public, "user", &user);
                            }
                            self.phase = Phase::Done(info);
                            return b"ok".to_vec();
                        }
                        Ok(None) => self.phase = Phase::MailUser(exchange, expected),
                        Err(_) => {}
                    }
                    return b"error mail authentication failed".to_vec();
                }
                _ => unreachable!(),
            }
        }
        let expected = match self.phase {
            Phase::Offer(_) | Phase::Choice(_)
                if input.len() <= AUTH_RPC_MAX && input.last() == Some(&0) => input.len(),
            Phase::Offer(_) | Phase::Choice(_) if input.len() < AUTH_RPC_MAX => AUTH_RPC_MAX,
            Phase::Offer(_) | Phase::Choice(_) => {
                return b"error unterminated protocol selection".to_vec()
            }
            Phase::Ack(_) => 3,
            Phase::TicketRequest(_) => TICKREQLEN,
            Phase::Authenticator(..) => AUTHENTLEN,
            Phase::ClientChallenge | Phase::Dp9ikServerChallenge => CHALLEN,
            Phase::ClientProof { .. } => TICKETLEN + AUTHENTLEN,
            Phase::Dp9ikRequest(_) => TICKREQLEN + PAK_PUBLIC_LEN,
            Phase::Dp9ikServerPak { .. } => PAK_PUBLIC_LEN,
            Phase::Dp9ikClientProof { .. } => dp9ik::TICKET_LEN + dp9ik::AUTHENTICATOR_LEN,
            Phase::Dp9ikServerProof { .. } => dp9ik::AUTHENTICATOR_LEN,
            _ => return b"phase write while protocol expects read or start".to_vec(),
        };
        if input.len() < expected {
            return format!("toosmall {expected}").into_bytes();
        }
        let step = std::mem::replace(&mut self.phase, Phase::Failed);
        if input.len() != expected {
            return b"error invalid authentication message length".to_vec();
        }
        let result = match step {
            Phase::Offer(candidates) => negotiate_p9any(candidates, Role::Client, input),
            Phase::Choice(candidates) => negotiate_p9any(candidates, Role::Server, input),
            _ => advance(step, agent, input).map(|phase| (phase, None)),
        };
        match result {
            Ok((phase, selected)) => {
                if let Some((selected, negotiated_domain)) = selected {
                    if negotiated_domain {
                        append_attr(&mut self.public, "dom", &selected.domain);
                    }
                    self.agent = Some(selected);
                }
                self.phase = phase;
                b"ok".to_vec()
            }
            Err(error) => response(b"error ", error.as_bytes()),
        }
    }
}

struct Start {
    agent: Arc<Agent>,
    candidates: Vec<Arc<Agent>>,
    protocol: Protocol,
    public: Vec<u8>,
    mail_user: Option<String>,
}

fn start_protocol(
    input: &[u8],
    select: impl FnOnce(&Pattern<'_>) -> Vec<Arc<Agent>>,
) -> Option<Start> {
    let pattern = std::str::from_utf8(input).ok()?;
    let fields = attributes(pattern).ok()?;
    let mut protocol = None;
    let (mut role, mut user, mut domain, mut server, mut service) = (None, None, None, None, None);
    let (mut realm, mut essid) = (None, None);
    for field in &fields {
        let (name, value) = field
            .split_once('=')
            .map_or((field.as_str(), None), |(name, value)| (name, Some(value)));
        match name {
            "proto" if protocol.is_none() => protocol = Some(Protocol::parse(value?)?),
            "role" if role.is_none() => role = Some(value?),
            "user" if user.is_none() => user = Some(Some(value?)),
            "dom" if domain.is_none() => domain = Some(Some(value?)),
            "user?" if user.is_none() => user = Some(None),
            "dom?" if domain.is_none() => domain = Some(None),
            "server" if server.is_none() => server = Some(value?),
            "service" if service.is_none() => service = Some(value?),
            "realm" if realm.is_none() => realm = Some(value?),
            "essid" if essid.is_none() => essid = Some(value?),
            _ => return None,
        }
    }
    let protocol = protocol?;
    let pattern = Pattern {
        protocol,
        role,
        user: user.flatten(),
        domain: domain.flatten(),
        server,
        service,
        realm,
        essid,
    };
    let challenge_server = pattern.challenge_server();
    if (protocol == Protocol::HttpDigest) != realm.is_some()
        || (protocol == Protocol::WpaPsk && (essid.is_none() || server.is_some() || service.is_some()))
        || (essid.is_some() && protocol != Protocol::WpaPsk && (protocol != Protocol::Pass || service != Some("wpa")))
        || (!protocol.uses_password() && (server.is_some() || service.is_some()))
        || (challenge_server
            && (server.is_some()
                || service.is_some()
                || pattern.user.is_some_and(|user| !keyring::valid_user(user))))
        || (challenge_server && matches!(protocol, Protocol::P9Cr | Protocol::Vnc) && pattern.user.is_none())
        || (!challenge_server && matches!(protocol, Protocol::Apop | Protocol::Cram) && server.is_none())
    {
        return None;
    }
    let mut candidates = select(&pattern);
    candidates.retain(|agent| {
        let role_matches = if protocol.uses_password() && !challenge_server {
            (protocol == Protocol::Pass && role.is_none()) || role == Some("client")
        } else {
            role == Some(agent.role.as_str())
        };
        role_matches
            && pattern.domain.is_none_or(|domain| domain == agent.domain)
            && pattern.realm == agent.realm.as_deref()
            && agent.supports(if challenge_server { Protocol::P9Any } else { protocol })
    });
    let agent = Arc::clone(candidates.first()?);
    let mut public = Vec::new();
    for (name, value) in [
        ("proto", Some(protocol.name())),
        ("role", role),
        (
            "user",
            if challenge_server {
                pattern.user
            } else {
                (!agent.user.is_empty()).then_some(agent.user.as_str())
            },
        ),
        ("dom", (candidates.len() == 1).then_some(agent.domain.as_str())),
        ("server", server),
        ("service", service),
        ("realm", realm),
        ("essid", essid),
    ] {
        if let Some(value) = value {
            append_attr(&mut public, name, value);
        }
    }
    (public.len() <= AUTH_RPC_MAX - b"ok ".len()).then(|| Start {
        agent,
        candidates,
        protocol,
        public,
        mail_user: if challenge_server {
            pattern.user.map(str::to_owned)
        } else {
            None
        },
    })
}

fn append_attr(public: &mut Vec<u8>, name: &str, value: &str) {
    if !public.is_empty() {
        public.push(b' ');
    }
    public.extend_from_slice(name.as_bytes());
    public.push(b'=');
    quote_field(public, value);
}

const TICKET_PROTOCOLS: [Protocol; 2] = [Protocol::Dp9ik, Protocol::P9Sk1];

fn start_p9any(role: Role, candidates: Vec<Arc<Agent>>) -> Result<Phase, &'static str> {
    if role == Role::Client {
        return Ok(Phase::Offer(candidates));
    }
    let mut offer = String::from("v.2");
    for protocol in TICKET_PROTOCOLS {
        for agent in candidates.iter().filter(|agent| agent.supports(protocol)) {
            use std::fmt::Write as _;
            write!(offer, " {}@{}", protocol.name(), agent.domain).unwrap();
            if offer.len() >= AUTH_RPC_MAX - b"ok ".len() {
                return Err("authentication offer too large");
            }
        }
    }
    offer.push('\0');
    Ok(Phase::Send(offer.into_bytes(), Box::new(Phase::Choice(candidates))))
}

fn start_phase(
    protocol: Protocol,
    agent: &Agent,
    mail_user: Option<String>,
) -> Result<Phase, &'static str> {
    match (protocol, agent.role) {
        (Protocol::Pass, _) => Ok(Phase::HavePass),
        (Protocol::HttpDigest, Role::Client) => Ok(Phase::HttpDigestChallenge),
        (Protocol::HttpDigest, Role::Server) => Err("HTTP digest server is not supported"),
        (Protocol::WpaPsk, Role::Client) => Ok(Phase::WpaChallenge),
        (Protocol::WpaPsk, Role::Server) => Err("WPA server is not supported"),
        (Protocol::P9Cr | Protocol::Vnc, Role::Client) => Ok(Phase::NetworkChallenge(protocol)),
        (Protocol::P9Cr | Protocol::Vnc, Role::Server) => {
            let user = mail_user.ok_or("missing network authentication user")?;
            let (exchange, challenge) = mail::Exchange::start(agent, protocol, &user)
                .map_err(|_| "cannot obtain network challenge from auth server")?;
            Ok(Phase::Send(
                challenge,
                Box::new(Phase::MailProof(Box::new(exchange), Some(user.clone()), user)),
            ))
        }
        (Protocol::Chap, Role::Client) => Ok(Phase::ChapChallenge),
        (Protocol::Apop | Protocol::Cram, Role::Client) => Ok(Phase::MailChallenge(protocol)),
        (Protocol::Apop | Protocol::Chap | Protocol::Cram, Role::Server) => {
            let (exchange, challenge) = mail::Exchange::start(agent, protocol, "")
                .map_err(|_| "cannot obtain mail challenge from auth server")?;
            Ok(Phase::Send(
                challenge,
                Box::new(Phase::MailUser(Box::new(exchange), mail_user)),
            ))
        }
        (Protocol::P9Any, _) => unreachable!(),
        (Protocol::P9Sk1, Role::Server) => Ok(Phase::ClientChallenge),
        (Protocol::Dp9ik, Role::Server) => Ok(Phase::Dp9ikServerChallenge),
        (_, Role::Client) => {
            let bytes = random::<CHALLEN>()?;
            let next = match protocol {
                Protocol::P9Sk1 => Phase::TicketRequest(bytes),
                Protocol::Dp9ik => Phase::Dp9ikRequest(bytes),
                _ => unreachable!(),
            };
            Ok(Phase::Send(bytes.to_vec(), Box::new(next)))
        }
    }
}

fn negotiate_p9any(
    candidates: Vec<Arc<Agent>>,
    role: Role,
    input: &[u8],
) -> Result<(Phase, Option<(Arc<Agent>, bool)>), &'static str> {
    let message = std::str::from_utf8(&input[..input.len() - 1])
        .map_err(|_| "invalid protocol negotiation message")?;
    if message.contains('\0') {
        return Err("invalid protocol negotiation message");
    }
    let (reply, next, selected) = match role {
        Role::Client => {
            let mut protocols = message.split_whitespace().peekable();
            let version_two = protocols.peek() == Some(&"v.2");
            if version_two {
                protocols.next();
            } else if protocols
                .peek()
                .is_some_and(|protocol| protocol.starts_with("v."))
            {
                return Err("unsupported p9any version");
            }
            let offered = protocols
                .filter_map(|item| item.split_once('@'))
                .collect::<Vec<_>>();
            let (protocol, agent) = TICKET_PROTOCOLS
                .into_iter()
                .find_map(|protocol| {
                    candidates.iter().find(|agent| {
                        agent.supports(protocol)
                            && offered.contains(&(protocol.name(), agent.domain.as_str()))
                    }).map(|agent| (protocol, agent))
                })
                .ok_or("no matching authentication key")?;
            let next = if version_two {
                Phase::Ack(protocol)
            } else {
                start_phase(protocol, agent, None)?
            };
            (
                format!("{} {}\0", protocol.name(), agent.domain).into_bytes(),
                next,
                agent,
            )
        }
        Role::Server => {
            let (protocol, agent) = TICKET_PROTOCOLS
                .into_iter()
                .find_map(|protocol| {
                    candidates.iter().find(|agent| {
                        agent.supports(protocol)
                            && message.split_whitespace().eq([protocol.name(), &agent.domain])
                    }).map(|agent| (protocol, agent))
                })
                .ok_or("protocol selection does not match offer")?;
            (b"OK\0".to_vec(), start_phase(protocol, agent, None)?, agent)
        }
    };
    Ok((
        Phase::Send(reply, Box::new(next)),
        Some((Arc::clone(selected), candidates.len() > 1)),
    ))
}

fn advance(phase: Phase, agent: &Agent, input: &[u8]) -> Result<Phase, &'static str> {
    match phase {
        Phase::Ack(protocol) if input == b"OK\0" => start_phase(protocol, agent, None),
        Phase::TicketRequest(challenge) => {
            let request = TicketRequest::from_server(
                input.try_into().map_err(|_| "invalid ticket request")?,
                &agent.user,
            )
            .map_err(|_| "invalid ticket request")?;
            if request.domain != agent.domain {
                return Err("ticket request domain does not match offer");
            }
            let (client, server) = agent.tickets(&request)?;
            let ticket = verify_ticket(agent.des_key()?, AUTH_TC, &request.challenge, client)
                .map_err(|_| "invalid client ticket")?;
            if ticket.client != agent.user || ticket.server != agent.user {
                return Err("ticket identity does not match key");
            }
            let mut proof = server.to_vec();
            proof.extend_from_slice(&create_authenticator(
                &ticket.session_key,
                AUTH_AC,
                &request.challenge,
            ));
            Ok(Phase::Send(
                proof,
                Box::new(Phase::Authenticator(challenge, ticket)),
            ))
        }
        Phase::Authenticator(challenge, ticket)
            if input.try_into().is_ok_and(|wire| {
                verify_authenticator(&ticket.session_key, AUTH_AS, &challenge, wire)
            }) =>
        {
            Ok(Phase::Done(ticket.into()))
        }
        Phase::ClientChallenge => {
            let client_challenge = input.try_into().map_err(|_| "invalid client challenge")?;
            let server_challenge = random()?;
            let request =
                TicketRequest::encode_server(&agent.user, &agent.domain, &server_challenge)
                    .map_err(|_| "invalid server ticket request")?;
            Ok(Phase::Send(
                request.to_vec(),
                Box::new(Phase::ClientProof {
                    client_challenge,
                    server_challenge,
                }),
            ))
        }
        Phase::ClientProof {
            client_challenge,
            server_challenge,
        } => {
            let (wire_ticket, proof) = input.split_at(TICKETLEN);
            let ticket = verify_ticket(
                agent.des_key()?,
                AUTH_TS,
                &server_challenge,
                wire_ticket.try_into().unwrap(),
            )
            .map_err(|_| "invalid server ticket")?;
            if !verify_authenticator(
                &ticket.session_key,
                AUTH_AC,
                &server_challenge,
                proof.try_into().unwrap(),
            ) {
                return Err("invalid client authenticator");
            }
            let proof = create_authenticator(&ticket.session_key, AUTH_AS, &client_challenge);
            Ok(Phase::Send(
                proof.to_vec(),
                Box::new(Phase::Done(ticket.into())),
            ))
        }
        Phase::Dp9ikRequest(challenge) => {
            let (wire, peer) = input.split_at(TICKREQLEN);
            let request = TicketRequest::from_server_with_kind(
                wire.try_into().unwrap(),
                &agent.user,
                AUTH_PAK,
            )
            .map_err(|_| "invalid AuthPAK request")?;
            if request.domain != agent.domain {
                return Err("ticket request domain does not match offer");
            }
            let (relay, ticket, server) =
                agent.dp9ik_tickets(&request, peer.try_into().unwrap())?;
            if ticket.user != agent.user || ticket.server_user != agent.user {
                return Err("ticket identity does not match key");
            }
            let nonce = random()?;
            let auth = dp9ik::seal_authenticator(&ticket.key, AUTH_AC, &request.challenge, &nonce)
                .map_err(|_| "invalid client authenticator")?;
            let mut proof = server.to_vec();
            proof.extend_from_slice(&auth);
            Ok(Phase::Send(
                relay.to_vec(),
                Box::new(Phase::Send(
                    proof,
                    Box::new(Phase::Dp9ikServerProof {
                        ticket,
                        challenge,
                        nonce,
                    }),
                )),
            ))
        }
        Phase::Dp9ikServerChallenge => {
            let client_challenge = input.try_into().unwrap();
            let server_challenge = random()?;
            let mut request =
                TicketRequest::encode_server(&agent.user, &agent.domain, &server_challenge)
                    .map_err(|_| "invalid AuthPAK request")?;
            request[0] = AUTH_PAK;
            let pak = Box::new(agent.start_pak(true)?);
            let mut reply = request.to_vec();
            reply.extend_from_slice(pak.public());
            Ok(Phase::Send(
                reply,
                Box::new(Phase::Dp9ikServerPak {
                    pak,
                    client_challenge,
                    server_challenge,
                }),
            ))
        }
        Phase::Dp9ikServerPak {
            pak,
            client_challenge,
            server_challenge,
        } => {
            let key = pak
                .finish(input.try_into().unwrap())
                .map_err(|_| "invalid AuthPAK public value")?;
            Ok(Phase::Dp9ikClientProof {
                key,
                client_challenge,
                server_challenge,
            })
        }
        Phase::Dp9ikClientProof {
            key,
            client_challenge,
            server_challenge,
        } => {
            let (wire, auth) = input.split_at(dp9ik::TICKET_LEN);
            let ticket =
                dp9ik::Ticket::open(&key, AUTH_TS, &server_challenge, wire.try_into().unwrap())
                    .map_err(|_| "invalid server ticket")?;
            let client_nonce = dp9ik::open_authenticator(
                &ticket.key,
                AUTH_AC,
                &server_challenge,
                auth.try_into().unwrap(),
            )
            .map_err(|_| "invalid client authenticator")?;
            let server_nonce = random()?;
            let reply =
                dp9ik::seal_authenticator(&ticket.key, AUTH_AS, &client_challenge, &server_nonce)
                    .map_err(|_| "invalid server authenticator")?;
            let info = AuthInfo::dp9ik(ticket, &client_nonce, &server_nonce);
            Ok(Phase::Send(reply.to_vec(), Box::new(Phase::Done(info))))
        }
        Phase::Dp9ikServerProof {
            ticket,
            challenge,
            nonce,
        } => {
            let server_nonce = dp9ik::open_authenticator(
                &ticket.key,
                AUTH_AS,
                &challenge,
                input.try_into().unwrap(),
            )
            .map_err(|_| "invalid server authenticator")?;
            Ok(Phase::Done(AuthInfo::dp9ik(ticket, &nonce, &server_nonce)))
        }
        _ => Err("invalid authentication response"),
    }
}

fn encode_digest(digest: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut encoded = Zeroizing::new([0; 32]);
    let digits = b"0123456789abcdef";
    for (byte, pair) in digest.iter().zip(encoded.chunks_exact_mut(2)) {
        pair[0] = digits[(byte >> 4) as usize];
        pair[1] = digits[(byte & 0xf) as usize];
    }
    encoded
}

fn digest_fields(fields: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut hash = MD5::new();
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            hash.update(b":");
        }
        hash.update(field);
    }
    encode_digest(&Zeroizing::new(hash.finalize()))
}

fn random<const SIZE: usize>() -> Result<[u8; SIZE], &'static str> {
    let mut buffer = [0; SIZE];
    plan9_security::random::fill_secure(&mut buffer).map_err(|_| "random source unavailable")?;
    Ok(buffer)
}

fn response(prefix: &[u8], data: &[u8]) -> Vec<u8> {
    let mut response = prefix.to_vec();
    response.extend_from_slice(data);
    response
}

fn quote_field(output: &mut Vec<u8>, field: &str) {
    if field.is_empty() || field.bytes().any(|byte| byte <= b' ' || byte == b'\'') {
        output.push(b'\'');
        for byte in field.bytes() {
            output.push(byte);
            if byte == b'\'' {
                output.push(byte);
            }
        }
        output.push(b'\'');
    } else {
        output.extend_from_slice(field.as_bytes());
    }
}

struct ConnectionFiles {
    rpc_path: u64,
    ctl_path: u64,
    protos_path: u64,
    rpcs: BTreeMap<u32, Rpc>,
    listings: HashMap<u32, Vec<u8>>,
}

fn serve(mut stream: UnixStream, keys: &Keyring) -> io::Result<()> {
    stream.set_write_timeout(Some(TIMEOUT))?;
    let tree = Tree::new("agent", "agent", 0o555, None);
    let create = |name, mode| {
        tree.create(&tree.root(), name, "agent", mode)
            .map_err(|error| io::Error::other(error.to_string()))
    };
    let rpc_path = create("rpc", 0o666)?.dir.borrow().qid.path;
    let ctl_path = create("ctl", 0o666)?.dir.borrow().qid.path;
    let protos = create("protos", 0o444)?;
    protos.dir.borrow_mut().length = PROTOCOLS.len() as u64;
    let protos_path = protos.dir.borrow().qid.path;
    let config = P9ServerConfig {
        max_msize: MSIZE,
        ..P9ServerConfig::default()
    };
    let mut connection = P9Connection::with_server(P9Server::with_tree(config, tree));
    let mut files = ConnectionFiles {
        rpc_path,
        ctl_path,
        protos_path,
        rpcs: BTreeMap::new(),
        listings: HashMap::new(),
    };
    let mut frame = Zeroizing::new([0; MSIZE as usize]);
    loop {
        if stream.read(&mut frame[..1])? == 0 {
            return Ok(());
        }
        stream.read_exact(&mut frame[1..4])?;
        let size = u32::from_le_bytes(frame[..4].try_into().unwrap());
        if !(7..=MSIZE).contains(&size) {
            return Err(io::Error::other("invalid factotum 9P request size"));
        }
        stream.read_exact(&mut frame[4..size as usize])?;
        let reply = connection.handle_data_with(&frame[..size as usize], |server, request| {
            handle(server, &mut files, keys, request)
        });
        frame[..size as usize].zeroize();
        let reply = Zeroizing::new(
            reply.map_err(|error| io::Error::other(format!("factotum 9P: {error:?}")))?,
        );
        stream.write_all(&reply)?;
    }
}

fn handle(
    server: &mut P9Server,
    files: &mut ConnectionFiles,
    keys: &Keyring,
    request: P9Msg,
) -> Result<P9Msg, ServerError> {
    let path = |fid| {
        server
            .session()
            .get_fid(u64::from(fid))
            .map(|entry| entry.qid.path)
    };
    match request {
        P9Msg::TVersion { .. } => {
            files.rpcs.clear();
            files.listings.clear();
        }
        P9Msg::TClunk { fid, .. } => {
            files.rpcs.remove(&fid);
            files.listings.remove(&fid);
        }
        P9Msg::TCreate { .. } | P9Msg::TRemove { .. } | P9Msg::TWStat { .. } => {
            return Err(ServerError::PermissionDenied)
        }
        P9Msg::TRead {
            fid, tag, count, ..
        } if files.rpcs.contains_key(&fid) => {
            let rpc = files.rpcs.get_mut(&fid).unwrap();
            let reply = rpc.reply.as_ref().ok_or("no pending rpc request")?;
            let entry = server
                .session()
                .get_fid(u64::from(fid))
                .ok_or("unknown rpc fid")?;
            if !matches!(entry.mode, OpenMode::Read | OpenMode::ReadWrite)
                || reply.len() > count.min(entry.iounit) as usize
            {
                return Err("rpc reply cannot fit in read".into());
            }
            return Ok(P9Msg::RRead {
                tag,
                data: std::mem::take(&mut *rpc.reply.take().unwrap()),
            });
        }
        P9Msg::TWrite { fid, tag, data, .. } if files.rpcs.contains_key(&fid) => {
            let data = Zeroizing::new(data);
            let rpc = files.rpcs.get_mut(&fid).unwrap();
            let entry = server
                .session()
                .get_fid(u64::from(fid))
                .ok_or("unknown rpc fid")?;
            if !matches!(entry.mode, OpenMode::Write | OpenMode::ReadWrite)
                || data.len() > (AUTH_RPC_MAX + RPC_WRITE_PREFIX.len()).min(entry.iounit as usize)
            {
                return Err("invalid rpc write".into());
            }
            if rpc.reply.is_some() {
                return Err("previous rpc reply still pending".into());
            }
            rpc.reply = Some(Zeroizing::new(
                rpc.command_with_keys(&data, |pattern| keys.select(pattern)),
            ));
            return Ok(P9Msg::RWrite {
                tag,
                count: data.len() as u32,
            });
        }
        P9Msg::TRead {
            fid,
            tag,
            offset,
            count,
        } if matches!(path(fid), Some(path) if path == files.ctl_path || path == files.protos_path) =>
        {
            let entry = server.session().get_fid(u64::from(fid)).unwrap();
            if !matches!(entry.mode, OpenMode::Read | OpenMode::ReadWrite) {
                return Err(ServerError::PermissionDenied);
            }
            let listing = if entry.qid.path == files.protos_path {
                PROTOCOLS
            } else {
                match files.listings.entry(fid) {
                    std::collections::hash_map::Entry::Occupied(mut entry) if offset == 0 => {
                        entry.insert(keys.list()?);
                        entry.into_mut()
                    }
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => entry.insert(keys.list()?),
                }
            };
            let start = offset.min(listing.len() as u64) as usize;
            let end = start + (count.min(entry.iounit) as usize).min(listing.len() - start);
            return Ok(P9Msg::RRead {
                tag,
                data: listing[start..end].to_vec(),
            });
        }
        P9Msg::TWrite { fid, tag, data, .. } if path(fid) == Some(files.ctl_path) => {
            let data = Zeroizing::new(data);
            let entry = server.session().get_fid(u64::from(fid)).unwrap();
            if !matches!(entry.mode, OpenMode::Write | OpenMode::ReadWrite)
                || data.len() > AUTH_RPC_MAX.min(entry.iounit as usize)
            {
                return Err("invalid control write".into());
            }
            keys.control(&data)?;
            return Ok(P9Msg::RWrite {
                tag,
                count: data.len() as u32,
            });
        }
        P9Msg::TOpen { mode, .. } if mode & 0x40 != 0 => {
            return Err(ServerError::PermissionDenied);
        }
        P9Msg::TOpen { fid, .. } => {
            let reply = server.handle_message(request)?;
            if matches!(reply, P9Msg::ROpen { qid, .. } if qid.path == files.rpc_path) {
                files.rpcs.insert(fid, Rpc::new());
            }
            return Ok(reply);
        }
        _ => {}
    }
    server.handle_message(request)
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (role, arguments) = match args.as_slice() {
        [flag, rest @ ..] if flag == "--server" => (Role::Server, rest),
        args => (Role::Client, args),
    };
    let [socket, domain, user, keys, servers @ ..] = arguments else {
        return Err(io::Error::other(
            "usage: rust-factotum [--server] SOCKET DOMAIN USER KEYFILE [AUTH_SERVER_IP:PORT] [--auth-domain=DOMAIN=IP:PORT ...]",
        ));
    };
    if !valid_domain(domain) {
        return Err(io::Error::other("invalid authentication domain"));
    }
    let credentials = load_keys(keys)?;
    if !credentials.contains_key(user) {
        return Err(io::Error::other("default user not in key file"));
    }
    let (auth_server, additional_domains) = match servers {
        [address, rest @ ..] if !address.starts_with("--") => {
            (Some(address.parse().map_err(io::Error::other)?), rest)
        }
        _ => (None, servers),
    };
    let mut keyring = Keyring::new(
        user.clone(),
        domain.clone(),
        role,
        auth_server,
        credentials,
    );
    for option in additional_domains {
        let (domain, address) = option
            .strip_prefix("--auth-domain=")
            .and_then(|argument| argument.split_once('='))
            .ok_or_else(|| io::Error::other("expected --auth-domain=DOMAIN=IP:PORT"))?;
        let address = address.parse().map_err(io::Error::other)?;
        keyring
            .add_auth_domain(domain.to_owned(), address)
            .map_err(io::Error::other)?;
    }
    let keyring = Arc::new(keyring);
    let path = Path::new(socket);
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let metadata = parent.metadata()?;
    if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other(
            "socket directory must be private and owned by the agent user",
        ));
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = stream?;
        if connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
            continue;
        }
        connections.fetch_add(1, Ordering::Relaxed);
        let active = Arc::clone(&connections);
        let keyring = Arc::clone(&keyring);
        if let Err(error) = std::thread::Builder::new().spawn(move || {
            let _ = serve(stream, &keyring);
            active.fetch_sub(1, Ordering::Relaxed);
        }) {
            connections.fetch_sub(1, Ordering::Relaxed);
            eprintln!("rust-factotum: {error}");
        }
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rust-factotum: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plan9_servers::P9Codec;

    fn agent(role: Role) -> Agent {
        Agent {
            domain: "example".into(),
            user: "glenda".into(),
            key: Credential {
                des: Some(Zeroizing::new([33; 7])),
                aes: None,
            },
            password: None,
            realm: None,
            wpa_pmk: None,
            role,
            auth_server: None,
        }
    }

    #[test]
    fn network_challenge_clients_match_des_vectors() {
        let mut agent = agent(Role::Client);
        agent.key.des = Some(Zeroizing::new([0; 7]));
        agent.password = Some(Arc::new(Zeroizing::new("password".into())));
        let mut rpc = Rpc::new();
        assert_eq!(rpc.command(&agent, b"start proto=p9cr role=client"), b"ok");
        assert!(rpc.command(&agent, b"write 12345x").starts_with(b"error "));
        assert_eq!(rpc.command(&agent, b"write 12345"), b"ok");
        assert_eq!(rpc.command(&agent, b"read"), b"ok 4f2ff08b");
        assert_eq!(rpc.command(&agent, b"read"), b"done");

        assert_eq!(rpc.command(&agent, b"start proto=vnc role=client"), b"ok");
        assert!(rpc.command(&agent, b"write short").starts_with(b"error "));
        let challenge = core::array::from_fn::<_, 16, _>(|index| index as u8);
        assert_eq!(rpc.command(&agent, &[b"write ".as_slice(), &challenge].concat()), b"ok");
        assert_eq!(rpc.command(&agent, b"read"), b"ok \xb8\x66\x92\x41\x25\xc8\xee\xbb\x9d\xeb\xc1\xdb\x61\xc5\x38\xe2");
        assert_eq!(rpc.command(&agent, b"read"), b"done");
    }

    #[test]
    fn control_updates_other_connections_without_resetting_live_rpcs() {
        fn exchange(stream: &mut UnixStream, message: P9Msg) -> P9Msg {
            let codec = P9Codec::new();
            stream.write_all(&codec.encode(&message).unwrap()).unwrap();
            let mut frame = vec![0; 4];
            stream.read_exact(&mut frame).unwrap();
            let size = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
            frame.resize(size, 0);
            stream.read_exact(&mut frame[4..]).unwrap();
            codec.decode(&frame).unwrap()
        }

        fn connect(stream: &mut UnixStream, name: &str, mode: u8) {
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            assert!(matches!(
                exchange(
                    stream,
                    P9Msg::TVersion {
                        tag: u16::MAX,
                        msize: MSIZE,
                        version: "9P2000".into(),
                    }
                ),
                P9Msg::RVersion { .. }
            ));
            assert!(matches!(
                exchange(
                    stream,
                    P9Msg::TAttach {
                        tag: 1,
                        fid: 1,
                        afid: u32::MAX,
                        uname: "glenda".into(),
                        aname: String::new(),
                    }
                ),
                P9Msg::RAttach { .. }
            ));
            assert!(matches!(
                exchange(
                    stream,
                    P9Msg::TWalk {
                        tag: 2,
                        fid: 1,
                        new_fid: 2,
                        names: vec![name.into()],
                    }
                ),
                P9Msg::RWalk { .. }
            ));
            assert!(matches!(
                exchange(
                    stream,
                    P9Msg::TOpen {
                        tag: 3,
                        fid: 2,
                        mode,
                    }
                ),
                P9Msg::ROpen { .. }
            ));
        }

        fn write(stream: &mut UnixStream, data: &[u8]) -> P9Msg {
            exchange(
                stream,
                P9Msg::TWrite {
                    tag: 4,
                    fid: 2,
                    offset: 0,
                    data: data.to_vec(),
                },
            )
        }

        fn read(stream: &mut UnixStream, offset: u64, count: u32) -> Vec<u8> {
            let reply = exchange(
                stream,
                P9Msg::TRead {
                    tag: 5,
                    fid: 2,
                    offset,
                    count,
                },
            );
            let P9Msg::RRead { data, .. } = reply else {
                panic!("{reply:?}")
            };
            data
        }

        let keys = Keyring::new(
            "glenda".into(),
            "example".into(),
            Role::Server,
            None,
            HashMap::from([("glenda".into(), agent(Role::Server).key)]),
        );
        std::thread::scope(|scope| {
            let (mut ctl, ctl_server) = UnixStream::pair().unwrap();
            let (mut rpc, rpc_server) = UnixStream::pair().unwrap();
            let (mut protos, protos_server) = UnixStream::pair().unwrap();
            scope.spawn(|| serve(ctl_server, &keys).unwrap());
            scope.spawn(|| serve(rpc_server, &keys).unwrap());
            scope.spawn(|| serve(protos_server, &keys).unwrap());
            connect(&mut ctl, "ctl", 2);
            connect(&mut rpc, "rpc", 2);
            connect(&mut protos, "protos", 0);
            assert_eq!(read(&mut protos, 0, 4096), PROTOCOLS);

            let add = b"key proto=dp9ik proto=p9sk1 user=alice dom=example role=server !password='two words''x'\n";
            assert!(matches!(write(&mut ctl, add), P9Msg::RWrite { .. }));
            let mut listing = read(&mut ctl, 0, 14);
            assert!(matches!(
                write(&mut ctl, b"key proto=p9sk1 user=alice !hex=not-a-key"),
                P9Msg::RError { .. }
            ));
            let start = b"start proto=p9any role=server user='alice' dom?";
            assert!(matches!(write(&mut rpc, start), P9Msg::RWrite { .. }));
            assert_eq!(read(&mut rpc, 0, 4096), b"ok");
            assert!(matches!(
                write(&mut ctl, b"delkey user=alice proto=dp9ik !password?\n"),
                P9Msg::RWrite { .. }
            ));
            listing.extend(read(&mut ctl, 14, 4096));
            let listing = String::from_utf8(listing).unwrap();
            assert!(listing.contains("proto=dp9ik dom=example user=alice role=server !password?"));
            assert!(!listing.contains("two words"));
            assert!(matches!(write(&mut rpc, b"read"), P9Msg::RWrite { .. }));
            assert_eq!(
                read(&mut rpc, 0, 4096),
                b"ok v.2 dp9ik@example p9sk1@example\0"
            );
            assert!(matches!(write(&mut rpc, start), P9Msg::RWrite { .. }));
            assert_eq!(read(&mut rpc, 0, 4096), b"ok");
            assert!(matches!(write(&mut rpc, b"read"), P9Msg::RWrite { .. }));
            assert_eq!(read(&mut rpc, 0, 4096), b"ok v.2 p9sk1@example\0");

            assert!(matches!(
                write(
                    &mut ctl,
                    b"key proto=pass user=alice !password='two words''x'"
                ),
                P9Msg::RWrite { .. }
            ));
            let listing = read(&mut ctl, 0, 4096);
            assert!(!listing
                .windows(b"two words".len())
                .any(|value| value == b"two words"));
            assert!(std::str::from_utf8(&listing)
                .unwrap()
                .contains("proto=pass dom=example user=alice !password?"));
            let start = b"start proto=pass user=alice dom=example";
            assert!(matches!(write(&mut rpc, start), P9Msg::RWrite { .. }));
            assert_eq!(read(&mut rpc, 0, 4096), b"ok");
            assert!(matches!(
                write(&mut rpc, b"write unexpected"),
                P9Msg::RWrite { .. }
            ));
            assert!(read(&mut rpc, 0, 4096).starts_with(b"phase "));
            for _ in 0..2 {
                assert!(matches!(write(&mut rpc, b"read"), P9Msg::RWrite { .. }));
                assert_eq!(read(&mut rpc, 0, 4096), b"ok alice 'two words''x'");
            }
            assert!(matches!(
                write(&mut ctl, b"delkey proto=pass user=alice !password?"),
                P9Msg::RWrite { .. }
            ));
            assert!(matches!(write(&mut rpc, start), P9Msg::RWrite { .. }));
            assert_ne!(read(&mut rpc, 0, 4096), b"ok");

            let mut transact = |command: &[u8]| {
                assert!(matches!(write(&mut rpc, command), P9Msg::RWrite { .. }));
                read(&mut rpc, 0, 4096)
            };
            for key in [
                b"key proto=apop user=alice server=mail.example dom=mail !password=tanstaaf".as_slice(),
                b"key proto=cram user=alice server=mail.example dom=mail !password=tanstaaftanstaaf",
                b"key proto=apop user=bob server=other.example dom=mail !password=unrelated",
                b"key proto=pass user=alice dom=mail service=pop !password='pop password'",
                b"key proto=httpdigest user=Mufasa realm=testrealm@host.com !password='Circle Of Life'",
                b"key proto=wpapsk essid=IEEE !password=password",
                b"key proto=wpapsk essid='raw PSK' !password=f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e",
                b"key proto=pass user=alice service=wpa essid=IEEE !password='wpa password'",
            ] {
                assert!(matches!(write(&mut ctl, key), P9Msg::RWrite { .. }));
            }
            assert!(std::str::from_utf8(&read(&mut ctl, 0, 4096))
                .unwrap()
                .contains(
                    "proto=apop dom=mail user=alice role=client server=mail.example !password?"
                ));
            for request in [
                b"start proto=pass server=mail.example user=alice dom=mail".as_slice(),
                b"start proto=pass user=alice dom=mail",
                b"start proto=apop role=client user=alice server=other.example",
                b"start proto=apop role=client user=alice server=mail.example dom=other",
                b"start proto=apop role=client user=alice",
                b"start proto=apop role=server server=mail.example",
                b"start proto=httpdigest role=client user=Mufasa realm=other",
                b"start proto=httpdigest role=client user=Mufasa",
                b"start proto=httpdigest role=server user=Mufasa realm=testrealm@host.com",
                b"start proto=pass user=Mufasa realm=testrealm@host.com",
            ] {
                assert!(transact(request).starts_with(b"error "));
                assert!(transact(b"attr").starts_with(b"error "));
            }
            assert_eq!(transact(b"start proto=pass service=pop dom=mail"), b"ok");
            assert_eq!(transact(b"read"), b"ok alice 'pop password'");
            assert_eq!(
                transact(b"start proto=httpdigest role=client realm=testrealm@host.com"),
                b"ok"
            );
            assert!(transact(b"read").starts_with(b"phase "));
            assert!(transact(b"write missing-fields").starts_with(b"error "));
            assert_eq!(transact(b"write dcd98b7102dd2f0e8b11d0f600bfb0c093 GET /dir/index.html"), b"ok");
            assert_eq!(transact(b"read"), b"ok 670fd8c2df070c60b045671b8b24ff02");
            assert_eq!(transact(b"read"), b"done");
            assert!(transact(b"authinfo").starts_with(b"error "));
            assert!(matches!(write(&mut ctl, b"delkey proto=httpdigest realm=testrealm@host.com !password?"), P9Msg::RWrite { .. }));
            assert!(transact(b"start proto=httpdigest role=client realm=testrealm@host.com").starts_with(b"error "));
            let listed = read(&mut ctl, 0, 4096);
            assert!(listed.windows(b"essid=IEEE !password?".len()).any(|part| part == b"essid=IEEE !password?"));
            assert!(!listed.windows(b"!password=password".len()).any(|part| part == b"!password=password"));
            assert!(transact(b"start proto=wpapsk role=server essid=IEEE").starts_with(b"error "));
            assert!(transact(b"start proto=wpapsk role=client essid=UNKNOWN").starts_with(b"error "));
            assert!(transact(b"start proto=pass service=wpa essid=UNKNOWN").starts_with(b"error "));
            assert_eq!(transact(b"start proto=pass service=wpa essid=IEEE"), b"ok");
            assert_eq!(transact(b"read"), b"ok alice 'wpa password'");
            let station = [0x10, 0x11, 0x22, 0x33, 0x44, 0x55];
            let access_point = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];
            let mut station_nonce = core::array::from_fn::<_, 32, _>(|index| index as u8);
            let mut access_point_nonce = station_nonce;
            station_nonce[31] = 0x11;
            access_point_nonce[31] = 0x10;
            let ptk = plan9_userspace::auth::p9sk1::decode_hex_key::<64>(concat!(
                "fcfe14093d12f4b4d2e4c63fdd50001bb2c84ea4e3cb80ca4e9f8590adb7ccc06",
                "5b304f35877f6654b701bb06f94190ac495abcd364460b2c53f4759a128e89b"
            )).unwrap();
            let mut expected = b"ok ".to_vec();
            expected.extend_from_slice(ptk.as_ref());
            for (start, macs, nonces) in [
                (b"start proto=wpapsk role=client essid=IEEE".as_slice(), [station, access_point], [station_nonce, access_point_nonce]),
                (b"start proto=wpapsk role=client essid='raw PSK'", [access_point, station], [access_point_nonce, station_nonce]),
            ] {
                assert_eq!(transact(start), b"ok");
                assert!(transact(b"write too-short").starts_with(b"error "));
                let mut challenge = b"write ".to_vec();
                challenge.extend(macs.into_iter().flatten());
                challenge.extend(nonces.into_iter().flatten());
                assert_eq!(transact(&challenge), b"ok");
                assert_eq!(transact(b"read"), expected);
                assert_eq!(transact(b"read"), b"done");
                assert!(transact(b"authinfo").starts_with(b"error "));
            }
            assert!(matches!(write(&mut ctl, b"delkey proto=wpapsk essid=IEEE !password?"), P9Msg::RWrite { .. }));
            assert!(transact(b"start proto=wpapsk role=client essid=IEEE").starts_with(b"error "));
            for (start, attr, challenge, digest) in [
                (
                    b"start proto=apop role=client server=mail.example".as_slice(),
                    b"ok proto=apop role=client user=alice dom=mail server=mail.example".as_slice(),
                    b"write <1896.697170952@dbc.mtview.ca.us>".as_slice(),
                    b"ok c4c9334bac560ecc979e58001b3e22fb".as_slice(),
                ),
                (
                    b"start proto=cram role=client server=mail.example",
                    b"ok proto=cram role=client user=alice dom=mail server=mail.example",
                    b"write <1896.697170952@postoffice.reston.mci.net>",
                    b"ok b913a602c7eda7a495b4e6e7334d3890",
                ),
            ] {
                assert_eq!(transact(start), b"ok");
                assert!(transact(b"read").starts_with(b"phase "));
                assert_eq!(transact(challenge), b"ok");
                assert_eq!(transact(b"read"), digest);
                assert_eq!(transact(b"attr"), attr);
                assert_eq!(transact(b"read"), b"done");
                assert!(transact(b"authinfo").starts_with(b"error "));
            }
            assert!(matches!(write(&mut ctl, b"key proto=apop user=charlie server=mail.example dom=other !password=ambiguous"), P9Msg::RWrite { .. }));
            assert!(
                transact(b"start proto=apop role=client server=mail.example")
                    .starts_with(b"error ")
            );
            assert_eq!(
                transact(b"start proto=apop role=client server=mail.example dom=mail"),
                b"ok"
            );
            assert!(matches!(
                write(
                    &mut ctl,
                    b"delkey proto=apop server=mail.example dom=mail !password?"
                ),
                P9Msg::RWrite { .. }
            ));
            assert!(
                transact(b"start proto=apop role=client server=mail.example dom=mail")
                    .starts_with(b"error ")
            );
            assert_eq!(
                transact(b"start proto=apop role=client server=other.example dom=mail"),
                b"ok"
            );
            assert_eq!(
                transact(b"start proto=cram role=client server=mail.example dom=mail"),
                b"ok"
            );
        });
    }

    #[test]
    fn p9any_waits_for_a_whole_offer_before_choosing() {
        let agent = agent(Role::Client);
        let mut rpc = Rpc::new();
        assert_eq!(rpc.command(&agent, b"start proto=p9any role=client"), b"ok");
        assert_eq!(rpc.command(&agent, b"write "), b"toosmall 4096");
        assert_eq!(
            rpc.command(&agent, b"write v.2 p9sk1@exam"),
            b"toosmall 4096"
        );
        assert_eq!(rpc.command(&agent, b"write v.2 p9sk1@example\0"), b"ok");
        assert_eq!(rpc.command(&agent, b"read"), b"ok p9sk1 example\0");
    }

    #[test]
    fn direct_p9sk1_rejects_a_proof_from_another_conversation() {
        let client = agent(Role::Client);
        let server = agent(Role::Server);
        let mut client_rpc = Rpc::new();
        let mut server_rpc = Rpc::new();
        assert_eq!(
            client_rpc.command(&client, b"start proto=p9sk1 role=client"),
            b"ok"
        );
        assert_eq!(
            server_rpc.command(&server, b"start proto=p9sk1 role=server"),
            b"ok"
        );
        let challenge = client_rpc.command(&client, b"read");
        assert_eq!(server_rpc.input(&server, &challenge[3..]), b"ok");
        let request = server_rpc.command(&server, b"read");
        assert_eq!(client_rpc.input(&client, &request[3..]), b"ok");
        let client_proof = client_rpc.command(&client, b"read");
        let mut replay = Rpc::new();
        replay.phase = Phase::ClientProof {
            client_challenge: challenge[3..].try_into().unwrap(),
            server_challenge: core::array::from_fn(|index| !request[3 + 77 + index]),
        };
        assert!(replay
            .input(&server, &client_proof[3..])
            .starts_with(b"error "));
        assert_eq!(
            replay.command(&server, b"authinfo"),
            b"error authentication incomplete"
        );
        assert_eq!(server_rpc.input(&server, &client_proof[3..]), b"ok");
        let server_proof = server_rpc.command(&server, b"read");
        assert_eq!(client_rpc.input(&client, &server_proof[3..]), b"ok");
        assert_eq!(client_rpc.command(&client, b"read"), b"done haveai");
        assert_eq!(server_rpc.command(&server, b"read"), b"done haveai");
        assert_eq!(
            client_rpc.command(&client, b"authinfo"),
            server_rpc.command(&server, b"authinfo")
        );
    }

    fn dp9ik_agent(role: Role, key: u8) -> Agent {
        let mut agent = agent(role);
        agent.key.aes = Some(Zeroizing::new([key; 16]));
        agent
    }

    #[test]
    fn p9any_binds_the_ticket_key_and_auth_server_to_the_negotiated_domain() {
        let primary = "127.0.0.1:1564".parse().unwrap();
        let alternate = "127.0.0.1:2564".parse().unwrap();
        let make_keys = |role| {
            let mut keys = Keyring::new(
                "glenda".into(),
                "example".into(),
                role,
                Some(primary),
                HashMap::from([("glenda".into(), agent(role).key)]),
            );
            keys.add_auth_domain("branch".into(), alternate).unwrap();
            assert!(keys.add_auth_domain("branch".into(), primary).is_err());
            keys.control(b"key proto=dp9ik dom=branch user=glenda !hex=44444444444444444444444444444444")
                .unwrap();
            assert!(keys
                .control(b"key proto=p9sk1 dom=unknown user=glenda !hex=55555555555555")
                .is_err());
            keys
        };
        let server_keys = make_keys(Role::Server);
        let client_keys = make_keys(Role::Client);
        let mut server = Rpc::new();
        let mut client = Rpc::new();
        let mut server_rpc = |request: &[u8]| {
            server.command_with_keys(request, |pattern| server_keys.select(pattern))
        };
        assert_eq!(server_rpc(b"start proto=p9any role=server"), b"ok");
        let offer = server_rpc(b"read");
        assert_eq!(offer, b"ok v.2 dp9ik@branch p9sk1@example\0");
        assert!(server_rpc(b"write p9sk1 branch\0").starts_with(b"error "));
        assert_eq!(server_rpc(b"start proto=p9any role=server"), b"ok");
        assert_eq!(server_rpc(b"read"), offer);

        let mut client_rpc = |request: &[u8]| {
            client.command_with_keys(request, |pattern| client_keys.select(pattern))
        };
        assert_eq!(client_rpc(b"start proto=p9any role=client dom=example"), b"ok");
        assert!(client_rpc(b"write v.2 dp9ik@branch\0").starts_with(b"error "));
        assert_eq!(client_rpc(b"start proto=p9any role=client dom?"), b"ok");
        assert_eq!(client_rpc(&[b"write ", &offer[3..]].concat()), b"ok");
        assert_eq!(client_rpc(b"read"), b"ok dp9ik branch\0");
        assert_eq!(client_rpc(b"attr"), b"ok proto=p9any role=client user=glenda dom=branch");
        assert_eq!(server_rpc(b"write dp9ik branch\0"), b"ok");
        let ack = server_rpc(b"read");
        assert_eq!(ack, b"ok OK\0");
        assert_eq!(client_rpc(&[b"write ", &ack[3..]].concat()), b"ok");
        let challenge = client_rpc(b"read");
        assert_eq!(server_rpc(&[b"write ", &challenge[3..]].concat()), b"ok");
        let request = server_rpc(b"read");
        assert_eq!(request.len(), 3 + TICKREQLEN + PAK_PUBLIC_LEN);
        let mut request = [b"write ", &request[3..]].concat();
        let domain_offset = b"write ".len() + 1 + plan9_userspace::auth::p9sk1::NAMELEN;
        request[domain_offset..domain_offset + b"example".len()].copy_from_slice(b"example");
        assert_eq!(client_rpc(&request), b"error ticket request domain does not match offer");
        for rpc in [&client, &server] {
            let selected = rpc.agent.as_ref().unwrap();
            assert_eq!(selected.domain, "branch");
            assert_eq!(selected.auth_server, Some(alternate));
            assert_eq!(selected.key.aes.as_deref(), Some(&[0x44; 16]));
            assert!(selected.key.des.is_none());
        }
        client_keys.control(b"delkey proto=dp9ik dom=branch user=glenda").unwrap();
        assert!(String::from_utf8(client_keys.list().unwrap()).unwrap()
            .contains("proto=p9sk1 dom=example"));
    }

    #[test]
    fn independent_rpcs_select_distinct_key_file_identities() {
        let default = agent(Role::Server);
        let mut other = dp9ik_agent(Role::Server, 31);
        other.user = "other".into();
        let mut default_rpc = Rpc::new();
        let mut other_rpc = Rpc::new();
        let default = Arc::new(default);
        let other = Arc::new(other);
        let select = |pattern: &Pattern<'_>| match pattern.user {
            None | Some("glenda") => vec![Arc::clone(&default)],
            Some("other") => vec![Arc::clone(&other)],
            _ => Vec::new(),
        };
        assert_eq!(
            default_rpc.command_with_keys(b"start proto=p9any role=server", select),
            b"ok"
        );
        assert_eq!(
            other_rpc.command_with_keys(b"start proto=dp9ik role=server user=other", select),
            b"ok"
        );
        assert_eq!(
            default_rpc.command_with_keys(b"read", select),
            b"ok v.2 p9sk1@example\0"
        );
        assert_eq!(
            other_rpc.command_with_keys(b"write 12345678", select),
            b"ok"
        );
        let request = other_rpc.command_with_keys(b"read", select);
        assert_eq!(&request[4..10], b"other\0");
        assert!(other_rpc
            .command_with_keys(b"start proto=dp9ik role=server user=missing", select)
            .starts_with(b"error "));
        assert_eq!(
            other_rpc.command_with_keys(b"write 12345678", select),
            b"error no active conversation"
        );
    }

    fn read_rpc(rpc: &mut Rpc, agent: &Agent) -> Vec<u8> {
        let reply = rpc.command(agent, b"read");
        assert!(reply.starts_with(b"ok "), "{reply:?}");
        reply[3..].to_vec()
    }

    fn start_dp9ik(client: &Agent, server: &Agent) -> (Rpc, Rpc, Vec<u8>) {
        let mut client_rpc = Rpc::new();
        let mut server_rpc = Rpc::new();
        assert_eq!(
            client_rpc.command(client, b"start proto=p9any role=client"),
            b"ok"
        );
        assert_eq!(
            server_rpc.command(server, b"start proto=p9any role=server"),
            b"ok"
        );
        let offer = read_rpc(&mut server_rpc, server);
        assert_eq!(offer, b"v.2 dp9ik@example p9sk1@example\0");
        assert_eq!(client_rpc.input(client, &offer), b"ok");
        let choice = read_rpc(&mut client_rpc, client);
        assert_eq!(choice, b"dp9ik example\0");
        assert_eq!(server_rpc.input(server, &choice), b"ok");
        assert_eq!(
            client_rpc.input(client, &read_rpc(&mut server_rpc, server)),
            b"ok"
        );
        assert_eq!(
            server_rpc.input(server, &read_rpc(&mut client_rpc, client)),
            b"ok"
        );
        let request = read_rpc(&mut server_rpc, server);
        assert_eq!(request.len(), TICKREQLEN + PAK_PUBLIC_LEN);
        (client_rpc, server_rpc, request)
    }

    fn dp9ik_proof(client: &Agent, server: &Agent) -> (Rpc, Rpc, Vec<u8>) {
        let (mut client_rpc, mut server_rpc, request) = start_dp9ik(client, server);
        assert_eq!(client_rpc.input(client, &request), b"ok");
        assert_eq!(
            server_rpc.input(server, &read_rpc(&mut client_rpc, client)),
            b"ok"
        );
        let proof = read_rpc(&mut client_rpc, client);
        (client_rpc, server_rpc, proof)
    }

    #[test]
    fn dp9ik_derives_the_same_session_secret_and_rejects_invalid_proofs() {
        let client = dp9ik_agent(Role::Client, 19);
        let server = dp9ik_agent(Role::Server, 19);
        let (mut client_rpc, mut server_rpc, proof) = dp9ik_proof(&client, &server);
        assert_eq!(server_rpc.input(&server, &proof), b"ok");
        let answer = read_rpc(&mut server_rpc, &server);
        assert_eq!(client_rpc.input(&client, &answer), b"ok");
        let info = client_rpc.command(&client, b"authinfo");
        assert_eq!(info, server_rpc.command(&server, b"authinfo"));
        let prefix = b"ok \x06\0glenda\x06\0glenda\0\0\0\x01";
        assert_eq!(info.len(), prefix.len() + 256);
        assert!(info.starts_with(prefix));

        let (_, mut replay, _) = dp9ik_proof(&client, &server);
        assert!(replay.input(&server, &proof).starts_with(b"error "));
        assert_eq!(
            replay.command(&server, b"authinfo"),
            b"error authentication incomplete"
        );

        let (_, mut server_rpc, mut proof) = dp9ik_proof(&client, &server);
        *proof.last_mut().unwrap() ^= 1;
        assert!(server_rpc.input(&server, &proof).starts_with(b"error "));

        let wrong = dp9ik_agent(Role::Client, 23);
        let (_, mut server_rpc, proof) = dp9ik_proof(&wrong, &server);
        assert!(server_rpc.input(&server, &proof).starts_with(b"error "));
    }
}
