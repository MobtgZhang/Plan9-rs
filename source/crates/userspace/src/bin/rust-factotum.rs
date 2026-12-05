use plan9_servers::p9server::{P9Connection, P9Server, P9ServerConfig, ServerError};
use plan9_servers::p9session::OpenMode;
use plan9_servers::{P9Msg, Tree};
use plan9_userspace::auth::crypto::{expand_key, DesKey};
use plan9_userspace::auth::dp9ik::{self, Pak, SessionKey, AUTH_PAK, NONCE_LEN, PAK_PUBLIC_LEN};
use plan9_userspace::auth::p9sk1::{
    create_authenticator, create_ticket, load_keys, verify_authenticator, verify_ticket,
    Credential, Ticket, TicketRequest, AUTHENTLEN, AUTH_AC, AUTH_AS, AUTH_OK, AUTH_TC, AUTH_TS,
    CHALLEN, DOMLEN, TICKETLEN, TICKREQLEN,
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
use keyring::{attributes, Keyring};

const MSIZE: u32 = 8192;
const AUTH_RPC_MAX: usize = 4096;
const RPC_WRITE_PREFIX: &[u8] = b"write ";
const PROTOCOLS: &[u8] = b"p9any\np9sk1\ndp9ik\n";
const MAX_CONNECTIONS: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Agent {
    domain: String,
    user: String,
    key: Credential,
    role: Role,
    auth_server: Option<SocketAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    P9Any,
    P9Sk1,
    Dp9ik,
}

impl Protocol {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "p9any" => Some(Self::P9Any),
            "p9sk1" => Some(Self::P9Sk1),
            "dp9ik" => Some(Self::Dp9ik),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::P9Any => "p9any",
            Self::P9Sk1 => "p9sk1",
            Self::Dp9ik => "dp9ik",
        }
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
            Protocol::P9Any => true,
            Protocol::P9Sk1 => self.key.des.is_some(),
            Protocol::Dp9ik => self.key.aes.is_some(),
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
    Offer,
    Choice,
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
    reply: Option<Vec<u8>>,
    agent: Option<Arc<Agent>>,
}

impl Rpc {
    fn new() -> Self {
        Self {
            phase: Phase::Idle,
            reply: None,
            agent: None,
        }
    }

    #[cfg(test)]
    fn command(&mut self, agent: &Agent, request: &[u8]) -> Vec<u8> {
        self.command_with_keys(request, |user| {
            user.is_none_or(|user| user == agent.user)
                .then(|| Arc::new(agent.clone()))
        })
    }

    fn command_with_keys(
        &mut self,
        request: &[u8],
        select: impl FnOnce(Option<&str>) -> Option<Arc<Agent>>,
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
                let Some((agent, protocol)) = start_protocol(argument, select) else {
                    return b"error unsupported protocol or key pattern".to_vec();
                };
                self.phase = match start_phase(protocol, &agent) {
                    Ok(phase) => phase,
                    Err(error) => return response(b"error ", error.as_bytes()),
                };
                self.agent = Some(agent);
                b"ok".to_vec()
            }
            b"read" => match &self.phase {
                Phase::Send(..) => {
                    let Phase::Send(bytes, next) =
                        std::mem::replace(&mut self.phase, Phase::Failed)
                    else {
                        unreachable!()
                    };
                    self.phase = *next;
                    response(b"ok ", &bytes)
                }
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
        let expected = match self.phase {
            Phase::Offer | Phase::Choice if input.last() == Some(&0) => input.len(),
            Phase::Offer | Phase::Choice if input.len() < AUTH_RPC_MAX => AUTH_RPC_MAX,
            Phase::Offer | Phase::Choice => {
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
        match advance(step, agent, input) {
            Ok(phase) => {
                self.phase = phase;
                b"ok".to_vec()
            }
            Err(error) => response(b"error ", error.as_bytes()),
        }
    }
}

fn start_protocol(
    input: &[u8],
    select: impl FnOnce(Option<&str>) -> Option<Arc<Agent>>,
) -> Option<(Arc<Agent>, Protocol)> {
    let pattern = std::str::from_utf8(input).ok()?;
    let fields = attributes(pattern).ok()?;
    let mut protocol = None;
    let (mut role, mut user, mut domain) = (None, None, None);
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
            _ => return None,
        }
    }
    let agent = select(user.flatten())?;
    let protocol = protocol?;
    (role == Some(agent.role.as_str())
        && domain.flatten().is_none_or(|domain| domain == agent.domain)
        && agent.supports(protocol))
    .then_some((agent, protocol))
}

fn start_phase(protocol: Protocol, agent: &Agent) -> Result<Phase, &'static str> {
    match (protocol, agent.role) {
        (Protocol::P9Any, Role::Client) => Ok(Phase::Offer),
        (Protocol::P9Any, Role::Server) => {
            let mut offer = String::from("v.2");
            for protocol in [Protocol::Dp9ik, Protocol::P9Sk1] {
                if agent.supports(protocol) {
                    use std::fmt::Write as _;
                    write!(offer, " {}@{}", protocol.name(), agent.domain).unwrap();
                }
            }
            offer.push('\0');
            Ok(Phase::Send(offer.into_bytes(), Box::new(Phase::Choice)))
        }
        (Protocol::P9Sk1, Role::Server) => Ok(Phase::ClientChallenge),
        (Protocol::Dp9ik, Role::Server) => Ok(Phase::Dp9ikServerChallenge),
        (_, Role::Client) => {
            let bytes = random::<CHALLEN>()?;
            let next = match protocol {
                Protocol::P9Sk1 => Phase::TicketRequest(bytes),
                Protocol::Dp9ik => Phase::Dp9ikRequest(bytes),
                Protocol::P9Any => unreachable!(),
            };
            Ok(Phase::Send(bytes.to_vec(), Box::new(next)))
        }
    }
}

fn advance(phase: Phase, agent: &Agent, input: &[u8]) -> Result<Phase, &'static str> {
    match phase {
        Phase::Offer => {
            let offer = std::str::from_utf8(&input[..input.len() - 1])
                .map_err(|_| "invalid protocol offer")?;
            if offer.contains('\0') {
                return Err("invalid protocol offer");
            }
            let mut protocols = offer.split_whitespace().peekable();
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
            let protocol = [Protocol::Dp9ik, Protocol::P9Sk1]
                .into_iter()
                .find(|protocol| {
                    agent.supports(*protocol)
                        && offered.contains(&(protocol.name(), agent.domain.as_str()))
                })
                .ok_or("no matching authentication key")?;
            let next = if version_two {
                Phase::Ack(protocol)
            } else {
                start_phase(protocol, agent)?
            };
            Ok(Phase::Send(
                format!("{} {}\0", protocol.name(), agent.domain).into_bytes(),
                Box::new(next),
            ))
        }
        Phase::Choice => {
            let choice = std::str::from_utf8(&input[..input.len() - 1])
                .map_err(|_| "invalid protocol selection")?;
            let protocol = [Protocol::Dp9ik, Protocol::P9Sk1]
                .into_iter()
                .find(|protocol| {
                    agent.supports(*protocol)
                        && choice
                            .split_whitespace()
                            .eq([protocol.name(), &agent.domain])
                })
                .ok_or("protocol selection does not match offer")?;
            Ok(Phase::Send(
                b"OK\0".to_vec(),
                Box::new(start_phase(protocol, agent)?),
            ))
        }
        Phase::Ack(protocol) if input == b"OK\0" => start_phase(protocol, agent),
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
        let reply = reply.map_err(|error| io::Error::other(format!("factotum 9P: {error:?}")))?;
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
                data: rpc.reply.take().unwrap(),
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
            rpc.reply = Some(rpc.command_with_keys(&data, |user| keys.select(user)));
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
    let [socket, domain, user, keys, server @ ..] = arguments else {
        return Err(io::Error::other(
            "usage: rust-factotum [--server] SOCKET DOMAIN USER KEYFILE [AUTH_SERVER_IP:PORT]",
        ));
    };
    if domain.is_empty()
        || domain.len() >= DOMLEN
        || domain
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'\0' | b'\''))
        || server.len() > 1
        || (role == Role::Server && !server.is_empty())
    {
        return Err(io::Error::other("invalid domain or auth server"));
    }
    let credentials = load_keys(keys)?;
    if !credentials.contains_key(user) {
        return Err(io::Error::other("default user not in key file"));
    }
    let auth_server = server
        .first()
        .map(|address| address.parse())
        .transpose()
        .map_err(io::Error::other)?;
    let keyring = Arc::new(Keyring::new(
        user.clone(),
        domain.clone(),
        role,
        auth_server,
        credentials,
    ));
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
            role,
            auth_server: None,
        }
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
    fn independent_rpcs_select_distinct_key_file_identities() {
        let default = agent(Role::Server);
        let mut other = dp9ik_agent(Role::Server, 31);
        other.user = "other".into();
        let mut default_rpc = Rpc::new();
        let mut other_rpc = Rpc::new();
        let default = Arc::new(default);
        let other = Arc::new(other);
        let select = |user: Option<&str>| match user {
            None | Some("glenda") => Some(Arc::clone(&default)),
            Some("other") => Some(Arc::clone(&other)),
            _ => None,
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
