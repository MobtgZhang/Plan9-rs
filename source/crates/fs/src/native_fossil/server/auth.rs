use super::{Access, Result, Session, Users, NOFID, NOTAG};
use plan9_servers::{NetQid, P9Codec, P9Msg};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::string::String;
use std::time::Duration;
use std::vec;
use std::vec::Vec;
use zeroize::Zeroizing;

const MAX_AUTH_FIDS: usize = 8;
const RPC_MAX: usize = 4096;
const AGENT_MSIZE: usize = 8192;
const AGENT_ROOT: u32 = 1;
const AGENT_RPC: u32 = 2;
const TAG: u16 = 1;
const AUTH_QID: u8 = 0x08;
const MAX_USERS_FILE: u64 = 1024 * 1024;

pub struct WriteAuth {
    socket: PathBuf,
    policy: Policy,
}

enum Policy {
    Owner(String),
    Users(Users),
}

impl WriteAuth {
    pub fn new(socket: PathBuf, owner: String) -> io::Result<Self> {
        if owner == "none" || !super::valid_id(owner.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Fossil writer identity",
            ));
        }
        Ok(Self { socket, policy: Policy::Owner(owner) })
    }

    pub fn from_users_file(socket: PathBuf, path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Fossil users requires a regular file"));
        }
        let mut text = String::new();
        file.take(MAX_USERS_FILE + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_USERS_FILE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Fossil users file too large"));
        }
        Ok(Self { socket, policy: Policy::Users(Users::parse(&text)?) })
    }

    fn access(&self, name: &str) -> Result<Access<'_>> {
        match &self.policy {
            Policy::Owner(owner) if owner == name => Ok(Access::Owner),
            Policy::Owner(_) => Err("user is not authorized to write this file system"),
            Policy::Users(users) => users.login(name),
        }
    }
}

pub(super) enum Request<'a> {
    File(P9Msg),
    Attach(P9Msg, Access<'a>),
    Reply(P9Msg),
}

pub(super) struct AuthFid {
    agent: AgentRpc,
    uname: String,
    aname: String,
    outgoing: Vec<u8>,
    incoming: Vec<u8>,
    complete: bool,
    failed: bool,
}

impl Session<'_> {
    pub(super) fn authenticate<'a>(
        &mut self,
        auth: &'a WriteAuth,
        tag: u16,
        request: P9Msg,
    ) -> Result<Request<'a>> {
        use P9Msg::*;
        if !self.versioned || tag == NOTAG {
            return Ok(Request::File(request));
        }
        let reply = match request {
            TAuth {
                afid, uname, aname, ..
            } => {
                self.check_new_fid(afid)?;
                auth.access(&uname)?;
                if self.auth_fids.len() >= MAX_AUTH_FIDS {
                    return Err("too many authentication fids");
                }
                self.auth_fids.insert(
                    afid,
                    AuthFid {
                        agent: AgentRpc::connect(&auth.socket, &uname)?,
                        uname,
                        aname,
                        outgoing: Vec::new(),
                        incoming: Vec::new(),
                        complete: false,
                        failed: false,
                    },
                );
                RAuth {
                    tag,
                    aqid: NetQid::new(u64::MAX - u64::from(afid), 0, AUTH_QID),
                }
            }
            TRead { fid, count, .. } if self.auth_fids.contains_key(&fid) => {
                let count = (count as usize).min(self.msize - super::IO_HEADER);
                let fid = self.auth_fids.get_mut(&fid).unwrap();
                RRead {
                    tag,
                    data: fid.read(count)?,
                }
            }
            TWrite { fid, data, .. } if self.auth_fids.contains_key(&fid) => {
                let fid = self.auth_fids.get_mut(&fid).unwrap();
                fid.write(&data)?;
                RWrite {
                    tag,
                    count: data.len() as u32,
                }
            }
            TClunk { fid, .. } if self.auth_fids.contains_key(&fid) => {
                self.auth_fids.remove(&fid);
                RClunk { tag }
            }
            TAttach {
                fid,
                afid,
                uname,
                aname,
                ..
            } => {
                let proof = self.auth_fids.get_mut(&afid).ok_or("authentication required")?;
                if proof.uname != uname || proof.aname != aname || proof.failed {
                    return Err("authentication does not match attach");
                }
                let access = auth.access(&uname)?;
                proof.finish()?;
                self.check_new_fid(fid)?;
                return Ok(Request::Attach(TAttach {
                    tag,
                    fid,
                    afid: NOFID,
                    uname,
                    aname,
                }, access));
            }
            request => return Ok(Request::File(request)),
        };
        Ok(Request::Reply(reply))
    }
}

impl AuthFid {
    fn read(&mut self, count: usize) -> Result<Vec<u8>> {
        if self.failed {
            return Err("authentication failed");
        }
        if count == 0 || self.complete {
            return Ok(Vec::new());
        }
        if self.outgoing.is_empty() {
            let response = self.agent.command(b"read", b"")?;
            if response.as_slice() == b"done haveai" {
                self.finish()?;
                return Ok(Vec::new());
            }
            self.outgoing = response
                .strip_prefix(b"ok ")
                .ok_or("authentication read out of phase")?
                .to_vec();
        }
        let count = count.min(self.outgoing.len());
        Ok(self.outgoing.drain(..count).collect())
    }

    fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.failed || self.complete || !self.outgoing.is_empty() {
            return Err("authentication write out of phase");
        }
        if self.incoming.len() + data.len() > RPC_MAX {
            self.failed = true;
            return Err("authentication message too long");
        }
        if data.is_empty() {
            return Ok(());
        }
        self.incoming.extend_from_slice(data);
        let response = self.agent.command(b"write ", &self.incoming)?;
        if response.as_slice() == b"ok" {
            self.incoming.clear();
        } else if !response
            .strip_prefix(b"toosmall ")
            .and_then(|size| std::str::from_utf8(size).ok()?.parse::<usize>().ok())
            .is_some_and(|size| size > self.incoming.len() && size <= RPC_MAX)
        {
            self.failed = true;
            return Err("authentication failed");
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.complete {
            return Ok(());
        }
        if !self.outgoing.is_empty() || !self.incoming.is_empty() {
            return Err("authentication incomplete");
        }
        let response = self.agent.command(b"authinfo", b"")?;
        let Some(info) = response.strip_prefix(b"ok ") else {
            return Err("authentication incomplete");
        };
        let mut field_data = info;
        let fields: [_; 4] = core::array::from_fn(|_| {
            let (length, fields) = field_data.split_first_chunk::<2>()?;
            let (field, rest) =
                fields.split_at_checked(usize::from(u16::from_le_bytes(*length)))?;
            field_data = rest;
            Some(field)
        });
        let matches = matches!(fields, [Some(client), Some(server), Some(_), Some(secret)]
            if client == self.uname.as_bytes() && !server.is_empty() && !secret.is_empty());
        if !matches || !field_data.is_empty() {
            self.failed = true;
            return Err("authentication identity does not match attach");
        }
        self.complete = true;
        Ok(())
    }
}

struct AgentRpc {
    socket: UnixStream,
    msize: usize,
}

impl AgentRpc {
    fn connect(path: &Path, uname: &str) -> Result<Self> {
        let socket = UnixStream::connect(path).map_err(|_| "factotum unavailable")?;
        let timeout = Some(Duration::from_secs(5));
        socket
            .set_read_timeout(timeout)
            .map_err(|_| "factotum timeout setup failed")?;
        socket
            .set_write_timeout(timeout)
            .map_err(|_| "factotum timeout setup failed")?;
        let mut rpc = Self {
            socket,
            msize: AGENT_MSIZE,
        };
        use P9Msg::*;
        match rpc.exchange(TVersion {
            tag: NOTAG,
            msize: AGENT_MSIZE as u32,
            version: "9P2000".into(),
        })? {
            RVersion {
                tag: NOTAG,
                msize,
                version,
            } if version == "9P2000"
                && (RPC_MAX + 32..=AGENT_MSIZE).contains(&(msize as usize)) =>
            {
                rpc.msize = msize as usize;
            }
            _ => return Err("factotum version negotiation failed"),
        }
        if !matches!(
            rpc.exchange(TAttach {
                tag: TAG,
                fid: AGENT_ROOT,
                afid: NOFID,
                uname: uname.into(),
                aname: String::new()
            })?,
            RAttach { tag: TAG, .. }
        ) || !matches!(rpc.exchange(TWalk { tag: TAG, fid: AGENT_ROOT, new_fid: AGENT_RPC,
                              names: vec!["rpc".into()] })?, RWalk { tag: TAG, qids } if qids.len() == 1)
            || !matches!(
                rpc.exchange(TOpen {
                    tag: TAG,
                    fid: AGENT_RPC,
                    mode: 2
                })?,
                ROpen { tag: TAG, .. }
            )
        {
            return Err("cannot open factotum rpc");
        }
        if rpc
            .command(b"start proto=p9any role=server", b"")?
            .as_slice()
            != b"ok"
        {
            return Err("factotum cannot start p9any");
        }
        Ok(rpc)
    }

    fn command(&mut self, verb: &[u8], argument: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use P9Msg::*;
        let data = [verb, argument].concat();
        let length = data.len() as u32;
        if !matches!(self.exchange(TWrite { tag: TAG, fid: AGENT_RPC, offset: 0, data })?,
            RWrite { tag: TAG, count } if count == length)
        {
            return Err("factotum rpc write failed");
        }
        match self.exchange(TRead {
            tag: TAG,
            fid: AGENT_RPC,
            offset: 0,
            count: RPC_MAX as u32,
        })? {
            RRead { tag: TAG, data } if data.len() <= RPC_MAX => Ok(Zeroizing::new(data)),
            _ => Err("factotum rpc read failed"),
        }
    }

    fn exchange(&mut self, request: P9Msg) -> Result<P9Msg> {
        let request = Zeroizing::new(
            P9Codec
                .encode(&request)
                .map_err(|_| "invalid factotum request")?,
        );
        self.socket
            .write_all(&request)
            .map_err(|_| "factotum unavailable")?;
        let mut header = [0; 4];
        self.socket
            .read_exact(&mut header)
            .map_err(|_| "factotum unavailable")?;
        let size = u32::from_le_bytes(header) as usize;
        if !(7..=self.msize).contains(&size) {
            return Err("invalid factotum response size");
        }
        let mut response = Zeroizing::new(vec![0; size]);
        response[..4].copy_from_slice(&header);
        self.socket
            .read_exact(&mut response[4..])
            .map_err(|_| "factotum unavailable")?;
        P9Codec
            .decode(&response)
            .map_err(|_| "invalid factotum response")
    }
}
