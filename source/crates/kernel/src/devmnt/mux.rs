use alloc::{collections::{BTreeMap, VecDeque}, vec::Vec};

use crate::dev::Error;
use crate::netstack::{self, Protocol};

use super::budget::Charge;
use super::{MSIZE, NOTAG, RERROR, RFLUSH, TCLUNK, TFLUSH, TREMOVE, TVERSION, Transport, reply_result};

const MAX_REQUESTS: usize = 64;
const MAX_CLEANUP: usize = 64;
const MAX_DATA_BYTES: usize = 256 * 1024;
const CONTROL_BYTES: usize = MAX_CLEANUP * 11 + (MAX_REQUESTS + MAX_CLEANUP) * 9;
const MAX_QUEUED_BYTES: usize = MAX_DATA_BYTES + CONTROL_BYTES;

pub(super) enum Stream<'a> {
    Tcp(u32),
    Pipe(&'a mut Transport),
}

impl Stream<'_> {
    fn write(&mut self, data: &[u8]) -> Result<Option<usize>, Error> {
        match self {
            Self::Tcp(id) => netstack::with_network(|network| network.write(Protocol::Tcp, *id, data)),
            Self::Pipe(file) => pipe_result(file.write(data)),
        }
    }

    fn read(&mut self, data: &mut [u8]) -> Result<Option<usize>, Error> {
        match self {
            Self::Tcp(id) => netstack::with_network(|network| network.read(Protocol::Tcp, *id, data)),
            Self::Pipe(file) => pipe_result(file.read(data)),
        }
    }
}

fn pipe_result(result: crate::proc::Result<usize>) -> Result<Option<usize>, Error> {
    match result {
        Ok(count) => Ok(Some(count)),
        Err(crate::proc::Error::Eagain) => Ok(None),
        Err(_) => Err(Error::Eio),
    }
}

struct Frame {
    bytes: Vec<u8>,
    written: usize,
    _charge: Option<Charge>,
}

struct Request {
    kind: u8,
    result: Option<Result<Vec<u8>, Error>>,
    flush: Option<u16>,
    abandoned: bool,
    cleanup_fid: Option<u32>,
    deadline: u64,
    reply_charge: Option<Charge>,
}

impl Request {
    fn removed_fid(&self) -> bool {
        self.kind == TREMOVE && self.result.is_some()
    }
}

#[derive(Default)]
pub(super) struct Mux {
    next_tag: u16,
    broken: bool,
    requests: BTreeMap<u16, Request>,
    flushes: BTreeMap<u16, u16>,
    outgoing: VecDeque<Frame>,
    queued_bytes: usize,
    incoming: Vec<u8>,
    received: usize,
    transport: Option<Charge>,
}

impl Mux {
    pub(super) fn start(&mut self, uid: u32, version: &[u8]) -> Result<(), Error> {
        // Charge the first negotiator for this open file description for its
        // lifetime, including operations through inherited or published fds.
        self.transport = Some(Charge::transport(uid, MSIZE as usize + CONTROL_BYTES)?);
        if let Err(error) = self.submit(TVERSION, version, MSIZE) {
            self.transport = None;
            return Err(error);
        }
        Ok(())
    }

    fn tag(&mut self) -> Result<u16, Error> {
        for _ in 0..NOTAG {
            let tag = self.next_tag;
            self.next_tag = if tag == NOTAG - 1 { 0 } else { tag + 1 };
            if !self.requests.contains_key(&tag) && !self.flushes.contains_key(&tag) {
                return Ok(tag);
            }
        }
        Err(Error::Enomem)
    }

    fn send(&mut self, kind: u8, tag: u16, body: &[u8], control: bool) -> Result<(), Error> {
        let size = 7 + body.len();
        let limit = if control { MAX_QUEUED_BYTES } else { MAX_DATA_BYTES };
        if size > limit.saturating_sub(self.queued_bytes) {
            return Err(Error::Eagain);
        }
        // A transport reserves enough space for flush and cleanup traffic
        // independently of the ordinary traffic allowance.
        let charge = if control { None } else {
            Some(self.transport.as_ref().ok_or(Error::Eio)?.frame(size)?)
        };
        self.outgoing.try_reserve(1).map_err(|_| Error::Enomem)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| Error::Enomem)?;
        bytes.extend_from_slice(&(size as u32).to_le_bytes());
        bytes.push(kind);
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(body);
        self.outgoing.push_back(Frame { bytes, written: 0, _charge: charge });
        self.queued_bytes += size;
        Ok(())
    }

    pub(super) fn submit(&mut self, kind: u8, body: &[u8], msize: u32) -> Result<u16, Error> {
        self.submit_request(kind, body, msize, false)
    }

    fn submit_request(&mut self, kind: u8, body: &[u8], msize: u32, abandoned: bool) -> Result<u16, Error> {
        if self.broken {
            return Err(Error::Eio);
        }
        if msize < 7 || body.len() > msize as usize - 7 {
            return Err(Error::Einval);
        }
        let limit = if abandoned { MAX_REQUESTS + MAX_CLEANUP } else { MAX_REQUESTS };
        if self.requests.len() >= limit {
            return Err(Error::Eagain);
        }
        let tag = if kind == TVERSION { NOTAG } else { self.tag()? };
        if self.requests.contains_key(&tag) {
            return Err(Error::Eagain);
        }
        let reply_charge = if abandoned { None } else {
            Some(self.transport.as_ref().ok_or(Error::Eio)?.request(msize as usize)?)
        };
        self.send(kind, tag, body, abandoned)?;
        self.requests.insert(tag, Request { kind, result: None, flush: None, abandoned, cleanup_fid: None,
            deadline: netstack::now().saturating_add(netstack::IO_TIMEOUT), reply_charge });
        Ok(tag)
    }

    pub(super) fn submit_background(&mut self, kind: u8, body: &[u8], msize: u32) -> bool {
        if self.submit_request(kind, body, msize, true).is_ok() {
            true
        } else {
            // A remote fid may still be live. End this session when cleanup
            // cannot be queued, so later callers cannot use its stale state.
            self.fail();
            false
        }
    }

    pub(super) fn has_background(&self) -> bool {
        self.requests.values().any(|request| request.abandoned)
    }

    pub(super) fn interrupt(&mut self, tag: u16) {
        if !self.requests.get(&tag).is_some_and(|request| request.result.is_none() && request.flush.is_none()) {
            return;
        }
        let Ok(flush) = self.tag() else {
            self.fail();
            return;
        };
        if self.send(TFLUSH, flush, &tag.to_le_bytes(), true).is_err() {
            self.fail();
            return;
        }
        if let Some(request) = self.requests.get_mut(&tag) {
            request.flush = Some(flush);
            request.deadline = netstack::now().saturating_add(netstack::IO_TIMEOUT);
        }
        self.flushes.insert(flush, tag);
    }

    pub(super) fn abandon(&mut self, tag: u16) {
        self.interrupt(tag);
        self.detach(tag);
    }

    pub(super) fn abandon_and_clunk(&mut self, tag: u16, fid: u32, msize: u32) {
        self.interrupt(tag);
        if let Some(request) = self.requests.get_mut(&tag).filter(|request| request.flush.is_some()) {
            request.abandoned = true;
            request.cleanup_fid = Some(fid);
        } else {
            let removed = self.requests.remove(&tag).is_some_and(|request| request.removed_fid());
            if !self.broken && !removed {
                self.clunk(fid, msize);
            }
        }
    }

    fn clunk(&mut self, fid: u32, msize: u32) {
        self.submit_background(TCLUNK, &fid.to_le_bytes(), msize);
    }

    pub(super) fn detach(&mut self, tag: u16) {
        if let Some(request) = self.requests.get_mut(&tag) {
            if request.result.is_some() && request.flush.is_none() {
                self.requests.remove(&tag);
            } else {
                request.abandoned = true;
            }
        }
    }

    pub(super) fn take(&mut self, tag: u16) -> Option<Result<Vec<u8>, Error>> {
        let request = self.requests.get_mut(&tag)?;
        if request.flush.is_some() {
            return None;
        }
        let result = request.result.take()?;
        self.requests.remove(&tag);
        Some(result)
    }

    fn fail(&mut self) {
        self.broken = true;
        self.outgoing.clear();
        self.queued_bytes = 0;
        self.incoming = Vec::new();
        self.received = 0;
        self.flushes.clear();
        self.requests.retain(|_, request| {
            if request.result.is_none() {
                request.result = Some(Err(Error::Eio));
                request.reply_charge = None;
            }
            request.flush = None;
            !request.abandoned
        });
    }

    fn receive(&mut self, msize: u32) -> Result<(), Error> {
        let kind = self.incoming[4];
        let tag = u16::from_le_bytes([self.incoming[5], self.incoming[6]]);
        let body = &self.incoming[7..];
        if let Some(target) = self.flushes.remove(&tag) {
            if kind != RFLUSH || !body.is_empty() {
                return Err(Error::Eio);
            }
            let request = self.requests.get_mut(&target).ok_or(Error::Eio)?;
            if request.abandoned {
                let fid = request.cleanup_fid.filter(|_| !request.removed_fid());
                self.requests.remove(&target);
                if let Some(fid) = fid {
                    self.clunk(fid, msize);
                }
            } else {
                request.flush = None;
                if request.result.is_none() {
                    request.result = Some(Err(Error::Eintr));
                }
            }
        } else {
            let request = self.requests.get_mut(&tag).ok_or(Error::Eio)?;
            if request.result.is_some() || (kind != request.kind + 1 && kind != RERROR) {
                return Err(Error::Eio);
            }
            if request.abandoned && request.flush.is_none() {
                self.requests.remove(&tag);
            } else {
                let mut reply = Vec::new();
                reply.try_reserve_exact(body.len()).map_err(|_| Error::Enomem)?;
                reply.extend_from_slice(body);
                request.result = Some(reply_result(request.kind, kind, reply));
            }
        }
        self.incoming.clear();
        self.received = 0;
        Ok(())
    }

    pub(super) fn poll(&mut self, mut stream: Stream<'_>, msize: u32) {
        if self.broken {
            return;
        }
        let now = netstack::now();
        if self.progress(&mut stream, msize).is_err() || self.requests.values().any(|request|
            now >= request.deadline && (request.flush.is_some() || request.result.is_none()))
        {
            self.fail();
        }
    }

    fn progress(&mut self, stream: &mut Stream<'_>, msize: u32) -> Result<(), Error> {
        for _ in 0..8 {
            let Some(frame) = self.outgoing.front_mut() else { break };
            let pending = &frame.bytes[frame.written..];
            let Some(count) = stream.write(pending)? else { break };
            if count == 0 || count > pending.len() {
                return Err(Error::Eio);
            }
            frame.written += count;
            if frame.written == frame.bytes.len() {
                self.queued_bytes -= frame.bytes.len();
                self.outgoing.pop_front();
            }
        }
        for _ in 0..8 {
            if self.incoming.is_empty() {
                self.incoming.try_reserve_exact(7).map_err(|_| Error::Enomem)?;
                self.incoming.resize(7, 0);
            }
            let pending = &mut self.incoming[self.received..];
            let Some(count) = stream.read(pending)? else { break };
            if count == 0 || count > pending.len() {
                return Err(Error::Eio);
            }
            self.received += count;
            if self.received == self.incoming.len() {
                let size = u32::from_le_bytes(self.incoming[..4].try_into().map_err(|_| Error::Eio)?);
                if !(7..=msize).contains(&size) {
                    return Err(Error::Eio);
                }
                if size as usize == self.received {
                    self.receive(msize)?;
                } else {
                    self.incoming.try_reserve_exact(size as usize - self.received).map_err(|_| Error::Enomem)?;
                    self.incoming.resize(size as usize, 0);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn test_mux(uid: u32) -> Mux {
    let transport = Charge::transport(uid, MSIZE as usize + CONTROL_BYTES).unwrap();
    Mux { transport: Some(transport), ..Mux::default() }
}

#[cfg(test)]
#[test_case]
fn mux_reserves_cleanup_at_capacity_and_reclaims_on_failure() {
    let mut mux = test_mux(1000);
    let first = mux.submit(super::TREAD, &[], super::MSIZE).unwrap();
    for _ in 1..MAX_REQUESTS {
        mux.submit(super::TREAD, &[], super::MSIZE).unwrap();
    }
    assert!(matches!(mux.submit(super::TREAD, &[], super::MSIZE), Err(Error::Eagain)));
    assert!(mux.submit_background(TCLUNK, &0u32.to_le_bytes(), super::MSIZE));
    mux.interrupt(first);
    assert_eq!(mux.flushes.len(), 1);
    assert_eq!(mux.queued_bytes, 7 * MAX_REQUESTS + 11 + 9);

    mux.fail();
    assert!(!mux.has_background());
    assert!(mux.flushes.is_empty() && mux.outgoing.is_empty());
    assert_eq!(mux.queued_bytes, 0);
    assert!(matches!(mux.take(first), Some(Err(Error::Eio))));
    assert_eq!(mux.requests.len(), MAX_REQUESTS - 1);

    let mut mux = test_mux(1000);
    assert!(matches!(mux.submit(super::TREAD, &[], 6), Err(Error::Einval)));
    let body = alloc::vec![0; 8192];
    for _ in 0..MAX_DATA_BYTES / (body.len() + 7) {
        mux.submit(super::TWRITE, &body, super::MSIZE).unwrap();
    }
    assert!(matches!(mux.submit(super::TWRITE, &body, super::MSIZE), Err(Error::Eagain)));
}

#[cfg(test)]
#[test_case]
fn mux_shares_budget_across_connections_and_reclaims_after_disconnect() {
    let mut first = test_mux(1000);
    let mut second = test_mux(1000);
    let mut other = test_mux(1001);
    let mut count = 0;
    while first.submit(super::TREAD, &[], MSIZE).is_ok() {
        count += 1;
    }
    assert_eq!(count, MAX_REQUESTS);
    while second.submit(super::TREAD, &[], MSIZE).is_ok() {
        count += 1;
    }
    assert!(count > MAX_REQUESTS && count < 2 * MAX_REQUESTS);
    assert!(matches!(second.submit(super::TREAD, &[], MSIZE), Err(Error::Eagain)));
    assert!(other.submit(super::TREAD, &[], MSIZE).is_ok());
    assert!(second.submit_background(TCLUNK, &0u32.to_le_bytes(), MSIZE));
    first.fail();
    assert!(second.submit(super::TREAD, &[], MSIZE).is_ok());
}

#[cfg(test)]
#[test_case]
fn mux_limits_open_transports_per_owner() {
    let mut mounts = Vec::new();
    for _ in 0..16 {
        mounts.push(test_mux(1000));
    }
    let mut next = Mux::default();
    assert!(matches!(next.start(1000, &[]), Err(Error::Eagain)));
    assert!(test_mux(1001).transport.is_some());
    mounts.pop();
    assert!(next.start(1000, &[]).is_ok());
}
