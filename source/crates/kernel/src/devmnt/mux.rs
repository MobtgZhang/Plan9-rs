use alloc::{collections::VecDeque, vec::Vec};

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
    tag: u16,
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
    requests: Vec<Request>,
    outgoing: VecDeque<Frame>,
    queued_bytes: usize,
    incoming: Vec<u8>,
    received: usize,
    transport: Option<Charge>,
}

impl Mux {
    fn request_index(&self, tag: u16) -> Option<usize> {
        self.requests.iter().position(|request| request.tag == tag)
    }

    pub(super) fn start(&mut self, uid: u32, version: &[u8]) -> Result<(), Error> {
        // Charge the first negotiator until the session fails or closes,
        // including operations through inherited or published fds.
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
            if !self.requests.iter().any(|request| request.tag == tag || request.flush == Some(tag)) {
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
        if self.request_index(tag).is_some() {
            return Err(Error::Eagain);
        }
        let reply_charge = if abandoned { None } else {
            Some(self.transport.as_ref().ok_or(Error::Eio)?.request(msize as usize)?)
        };
        self.requests.try_reserve(1).map_err(|_| Error::Enomem)?;
        self.send(kind, tag, body, abandoned)?;
        self.requests.push(Request { tag, kind, result: None, flush: None, abandoned, cleanup_fid: None,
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
        self.requests.iter().any(|request| request.abandoned)
    }

    pub(super) fn interrupt(&mut self, tag: u16) {
        let Some(index) = self.request_index(tag) else { return };
        let request = &self.requests[index];
        if request.result.is_some() || request.flush.is_some() {
            return;
        }
        let Ok(flush) = self.tag() else {
            self.fail();
            return;
        };
        if let Err(error) = self.send(TFLUSH, flush, &tag.to_le_bytes(), true) {
            self.fail_with(error);
            return;
        }
        self.requests[index].flush = Some(flush);
        self.requests[index].deadline = netstack::now().saturating_add(netstack::IO_TIMEOUT);
    }

    pub(super) fn abandon(&mut self, tag: u16) {
        self.interrupt(tag);
        self.detach(tag);
    }

    pub(super) fn abandon_and_clunk(&mut self, tag: u16, fid: u32, msize: u32) {
        self.interrupt(tag);
        if let Some(index) = self.request_index(tag) {
            let request = &mut self.requests[index];
            if request.flush.is_some() {
                request.abandoned = true;
                request.cleanup_fid = Some(fid);
                return;
            }
            if self.requests.swap_remove(index).removed_fid() {
                return;
            }
        }
        if !self.broken {
            self.clunk(fid, msize);
        }
    }

    fn clunk(&mut self, fid: u32, msize: u32) {
        self.submit_background(TCLUNK, &fid.to_le_bytes(), msize);
    }

    pub(super) fn detach(&mut self, tag: u16) {
        if let Some(index) = self.request_index(tag) {
            let request = &mut self.requests[index];
            if request.result.is_some() && request.flush.is_none() {
                self.requests.swap_remove(index);
            } else {
                request.abandoned = true;
            }
        }
    }

    pub(super) fn take(&mut self, tag: u16) -> Option<Result<Vec<u8>, Error>> {
        let index = self.request_index(tag)?;
        let request = &mut self.requests[index];
        if request.flush.is_some() {
            return None;
        }
        let result = request.result.take()?;
        self.requests.swap_remove(index);
        if self.broken && self.requests.is_empty() {
            self.requests = Vec::new();
        }
        Some(result)
    }

    pub(super) fn fail(&mut self) {
        self.fail_with(Error::Eio);
    }

    fn fail_with(&mut self, error: Error) {
        let error = if matches!(error, Error::Enomem) { Error::Enomem } else { Error::Eio };
        self.broken = true;
        self.outgoing = VecDeque::new();
        self.queued_bytes = 0;
        self.incoming = Vec::new();
        self.received = 0;
        self.requests.retain_mut(|request| {
            if request.result.is_none() {
                request.result = Some(Err(error.clone()));
                request.reply_charge = None;
            }
            request.flush = None;
            !request.abandoned
        });
        if self.requests.is_empty() {
            self.requests = Vec::new();
        }
        self.transport = None;
    }

    fn receive(&mut self, msize: u32) -> Result<(), Error> {
        let kind = self.incoming[4];
        let tag = u16::from_le_bytes([self.incoming[5], self.incoming[6]]);
        let body = &self.incoming[7..];
        if let Some(index) = self.requests.iter().position(|request| request.flush == Some(tag)) {
            if kind != RFLUSH || !body.is_empty() {
                return Err(Error::Eio);
            }
            let request = &mut self.requests[index];
            if request.abandoned {
                let fid = request.cleanup_fid.filter(|_| !request.removed_fid());
                self.requests.swap_remove(index);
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
            let index = self.request_index(tag).ok_or(Error::Eio)?;
            let request = &mut self.requests[index];
            if request.result.is_some() || (kind != request.kind + 1 && kind != RERROR) {
                return Err(Error::Eio);
            }
            if request.abandoned && request.flush.is_none() {
                self.requests.swap_remove(index);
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
        if let Err(error) = self.progress(&mut stream, msize) {
            self.fail_with(error);
        } else if self.requests.iter().any(|request|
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
fn mux_heap_failure_leaves_no_request_or_budget_charge() {
    let initial = crate::heap::stats().live_bytes;
    for allocation in 1..=3 {
        let mut mux = Mux::default();
        let result = crate::heap::fail_allocation_on(allocation, || mux.start(1000, b"9P2000"));
        assert!(matches!(result, Err(Error::Enomem)));
        assert!(mux.requests.is_empty() && mux.outgoing.is_empty());
        assert_eq!(mux.queued_bytes, 0);
        assert!(mux.transport.is_none());
        mux.start(1000, b"9P2000").unwrap();
        assert_eq!(mux.requests[0].tag, NOTAG);
        assert_eq!(mux.outgoing.len(), 1);
    }
    assert_eq!(crate::heap::stats().live_bytes, initial);
    let transports = core::array::from_fn::<_, 16, _>(|_| test_mux(1000));
    assert!(matches!(Mux::default().start(1000, &[]), Err(Error::Eagain)));
    drop(transports);
}

#[cfg(test)]
#[test_case]
fn mux_reply_heap_failure_releases_pending_requests() {
    struct Reply {
        bytes: [u8; 8],
        cursor: usize,
    }

    impl crate::proc::Chan for Reply {
        fn read(&mut self, output: &mut [u8]) -> crate::proc::Result<usize> {
            let remaining = &self.bytes[self.cursor..];
            let count = output.len().min(remaining.len());
            output[..count].copy_from_slice(&remaining[..count]);
            self.cursor += count;
            Ok(count)
        }

        fn write(&mut self, input: &[u8]) -> crate::proc::Result<usize> {
            Ok(input.len())
        }

        fn close(&mut self) {}
        fn dev(&self) -> usize { 0 }
        fn offset(&self) -> u64 { 0 }
        fn set_offset(&mut self, _: u64) {}
        fn try_dup(&self) -> crate::proc::Result<alloc::boxed::Box<dyn crate::proc::Chan>> { unreachable!() }
    }

    let initial = crate::heap::stats().live_bytes;
    for allocation in 1..=3 {
        let mut mux = test_mux(1000);
        let tag = mux.submit(super::TATTACH, &[], MSIZE).unwrap();
        let [low, high] = tag.to_le_bytes();
        let mut reply = Reply { bytes: [8, 0, 0, 0, super::TATTACH + 1, low, high, 42], cursor: 0 };
        crate::heap::fail_allocation_on(allocation, || mux.poll(Stream::Pipe(&mut reply), MSIZE));
        assert!(matches!(mux.take(tag), Some(Err(Error::Enomem))));
        assert!(mux.broken && mux.transport.is_none());
        assert!(mux.requests.is_empty() && mux.outgoing.is_empty());
        assert_eq!(mux.incoming.capacity(), 0);
    }
    assert_eq!(crate::heap::stats().live_bytes, initial);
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
    assert_eq!(mux.requests.iter().filter(|request| request.flush.is_some()).count(), 1);
    assert_eq!(mux.queued_bytes, 7 * MAX_REQUESTS + 11 + 9);

    mux.fail();
    assert!(!mux.has_background());
    assert!(mux.requests.iter().all(|request| request.flush.is_none()) && mux.outgoing.is_empty());
    assert_eq!(mux.outgoing.capacity(), 0);
    assert_eq!(mux.incoming.capacity(), 0);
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
    let tag = mounts[0].submit(super::TREAD, &[], MSIZE).unwrap();
    mounts[0].incoming = alloc::vec![8, 0, 0, 0, super::TREAD + 1, 0, 0, 42];
    mounts[0].incoming[5..7].copy_from_slice(&tag.to_le_bytes());
    mounts[0].receive(MSIZE).unwrap();
    mounts[0].fail();
    assert!(mounts[0].transport.is_none());
    assert!(mounts[0].requests[mounts[0].request_index(tag).unwrap()].reply_charge.is_some());
    assert!(next.start(1000, &[]).is_ok());
    assert_eq!(mounts[0].take(tag).unwrap().unwrap(), &[42]);
}
