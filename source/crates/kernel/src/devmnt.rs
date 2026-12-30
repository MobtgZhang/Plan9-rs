use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::dev::{self, Chan, Dev, DirEntry, Error, Qid, RemoteError, RemoteErrorKind, qidtype};
use crate::plan9_common::sync::Spinlock;

mod mux;
mod cache;
mod budget;
mod wire;

use cache::{CacheKey, CacheMutation, ReadCache};

use wire::*;

type Transport = dyn crate::proc::Chan;

enum Background {
    Session(Arc<Session>),
    Version { state: Arc<MountState>, stream: StreamType, file: Box<Transport> },
}

// Pollers acquire BACKGROUND before taking a version or mux lock.
static BACKGROUND: Spinlock<Vec<Background>> = Spinlock::new(Vec::new());

pub(crate) fn poll_background() {
    BACKGROUND.lock().retain_mut(|operation| match operation {
        Background::Session(session) => {
            let mut mux = session.state.mux.lock();
            session.poll_mux(&mut mux);
            mux.has_background()
        }
        Background::Version { state, stream, file } => {
            let stream = match *stream {
                StreamType::Tcp(id) => mux::Stream::Tcp(id),
                StreamType::Pipe => mux::Stream::Pipe(file.as_mut()),
                StreamType::Serial => unreachable!(),
            };
            matches!(state.poll_version(&mut state.version.lock(), stream), Ok(None))
        }
    });
}

#[doc(hidden)]
pub struct MountState {
    connection: Spinlock<Connection>,
    mux: Spinlock<mux::Mux>,
    next_fid: AtomicU32,
    next_cache_scope: AtomicU32,
    cache: Spinlock<ReadCache>,
    version: Spinlock<Version>,
    multiplexed: AtomicBool,
}

impl MountState {
    pub(crate) fn new() -> Self {
        Self {
            connection: Spinlock::new(Connection { tag: 0, broken: false, msize: None }),
            mux: Spinlock::new(mux::Mux::default()),
            next_fid: AtomicU32::new(0),
            next_cache_scope: AtomicU32::new(0),
            cache: Spinlock::new(ReadCache::default()),
            version: Spinlock::new(Version::New),
            multiplexed: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_multiplexed(&self) -> bool {
        self.multiplexed.load(Ordering::Acquire)
    }

    fn negotiate_mux(&self, stream: mux::Stream<'_>, offer: VersionOffer<'_>, uid: u32) -> Result<Option<u32>, Error> {
        let mut version = self.version.lock();
        if matches!(*version, Version::New) {
            self.mux.lock().start(uid, &offer.request()?)?;
            self.multiplexed.store(true, Ordering::Release);
            *version = Version::Pending(offer.msize);
        }
        self.poll_version(&mut version, stream)
    }

    fn poll_version(&self, version: &mut Version, stream: mux::Stream<'_>) -> Result<Option<u32>, Error> {
        let offered_size = match *version {
            Version::Ready(msize) => return Ok(Some(msize)),
            Version::Failed(ref error) => return Err(error.clone()),
            Version::Pending(msize) => msize,
            Version::New => return Err(Error::Eio),
        };
        let mut mux = self.mux.lock();
        mux.poll(stream, MSIZE);
        let Some(reply) = mux.take(NOTAG) else { return Ok(None) };
        match reply.and_then(|reply| decode_version(&reply, offered_size)) {
            Ok(msize) => {
                *version = Version::Ready(msize);
                Ok(Some(msize))
            }
            Err(error) => {
                mux.fail();
                *version = Version::Failed(error.clone());
                Err(error)
            }
        }
    }

    fn watch_version(self: &Arc<Self>, stream: StreamType, file: Box<Transport>) {
        if matches!(stream, StreamType::Serial) {
            return;
        }
        let mut background = BACKGROUND.lock();
        let mut version = self.version.lock();
        if !matches!(*version, Version::Pending(_)) || background.iter().any(|operation|
            matches!(operation, Background::Version { state, .. } if Arc::ptr_eq(state, self)))
        {
            return;
        }
        // Rversion belongs to the shared transport. Another caller may still
        // use it, and a silent peer must time out even if all callers leave.
        if background.try_reserve(1).is_ok() {
            background.push(Background::Version { state: self.clone(), stream, file });
        } else {
            let mut mux = self.mux.lock();
            mux.fail();
            let _ = mux.take(NOTAG);
            *version = Version::Failed(Error::Enomem);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum StreamType {
    Tcp(u32),
    Pipe,
    Serial,
}

enum Version {
    New,
    Pending(u32),
    Ready(u32),
    Failed(Error),
}

struct Session {
    file: Spinlock<Box<Transport>>,
    state: Arc<MountState>,
    msize: u32,
    open_id: usize,
    stream: StreamType,
    cache_scope: u32,
}

struct Connection {
    tag: u16,
    broken: bool,
    msize: Option<u32>,
}

impl Connection {
    fn negotiate(&mut self, file: &mut Transport, offer: VersionOffer<'_>) -> Result<u32, Error> {
        if self.broken {
            return Err(Error::Eio);
        }
        if let Some(msize) = self.msize {
            return Ok(msize);
        }
        let result = self.exchange(file, TVERSION, &offer.request()?, MSIZE)
            .and_then(|reply| decode_version(&reply, offer.msize));
        match result {
            Ok(msize) => self.msize = Some(msize),
            Err(_) => self.broken = true,
        }
        result
    }

    fn next_tag(&mut self) -> u16 {
        let tag = self.tag;
        self.tag = if tag == NOTAG - 1 { 0 } else { tag + 1 };
        tag
    }

    fn exchange(&mut self, file: &mut Transport, kind: u8, body: &[u8], msize: u32) -> Result<Vec<u8>, Error> {
        if self.broken {
            return Err(Error::Eio);
        }
        let size = u32::try_from(7 + body.len()).map_err(|_| Error::Einval)?;
        if size > msize {
            return Err(Error::Einval);
        }
        let interruptible = matches!(kind, TREAD | TWRITE);
        if interruptible && crate::syscall::user_io_interrupted() {
            return Err(Error::Eintr);
        }
        let tag = if kind == TVERSION { NOTAG } else { self.next_tag() };
        let mut request = Vec::new();
        request.try_reserve_exact(size as usize).map_err(|_| Error::Enomem)?;
        request.extend_from_slice(&size.to_le_bytes());
        request.push(kind);
        request.extend_from_slice(&tag.to_le_bytes());
        request.extend_from_slice(body);
        let response = self.transmit(file, &request, tag, msize, interruptible);
        let (reply_type, reply) = match response {
            Ok(response) => response,
            Err(Error::Eintr) => return Err(Error::Eintr),
            Err(error) => {
                self.broken = true;
                return Err(error);
            }
        };
        if reply_type != kind + 1 && reply_type != RERROR {
            self.broken = true;
        }
        reply_result(kind, reply_type, reply)
    }

    fn write_all(file: &mut Transport, mut request: &[u8]) -> Result<(), Error> {
        while !request.is_empty() {
            let count = file.write(request).map_err(|_| Error::Eio)?;
            if count == 0 || count > request.len() {
                return Err(Error::Eio);
            }
            request = &request[count..];
        }
        Ok(())
    }

    fn transmit(&mut self, file: &mut Transport, request: &[u8], tag: u16, msize: u32, interruptible: bool) -> Result<(u8, Vec<u8>), Error> {
        Self::write_all(file, request)?;
        let mut flush = None;
        let mut completed = None;
        loop {
            let mut header = [0; 7];
            self.read_exact(file, &mut header, tag, interruptible, &mut flush)?;
            let mut header = Decoder::new(&header);
            let size = header.u32()?;
            let kind = header.u8()?;
            let reply_tag = header.u16()?;
            if size < 7 || size > msize {
                return Err(Error::Eio);
            }
            let body_size = size as usize - 7;
            let mut reply = Vec::new();
            reply.try_reserve_exact(body_size).map_err(|_| Error::Enomem)?;
            reply.resize(body_size, 0);
            self.read_exact(file, &mut reply, tag, interruptible, &mut flush)?;
            if let Some(flush_tag) = flush {
                if reply_tag == flush_tag && kind == RFLUSH && reply.is_empty() {
                    return completed.ok_or(Error::Eintr);
                }
                if reply_tag != tag || completed.is_some() {
                    return Err(Error::Eio);
                }
                completed = Some((kind, reply));
            } else if reply_tag == tag {
                return Ok((kind, reply));
            } else {
                return Err(Error::Eio);
            }
        }
    }

    fn read_exact(&mut self, file: &mut Transport, mut output: &mut [u8], tag: u16, interruptible: bool, flush: &mut Option<u16>) -> Result<(), Error> {
        while !output.is_empty() {
            let count = if interruptible && flush.is_none() {
                match file.read_interruptible(output) {
                    Ok(count) => count,
                    Err(crate::proc::Error::Eintr) => {
                        let flush_tag = self.next_tag();
                        let [flush_low, flush_high] = flush_tag.to_le_bytes();
                        let [tag_low, tag_high] = tag.to_le_bytes();
                        Self::write_all(file, &[9, 0, 0, 0, TFLUSH, flush_low, flush_high, tag_low, tag_high])?;
                        *flush = Some(flush_tag);
                        continue;
                    }
                    Err(_) => return Err(Error::Eio),
                }
            } else {
                file.read(output).map_err(|_| Error::Eio)?
            };
            if count == 0 || count > output.len() {
                return Err(Error::Eio);
            }
            output = &mut output[count..];
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct VersionOffer<'a> {
    msize: u32,
    version: &'a [u8],
}

impl VersionOffer<'_> {
    const DEFAULT: Self = Self { msize: MSIZE, version: VERSION9P };

    fn request(self) -> Result<Vec<u8>, Error> {
        let mut request = Vec::new();
        request.try_reserve_exact(4).map_err(|_| Error::Enomem)?;
        request.extend_from_slice(&self.msize.to_le_bytes());
        string(&mut request, self.version)?;
        Ok(request)
    }
}

fn decode_version(reply: &[u8], offered_size: u32) -> Result<u32, Error> {
    let mut reply = Decoder::new(reply);
    let msize = reply.u32()?;
    if !(256..=offered_size).contains(&msize) || reply.string()? != VERSION9P || !reply.done() {
        return Err(Error::Enotsup);
    }
    Ok(msize)
}

fn reply_result(kind: u8, reply_type: u8, mut reply: Vec<u8>) -> Result<Vec<u8>, Error> {
    if reply_type == kind + 1 {
        return Ok(reply);
    }
    if reply_type != RERROR {
        return Err(Error::Eio);
    }
    let mut decoder = Decoder::new(&reply);
    let message = decoder.string()?;
    if !decoder.done() {
        return Err(Error::Eio);
    }
    let kind = match message {
        b"file does not exist" | b"file not found" | b"does not exist" | b"not found" | b"No such file or directory" => {
            RemoteErrorKind::NotFound
        }
        b"permission denied" | b"Permission denied" => RemoteErrorKind::Permission,
        b"file already exists" | b"file exists" | b"File exists" => RemoteErrorKind::Exists,
        b"not a directory" | b"Not a directory" => RemoteErrorKind::NotDirectory,
        b"is a directory" | b"file is a directory" | b"Is a directory" => RemoteErrorKind::IsDirectory,
        _ => RemoteErrorKind::Io,
    };
    let length = message.len().min(crate::syscall::ERRMAX - 1);
    reply.copy_within(2..2 + length, 0);
    reply.truncate(length);
    let name = Arc::try_new(reply).map_err(|_| Error::Enomem)?;
    Err(Error::Remote(RemoteError { name, kind }))
}

impl Session {
    fn uses_mux(&self) -> bool {
        !matches!(self.stream, StreamType::Serial)
    }

    fn poll_mux(&self, mux: &mut mux::Mux) {
        match self.stream {
            StreamType::Tcp(id) => mux.poll(mux::Stream::Tcp(id), self.msize),
            StreamType::Pipe => mux.poll(mux::Stream::Pipe(self.file.lock().as_mut()), self.msize),
            StreamType::Serial => unreachable!(),
        }
    }

    fn schedule_background(self: &Arc<Self>) {
        let mut sessions = BACKGROUND.lock();
        if sessions.iter().any(|operation|
            matches!(operation, Background::Session(session) if Arc::ptr_eq(&session.state, &self.state)))
        {
            return;
        }
        if sessions.try_reserve(1).is_ok() {
            sessions.push(Background::Session(self.clone()));
        } else {
            self.state.mux.lock().fail();
        }
    }

    fn fid(&self) -> Result<u32, Error> {
        self.state.next_fid.try_update(Ordering::Relaxed, Ordering::Relaxed, |fid| fid.checked_add(1))
            .map_err(|_| Error::Enomem)
    }

    fn call(&self, kind: u8, request: &[u8]) -> Result<Vec<u8>, Error> {
        let mutation = CacheMutation::for_request(&self.state, kind, request);
        let result = self.exchange(kind, request);
        if let Some(mutation) = mutation {
            if !matches!(result, Err(Error::Eintr)) {
                mutation.finish();
            }
        }
        result
    }

    fn exchange(&self, kind: u8, request: &[u8]) -> Result<Vec<u8>, Error> {
        match self.stream {
            StreamType::Serial => return self.state.connection.lock().exchange(self.file.lock().as_mut(), kind, request, self.msize),
            StreamType::Pipe => return Err(Error::Enotsup),
            StreamType::Tcp(_) => {}
        }
        let interruptible = matches!(kind, TREAD | TWRITE);
        if interruptible && crate::syscall::user_io_interrupted() {
            return Err(Error::Eintr);
        }
        let tag = self.state.mux.lock().submit(kind, request, self.msize)?;
        loop {
            let interrupted = interruptible && crate::syscall::user_io_interrupted();
            if let Some(result) = self.poll_rpc(tag, interrupted) {
                return result;
            }
            core::hint::spin_loop();
        }
    }

    fn poll_rpc(&self, tag: u16, interrupted: bool) -> Option<Result<Vec<u8>, Error>> {
        let mut mux = self.state.mux.lock();
        if interrupted {
            mux.interrupt(tag);
        }
        self.poll_mux(&mut mux);
        mux.take(tag)
    }
}

struct Fid {
    session: Arc<Session>,
    number: u32,
    valid: AtomicBool,
    io_active: AtomicBool,
    iounit: u32,
    remove_on_close: bool,
    directory: Spinlock<Directory>,
}

#[derive(Default)]
struct Directory {
    wire_offset: u64,
    offset: u64,
    pending: Vec<u8>,
    eof: bool,
}

impl Directory {
    fn seek(&mut self, offset: u64) -> Result<(), Error> {
        if offset == 0 && self.offset != 0 {
            *self = Self::default();
        }
        if offset != self.offset {
            return Err(Error::Einval);
        }
        Ok(())
    }

    fn readable(&self, capacity: usize, names: bool) -> Result<usize, Error> {
        if names || self.pending.is_empty() {
            return Ok(capacity.min(self.pending.len()));
        }
        let mut end = 0;
        while end < self.pending.len() {
            let size = u16::from_le_bytes(self.pending[end..end + 2].try_into().unwrap()) as usize + 2;
            if size > capacity - end {
                break;
            }
            end += size;
        }
        if end == 0 { Err(Error::Einval) } else { Ok(end) }
    }

    fn consume(&mut self, count: usize) {
        self.pending.drain(..count);
        self.offset += count as u64;
    }

    fn accept(&mut self, bytes: &[u8], device: usize, names: bool) -> Result<(), Error> {
        let mut records = Decoder::new(bytes);
        let mut pending = Vec::new();
        // Each output record uses at most as many bytes as the wire record.
        pending.try_reserve_exact(bytes.len()).map_err(|_| Error::Enomem)?;
        while !records.done() {
            let length = records.u16()?;
            let body = records.take(length as usize)?;
            let name = stat_fields(body)?[0];
            if names {
                if !name.contains(&b'\n') {
                    pending.extend_from_slice(name);
                    pending.push(b'\n');
                }
            } else {
                pending.extend_from_slice(&length.to_le_bytes());
                pending.extend_from_slice(&(b'M' as u16).to_le_bytes());
                pending.extend_from_slice(&(device as u32).to_le_bytes());
                pending.extend_from_slice(&body[6..]);
            }
        }
        self.wire_offset = self.wire_offset.checked_add(bytes.len() as u64).ok_or(Error::Eio)?;
        self.pending = pending;
        self.eof = bytes.is_empty();
        Ok(())
    }
}

#[cfg(test)]
#[test_case]
fn mount_directory_heap_failure_preserves_wire_offset() {
    let mut record = [0; 50];
    record[..2].copy_from_slice(&48u16.to_le_bytes());
    record[41..43].copy_from_slice(&1u16.to_le_bytes());
    record[43] = b'x';
    let mut directory = Directory::default();
    let result = crate::heap::fail_allocation_on(1, || directory.accept(&record, 0, true));
    assert!(matches!(result, Err(Error::Enomem)));
    assert_eq!(directory.wire_offset, 0);
    assert!(directory.pending.is_empty() && !directory.eof);
    directory.accept(&record, 0, true).unwrap();
    assert_eq!(directory.pending, b"x\n");
    assert_eq!(directory.wire_offset, record.len() as u64);
}

impl Fid {
    fn reserve(session: &Arc<Session>) -> Result<Arc<Self>, Error> {
        Arc::try_new(Self {
            session: session.clone(),
            number: session.fid()?,
            valid: AtomicBool::new(false),
            io_active: AtomicBool::new(false),
            iounit: 0,
            remove_on_close: false,
            directory: Spinlock::new(Directory::default()),
        }).map_err(|_| Error::Enomem)
    }

    fn call(&self, kind: u8, args: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.valid.load(Ordering::Acquire) {
            return Err(Error::Ebadfd);
        }
        let mut request = Vec::new();
        let size = 4usize.checked_add(args.len()).ok_or(Error::Einval)?;
        request.try_reserve_exact(size).map_err(|_| Error::Enomem)?;
        request.extend_from_slice(&self.number.to_le_bytes());
        request.extend_from_slice(args);
        self.session.call(kind, &request)
    }

    fn walk(&self, name: Option<&str>) -> Result<(Arc<Self>, Option<Qid>), Error> {
        if !self.valid.load(Ordering::Acquire) {
            return Err(Error::Ebadfd);
        }
        let target = Self::reserve(&self.session)?;
        let reply = self.session.call(TWALK, &walk_request(self.number, target.number, name)?)?;
        let qid = target.walk_result(name.is_some(), &reply)?;
        Ok((target, qid))
    }

    fn walk_result(&self, named: bool, reply: &[u8]) -> Result<Option<Qid>, Error> {
        // Clunk a potentially installed fid even if the reply is malformed.
        self.valid.store(true, Ordering::Release);
        let mut reply = Decoder::new(reply);
        let count = reply.u16()?;
        if named && count == 0 {
            self.valid.store(false, Ordering::Release);
            return Err(Error::Enoent);
        }
        if count != u16::from(named) {
            return Err(Error::Eio);
        }
        let qid = if count == 1 { Some(reply.qid()?) } else { None };
        if !reply.done() {
            return Err(Error::Eio);
        }
        Ok(qid)
    }

    fn max_io(&self) -> usize {
        let limit = self.session.msize - IOHDRSZ;
        if self.iounit == 0 { limit as usize } else { self.iounit.min(limit) as usize }
    }

    fn read_at(&self, offset: u64, count: usize) -> Result<Vec<u8>, Error> {
        let count = count.min(self.max_io()) as u32;
        let body = io_request(self.number, offset, count);
        let mut reply = self.call(TREAD, &body[4..])?;
        read_payload(&reply, count as usize)?;
        reply.drain(..4);
        Ok(reply)
    }

    fn cache_key(&self, chan: &Chan) -> Option<CacheKey> {
        (chan.flag & dev::MOUNT_CACHE != 0 && chan.qid.type_ == qidtype::FILE && !self.remove_on_close)
            .then_some(CacheKey { scope: self.session.cache_scope, qid: chan.qid })
    }

    fn read_cached(&self, key: Option<CacheKey>, offset: u64, count: usize) -> Result<Vec<u8>, Error> {
        let Some(key) = key else { return self.read_at(offset, count) };
        let generation = {
            let mut cache = self.session.state.cache.lock();
            if let Some(bytes) = cache.read(key, offset, count) {
                return Ok(bytes);
            }
            cache.generation()
        };
        let bytes = self.read_at(offset, count)?;
        if bytes.len() == count {
            self.session.state.cache.lock().remember(generation, key, offset, &bytes);
        }
        Ok(bytes)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, Error> {
        let body = io_request(self.number, offset, data.len() as u32);
        let mut args = Vec::new();
        args.try_reserve_exact(12 + data.len()).map_err(|_| Error::Enomem)?;
        args.extend_from_slice(&body[4..]);
        args.extend_from_slice(data);
        write_count(&self.call(TWRITE, &args)?, data.len())
    }

    fn transfer(&self, offset: u64, len: usize, mut chunk: impl FnMut(u64, core::ops::Range<usize>) -> Result<usize, Error>) -> Result<usize, Error> {
        let mut done = 0;
        while done < len {
            let count = (len - done).min(self.max_io());
            let result = offset.checked_add(done as u64).ok_or(Error::Einval)
                .and_then(|position| chunk(position, done..done + count));
            let transferred = match result {
                Ok(transferred) => transferred,
                Err(_) if done != 0 => return Ok(done),
                Err(error) => return Err(error),
            };
            done += transferred;
            if transferred < count || crate::proc::curproc().is_some_and(|proc| proc.has_pending_signals()) {
                break;
            }
        }
        Ok(done)
    }

    fn read_dir(&self, output: &mut [u8], offset: u64, device: usize, names: bool) -> Result<usize, Error> {
        let mut dir = self.directory.lock();
        dir.seek(offset)?;
        let mut written = 0;
        while written < output.len() {
            if dir.pending.is_empty() && !dir.eof {
                let offset = dir.wire_offset;
                if let Err(error) = self.read_at(offset, self.max_io())
                    .and_then(|data| dir.accept(&data, device, names)) {
                    return if written == 0 { Err(error) } else { Ok(written) };
                }
            }
            if dir.pending.is_empty() {
                if dir.eof {
                    break;
                }
                continue;
            }
            let count = match dir.readable(output.len() - written, names) {
                Ok(count) => count,
                Err(error) => return if written == 0 { Err(error) } else { Ok(written) },
            };
            output[written..written + count].copy_from_slice(&dir.pending[..count]);
            dir.consume(count);
            written += count;
        }
        Ok(written)
    }

}

fn walk_request(old_fid: u32, new_fid: u32, name: Option<&str>) -> Result<Vec<u8>, Error> {
    let mut request = Vec::new();
    let name_size = name.map_or(0, |name| 2 + name.len());
    request.try_reserve_exact(10 + name_size).map_err(|_| Error::Enomem)?;
    request.extend_from_slice(&old_fid.to_le_bytes());
    request.extend_from_slice(&new_fid.to_le_bytes());
    request.extend_from_slice(&u16::from(name.is_some()).to_le_bytes());
    if let Some(name) = name {
        string(&mut request, name.as_bytes())?;
    }
    Ok(request)
}

impl Drop for Fid {
    fn drop(&mut self) {
        if !self.valid.load(Ordering::Relaxed) {
            return;
        }
        let mutation = self.remove_on_close.then(|| CacheMutation::new(&self.session.state));
        if self.session.uses_mux() {
            let queued = {
                let mut mux = self.session.state.mux.lock();
                let queued = mux.submit_background(TCLUNK, &self.number.to_le_bytes(), self.session.msize);
                self.session.poll_mux(&mut mux);
                queued && mux.has_background()
            };
            if queued {
                self.session.schedule_background();
            }
        } else {
            if self.session.call(TCLUNK, &self.number.to_le_bytes()).is_ok() {
                if let Some(mutation) = mutation {
                    mutation.finish();
                }
            }
        }
    }
}

fn string(output: &mut Vec<u8>, text: &[u8]) -> Result<(), Error> {
    if text.contains(&0) || core::str::from_utf8(text).is_err() {
        return Err(Error::Einval);
    }
    counted_bytes(output, text)
}

fn counted_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let length = u16::try_from(bytes.len()).map_err(|_| Error::Einval)?;
    output.try_reserve(2 + bytes.len()).map_err(|_| Error::Enomem)?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8]) -> Self { Self(input) }
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(count).ok_or(Error::Eio)?;
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> Result<u16, Error> { Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap())) }
    fn u32(&mut self) -> Result<u32, Error> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> Result<u64, Error> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let length = self.u16()?;
        self.take(length as usize)
    }
    fn qid(&mut self) -> Result<Qid, Error> {
        let kind = self.u8()?;
        let version = self.u32()?;
        Ok(Qid::new(self.u64()?, version, kind))
    }
    fn done(&self) -> bool { self.0.is_empty() }
}

fn decode_stat(input: &mut Decoder<'_>, dev: usize) -> Result<DirEntry, Error> {
    input.take(6)?;
    let qid = input.qid()?;
    let mode = input.u32()?;
    let atime = input.u32()?;
    let mtime = input.u32()?;
    let length = input.u64()?;
    let wire_name = input.string()?;
    let uid = core::str::from_utf8(input.string()?).map_err(|_| Error::Eio)?;
    let gid = core::str::from_utf8(input.string()?).map_err(|_| Error::Eio)?;
    input.string()?;
    if !input.done() || wire_name.contains(&0) || wire_name.contains(&b'\n') {
        return Err(Error::Eio);
    }
    let mut name = Vec::new();
    name.try_reserve_exact(wire_name.len()).map_err(|_| Error::Enomem)?;
    name.extend_from_slice(wire_name);
    Ok(DirEntry { dev, qid, mode, atime, mtime, length, name,
        uid: uid.parse().unwrap_or(u32::MAX), gid: gid.parse().unwrap_or(u32::MAX) })
}

fn fid(chan: &Chan) -> Result<&Fid, Error> {
    chan.aux.as_deref().and_then(|aux| aux.downcast_ref::<Fid>()).ok_or(Error::Ebadfd)
}

pub(crate) fn iounit(chan: &Chan) -> u32 {
    fid(chan).map_or(0, |fid| fid.iounit)
}

fn read_payload(reply: &[u8], requested: usize) -> Result<&[u8], Error> {
    let mut reply = Decoder::new(reply);
    let count = reply.u32()? as usize;
    let data = reply.take(count)?;
    if count > requested || !reply.done() {
        return Err(Error::Eio);
    }
    Ok(data)
}

fn io_request(fid: u32, offset: u64, count: u32) -> [u8; 16] {
    let mut body = [0; 16];
    body[..4].copy_from_slice(&fid.to_le_bytes());
    body[4..12].copy_from_slice(&offset.to_le_bytes());
    body[12..].copy_from_slice(&count.to_le_bytes());
    body
}

fn write_count(reply: &[u8], requested: usize) -> Result<usize, Error> {
    let mut reply = Decoder::new(reply);
    let count = reply.u32()? as usize;
    if count > requested || !reply.done() {
        return Err(Error::Eio);
    }
    Ok(count)
}

pub(crate) enum PendingIo {
    Connect(Box<PendingConnect>),
    #[cfg(plan9_aout)]
    Version(Box<PendingVersion>),
    Data(PendingData),
    Network(crate::netfs::PendingNetwork),
    #[cfg(target_arch = "x86_64")]
    Audio(crate::devaudio::PendingAudio),
    Exec(Box<crate::syscall::PendingExec>),
    Metadata(PendingMetadata),
    Close(PendingClose),
    Path(Box<crate::vfs::PendingPath>),
    Union(Box<crate::vfs::PendingUnionRead>),
}

impl PendingIo {
    pub(crate) fn start(
        channel: Box<Transport>, address: u64, size: usize, write: bool,
        position: Option<u64>, deadline: Option<u64>,
    ) -> crate::syscall::Result<core::result::Result<Self, Box<Transport>>> {
        #[cfg(target_arch = "x86_64")]
        let channel = if deadline.is_none() {
            match crate::devaudio::PendingAudio::start(channel, address, size, write, position.is_some()) {
                Ok(pending) => return Ok(Ok(Self::Audio(pending))),
                Err(channel) => channel,
            }
        } else {
            channel
        };
        if deadline.is_none() && !write {
            if let Some(pending) = channel.pending_union_read(address, size, position) {
                let pending = Box::try_new(pending).map_err(|_| Error::Enomem)?;
                return Ok(Ok(Self::Union(pending)));
            }
        }
        let channel = match crate::netfs::PendingNetwork::start(channel, address, size, write, position.is_some(), deadline) {
            Ok(pending) => return Ok(Ok(Self::Network(pending))),
            Err(channel) => channel,
        };
        if deadline.is_some() {
            return Err(crate::syscall::Error::Enotsup);
        }
        Ok(PendingData::start(channel, address, size, write, position).map(Self::Data))
    }

    pub(crate) fn list(chan: &Chan, address: u64, size: usize) -> Result<Option<Self>, Error> {
        let Some(fid) = mux_fid(chan) else { return Ok(None) };
        let channel = Box::try_new(crate::vfs::DevChanAdapter::new(chan.dup_for_io()))
            .map_err(|_| Error::Enomem)?;
        Ok(Some(Self::Data(PendingData {
            channel, fid, rpc: PendingRpc::default(), address, size, position: None, offset: None, done: 0,
            write: false, directory: Some(chan.dev), names: true, count: 0, cache_key: None,
            cache_generation: None,
        })))
    }

    pub(crate) fn stat(chan: &Chan, output: crate::syscall::StatOutput, use_path_name: bool) -> Result<Option<Self>, Error> {
        let Some(fid) = mux_fid(chan) else { return Ok(None) };
        let path_name = chan.namespace_path.as_deref().and_then(crate::vfs::file_name);
        let mut name = None;
        if let Some(bytes) = path_name.filter(|_| use_path_name) {
            let mut copy = Vec::new();
            copy.try_reserve_exact(bytes.len()).map_err(|_| Error::Enomem)?;
            copy.extend_from_slice(bytes);
            name = Some(copy);
        }
        Ok(Some(Self::Metadata(PendingMetadata {
            fid, rpc: PendingRpc::default(), request: Some(Vec::new()),
            operation: Metadata::Stat { device: chan.dev, output, name },
        })))
    }

    pub(crate) fn seek_end(channel: &Transport, offset: i64, result_address: Option<u64>) -> crate::syscall::Result<Option<Self>> {
        let Some(chan) = channel.io_device_chan() else { return Ok(None) };
        let Some(fid) = mux_fid(&chan).filter(|_| chan.qid.type_ & qidtype::DIR == 0) else { return Ok(None) };
        Ok(Some(Self::Metadata(PendingMetadata {
            fid, rpc: PendingRpc::default(), request: Some(Vec::new()),
            operation: Metadata::SeekEnd { channel: channel.try_dup()?, offset, result_address },
        })))
    }

    pub(crate) fn wstat(chan: &Chan, stat: &[u8]) -> Result<Option<Self>, Error> {
        let Some(fid) = mux_fid(chan) else { return Ok(None) };
        decode_wstat(stat, chan.dev)?;
        let mut args = Vec::new();
        counted_bytes(&mut args, stat)?;
        Ok(Some(Self::Metadata(PendingMetadata {
            fid, rpc: PendingRpc::default(), request: Some(args),
            operation: Metadata::Wstat { size: stat.len() },
        })))
    }

    pub(crate) fn permissions(chan: &Chan, change: crate::vfs::PermissionChange) -> Option<Self> {
        Some(Self::Metadata(PendingMetadata {
            fid: mux_fid(chan)?, rpc: PendingRpc::default(), request: Some(Vec::new()),
            operation: Metadata::PermissionStat { device: chan.dev, change },
        }))
    }

    pub(crate) fn poll(&mut self, proc: &mut crate::proc::Proc) -> Option<crate::syscall::Result<usize>> {
        match self {
            Self::Connect(pending) => pending.progress(proc).transpose(),
            #[cfg(plan9_aout)]
            Self::Version(pending) => pending.progress(proc).transpose(),
            Self::Data(pending) => pending.poll(proc),
            Self::Network(pending) => pending.poll(proc).transpose(),
            #[cfg(target_arch = "x86_64")]
            Self::Audio(pending) => pending.poll(proc).transpose(),
            Self::Exec(pending) => pending.poll(proc).transpose(),
            Self::Metadata(pending) => pending.progress(proc).transpose(),
            Self::Close(pending) => pending.poll(proc),
            Self::Path(pending) => pending.progress(proc).transpose(),
            Self::Union(pending) => pending.progress(proc).transpose(),
        }
    }
}

fn mux_fid(chan: &Chan) -> Option<Arc<Fid>> {
    let fid = chan.aux.clone()?.downcast::<Fid>().ok()?;
    fid.session.uses_mux().then_some(fid)
}

#[derive(Default)]
struct PendingRpc {
    tag: Option<u16>,
    mutation: Option<CacheMutation>,
}

impl PendingRpc {
    fn submit(&mut self, session: &Session, kind: u8, body: &[u8]) -> Result<(), Error> {
        let mut mux = session.state.mux.lock();
        self.tag = Some(mux.submit(kind, body, session.msize)?);
        if self.mutation.is_none() {
            self.mutation = CacheMutation::for_request(&session.state, kind, body);
        }
        session.poll_mux(&mut mux);
        Ok(())
    }

    fn poll(&mut self, session: &Session, interrupted: bool) -> Option<Result<Vec<u8>, Error>> {
        let reply = session.poll_rpc(self.tag?, interrupted)?;
        self.tag = None;
        if let Some(mutation) = self.mutation.take() {
            if !matches!(reply, Err(Error::Eintr)) {
                mutation.finish();
            }
        }
        Some(reply)
    }

    fn abandon(&mut self, session: &Arc<Session>) {
        if let Some(tag) = self.tag.take() {
            let mut mux = session.state.mux.lock();
            mux.abandon(tag);
            session.poll_mux(&mut mux);
            if mux.has_background() {
                drop(mux);
                session.schedule_background();
            }
        }
    }
}

pub(crate) struct PendingKernelRead {
    fid: Arc<Fid>,
    rpc: PendingRpc,
    count: usize,
    cache_key: Option<CacheKey>,
    cache_generation: Option<u64>,
}

impl PendingKernelRead {
    pub(crate) fn new(chan: &Chan, count: usize) -> Option<Self> {
        let fid = mux_fid(chan)?;
        let cache_key = fid.cache_key(chan);
        Some(Self { count: count.min(fid.max_io()), fid, rpc: PendingRpc::default(), cache_key, cache_generation: None })
    }

    pub(crate) fn progress(&mut self, output: &mut Vec<u8>, interrupted: bool) -> crate::syscall::Result<Option<usize>> {
        let offset = output.len() as u64;
        if self.rpc.tag.is_none() {
            if interrupted {
                return Err(Error::Eintr.into());
            }
            if let Some(key) = self.cache_key {
                let mut cache = self.fid.session.state.cache.lock();
                if let Some(bytes) = cache.read(key, offset, self.count) {
                    output.try_reserve(bytes.len()).map_err(|_| crate::syscall::Error::Enomem)?;
                    output.extend_from_slice(&bytes);
                    return Ok(Some(bytes.len()));
                }
                self.cache_generation = cache.generation();
            }
            let body = io_request(self.fid.number, offset, self.count as u32);
            self.rpc.submit(&self.fid.session, TREAD, &body)?;
        }
        let Some(reply) = self.rpc.poll(&self.fid.session, interrupted) else { return Ok(None) };
        let reply = reply?;
        let bytes = read_payload(&reply, self.count)?;
        if let Some(key) = self.cache_key.filter(|_| bytes.len() == self.count) {
            self.fid.session.state.cache.lock().remember(self.cache_generation, key, offset, bytes);
        }
        output.try_reserve(bytes.len()).map_err(|_| crate::syscall::Error::Enomem)?;
        output.extend_from_slice(bytes);
        Ok(Some(bytes.len()))
    }
}

impl Drop for PendingKernelRead {
    fn drop(&mut self) {
        self.rpc.abandon(&self.fid.session);
    }
}

#[doc(hidden)]
pub struct PendingClose {
    session: Arc<Session>,
    rpc: PendingRpc,
}

impl PendingClose {
    pub(crate) fn start(chan: &mut Chan) -> Option<Self> {
        let fid = unique_fid(chan)?;
        if !fid.session.uses_mux() || !*fid.valid.get_mut() {
            return None;
        }
        let mut rpc = PendingRpc::default();
        if fid.remove_on_close {
            rpc.mutation = Some(CacheMutation::new(&fid.session.state));
        }
        rpc.submit(&fid.session, TCLUNK, &fid.number.to_le_bytes()).ok()?;
        *fid.valid.get_mut() = false;
        Some(Self { session: fid.session.clone(), rpc })
    }

    fn poll(&mut self, proc: &crate::proc::Proc) -> Option<crate::syscall::Result<usize>> {
        if self.rpc.poll(&self.session, false).is_some() || proc.has_pending_signals() {
            Some(Ok(0))
        } else {
            None
        }
    }
}

impl Drop for PendingClose {
    fn drop(&mut self) {
        if let Some(tag) = self.rpc.tag.take() {
            self.session.state.mux.lock().detach(tag);
            self.session.schedule_background();
        }
    }
}

pub(crate) struct PendingWalk {
    source: Arc<Fid>,
    rpc: PendingRpc,
    target: Option<Arc<Fid>>,
}

impl PendingWalk {
    pub(crate) fn new(chan: &Chan) -> Option<Self> {
        let source = mux_fid(chan)?;
        Some(Self { source, rpc: PendingRpc::default(), target: None })
    }

    pub(crate) fn progress(&mut self, chan: &mut Chan, name: Option<&str>, interrupted: bool) -> Result<bool, Error> {
        let session = &self.source.session;
        if self.target.is_none() {
            if interrupted {
                return Err(Error::Eintr);
            }
            if !self.source.valid.load(Ordering::Acquire) {
                return Err(Error::Ebadfd);
            }
            let target = Fid::reserve(session)?;
            let request = walk_request(self.source.number, target.number, name)?;
            self.rpc.submit(session, TWALK, &request)?;
            self.target = Some(target);
        }
        let Some(reply) = self.rpc.poll(session, interrupted) else { return Ok(false) };
        let target = self.target.take().ok_or(Error::Eio)?;
        let reply = match reply {
            Err(Error::Eintr) => {
                if session.state.mux.lock().submit_background(TCLUNK, &target.number.to_le_bytes(), session.msize) {
                    session.schedule_background();
                }
                return Err(Error::Eintr);
            }
            result => result?,
        };
        if let Some(qid) = target.walk_result(name.is_some(), &reply)? {
            chan.qid = qid;
        }
        chan.aux = Some(target);
        Ok(true)
    }
}

impl Drop for PendingWalk {
    fn drop(&mut self) {
        if let Some((tag, target)) = self.rpc.tag.take().zip(self.target.take()) {
            let session = &self.source.session;
            session.state.mux.lock().abandon_and_clunk(tag, target.number, session.msize);
            session.schedule_background();
        }
    }
}

pub(crate) struct PendingOpen {
    chan: Option<Chan>,
    rpc: PendingRpc,
    walk: Option<PendingWalk>,
    op: FidOperation,
}

pub(crate) enum FidOperation {
    Open(u8),
    Create { mode: u8, perm: u32, name: Vec<u8> },
    Remove,
}

fn unique_fid(chan: &mut Chan) -> Option<&mut Fid> {
    Arc::get_mut(chan.aux.as_mut()?)?.downcast_mut::<Fid>()
}

impl PendingOpen {
    pub(crate) fn start(chan: Chan, mode: u8) -> Result<Self, Chan> {
        Self::start_operation(chan, FidOperation::Open(mode))
    }

    pub(crate) fn start_operation(mut chan: Chan, op: FidOperation) -> Result<Self, Chan> {
        let walk = if let Some(fid) = unique_fid(&mut chan) {
            if !fid.session.uses_mux() { return Err(chan); }
            None
        } else {
            let Some(walk) = PendingWalk::new(&chan) else { return Err(chan) };
            Some(walk)
        };
        Ok(Self { chan: Some(chan), rpc: PendingRpc::default(), walk, op })
    }

    pub(crate) fn open_channel(&mut self, interrupted: bool) -> Result<Option<Chan>, Error> {
        let chan = self.chan.as_mut().ok_or(Error::Ebadfd)?;
        if let Some(walk) = &mut self.walk {
            if !walk.progress(chan, None, interrupted)? {
                return Ok(None);
            }
            self.walk = None;
        }
        let fid = unique_fid(chan).ok_or(Error::Ebadfd)?;
        if self.rpc.tag.is_none() {
            if interrupted {
                return Err(Error::Eintr);
            }
            if !*fid.valid.get_mut() {
                return Err(Error::Ebadfd);
            }
            let size = match &self.op {
                FidOperation::Open(_) => 5,
                FidOperation::Create { name, .. } => 11 + name.len(),
                FidOperation::Remove => 4,
            };
            let mut body = Vec::new();
            body.try_reserve_exact(size).map_err(|_| Error::Enomem)?;
            body.extend_from_slice(&fid.number.to_le_bytes());
            let kind = match &self.op {
                FidOperation::Open(mode) => {
                    body.push(*mode);
                    TOPEN
                }
                FidOperation::Create { mode, perm, name } => {
                    string(&mut body, name)?;
                    body.extend_from_slice(&perm.to_le_bytes());
                    body.push(*mode);
                    TCREATE
                }
                FidOperation::Remove => TREMOVE,
            };
            self.rpc.submit(&fid.session, kind, &body)?;
        }
        let Some(reply) = self.rpc.poll(&fid.session, interrupted) else { return Ok(None) };
        let mode = match &self.op {
            FidOperation::Open(mode) | FidOperation::Create { mode, .. } => *mode,
            FidOperation::Remove => {
                if !matches!(reply, Err(Error::Eintr)) {
                    *fid.valid.get_mut() = false;
                }
                if !reply?.is_empty() {
                    return Err(Error::Eio);
                }
                return Ok(self.chan.take());
            }
        };
        let (qid, iounit) = decode_open(&reply?)?;
        fid.iounit = iounit;
        fid.remove_on_close = mode & crate::vfs::ORCLOSE as u8 != 0;
        chan.qid = qid;
        chan.mode = mode;
        Ok(self.chan.take())
    }

}

impl Drop for PendingOpen {
    fn drop(&mut self) {
        if let Some((tag, fid)) = self.rpc.tag.take().zip(self.chan.as_mut().and_then(unique_fid)) {
            *fid.valid.get_mut() = false;
            let session = &fid.session;
            session.state.mux.lock().abandon_and_clunk(tag, fid.number, session.msize);
            session.schedule_background();
        }
    }
}

fn decode_open(reply: &[u8]) -> Result<(Qid, u32), Error> {
    let mut reply = Decoder::new(reply);
    let qid = reply.qid()?;
    let iounit = reply.u32()?;
    if !reply.done() {
        return Err(Error::Eio);
    }
    Ok((qid, iounit))
}

enum Metadata {
    Stat { device: usize, output: crate::syscall::StatOutput, name: Option<Vec<u8>> },
    SeekEnd { channel: Box<Transport>, offset: i64, result_address: Option<u64> },
    PermissionStat { device: usize, change: crate::vfs::PermissionChange },
    Wstat { size: usize },
}

pub(crate) struct PendingMetadata {
    fid: Arc<Fid>,
    rpc: PendingRpc,
    operation: Metadata,
    request: Option<Vec<u8>>,
}

impl PendingMetadata {
    fn progress(&mut self, proc: &crate::proc::Proc) -> crate::syscall::Result<Option<usize>> {
        let interrupted = proc.has_pending_signals();
        loop {
            if let Some(args) = self.request.take() {
                if interrupted {
                    return Err(crate::syscall::Error::Eintr);
                }
                if !self.fid.valid.load(Ordering::Acquire) {
                    return Err(crate::syscall::Error::Ebadfd);
                }
                let kind = match self.operation {
                    Metadata::Stat { .. } | Metadata::SeekEnd { .. } | Metadata::PermissionStat { .. } => TSTAT,
                    Metadata::Wstat { .. } => TWSTAT,
                };
                let number = self.fid.number.to_le_bytes();
                if args.is_empty() {
                    self.rpc.submit(&self.fid.session, kind, &number)?;
                } else {
                    let mut body = Vec::new();
                    body.try_reserve_exact(number.len() + args.len()).map_err(|_| Error::Enomem)?;
                    body.extend_from_slice(&number);
                    body.extend_from_slice(&args);
                    self.rpc.submit(&self.fid.session, kind, &body)?;
                }
            }
            let Some(reply) = self.rpc.poll(&self.fid.session, interrupted) else { return Ok(None) };
            let reply = reply?;
            match &mut self.operation {
                Metadata::Stat { device, output, name } => {
                    let record = mount_stat_record(take_remote_stat(reply)?, *device)?;
                    let record = rename_stat(record, name.as_deref())?;
                    return output.write(proc, &record).map(Some);
                }
                Metadata::SeekEnd { channel, offset, result_address } => {
                    let stat = decode_wstat(parse_remote_stat(&reply)?, channel.dev())?;
                    let position = stat.length.checked_add_signed(*offset)
                        .and_then(|position| i64::try_from(position).ok())
                        .ok_or(if proc.native_plan9 { crate::syscall::Error::Enegoff }
                            else { crate::syscall::Error::Ebadfd })?;
                    let result = crate::syscall::seek_result(proc, position, *result_address)?;
                    channel.set_offset(position as u64);
                    return Ok(Some(result));
                }
                Metadata::PermissionStat { device, change } => {
                    let record = parse_remote_stat(&reply)?;
                    let original = permission_stat(record, *device)?;
                    let entry = change.apply(proc, original.clone())?;
                    let mut request = Vec::new();
                    counted_bytes(&mut request, &stat_changes(&original, &entry)?)?;
                    self.operation = Metadata::Wstat { size: 0 };
                    self.request = Some(request);
                }
                Metadata::Wstat { size } if reply.is_empty() => return Ok(Some(*size)),
                Metadata::Wstat { .. } => return Err(Error::Eio.into()),
            }
        }
    }
}

impl Drop for PendingMetadata {
    fn drop(&mut self) {
        self.rpc.abandon(&self.fid.session);
    }
}

pub(crate) struct PendingData {
    channel: Box<Transport>,
    fid: Arc<Fid>,
    rpc: PendingRpc,
    address: u64,
    size: usize,
    position: Option<u64>,
    offset: Option<u64>,
    done: usize,
    write: bool,
    directory: Option<usize>,
    names: bool,
    count: usize,
    cache_key: Option<CacheKey>,
    cache_generation: Option<u64>,
}

impl PendingData {
    pub(crate) fn start(channel: Box<Transport>, address: u64, size: usize, write: bool, position: Option<u64>) -> core::result::Result<Self, Box<Transport>> {
        let prepared = channel.io_device_chan().and_then(|raw| {
            let directory = (raw.qid.type_ & qidtype::DIR != 0).then_some(raw.dev);
            if directory.is_some() && write {
                return None;
            }
            let fid = mux_fid(&raw)?;
            let key = fid.cache_key(&raw);
            Some((fid, directory, key))
        });
        let Some((fid, directory, cache_key)) = prepared else { return Err(channel) };
        Ok(Self { channel, fid, rpc: PendingRpc::default(), address, size, position, offset: None, done: 0, write,
            directory, names: false, count: 0, cache_key, cache_generation: None })
    }

    pub(crate) fn poll(&mut self, proc: &crate::proc::Proc) -> Option<crate::syscall::Result<usize>> {
        let result = self.progress(proc);
        match result {
            Ok(false) => None,
            Ok(true) => Some(Ok(self.done)),
            Err(_) if self.done != 0 => Some(Ok(self.done)),
            Err(error) => Some(Err(error)),
        }
    }

    fn progress(&mut self, proc: &crate::proc::Proc) -> crate::syscall::Result<bool> {
        if let Some(device) = self.directory {
            return self.progress_directory(proc, device);
        }
        let interrupted = proc.has_pending_signals();
        if self.rpc.tag.is_some() {
            let Some(reply) = self.rpc.poll(&self.fid.session, interrupted) else { return Ok(false) };
            let count = self.count;
            let reply = reply?;
            let transferred = if self.write {
                write_count(&reply, count)?
            } else {
                let data = read_payload(&reply, count)?;
                if let Some(key) = self.cache_key.filter(|_| data.len() == count) {
                    let offset = self.offset.ok_or(Error::Eio)?.checked_add(self.done as u64).ok_or(Error::Einval)?;
                    self.fid.session.state.cache.lock().remember(self.cache_generation, key, offset, data);
                }
                self.copy_read(proc, data)?;
                data.len()
            };
            if self.write {
                self.advance(transferred);
            }
            if transferred < count || self.done == self.size || interrupted {
                return Ok(true);
            }
        } else if interrupted {
            return Err(crate::syscall::Error::Eintr);
        }
        let Some(offset) = self.acquire()? else { return Ok(false) };
        let (offset, count) = loop {
            let count = (self.size - self.done).min(self.fid.max_io());
            let position = offset.checked_add(self.done as u64).ok_or(Error::Einval)?;
            let Some(key) = self.cache_key.filter(|_| !self.write) else { break (position, count) };
            let (bytes, generation) = {
                let mut cache = self.fid.session.state.cache.lock();
                (cache.read(key, position, count), cache.generation())
            };
            if let Some(bytes) = bytes {
                self.copy_read(proc, &bytes)?;
                if self.done == self.size {
                    return Ok(true);
                }
            } else {
                self.cache_generation = generation;
                break (position, count);
            }
        };
        let header = io_request(self.fid.number, offset, count as u32);
        if self.write {
            let mut body = Vec::new();
            body.try_reserve_exact(header.len() + count).map_err(|_| Error::Enomem)?;
            body.extend_from_slice(&header);
            body.resize(header.len() + count, 0);
            crate::syscall::get_user_bytes(proc, self.address + self.done as u64, &mut body[header.len()..])?;
            self.submit(TWRITE, &body, count)?;
        } else {
            self.submit(TREAD, &header, count)?;
        }
        Ok(false)
    }

    fn copy_read(&mut self, proc: &crate::proc::Proc, bytes: &[u8]) -> crate::syscall::Result<()> {
        crate::syscall::put_user_bytes(proc, self.address + self.done as u64, bytes)?;
        self.advance(bytes.len());
        Ok(())
    }

    fn advance(&mut self, count: usize) {
        self.done += count;
        if self.position.is_none() {
            self.channel.set_offset(self.channel.offset().saturating_add(count as u64));
        }
    }

    fn progress_directory(&mut self, proc: &crate::proc::Proc, device: usize) -> crate::syscall::Result<bool> {
        let interrupted = proc.has_pending_signals();
        let reply = if self.rpc.tag.is_some() {
            let Some(reply) = self.rpc.poll(&self.fid.session, interrupted) else { return Ok(false) };
            Some(reply?)
        } else if interrupted {
            return Err(crate::syscall::Error::Eintr);
        } else {
            None
        };
        let first_poll = self.offset.is_none();
        let Some(offset) = self.acquire()? else { return Ok(false) };
        let offset = offset.checked_add(self.done as u64).ok_or(Error::Einval)?;
        let mut dir = self.fid.directory.lock();
        if first_poll && offset == 0 {
            *dir = Directory::default();
        }
        dir.seek(offset).map_err(|error| {
            if proc.native_plan9 && !self.names { crate::syscall::Error::Edirseek } else { error.into() }
        })?;
        if let Some(reply) = reply {
            dir.accept(read_payload(&reply, self.count)?, device, self.names)?;
        }
        if !dir.pending.is_empty() || dir.eof {
            let count = dir.readable(self.size - self.done, self.names)?;
            crate::syscall::put_user_bytes(proc, self.address + self.done as u64, &dir.pending[..count])?;
            dir.consume(count);
            self.done += count;
            let (next, eof) = (dir.offset, dir.eof);
            drop(dir);
            self.channel.set_offset(next);
            return Ok(!self.names || eof || self.done == self.size || interrupted);
        }
        if interrupted {
            return Err(crate::syscall::Error::Eintr);
        }
        let position = dir.wire_offset;
        drop(dir);
        let count = self.fid.max_io();
        let body = io_request(self.fid.number, position, count as u32);
        self.submit(TREAD, &body, count)?;
        Ok(false)
    }

    fn acquire(&mut self) -> crate::syscall::Result<Option<u64>> {
        if !self.fid.valid.load(Ordering::Acquire) {
            return Err(crate::syscall::Error::Ebadfd);
        }
        if self.offset.is_none() && !self.fid.io_active.swap(true, Ordering::Acquire) {
            self.offset = Some(self.position.unwrap_or_else(|| self.channel.offset()));
        }
        Ok(self.offset)
    }

    fn submit(&mut self, kind: u8, body: &[u8], count: usize) -> Result<(), Error> {
        self.count = count;
        self.rpc.submit(&self.fid.session, kind, body)
    }
}

impl Drop for PendingData {
    fn drop(&mut self) {
        self.rpc.abandon(&self.fid.session);
        if self.offset.is_some() {
            self.fid.io_active.store(false, Ordering::Release);
        }
    }
}

fn remote_stat(chan: &Chan) -> Result<Vec<u8>, Error> {
    let reply = fid(chan)?.call(TSTAT, &[])?;
    take_remote_stat(reply)
}

fn parse_remote_stat(reply: &[u8]) -> Result<&[u8], Error> {
    let mut reply = Decoder::new(reply);
    let bytes = reply.string()?;
    let size = bytes.get(..2).ok_or(Error::Eio)?;
    if !reply.done() || u16::from_le_bytes(size.try_into().unwrap()) as usize + 2 != bytes.len() {
        return Err(Error::Eio);
    }
    Ok(bytes)
}

fn take_remote_stat(mut reply: Vec<u8>) -> Result<Vec<u8>, Error> {
    let length = parse_remote_stat(&reply)?.len();
    reply.copy_within(2.., 0);
    reply.truncate(length);
    Ok(reply)
}

fn stat_fields(body: &[u8]) -> Result<[&[u8]; 4], Error> {
    let mut fields = Decoder::new(body.get(39..).ok_or(Error::Eio)?);
    let strings = [fields.string()?, fields.string()?, fields.string()?, fields.string()?];
    if !fields.done() {
        return Err(Error::Eio);
    }
    Ok(strings)
}

#[cfg(plan9_aout)]
pub(crate) const OLD_STAT_SIZE: usize = 116;

#[cfg(plan9_aout)]
pub(crate) fn pack_old_stat(record: &[u8]) -> Result<[u8; OLD_STAT_SIZE], Error> {
    let body = record.get(2..).ok_or(Error::Eio)?;
    let names = stat_fields(body)?;
    let mut fields = Decoder::new(body);
    let kind = fields.u16()?;
    let dev = fields.u32()? as u16;
    let qid = fields.qid()?;
    let mut output = [0; OLD_STAT_SIZE];
    for (field, name) in output[..84].chunks_exact_mut(28).zip(names) {
        let count = field.len().min(name.len());
        field[..count].copy_from_slice(&name[..count]);
    }
    let directory = u32::from(qid.type_ & qidtype::DIR != 0) << 31;
    let path = (qid.path as u32 & 0x7fff_ffff) | directory;
    output[84..88].copy_from_slice(&path.to_le_bytes());
    output[88..92].copy_from_slice(&qid.vers.to_le_bytes());
    output[92..112].copy_from_slice(fields.take(20)?);
    output[112..114].copy_from_slice(&kind.to_le_bytes());
    output[114..116].copy_from_slice(&dev.to_le_bytes());
    Ok(output)
}

pub(crate) fn read_names(chan: &mut Chan, output: &mut [u8], offset: u64) -> Result<usize, Error> {
    if dev::devs().find_by_char('M') == Some(chan.dev) {
        return fid(chan)?.read_dir(output, offset, chan.dev, true);
    }
    dev::dev_read(chan, output, offset)
}

pub(crate) fn encode_stat(entry: &DirEntry, device_type: char) -> Result<Vec<u8>, Error> {
    let mut record = vec![0; 2];
    record.extend_from_slice(&(device_type as u16).to_le_bytes());
    record.extend_from_slice(&(entry.dev as u32).to_le_bytes());
    record.push(entry.qid.type_);
    record.extend_from_slice(&entry.qid.vers.to_le_bytes());
    record.extend_from_slice(&entry.qid.path.to_le_bytes());
    let directory = entry.qid.type_ & qidtype::DIR != 0;
    let mode = if directory { entry.mode & !0o170000 | 0x8000_0000 } else { entry.mode };
    record.extend_from_slice(&mode.to_le_bytes());
    record.extend_from_slice(&entry.atime.to_le_bytes());
    record.extend_from_slice(&entry.mtime.to_le_bytes());
    record.extend_from_slice(&entry.length.to_le_bytes());
    string(&mut record, &entry.name)?;
    let owner = crate::upasswd::user_by_uid(entry.uid)
        .map_or_else(|| alloc::format!("{}", entry.uid), |user| user.name);
    let group = crate::upasswd::group_by_gid(entry.gid)
        .map_or_else(|| alloc::format!("{}", entry.gid), |group| group.name);
    string(&mut record, owner.as_bytes())?;
    string(&mut record, group.as_bytes())?;
    string(&mut record, b"")?;
    set_stat_size(&mut record)?;
    Ok(record)
}

pub(crate) fn stat_record(chan: &mut Chan, use_path_name: bool) -> Result<Vec<u8>, Error> {
    let record = if dev::devs().find_by_char('M') == Some(chan.dev) {
        mount_stat_record(remote_stat(chan)?, chan.dev)?
    } else {
        let entry = dev::dev_stat(chan)?;
        let device_type = dev::devs().get(chan.dev).ok_or(Error::Enoent)?.dev_char();
        encode_stat(&entry, device_type)?
    };
    let name = chan.namespace_path.as_deref().and_then(crate::vfs::file_name).filter(|_| use_path_name);
    rename_stat(record, name)
}

fn rename_stat(record: Vec<u8>, name: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    if let Some(name) = name {
        let name_length = stat_fields(&record[2..])?[0].len();
        let mut replacement = Vec::new();
        replacement.try_reserve_exact(record.len() - name_length + name.len())
            .map_err(|_| Error::Enomem)?;
        replacement.extend_from_slice(&record[..41]);
        string(&mut replacement, name)?;
        replacement.extend_from_slice(&record[43 + name_length..]);
        set_stat_size(&mut replacement)?;
        return Ok(replacement);
    }
    Ok(record)
}

#[cfg(test)]
#[test_case]
fn mount_stat_reports_heap_failure_and_allows_retry() {
    let mut record = [0; 50];
    record[..2].copy_from_slice(&48u16.to_le_bytes());
    record[41..43].copy_from_slice(&1u16.to_le_bytes());
    record[43] = b'x';

    let decode = || decode_wstat(&record, 0);
    let result = crate::heap::fail_allocation_on(1, decode);
    assert!(matches!(result, Err(Error::Enomem)));
    assert_eq!(decode().unwrap().name, b"x");

    let owned = record.to_vec();
    let result = crate::heap::fail_allocation_on(1, || rename_stat(owned, Some(b"alias")));
    assert!(matches!(result, Err(Error::Enomem)));
    let renamed = rename_stat(record.to_vec(), Some(b"alias")).unwrap();
    assert_eq!(decode_wstat(&renamed, 0).unwrap().name, b"alias");
}

fn mount_stat_record(mut record: Vec<u8>, device: usize) -> Result<Vec<u8>, Error> {
    stat_fields(&record[2..])?;
    record[2..4].copy_from_slice(&(b'M' as u16).to_le_bytes());
    record[4..8].copy_from_slice(&(device as u32).to_le_bytes());
    Ok(record)
}

fn set_stat_size(record: &mut [u8]) -> Result<(), Error> {
    let size = u16::try_from(record.len() - 2).map_err(|_| Error::Einval)?;
    record[..2].copy_from_slice(&size.to_le_bytes());
    Ok(())
}

fn decode_wstat(stat: &[u8], device: usize) -> Result<DirEntry, Error> {
    let mut decoder = Decoder::new(stat);
    let size = decoder.u16()? as usize;
    let mut fields = Decoder::new(decoder.take(size)?);
    if !decoder.done() {
        return Err(Error::Einval);
    }
    decode_stat(&mut fields, device)
}

pub(crate) fn validate_wstat_record(stat: &[u8]) -> Result<(), Error> {
    let mut record = Decoder::new(stat);
    let length = record.u16()?;
    stat_fields(record.take(usize::from(length))?)?;
    if !record.done() {
        return Err(Error::Einval);
    }
    Ok(())
}

pub(crate) fn check_mount_wstat(chan: &Chan, stat: &[u8]) -> crate::syscall::Result<()> {
    if chan.flag & dev::MOUNT_POINT != 0 && !decode_wstat(stat, chan.dev)?.name.is_empty() {
        return Err(crate::syscall::Error::Eismtpt);
    }
    Ok(())
}

fn permission_stat(record: &[u8], device: usize) -> Result<DirEntry, Error> {
    let mut entry = decode_wstat(record, device)?;
    let [_, owner, group, _] = stat_fields(&record[2..])?;
    if entry.uid == u32::MAX {
        let owner = core::str::from_utf8(owner).map_err(|_| Error::Eio)?;
        if let Some(user) = crate::upasswd::user_by_name(owner) {
            entry.uid = user.uid;
        }
    }
    if entry.gid == u32::MAX {
        let group = core::str::from_utf8(group).map_err(|_| Error::Eio)?;
        if let Some(group) = crate::upasswd::group_by_name(group) {
            entry.gid = group.gid;
        }
    }
    Ok(entry)
}

fn stat_changes(original: &DirEntry, entry: &DirEntry) -> Result<Vec<u8>, Error> {
    let mut stat = vec![0xff; 41];
    if entry.mode != original.mode {
        stat[21..25].copy_from_slice(&entry.mode.to_le_bytes());
    }
    if entry.atime != original.atime {
        stat[25..29].copy_from_slice(&entry.atime.to_le_bytes());
    }
    if entry.mtime != original.mtime {
        stat[29..33].copy_from_slice(&entry.mtime.to_le_bytes());
    }
    if entry.length != original.length {
        stat[33..41].copy_from_slice(&entry.length.to_le_bytes());
    }
    string(&mut stat, if entry.name == original.name { &[] } else { &entry.name })?;
    let owner = if entry.uid == original.uid { None } else { crate::upasswd::user_by_uid(entry.uid) };
    let group = if entry.gid == original.gid { None } else { crate::upasswd::group_by_gid(entry.gid) };
    if (entry.uid != original.uid && owner.is_none()) || (entry.gid != original.gid && group.is_none()) {
        return Err(Error::Einval);
    }
    string(&mut stat, owner.as_ref().map_or(&[], |user| user.name.as_bytes()))?;
    string(&mut stat, group.as_ref().map_or(&[], |group| group.name.as_bytes()))?;
    string(&mut stat, &[])?;
    set_stat_size(&mut stat)?;
    Ok(stat)
}

pub(crate) fn wstat(chan: &mut Chan, stat: &[u8]) -> Result<(), Error> {
    let changes = decode_wstat(stat, chan.dev)?;
    if dev::devs().find_by_char('|') == Some(chan.dev) {
        return dev::dev_wstat(chan, &changes);
    }
    if chan.dev != dev::devs().find_by_char('M').ok_or(Error::Enoent)? {
        let mut entry = dev::dev_stat(chan)?;
        if changes.mode != u32::MAX { entry.mode = changes.mode; }
        if changes.atime != u32::MAX { entry.atime = changes.atime; }
        if changes.mtime != u32::MAX { entry.mtime = changes.mtime; }
        if changes.length != u64::MAX { entry.length = changes.length; }
        if !changes.name.is_empty() { entry.name = changes.name; }
        let mut names = Decoder::new(&stat[41..]);
        names.string()?;
        let owner = core::str::from_utf8(names.string()?).map_err(|_| Error::Einval)?;
        let group = core::str::from_utf8(names.string()?).map_err(|_| Error::Einval)?;
        if !owner.is_empty() {
            entry.uid = owner.parse().ok().or_else(|| crate::upasswd::user_by_name(owner).map(|user| user.uid))
                .ok_or(Error::Einval)?;
        }
        if !group.is_empty() {
            entry.gid = group.parse().ok().or_else(|| crate::upasswd::group_by_name(group).map(|group| group.gid))
                .ok_or(Error::Einval)?;
        }
        return dev::dev_wstat(chan, &entry);
    }
    let mut args = Vec::new();
    counted_bytes(&mut args, stat)?;
    if !fid(chan)?.call(TWSTAT, &args)?.is_empty() {
        return Err(Error::Eio);
    }
    Ok(())
}

pub(crate) fn transport_id(chan: &Chan) -> Option<usize> {
    fid(chan).ok().map(|fid| fid.session.open_id)
}

pub(crate) fn mount_instance(chan: &Chan) -> Option<usize> {
    fid(chan).ok().map(|fid| Arc::as_ptr(&fid.session) as usize)
}

pub(crate) fn mux_stream(file: &Transport) -> Option<StreamType> {
    if let Some(id) = file.dev_chan().as_ref().and_then(crate::netfs::tcp_data_channel) {
        Some(StreamType::Tcp(id))
    } else if file.io_device_chan().as_ref().is_some_and(crate::devpipe::is_open_end) {
        Some(StreamType::Pipe)
    } else {
        None
    }
}

fn connection_state(file: &Transport) -> Result<(usize, Arc<MountState>), Error> {
    let index = dev::devs().find_by_char('M').ok_or(Error::Enoent)?;
    if file.access_mode() != 2 || file.dev() == index {
        return Err(Error::Eperm);
    }
    let open_id = file.open_id().ok_or(Error::Ebadfd)?;
    let state = file.mount_state()?;
    Ok((open_id, state))
}

fn session_for(mut file: Box<Transport>) -> Result<Arc<Session>, Error> {
    let (open_id, state) = connection_state(file.as_ref())?;
    let mut session = Arc::try_new_uninit().map_err(|_| Error::Enomem)?;
    let msize = state.connection.lock().negotiate(file.as_mut(), VersionOffer::DEFAULT)?;
    state.multiplexed.store(true, Ordering::Release);
    let cache_scope = state.next_cache_scope.fetch_add(1, Ordering::Relaxed);
    Arc::get_mut(&mut session).unwrap().write(Session {
        file: Spinlock::new(file), state, msize, open_id, stream: StreamType::Serial, cache_scope,
    });
    // The unpublished Arc is unique and has been initialized.
    Ok(unsafe { session.assume_init() })
}

#[cfg(plan9_aout)]
pub(crate) struct PendingVersion {
    file: Option<Box<Transport>>,
    stream: StreamType,
    state: Arc<MountState>,
    msize: u32,
    version: Vec<u8>,
    address: u64,
}

#[cfg(plan9_aout)]
impl PendingVersion {
    pub(crate) fn start(file: Box<Transport>, msize: i32, mut version: Vec<u8>, address: u64, size: usize) -> crate::syscall::Result<PendingIo> {
        if (!version.is_empty() && !version.starts_with(VERSION9P)) || msize < 0 {
            return Err(Error::Einval.into());
        }
        if size != 0 && size < VERSION9P.len() {
            return Err(crate::syscall::Error::Eshort);
        }
        if version.is_empty() {
            version.try_reserve_exact(VERSION9P.len()).map_err(|_| Error::Enomem)?;
            version.extend_from_slice(VERSION9P);
        }
        let pending = Box::try_new_uninit().map_err(|_| Error::Enomem)?;
        let (_, state) = connection_state(file.as_ref())?;
        let stream = mux_stream(file.as_ref()).unwrap_or(StreamType::Serial);
        let msize = if msize == 0 { MSIZE } else { (msize as u32).min(MSIZE) };
        Ok(PendingIo::Version(Box::write(pending, Self {
            file: Some(file), stream, state, msize, version, address,
        })))
    }

    fn progress(&mut self, proc: &crate::proc::Proc) -> crate::syscall::Result<Option<usize>> {
        if proc.has_pending_signals() {
            return Err(crate::syscall::Error::Eintr);
        }
        let file = self.file.as_deref_mut().ok_or(Error::Ebadfd)?;
        let offer = VersionOffer { msize: self.msize, version: &self.version };
        let stream = match self.stream {
            StreamType::Tcp(id) => mux::Stream::Tcp(id),
            StreamType::Pipe => mux::Stream::Pipe(file),
            StreamType::Serial => {
                self.state.connection.lock().negotiate(file, offer)?;
                self.state.multiplexed.store(true, Ordering::Release);
                return self.finish(proc);
            }
        };
        if self.state.negotiate_mux(stream, offer, proc.uid)?.is_none() {
            return Ok(None);
        }
        self.finish(proc)
    }

    fn finish(&self, proc: &crate::proc::Proc) -> crate::syscall::Result<Option<usize>> {
        if self.address != 0 {
            crate::syscall::put_user_bytes(proc, self.address, VERSION9P)?;
        }
        Ok(Some(VERSION9P.len()))
    }
}

#[cfg(plan9_aout)]
impl Drop for PendingVersion {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            self.state.watch_version(self.stream, file);
        }
    }
}

const QTAUTH: u8 = 0x08;

pub(crate) fn auth_fd(file: Box<dyn crate::proc::Chan>, user: &[u8], aname: &[u8]) -> Result<Chan, Error> {
    let session = session_for(file)?;
    let fid = Fid::reserve(&session)?;
    let request = connect_request(fid.number, None, user, aname)?;
    let reply = session.call(TAUTH, &request)?;
    connected_channel(fid, TAUTH, &reply)
}

pub(crate) fn attach_fd(file: Box<dyn crate::proc::Chan>, auth: Option<&Chan>, user: &[u8], aname: &[u8]) -> Result<Chan, Error> {
    let afid = attach_auth_number(file.as_ref(), auth)?;
    let session = session_for(file)?;
    let fid = Fid::reserve(&session)?;
    let request = connect_request(fid.number, Some(afid), user, aname)?;
    let reply = session.call(TATTACH, &request)?;
    connected_channel(fid, TATTACH, &reply)
}

fn attach_auth_number(file: &Transport, auth: Option<&Chan>) -> Result<u32, Error> {
    let Some(chan) = auth else { return Ok(NOFID) };
    let index = dev::devs().find_by_char('M').ok_or(Error::Enoent)?;
    if chan.dev != index || chan.qid.type_ & QTAUTH == 0 {
        return Err(Error::Ebadfd);
    }
    let auth = fid(chan)?;
    if file.open_id() != Some(auth.session.open_id) || !auth.valid.load(Ordering::Acquire) {
        return Err(Error::Ebadfd);
    }
    Ok(auth.number)
}

fn connect_request(number: u32, auth: Option<u32>, user: &[u8], aname: &[u8]) -> Result<Vec<u8>, Error> {
    let mut request = Vec::new();
    request.try_reserve_exact(if auth.is_some() { 8 } else { 4 }).map_err(|_| Error::Enomem)?;
    request.extend_from_slice(&number.to_le_bytes());
    if let Some(afid) = auth {
        request.extend_from_slice(&afid.to_le_bytes());
    }
    string(&mut request, user)?;
    string(&mut request, aname)?;
    Ok(request)
}

fn connected_channel(fid: Arc<Fid>, kind: u8, reply: &[u8]) -> Result<Chan, Error> {
    fid.valid.store(true, Ordering::Release);
    let mut reply = Decoder::new(reply);
    let mut qid = reply.qid()?;
    if !reply.done() {
        return Err(Error::Eio);
    }
    let mode = if kind == TAUTH {
        if qid.type_ != QTAUTH && qid != Qid::empty() {
            return Err(Error::Eio);
        }
        qid.type_ = QTAUTH;
        2
    } else {
        0
    };
    let index = dev::devs().find_by_char('M').ok_or(Error::Enoent)?;
    let mut chan = Chan::new(index, qid, mode);
    chan.aux = Some(fid);
    Ok(chan)
}

pub(crate) enum ConnectOperation {
    Auth(crate::proc::PreparedDeviceFd),
    Mount { target: Chan, flags: u32, auth: Option<Chan> },
}

pub(crate) struct PendingConnect {
    file: Option<Box<Transport>>,
    stream: StreamType,
    state: Arc<MountState>,
    open_id: usize,
    fid: Option<Arc<Fid>>,
    operation: Option<ConnectOperation>,
    request: Vec<u8>,
    kind: u8,
    rpc: PendingRpc,
}

impl PendingConnect {
    pub(crate) fn start(file: Box<Transport>, stream: StreamType, operation: ConnectOperation, user: &[u8], spec: &[u8]) -> Result<PendingIo, Error> {
        let (open_id, state) = connection_state(file.as_ref())?;
        let (kind, auth) = match &operation {
            ConnectOperation::Auth(_) => (TAUTH, None),
            ConnectOperation::Mount { auth, .. } => (TATTACH, Some(attach_auth_number(file.as_ref(), auth.as_ref())?)),
        };
        let request = connect_request(0, auth, user, spec)?;
        let pending = Box::try_new(Self {
            file: Some(file), stream, state, open_id, fid: None, operation: Some(operation),
            request, kind, rpc: PendingRpc::default(),
        }).map_err(|_| Error::Enomem)?;
        Ok(PendingIo::Connect(pending))
    }

    fn negotiate(&mut self, uid: u32) -> Result<Option<u32>, Error> {
        let stream = match self.stream {
            StreamType::Tcp(id) => mux::Stream::Tcp(id),
            StreamType::Pipe => mux::Stream::Pipe(self.file.as_mut().ok_or(Error::Ebadfd)?.as_mut()),
            StreamType::Serial => return Err(Error::Enotsup),
        };
        self.state.negotiate_mux(stream, VersionOffer::DEFAULT, uid)
    }

    fn progress(&mut self, proc: &crate::proc::Proc) -> crate::syscall::Result<Option<usize>> {
        let interrupted = proc.has_pending_signals();
        if self.fid.is_none() {
            if interrupted {
                return Err(crate::syscall::Error::Eintr);
            }
            let Some(msize) = self.negotiate(proc.uid)? else { return Ok(None) };
            let session = Arc::try_new(Session {
                file: Spinlock::new(self.file.take().ok_or(Error::Ebadfd)?), state: self.state.clone(),
                msize, open_id: self.open_id, stream: self.stream,
                cache_scope: self.state.next_cache_scope.fetch_add(1, Ordering::Relaxed),
            }).map_err(|_| Error::Enomem)?;
            let fid = Fid::reserve(&session)?;
            self.request[..4].copy_from_slice(&fid.number.to_le_bytes());
            self.rpc.submit(&session, self.kind, &self.request)?;
            self.fid = Some(fid);
        }
        let fid = self.fid.as_ref().ok_or(Error::Ebadfd)?;
        let session = &fid.session;
        let Some(reply) = self.rpc.poll(session, interrupted) else { return Ok(None) };
        if matches!(reply, Err(Error::Eintr)) {
            if session.state.mux.lock().submit_background(TCLUNK, &fid.number.to_le_bytes(), session.msize) {
                session.schedule_background();
            }
        }
        let channel = connected_channel(self.fid.take().ok_or(Error::Ebadfd)?, self.kind, &reply?)?;
        let value = match self.operation.take().ok_or(Error::Ebadfd)? {
            ConnectOperation::Auth(descriptor) => descriptor.install(crate::vfs::DevChanAdapter::new(channel), false) as usize,
            ConnectOperation::Mount { target, flags, auth: _auth } => {
                crate::vfs::replace_mount(channel, target, flags)?;
                0
            }
        };
        Ok(Some(value))
    }
}

impl Drop for PendingConnect {
    fn drop(&mut self) {
        if let Some((tag, fid)) = self.rpc.tag.take().zip(self.fid.as_ref()) {
            let session = &fid.session;
            session.state.mux.lock().abandon_and_clunk(tag, fid.number, session.msize);
            session.schedule_background();
        } else if let Some(file) = self.file.take() {
            self.state.watch_version(self.stream, file);
        }
    }
}

pub struct MntDev;

impl MntDev {
    pub fn new() -> Self { Self }

    fn open_fid(chan: &mut Chan, mut fid: Arc<Fid>, kind: u8, args: &[u8], mode: u8) -> Result<(), Error> {
        let reply = fid.call(kind, args)?;
        let (qid, iounit) = decode_open(&reply)?;
        let state = Arc::get_mut(&mut fid).ok_or(Error::Eio)?;
        state.iounit = iounit;
        state.remove_on_close = mode & crate::vfs::ORCLOSE as u8 != 0;
        chan.qid = qid;
        chan.mode = mode;
        chan.aux = Some(fid);
        Ok(())
    }
}

impl Dev for MntDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> { Err(Error::Eperm) }

    fn walk(&mut self, chan: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        let (fid, qid) = fid(chan)?.walk(Some(name))?;
        chan.qid = qid.ok_or(Error::Enoent)?;
        chan.aux = Some(fid);
        Ok(qid)
    }

    fn open(&mut self, chan: &mut Chan, mode: u8) -> Result<(), Error> {
        let (fid, _) = fid(chan)?.walk(None)?;
        Self::open_fid(chan, fid, TOPEN, &[mode], mode)
    }

    fn create(&mut self, chan: &mut Chan, name: &str, mode: u8, perm: u32) -> Result<(), Error> {
        let (fid, _) = fid(chan)?.walk(None)?;
        let mut args = Vec::new();
        args.try_reserve_exact(7 + name.len()).map_err(|_| Error::Enomem)?;
        string(&mut args, name.as_bytes())?;
        args.extend_from_slice(&perm.to_le_bytes());
        args.push(mode);
        Self::open_fid(chan, fid, TCREATE, &args, mode)?;
        chan.flag |= dev::CREATED_OPEN;
        Ok(())
    }

    fn read(&mut self, chan: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
        let fid = fid(chan)?;
        if chan.qid.type_ & qidtype::DIR != 0 {
            return fid.read_dir(buf, offset, chan.dev, false);
        }
        fid.transfer(offset, buf.len(), |position, range| {
            let data = fid.read_cached(fid.cache_key(chan), position, range.len())?;
            buf[range.start..range.start + data.len()].copy_from_slice(&data);
            Ok(data.len())
        })
    }

    fn write(&mut self, chan: &mut Chan, buf: &[u8], offset: u64) -> Result<usize, Error> {
        let fid = fid(chan)?;
        fid.transfer(offset, buf.len(), |position, range| fid.write_at(position, &buf[range]))
    }

    fn stat(&mut self, chan: &mut Chan) -> Result<DirEntry, Error> {
        let record = remote_stat(chan)?;
        decode_stat(&mut Decoder::new(&record[2..]), chan.dev)
    }

    fn wstat(&mut self, chan: &mut Chan, entry: &DirEntry) -> Result<(), Error> {
        let original = self.stat(chan)?;
        wstat(chan, &stat_changes(&original, entry)?)
    }

    fn truncate(&mut self, chan: &mut Chan) -> Result<(), Error> {
        let mut stat = [0xff; 49];
        stat[..2].copy_from_slice(&47u16.to_le_bytes());
        stat[33..41].copy_from_slice(&0u64.to_le_bytes());
        stat[41..].fill(0);
        wstat(chan, &stat)
    }

    fn remove(&mut self, chan: &mut Chan) -> Result<(), Error> {
        let (fid, _) = fid(chan)?.walk(None)?;
        let result = fid.call(TREMOVE, &[]);
        fid.valid.store(false, Ordering::Release);
        result.map(|_| ())
    }

    fn dev_char(&self) -> char { 'M' }
    fn name(&self) -> &'static str { "mnt" }
}
