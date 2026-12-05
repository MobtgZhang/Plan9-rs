//! Full-duplex Plan 9 pipe device (`#|`).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::dev::{self, Chan, Dev, DirEntry, Error, Qid, qidtype};
use crate::plan9_common::sync::Spinlock;
use crate::proc::{self, Chan as File, Proc};
use crate::syscall::{self, Error as SysError};
use crate::vfs::DevChanAdapter;

const MAX_ATOMIC: usize = 64 * 1024;
const PIPE_QUEUE_LIMIT: usize = 256 * 1024;
const NAMES: [&str; 2] = ["data", "data1"];
static NEXT_PIPE: AtomicU64 = AtomicU64::new(1);

struct Pipe {
    id: u64,
    state: Spinlock<PipeState>,
}

struct PipeState {
    incoming: [VecDeque<u8>; 2],
    enqueued: [u64; 2],
    consumed: [u64; 2],
    limit: usize,
    opens: [usize; 2],
    write_closed: [bool; 2],
    hung_up: bool,
}

impl Pipe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_PIPE.fetch_add(1, Ordering::Relaxed),
            state: Spinlock::new(PipeState {
                incoming: [VecDeque::new(), VecDeque::new()],
                enqueued: [0; 2],
                consumed: [0; 2],
                limit: PIPE_QUEUE_LIMIT,
                opens: [0; 2],
                write_closed: [false; 2],
                hung_up: false,
            }),
        })
    }

    fn qid(&self, endpoint: Option<usize>) -> Qid {
        match endpoint {
            Some(index) => Qid::new((self.id << 2) | (index as u64 + 1), 0, qidtype::FILE),
            None => Qid::new(self.id << 2, 0, qidtype::DIR),
        }
    }

    fn open(self: &Arc<Self>, index: usize) -> Arc<OpenEnd> {
        self.state.lock().opens[index] += 1;
        Arc::new(OpenEnd { pipe: self.clone(), index })
    }
}

struct OpenEnd {
    pipe: Arc<Pipe>,
    index: usize,
}

impl OpenEnd {
    fn read(&self, output: &mut [u8]) -> Result<usize, Error> {
        let mut state = self.pipe.state.lock();
        let eof = state.hung_up || state.write_closed[1 - self.index];
        let incoming = &mut state.incoming[self.index];
        let count = output.len().min(incoming.len());
        if count == 0 && !output.is_empty() && !eof {
            return Err(Error::Eagain);
        }
        let (first, wrapped) = incoming.as_slices();
        let prefix = first.len().min(count);
        output[..prefix].copy_from_slice(&first[..prefix]);
        output[prefix..count].copy_from_slice(&wrapped[..count - prefix]);
        incoming.drain(..count);
        state.consumed[self.index] += count as u64;
        Ok(count)
    }

    fn enqueue(&self, input: &[u8], block: bool) -> Result<u64, Error> {
        let mut state = self.pipe.state.lock();
        if state.hung_up || state.write_closed[self.index] {
            return Err(Error::Eio);
        }
        let peer = 1 - self.index;
        let queued = state.incoming[peer].len();
        if (block && queued > 2 * state.limit) || (!block && queued + input.len() > state.limit) {
            return Err(Error::Eagain);
        }
        state.incoming[peer].extend(input);
        state.enqueued[peer] += input.len() as u64;
        Ok(state.enqueued[peer])
    }

    fn passed_limit(&self, position: u64) -> bool {
        let state = self.pipe.state.lock();
        state.hung_up || position.saturating_sub(state.consumed[1 - self.index]) <= state.limit as u64
    }
}

impl Drop for OpenEnd {
    fn drop(&mut self) {
        let mut state = self.pipe.state.lock();
        state.opens[self.index] -= 1;
        if state.opens[self.index] == 0 {
            state.incoming[self.index].clear();
            state.consumed[self.index] = state.enqueued[self.index];
            state.hung_up = state.opens != [0, 0];
            if !state.hung_up {
                state.limit = PIPE_QUEUE_LIMIT;
                state.write_closed = [false; 2];
            }
        }
    }
}

pub struct PipeDev;

impl PipeDev {
    pub fn new() -> Self {
        Self
    }

    fn opened(chan: &Chan) -> Option<&OpenEnd> {
        chan.aux.as_ref()?.downcast_ref::<OpenEnd>()
    }

    fn pipe(chan: &Chan) -> Option<&Arc<Pipe>> {
        let aux = chan.aux.as_ref()?;
        Self::opened(chan).map(|end| &end.pipe).or_else(|| aux.downcast_ref::<Arc<Pipe>>())
    }

    fn index(chan: &Chan) -> Option<usize> {
        let index = (chan.qid.path & 3).checked_sub(1)? as usize;
        (index < NAMES.len()).then_some(index)
    }
}

impl Dev for PipeDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> {
        let pipe = Pipe::new();
        let mut chan = Chan::new(dev::devtype::PIPE, pipe.qid(None), 0);
        chan.aux = Some(Arc::new(pipe));
        Ok(chan)
    }

    fn walk(&mut self, chan: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        if chan.qid.type_ != qidtype::DIR {
            return Err(Error::Enotdir);
        }
        if !matches!(name, "." | "..") {
            let index = NAMES.iter().position(|entry| *entry == name).ok_or(Error::Enoent)?;
            chan.qid = Self::pipe(chan).ok_or(Error::Ebadfd)?.qid(Some(index));
        }
        Ok(Some(chan.qid))
    }

    fn open(&mut self, chan: &mut Chan, mode: u8) -> Result<(), Error> {
        if let Some(index) = Self::index(chan) {
            if mode & 3 == 3 {
                return Err(Error::Eperm);
            }
            if Self::opened(chan).is_none() {
                chan.aux = Some(Self::pipe(chan).ok_or(Error::Ebadfd)?.open(index));
            }
        } else if mode != 0 {
            return Err(Error::Eperm);
        }
        chan.mode = mode;
        chan.offset = 0;
        Ok(())
    }

    fn close(&mut self, chan: &mut Chan) {
        chan.aux = None;
    }

    fn read(&mut self, chan: &mut Chan, buf: &mut [u8], offset: u64) -> Result<usize, Error> {
        if chan.qid.type_ == qidtype::DIR {
            return Ok(dev::read_bytes(b"data\ndata1\n", buf, offset));
        }
        if chan.mode & 3 == 1 {
            return Err(Error::Eperm);
        }
        Self::opened(chan).ok_or(Error::Ebadfd)?.read(buf)
    }

    fn write(&mut self, chan: &mut Chan, buf: &[u8], _offset: u64) -> Result<usize, Error> {
        if !matches!(chan.mode & 3, 1 | 2) {
            return Err(Error::Eperm);
        }
        let count = buf.len().min(MAX_ATOMIC);
        if count != 0 {
            Self::opened(chan).ok_or(Error::Ebadfd)?.enqueue(&buf[..count], false)?;
        }
        Ok(count)
    }

    fn stat(&mut self, chan: &mut Chan) -> Result<DirEntry, Error> {
        let pipe = Self::pipe(chan).ok_or(Error::Ebadfd)?;
        let (name, mode, length) = match Self::index(chan) {
            Some(index) => (NAMES[index], 0o666, pipe.state.lock().incoming[index].len() as u64),
            None => (".", 0x8000_0000 | 0o500, 0),
        };
        Ok(DirEntry {
            dev: chan.dev, qid: chan.qid, mode, atime: 0, mtime: 0,
            length, name: name.as_bytes().to_vec(), uid: 0, gid: 0,
        })
    }

    fn wstat(&mut self, chan: &mut Chan, changes: &DirEntry) -> Result<(), Error> {
        Self::index(chan).ok_or(Error::Eperm)?;
        if changes.length > PIPE_QUEUE_LIMIT as u64 {
            return Err(Error::Einval);
        }
        Self::pipe(chan).ok_or(Error::Ebadfd)?.state.lock().limit = changes.length as usize;
        Ok(())
    }

    fn dev_char(&self) -> char { '|' }
    fn name(&self) -> &'static str { "pipe" }
}

pub(crate) fn is_open_end(chan: &Chan) -> bool {
    PipeDev::opened(chan).is_some()
}

pub(crate) struct PendingIo {
    channel: Box<dyn File>,
    end: Arc<OpenEnd>,
    address: u64,
    size: usize,
    done: usize,
    write: bool,
    position: Option<u64>,
    buffer: alloc::vec::Vec<u8>,
}

impl PendingIo {
    pub(crate) fn start(channel: Box<dyn File>, address: u64, size: usize, write: bool) -> core::result::Result<Self, Box<dyn File>> {
        let Some(end) = channel.io_device_chan().and_then(|chan| chan.aux)
            .and_then(|aux| aux.downcast::<OpenEnd>().ok()) else {
            return Err(channel);
        };
        Ok(Self { channel, end, address, size, done: 0, write, position: None, buffer: alloc::vec![0; size.min(MAX_ATOMIC)] })
    }

    pub(crate) fn poll(&mut self, proc: &mut Proc) -> Option<syscall::Result<usize>> {
        self.progress(proc).transpose()
    }

    fn progress(&mut self, proc: &mut Proc) -> syscall::Result<Option<usize>> {
        if proc.has_pending_signals() {
            return Err(SysError::Eintr);
        }
        if !self.write {
            return match self.channel.read(&mut self.buffer) {
                Ok(count) => {
                    syscall::put_user_bytes(proc, self.address, &self.buffer[..count])?;
                    Ok(Some(count))
                }
                Err(proc::Error::Eagain) => Ok(None),
                Err(_) => Err(SysError::Eio),
            };
        }
        let writable = matches!(self.channel.access_mode(), 1 | 2);
        if !writable {
            return Err(SysError::Eio);
        }

        loop {
            if let Some(position) = self.position {
                if !self.end.passed_limit(position) {
                    return Ok(None);
                }
                self.position = None;
            }
            if self.done == self.size {
                return Ok(Some(self.done));
            }
            let count = (self.size - self.done).min(self.buffer.len());
            let chunk = &mut self.buffer[..count];
            syscall::get_user_bytes(proc, self.address + self.done as u64, chunk)?;
            match self.end.enqueue(chunk, true) {
                Ok(position) => {
                    self.done += count;
                    self.position = Some(position);
                }
                Err(Error::Eagain) => return Ok(None),
                Err(Error::Eio) => {
                    if !self.channel.io_device_chan().is_some_and(|chan| chan.flag & crate::chan::chanflag::CMSG != 0) {
                        let _ = proc.postnote(0, b"sys: write on closed pipe");
                    }
                    return Err(SysError::Eio);
                }
                Err(_) => return Err(SysError::Eio),
            }
        }
    }
}

pub(crate) fn shutdown_write(channel: &dyn File) -> syscall::Result<usize> {
    if !matches!(channel.access_mode(), 1 | 2) {
        return Err(SysError::Ebadfd);
    }
    let chan = channel.io_device_chan().ok_or(SysError::Einval)?;
    let end = PipeDev::opened(&chan).ok_or(SysError::Einval)?;
    end.pipe.state.lock().write_closed[end.index] = true;
    Ok(0)
}

pub(crate) fn open_pair() -> crate::proc::Result<[Box<dyn crate::proc::Chan>; 2]> {
    let device = dev::devs().find_by_char('|').ok_or(crate::proc::Error::Eio)?;
    let pipe = Pipe::new();
    Ok([0, 1].map(|index| {
        let mut chan = Chan::new(device, pipe.qid(Some(index)), 2);
        chan.aux = Some(pipe.open(index));
        chan.namespace_path = Some(if index == 0 { b"#|/data".to_vec() } else { b"#|/data1".to_vec() });
        Box::new(DevChanAdapter::new(chan)) as Box<dyn crate::proc::Chan>
    }))
}
