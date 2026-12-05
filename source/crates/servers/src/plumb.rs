use crate::net::protocol::{stat_record, P9Codec, P9Msg, Qid, Stat};
use plan9_libplumb::plumber::{PlumbFs, Plumber};
use plan9_libplumb::{PlumbError, RecvBuffer, MAX_MESSAGE_SIZE};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{string::{String, ToString}, vec::Vec};

const ROOT: u64 = 1;
const RULES: u64 = 0;
const SEND: u64 = 2;
const MAX_MSIZE: usize = 8192;
const MIN_MSIZE: usize = 256;
const IO_HEADER: usize = 24;
const MAX_FIDS: usize = 128;
const MAX_READS: usize = 64;

pub struct PlumbServer {
    state: Mutex<State>,
}

struct State {
    fs: PlumbFs,
    pending: VecDeque<PendingRead>,
    rules_writer: bool,
}

struct PendingRead {
    output: Arc<Output>,
    client: u64,
    tag: u16,
    count: usize,
    msize: usize,
}

struct Output {
    stream: UnixStream,
    queue: SyncSender<P9Msg>,
}

impl Output {
    fn reply(&self, response: P9Msg) {
        if self.queue.try_send(response).is_err() {
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }
}

struct Session {
    output: Arc<Output>,
    fids: BTreeMap<u32, Fid>,
    msize: usize,
    versioned: bool,
}

struct Fid {
    path: u64,
    mode: Option<u8>,
    client: Option<u64>,
    send: RecvBuffer,
    rules: Vec<u8>,
}

impl Fid {
    fn new(path: u64) -> Self {
        Self {
            path,
            mode: None,
            client: None,
            send: RecvBuffer::new(),
            rules: Vec::new(),
        }
    }
}

fn qid(path: u64) -> Qid {
    Qid::new(path, 0, if path == ROOT { 0x80 } else { 0 })
}

fn error(tag: u16, mut ename: String, msize: usize) -> P9Msg {
    let mut end = ename.len().min(msize - 9);
    while !ename.is_char_boundary(end) {
        end -= 1;
    }
    ename.truncate(end);
    P9Msg::RError { tag, ename }
}

impl PlumbServer {
    pub fn new(plumber: Plumber) -> Self {
        Self {
            state: Mutex::new(State {
                fs: PlumbFs::new(plumber),
                pending: VecDeque::new(),
                rules_writer: false,
            }),
        }
    }

    pub fn serve(&self, mut stream: UnixStream) -> io::Result<()> {
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut writer = stream.try_clone()?;
        let (queue, replies) = mpsc::sync_channel(MAX_FIDS + MAX_READS);
        let mut session = Session {
            output: Arc::new(Output {
                stream: stream.try_clone()?,
                queue,
            }),
            fids: BTreeMap::new(),
            msize: MAX_MSIZE,
            versioned: false,
        };
        let send = std::thread::Builder::new().spawn(move || {
            for reply in replies {
                let Ok(wire) = P9Codec.encode(&reply) else {
                    break;
                };
                if writer.write_all(&wire).is_err() {
                    break;
                }
            }
            let _ = writer.shutdown(Shutdown::Both);
        })?;
        let result = self.read_requests(&mut stream, &mut session);
        if let Ok(mut state) = self.state.lock() {
            session.reset(&mut state);
        }
        drop(session);
        let _ = send.join();
        result
    }

    fn read_requests(&self, stream: &mut UnixStream, session: &mut Session) -> io::Result<()> {
        let mut wire = [0; MAX_MSIZE];
        loop {
            if stream.read(&mut wire[..1])? == 0 {
                return Ok(());
            }
            stream.read_exact(&mut wire[1..4])?;
            let size = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
            if !(7..=session.msize).contains(&size) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid 9P frame size",
                ));
            }
            stream.read_exact(&mut wire[4..size])?;
            let tag = u16::from_le_bytes([wire[5], wire[6]]);
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("plumber state lock poisoned"))?;
            if state
                .pending
                .iter()
                .any(|read| read.tag == tag && Arc::ptr_eq(&read.output, &session.output))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate 9P tag",
                ));
            }
            let reply = match P9Codec.decode(&wire[..size]) {
                Ok(message) => session.request(&mut state, message, tag),
                Err(reason) => Err(reason.into()),
            };
            match reply {
                Ok(Some(reply)) => session.output.reply(reply),
                Ok(None) => {}
                Err(reason) => session.output.reply(error(tag, reason, session.msize)),
            }
        }
    }
}

impl State {
    fn stat(&self, path: u64) -> Result<Stat, String> {
        let (name, mode) = if path == ROOT {
            (".", 0x80000000 | 0o555)
        } else {
            let entry = self
                .fs
                .entries
                .iter()
                .find(|entry| entry.qid == path)
                .ok_or("unknown file")?;
            (entry.name.as_str(), entry.mode)
        };
        Ok(Stat {
            qid: qid(path),
            mode,
            ..Stat::new(name, 0)
        })
    }

    fn read_dir(&self, mut offset: u64, count: usize) -> Result<Vec<u8>, String> {
        let mut data = Vec::new();
        for entry in &self.fs.entries {
            let record = stat_record(&self.stat(entry.qid)?)?;
            if offset != 0 {
                offset = offset
                    .checked_sub(record.len() as u64)
                    .ok_or("invalid directory offset")?;
            } else if data.len() + record.len() > count {
                break;
            } else {
                data.extend(record);
            }
        }
        if offset != 0 {
            return Err("invalid directory offset".into());
        }
        Ok(data)
    }

    fn drain_reads(&mut self) {
        let plumber = &mut self.fs.plumber;
        let mut buffer = [0; MAX_MSIZE];
        self.pending.retain(|read| {
            let reply = match plumber.read_client(read.client, &mut buffer[..read.count]) {
                Ok(count) => P9Msg::RRead { tag: read.tag, data: buffer[..count].to_vec() },
                Err(PlumbError::WouldBlock) => return true,
                Err(reason) => error(read.tag, reason.to_string(), read.msize),
            };
            read.output.reply(reply);
            false
        });
    }

    fn write_rules(&mut self, pending: &mut Vec<u8>, data: &[u8], finish: bool) -> Result<(), String> {
        pending.extend_from_slice(data);
        if let Err(reason) = self.commit_rule_blocks(pending, finish) {
            pending.clear();
            return Err(reason);
        }
        Ok(())
    }

    fn commit_rule_blocks(&mut self, pending: &mut Vec<u8>, finish: bool) -> Result<(), String> {
        let mut text = self.fs.read(RULES, 0, MAX_MESSAGE_SIZE).map_err(|reason| reason.to_string())?;
        if !text.is_empty() && !pending.is_empty() {
            while !text.ends_with(b"\n\n") {
                text.push(b'\n');
            }
        }
        let mut start = 0;
        let mut offset = 0;
        for line in pending.split_inclusive(|byte| *byte == b'\n') {
            offset += line.len();
            let body = line.trim_ascii_start();
            let separator = line.ends_with(b"\n") && (body.is_empty() || body.starts_with(b"#"));
            if separator || (finish && offset == pending.len()) {
                text.extend_from_slice(&pending[start..offset]);
                self.fs.write(RULES, &text).map_err(|reason| reason.to_string())?;
                start = offset;
            }
        }
        if text.len() + pending.len() - start > MAX_MESSAGE_SIZE {
            return Err("plumber rules exceed size limit".into());
        }
        pending.drain(..start);
        Ok(())
    }

    fn close(&mut self, mut fid: Fid, respond: bool) -> Result<(), String> {
        if let Some(client) = fid.client {
            self.pending.retain(|read| {
                if read.client != client {
                    return true;
                }
                if respond {
                    read.output.reply(error(read.tag, "fid closed".into(), read.msize));
                }
                false
            });
            self.fs.plumber.remove_client(client);
        }
        if fid.path == RULES && matches!(fid.mode, Some(1 | 2)) {
            self.rules_writer = false;
            return self.write_rules(&mut fid.rules, &[], true);
        }
        Ok(())
    }
}

impl Session {
    fn reset(&mut self, state: &mut State) {
        for fid in std::mem::take(&mut self.fids).into_values() {
            let _ = state.close(fid, false);
        }
        self.versioned = false;
    }

    fn unused_fid(&self, fid: u32) -> Result<(), &'static str> {
        if fid == u32::MAX || self.fids.contains_key(&fid) {
            return Err("invalid or in-use fid");
        }
        if self.fids.len() >= MAX_FIDS {
            return Err("too many fids");
        }
        Ok(())
    }

    fn request(
        &mut self,
        state: &mut State,
        msg: P9Msg,
        tag: u16,
    ) -> Result<Option<P9Msg>, String> {
        if let P9Msg::TVersion { msize, version, .. } = msg {
            if tag != u16::MAX || (msize as usize) < MIN_MSIZE {
                return Err("invalid version request".into());
            }
            self.reset(state);
            self.msize = (msize as usize).min(MAX_MSIZE);
            self.versioned = version.starts_with("9P2000");
            return Ok(Some(P9Msg::RVersion {
                tag,
                msize: self.msize as u32,
                version: if self.versioned { "9P2000" } else { "unknown" }.into(),
            }));
        }
        if !self.versioned || tag == u16::MAX {
            return Err("version negotiation required".into());
        }
        let iounit = self.msize - IO_HEADER;
        let response = match msg {
            P9Msg::TAuth { .. } => return Err("authentication not required".into()),
            P9Msg::TAttach {
                fid, afid, aname, ..
            } => {
                self.unused_fid(fid)?;
                if afid != u32::MAX || !aname.is_empty() {
                    return Err("invalid attach".into());
                }
                self.fids.insert(fid, Fid::new(ROOT));
                P9Msg::RAttach {
                    tag,
                    qid: qid(ROOT),
                }
            }
            P9Msg::TWalk {
                fid,
                new_fid,
                names,
                ..
            } => {
                if new_fid != fid {
                    self.unused_fid(new_fid)?;
                }
                let source = self.fids.get(&fid).ok_or("unknown fid")?;
                if source.mode.is_some() || names.len() > 16 {
                    return Err("invalid walk".into());
                }
                let mut path = source.path;
                let mut qids = Vec::new();
                for name in &names {
                    let next = if path != ROOT {
                        None
                    } else if name == "." || name == ".." {
                        Some(ROOT)
                    } else {
                        state
                            .fs
                            .entries
                            .iter()
                            .find(|entry| entry.name == *name)
                            .map(|entry| entry.qid)
                    };
                    let Some(next) = next else { break };
                    path = next;
                    qids.push(qid(path));
                }
                if qids.len() == names.len() {
                    self.fids.insert(new_fid, Fid::new(path));
                } else if qids.is_empty() {
                    return Err("file does not exist".into());
                }
                P9Msg::RWalk { tag, qids }
            }
            P9Msg::TOpen { fid, mode, .. } => {
                let fid = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                let access = mode & 3;
                let truncate = mode & 0x10 != 0;
                if fid.mode.is_some() || mode & !0x33 != 0 || access == 3 {
                    return Err("invalid open mode".into());
                }
                match (fid.path, access, truncate) {
                    (ROOT | RULES, 0, false) | (SEND, 1, false) => {}
                    (RULES, 1 | 2, _) if !state.rules_writer && state.fs.plumber.rules_writable() => {
                        if truncate {
                            state
                                .fs
                                .write(RULES, &[])
                                .map_err(|reason| reason.as_str())?;
                        }
                        state.rules_writer = true;
                    }
                    (path, 0, false) if path > SEND => {
                        fid.client =
                            Some(state.fs.open_port(path).map_err(|reason| reason.as_str())?);
                    }
                    _ => return Err("permission denied or file in use".into()),
                }
                fid.mode = Some(access);
                P9Msg::ROpen {
                    tag,
                    qid: qid(fid.path),
                    iounit: iounit as u32,
                }
            }
            P9Msg::TRead {
                fid, offset, count, ..
            } => {
                let fid = self.fids.get(&fid).ok_or("unknown fid")?;
                if !matches!(fid.mode, Some(0 | 2)) {
                    return Err("fid is not open for reading".into());
                }
                let count = (count as usize).min(iounit);
                let data = match fid.path {
                    ROOT => state.read_dir(offset, count)?,
                    RULES => state
                        .fs
                        .read(RULES, offset, count)
                        .map_err(|reason| reason.as_str())?,
                    _ if count == 0 => Vec::new(),
                    _ => {
                        if state
                            .pending
                            .iter()
                            .filter(|read| Arc::ptr_eq(&read.output, &self.output))
                            .count()
                            >= MAX_READS
                        {
                            return Err("too many pending reads".into());
                        }
                        state.pending.push_back(PendingRead {
                            output: Arc::clone(&self.output),
                            client: fid.client.ok_or("unknown port")?,
                            tag,
                            count,
                            msize: self.msize,
                        });
                        state.drain_reads();
                        return Ok(None);
                    }
                };
                P9Msg::RRead { tag, data }
            }
            P9Msg::TWrite { fid, data, .. } => {
                let fid = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                if !matches!(fid.mode, Some(1 | 2)) {
                    return Err("fid is not open for writing".into());
                }
                if fid.path == RULES {
                    state.write_rules(&mut fid.rules, &data, false)?;
                } else if !data.is_empty() {
                    let result = if fid.send.len() + data.len() > MAX_MESSAGE_SIZE {
                        Err(PlumbError::UnpackError)
                    } else {
                        fid.send.push(&data);
                        fid.send.try_message()
                    };
                    match result {
                        Ok(None) => {}
                        Ok(Some(message)) if fid.send.is_empty() => {
                            state
                                .fs
                                .plumber
                                .send(message)
                                .map_err(|reason| reason.as_str())?;
                            state.drain_reads();
                        }
                        _ => {
                            fid.send.clear();
                            return Err("invalid plumb message".into());
                        }
                    }
                }
                P9Msg::RWrite {
                    tag,
                    count: data.len() as u32,
                }
            }
            P9Msg::TStat { fid, .. } => {
                let fid = self.fids.get(&fid).ok_or("unknown fid")?;
                P9Msg::RStat {
                    tag,
                    stat: state.stat(fid.path)?,
                }
            }
            P9Msg::TFlush { oldtag, .. } => {
                state
                    .pending
                    .retain(|read| read.tag != oldtag || !Arc::ptr_eq(&read.output, &self.output));
                P9Msg::RFlush { tag }
            }
            P9Msg::TClunk { fid, .. } | P9Msg::TRemove { fid, .. } => {
                let fid = self.fids.remove(&fid).ok_or("unknown fid")?;
                let closed = state.close(fid, true);
                if matches!(msg, P9Msg::TRemove { .. }) {
                    return Err("permission denied".into());
                }
                closed?;
                P9Msg::RClunk { tag }
            }
            _ => return Err("unsupported request".into()),
        };
        Ok(Some(response))
    }
}
