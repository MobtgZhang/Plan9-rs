#![no_std]
#![no_main]

extern crate alloc;

use alloc::{collections::{BTreeMap, VecDeque}, format, string::String, vec, vec::Vec};
use cmd::{arg, syscall};
use core::ptr;
use linked_list_allocator::LockedHeap;
use plan9_libregexp::Regexp;
use plan9_servers::{P9Codec, P9Msg, Stat};

const MAX_FRAME: usize = 8192;
const DIRECTORY_CHUNK: usize = 4096;
const EVENT_HEADER: usize = 12;
const DIRECTORY_CURSOR_BYTES: usize = 16;
const MAX_EVENT: usize = EVENT_HEADER + MAX_FRAME + DIRECTORY_CURSOR_BYTES;
const MAX_FIDS: usize = 128;
const MAX_JOBS: usize = 32;
const TRANSPORT_EOF: u64 = u64::MAX;
const TRANSPORT_ERROR: u64 = u64::MAX - 1;
const NO_FID: u32 = u32::MAX;
const FD_DEVICE: u16 = b'd' as u16;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; 768 * 1024] = [0; 768 * 1024];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe {
        ALLOCATOR
            .lock()
            .init(ptr::addr_of_mut!(HEAP).cast(), 768 * 1024)
    };
    let argv = argv as *const *const u8;
    let argc = argc as usize;
    let result = options(argc, argv).and_then(|(root, rules)| run(root, rules));
    match result {
        Ok(()) => syscall::exit(0),
        Err(error) => {
            syscall::write_all(2, format!("exportfs: {error}\n").as_bytes());
            syscall::exits(error);
        }
    }
}

type Result<T> = core::result::Result<T, &'static str>;

fn options(argc: usize, argv: *const *const u8) -> Result<(&'static str, Rules)> {
    const USAGE: &str = "usage: exportfs [-P patternfile] -r /root";
    let mut root = None;
    let mut pattern = None;
    for index in (1..argc).step_by(2) {
        let value = arg(argc, argv, index + 1).ok_or(USAGE)?;
        match arg(argc, argv, index) {
            Some("-r") if root.is_none() && value.starts_with('/') && value.len() < 256 => {
                root = Some(value.trim_end_matches('/'));
            }
            Some("-P") if pattern.is_none() => pattern = Some(value),
            _ => return Err(USAGE),
        }
    }
    Ok((
        root.ok_or(USAGE)?,
        pattern.map(Rules::load).transpose()?.unwrap_or_default(),
    ))
}

#[derive(Default)]
struct Rules {
    include: Vec<Regexp>,
    exclude: Vec<Regexp>,
}

impl Rules {
    fn load(path: &str) -> Result<Self> {
        let file = File::new(syscall::open(c_path(path)?.as_ptr(), syscall::OREAD))?;
        let mut contents = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let count = syscall::read(file.0, buffer.as_mut_ptr(), buffer.len());
            match count {
                0 => break,
                syscall::EINTR => continue,
                count if count > 0 && contents.len() + count as usize <= 8192 => {
                    contents.extend_from_slice(&buffer[..count as usize]);
                }
                _ => return Err("cannot read export patterns or file exceeds 8192 bytes"),
            }
        }
        let mut rules = Self::default();
        let contents =
            core::str::from_utf8(&contents).map_err(|_| "export patterns must be UTF-8")?;
        for line in contents.lines() {
            let (target, expression) = match line.split_once(' ') {
                Some(("+", expression)) => (&mut rules.include, expression),
                Some(("-", expression)) => (&mut rules.exclude, expression),
                _ => continue,
            };
            if target.len() >= 64 || expression.len() > 256 {
                return Err("too many export patterns or expression too long");
            }
            target.push(Regexp::compile(expression).map_err(|_| "invalid export pattern")?);
        }
        Ok(rules)
    }

    fn allows(&self, root: &str, path: &str) -> bool {
        let relative = path
            .strip_prefix(root)
            .unwrap_or(path)
            .trim_start_matches('/');
        let name = if relative.is_empty() { "/" } else { relative };
        self.include
            .iter()
            .all(|pattern| pattern.execute(name).is_some())
            && self
                .exclude
                .iter()
                .all(|pattern| pattern.execute(name).is_none())
    }
}

struct File(i64);

impl File {
    fn new(fd: i64) -> Result<Self> {
        if fd < 0 {
            Err("cannot open file")
        } else {
            Ok(Self(fd))
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        syscall::close(self.0);
    }
}

struct Fid {
    path: String,
    file: Option<File>,
    mode: u8,
    stream: bool,
    directory: Option<DirectoryCursor>,
}

impl Fid {
    fn unopened(path: String) -> Self {
        Self {
            path,
            file: None,
            mode: 0,
            stream: false,
            directory: None,
        }
    }
}

struct Job {
    pid: i64,
    tag: Option<u16>,
    fid: u32,
    kind: JobKind,
}

enum JobKind {
    Open(Opening),
    BindFid { target: u32, names: usize, path: Option<String> },
    Wstat { rename: Option<(String, String)> },
    DirectoryRead,
    Dispose,
    Io,
}

impl JobKind {
    fn renames(&self) -> bool {
        matches!(self, Self::Wstat { rename: Some(_) })
    }

    fn target(&self) -> Option<u32> {
        match self {
            Self::BindFid { target, .. } => Some(*target),
            _ => None,
        }
    }
}

struct RenameRequest {
    tag: u16,
    fid: u32,
    stat: Stat,
}

enum IoRequest<'a> {
    Read { offset: u64, count: usize },
    Write { offset: u64, data: &'a [u8] },
}

struct Opening {
    fd: File,
    mode: u8,
    path: String,
}

#[derive(Clone, Default)]
struct DirectoryCursor {
    offset: u64,
    source: u64,
    buffered: Vec<u8>,
    rewind: bool,
}

struct Session<'a> {
    root: &'a str,
    rules: Rules,
    requests: File,
    events: File,
    fids: BTreeMap<u32, Fid>,
    jobs: BTreeMap<u64, Job>,
    renames: VecDeque<RenameRequest>,
    next_job: u64,
    msize: usize,
}

fn run(root: &str, rules: Rules) -> Result<()> {
    let root_stat = stat(path_or_root(root), None)?;
    if !directory(&root_stat) || root_stat.kind == FD_DEVICE {
        return Err("export root is not a filesystem directory");
    }
    let mut ends = [-1; 2];
    if syscall::pipe(&mut ends) < 0 {
        return Err("cannot create exportfs event pipe");
    }
    let requests = File(ends[0]);
    let events = File(ends[1]);
    let reader = fork()?;
    if reader == 0 {
        drop(requests);
        syscall::close(1);
        let mut frame = Vec::new();
        loop {
            match read_frame(0, &mut frame, 7, MAX_FRAME) {
                Ok(true) => {
                    if !send_event(events.0, 0, &frame) {
                        syscall::exits("cannot forward 9P request");
                    }
                }
                Ok(false) => {
                    send_event(events.0, TRANSPORT_EOF, &[]);
                    syscall::exit(0);
                }
                Err(error) => {
                    send_event(events.0, TRANSPORT_ERROR, &[]);
                    syscall::exits(error);
                }
            }
        }
    }
    syscall::close(0);
    let mut session = Session {
        root,
        rules,
        requests,
        events,
        fids: BTreeMap::new(),
        jobs: BTreeMap::new(),
        renames: VecDeque::new(),
        next_job: 1,
        msize: 0,
    };
    let result = session.serve();
    for job in session.jobs.values() {
        cancel(job.pid);
    }
    cancel(reader);
    result
}

impl Session<'_> {
    fn serve(&mut self) -> Result<()> {
        let mut event = Vec::new();
        while read_frame(self.requests.0, &mut event, EVENT_HEADER, MAX_EVENT)? {
            let token = u64::from_le_bytes(event[4..EVENT_HEADER].try_into().unwrap());
            let frame = &event[EVENT_HEADER..];
            match token {
                TRANSPORT_EOF => return Ok(()),
                TRANSPORT_ERROR => return Err("invalid or incomplete 9P request frame"),
                0 => {
                    let tag = u16::from_le_bytes(frame[5..7].try_into().unwrap());
                    if self.jobs.values().any(|job| job.tag == Some(tag))
                        || self.renames.iter().any(|rename| rename.tag == tag)
                    {
                        return Err("duplicate 9P tag");
                    }
                    let result = match P9Codec.decode(frame) {
                        Ok(version @ P9Msg::TVersion { .. }) => self.request(tag, version),
                        Ok(request) if frame.len() <= self.msize => self.request(tag, request),
                        Ok(_) => Err("9P version or message size invalid"),
                        Err(error) => Err(error),
                    };
                    match result {
                        Ok(Some(reply)) => self.reply(&reply)?,
                        Ok(None) => {}
                        Err(error) => {
                            self.reply(&P9Msg::RError {
                                tag,
                                ename: error.into(),
                            })?;
                        }
                    }
                }
                token => {
                    if let Some(job) = self.jobs.remove(&token) {
                        reap(job.pid);
                        let renamed = job.kind.renames();
                        let frame = match job.kind {
                            JobKind::Open(opening) => self.finish_open(job.fid, opening, frame)?,
                            JobKind::BindFid { target, names, path } => {
                                self.finish_bind(target, names, path, frame)?;
                                frame
                            }
                            JobKind::Wstat { rename } => self.finish_wstat(rename, frame)?,
                            JobKind::DirectoryRead => self.finish_dir_read(job.fid, frame)?,
                            JobKind::Dispose | JobKind::Io => frame,
                        };
                        if job.tag.is_some() && !write_all(1, frame) {
                            return Err("cannot return 9P response");
                        }
                        if renamed {
                            self.start_rename()?;
                        }
                    }
                }
            }
        }
        Err("exportfs event pipe closed")
    }

    fn reply(&self, reply: &P9Msg) -> Result<()> {
        let frame = P9Codec.encode(reply)?;
        if write_all(1, &frame) {
            Ok(())
        } else {
            Err("cannot return 9P response")
        }
    }

    fn request(&mut self, tag: u16, request: P9Msg) -> Result<Option<P9Msg>> {
        let reply = match request {
            P9Msg::TVersion { msize, version, .. } => {
                if tag != u16::MAX {
                    return Err("Tversion requires NOTAG");
                }
                self.renames.clear();
                self.cancel_jobs(|_| true);
                self.fids.clear();
                let msize = (msize as usize).min(MAX_FRAME);
                let version = if version.starts_with("9P2000") && msize >= 256 {
                    self.msize = msize;
                    "9P2000"
                } else {
                    self.msize = 0;
                    "unknown"
                };
                P9Msg::RVersion {
                    tag,
                    msize: msize as u32,
                    version: version.into(),
                }
            }
            P9Msg::TAttach {
                fid, afid, aname, ..
            } => {
                if afid != NO_FID || !matches!(aname.as_str(), "" | "/") {
                    return Err("invalid attach");
                }
                self.check_new_fid(fid)?;
                let root = path_or_root(self.root);
                let kind = JobKind::BindFid { target: fid, names: 0, path: Some(root.into()) };
                self.metadata(tag, fid, kind, None, |_| {
                    let qid = stat(root, None)?.qid;
                    Ok(P9Msg::RAttach { tag, qid })
                })?;
                return Ok(None);
            }
            P9Msg::TWalk {
                fid,
                new_fid,
                names,
                ..
            } => {
                self.require_unopened(fid)?;
                if names.len() > 16 {
                    return Err("invalid walk");
                }
                if fid != new_fid {
                    self.check_new_fid(new_fid)?;
                }
                let path = names.iter().try_fold(self.fids[&fid].path.clone(), |path, name| {
                    walk_path(path_or_root(self.root), &path, name)
                }).ok();
                let kind = JobKind::BindFid { target: new_fid, names: names.len(), path };
                self.metadata(tag, fid, kind, None, |session| session.walk(tag, fid, &names))?;
                return Ok(None);
            }
            P9Msg::TOpen { fid, mode, .. } => {
                let path = self.require_unopened(fid)?.path.clone();
                self.open(tag, fid, mode, path, None)?;
                return Ok(None);
            }
            P9Msg::TCreate {
                fid,
                name,
                mode,
                perm,
                ..
            } => {
                let file = self.require_unopened(fid)?;
                let path = child(&file.path, &name)?;
                if !self.rules.allows(self.root, &path) {
                    return Err("path excluded from export");
                }
                self.open(tag, fid, mode as u8, path, Some(perm))?;
                return Ok(None);
            }
            P9Msg::TRead {
                fid, offset, count, ..
            } => {
                let count = (count as usize).min(self.msize - 11);
                self.spawn(tag, fid, IoRequest::Read { offset, count })?;
                return Ok(None);
            }
            P9Msg::TWrite {
                fid, offset, data, ..
            } => {
                self.spawn(
                    tag,
                    fid,
                    IoRequest::Write {
                        offset,
                        data: &data,
                    },
                )?;
                return Ok(None);
            }
            P9Msg::TFlush { oldtag, .. } => {
                self.renames.retain(|rename| rename.tag != oldtag);
                self.cancel_jobs(|job| job.tag == Some(oldtag));
                P9Msg::RFlush { tag }
            }
            P9Msg::TClunk { fid, .. } | P9Msg::TRemove { fid, .. } => {
                return self.dispose(tag, fid, matches!(request, P9Msg::TRemove { .. }));
            }
            P9Msg::TStat { fid, .. } => {
                let file = self.fids.get(&fid).ok_or("unknown fid")?;
                let fd = file.file.as_ref().filter(|_| !file.stream).map(|fd| fd.0);
                self.metadata(tag, fid, JobKind::Io, fd, |session| {
                    let stat = stat(&session.fids[&fid].path, fd)?;
                    Ok(P9Msg::RStat { tag, stat })
                })?;
                return Ok(None);
            }
            P9Msg::TWStat { fid, stat, .. } => {
                self.require_idle_fid(fid)?;
                if stat.name.is_empty() {
                    self.wstat(tag, fid, stat)?;
                } else {
                    if !self.fids.contains_key(&fid) {
                        return Err("unknown fid");
                    }
                    self.check_job_limit()?;
                    self.renames.push_back(RenameRequest { tag, fid, stat });
                    self.start_rename()?;
                }
                return Ok(None);
            }
            _ => return Err("unsupported 9P request"),
        };
        Ok(Some(reply))
    }

    fn check_new_fid(&self, fid: u32) -> Result<()> {
        let pending = self.jobs.values().filter_map(|job| job.kind.target());
        if fid == NO_FID || self.fids.contains_key(&fid) || pending.clone().any(|target| target == fid) {
            return Err("fid already in use or reserved");
        }
        if self.fids.len() + pending.filter(|target| !self.fids.contains_key(target)).count() >= MAX_FIDS {
            return Err("too many fids");
        }
        Ok(())
    }

    fn walk(&self, tag: u16, fid: u32, names: &[String]) -> Result<P9Msg> {
        let root = path_or_root(self.root);
        let mut path = self.fids[&fid].path.clone();
        if names.is_empty() {
            return Ok(P9Msg::RWalk { tag, qids: Vec::new() });
        }
        let mut meta = stat(&path, None)?;
        let mut qids = Vec::with_capacity(names.len());
        for name in names {
            let next = if !directory(&meta) {
                Err("not a directory")
            } else {
                walk_path(root, &path, name)
            };
            match next.and_then(|next| {
                if next != root && !self.rules.allows(self.root, &next) {
                    return Err("path excluded from export");
                }
                stat(&next, None).map(|meta| (next, meta))
            }) {
                Ok((next, next_meta)) => {
                    meta = next_meta;
                    qids.push(meta.qid);
                    path = next;
                }
                Err(error) if qids.is_empty() => return Err(error),
                Err(_) => break,
            }
        }
        Ok(P9Msg::RWalk { tag, qids })
    }

    fn finish_bind(&mut self, target: u32, names: usize, path: Option<String>, frame: &[u8]) -> Result<()> {
        let bound = match P9Codec.decode(frame)? {
            P9Msg::RAttach { .. } => true,
            P9Msg::RWalk { qids, .. } => qids.len() == names,
            P9Msg::RError { .. } => false,
            _ => return Err("invalid fid completion"),
        };
        if bound {
            self.fids.insert(target, Fid::unopened(path.ok_or("missing fid path")?));
        }
        Ok(())
    }

    fn wstat(&mut self, tag: u16, fid: u32, stat: Stat) -> Result<()> {
        let file = self.fids.get(&fid).ok_or("unknown fid")?;
        let rename = if stat.name.is_empty() {
            None
        } else {
            if file.path == path_or_root(self.root) {
                return Err("cannot rename export root");
            }
            let renamed = child(parent(&file.path), &stat.name)?;
            if !self.rules.allows(self.root, &renamed) {
                return Err("path excluded from export");
            }
            Some((file.path.clone(), renamed))
        };
        let record = P9Codec.encode_stat(&stat)?;
        let fd = file.file.as_ref().filter(|_| !file.stream).map(|fd| fd.0);
        self.metadata(tag, fid, JobKind::Wstat { rename }, fd, |session| {
            let result = match fd {
                Some(fd) => syscall::fwstat(fd, &record),
                None => syscall::wstat(c_path(&session.fids[&fid].path)?.as_ptr(), &record),
            };
            if result < 0 {
                return Err("cannot update file metadata");
            }
            Ok(P9Msg::RWStat { tag })
        })
    }

    fn start_rename(&mut self) -> Result<()> {
        if !self.jobs.values().any(|job| job.kind.renames()) {
            while let Some(RenameRequest { tag, fid, stat }) = self.renames.pop_front() {
                match self.wstat(tag, fid, stat) {
                    Ok(()) => break,
                    Err(error) => self.reply(&P9Msg::RError { tag, ename: error.into() })?,
                }
            }
        }
        Ok(())
    }

    fn finish_wstat<'a>(&mut self, rename: Option<(String, String)>, frame: &'a [u8]) -> Result<&'a [u8]> {
        if let (P9Msg::RWStat { .. }, Some((previous, renamed))) = (P9Codec.decode(frame)?, rename) {
            for file in self.fids.values_mut() {
                update_path(&mut file.path, &previous, &renamed);
            }
            for job in self.jobs.values_mut() {
                match &mut job.kind {
                    JobKind::Open(opening) => update_path(&mut opening.path, &previous, &renamed),
                    JobKind::BindFid { path: Some(path), .. } => update_path(path, &previous, &renamed),
                    _ => {}
                }
            }
        }
        Ok(frame)
    }

    fn require_unopened(&self, fid: u32) -> Result<&Fid> {
        self.require_idle_fid(fid)?;
        let file = self.fids.get(&fid).ok_or("unknown fid")?;
        if file.file.is_some() {
            return Err("fid already open");
        }
        Ok(file)
    }

    fn require_idle_fid(&self, fid: u32) -> Result<()> {
        if self.renames.iter().any(|rename| rename.fid == fid) || self.jobs.values().any(|job| {
            job.kind.target() == Some(fid)
                || job.tag.is_some() && job.fid == fid
                    && matches!(job.kind, JobKind::Open(_) | JobKind::Wstat { .. })
        }) {
            return Err("fid operation already in progress");
        }
        Ok(())
    }

    fn dispose(&mut self, tag: u16, fid: u32, remove: bool) -> Result<Option<P9Msg>> {
        self.renames.retain(|rename| rename.fid != fid);
        self.cancel_jobs(|job| {
            (job.fid == fid && !matches!(job.kind, JobKind::Dispose))
                || job.kind.target() == Some(fid)
        });
        let file = self.fids.get(&fid).ok_or("unknown fid")?;
        let fd = file.file.as_ref().map(|file| file.0);
        if fd.is_none() && !remove {
            self.fids.remove(&fid);
            return Ok(Some(P9Msg::RClunk { tag }));
        }
        let path = if remove && file.path == path_or_root(self.root) {
            Err("cannot remove export root")
        } else {
            remove.then(|| c_path(&file.path)).transpose()
        };
        let token = self.new_job()?;
        let pid = fork()?;
        if pid == 0 {
            if fd.is_some() {
                handoff_descriptor(syscall::getpid());
            }
            self.close_worker_fds(fd);
            let result = match path {
                Ok(Some(path)) if syscall::remove(path.as_ptr()) < 0 => Err("cannot remove file"),
                Ok(Some(_)) => Ok(P9Msg::RRemove { tag }),
                Ok(None) => Ok(P9Msg::RClunk { tag }),
                Err(error) => Err(error),
            };
            if let Some(fd) = fd {
                syscall::close(fd);
            }
            let reply = result.unwrap_or_else(|error| P9Msg::RError { tag, ename: error.into() });
            if let Ok(frame) = P9Codec.encode(&reply) {
                send_event(self.events.0, token, &frame);
            }
            syscall::exit(0);
        }
        self.fids.remove(&fid);
        if fd.is_some() {
            handoff_descriptor(pid);
        }
        self.jobs.insert(token, Job { pid, tag: Some(tag), fid, kind: JobKind::Dispose });
        Ok(None)
    }

    fn metadata(
        &mut self,
        tag: u16,
        fid: u32,
        kind: JobKind,
        fd: Option<i64>,
        work: impl FnOnce(&Self) -> Result<P9Msg>,
    ) -> Result<()> {
        let token = self.new_job()?;
        let pid = fork()?;
        if pid == 0 {
            self.close_worker_fds(fd);
            let reply = work(self).unwrap_or_else(|error| P9Msg::RError {
                tag,
                ename: error.into(),
            });
            if let Ok(frame) = P9Codec.encode(&reply) {
                send_event(self.events.0, token, &frame);
            }
            syscall::exit(0);
        }
        self.jobs.insert(token, Job { pid, tag: Some(tag), fid, kind });
        Ok(())
    }

    fn close_worker_fds(&self, fd: Option<i64>) {
        syscall::close(self.requests.0);
        syscall::close(1);
        for file in self.fids.values().filter_map(|fid| fid.file.as_ref()) {
            if Some(file.0) != fd {
                syscall::close(file.0);
            }
        }
        for job in self.jobs.values() {
            if let JobKind::Open(opening) = &job.kind {
                syscall::close(opening.fd.0);
            }
        }
    }

    fn open(&mut self, tag: u16, fid: u32, mode: u8, path: String, perm: Option<u32>) -> Result<()> {
        let name = c_path(&path)?;
        let token = self.new_job()?;
        let destination = File::new(syscall::dup2(self.events.0, -1))?;
        let pid = syscall::rfork(syscall::RFPROC | syscall::RFNOTEG);
        if pid < 0 {
            return Err("cannot fork exportfs open worker");
        }
        if pid == 0 {
            let mut kind = 0;
            let result = (|| {
                let meta = if let Some(perm) = perm {
                    if syscall::create_into(name.as_ptr(), u32::from(mode) | syscall::OEXCL, perm, destination.0) < 0 {
                        return Err("cannot create file");
                    }
                    stat(&path, Some(destination.0))?
                } else {
                    let meta = stat(&path, None)?;
                    if syscall::open_into(name.as_ptr(), u32::from(mode), destination.0) < 0 {
                        return Err("cannot open file");
                    }
                    meta
                };
                kind = if directory(&meta) {
                    1
                } else if meta.kind == FD_DEVICE {
                    2
                } else {
                    0
                };
                let qid = meta.qid;
                let iounit = self.msize as u32 - 24;
                Ok(if perm.is_some() {
                    P9Msg::RCreate { tag, qid, iounit }
                } else {
                    P9Msg::ROpen { tag, qid, iounit }
                })
            })();
            let reply = result.unwrap_or_else(|error| P9Msg::RError {
                tag,
                ename: error.into(),
            });
            if let Ok(frame) = P9Codec.encode(&reply) {
                let mut event = vec![kind];
                event.extend_from_slice(&frame);
                send_event(self.events.0, token, &event);
            }
            syscall::exit(0);
        }
        self.jobs.insert(
            token,
            Job {
                pid,
                tag: Some(tag),
                fid,
                kind: JobKind::Open(Opening {
                    fd: destination,
                    mode,
                    path,
                }),
            },
        );
        Ok(())
    }

    fn finish_open<'a>(&mut self, fid: u32, opening: Opening, event: &'a [u8]) -> Result<&'a [u8]> {
        let (&kind, frame) = event.split_first().ok_or("empty open completion")?;
        match P9Codec.decode(frame)? {
            P9Msg::ROpen { .. } | P9Msg::RCreate { .. } => {
                let file = self
                    .fids
                    .get_mut(&fid)
                    .ok_or("open completed for an unknown fid")?;
                file.file = Some(opening.fd);
                file.mode = opening.mode;
                file.path = opening.path;
                file.directory = (kind == 1).then(DirectoryCursor::default);
                file.stream = kind == 2;
            }
            P9Msg::RError { .. } => {}
            _ => return Err("invalid open completion"),
        }
        Ok(frame)
    }

    fn check_job_limit(&self) -> Result<()> {
        if self.jobs.len() + self.renames.len() >= MAX_JOBS {
            Err("too many pending I/O requests")
        } else {
            Ok(())
        }
    }

    fn new_job(&mut self) -> Result<u64> {
        self.check_job_limit()?;
        let token = self.next_job;
        self.next_job = token
            .checked_add(1)
            .filter(|token| *token < TRANSPORT_ERROR)
            .ok_or("job counter exhausted")?;
        Ok(token)
    }

    fn spawn(&mut self, tag: u16, fid: u32, request: IoRequest<'_>) -> Result<()> {
        let token = self.new_job()?;
        let file = self.fids.get(&fid).ok_or("unknown fid")?;
        let fd = file.file.as_ref().ok_or("fid is not open")?.0;
        let write = matches!(request, IoRequest::Write { .. });
        if (write && !matches!(file.mode & 3, 1 | 2)) || (!write && file.mode & 3 == 1) {
            return Err("operation does not match open mode");
        }
        let directory = !write && file.directory.is_some();
        if directory
            && self
                .jobs
                .values()
                .any(|job| job.fid == fid && matches!(job.kind, JobKind::DirectoryRead))
        {
            return Err("directory read already in progress");
        }
        let pid = fork()?;
        if pid == 0 {
            self.close_worker_fds(Some(fd));
            let mut next = None;
            let reply = match request {
                IoRequest::Read { offset, count } => match &file.directory {
                    Some(cursor) => self.read_dir(fd, &file.path, cursor, offset, count).map(
                        |(cursor, data)| {
                            next = Some(cursor);
                            P9Msg::RRead { tag, data }
                        },
                    ),
                    None => read_file(fd, file.stream, offset, count, tag),
                },
                IoRequest::Write { offset, data } => write_file(fd, file.stream, offset, data, tag),
            }
            .unwrap_or_else(|error| P9Msg::RError {
                tag,
                ename: error.into(),
            });
            if let Ok(frame) = P9Codec.encode(&reply) {
                if directory {
                    let cursor = next.unwrap_or_default();
                    let mut event = Vec::with_capacity(
                        DIRECTORY_CURSOR_BYTES + frame.len() + cursor.buffered.len(),
                    );
                    event.extend_from_slice(&cursor.offset.to_le_bytes());
                    event.extend_from_slice(&cursor.source.to_le_bytes());
                    event.extend_from_slice(&frame);
                    event.extend_from_slice(&cursor.buffered);
                    send_event(self.events.0, token, &event);
                } else {
                    send_event(self.events.0, token, &frame);
                }
            }
            syscall::exit(0);
        }
        let kind = if directory {
            JobKind::DirectoryRead
        } else {
            JobKind::Io
        };
        self.jobs.insert(
            token,
            Job {
                pid,
                tag: Some(tag),
                fid,
                kind,
            },
        );
        Ok(())
    }

    fn cancel_jobs(&mut self, matches: impl Fn(&Job) -> bool) {
        let fids = &mut self.fids;
        self.jobs.retain(|_, job| {
            if matches(job) {
                if job.kind.renames() {
                    job.tag = None;
                    return true;
                }
                cancel(job.pid);
                if let JobKind::DirectoryRead = job.kind {
                    if let Some(cursor) = fids
                        .get_mut(&job.fid)
                        .and_then(|fid| fid.directory.as_mut())
                    {
                        cursor.rewind = true;
                    }
                }
                false
            } else {
                true
            }
        });
    }

    fn finish_dir_read<'a>(&mut self, fid: u32, event: &'a [u8]) -> Result<&'a [u8]> {
        let cursor = self
            .fids
            .get_mut(&fid)
            .and_then(|file| file.directory.as_mut())
            .ok_or("directory read completed for unknown fid")?;
        let (positions, event) = event
            .split_at_checked(DIRECTORY_CURSOR_BYTES)
            .ok_or("missing directory cursor")?;
        let length = u32::from_le_bytes(
            event
                .get(..4)
                .ok_or("missing directory reply")?
                .try_into()
                .unwrap(),
        ) as usize;
        let (frame, buffered) = event
            .split_at_checked(length)
            .ok_or("invalid directory reply length")?;
        match P9Codec.decode(frame)? {
            P9Msg::RError { .. } if buffered.is_empty() => cursor.rewind = true,
            P9Msg::RRead { .. } if buffered.len() <= DIRECTORY_CHUNK => {
                cursor.offset = u64::from_le_bytes(positions[..8].try_into().unwrap());
                cursor.source = u64::from_le_bytes(positions[8..].try_into().unwrap());
                cursor.buffered = buffered.to_vec();
                cursor.rewind = false;
            }
            _ => return Err("invalid directory completion"),
        }
        Ok(frame)
    }

    fn read_dir(
        &self,
        fd: i64,
        path: &str,
        previous: &DirectoryCursor,
        offset: u64,
        count: usize,
    ) -> Result<(DirectoryCursor, Vec<u8>)> {
        let mut cursor = if offset == 0 {
            DirectoryCursor::default()
        } else if offset == previous.offset {
            previous.clone()
        } else {
            return Err("invalid directory offset");
        };
        let mut buffer = vec![0; DIRECTORY_CHUNK];
        if cursor.rewind {
            let mut position = 0;
            while position < cursor.source {
                let size = (cursor.source - position).min(DIRECTORY_CHUNK as u64) as usize;
                let length = syscall::pread(fd, &mut buffer[..size], position);
                if length <= 0 {
                    return Err("cannot restore directory offset");
                }
                position += length as u64;
            }
            cursor.rewind = false;
        }
        if count == 0 {
            return Ok((cursor, Vec::new()));
        }
        while cursor.buffered.is_empty() {
            let length = syscall::pread(fd, &mut buffer, cursor.source);
            let mut records = usize::try_from(length)
                .ok()
                .and_then(|length| buffer.get(..length))
                .ok_or("cannot read directory")?;
            if records.is_empty() {
                return Ok((cursor, Vec::new()));
            }
            cursor.source += records.len() as u64;
            while !records.is_empty() {
                let record = next_record(&mut records)?;
                let entry = P9Codec.decode_stat(record)?;
                if descriptor_visible(&entry)
                    && self.rules.allows(self.root, &child(path, &entry.name)?)
                {
                    cursor.buffered.extend_from_slice(record);
                }
            }
        }
        let mut length = 0;
        let mut records = cursor.buffered.as_slice();
        while !records.is_empty() {
            let record = next_record(&mut records)?;
            if record.len() > count - length {
                break;
            }
            length += record.len();
        }
        if length == 0 {
            return Err("directory entry exceeds requested count");
        }
        let rest = cursor.buffered.split_off(length);
        let data = core::mem::replace(&mut cursor.buffered, rest);
        cursor.offset += length as u64;
        Ok((cursor, data))
    }
}

fn update_path(path: &mut String, previous: &str, renamed: &str) {
    if let Some(suffix) = path.strip_prefix(previous).filter(|tail| tail.is_empty() || tail.starts_with('/')) {
        *path = format!("{renamed}{suffix}");
    }
}

fn next_record<'a>(records: &mut &'a [u8]) -> Result<&'a [u8]> {
    let header = records.get(..2).ok_or("invalid directory record")?;
    let length = usize::from(u16::from_le_bytes([header[0], header[1]])) + 2;
    let (record, remaining) = records
        .split_at_checked(length)
        .ok_or("incomplete directory record")?;
    *records = remaining;
    Ok(record)
}

fn read_file(fd: i64, stream: bool, offset: u64, count: usize, tag: u16) -> Result<P9Msg> {
    let mut data = vec![0; count];
    if count != 0 {
        let result = if stream {
            syscall::read(fd, data.as_mut_ptr(), count)
        } else {
            syscall::pread(fd, &mut data, offset)
        };
        data.truncate(usize::try_from(result).map_err(|_| "cannot read file")?);
    }
    Ok(P9Msg::RRead { tag, data })
}

fn write_file(fd: i64, stream: bool, offset: u64, data: &[u8], tag: u16) -> Result<P9Msg> {
    let result = if data.is_empty() {
        0
    } else if stream {
        syscall::write(fd, data.as_ptr(), data.len())
    } else {
        syscall::pwrite(fd, data, offset)
    };
    let count = u32::try_from(result).map_err(|_| "cannot write file")?;
    Ok(P9Msg::RWrite { tag, count })
}

fn stat(path: &str, fd: Option<i64>) -> Result<Stat> {
    let mut record = [0; 1024];
    let count = match fd {
        Some(fd) => syscall::fstat(fd, &mut record),
        None => syscall::stat(c_path(path)?.as_ptr(), record.as_mut_ptr(), record.len()),
    };
    if count == syscall::ENOENT {
        return Err("file does not exist");
    }
    let size = usize::try_from(count).map_err(|_| "cannot stat file")?;
    let stat = P9Codec.decode_stat(record.get(..size).ok_or("invalid stat size")?)?;
    if !descriptor_visible(&stat) {
        return Err("descriptor is private");
    }
    Ok(stat)
}

fn descriptor_visible(stat: &Stat) -> bool {
    stat.kind != FD_DEVICE
        || directory(stat)
        || matches!(
            stat.name.as_str(),
            "10" | "11" | "12" | "10ctl" | "11ctl" | "12ctl"
        )
}

fn directory(stat: &Stat) -> bool {
    stat.qid.qtype & 0x80 != 0
}

fn c_path(path: &str) -> Result<[u8; 256]> {
    if path.len() >= 256 || path.contains('\0') {
        return Err("invalid export path");
    }
    Ok(syscall::make_cstr(path))
}

fn path_or_root(path: &str) -> &str {
    if path.is_empty() {
        "/"
    } else {
        path
    }
}

fn parent(path: &str) -> &str {
    path_or_root(path.rsplit_once('/').map_or("", |(parent, _)| parent))
}

fn child(path: &str, name: &str) -> Result<String> {
    if matches!(name, "" | "." | "..") || name.contains(['/', '\0']) {
        return Err("invalid file name");
    }
    Ok(format!("{}/{name}", path.trim_end_matches('/')))
}

fn walk_path(root: &str, path: &str, name: &str) -> Result<String> {
    match name {
        "." => Ok(path.into()),
        ".." if path == root => Ok(path.into()),
        ".." => Ok(parent(path).into()),
        _ => child(path, name),
    }
}

fn fork() -> Result<i64> {
    let pid = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG);
    if pid < 0 {
        Err("cannot fork exportfs worker")
    } else {
        Ok(pid)
    }
}

fn handoff_descriptor(pid: i64) {
    let tag = 0x45580000usize ^ pid as usize;
    while syscall::rendezvous(tag, 0) == usize::MAX {}
}

fn reap(pid: i64) {
    while syscall::wait(pid as i32) == syscall::EINTR {}
}

fn cancel(pid: i64) {
    let path = syscall::make_cstr(&format!("/proc/{pid}/ctl"));
    if let Ok(file) = File::new(syscall::open(path.as_ptr(), syscall::OWRITE)) {
        syscall::write(file.0, b"kill".as_ptr(), 4);
    }
    reap(pid);
}

fn read_exact(fd: i64, mut data: &mut [u8]) -> Result<bool> {
    let length = data.len();
    while !data.is_empty() {
        match syscall::read(fd, data.as_mut_ptr(), data.len()) {
            syscall::EINTR => continue,
            count if count > 0 => data = &mut data[count as usize..],
            0 if data.len() == length => return Ok(false),
            0 => return Err("truncated frame"),
            _ => return Err("cannot read frame"),
        }
    }
    Ok(true)
}

fn read_frame(fd: i64, frame: &mut Vec<u8>, minimum: usize, maximum: usize) -> Result<bool> {
    let mut header = [0; 4];
    if !read_exact(fd, &mut header)? {
        return Ok(false);
    }
    let size = u32::from_le_bytes(header) as usize;
    if !(minimum..=maximum).contains(&size) {
        return Err("invalid frame size");
    }
    frame.resize(size, 0);
    frame[..4].copy_from_slice(&header);
    if !read_exact(fd, &mut frame[4..])? {
        return Err("truncated frame");
    }
    Ok(true)
}

fn write_all(fd: i64, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        match syscall::write(fd, data.as_ptr(), data.len()) {
            syscall::EINTR => continue,
            count if count > 0 => data = &data[count as usize..],
            _ => return false,
        }
    }
    true
}

fn send_event(fd: i64, token: u64, frame: &[u8]) -> bool {
    let size = EVENT_HEADER + frame.len();
    let mut event = Vec::with_capacity(size);
    event.extend_from_slice(&(size as u32).to_le_bytes());
    event.extend_from_slice(&token.to_le_bytes());
    event.extend_from_slice(frame);
    syscall::write(fd, event.as_ptr(), size) == size as i64
}
