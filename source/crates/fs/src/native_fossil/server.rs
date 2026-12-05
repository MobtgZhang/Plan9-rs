use super::{meta_records, DirectoryRecord, FossilNode, FossilReader, DIR_MODE};
use plan9_common::error::Error;
use plan9_servers::{NetQid, P9Codec, P9Msg, Stat};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::vec::Vec;

#[cfg(unix)]
use super::edit::{self, LockedImage};
#[cfg(unix)]
use super::FossilEdit;
#[cfg(unix)]
use std::sync::Mutex;

#[cfg(unix)]
mod auth;
#[cfg(unix)]
pub use auth::WriteAuth;
mod users;
use users::Access;
#[cfg(unix)]
use users::Users;
#[cfg(unix)]
pub(super) use users::valid_id;

const MAX_MSIZE: usize = 64 * 1024;
const MIN_MSIZE: usize = 256;
const IO_HEADER: usize = 24;
const MAX_FIDS: usize = 1024;
const MAX_WALK: usize = 16;
const MAX_DEPTH: usize = 256;
const NOTAG: u16 = u16::MAX;
const NOFID: u32 = u32::MAX;

pub fn serve(mut reader: FossilReader<'_>, stream: impl Read + Write) -> io::Result<()> {
    serve_session(stream, |session, tag, request| {
        session.request(&mut reader, tag, request, Access::Other)
    })
}

#[cfg(unix)]
pub struct WritableFossil(Mutex<LockedImage>);

#[cfg(unix)]
impl WritableFossil {
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        Ok(Self(Mutex::new(LockedImage::open(path)?)))
    }

    pub fn control(&self, command: &[u8]) -> io::Result<()> {
        let edit = if let Some(name) = command.strip_prefix(b"snapshot ") {
            FossilEdit::Snapshot(name)
        } else if let Some(name) = command.strip_prefix(b"drop-snapshot ") {
            FossilEdit::DropSnapshot(name)
        } else if command == b"reclaim" {
            FossilEdit::Reclaim
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown Fossil control command",
            ));
        };
        self.0
            .lock()
            .map_err(|_| io::Error::other("image lock poisoned"))?
            .edit(&[edit])
    }

    /// Serve a trusted local peer with owner permissions. The caller must restrict access
    /// to the stream; 9P usernames on this endpoint are not authenticated.
    pub fn serve(&self, stream: impl Read + Write) -> io::Result<()> {
        self.serve_with(stream, None)
    }

    pub fn serve_authenticated(&self, stream: impl Read + Write, auth: &WriteAuth) -> io::Result<()> {
        self.serve_with(stream, Some(auth))
    }

    fn serve_with(&self, stream: impl Read + Write, auth: Option<&WriteAuth>) -> io::Result<()> {
        serve_session(stream, |session, tag, request| {
            let (request, access) = if let Some(auth) = auth {
                match session.authenticate(auth, tag, request)? {
                    auth::Request::File(request) => (request, Access::Other),
                    auth::Request::Attach(request, access) => (request, access),
                    auth::Request::Reply(reply) => return Ok(reply),
                }
            } else {
                (request, Access::Owner)
            };
            let image = self.0.lock().map_err(|_| "image lock poisoned")?;
            let generation = image.read_image().map_err(edit_error)?;
            let mut reader = edit::reader(&generation).map_err(edit_error)?;
            session.online(&image, &mut reader, tag, request, access)
        })
    }
}

fn serve_session<'a>(
    mut stream: impl Read + Write,
    mut request: impl FnMut(&mut Session<'a>, u16, P9Msg) -> Result<P9Msg>,
) -> io::Result<()> {
    let mut session = Session {
        fids: BTreeMap::new(),
        msize: MAX_MSIZE,
        versioned: false,
        refresh: false,
        #[cfg(unix)]
        auth_fids: BTreeMap::new(),
    };
    let mut frame = std::vec![0; MAX_MSIZE];
    loop {
        match stream.read(&mut frame[..1]) {
            Ok(0) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        stream.read_exact(&mut frame[1..4])?;
        let size = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        if !(7..=session.msize).contains(&size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid 9P frame size",
            ));
        }
        stream.read_exact(&mut frame[4..size])?;
        let tag = u16::from_le_bytes(frame[5..7].try_into().unwrap());
        let reply = P9Codec
            .decode(&frame[..size])
            .and_then(|message| request(&mut session, tag, message));
        let reply = reply.unwrap_or_else(|error| error_reply(tag, error));
        let bytes = P9Codec.encode(&reply).map_err(io::Error::other)?;
        if bytes.len() <= session.msize {
            stream.write_all(&bytes)?;
        } else {
            let bytes = P9Codec
                .encode(&error_reply(tag, "response exceeds msize"))
                .map_err(io::Error::other)?;
            stream.write_all(&bytes)?;
        }
    }
}

struct Session<'a> {
    fids: BTreeMap<u32, Fid<'a>>,
    msize: usize,
    versioned: bool,
    refresh: bool,
    #[cfg(unix)]
    auth_fids: BTreeMap<u32, auth::AuthFid>,
}

struct Fid<'a> {
    path: Arc<Path>,
    open: Option<OpenFile>,
    access: Access<'a>,
}

struct OpenFile {
    access: u8,
    dir_version: Option<u32>,
    position: DirectoryPosition,
}

impl OpenFile {
    fn new(access: u8) -> Self {
        Self {
            access,
            dir_version: None,
            position: DirectoryPosition::default(),
        }
    }
}

struct Path {
    node: FossilNode,
    parent: Option<Arc<Path>>,
    depth: usize,
    attach_root: bool,
}

#[derive(Clone, Copy, Default)]
struct DirectoryPosition {
    offset: u64,
    block: u64,
    entry: usize,
}

fn error_reply(tag: u16, message: &str) -> P9Msg {
    P9Msg::RError {
        tag,
        ename: message.into(),
    }
}

type Result<T> = core::result::Result<T, &'static str>;

impl<'a> Session<'a> {
    #[cfg(unix)]
    fn online(
        &mut self,
        image: &LockedImage,
        reader: &mut FossilReader<'_>,
        tag: u16,
        request: P9Msg,
        attach_access: Access<'a>,
    ) -> Result<P9Msg> {
        use P9Msg::*;
        self.refresh = true;
        if !self.versioned || tag == NOTAG {
            return self.request(reader, tag, request, attach_access);
        }
        match request {
            TOpen { fid, mode, .. } => {
                let entry = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                if entry.open.is_some() {
                    return Err("fid already open");
                }
                let node = entry.path.current(reader, true)?;
                let access = open_access(mode, &node, entry.access)?;
                if matches!(access, 1 | 2) || mode & 16 != 0 {
                    entry.access.writable()?;
                    let path = entry.path.write_name(reader)?;
                    if node.mode & ((1 << 12) | (1 << 13) | (1 << 19) | (1 << 20)) != 0 {
                        return Err("unsupported special file mode");
                    }
                    if mode & 16 != 0 {
                        image
                            .edit_as(&[FossilEdit::Resize {
                                path: &path,
                                length: 0,
                            }], entry.access.modifier())
                            .map_err(edit_error)?;
                    }
                }
                let generation = image.read_image().map_err(edit_error)?;
                let mut current = edit::reader(&generation).map_err(edit_error)?;
                let node = entry.path.current(&mut current, true)?;
                entry.open = Some(OpenFile::new(access));
                Ok(ROpen {
                    tag,
                    qid: qid(&node),
                    iounit: (self.msize - IO_HEADER) as u32,
                })
            }
            TCreate {
                fid,
                name,
                mode,
                perm,
                ..
            } => {
                let entry = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                if entry.open.is_some() {
                    return Err("fid already open");
                }
                if name.is_empty()
                    || name.len() > 255
                    || matches!(name.as_str(), "." | "..")
                    || name.contains(['/', '\0'])
                    || perm & !(0x8000_0000 | 0o777) != 0
                    || mode & !19 != 0
                {
                    return Err("unsupported create parameters");
                }
                let parent = entry.path.current(reader, true)?;
                if !parent.is_dir() {
                    return Err(Error::Enotdir.strerror());
                }
                entry.access.writable()?;
                entry.access.permit(&parent, 3)?;
                let directory = perm & 0x8000_0000 != 0;
                let access = mode as u8 & 3;
                if directory && mode != 0 {
                    return Err(Error::Eisdir.strerror());
                }
                if mode & 16 != 0 && !matches!(access, 1 | 2) {
                    return Err(Error::Eacces.strerror());
                }
                let (_, mut path) = entry.path.locate(reader)?;
                path.push(b'/');
                path.extend_from_slice(name.as_bytes());
                if !path.starts_with(b"/active/") {
                    return Err(Error::Erofs.strerror());
                }
                let permissions = perm & 0o777 & (parent.mode | if directory { 0 } else { 0o111 });
                image
                    .edit_as(&[FossilEdit::Create {
                        path: &path,
                        mode: permissions,
                        directory,
                    }], entry.access.modifier())
                    .map_err(edit_error)?;
                let generation = image.read_image().map_err(edit_error)?;
                let mut current = edit::reader(&generation).map_err(edit_error)?;
                let node = current.resolve(&path).map_err(|error| error.strerror())?;
                let qid = qid(&node);
                entry.path = Arc::new(Path {
                    node,
                    parent: Some(entry.path.clone()),
                    depth: entry.path.depth + 1,
                    attach_root: false,
                });
                entry.open = Some(OpenFile::new(access));
                Ok(RCreate {
                    tag,
                    qid,
                    iounit: (self.msize - IO_HEADER) as u32,
                })
            }
            TWrite {
                fid, offset, data, ..
            } => {
                let entry = self.fids.get(&fid).ok_or("unknown fid")?;
                if !matches!(entry.open.as_ref().map(|open| open.access), Some(1 | 2)) {
                    return Err(Error::Eacces.strerror());
                }
                let node = entry.path.current(reader, true)?;
                if node.is_dir() {
                    return Err(Error::Eisdir.strerror());
                }
                let path = entry.path.write_name(reader)?;
                if !data.is_empty() {
                    image
                        .edit_as(&[FossilEdit::Write {
                            path: &path,
                            offset,
                            data: &data,
                        }], entry.access.modifier())
                        .map_err(edit_error)?;
                }
                Ok(RWrite {
                    tag,
                    count: data.len() as u32,
                })
            }
            TRemove { fid, .. } => {
                let entry = self.fids.remove(&fid).ok_or("unknown fid")?;
                let node = entry.path.current(reader, true)?;
                if node.mode & ((1 << 12) | (1 << 13) | (1 << 19) | (1 << 20)) != 0 {
                    return Err("unsupported special file mode");
                }
                let path = entry.path.write_name(reader)?;
                let parent = entry
                    .path
                    .parent
                    .as_ref()
                    .ok_or("cannot remove root")?
                    .current(reader, true)?;
                entry.access.writable()?;
                entry.access.permit(&parent, 3)?;
                image
                    .edit_as(&[FossilEdit::Remove(&path)], entry.access.modifier())
                    .map_err(edit_error)?;
                Ok(RRemove { tag })
            }
            TWStat { fid, stat, .. } => {
                let entry = self.fids.get(&fid).ok_or("unknown fid")?;
                let node = entry.path.current(reader, true)?;
                if stat.kind != u16::MAX
                    || stat.dev != u32::MAX
                    || stat.qid.qtype != u8::MAX
                    || stat.qid.vers != u32::MAX
                    || stat.qid.path != u64::MAX
                    || stat.atime != u32::MAX
                    || !stat.uid.is_empty()
                    || !stat.muid.is_empty()
                {
                    return Err("unsupported stat fields");
                }
                let length = (stat.length != u64::MAX).then_some(stat.length);
                let mtime = (stat.mtime != u32::MAX).then_some(stat.mtime);
                let mode = if stat.mode == u32::MAX {
                    None
                } else if stat.mode & !0o777 == u32::from(qid(&node).qtype) << 24 {
                    Some(stat.mode & 0o777)
                } else {
                    return Err("unsupported mode change");
                };
                let name = (!stat.name.is_empty() && stat.name.as_bytes() != node.name)
                    .then_some(stat.name.as_bytes());
                let group = entry.access.set_metadata(&node, &stat.gid,
                    length.is_some() || mtime.is_some() || mode.is_some())?;
                if length.is_none() && mtime.is_none() && mode.is_none() && name.is_none() && group.is_none() {
                    return Ok(RWStat { tag });
                }
                entry.access.writable()?;
                let path = entry.path.write_name(reader)?;
                if node.mode & ((1 << 12) | (1 << 13) | (1 << 19) | (1 << 20)) != 0 {
                    return Err("unsupported special file mode");
                }
                if length.is_some() {
                    if node.is_dir() {
                        return Err(Error::Eisdir.strerror());
                    }
                    entry.access.permit(&node, 2)?;
                }
                if let Some(name) = name {
                    if name.len() > 255
                        || matches!(name, b"." | b"..")
                        || name.contains(&b'/')
                        || name.contains(&0)
                    {
                        return Err("invalid rename target");
                    }
                    let parent = entry
                        .path
                        .parent
                        .as_ref()
                        .ok_or("cannot rename root")?
                        .current(reader, true)?;
                    entry.access.permit(&parent, 3)?;
                }
                image
                    .edit_as(&[FossilEdit::SetStat {
                        path: &path,
                        name,
                        mode,
                        mtime,
                        length,
                        group,
                    }], entry.access.modifier())
                    .map_err(edit_error)?;
                Ok(RWStat { tag })
            }
            request => self.request(reader, tag, request, attach_access),
        }
    }

    fn request(
        &mut self,
        reader: &mut FossilReader<'_>,
        tag: u16,
        request: P9Msg,
        attach_access: Access<'a>,
    ) -> Result<P9Msg> {
        use P9Msg::*;
        if let TVersion { msize, version, .. } = request {
            if tag != NOTAG || (msize as usize) < MIN_MSIZE {
                return Err("invalid version request");
            }
            self.fids.clear();
            #[cfg(unix)]
            self.auth_fids.clear();
            self.msize = (msize as usize).min(MAX_MSIZE);
            self.versioned = version == "9P2000" || version.starts_with("9P2000.");
            return Ok(RVersion {
                tag,
                msize: self.msize as u32,
                version: if self.versioned { "9P2000" } else { "unknown" }.into(),
            });
        }
        if !self.versioned || tag == NOTAG {
            return Err("version negotiation required or invalid tag");
        }
        match request {
            TAuth { .. } => Err("authentication not required"),
            TAttach {
                fid, afid, aname, ..
            } => {
                if afid != NOFID {
                    return Err("invalid authentication fid");
                }
                self.check_new_fid(fid)?;
                let path = self.attach_path(reader, &aname, attach_access)?;
                let qid = qid(&path.node);
                self.fids.insert(fid, Fid { path, open: None, access: attach_access });
                Ok(RAttach { tag, qid })
            }
            TWalk {
                fid,
                new_fid,
                names,
                ..
            } => self.walk(reader, tag, fid, new_fid, &names),
            TOpen { fid, mode, .. } => {
                let entry = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                if entry.open.is_some() {
                    return Err("fid already open");
                }
                if !matches!(mode, 0 | 3) {
                    return Err(Error::Erofs.strerror());
                }
                let node = entry.path.current(reader, self.refresh)?;
                if mode == 3 && node.is_dir() {
                    return Err(Error::Eisdir.strerror());
                }
                entry.access.permit(&node, if mode == 3 { 1 } else { 4 })?;
                entry.open = Some(OpenFile::new(mode));
                Ok(ROpen {
                    tag,
                    qid: qid(&node),
                    iounit: (self.msize - IO_HEADER) as u32,
                })
            }
            TRead {
                fid, offset, count, ..
            } => {
                let count = (count as usize).min(self.msize - IO_HEADER);
                let entry = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                let open = entry.open.as_mut().ok_or("fid not open")?;
                if open.access == 1 {
                    return Err(Error::Eacces.strerror());
                }
                let node = entry.path.current(reader, self.refresh)?;
                let data = if node.is_dir() {
                    if offset != 0 && open.dir_version != Some(node.version) {
                        return Err("directory changed; restart reading at offset zero");
                    }
                    let data = read_directory(reader, &node, &mut open.position, offset, count, entry.access)?;
                    open.dir_version = Some(node.version);
                    data
                } else {
                    let mut data = std::vec![0; count];
                    let read = reader
                        .read(&node, offset, &mut data)
                        .map_err(|error| error.strerror())?;
                    data.truncate(read);
                    data
                };
                Ok(RRead { tag, data })
            }
            TStat { fid, .. } => {
                let entry = self.fids.get(&fid).ok_or("unknown fid")?;
                let node = entry.path.current(reader, self.refresh)?;
                Ok(RStat {
                    tag,
                    stat: stat(&node, entry.access)?,
                })
            }
            TClunk { fid, .. } => {
                self.fids.remove(&fid).ok_or("unknown fid")?;
                Ok(RClunk { tag })
            }
            TRemove { fid, .. } => {
                self.fids.remove(&fid).ok_or("unknown fid")?;
                Err(Error::Erofs.strerror())
            }
            TCreate { .. } | TWrite { .. } | TWStat { .. } => Err(Error::Erofs.strerror()),
            TFlush { .. } => Ok(RFlush { tag }),
            _ => Err("unsupported 9P2000 request"),
        }
    }

    fn check_new_fid(&self, fid: u32) -> Result<()> {
        #[cfg(unix)]
        if self.auth_fids.contains_key(&fid) {
            return Err("fid already in use or reserved");
        }
        if fid == NOFID || self.fids.contains_key(&fid) {
            return Err("fid already in use or reserved");
        }
        if self.fids.len() >= MAX_FIDS {
            return Err("too many fids");
        }
        Ok(())
    }

    fn attach_path(&self, reader: &mut FossilReader<'_>, name: &str, access: Access<'_>) -> Result<Arc<Path>> {
        let name = match name {
            "" => "active",
            "main" => "/",
            name => name.strip_prefix("main/").unwrap_or(name),
        };
        let mut path = Arc::new(Path {
            node: reader.root.clone(),
            parent: None,
            depth: 0,
            attach_root: true,
        });
        for name in name.split('/').filter(|part| !part.is_empty()) {
            path = self.step(reader, &path, name, access)?;
        }
        if !path.node.is_dir() {
            return Err(Error::Enotdir.strerror());
        }
        Ok(Arc::new(Path {
            node: path.node.clone(),
            parent: path.parent.clone(),
            depth: path.depth,
            attach_root: true,
        }))
    }

    fn step(
        &self,
        reader: &mut FossilReader<'_>,
        path: &Arc<Path>,
        name: &str,
        access: Access<'_>,
    ) -> Result<Arc<Path>> {
        let current = path.current(reader, self.refresh)?;
        if !current.is_dir() {
            return Err(Error::Enotdir.strerror());
        }
        access.permit(&current, 1)?;
        match name {
            "." => Ok(path.clone()),
            ".." if path.attach_root => Ok(path.clone()),
            ".." => Ok(path.parent.as_ref().unwrap_or(path).clone()),
            _ if name.is_empty() || name.contains(['/', '\0']) => Err("invalid walk element"),
            _ if path.depth >= MAX_DEPTH => Err("walk path too deep"),
            _ => {
                let node = reader
                    .find(&current, name.as_bytes())
                    .map_err(|error| error.strerror())?;
                Ok(Arc::new(Path {
                    node,
                    parent: Some(path.clone()),
                    depth: path.depth + 1,
                    attach_root: false,
                }))
            }
        }
    }

    fn walk(
        &mut self,
        reader: &mut FossilReader<'_>,
        tag: u16,
        fid: u32,
        new_fid: u32,
        names: &[std::string::String],
    ) -> Result<P9Msg> {
        if names.len() > MAX_WALK {
            return Err("too many walk elements");
        }
        if fid != new_fid {
            self.check_new_fid(new_fid)?;
        }
        let source = self.fids.get(&fid).ok_or("unknown fid")?;
        if source.open.is_some() {
            return Err("cannot walk an open fid");
        }
        let mut path = source.path.clone();
        let access = source.access;
        path.current(reader, self.refresh)?;
        let mut qids = Vec::with_capacity(names.len());
        for name in names {
            match self.step(reader, &path, name, access) {
                Ok(next) => {
                    qids.push(qid(&next.current(reader, self.refresh)?));
                    path = next;
                }
                Err(error) if qids.is_empty() => return Err(error),
                Err(_) => return Ok(P9Msg::RWalk { tag, qids }),
            }
        }
        self.fids.insert(new_fid, Fid { path, open: None, access });
        Ok(P9Msg::RWalk { tag, qids })
    }
}

impl Path {
    #[cfg(unix)]
    fn write_name(&self, reader: &mut FossilReader<'_>) -> Result<Vec<u8>> {
        let (_, name) = self.locate(reader)?;
        if self.attach_root || !name.starts_with(b"/active/") {
            return Err(Error::Erofs.strerror());
        }
        Ok(name)
    }
    fn full_name(&self) -> Vec<u8> {
        let mut parts = Vec::with_capacity(self.depth);
        let mut path = self;
        while let Some(parent) = &path.parent {
            parts.push(&path.node.name);
            path = parent;
        }
        let mut name = Vec::new();
        for part in parts.into_iter().rev() {
            name.push(b'/');
            name.extend_from_slice(part);
        }
        name
    }

    fn current(&self, reader: &mut FossilReader<'_>, refresh: bool) -> Result<FossilNode> {
        if !refresh {
            return Ok(self.node.clone());
        }
        self.locate(reader).map(|(node, _)| node)
    }

    fn locate(&self, reader: &mut FossilReader<'_>) -> Result<(FossilNode, Vec<u8>)> {
        let original = self.full_name();
        match reader.resolve(&original) {
            Ok(node) if node.qid == self.node.qid => return Ok((node, original)),
            Ok(_) | Err(Error::Enoent | Error::Enotdir) => (),
            Err(error) => return Err(error.strerror()),
        }
        let mut components = Vec::with_capacity(self.depth);
        let mut ancestor = self;
        while let Some(parent) = ancestor.parent.as_deref() {
            components.push(&ancestor.node);
            ancestor = parent;
        }
        let mut current = reader.root.clone();
        if current.qid != ancestor.node.qid {
            return Err("stale fid");
        }
        let mut path = Vec::new();
        for expected in components.into_iter().rev() {
            current = match reader.find(&current, &expected.name) {
                Ok(node) if node.qid == expected.qid => node,
                Ok(_) | Err(Error::Enoent) => {
                    reader.find_qid(&current, expected.qid).map_err(|err| {
                        if err == Error::Enoent {
                            "stale fid"
                        } else {
                            err.strerror()
                        }
                    })?
                }
                Err(error) => return Err(error.strerror()),
            };
            path.push(b'/');
            path.extend_from_slice(&current.name);
        }
        Ok((current, path))
    }
}

#[cfg(unix)]
fn open_access(mode: u8, node: &FossilNode, permissions: Access<'_>) -> Result<u8> {
    if mode & !19 != 0 {
        return Err("unsupported open mode");
    }
    let access = mode & 3;
    if node.is_dir() && mode != 0 {
        return Err(Error::Eisdir.strerror());
    }
    let mut bits = match access {
        0 => 4,
        1 => 2,
        2 => 6,
        _ => 1,
    };
    if mode & 16 != 0 {
        bits |= 2;
    }
    permissions.permit(node, bits)?;
    Ok(access)
}

#[cfg(unix)]
fn edit_error(error: io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => Error::Enoent.strerror(),
        io::ErrorKind::AlreadyExists => Error::Eexist.strerror(),
        io::ErrorKind::PermissionDenied => Error::Eacces.strerror(),
        io::ErrorKind::StorageFull => Error::Enospc.strerror(),
        io::ErrorKind::IsADirectory => Error::Eisdir.strerror(),
        io::ErrorKind::DirectoryNotEmpty => "directory not empty",
        _ => "Fossil transaction failed; inspect image before retrying",
    }
}

fn qid(node: &FossilNode) -> NetQid {
    let mut qtype = 0;
    for (disk, wire) in [
        (DIR_MODE, 0x80),
        (1 << 12, 0x40),
        (1 << 13, 0x20),
        (1 << 20, 0x10),
        (1 << 19, 0x04),
    ] {
        if node.mode & disk != 0 {
            qtype |= wire;
        }
    }
    NetQid::new(node.qid, node.version, qtype)
}

fn stat(node: &FossilNode, access: Access<'_>) -> Result<Stat> {
    fn text(value: &[u8]) -> Result<std::string::String> {
        core::str::from_utf8(value)
            .map(std::string::String::from)
            .map_err(|_| "invalid Fossil text")
    }

    let qid = qid(node);
    Ok(Stat {
        qid,
        mode: (u32::from(qid.qtype) << 24) | (node.mode & 0o777),
        atime: node.atime,
        mtime: node.mtime,
        length: node.size(),
        name: text(&node.name)?,
        uid: access.display(&node.uid)?,
        gid: access.display(&node.gid)?,
        muid: access.display(&node.muid)?,
        ..Stat::default()
    })
}

fn read_directory(
    reader: &mut FossilReader<'_>,
    node: &FossilNode,
    position: &mut DirectoryPosition,
    offset: u64,
    count: usize,
    access: Access<'_>,
) -> Result<Vec<u8>> {
    let mut cursor = if offset == 0 {
        DirectoryPosition::default()
    } else {
        *position
    };
    if offset != cursor.offset {
        return Err("invalid directory offset");
    }
    let mut output = Vec::with_capacity(count);
    let metadata = node.metadata.ok_or("missing directory metadata")?;
    while cursor.block < metadata.size.div_ceil(metadata.data_size as u64) && output.len() < count {
        let block = reader
            .stream_block(metadata, cursor.block)
            .map_err(|error| error.strerror())?;
        let records = meta_records(&block).map_err(|error| error.strerror())?;
        for record in records.into_iter().skip(cursor.entry) {
            let record = DirectoryRecord::parse(record).map_err(|error| error.strerror())?;
            let child = reader
                .node(node.data, node.qid_offset, record)
                .map_err(|error| error.strerror())?;
            let bytes = P9Codec.encode_stat(&stat(&child, access)?)?;
            if bytes.len() > count - output.len() {
                cursor.offset += output.len() as u64;
                *position = cursor;
                return Ok(output);
            }
            output.extend_from_slice(&bytes);
            cursor.entry += 1;
        }
        cursor.block += 1;
        cursor.entry = 0;
    }
    cursor.offset += output.len() as u64;
    *position = cursor;
    Ok(output)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::native_fossil::{edit_image, format_image};
    use std::fs;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::string::String;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            loop {
                let path = std::env::temp_dir().join(std::format!(
                    "fossil-online-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn exchange(stream: &mut UnixStream, message: P9Msg) -> P9Msg {
        stream
            .write_all(&P9Codec.encode(&message).unwrap())
            .unwrap();
        let mut size = [0; 4];
        stream.read_exact(&mut size).unwrap();
        let mut reply = std::vec![0; u32::from_le_bytes(size) as usize];
        reply[..4].copy_from_slice(&size);
        stream.read_exact(&mut reply[4..]).unwrap();
        P9Codec.decode(&reply).unwrap()
    }

    fn client<'scope>(
        scope: &'scope std::thread::Scope<'scope, '_>,
        image: Arc<WritableFossil>,
    ) -> UnixStream {
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        scope.spawn(move || image.serve(server).unwrap());
        assert!(matches!(
            exchange(
                &mut client,
                P9Msg::TVersion {
                    tag: NOTAG,
                    msize: MAX_MSIZE as u32,
                    version: "9P2000".into()
                }
            ),
            P9Msg::RVersion { .. }
        ));
        assert!(matches!(
            exchange(
                &mut client,
                P9Msg::TAttach {
                    tag: 1,
                    fid: 1,
                    afid: NOFID,
                    uname: "adm".into(),
                    aname: String::new()
                }
            ),
            P9Msg::RAttach { .. }
        ));
        client
    }

    fn walk(client: &mut UnixStream, new_fid: u32, name: &str) -> NetQid {
        match exchange(
            client,
            P9Msg::TWalk {
                tag: 2,
                fid: 1,
                new_fid,
                names: std::vec![name.into()],
            },
        ) {
            P9Msg::RWalk { qids, .. } => qids[0],
            reply => panic!("walk failed: {reply:?}"),
        }
    }

    #[test]
    fn different_attaches_keep_their_permissions_and_ownership() -> io::Result<()> {
        use P9Msg::*;
        let fixture = Fixture::new()?;
        let path = fixture.0.join("image");
        format_image(&path, 2 << 20)?;
        edit_image(&path, &[FossilEdit::Mkdir(b"/active/shared"), FossilEdit::SetStat {
            path: b"/active/shared", name: None, mode: Some(0o775), mtime: None,
            length: None, group: None,
        }, FossilEdit::Snapshot(b"saved")])?;
        let users = Users::parse("adm:staff:bob:alice,bob\nA1:alice::\nB22:bob::\nC:carol::\nD:dana::\nwrite:write::alice,bob,dana\nnoworld:noworld::dana\n")?;
        let alice = users.login("alice").unwrap();
        let bob = users.login("bob").unwrap();
        let carol = users.login("carol").unwrap();
        let dana = users.login("dana").unwrap();
        let image = LockedImage::open(&path)?;
        let mut session = Session {
            fids: BTreeMap::new(), msize: MAX_MSIZE, versioned: true,
            refresh: true, auth_fids: BTreeMap::new(),
        };
        let mut call = |request: P9Msg, access| {
            let generation = image.read_image().unwrap();
            let mut reader = edit::reader(&generation).unwrap();
            session.online(&image, &mut reader, 1, request, access)
        };
        for (fid, access) in [(1, alice), (2, bob), (3, carol), (4, dana)] {
            assert!(matches!(call(TAttach { tag: 1, fid, afid: NOFID,
                uname: "unused".into(), aname: "active/shared".into() }, access), Ok(RAttach { .. })));
        }
        for (fid, new_fid) in [(1, 10), (2, 20), (3, 30)] {
            assert!(call(TWalk { tag: 1, fid, new_fid, names: Vec::new() }, Access::Other).is_ok());
        }
        let create = |fid, name: &str, perm, mode| TCreate { tag: 1, fid, name: name.into(), perm, mode };
        let write = |fid| TWrite { tag: 1, fid, offset: 0, data: b"contents".to_vec() };
        let walk = |fid, new_fid, name: &str| TWalk { tag: 1, fid, new_fid, names: std::vec![name.into()] };
        let open = |fid, mode| TOpen { tag: 1, fid, mode };
        let wstat = |fid, gid: &str, mode| TWStat { tag: 1, fid, stat: Stat {
            kind: u16::MAX, dev: u32::MAX, qid: NetQid::new(u64::MAX, u32::MAX, u8::MAX),
            mode, atime: u32::MAX, mtime: u32::MAX, length: u64::MAX, gid: gid.into(),
            ..Stat::default()
        }};
        assert!(call(create(30, "denied", 0o644, 2), Access::Other).is_err());
        assert!(call(create(10, "private", 0o640, 2), Access::Other).is_ok());
        assert!(call(write(10), Access::Other).is_ok());
        assert!(call(create(20, "public", 0o664, 2), Access::Other).is_ok());
        assert!(call(walk(2, 21, "private"), Access::Other).is_ok());
        assert!(call(walk(3, 31, "private"), Access::Other).is_ok());
        assert!(call(walk(3, 32, "public"), Access::Other).is_ok());
        assert!(call(walk(4, 41, "public"), Access::Other).is_ok());
        assert!(call(open(31, 0), Access::Other).is_err());
        assert!(call(open(32, 0), Access::Other).is_ok());
        assert!(call(open(41, 0), Access::Other).is_err());
        assert!(call(open(21, 2), Access::Other).is_err());
        assert!(call(open(21, 0), Access::Other).is_ok());
        assert!(call(wstat(31, "carol", 0o644), Access::Other).is_err());
        assert!(call(wstat(21, "", 0o660), Access::Other).is_ok());
        assert!(call(walk(2, 22, "private"), Access::Other).is_ok());
        assert!(call(open(22, 2), Access::Other).is_ok());
        assert!(call(write(22), Access::Other).is_ok());
        assert!(matches!(call(TStat { tag: 1, fid: 22 }, Access::Other),
            Ok(RStat { stat, .. }) if stat.uid == "alice" && stat.gid == "staff" && stat.muid == "bob"));
        assert!(call(wstat(10, "dana", u32::MAX), Access::Other).is_err());
        assert!(call(wstat(10, "alice", 0o640), Access::Other).is_ok());
        assert!(call(walk(2, 23, "private"), Access::Other).is_ok());
        assert!(call(open(23, 0), Access::Other).is_err());
        assert!(call(TAttach { tag: 1, fid: 5, afid: NOFID, uname: "alice".into(),
            aname: "snapshot/saved/shared".into() }, alice).is_ok());
        assert!(call(create(5, "denied", 0o644, 2), Access::Other).is_err());
        drop(image);
        let image = LockedImage::open(&path)?.read_image()?;
        let mut reader = edit::reader(&image)?;
        let file = reader.resolve(b"/active/shared/private").map_err(|error| io::Error::other(error.strerror()))?;
        assert_eq!((&file.uid[..], &file.gid[..], &file.muid[..]), (b"A1".as_slice(), b"A1".as_slice(), b"A1".as_slice()));
        Ok(())
    }

    #[test]
    fn wstat_is_atomic_and_open_fids_follow_renamed_ancestors() -> io::Result<()> {
        use P9Msg::*;
        let fixture = Fixture::new()?;
        let path = fixture.0.join("image");
        format_image(&path, 2 << 20)?;
        edit_image(
            &path,
            &[
                FossilEdit::Mkdir(b"/active/dir"),
                FossilEdit::Create {
                    path: b"/active/dir/old",
                    mode: 0o640,
                    directory: false,
                },
                FossilEdit::Create {
                    path: b"/active/dir/taken",
                    mode: 0o644,
                    directory: false,
                },
                FossilEdit::Write {
                    path: b"/active/dir/old",
                    offset: 0,
                    data: b"before",
                },
                FossilEdit::Snapshot(b"saved"),
            ],
        )?;
        let image = Arc::new(WritableFossil::open(&path)?);
        std::thread::scope(|scope| {
            let mut admin = client(scope, image.clone());
            let mut peer = client(scope, image.clone());
            walk(&mut admin, 2, "dir");
            let file = |stream: &mut UnixStream| match exchange(
                stream,
                TWalk {
                    tag: 2,
                    fid: 1,
                    new_fid: 3,
                    names: std::vec!["dir".into(), "old".into()],
                },
            ) {
                RWalk { qids, .. } => qids[1],
                reply => panic!("walk failed: {reply:?}"),
            };
            let original = file(&mut admin);
            assert_eq!(file(&mut peer), original);
            assert!(matches!(
                exchange(
                    &mut peer,
                    TOpen {
                        tag: 3,
                        fid: 3,
                        mode: 2
                    }
                ),
                ROpen { .. }
            ));
            let attributes = |name: &str, mode, mtime, length| Stat {
                kind: u16::MAX,
                dev: u32::MAX,
                qid: NetQid::new(u64::MAX, u32::MAX, u8::MAX),
                name: name.into(),
                mode,
                mtime,
                length,
                atime: u32::MAX,
                ..Stat::default()
            };
            let rename =
                |stream: &mut UnixStream, fid, stat| exchange(stream, TWStat { tag: 4, fid, stat });
            let status = |stream: &mut UnixStream| match exchange(stream, TStat { tag: 5, fid: 3 })
            {
                RStat { stat, .. } => stat,
                reply => panic!("stat failed: {reply:?}"),
            };
            let original_stat = status(&mut peer);
            assert!(matches!(
                rename(&mut admin, 3, attributes("taken", 0o600, 27, 2)),
                RError { .. }
            ));
            assert_eq!(status(&mut peer), original_stat);
            assert_eq!(
                rename(&mut admin, 3, attributes("new", 0o600, 27, 3)),
                RWStat { tag: 4 }
            );
            assert_eq!(
                rename(
                    &mut admin,
                    2,
                    attributes("moved", u32::MAX, u32::MAX, u64::MAX)
                ),
                RWStat { tag: 4 }
            );
            assert!(matches!(
                exchange(
                    &mut admin,
                    TCreate {
                        tag: 7,
                        fid: 1,
                        name: "dir".into(),
                        perm: 0x8000_0000 | 0o755,
                        mode: 0,
                    }
                ),
                RCreate { .. }
            ));
            let renamed = status(&mut peer);
            assert_eq!(renamed.qid.path, original.path);
            assert_ne!(renamed.qid.vers, original.vers);
            assert_eq!(
                (
                    renamed.name.as_str(),
                    renamed.mode,
                    renamed.mtime,
                    renamed.length
                ),
                ("new", 0o600, 27, 3)
            );
            assert_eq!(
                exchange(
                    &mut peer,
                    TRead {
                        tag: 6,
                        fid: 3,
                        offset: 0,
                        count: 8
                    }
                ),
                RRead {
                    tag: 6,
                    data: b"bef".to_vec()
                }
            );
            assert_eq!(
                exchange(
                    &mut peer,
                    TWrite {
                        tag: 7,
                        fid: 3,
                        offset: 0,
                        data: b"after".to_vec()
                    }
                ),
                RWrite { tag: 7, count: 5 }
            );
        });
        drop(image);
        let image = LockedImage::open(&path)?.read_image()?;
        let mut reader = edit::reader(&image)?;
        for (name, expected) in [
            (b"/active/moved/new".as_slice(), b"after".as_slice()),
            (b"/snapshot/saved/dir/old", b"before"),
        ] {
            let node = reader.resolve(name).unwrap();
            let mut buffer = [0; 8];
            let read = reader.read(&node, 0, &mut buffer).unwrap();
            assert_eq!(&buffer[..read], expected);
        }
        Ok(())
    }

    #[test]
    fn concurrent_clients_preserve_writes_and_can_resize() -> io::Result<()> {
        const WRITERS: usize = 8;
        const ROUNDS: usize = 12;
        const STRIDE: usize = 127;
        let fixture = Fixture::new()?;
        let path = fixture.0.join("image");
        format_image(&path, 2 << 20)?;
        let image = Arc::new(WritableFossil::open(&path)?);
        let expected: Vec<u8> = (0..WRITERS * ROUNDS)
            .flat_map(|record| core::iter::repeat_n((record + 1) as u8, STRIDE))
            .collect();
        std::thread::scope(|scope| {
            use P9Msg::*;
            let mut admin = client(scope, image.clone());
            assert!(matches!(
                exchange(
                    &mut admin,
                    TWalk {
                        tag: 2,
                        fid: 1,
                        new_fid: 2,
                        names: Vec::new(),
                    }
                ),
                RWalk { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut admin,
                    TCreate {
                        tag: 3,
                        fid: 2,
                        name: "concurrent".into(),
                        mode: 2,
                        perm: 0o644,
                    }
                ),
                RCreate { .. }
            ));
            let clients: Vec<_> = (0..WRITERS).map(|_| client(scope, image.clone())).collect();
            let writers: Vec<_> = clients
                .into_iter()
                .enumerate()
                .map(|(writer, mut stream)| {
                    scope.spawn(move || {
                        walk(&mut stream, 2, "concurrent");
                        assert!(matches!(
                            exchange(
                                &mut stream,
                                TOpen {
                                    tag: 3,
                                    fid: 2,
                                    mode: 2
                                }
                            ),
                            ROpen { .. }
                        ));
                        for round in 0..ROUNDS {
                            let record = round * WRITERS + writer;
                            assert_eq!(
                                exchange(
                                    &mut stream,
                                    TWrite {
                                        tag: 4,
                                        fid: 2,
                                        offset: (record * STRIDE) as u64,
                                        data: std::vec![(record + 1) as u8; STRIDE],
                                    }
                                ),
                                RWrite {
                                    tag: 4,
                                    count: STRIDE as u32
                                }
                            );
                        }
                    })
                })
                .collect();
            for writer in writers {
                writer.join().unwrap();
            }
            let read = |stream: &mut UnixStream| {
                exchange(
                    stream,
                    TRead {
                        tag: 7,
                        fid: 2,
                        offset: 0,
                        count: (expected.len() + 8) as u32,
                    },
                )
            };
            assert_eq!(
                read(&mut admin),
                RRead {
                    tag: 7,
                    data: expected.clone()
                }
            );

            let resize = |stream: &mut UnixStream, length, mode| {
                exchange(
                    stream,
                    TWStat {
                        tag: 8,
                        fid: 2,
                        stat: Stat {
                            kind: u16::MAX,
                            dev: u32::MAX,
                            qid: NetQid::new(u64::MAX, u32::MAX, u8::MAX),
                            mode,
                            atime: u32::MAX,
                            mtime: u32::MAX,
                            length,
                            ..Stat::default()
                        },
                    },
                )
            };
            assert!(matches!(
                resize(&mut admin, 5, 0x4000_0000 | 0o644),
                RError { .. }
            ));
            assert_eq!(
                read(&mut admin),
                RRead {
                    tag: 7,
                    data: expected.clone()
                }
            );
            assert_eq!(resize(&mut admin, 5, u32::MAX), RWStat { tag: 8 });
            assert_eq!(resize(&mut admin, 11, u32::MAX), RWStat { tag: 8 });
            let mut result = expected[..5].to_vec();
            result.resize(11, 0);
            assert_eq!(
                read(&mut admin),
                RRead {
                    tag: 7,
                    data: result
                }
            );
        });
        Ok(())
    }

    #[test]
    fn online_transactions_refresh_fids_and_survive_reopen() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.0.join("image");
        format_image(&path, 2 << 20)?;
        let image = Arc::new(WritableFossil::open(&path)?);
        std::thread::scope(|scope| {
            let mut writer = client(scope, image.clone());
            let mut reader = client(scope, image.clone());
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TWalk {
                        tag: 2,
                        fid: 1,
                        new_fid: 2,
                        names: std::vec![]
                    }
                ),
                P9Msg::RWalk { .. }
            ));
            let original = match exchange(
                &mut writer,
                P9Msg::TCreate {
                    tag: 3,
                    fid: 2,
                    name: "note".into(),
                    mode: 2,
                    perm: 0o644,
                },
            ) {
                P9Msg::RCreate { qid, .. } => qid,
                reply => panic!("create failed: {reply:?}"),
            };
            assert_eq!(walk(&mut reader, 2, "note"), original);
            assert!(matches!(
                exchange(
                    &mut reader,
                    P9Msg::TOpen {
                        tag: 3,
                        fid: 2,
                        mode: 0
                    }
                ),
                P9Msg::ROpen { .. }
            ));
            for (offset, data) in [
                (0, b"hello".as_slice()),
                (4094, b"world".as_slice()),
                (1, b"XX".as_slice()),
            ] {
                assert_eq!(
                    exchange(
                        &mut writer,
                        P9Msg::TWrite {
                            tag: 4,
                            fid: 2,
                            offset,
                            data: data.to_vec()
                        }
                    ),
                    P9Msg::RWrite {
                        tag: 4,
                        count: data.len() as u32
                    }
                );
            }
            let mut expected = std::vec![0; 4099];
            expected[..5].copy_from_slice(b"hXXlo");
            expected[4094..].copy_from_slice(b"world");
            assert_eq!(
                exchange(
                    &mut reader,
                    P9Msg::TRead {
                        tag: 4,
                        fid: 2,
                        offset: 0,
                        count: 8192
                    }
                ),
                P9Msg::RRead {
                    tag: 4,
                    data: expected
                }
            );
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TWrite {
                        tag: 5,
                        fid: 2,
                        offset: u64::MAX,
                        data: std::vec![1]
                    }
                ),
                P9Msg::RError { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut reader,
                    P9Msg::TWrite {
                        tag: 5,
                        fid: 2,
                        offset: 0,
                        data: std::vec![1]
                    }
                ),
                P9Msg::RError { .. }
            ));
            assert!(matches!(
                exchange(&mut writer, P9Msg::TClunk { tag: 6, fid: 2 }),
                P9Msg::RClunk { .. }
            ));
            assert_eq!(walk(&mut writer, 2, "note").path, original.path);
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TOpen {
                        tag: 7,
                        fid: 2,
                        mode: 17
                    }
                ),
                P9Msg::ROpen { .. }
            ));
            assert_eq!(
                exchange(
                    &mut reader,
                    P9Msg::TRead {
                        tag: 7,
                        fid: 2,
                        offset: 0,
                        count: 64
                    }
                ),
                P9Msg::RRead {
                    tag: 7,
                    data: std::vec![]
                }
            );
            assert_eq!(
                exchange(
                    &mut writer,
                    P9Msg::TWrite {
                        tag: 8,
                        fid: 2,
                        offset: 0,
                        data: b"persist".to_vec()
                    }
                ),
                P9Msg::RWrite { tag: 8, count: 7 }
            );
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TWalk {
                        tag: 9,
                        fid: 1,
                        new_fid: 3,
                        names: std::vec![]
                    }
                ),
                P9Msg::RWalk { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TCreate {
                        tag: 10,
                        fid: 3,
                        name: "folder".into(),
                        mode: 0,
                        perm: 0x8000_0755
                    }
                ),
                P9Msg::RError { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TCreate {
                        tag: 11,
                        fid: 3,
                        name: "folder".into(),
                        mode: 0,
                        perm: 0x8000_0000 | 0o755
                    }
                ),
                P9Msg::RCreate { .. }
            ));
            assert!(matches!(
                exchange(&mut writer, P9Msg::TRemove { tag: 12, fid: 3 }),
                P9Msg::RRemove { .. }
            ));
        });
        drop(image);
        edit_image(&path, &[FossilEdit::Snapshot(b"saved")])?;
        let image = Arc::new(WritableFossil::open(&path)?);
        std::thread::scope(|scope| {
            let mut writer = client(scope, image.clone());
            let mut other = client(scope, image.clone());
            let old = walk(&mut writer, 2, "note");
            walk(&mut other, 2, "note");
            assert!(matches!(
                exchange(
                    &mut other,
                    P9Msg::TOpen {
                        tag: 3,
                        fid: 2,
                        mode: 0
                    }
                ),
                P9Msg::ROpen { .. }
            ));
            assert_eq!(
                exchange(
                    &mut other,
                    P9Msg::TRead {
                        tag: 4,
                        fid: 2,
                        offset: 0,
                        count: 64
                    }
                ),
                P9Msg::RRead {
                    tag: 4,
                    data: b"persist".to_vec()
                }
            );
            assert!(matches!(
                exchange(&mut writer, P9Msg::TRemove { tag: 5, fid: 2 }),
                P9Msg::RRemove { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut writer,
                    P9Msg::TWalk {
                        tag: 6,
                        fid: 1,
                        new_fid: 2,
                        names: std::vec![]
                    }
                ),
                P9Msg::RWalk { .. }
            ));
            let new = match exchange(
                &mut writer,
                P9Msg::TCreate {
                    tag: 7,
                    fid: 2,
                    name: "note".into(),
                    mode: 2,
                    perm: 0o644,
                },
            ) {
                P9Msg::RCreate { qid, .. } => qid,
                reply => panic!("create failed: {reply:?}"),
            };
            assert_ne!(old.path, new.path);
            assert!(matches!(
                exchange(
                    &mut other,
                    P9Msg::TRead {
                        tag: 8,
                        fid: 2,
                        offset: 0,
                        count: 64
                    }
                ),
                P9Msg::RError { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut other,
                    P9Msg::TAttach {
                        tag: 9,
                        fid: 3,
                        afid: NOFID,
                        uname: "adm".into(),
                        aname: "snapshot/saved".into()
                    }
                ),
                P9Msg::RAttach { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut other,
                    P9Msg::TWalk {
                        tag: 10,
                        fid: 3,
                        new_fid: 4,
                        names: std::vec!["note".into()]
                    }
                ),
                P9Msg::RWalk { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut other,
                    P9Msg::TOpen {
                        tag: 11,
                        fid: 4,
                        mode: 1
                    }
                ),
                P9Msg::RError { .. }
            ));
            assert!(matches!(
                exchange(
                    &mut other,
                    P9Msg::TOpen {
                        tag: 12,
                        fid: 4,
                        mode: 0
                    }
                ),
                P9Msg::ROpen { .. }
            ));
            assert_eq!(
                exchange(
                    &mut other,
                    P9Msg::TRead {
                        tag: 13,
                        fid: 4,
                        offset: 0,
                        count: 64
                    }
                ),
                P9Msg::RRead {
                    tag: 13,
                    data: b"persist".to_vec()
                }
            );
        });
        Ok(())
    }
}
