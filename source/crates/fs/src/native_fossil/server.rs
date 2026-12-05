use super::{meta_records, DirectoryRecord, FossilNode, FossilReader, DIR_MODE};
use plan9_common::error::Error;
use plan9_servers::{NetQid, P9Codec, P9Msg, Stat};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::vec::Vec;

const MAX_MSIZE: usize = 64 * 1024;
const MIN_MSIZE: usize = 256;
const IO_HEADER: usize = 24;
const MAX_FIDS: usize = 1024;
const MAX_WALK: usize = 16;
const MAX_DEPTH: usize = 256;
const NOTAG: u16 = u16::MAX;
const NOFID: u32 = u32::MAX;

pub fn serve(reader: FossilReader<'_>, mut stream: impl Read + Write) -> io::Result<()> {
    let mut session = Session {
        reader,
        fids: BTreeMap::new(),
        msize: MAX_MSIZE,
        versioned: false,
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
            .and_then(|request| session.request(tag, request));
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
    reader: FossilReader<'a>,
    fids: BTreeMap<u32, Fid>,
    msize: usize,
    versioned: bool,
}

struct Fid {
    path: Arc<Path>,
    open: Option<DirectoryPosition>,
}

struct Path {
    node: FossilNode,
    parent: Option<Arc<Path>>,
    depth: usize,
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

impl Session<'_> {
    fn request(&mut self, tag: u16, request: P9Msg) -> Result<P9Msg> {
        use P9Msg::*;
        if let TVersion { msize, version, .. } = request {
            if tag != NOTAG || (msize as usize) < MIN_MSIZE {
                return Err("invalid version request");
            }
            self.fids.clear();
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
                let path = self.attach_path(&aname)?;
                let qid = qid(&path.node);
                self.fids.insert(fid, Fid { path, open: None });
                Ok(RAttach { tag, qid })
            }
            TWalk {
                fid,
                new_fid,
                names,
                ..
            } => self.walk(tag, fid, new_fid, &names),
            TOpen { fid, mode, .. } => {
                let entry = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                if entry.open.is_some() {
                    return Err("fid already open");
                }
                if !matches!(mode, 0 | 3) {
                    return Err(Error::Erofs.strerror());
                }
                let node = &entry.path.node;
                if mode == 3 && node.is_dir() {
                    return Err(Error::Eisdir.strerror());
                }
                permit(node, if mode == 3 { 1 } else { 4 })?;
                entry.open = Some(DirectoryPosition::default());
                Ok(ROpen {
                    tag,
                    qid: qid(node),
                    iounit: (self.msize - IO_HEADER) as u32,
                })
            }
            TRead {
                fid, offset, count, ..
            } => {
                let count = (count as usize).min(self.msize - IO_HEADER);
                let entry = self.fids.get_mut(&fid).ok_or("unknown fid")?;
                let position = entry.open.as_mut().ok_or("fid not open")?;
                let node = &entry.path.node;
                let data = if node.is_dir() {
                    read_directory(&mut self.reader, node, position, offset, count)?
                } else {
                    let mut data = std::vec![0; count];
                    let read = self
                        .reader
                        .read(node, offset, &mut data)
                        .map_err(|error| error.strerror())?;
                    data.truncate(read);
                    data
                };
                Ok(RRead { tag, data })
            }
            TStat { fid, .. } => {
                let node = &self.fids.get(&fid).ok_or("unknown fid")?.path.node;
                Ok(RStat {
                    tag,
                    stat: stat(node)?,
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
        if fid == NOFID || self.fids.contains_key(&fid) {
            return Err("fid already in use or reserved");
        }
        if self.fids.len() >= MAX_FIDS {
            return Err("too many fids");
        }
        Ok(())
    }

    fn attach_path(&mut self, name: &str) -> Result<Arc<Path>> {
        let name = match name {
            "" => "active",
            "main" => "/",
            name => name.strip_prefix("main/").unwrap_or(name),
        };
        let mut path = Arc::new(Path {
            node: self.reader.root.clone(),
            parent: None,
            depth: 0,
        });
        for name in name.split('/').filter(|part| !part.is_empty()) {
            path = self.step(&path, name)?;
        }
        if !path.node.is_dir() {
            return Err(Error::Enotdir.strerror());
        }
        Ok(Arc::new(Path {
            node: path.node.clone(),
            parent: None,
            depth: 0,
        }))
    }

    fn step(&mut self, path: &Arc<Path>, name: &str) -> Result<Arc<Path>> {
        if !path.node.is_dir() {
            return Err(Error::Enotdir.strerror());
        }
        permit(&path.node, 1)?;
        match name {
            "." => Ok(path.clone()),
            ".." => Ok(path.parent.as_ref().unwrap_or(path).clone()),
            _ if name.is_empty() || name.contains(['/', '\0']) => Err("invalid walk element"),
            _ if path.depth >= MAX_DEPTH => Err("walk path too deep"),
            _ => {
                let node = self
                    .reader
                    .find(&path.node, name.as_bytes())
                    .map_err(|error| error.strerror())?;
                Ok(Arc::new(Path {
                    node,
                    parent: Some(path.clone()),
                    depth: path.depth + 1,
                }))
            }
        }
    }

    fn walk(
        &mut self,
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
        let mut qids = Vec::with_capacity(names.len());
        for name in names {
            match self.step(&path, name) {
                Ok(next) => {
                    path = next;
                    qids.push(qid(&path.node));
                }
                Err(error) if qids.is_empty() => return Err(error),
                Err(_) => return Ok(P9Msg::RWalk { tag, qids }),
            }
        }
        self.fids.insert(new_fid, Fid { path, open: None });
        Ok(P9Msg::RWalk { tag, qids })
    }
}

fn permit(node: &FossilNode, bits: u32) -> Result<()> {
    if node.mode & bits == bits {
        Ok(())
    } else {
        Err(Error::Eacces.strerror())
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

fn stat(node: &FossilNode) -> Result<Stat> {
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
        uid: text(&node.uid)?,
        gid: text(&node.gid)?,
        muid: text(&node.muid)?,
        ..Stat::default()
    })
}

fn read_directory(
    reader: &mut FossilReader<'_>,
    node: &FossilNode,
    position: &mut DirectoryPosition,
    offset: u64,
    count: usize,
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
            let bytes = P9Codec.encode_stat(&stat(&child)?)?;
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
