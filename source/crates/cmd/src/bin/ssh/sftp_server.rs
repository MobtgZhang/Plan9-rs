use alloc::{string::String, vec, vec::Vec};
use cmd::{syscall, DirReader};

use super::{
    common::{c_string, stat_record, File, Result},
    sftp::*,
    wire::{self, Fields, Packet},
};

const OTRUNC: u32 = 0x10;

struct Handle {
    number: u32,
    file: File,
    path: String,
    kind: Kind,
}

enum Kind {
    Access { flags: u32 },
    Directory(DirReader),
}

pub fn run() -> Result<i32> {
    let init = wire::receive(0)?.ok_or("missing SFTP initialization")?;
    let mut fields = Fields(&init);
    if fields.byte()? != INIT || fields.u32()? < 3 {
        return Err("SFTP version 3 is required".into());
    }
    let mut version = Packet::new(VERSION);
    version.u32(3);
    wire::send(1, &version.0)?;
    let mut server = Server { handles: Vec::new(), next: 0 };
    while let Some(request) = wire::receive(0)? {
        let mut fields = Fields(&request);
        let kind = fields.byte()?;
        let id = fields.u32()?;
        let reply = match server.respond(kind, id, &mut fields) {
            Ok(reply) => reply,
            Err(error) => status(id, BAD_MESSAGE, &error),
        };
        wire::send(1, &reply.0)?;
    }
    Ok(0)
}

fn reply(kind: u8, id: u32) -> Packet {
    let mut packet = Packet::new(kind);
    packet.u32(id);
    packet
}

fn status(id: u32, code: u32, text: &str) -> Packet {
    let mut packet = reply(STATUS, id);
    packet.u32(code);
    packet.string(text);
    packet.string("");
    packet
}

fn io_status(id: u32, result: i64) -> Packet {
    match result {
        n if n >= 0 => status(id, OK, "OK"),
        syscall::ENOENT => status(id, NO_FILE, "No such file"),
        syscall::EPERM => status(id, DENIED, "Permission denied"),
        _ => status(id, FAILURE, "File operation failed"),
    }
}

fn name_reply(id: u32, name: &str, attrs: &Attributes) -> Packet {
    let mut packet = reply(NAME, id);
    packet.u32(1);
    packet.string(name);
    packet.string(name);
    attrs.encode(&mut packet);
    packet
}

struct Server {
    handles: Vec<Handle>,
    next: u32,
}

impl Server {
    fn respond(&mut self, kind: u8, id: u32, f: &mut Fields<'_>) -> Result<Packet> {
        match kind {
            OPEN | OPENDIR => self.open(kind, id, f),
            CLOSE | READ | WRITE | READDIR | FSTAT | FSETSTAT => self.handle_request(kind, id, f),
            STAT | LSTAT => {
                let path = f.text()?;
                if let Ok(attrs) = path_attributes(path, kind == STAT) {
                    let mut packet = reply(ATTRS, id);
                    attrs.encode(&mut packet);
                    return Ok(packet);
                }
                let mut data = [0; 1024];
                let result = syscall::stat(c_string(path)?.as_ptr(), data.as_mut_ptr(), data.len());
                Ok(io_status(id, result.min(-1)))
            }
            REALPATH => {
                let path = canonical(f.text()?)?;
                let attrs = path_attributes(&path, true).unwrap_or_default();
                Ok(name_reply(id, &path, &attrs))
            }
            REMOVE | RMDIR => {
                let path = f.text()?;
                if path_attributes(path, false).is_ok_and(|attrs| attrs.directory() != (kind == RMDIR)) {
                    return Ok(status(id, FAILURE, "Wrong file type"));
                }
                Ok(io_status(id, syscall::remove(c_string(path)?.as_ptr())))
            }
            MKDIR => {
                let path = c_string(f.text()?)?;
                let attrs = Attributes::parse(f)?;
                let fd = syscall::create3(path.as_ptr(), syscall::OREAD | syscall::OEXCL,
                    syscall::DMDIR | attrs.mode.unwrap_or(0o755) & 0o777);
                if fd >= 0 {
                    drop(File(fd));
                }
                Ok(io_status(id, fd))
            }
            RENAME => {
                let source = c_string(f.text()?)?;
                let destination = c_string(f.text()?)?;
                Ok(io_status(id, syscall::rename(source.as_ptr(), destination.as_ptr())))
            }
            SETSTAT => {
                let path = c_string(f.text()?)?;
                let attrs = Attributes::parse(f)?;
                Ok(change_attributes(id, &attrs, |record| syscall::wstat(path.as_ptr(), record)))
            }
            READLINK => {
                let path = c_string(f.text()?)?;
                let mut data = [0; 256];
                let count = syscall::readlink(path.as_ptr(), &mut data);
                if count < 0 {
                    return Ok(io_status(id, count));
                }
                let target = core::str::from_utf8(&data[..count as usize]).map_err(|_| "invalid symlink target")?;
                Ok(name_reply(id, target, &Attributes::default()))
            }
            SYMLINK => {
                // OpenSSH's v3 extension uses target followed by link path.
                let target = c_string(f.text()?)?;
                let link = c_string(f.text()?)?;
                Ok(io_status(id, syscall::symlink(target.as_ptr(), link.as_ptr())))
            }
            _ => Ok(status(id, UNSUPPORTED, "Operation unsupported")),
        }
    }

    fn open(&mut self, kind: u8, id: u32, f: &mut Fields<'_>) -> Result<Packet> {
        let path = f.text()?;
        let raw = c_string(path)?;
        if self.handles.len() >= 64 {
            return Ok(status(id, FAILURE, "Too many open handles"));
        }

        let mut flags = 0;
        let fd = if kind == OPENDIR {
            let fd = syscall::open(raw.as_ptr(), syscall::OREAD);
            if fd >= 0 {
                let mut data = [0; 1024];
                if !Attributes::from_stat(stat_record(fd, &mut data)?).directory() {
                    drop(File(fd));
                    return Ok(status(id, FAILURE, "Not a directory"));
                }
            }
            fd
        } else {
            flags = f.u32()?;
            let attrs = Attributes::parse(f)?;
            let mut mode = match (flags & RD != 0, flags & WR != 0) {
                (true, true) => syscall::ORDWR,
                (true, false) => syscall::OREAD,
                (false, true) => syscall::OWRITE,
                _ => return Ok(status(id, BAD_MESSAGE, "Invalid open flags")),
            };
            if flags & !(RD | WR | APPEND | CREAT | TRUNC | EXCL) != 0
                || flags & (APPEND | CREAT | TRUNC) != 0 && flags & WR == 0
                || flags & EXCL != 0 && flags & CREAT == 0
            {
                return Ok(status(id, BAD_MESSAGE, "Invalid open flags"));
            }
            // Plan 9 create truncates existing files. Open first for non-exclusive
            // requests, and make creation exclusive so a racing creator is preserved.
            let create_mode = mode | syscall::OEXCL;
            if flags & TRUNC != 0 {
                mode |= OTRUNC;
            }
            if flags & EXCL != 0 {
                syscall::create3(raw.as_ptr(), create_mode, attrs.mode.unwrap_or(0o644) & 0o777)
            } else {
                let mut fd = syscall::open(raw.as_ptr(), mode);
                if fd == syscall::ENOENT && flags & CREAT != 0 {
                    fd = syscall::create3(raw.as_ptr(), create_mode, attrs.mode.unwrap_or(0o644) & 0o777);
                    if fd == syscall::EEXIST {
                        fd = syscall::open(raw.as_ptr(), mode);
                    }
                }
                fd
            }
        };
        if fd < 0 {
            return Ok(io_status(id, fd));
        }
        self.next = self.next.checked_add(1).ok_or("handle space exhausted")?;
        self.handles.push(Handle {
            number: self.next,
            file: File(fd),
            path: path.into(),
            kind: if kind == OPENDIR { Kind::Directory(DirReader::new(fd)) } else { Kind::Access { flags } },
        });
        let mut packet = reply(HANDLE, id);
        packet.string(self.next.to_be_bytes());
        Ok(packet)
    }

    fn handle_request(&mut self, kind: u8, id: u32, f: &mut Fields<'_>) -> Result<Packet> {
        let number = u32::from_be_bytes(f.string()?.try_into().map_err(|_| "invalid handle")?);
        let Some(index) = self.handles.iter().position(|entry| entry.number == number) else {
            return Ok(status(id, FAILURE, "Unknown handle"));
        };
        if kind == CLOSE {
            self.handles.swap_remove(index);
            return Ok(status(id, OK, "OK"));
        }
        let handle = &mut self.handles[index];
        let fd = handle.file.0;
        match (kind, &mut handle.kind) {
            (FSTAT, _) => {
                let mut buffer = [0; 1024];
                let mut packet = reply(ATTRS, id);
                Attributes::from_stat(stat_record(fd, &mut buffer)?).encode(&mut packet);
                Ok(packet)
            }
            (FSETSTAT, _) => {
                let attrs = Attributes::parse(f)?;
                Ok(change_attributes(id, &attrs, |record| syscall::fwstat(fd, record)))
            }
            (READ, Kind::Access { flags }) if *flags & RD != 0 => {
                let offset = f.u64()?;
                let length = (f.u32()? as usize).min(BLOCK);
                let mut bytes = vec![0; length];
                let count = syscall::pread(fd, &mut bytes, offset);
                match count {
                    0 if length != 0 => Ok(status(id, EOF, "End of file")),
                    n if n < 0 => Ok(io_status(id, n)),
                    n => {
                        let mut packet = reply(DATA, id);
                        packet.string(&bytes[..n as usize]);
                        Ok(packet)
                    }
                }
            }
            (WRITE, Kind::Access { flags }) if *flags & WR != 0 => {
                let mut offset = f.u64()?;
                let mut bytes = f.string()?;
                if *flags & APPEND != 0 {
                    let mut buffer = [0; 1024];
                    offset = Attributes::from_stat(stat_record(fd, &mut buffer)?).size.unwrap_or(0);
                }
                while !bytes.is_empty() {
                    let count = syscall::pwrite(fd, bytes, offset);
                    if count <= 0 {
                        return Ok(io_status(id, count.min(-1)));
                    }
                    offset = offset.checked_add(count as u64).ok_or("invalid write offset")?;
                    bytes = &bytes[count as usize..];
                }
                Ok(status(id, OK, "OK"))
            }
            (READDIR, Kind::Directory(reader)) => {
                let mut packet = reply(NAME, id);
                packet.u32(0);
                let mut count: u32 = 0;
                while count < 32 {
                    let Some(name) = reader.next_name() else { break };
                    let Ok(name) = core::str::from_utf8(name) else { continue };
                    let attrs = path_attributes(&join(&handle.path, name), false).unwrap_or_default();
                    packet.string(name);
                    packet.string(name);
                    attrs.encode(&mut packet);
                    count += 1;
                }
                if count == 0 {
                    return Ok(status(id, EOF, "End of directory"));
                }
                packet.0[5..9].copy_from_slice(&count.to_be_bytes());
                Ok(packet)
            }
            _ => Ok(status(id, DENIED, "Invalid handle access")),
        }
    }
}

fn change_attributes(id: u32, attrs: &Attributes, apply: impl FnOnce(&[u8]) -> i64) -> Packet {
    if attrs.ownership {
        return status(id, UNSUPPORTED, "Changing ownership is unsupported");
    }
    // Empty strings and all-ones numeric fields are the 9P wstat no-change values.
    let mut record = [0xff; 49];
    record[..2].copy_from_slice(&47u16.to_le_bytes());
    record[41..].fill(0);
    if let Some(mode) = attrs.mode {
        record[21..25].copy_from_slice(&(mode & 0o777).to_le_bytes());
    }
    if let Some((atime, mtime)) = attrs.times {
        record[25..29].copy_from_slice(&atime.to_le_bytes());
        record[29..33].copy_from_slice(&mtime.to_le_bytes());
    }
    if let Some(size) = attrs.size {
        record[33..41].copy_from_slice(&size.to_le_bytes());
    }
    io_status(id, apply(&record))
}
