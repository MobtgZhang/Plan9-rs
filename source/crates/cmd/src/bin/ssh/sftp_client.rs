use alloc::{format, string::String, vec, vec::Vec};
use cmd::{passwd_cmd, syscall};

use super::{
    common::{c_string, create, pipe, write_all, File, Result},
    sftp::*,
    wire::{self, Fields, Packet},
};

pub struct Options<'a> {
    pub forwarded: Vec<&'a str>,
    pub operands: &'a [&'a str],
}

impl<'a> Options<'a> {
    pub fn parse(mut args: &'a [&'a str]) -> Result<Self> {
        let mut forwarded = Vec::new();
        while let Some((&arg, tail)) = args.split_first() {
            match arg {
                "--" => { args = tail; break; }
                "-P" | "-p" | "-F" | "-i" | "-o" => {
                    let (&value, remaining) = tail.split_first().ok_or("missing SSH option value")?;
                    forwarded.extend_from_slice(&[if arg == "-P" { "-p" } else { arg }, value]);
                    args = remaining;
                }
                _ if arg.starts_with('-') => return Err(format!("unsupported option {arg}")),
                _ => break,
            }
        }
        Ok(Self { forwarded, operands: args })
    }
}

pub struct Client {
    child: i32,
    io: Option<File>,
    id: u32,
}

impl Client {
    pub fn open(destination: &str, options: &[&str]) -> Result<Self> {
        if destination.is_empty() || destination.starts_with('-') {
            return Err("invalid SSH destination".into());
        }
        let (io, peer) = pipe()?;
        let console = if passwd_cmd::stdin_is_console() {
            let fd = syscall::dup(0);
            if fd < 0 {
                return Err("cannot duplicate authentication console".into());
            }
            Some(File(fd))
        } else {
            None
        };
        let console_number = console.as_ref().map(|fd| format!("{}", fd.0));
        let program = c_string("/usr/bin/ssh")?;
        let mut arguments = vec!["ssh", "-T", "-s"];
        arguments.extend_from_slice(options);
        if let Some(number) = console_number.as_deref() {
            arguments.extend_from_slice(&["--console-fd", number]);
        }
        arguments.extend_from_slice(&["--", destination, "sftp"]);
        let arguments = arguments.into_iter().map(c_string).collect::<Result<Vec<_>>>()?;
        let mut pointers = arguments.iter().map(|arg| arg.as_ptr()).collect::<Vec<_>>();
        pointers.push(core::ptr::null());
        let child = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG);
        if child < 0 {
            return Err("cannot start SSH transport".into());
        }
        if child == 0 {
            drop(io);
            if syscall::dup2(peer.0, 0) >= 0 && syscall::dup2(peer.0, 1) >= 0 {
                drop(peer);
                syscall::exec(program.as_ptr(), pointers.as_ptr());
            }
            syscall::write_all(2, b"sftp: cannot start /usr/bin/ssh\n");
            syscall::exit(127);
        }
        drop(peer);
        drop(console);
        let client = Self { child: child as i32, io: Some(io), id: 0 };
        let mut init = Packet::new(INIT);
        init.u32(3);
        wire::send(client.fd(), &init.0)?;
        let bytes = client.receive()?;
        let mut fields = Fields(&bytes);
        if fields.byte()? != VERSION || fields.u32()? != 3 {
            return Err("server did not negotiate SFTP version 3".into());
        }
        Ok(client)
    }

    pub fn finish(mut self) -> Result<()> {
        let result = syscall::pipe_shutdown_write(self.fd());
        if result < 0 {
            return Err("cannot close SFTP input stream".into());
        }
        // Let ssh receive and relay the server's exit status.
        let mut buffer = [0; 256];
        while syscall::read(self.fd(), buffer.as_mut_ptr(), buffer.len()) > 0 {}
        self.io.take();
        let code = syscall::wait(self.child);
        self.child = 0;
        if code != 0 {
            return Err(format!("SSH transport exited with status {code}"));
        }
        Ok(())
    }

    fn fd(&self) -> i64 {
        self.io.as_ref().unwrap().0
    }

    fn receive(&self) -> Result<Vec<u8>> {
        wire::receive(self.fd())?.ok_or_else(|| "SFTP connection closed".into())
    }

    fn request(&mut self, kind: u8, fields: impl FnOnce(&mut Packet)) -> Result<Vec<u8>> {
        self.id = self.id.wrapping_add(1);
        let mut packet = Packet::new(kind);
        packet.u32(self.id);
        fields(&mut packet);
        wire::send(self.fd(), &packet.0)?;
        let reply = self.receive()?;
        if Fields(reply.get(1..).ok_or("missing SFTP reply")?).u32()? != self.id {
            return Err("SFTP response ID does not match request".into());
        }
        Ok(reply)
    }

    fn response<'a>(&self, reply: &'a [u8], expected: u8) -> Result<Fields<'a>> {
        let mut fields = Fields(&reply[5..]);
        if reply[0] == expected {
            if expected != STATUS || fields.u32()? == OK {
                return Ok(fields);
            }
            fields = Fields(&reply[5..]);
        }
        if reply[0] == STATUS {
            let code = fields.u32()?;
            let message = fields.text()?;
            return Err(format!("SFTP status {code}: {message}"));
        }
        Err("unexpected SFTP response".into())
    }

    fn status_is(reply: &[u8], code: u32) -> bool {
        reply[0] == STATUS && Fields(&reply[5..]).u32() == Ok(code)
    }

    pub fn attrs(&mut self, path: &str, follow: bool) -> Result<Option<Attributes>> {
        let reply = self.request(if follow { STAT } else { LSTAT }, |p| p.string(path))?;
        if Self::status_is(&reply, NO_FILE) {
            return Ok(None);
        }
        Attributes::parse(&mut self.response(&reply, ATTRS)?).map(Some)
    }

    pub fn realpath(&mut self, path: &str) -> Result<String> {
        let reply = self.request(REALPATH, |p| p.string(path))?;
        let mut fields = self.response(&reply, NAME)?;
        if fields.u32()? != 1 {
            return Err("invalid SFTP realpath response".into());
        }
        Ok(fields.text()?.into())
    }

    pub fn mkdir(&mut self, path: &str, mode: u32) -> Result<()> {
        let attrs = Attributes { mode: Some(mode), ..Default::default() };
        let reply = self.request(MKDIR, |p| { p.string(path); attrs.encode(p); })?;
        self.response(&reply, STATUS)?;
        Ok(())
    }

    pub fn chmod(&mut self, path: &str, mode: u32) -> Result<()> {
        let attrs = Attributes { mode: Some(mode), ..Default::default() };
        let reply = self.request(SETSTAT, |p| { p.string(path); attrs.encode(p); })?;
        self.response(&reply, STATUS)?;
        Ok(())
    }

    pub fn path_action(&mut self, kind: u8, path: &str, second: Option<&str>) -> Result<()> {
        let reply = self.request(kind, |p| {
            p.string(path);
            if let Some(second) = second {
                p.string(second);
            }
        })?;
        self.response(&reply, STATUS)?;
        Ok(())
    }

    pub fn list(&mut self, path: &str, mut entry: impl FnMut(&str, &Attributes) -> Result<()>) -> Result<()> {
        let reply = self.request(OPENDIR, |p| p.string(path))?;
        let handle = self.response(&reply, HANDLE)?.string()?.to_vec();
        let result = (|| {
            loop {
                let reply = self.request(READDIR, |p| p.string(&handle))?;
                if Self::status_is(&reply, EOF) {
                    return Ok(());
                }
                let mut fields = self.response(&reply, NAME)?;
                let count = fields.u32()?;
                if count == 0 {
                    return Err("empty SFTP directory response".into());
                }
                for _ in 0..count {
                    let name = fields.text()?;
                    fields.string()?;
                    let attrs = Attributes::parse(&mut fields)?;
                    entry(name, &attrs)?;
                }
            }
        })();
        result.and(self.close(&handle))
    }

    pub fn file(&mut self, path: &str, flags: u32, mode: u32, run: impl FnOnce(&mut Self, &[u8]) -> Result<()>) -> Result<()> {
        let attrs = Attributes { mode: Some(mode), ..Default::default() };
        let reply = self.request(OPEN, |p| {
            p.string(path);
            p.u32(flags);
            attrs.encode(p);
        })?;
        let handle = self.response(&reply, HANDLE)?.string()?.to_vec();
        let result = run(self, &handle);
        result.and(self.close(&handle))
    }

    pub fn fattrs(&mut self, handle: &[u8]) -> Result<Attributes> {
        let reply = self.request(FSTAT, |p| p.string(handle))?;
        Attributes::parse(&mut self.response(&reply, ATTRS)?)
    }

    pub fn read(&mut self, handle: &[u8], mut consume: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let mut offset = 0u64;
        loop {
            let reply = self.request(READ, |p| {
                p.string(handle);
                p.u64(offset);
                p.u32(BLOCK as u32);
            })?;
            if Self::status_is(&reply, EOF) {
                return Ok(());
            }
            let bytes = self.response(&reply, DATA)?.string()?;
            if bytes.is_empty() || bytes.len() > BLOCK {
                return Err("invalid SFTP read response".into());
            }
            consume(bytes)?;
            offset = offset.checked_add(bytes.len() as u64).ok_or("file offset overflow")?;
        }
    }

    pub fn write(&mut self, handle: &[u8], offset: u64, bytes: &[u8]) -> Result<()> {
        let reply = self.request(WRITE, |p| {
            p.string(handle);
            p.u64(offset);
            p.string(bytes);
        })?;
        self.response(&reply, STATUS)?;
        Ok(())
    }

    fn close(&mut self, handle: &[u8]) -> Result<()> {
        let reply = self.request(CLOSE, |p| p.string(handle))?;
        self.response(&reply, STATUS)?;
        Ok(())
    }

    pub fn put(&mut self, local: &str, remote: &str) -> Result<()> {
        let attrs = path_attributes(local, true)?;
        if attrs.directory() {
            return Err("source is a directory".into());
        }
        let file = File::open(local, syscall::OREAD)?;
        self.file(remote, WR | CREAT | TRUNC, 0o600, |client, handle| {
            let mut bytes = vec![0; BLOCK];
            let mut offset = 0;
            loop {
                let count = syscall::read(file.0, bytes.as_mut_ptr(), bytes.len());
                if count < 0 {
                    return Err(format!("cannot read {local}"));
                }
                if count == 0 {
                    return Ok(());
                }
                client.write(handle, offset, &bytes[..count as usize])?;
                offset += count as u64;
            }
        })
    }

    pub fn get(&mut self, remote: &str, local: &str) -> Result<()> {
        self.file(remote, RD, 0, |client, handle| {
            if client.fattrs(handle)?.directory() {
                return Err("remote source is a directory".into());
            }
            let mut nonce = [0; 8];
            super::common::random(&mut nonce)?;
            let temporary = format!("{local}.sftp-{:016x}", u64::from_ne_bytes(nonce));
            let name = c_string(&temporary)?;
            let target = c_string(local)?;
            let file = create(&temporary, syscall::OWRITE | syscall::OEXCL, 0o600)?;
            let result = client.read(handle, |bytes| write_all(file.0, bytes)).and_then(|()| {
                let mut status = syscall::rename(name.as_ptr(), target.as_ptr());
                if status == syscall::ENOTSUP {
                    // The native root filesystem renames entries within their
                    // directory through wstat on the completed temporary file.
                    let basename = local.rsplit('/').next().unwrap_or_default().as_bytes();
                    let mut record = vec![0xff; 49 + basename.len()];
                    record[..2].copy_from_slice(&((47 + basename.len()) as u16).to_le_bytes());
                    record[41..43].copy_from_slice(&(basename.len() as u16).to_le_bytes());
                    record[43..43 + basename.len()].copy_from_slice(basename);
                    record[43 + basename.len()..].fill(0);
                    status = syscall::fwstat(file.0, &record);
                }
                if status < 0 {
                    return Err(format!("cannot install {local} (error {status})"));
                }
                Ok(())
            });
            drop(file);
            if result.is_err() {
                syscall::remove(name.as_ptr());
            }
            result
        })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.io.take();
        if self.child != 0 {
            if let Ok(ctl) = File::open(&format!("/proc/{}/ctl", self.child), syscall::OWRITE) {
                let _ = write_all(ctl.0, b"kill");
            }
            syscall::wait(self.child);
        }
    }
}
