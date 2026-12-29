use alloc::vec::Vec;
use cmd::syscall;
use core::cell::Cell;
use plan9_servers::{
    p9server::{run_connection_with, P9Connection, P9Transport, ServerError},
    tree::{
        ext4::IMAGE_SIZE,
        snapshot::{snapshot_size, HEADER_SIZE},
        FileMode, Tree,
    },
    P9Msg,
};

const LEGACY_LIMIT: usize = 256 * 1024;
const ORCLOSE: u8 = 0x40;
const OTRUNC: u8 = 0x10;

pub(super) struct Backing {
    file: i64,
    lease: i64,
}

impl Backing {
    pub(super) fn open(path: *const u8) -> Result<Self, &'static str> {
        let file = syscall::open(path, syscall::ORDWR);
        if file < 3 {
            if file >= 0 {
                syscall::close(file);
            }
            return Err("cannot open backing file");
        }
        let mut backing = Self { file, lease: -1 };
        let mut stat = [0; 512];
        let size = syscall::fstat(file, &mut stat);
        if size < 43
            || stat[2..4] != (b'/' as u16).to_le_bytes()
            || stat[8] != 0
            || u32::from_le_bytes(stat[21..25].try_into().unwrap()) & 0o777 != 0o600
        {
            return Err("backing file must be a private local root file with mode 0600");
        }
        let qid = i64::from_le_bytes(stat[13..21].try_into().unwrap());
        let prefix = b"#s/ramfs-backing-";
        let mut path = [0; 48];
        path[..prefix.len()].copy_from_slice(prefix);
        let mut digits = [0; 24];
        let name = cmd::itoa(qid, &mut digits).as_bytes();
        path[prefix.len()..prefix.len() + name.len()].copy_from_slice(name);
        backing.lease = syscall::create3(
            path.as_ptr(),
            syscall::OWRITE | syscall::OEXCL | u32::from(ORCLOSE),
            0o600,
        );
        if backing.lease < 3 {
            return Err("cannot acquire backing file lease");
        }
        Ok(backing)
    }

    pub(super) fn keeps(&self, fd: i64) -> bool {
        fd == self.file || fd == self.lease
    }

    pub(super) fn restore(&self, tree: &Tree) -> Result<(), &'static str> {
        let mut stat = [0; 512];
        if syscall::fstat(self.file, &mut stat) < 43 {
            return Err("cannot stat backing image");
        }
        let length = u64::from_le_bytes(stat[33..41].try_into().unwrap());
        if length == 0 {
            return self
                .save(tree, &mut Vec::new())
                .map_err(|_| "cannot initialize EXT4 image");
        }
        if length > IMAGE_SIZE as u64 {
            return Err("backing image exceeds capacity");
        }
        let length = length as usize;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| "cannot allocate backing image")?;
        bytes.resize(length, 0);
        if syscall::pread(self.file, &mut bytes, 0) != length as i64 {
            return Err("incomplete backing image");
        }
        if length == IMAGE_SIZE {
            return tree
                .restore_ext4(&bytes, super::MAX_FILE_SIZE)
                .map_err(|_| "unsupported EXT4 backing image");
        }
        let legacy = bytes
            .get(..HEADER_SIZE)
            .and_then(|header| header.try_into().ok())
            .and_then(|header| snapshot_size(header).ok())
            .filter(|&size| size <= length && size <= LEGACY_LIMIT)
            .ok_or("unsupported backing image")?;
        tree.restore_snapshot(&bytes[..legacy], super::MAX_FILE_SIZE)
            .map_err(|_| "invalid legacy backing image")?;
        self.save(tree, &mut bytes)
            .map_err(|_| "cannot migrate legacy image to EXT4")
    }

    fn save(&self, tree: &Tree, image: &mut Vec<u8>) -> Result<(), ServerError> {
        tree.write_ext4(image).map_err(|_| ServerError::NoSpace)?;
        // The local root writes a range in one operation under the node lock.
        if syscall::pwrite(self.file, image, 0) == image.len() as i64 {
            Ok(())
        } else {
            Err(ServerError::IoError)
        }
    }

    pub(super) fn serve(
        &self,
        mut connection: P9Connection,
        tree: &Tree,
    ) -> Result<(), &'static str> {
        let failed = Cell::new(false);
        let mut transport = Transport { failed: &failed };
        let mut snapshot = Vec::new();
        run_connection_with(&mut transport, &mut connection, |server, message| {
            // Persist explicit 9P mutations. Remove-on-close can also fire
            // when the transport disappears, when no reply can be sent.
            match &message {
                P9Msg::TOpen { mode, .. } if mode & ORCLOSE != 0 => {
                    return Err("remove-on-close is unavailable on persistent ramfs".into());
                }
                P9Msg::TCreate { mode, .. } if mode & u32::from(ORCLOSE) != 0 => {
                    return Err("remove-on-close is unavailable on persistent ramfs".into());
                }
                P9Msg::TCreate { perm, .. } if perm & FileMode::EXCL != 0 => {
                    return Err("exclusive mode is unavailable on EXT4 ramfs".into());
                }
                P9Msg::TWStat { stat, .. }
                    if stat.mode != u32::MAX && stat.mode & FileMode::EXCL != 0 =>
                {
                    return Err("exclusive mode is unavailable on EXT4 ramfs".into());
                }
                _ => {}
            }
            let truncates = matches!(&message, P9Msg::TOpen { mode, .. } if mode & OTRUNC != 0);
            let reply = server.handle_message(message)?;
            if truncates
                || matches!(
                    reply,
                    P9Msg::RCreate { .. }
                        | P9Msg::RWrite { .. }
                        | P9Msg::RRemove { .. }
                        | P9Msg::RWStat { .. }
                )
            {
                if let Err(error) = self.save(tree, &mut snapshot) {
                    failed.set(true);
                    return Err(error);
                }
            }
            Ok(reply)
        })
        .map_err(|_| "9P transport failed")?;
        if failed.get() {
            return Err("cannot save backing snapshot");
        }
        Ok(())
    }
}

impl Drop for Backing {
    fn drop(&mut self) {
        syscall::close(self.file);
        if self.lease >= 0 {
            syscall::close(self.lease);
        }
    }
}

struct Transport<'a> {
    failed: &'a Cell<bool>,
}

impl P9Transport for Transport<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ServerError> {
        if self.failed.get() {
            return Ok(0);
        }
        super::Stdio.read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, ServerError> {
        super::Stdio.write(buf)
    }
}
