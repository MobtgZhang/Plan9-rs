use super::random;
use plan9_userspace::auth::p9sk1::{read_key_file, Credential, KeyFile};
use std::ffi::{CStr, CString};
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) struct KeyStore {
    parent: PathBuf,
    name: CString,
    directory: File,
    keys: RwLock<Arc<KeyFile>>,
}

impl KeyStore {
    pub(super) fn open(file: impl AsRef<Path>) -> io::Result<Self> {
        let file = file.as_ref();
        let parent = fs::canonicalize(
            file.parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
        )?;
        let name = file
            .file_name()
            .ok_or_else(|| io::Error::other("key file has no name"))?;
        let name = CString::new(name.as_bytes())?;
        let directory = File::open(&parent)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir()
            || metadata.mode() & 0o022 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "key directory must be owned and writable only by the server user",
            ));
        }
        match directory.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another process is serving the key directory",
                ))
            }
            Err(TryLockError::Error(error)) => return Err(error),
        }
        let keys = read_key_file(open_entry(
            &directory,
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK,
        )?)?;
        Ok(Self {
            parent,
            name,
            directory,
            keys: RwLock::new(Arc::new(keys)),
        })
    }

    pub(super) fn snapshot(&self) -> io::Result<Arc<KeyFile>> {
        self.keys
            .read()
            .map(|keys| Arc::clone(&keys))
            .map_err(|_| io::Error::other("key store unavailable"))
    }

    pub(super) fn replace(
        &self,
        user: &str,
        previous: &KeyFile,
        replacement: Credential,
        secret: Option<Zeroizing<[u8; 32]>>,
    ) -> io::Result<bool> {
        let mut keys = self
            .keys
            .write()
            .map_err(|_| io::Error::other("key store unavailable"))?;
        let Some((current, old)) = keys.keys.get(user).zip(previous.keys.get(user)) else {
            return Ok(false);
        };
        if !equal(current.des.as_deref(), old.des.as_deref())
            || !equal(current.aes.as_deref(), old.aes.as_deref())
            || !equal(
                keys.secrets.get(user).map(|secret| &**secret),
                previous.secrets.get(user).map(|secret| &**secret),
            )
        {
            return Ok(false);
        }

        let parent = fs::metadata(&self.parent)?;
        let locked = self.directory.metadata()?;
        if (parent.dev(), parent.ino()) != (locked.dev(), locked.ino())
            || parent.mode() & 0o022 != 0
            || parent.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "key directory changed",
            ));
        }

        let nonce = u128::from_ne_bytes(*random()?);
        let temporary = CString::new(format!(".authsrv-{nonce:032x}"))?;
        let mut file = open_entry(
            &self.directory,
            &temporary,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        let mut updated = (**keys).clone();
        updated.keys.insert(user.into(), replacement);
        if let Some(secret) = secret {
            if secret[0] == 0 {
                updated.secrets.remove(user);
            } else {
                updated.secrets.insert(user.into(), secret);
            }
        }
        let directory = self.directory.as_raw_fd();
        let result = (|| {
            write_keys(&mut file, &updated)?;
            file.sync_all()?;
            if unsafe {
                libc::renameat(directory, temporary.as_ptr(), directory, self.name.as_ptr())
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if let Err(error) = result {
            unsafe { libc::unlinkat(directory, temporary.as_ptr(), 0) };
            return Err(error);
        }
        *keys = Arc::new(updated);
        self.directory.sync_all()?;
        Ok(true)
    }
}

fn open_entry(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};

    struct Directory(PathBuf);

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn key_store_requires_a_private_writer_and_refuses_stale_updates() -> io::Result<()> {
        let nonce = u128::from_ne_bytes(*random()?);
        let path = std::env::temp_dir().join(format!("authsrv-store-{nonce:032x}"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let fixture = Directory(path);
        let path = fixture.0.join("keys");
        OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(&path)?
            .write_all(b"glenda 01020304050607\n")?;

        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o777))?;
        assert!(
            matches!(KeyStore::open(&path), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700))?;
        let alias = fixture.0.join("alias");
        symlink(&path, &alias)?;
        assert!(KeyStore::open(&alias).is_err());

        let store = KeyStore::open(&path)?;
        assert!(
            matches!(KeyStore::open(&path), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        let first = store.snapshot()?;
        let credential = |byte| Credential {
            des: Some(Zeroizing::new([byte; 7])),
            aes: None,
        };
        assert!(store.replace("glenda", &first, credential(2), None)?);
        assert!(!store.replace("glenda", &first, credential(3), None)?);
        drop(store);

        let store = KeyStore::open(&path)?;
        let after = store.snapshot()?;
        assert_eq!(after.keys["glenda"].des.as_deref(), Some(&[2; 7]));

        let renamed = Directory(fixture.0.with_extension("renamed"));
        fs::rename(&fixture.0, &renamed.0)?;
        fs::DirBuilder::new().mode(0o700).create(&fixture.0)?;
        assert!(
            matches!(store.replace("glenda", &after, credential(4), None),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(!path.exists());
        Ok(())
    }
}

fn equal<const SIZE: usize>(left: Option<&[u8; SIZE]>, right: Option<&[u8; SIZE]>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => bool::from(left.ct_eq(right)),
        (None, None) => true,
        _ => false,
    }
}

fn write_keys(output: &mut File, file: &KeyFile) -> io::Result<()> {
    let mut entries: Vec<_> = file.keys.iter().collect();
    entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    for (user, key) in entries {
        write!(output, "{user}")?;
        for bytes in [
            key.des.as_deref().map(<[u8; 7]>::as_slice),
            key.aes.as_deref().map(<[u8; 16]>::as_slice),
        ]
        .into_iter()
        .flatten()
        {
            write!(output, " ")?;
            for byte in bytes {
                write!(output, "{byte:02x}")?;
            }
        }
        if let Some(secret) = file.secrets.get(user) {
            write!(output, " secret=")?;
            for byte in secret.iter() {
                write!(output, "{byte:02x}")?;
            }
        }
        writeln!(output)?;
    }
    Ok(())
}
