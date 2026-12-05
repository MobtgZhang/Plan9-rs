use super::random;
use plan9_userspace::auth::p9sk1::{load_key_file, Credential, KeyFile};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) struct KeyStore {
    file: PathBuf,
    keys: RwLock<Arc<KeyFile>>,
}

impl KeyStore {
    pub(super) fn open(file: impl AsRef<Path>) -> io::Result<Self> {
        let file = fs::canonicalize(file)?;
        let keys = RwLock::new(Arc::new(load_key_file(&file)?));
        Ok(Self { file, keys })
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
            || !equal(keys.secrets.get(user).map(|secret| &**secret), previous.secrets.get(user).map(|secret| &**secret))
        {
            return Ok(false);
        }

        let path = self
            .file
            .parent()
            .ok_or_else(|| io::Error::other("key file has no directory"))?;
        let directory = File::open(path)?;
        let metadata = directory.metadata()?;
        if metadata.mode() & 0o022 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "key directory must be owned and writable only by the server user",
            ));
        }

        let nonce = u128::from_ne_bytes(*random()?);
        let temporary = path.join(format!(".authsrv-{nonce:032x}"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let mut updated = (**keys).clone();
        updated.keys.insert(user.into(), replacement);
        if let Some(secret) = secret {
            if secret[0] == 0 {
                updated.secrets.remove(user);
            } else {
                updated.secrets.insert(user.into(), secret);
            }
        }
        let result = (|| {
            write_keys(&mut file, &updated)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.file)
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(temporary);
            return Err(error);
        }
        *keys = Arc::new(updated);
        directory.sync_all()?;
        Ok(true)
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
