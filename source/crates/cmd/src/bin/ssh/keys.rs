use alloc::{format, string::String};
use cmd::{passwd, syscall};
use sunset::{
    ed25519_dalek::SigningKey,
    ssh_key::{private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData}, public::Ed25519PublicKey, HashAlg, LineEnding, PrivateKey, PublicKey},
    SignKey,
};
use zeroize::Zeroizing;

use super::common::{c_string, create, random, read_contents, read_optional_file, secure, write_all, File, Result};

pub const HOST_KEY: &str = "/etc/ssh/ssh_host_ed25519_key";
const HOST_SEED: &str = "/etc/ssh/host_ed25519.seed";

pub fn host_key() -> Result<SignKey> {
    let name = c_string(HOST_KEY)?;
    let fd = syscall::open(name.as_ptr(), syscall::OREAD | syscall::OCEXEC);
    let key = match fd {
        syscall::ENOENT => {
            let legacy_name = c_string(HOST_SEED)?;
            let legacy = syscall::open(legacy_name.as_ptr(), syscall::OREAD | syscall::OCEXEC);
            let seed = match legacy {
                syscall::ENOENT => new_seed()?,
                fd if fd >= 0 => {
                    let file = File(fd);
                    secure(&file, "root", 0o077, false)?;
                    let bytes = Zeroizing::new(read_contents(&file, HOST_SEED, 32)?);
                    Zeroizing::new(bytes.as_slice().try_into().map_err(|_| "invalid legacy host seed length")?)
                }
                _ => return Err("cannot open legacy host seed".into()),
            };
            let key = make_key(&seed, "Plan9-rs host")?;
            save_private(HOST_KEY, &key)?;
            key
        }
        fd if fd >= 0 => load_private(File(fd), HOST_KEY, "root")?,
        _ => return Err(format!("cannot open {HOST_KEY}")),
    };
    save_public_if_missing(HOST_KEY, key.public_key())?;
    SignKey::try_from(key).map_err(|_| "unsupported host key".into())
}

pub fn read_private(path: &str) -> Result<PrivateKey> {
    let account = passwd::lookup_uid(syscall::getuid() as u32).ok_or("cannot find local account")?;
    load_private(File::open(path, syscall::OREAD)?, path, account.name_str())
}

fn load_private(file: File, path: &str, owner: &str) -> Result<PrivateKey> {
    secure(&file, owner, 0o077, false).map_err(|error| format!("{path}: {error}"))?;
    let bytes = Zeroizing::new(read_contents(&file, path, 16 * 1024)?);
    PrivateKey::from_openssh(&*bytes).map_err(|error| format!("{path}: {error}"))
}

pub fn generate(path: &str, comment: &str) -> Result<()> {
    if read_optional_file(&format!("{path}.pub"), 16 * 1024)?.is_some() {
        return Err(format!("{path}.pub already exists"));
    }
    let key = make_key(&*new_seed()?, comment)?;
    save_private(path, &key)?;
    if let Err(error) = save_public_if_missing(path, key.public_key()) {
        syscall::remove(c_string(path)?.as_ptr());
        return Err(error);
    }
    cmd::outln(&format!("{} {path}", key.public_key().fingerprint(HashAlg::Sha256)));
    Ok(())
}

fn new_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0; 32]);
    random(&mut *seed)?;
    Ok(seed)
}

fn make_key(seed: &[u8; 32], comment: &str) -> Result<PrivateKey> {
    if comment.contains(['\r', '\n', '\0']) {
        return Err("invalid key comment".into());
    }
    let key = SigningKey::from_bytes(seed);
    let pair = Ed25519Keypair {
        public: Ed25519PublicKey(key.verifying_key().to_bytes()),
        private: Ed25519PrivateKey::from_bytes(seed),
    };
    PrivateKey::new(KeypairData::Ed25519(pair), comment)
        .map_err(|error| format!("cannot create Ed25519 key: {error}"))
}

fn save_private(path: &str, key: &PrivateKey) -> Result<()> {
    let contents = key.to_openssh(LineEnding::LF).map_err(|_| "cannot encode private key")?;
    save_new(path, contents.as_bytes(), 0o600)
}

fn save_public_if_missing(path: &str, key: &PublicKey) -> Result<()> {
    let public_path = format!("{path}.pub");
    if let Some(existing) = read_optional_file(&public_path, 16 * 1024)? {
        let existing = core::str::from_utf8(&existing).map_err(|_| "invalid public key file")?;
        let existing = PublicKey::from_openssh(existing.trim()).map_err(|_| "invalid public key file")?;
        if existing.key_data() != key.key_data() {
            return Err(format!("{public_path} does not match the private key"));
        }
        return Ok(());
    }
    let public = public_line(key)?;
    save_new(&public_path, public.as_bytes(), 0o644)
}

pub fn public_line(key: &PublicKey) -> Result<String> {
    let encoded = key.to_openssh().map_err(|_| "cannot encode public key")?;
    Ok(format!("{encoded}\n"))
}

fn save_new(path: &str, contents: &[u8], mode: u32) -> Result<()> {
    let file = create(path, syscall::OWRITE | syscall::OEXCL, mode)?;
    if let Err(error) = write_all(file.0, contents) {
        syscall::remove(c_string(path)?.as_ptr());
        return Err(error);
    }
    Ok(())
}
