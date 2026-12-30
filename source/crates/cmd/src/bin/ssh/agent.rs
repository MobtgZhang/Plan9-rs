// Local Plan 9 agent. Private /srv entries carry the request stream and
// individual reply pipes. Only the public key and signature leave the agent.
use alloc::{format, string::String, vec::Vec};
use cmd::{env, syscall};
use sunset::{
    ed25519_dalek::{Signer, SigningKey},
    ssh_key::{HashAlg, PublicKey},
    sshwire,
    OwnedSig, SignKey,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    common::{create, pipe, protocol, random, timed_read, timed_write, write_all, File, Result},
    wire::{self, Fields, Packet},
};

const PREFIX: &str = "/srv/ssh-agent.";
const MAX_KEYS: usize = 16;
const LIMIT: usize = 16 * 1024;
const DETACH: u32 = syscall::RFPROC | syscall::RFFDG | syscall::RFNOTEG | syscall::RFNOWAIT;
const LIST: u8 = 11;
const SIGN: u8 = 13;
const ADD: u8 = 17;
const REMOVE: u8 = 18;
const CLEAR: u8 = 19;
const STOP: u8 = 30;
const SUCCESS: u8 = 6;
const FAILURE: u8 = 5;

fn nonce() -> Result<String> {
    let mut bytes = [0; 16];
    random(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_ne_bytes(bytes)))
}

fn publish(path: &str, fd: &File) -> Result<File> {
    let service = create(path, syscall::OWRITE | syscall::ORCLOSE | syscall::OEXCL, 0o600)?;
    write_all(service.0, format!("{}", fd.0).as_bytes())?;
    Ok(service)
}

fn service_path() -> Option<String> {
    let mut value = [0; 256];
    let len = env::read_value("SSH_AUTH_SOCK", &mut value)?;
    let path = core::str::from_utf8(&value[..len]).ok()?.trim_end_matches('\0');
    path.strip_prefix(PREFIX).filter(|name| valid_nonce(name))?;
    Some(path.into())
}

fn valid_nonce(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn request(mut packet: Packet) -> Result<Zeroizing<Vec<u8>>> {
    let path = service_path().ok_or("SSH_AUTH_SOCK is not set to a Plan 9 SSH agent")?;
    let server = File::open(&path, syscall::ORDWR)?;
    let nonce = nonce()?;
    let response_path = format!("{path}.reply.{nonce}");
    let (input, output) = pipe()?;
    let _published = publish(&response_path, &output)?;
    drop(output);
    let mut frame = Zeroizing::new(Vec::new());
    frame.extend_from_slice(&((32 + packet.0.len()) as u32).to_be_bytes());
    frame.extend_from_slice(nonce.as_bytes());
    frame.extend_from_slice(&packet.0);
    packet.0.zeroize();
    if frame.len() > LIMIT || timed_write(server.0, &frame, 3000)? != frame.len() {
        return Err("SSH agent request timed out".into());
    }
    let mut length = [0; 4];
    read_deadline(input.0, &mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=LIMIT).contains(&length) {
        return Err("invalid SSH agent response".into());
    }
    let mut response = Zeroizing::new(alloc::vec![0; length]);
    read_deadline(input.0, &mut response)?;
    if response[0] == FAILURE {
        return Err("SSH agent refused the request".into());
    }
    Ok(response)
}

fn read_deadline(fd: i64, mut data: &mut [u8]) -> Result<()> {
    let deadline = syscall::time(1) + 3000;
    while !data.is_empty() {
        let now = syscall::time(1);
        if now >= deadline {
            return Err("SSH agent response timed out".into());
        }
        let count = timed_read(fd, data, (deadline - now) as u64)?.filter(|&count| count > 0)
            .ok_or("SSH agent response ended or timed out")?;
        data = &mut data[count..];
    }
    Ok(())
}

pub fn list() -> Result<Vec<PublicKey>> {
    let answer = request(Packet::new(LIST))?;
    let mut fields = Fields(&answer);
    if fields.byte()? != 12 {
        return Err("invalid SSH agent identity response".into());
    }
    let count = fields.u32()? as usize;
    if count > MAX_KEYS {
        return Err("too many SSH agent identities".into());
    }
    let mut keys = Vec::new();
    for _ in 0..count {
        let blob = fields.string()?;
        let comment = fields.text()?;
        let key = PublicKey::from_bytes(blob).map_err(|_| "invalid SSH agent identity")?;
        keys.push(PublicKey::new(key.key_data().clone(), comment));
    }
    Ok(keys)
}

pub fn available() -> bool {
    service_path().is_some()
}

pub fn sign(key: &SignKey, message: &dyn sshwire::SSHEncode) -> Result<OwnedSig> {
    let public = protocol(PublicKey::try_from(&key.pubkey()))?;
    let blob = public.to_bytes().map_err(|_| "cannot encode SSH public key")?;
    let mut bytes = [0; 4096];
    let length = protocol(sshwire::write_ssh(&mut bytes, message))?;
    let mut packet = Packet::new(SIGN);
    packet.string(blob);
    packet.string(&bytes[..length]);
    let answer = request(packet)?;
    let mut fields = Fields(&answer);
    if fields.byte()? != 14 {
        return Err("invalid SSH agent signature response".into());
    }
    let raw = fields.string()?.try_into().map_err(|_| "invalid Ed25519 signature length")?;
    Ok(OwnedSig::Ed25519(raw))
}

pub fn add(key: &sunset::ssh_key::PrivateKey) -> Result<()> {
    let pair = key.key_data().ed25519().ok_or("agent supports Ed25519 keys")?;
    let mut packet = Packet::new(ADD);
    packet.string(pair.private.as_ref());
    packet.string(key.comment().as_bytes());
    success(packet)
}

pub fn remove(key: &PublicKey) -> Result<()> {
    let mut packet = Packet::new(REMOVE);
    packet.string(key.to_bytes().map_err(|_| "cannot encode public key")?);
    success(packet)
}

pub fn clear() -> Result<()> {
    success(Packet::new(CLEAR))
}

fn success(packet: Packet) -> Result<()> {
    if request(packet)?.as_slice() != [SUCCESS] {
        return Err("invalid response from SSH agent".into());
    }
    Ok(())
}

pub fn run(args: &[&str]) -> Result<i32> {
    if args == ["-k"] {
        success(Packet::new(STOP))?;
        cmd::outln("unset SSH_AUTH_SOCK; unset SSH_AGENT_PID;");
        return Ok(0);
    }
    let rc = args == ["-c"];
    if !args.is_empty() && args != ["-s"] && !rc {
        return Err("usage: ssh-agent [-s|-c|-k]".into());
    }
    let path = format!("{PREFIX}{}", nonce()?);
    let (input, output) = pipe()?;
    let (parent, child) = pipe()?;
    let pid = syscall::rfork(DETACH);
    if pid < 0 {
        return Err("cannot start SSH agent".into());
    }
    if pid == 0 {
        drop(parent);
        let published = publish(&path, &output)?;
        drop(output);
        let null = File::open("/dev/null", syscall::ORDWR)?;
        for fd in 0..=2 {
            if syscall::dup2(null.0, fd) < 0 {
                return Err("cannot detach SSH agent from console".into());
            }
        }
        drop(null);
        write_all(child.0, b"1")?;
        drop(child);
        let result = serve(&path, &input);
        drop(published);
        return result;
    }
    drop(child);
    let mut ready = [0];
    if timed_read(parent.0, &mut ready, 3000)? != Some(1) || ready != *b"1" {
        return Err("SSH agent failed to start".into());
    }
    if rc {
        cmd::outln(&format!("SSH_AUTH_SOCK={path}\nSSH_AGENT_PID={pid}"));
    } else {
        cmd::outln(&format!("SSH_AUTH_SOCK={path}; export SSH_AUTH_SOCK;\nSSH_AGENT_PID={pid}; export SSH_AGENT_PID;"));
    }
    Ok(0)
}

struct Entry {
    public: PublicKey,
    signing: SignKey,
}

fn serve(path: &str, input: &File) -> Result<i32> {
    let mut keys = Vec::new();
    while let Some(frame) = wire::receive(input.0)? {
        let frame = Zeroizing::new(frame);
        if frame.len() > LIMIT || frame.len() < 33 {
            continue;
        }
        let Ok(nonce) = core::str::from_utf8(&frame[..32]) else { continue };
        if !valid_nonce(nonce) {
            continue;
        }
        let Ok(output) = File::open(&format!("{path}.reply.{nonce}"), syscall::ORDWR) else { continue };
        let mut fields = Fields(&frame[32..]);
        let operation = fields.byte()?;
        let packet = respond(operation, &mut fields, &mut keys).unwrap_or_else(|_| Packet::new(FAILURE));
        let mut reply = Vec::new();
        reply.extend_from_slice(&(packet.0.len() as u32).to_be_bytes());
        reply.extend_from_slice(&packet.0);
        let delivered = timed_write(output.0, &reply, 3000).ok() == Some(reply.len());
        if delivered && operation == STOP && packet.0 == [SUCCESS] {
            break;
        }
    }
    Ok(0)
}

fn respond(operation: u8, fields: &mut Fields<'_>, keys: &mut Vec<Entry>) -> Result<Packet> {
    match operation {
        LIST => {
            let mut packet = Packet::new(12);
            packet.u32(keys.len() as u32);
            for entry in keys {
                packet.string(entry.public.to_bytes().map_err(|_| "cannot encode public key")?);
                packet.string(entry.public.comment().as_bytes());
            }
            Ok(packet)
        }
        ADD => {
            let seed: &[u8; 32] = fields.string()?.try_into().map_err(|_| "invalid seed length")?;
            let comment = fields.text()?;
            if comment.len() > 256 || comment.chars().any(char::is_control) {
                return Err("invalid identity comment".into());
            }
            let signing = SignKey::Ed25519(SigningKey::from_bytes(seed));
            let key = protocol(PublicKey::try_from(&signing.pubkey()))?;
            let public = PublicKey::new(key.key_data().clone(), comment);
            if let Some(entry) = keys.iter_mut().find(|entry| entry.public.key_data() == public.key_data()) {
                *entry = Entry { public, signing };
            } else if keys.len() < MAX_KEYS {
                keys.push(Entry { public, signing });
            } else {
                return Err("too many keys".into());
            }
            Ok(Packet::new(SUCCESS))
        }
        REMOVE | SIGN => {
            let offered = PublicKey::from_bytes(fields.string()?).map_err(|_| "invalid public key")?;
            let index = keys.iter().position(|entry| entry.public.key_data() == offered.key_data())
                .ok_or("key is not loaded")?;
            if operation == REMOVE {
                keys.remove(index);
                return Ok(Packet::new(SUCCESS));
            }
            let SignKey::Ed25519(ref key) = keys[index].signing else { return Err("invalid signing key".into()) };
            let mut packet = Packet::new(14);
            packet.string(key.sign(fields.string()?).to_bytes());
            Ok(packet)
        }
        CLEAR => {
            keys.clear();
            Ok(Packet::new(SUCCESS))
        }
        STOP => Ok(Packet::new(SUCCESS)),
        _ => Err("unknown request".into()),
    }
}

pub fn list_to_console(public: bool) -> Result<i32> {
    let keys = list()?;
    for key in &keys {
        if public {
            cmd::out(super::keys::public_line(key)?.as_bytes());
        } else {
            cmd::outln(&format!("256 {} {} (ED25519)", key.fingerprint(HashAlg::Sha256), key.comment()));
        }
    }
    if keys.is_empty() {
        cmd::outln("The agent has no identities.");
        return Ok(1);
    }
    Ok(0)
}
