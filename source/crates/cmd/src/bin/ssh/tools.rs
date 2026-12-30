use alloc::{format, string::String, vec::Vec};
use cmd::{passwd, passwd_cmd, syscall, LineReader};
use sunset::ssh_key::{HashAlg, PublicKey};

use super::{
    client_config::expand_home,
    common::{mkdir, read_file, secure, write_all, File, Result},
    keys,
    sftp::*,
    sftp_client::{Client, Options},
};

fn home() -> Result<String> {
    passwd::lookup_uid(syscall::getuid() as u32)
        .map(|user| user.home_str().into())
        .ok_or_else(|| "cannot find local account".into())
}

pub fn keygen(mut args: &[&str]) -> Result<i32> {
    let usage = "usage: ssh-keygen -A | [-t ed25519] [-f file] [-C comment] [-N ''] | -y|-l -f file";
    let mut path = None;
    let mut comment = "";
    let mut action = None;
    while let Some((&arg, tail)) = args.split_first() {
        args = tail;
        match arg {
            "-A" | "-l" | "-y" if action.is_none() => action = Some(arg),
            "-q" => {}
            "-t" | "-f" | "-N" | "-C" => {
                let (&value, remaining) = args.split_first().ok_or(usage)?;
                args = remaining;
                match (arg, value) {
                    ("-t", "ed25519") | ("-N", "") => {}
                    ("-f", value) => path = Some(value),
                    ("-C", value) => comment = value,
                    _ => return Err("ssh-keygen supports unencrypted Ed25519 keys".into()),
                }
            }
            _ => return Err(usage.into()),
        }
    }
    if action == Some("-A") {
        if path.is_some() || syscall::getuid() != 0 {
            return Err("ssh-keygen -A requires root and uses /etc/ssh".into());
        }
        keys::host_key()?;
        return Ok(0);
    }
    let home = home()?;
    let path = path.map(|path| expand_home(path, &home));
    let directory = format!("{home}/.ssh");
    let default = format!("{directory}/id_ed25519");
    let target = path.as_deref().unwrap_or(&default);

    match action {
        Some("-y") => {
            let key = keys::read_private(target)?;
            cmd::out(keys::public_line(key.public_key())?.as_bytes());
        }
        Some("-l") => {
            let key = match keys::read_private(target) {
                Ok(key) => key.public_key().clone(),
                Err(_) => read_public(target)?,
            };
            cmd::outln(&format!("256 {} {} ({})", key.fingerprint(HashAlg::Sha256), key.comment(), key.algorithm()));
        }
        _ => {
            if path.is_none() {
                mkdir(&directory, 0o700)?;
                let account = passwd::lookup_uid(syscall::getuid() as u32).ok_or("cannot find local account")?;
                secure(&File::open(&directory, syscall::OREAD)?, account.name_str(), 0o022, true)?;
            }
            keys::generate(target, comment)?;
        }
    }
    Ok(0)
}

pub fn read_public(path: &str) -> Result<PublicKey> {
    let data = read_file(path, 16 * 1024)?;
    let text = core::str::from_utf8(&data).map_err(|_| "invalid public key file")?.trim();
    if text.contains(['\n', '\r', '\0']) {
        return Err("expected a single public key".into());
    }
    PublicKey::from_openssh(text).map_err(|error| format!("{path}: {error}"))
}

fn remote(operand: &str) -> Option<(&str, &str)> {
    let split = if let Some(bracket) = operand.find('[') {
        if operand[..bracket].contains(['/', ':']) {
            return None;
        }
        let end = operand[bracket..].find(']')? + bracket;
        (operand.as_bytes().get(end + 1) == Some(&b':')).then_some(end + 1)?
    } else {
        operand.find(':')?
    };
    let (host, path) = operand.split_at(split);
    if host.is_empty() || host.contains('/') {
        return None;
    }
    let path = &path[1..];
    Some((host, if path.is_empty() { "." } else { path }))
}

fn basename(path: &str) -> Result<&str> {
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    if name.is_empty() || name == "." || name == ".." {
        return Err("missing transfer filename".into());
    }
    Ok(name)
}

pub fn scp(args: &[&str]) -> Result<i32> {
    let options = Options::parse(args)?;
    let [source, destination] = options.operands else {
        return Err("usage: scp [-P port] [-F config] [-i identity] [-o option] source destination".into());
    };
    let home = home()?;
    match (remote(source), remote(destination)) {
        (None, Some((host, path))) => {
            let local = expand_home(source, &home);
            let mut client = Client::open(host, &options.forwarded)?;
            let path = if client.attrs(path, true)?.is_some_and(|attrs| attrs.directory()) {
                join(path, basename(&local)?)
            } else {
                path.into()
            };
            client.put(&local, &path)?;
            client.finish()?;
        }
        (Some((host, path)), None) => {
            let local = expand_home(destination, &home);
            let mut client = Client::open(host, &options.forwarded)?;
            let local = if path_attributes(&local, true).is_ok_and(|attrs| attrs.directory()) {
                join(&local, basename(path)?)
            } else {
                local
            };
            client.get(path, &local)?;
            client.finish()?;
        }
        _ => return Err("scp requires one local and one remote path".into()),
    }
    Ok(0)
}

pub fn sftp(args: &[&str]) -> Result<i32> {
    let mut batch = None;
    let mut filtered = Vec::new();
    let mut rest = args;
    while let Some((&arg, tail)) = rest.split_first() {
        rest = tail;
        if arg == "-b" {
            let (&file, tail) = rest.split_first().ok_or("missing sftp batch file")?;
            rest = tail;
            batch = Some(file);
        } else {
            filtered.push(arg);
            if matches!(arg, "-P" | "-F" | "-i" | "-o") {
                let (&value, tail) = rest.split_first().ok_or("missing SSH option value")?;
                rest = tail;
                filtered.push(value);
            }
        }
    }
    if batch.is_some() {
        filtered.splice(..0, ["-o", "BatchMode=yes"]);
    }
    let options = Options::parse(&filtered)?;
    let [destination] = options.operands else {
        return Err("usage: sftp [-P port] [-F config] [-i identity] [-o option] [-b file] [user@]host".into());
    };
    let batch_file = batch.filter(|path| *path != "-").map(|path| File::open(path, syscall::OREAD)).transpose()?;
    let mut client = Client::open(destination, &options.forwarded)?;
    let mut directory = client.realpath(".")?;
    let mut local = cwd()?;
    let console = batch.is_none() && passwd_cmd::stdin_is_console();
    let mut reader = LineReader::new(batch_file.as_ref().map_or(0, |file| file.0));
    let mut buffer = [0; 1024];
    loop {
        let len = if console {
            let mut response = [0; 128];
            let Some(len) = passwd_cmd::read_console_response("sftp> ", &mut response) else { break };
            buffer[..len].copy_from_slice(&response[..len]);
            len
        } else {
            let Some(line) = reader.next_line(&mut buffer) else { break };
            line
        };
        let line = core::str::from_utf8(&buffer[..len]).map_err(|_| "invalid SFTP command")?.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match sftp_command(&mut client, &mut directory, &mut local, line) {
            Ok(true) => break,
            Ok(false) => {}
            Err(error) if console => write_all(2, format!("sftp: {error}\n").as_bytes())?,
            Err(error) => return Err(error),
        }
    }
    client.finish()?;
    Ok(0)
}

fn sftp_command(client: &mut Client, directory: &mut String, local: &mut String, line: &str) -> Result<bool> {
    let words = super::config::words(line)?;
    match words.as_slice() {
        ["exit" | "quit" | "bye"] => return Ok(true),
        ["pwd"] => cmd::outln(directory),
        ["lpwd"] => cmd::outln(local),
        ["cd", path] => {
            let path = join(directory, path);
            if !client.attrs(&path, true)?.is_some_and(|attrs| attrs.directory()) {
                return Err(format!("{path}: not a directory"));
            }
            *directory = client.realpath(&path)?;
        }
        ["lcd", path] => {
            let path = join(local, path);
            if !path_attributes(&path, true)?.directory() {
                return Err(format!("{path}: not a directory"));
            }
            *local = canonical(&path)?;
        }
        ["ls"] | ["ls", _] => {
            let path = words.get(1).map_or_else(|| directory.clone(), |path| join(directory, path));
            client.list(&path, |name, _| {
                cmd::outln(&name.escape_default().collect::<String>());
                Ok(())
            })?;
        }
        ["get", path] | ["get", path, _] => {
            let target = match words.get(2) { Some(path) => path, None => basename(path)? };
            client.get(&join(directory, path), &join(local, target))?;
        }
        ["put", path] | ["put", path, _] => {
            let target = match words.get(2) { Some(path) => path, None => basename(path)? };
            client.put(&join(local, path), &join(directory, target))?;
        }
        ["mkdir", path] => client.mkdir(&join(directory, path), 0o755)?,
        ["rm", path] => client.path_action(REMOVE, &join(directory, path), None)?,
        ["rmdir", path] => client.path_action(RMDIR, &join(directory, path), None)?,
        ["rename", from, to] => client.path_action(RENAME, &join(directory, from), Some(&join(directory, to)))?,
        ["chmod", mode, path] => {
            let mode = u32::from_str_radix(mode, 8).map_err(|_| "expected octal permissions")?;
            if mode > 0o777 { return Err("unsupported mode".into()); }
            client.chmod(&join(directory, path), mode)?;
        }
        ["help" | "?"] => cmd::outln("cd chmod get lcd lpwd ls mkdir put pwd quit rename rm rmdir"),
        _ => return Err("invalid SFTP command (use help)".into()),
    }
    Ok(false)
}

pub fn copy_id(args: &[&str]) -> Result<i32> {
    let usage = "usage: ssh-copy-id [-i public_key] [-p port] [-F config] [-o option] [user@]host";
    let mut forwarded = Vec::new();
    let mut identity = None;
    let mut args = args;
    while let Some((&arg, tail)) = args.split_first() {
        if !arg.starts_with('-') {
            break;
        }
        let (&value, remaining) = tail.split_first().ok_or(usage)?;
        args = remaining;
        match arg {
            "-i" => identity = Some(value),
            "-F" | "-o" | "-p" => forwarded.extend_from_slice(&[arg, value]),
            _ => return Err(usage.into()),
        }
    }
    let [destination] = args else { return Err(usage.into()) };
    let home = home()?;
    let identity = identity.map_or_else(|| format!("{home}/.ssh/id_ed25519.pub"), |path| expand_home(path, &home));
    let key = read_public(&identity)?;
    let public_line = keys::public_line(&key)?;
    let mut client = Client::open(destination, &forwarded)?;
    let directory = ".ssh";
    let path = ".ssh/authorized_keys";
    let lock = ".ssh/authorized_keys.copy-id.lock";
    match client.attrs(directory, false)? {
        None => client.mkdir(directory, 0o700)?,
        Some(attrs) if attrs.directory() => {}
        _ => return Err("remote .ssh must be a directory".into()),
    }
    client.chmod(directory, 0o700)?;
    client.file(lock, CREAT | EXCL | WR, 0o600, |_, _| Ok(()))?;
    let result = (|| {
        let exists = client.attrs(path, false)?;
        let mut contents = Vec::new();
        if let Some(attrs) = &exists {
            if !attrs.mode.is_some_and(|mode| mode & 0o170000 == 0o100000) {
                return Err("remote authorized_keys must be a regular file".into());
            }
            client.file(path, RD, 0, |client, handle| {
                client.read(handle, |bytes| {
                    if contents.len() + bytes.len() > 64 * 1024 {
                        return Err("remote authorized_keys is too large".into());
                    }
                    contents.extend_from_slice(bytes);
                    Ok(())
                })
            })?;
        }
        let key_prefix = public_line.split_ascii_whitespace().take(2).collect::<Vec<_>>();
        if contents.split(|byte| *byte == b'\n').filter_map(|line| core::str::from_utf8(line).ok())
            .any(|line| !line.trim_start().starts_with('#') && line.split_ascii_whitespace().collect::<Vec<_>>()
                .windows(2).any(|words| words == key_prefix.as_slice()))
        {
            cmd::outln("Public key already installed.");
            return Ok(());
        }
        let line = if contents.is_empty() || contents.ends_with(b"\n") {
            public_line
        } else {
            format!("\n{public_line}")
        };
        let flags = if exists.is_some() { WR | APPEND } else { WR | CREAT | EXCL };
        client.file(path, flags, 0o600, |client, handle| {
            client.write(handle, contents.len() as u64, line.as_bytes())
        })?;
        client.chmod(path, 0o600)?;
        cmd::outln("Number of keys added: 1");
        Ok(())
    })();
    result.and(client.path_action(REMOVE, lock, None))?;
    client.finish()?;
    Ok(0)
}

pub fn add(args: &[&str]) -> Result<i32> {
    use super::agent;
    match args {
        ["-l"] => return agent::list_to_console(false),
        ["-L"] => return agent::list_to_console(true),
        ["-D"] => {
            agent::clear()?;
            return Ok(0);
        }
        _ => {}
    }
    let home = home()?;
    let default = format!("{home}/.ssh/id_ed25519");
    let (remove, files) = if let Some(files) = args.strip_prefix(&["-d"]) { (true, files) } else { (false, args) };
    let files = if files.is_empty() { &[default.as_str()][..] } else { files };
    for path in files {
        if path.starts_with('-') {
            return Err("usage: ssh-add [-l|-L|-D|-d] [identity ...]".into());
        }
        let path = expand_home(path, &home);
        if remove {
            let key = if path.ends_with(".pub") {
                read_public(&path)?
            } else {
                keys::read_private(&path)?.public_key().clone()
            };
            agent::remove(&key)?;
        } else {
            agent::add(&keys::read_private(&path)?)?;
        }
    }
    Ok(0)
}
