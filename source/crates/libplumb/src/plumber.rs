//! Plumber Daemon
//!
//! The main plumber daemon that routes messages between applications.
//!
//! Reference: Plan 9 `sys/src/cmd/plumb/plumber.c`

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::error::PlumbError;
use crate::message::Plumbmsg;
use crate::rules::{Rule, RuleAction, RulesParser, DEFAULT_RULES};
use crate::matcher::Matcher;
use crate::{plumbpack, plumbunpackpartial, MAX_MESSAGE_SIZE};

const MAX_PENDING_MESSAGES: usize = 64;
const MAX_ENTRIES: usize = 256;
const BUILTIN_ENTRIES: &[&str] = &["rules", "send", "acme", "edit"];

/// Plumber daemon state
pub struct Plumber {
    rules_parser: RulesParser,
    matcher: Matcher,
    rule_text: String,
    clients: Vec<ClientConn>,
    held: BTreeMap<String, VecDeque<Arc<[u8]>>>,
    next_client: u64,
    #[cfg(feature = "std")]
    rules_file: Option<std::path::PathBuf>,
    #[cfg(feature = "std")]
    children: Option<Arc<std::sync::Mutex<Vec<std::process::Child>>>>,
}

#[derive(Debug, Clone)]
struct ClientConn {
    id: u64,
    port: String,
    pending: VecDeque<Arc<[u8]>>,
    offset: usize,
}

impl Plumber {
    pub fn new() -> Self {
        Self::with_rules(DEFAULT_RULES).expect("built-in plumb rules")
    }

    pub fn with_rules(rules: &str) -> Result<Self, PlumbError> {
        if rules.len() > MAX_MESSAGE_SIZE {
            return Err(PlumbError::UnpackError);
        }
        let mut parser = RulesParser::new();
        parser.parse_str(rules)?;
        check_port_limit(BUILTIN_ENTRIES.iter().copied(), parser.get_rules())?;
        let rules_copy = parser.get_rules().to_vec();

        Ok(Self {
            rules_parser: parser,
            matcher: Matcher::new(rules_copy),
            rule_text: rules.into(),
            clients: Vec::new(),
            held: BTreeMap::new(),
            next_client: 0,
            #[cfg(feature = "std")]
            rules_file: None,
            #[cfg(feature = "std")]
            children: None,
        })
    }

    #[cfg(feature = "std")]
    pub fn with_rules_file(path: &std::path::Path, launch: bool) -> std::io::Result<Self> {
        let path = path.canonicalize()?;
        let mut source = String::new();
        read_rules_file(&path, None, 0, &mut source)?;
        let mut plumber = Self::with_rules(&source).map_err(|error| std::io::Error::other(error.to_string()))?;
        plumber.rules_file = Some(path);
        if launch {
            let children = Arc::new(std::sync::Mutex::new(Vec::<std::process::Child>::new()));
            let running = Arc::downgrade(&children);
            std::thread::Builder::new().spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_millis(250));
                let Some(children) = running.upgrade() else { break };
                let Ok(mut children) = children.lock() else { break };
                children.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
            })?;
            plumber.children = Some(children);
        }
        Ok(plumber)
    }

    pub fn rules_writable(&self) -> bool {
        #[cfg(feature = "std")]
        if self.children.is_some() {
            return false;
        }
        true
    }

    pub fn load_rules(&mut self, rules: &str) -> Result<(), PlumbError> {
        self.load_rules_with_ports(rules, BUILTIN_ENTRIES.iter().copied())
    }

    fn load_rules_with_ports<'a>(
        &mut self,
        rules: &str,
        ports: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), PlumbError> {
        if !self.rules_writable() {
            return Err(PlumbError::PermissionDenied);
        }
        if rules.len() > MAX_MESSAGE_SIZE {
            return Err(PlumbError::UnpackError);
        }
        #[cfg(feature = "std")]
        let expanded;
        #[cfg(feature = "std")]
        let rules = if let Some(path) = &self.rules_file {
            let mut source = String::new();
            expand_rule_includes(rules, path, path.parent(), 0, &mut source)
                .map_err(|error| PlumbError::InvalidFormat(error.to_string()))?;
            expanded = source;
            &expanded
        } else {
            rules
        };
        let mut parser = RulesParser::new();
        let parsed = parser.parse_str(rules)?;
        check_port_limit(ports, parsed)?;
        self.matcher = Matcher::new(parsed.to_vec());
        self.rules_parser = parser;
        self.rule_text = rules.into();
        Ok(())
    }

    pub fn add_client(&mut self, port: String) -> u64 {
        let id = self.next_client;
        self.next_client += 1;
        let pending = self.held.remove(&port).unwrap_or_default();
        self.clients.push(ClientConn {
            id,
            port,
            pending,
            offset: 0,
        });
        id
    }

    pub fn remove_client(&mut self, id: u64) {
        self.clients.retain(|c| c.id != id);
    }

    pub fn send(&mut self, msg: Plumbmsg) -> Result<(), PlumbError> {
        let Some(result) = self.matcher.match_message(&msg)? else {
            return self.deliver(&msg, Some(&msg.dst));
        };
        let msg = self.matcher.execute_actions(&result.rule, result.modified_msg.as_ref().unwrap_or(&msg), &result.substitutions)?;
        if self.clients.iter().any(|client| client.port == msg.dst) {
            return self.deliver(&msg, Some(&msg.dst));
        }
        let Some((argv, hold)) = result.startup(&msg)? else {
            return Err(PlumbError::DestinationNotFound(msg.dst));
        };
        let pending = if hold {
            if self.held.values().map(VecDeque::len).sum::<usize>() >= MAX_PENDING_MESSAGES {
                return Err(PlumbError::WouldBlock);
            }
            Some(pack_message(&msg)?)
        } else {
            None
        };
        self.launch(&argv)?;
        if let Some(pending) = pending {
            self.held.entry(msg.dst).or_default().push_back(pending);
        }
        Ok(())
    }

    #[cfg(feature = "std")]
    fn launch(&self, argv: &[String]) -> Result<(), PlumbError> {
        use std::process::{Command, Stdio};

        let children = self.children.as_ref().ok_or(PlumbError::PermissionDenied)?;
        let mut children = children.lock().map_err(|_| PlumbError::NotConnected)?;
        if children.len() >= MAX_PENDING_MESSAGES {
            return Err(PlumbError::WouldBlock);
        }
        let child = Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| PlumbError::InvalidFormat(alloc::format!("plumber startup: {error}")))?;
        children.push(child);
        Ok(())
    }

    #[cfg(not(feature = "std"))]
    fn launch(&self, _argv: &[String]) -> Result<(), PlumbError> {
        Err(PlumbError::Unsupported)
    }

    fn deliver(&mut self, msg: &Plumbmsg, port: Option<&str>) -> Result<(), PlumbError> {
        let matches = |client: &ClientConn| port.is_none_or(|port| client.port == port);
        let mut found = false;
        for client in self.clients.iter().filter(|client| matches(client)) {
            if client.pending.len() >= MAX_PENDING_MESSAGES {
                return Err(PlumbError::WouldBlock);
            }
            found = true;
        }
        if !found {
            return Err(PlumbError::DestinationNotFound(port.unwrap_or_default().to_string()));
        }
        let data = pack_message(msg)?;
        for client in &mut self.clients {
            if matches(client) {
                client.pending.push_back(Arc::clone(&data));
            }
        }
        Ok(())
    }

    pub fn broadcast(&mut self, msg: Plumbmsg) -> Result<(), PlumbError> {
        self.deliver(&msg, None)
    }

    pub fn read_client(&mut self, id: u64, output: &mut [u8]) -> Result<usize, PlumbError> {
        let client = self.clients.iter_mut().find(|client| client.id == id).ok_or(PlumbError::NotConnected)?;
        if output.is_empty() {
            return Ok(0);
        }
        let pending = client.pending.front().ok_or(PlumbError::WouldBlock)?;
        let count = output.len().min(pending.len() - client.offset);
        output[..count].copy_from_slice(&pending[client.offset..client.offset + count]);
        client.offset += count;
        if client.offset == pending.len() {
            client.pending.pop_front();
            client.offset = 0;
        }
        Ok(count)
    }

    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    pub fn get_rules(&self) -> &[Rule] {
        self.rules_parser.get_rules()
    }
}

fn pack_message(msg: &Plumbmsg) -> Result<Arc<[u8]>, PlumbError> {
    let data = plumbpack(msg)?;
    if data.len() > MAX_MESSAGE_SIZE {
        return Err(PlumbError::PackError);
    }
    Ok(data.into())
}

fn check_port_limit<'a>(
    ports: impl IntoIterator<Item = &'a str>,
    rules: &[Rule],
) -> Result<(), PlumbError> {
    let mut entries: BTreeSet<_> = ports.into_iter().map(String::from).collect();
    for action in rules.iter().flat_map(|rule| &rule.actions) {
        if let RuleAction::To(name) = action {
            entries.insert(name.clone());
        }
    }
    if entries.len() > MAX_ENTRIES {
        return Err(PlumbError::InvalidFormat("too many plumber ports".into()));
    }
    Ok(())
}

#[cfg(feature = "std")]
fn read_rules_file(
    path: &std::path::Path,
    root: Option<&std::path::Path>,
    depth: usize,
    source: &mut String,
) -> std::io::Result<()> {
    use std::io::{self, Read};

    if depth > 10 {
        return Err(io::Error::other("plumber include nesting exceeds 10"));
    }
    if !path.metadata()?.is_file() {
        return Err(io::Error::other("plumber rules require a regular file"));
    }
    let mut text = String::new();
    std::fs::File::open(path)?.take((MAX_MESSAGE_SIZE + 1) as u64).read_to_string(&mut text)?;
    if text.len() > MAX_MESSAGE_SIZE {
        return Err(io::Error::other("plumber rules file is too large"));
    }
    expand_rule_includes(&text, path, root, depth, source)
}

#[cfg(feature = "std")]
fn expand_rule_includes(
    text: &str,
    path: &std::path::Path,
    root: Option<&std::path::Path>,
    depth: usize,
    source: &mut String,
) -> std::io::Result<()> {
    use crate::rules::expand_word;
    use std::io;

    for line in text.lines() {
        let directive = line.trim_start().split_once(char::is_whitespace);
        if let Some(("include", rest)) = directive {
            let invalid = || io::Error::other(alloc::format!("{}: invalid include", path.display()));
            let (name, rest) = expand_word(rest.trim_start(), |_| None).ok_or_else(invalid)?;
            let rest = rest.trim_start();
            if name.is_empty() || (!rest.is_empty() && !rest.starts_with('#')) {
                return Err(invalid());
            }
            let mut included = path.with_file_name(&name);
            if let Some(root) = root {
                included = included.canonicalize()?;
                if !included.starts_with(root) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "plumber include outside rules directory"));
                }
            } else if !name.starts_with('/') && !name.starts_with("./") && !name.starts_with("../")
                && !included.try_exists()?
            {
                included = std::path::Path::new("/sys/lib/plumb").join(name);
            }
            read_rules_file(&included, root, depth + 1, source)?;
        } else {
            if source.len() + line.len() + 1 > MAX_MESSAGE_SIZE {
                return Err(io::Error::other("expanded plumber rules are too large"));
            }
            source.push_str(line);
            source.push('\n');
        }
    }
    Ok(())
}

impl Default for Plumber {
    fn default() -> Self {
        Self::new()
    }
}

/// Plumber filesystem entry
#[derive(Debug, Clone)]
pub struct PlumbFsEntry {
    pub name: String,
    pub qid: u64,
    pub mode: u32,
}

impl PlumbFsEntry {
    pub fn new(name: &str, qid: u64, mode: u32) -> Self {
        Self {
            name: name.to_string(),
            qid,
            mode,
        }
    }
}

/// Plumber filesystem
pub struct PlumbFs {
    pub entries: Vec<PlumbFsEntry>,
    pub plumber: Plumber,
}

impl PlumbFs {
    pub fn new(plumber: Plumber) -> Self {
        let mut entries = Vec::new();
        
        entries.push(PlumbFsEntry::new("rules", 0, 0o644));
        entries.push(PlumbFsEntry::new("send", 2, 0o222));
        entries.push(PlumbFsEntry::new("acme", 3, 0o444));
        entries.push(PlumbFsEntry::new("edit", 4, 0o444));
        
        let mut fs = Self { entries, plumber };
        if !fs.plumber.rules_writable() {
            fs.entries[0].mode = 0o444;
        }
        fs.add_rule_ports();
        fs
    }

    fn add_rule_ports(&mut self) {
        for rule in self.plumber.get_rules() {
            for action in &rule.actions {
                let RuleAction::To(name) = action else { continue };
                if !self.entries.iter().any(|entry| entry.name == *name) {
                    let qid = self.entries.last().map_or(3, |entry| entry.qid + 1);
                    self.entries.push(PlumbFsEntry::new(name, qid, 0o444));
                }
            }
        }
    }

    pub fn open_port(&mut self, qid: u64) -> Result<u64, PlumbError> {
        let entry = self.entries.iter().find(|entry| entry.qid == qid).ok_or(PlumbError::PortNotFound)?;
        if qid < 3 {
            return Err(PlumbError::PermissionDenied);
        }
        Ok(self.plumber.add_client(entry.name.clone()))
    }

    pub fn read(&self, qid: u64, offset: u64, count: usize) -> Result<Vec<u8>, PlumbError> {
        if qid != 0 {
            return Err(PlumbError::PermissionDenied);
        }
        let text = self.plumber.rule_text.as_bytes();
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(text.len());
        let end = start.saturating_add(count).min(text.len());
        Ok(text[start..end].to_vec())
    }

    pub fn write(&mut self, qid: u64, data: &[u8]) -> Result<usize, PlumbError> {
        match qid {
            0 if data.len() <= MAX_MESSAGE_SIZE => {
                let rules = core::str::from_utf8(data).map_err(|_| PlumbError::UnpackError)?;
                self.plumber.load_rules_with_ports(rules, self.entries.iter().map(|entry| entry.name.as_str()))?;
                self.add_rule_ports();
            }
            2 if data.len() <= MAX_MESSAGE_SIZE => {
                let (msg, consumed) = plumbunpackpartial(data, false)?;
                if consumed != data.len() {
                    return Err(PlumbError::UnpackError);
                }
                self.plumber.send(msg)?;
            }
            0 | 2 => return Err(PlumbError::UnpackError),
            _ => return Err(PlumbError::PermissionDenied),
        }
        Ok(data.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecvBuffer;

    fn receive(fs: &mut PlumbFs, client: u64) -> Plumbmsg {
        let mut buffer = RecvBuffer::new();
        let mut chunk = [0; 3];
        while !buffer.has_message() {
            let count = fs.plumber.read_client(client, &mut chunk).unwrap();
            assert!(count > 0);
            buffer.push(&chunk[..count]);
        }
        buffer.get_message().unwrap()
    }

    #[test]
    fn send_file_delivers_in_order_to_each_open_reader() {
        let mut fs = PlumbFs::new(Plumber::new());
        let first = fs.open_port(4).unwrap();
        let second = fs.open_port(4).unwrap();
        let other = fs.open_port(3).unwrap();
        assert_eq!(fs.plumber.read_client(first, &mut [0]), Err(PlumbError::WouldBlock));
        for name in ["/one", "/two"] {
            let bytes = plumbpack(&Plumbmsg::new_text("test", "", name)).unwrap();
            assert_eq!(fs.write(2, &bytes), Ok(bytes.len()));
        }
        for client in [first, second] {
            assert_eq!(receive(&mut fs, client).data, b"/one");
            assert_eq!(receive(&mut fs, client).data, b"/two");
        }
        assert_eq!(fs.plumber.read_client(other, &mut [0]), Err(PlumbError::WouldBlock));
        fs.plumber.remove_client(first);
        assert_ne!(fs.open_port(4).unwrap(), other);
        assert_eq!(fs.plumber.read_client(first, &mut [0]), Err(PlumbError::NotConnected));
        let bytes = plumbpack(&Plumbmsg::new_text("test", "acme", "/three")).unwrap();
        fs.write(2, &bytes).unwrap();
        assert_eq!(receive(&mut fs, other).data, b"/three");
    }

    #[test]
    fn failed_write_does_not_acknowledge_or_partially_deliver() {
        let mut fs = PlumbFs::new(Plumber::new());
        let bytes = plumbpack(&Plumbmsg::new_text("test", "edit", "data")).unwrap();
        assert!(matches!(fs.write(2, &bytes), Err(PlumbError::DestinationNotFound(_))));
        assert!(fs.write(2, &bytes[..bytes.len() - 1]).is_err());
        let original = fs.read(0, 0, usize::MAX).unwrap();
        assert!(fs.write(0, b"invalid+rule").is_err());
        assert_eq!(fs.read(0, 0, usize::MAX).unwrap(), original);
        assert!(fs.read(0, u64::MAX, usize::MAX).unwrap().is_empty());
        fs.open_port(4).unwrap();
        for _ in 0..MAX_PENDING_MESSAGES {
            fs.write(2, &bytes).unwrap();
        }
        let later = fs.open_port(4).unwrap();
        assert_eq!(fs.write(2, &bytes), Err(PlumbError::WouldBlock));
        assert_eq!(fs.plumber.read_client(later, &mut [0]), Err(PlumbError::WouldBlock));
    }

    #[test]
    fn startup_and_updates_enforce_the_same_port_limit() {
        use core::fmt::Write;

        let mut rules = String::new();
        for port in 0..MAX_ENTRIES - BUILTIN_ENTRIES.len() {
            writeln!(rules, "plumb to port{port}").unwrap();
        }
        let mut fs = PlumbFs::new(Plumber::with_rules(&rules).unwrap());
        let original = fs.read(0, 0, usize::MAX).unwrap();
        assert_eq!(fs.entries.len(), MAX_ENTRIES);
        rules.push_str("plumb to excess\n");
        assert!(Plumber::with_rules(&rules).is_err());
        assert!(fs.write(0, rules.as_bytes()).is_err());
        assert_eq!(fs.read(0, 0, usize::MAX).unwrap(), original);
        assert_eq!(fs.entries.len(), MAX_ENTRIES);
    }

    #[cfg(unix)]
    #[cfg(feature = "std")]
    #[test]
    fn trusted_includes_launch_clients_and_hold_messages_for_the_first_open() {
        let dir = std::env::temp_dir().join(alloc::format!("plan9-plumb-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let rules = dir.join("rules");
        std::fs::write(&rules, "include 'app rules'\n").unwrap();
        std::fs::write(dir.join("app rules"), concat!(
            "program=/bin/true\n",
            "type is text\n",
            "plumb to edit\n",
            "data matches '(.*)'\n",
            "plumb client $program $1 'literal $1'\n\n",
            "dst is start\n",
            "plumb to start\n",
            "plumb start /bin/true\n",
        )).unwrap();
        let mut fs = PlumbFs::new(Plumber::with_rules_file(&rules, true).unwrap());
        let mut safe = Plumber::with_rules_file(&rules, false).unwrap();
        std::fs::write(dir.join("app rules"), "include rules\n").unwrap();
        let cycle = Plumber::with_rules_file(&rules, false).err().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(cycle.to_string().contains("nesting"));

        assert_eq!(fs.write(0, b""), Err(PlumbError::PermissionDenied));
        assert_eq!(fs.entries.iter().find(|entry| entry.name == "rules").unwrap().mode, 0o444);
        assert_eq!(fs.entries.iter().find(|entry| entry.name == "send").unwrap().mode, 0o222);
        let message = Plumbmsg::new_text("test", "edit", "first message");
        let matched = safe.matcher.match_message(&message).unwrap().unwrap();
        assert_eq!(matched.startup(&message).unwrap(), Some((
            ["/bin/true", "first message", "literal $1"].map(String::from).to_vec(), true,
        )));
        assert_eq!(safe.send(message.clone()), Err(PlumbError::PermissionDenied));
        fs.plumber.send(message).unwrap();
        fs.plumber.send(Plumbmsg::new_text("test", "edit", "second")).unwrap();
        let first = fs.open_port(4).unwrap();
        let second = fs.open_port(4).unwrap();
        assert_eq!(receive(&mut fs, first).data, b"first message");
        assert_eq!(receive(&mut fs, first).data, b"second");
        assert_eq!(fs.plumber.read_client(second, &mut [0]), Err(PlumbError::WouldBlock));
        fs.plumber.send(Plumbmsg::new_text("test", "edit", "third")).unwrap();
        assert_eq!(receive(&mut fs, first).data, b"third");
        assert_eq!(receive(&mut fs, second).data, b"third");
        fs.plumber.send(Plumbmsg::new_text("test", "start", "discarded")).unwrap();
        let start = fs.open_port(5).unwrap();
        assert_eq!(fs.plumber.read_client(start, &mut [0]), Err(PlumbError::WouldBlock));
    }
}
