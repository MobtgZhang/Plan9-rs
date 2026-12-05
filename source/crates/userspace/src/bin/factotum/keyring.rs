use super::{Agent, Protocol, Role};
use plan9_userspace::auth::crypto::passtokey;
use plan9_userspace::auth::dp9ik;
use plan9_userspace::auth::p9sk1::{decode_hex_key, Credential, NAMELEN};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use zeroize::Zeroizing;

fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() < NAMELEN
        && !user.contains(['\0', '\''])
        && !user.contains(char::is_whitespace)
}

pub(super) fn attributes(input: &str) -> Result<Vec<Zeroizing<String>>, &'static str> {
    let mut fields = Vec::new();
    let mut field = Zeroizing::new(String::new());
    let mut chars = input.chars().peekable();
    let mut quoted = false;
    while let Some(character) = chars.next() {
        match character {
            '\0' => return Err("NUL in attribute list"),
            '\'' if quoted && chars.peek() == Some(&'\'') => {
                chars.next();
                field.push('\'');
            }
            '\'' => quoted = !quoted,
            character if !quoted && character.is_ascii_whitespace() => {
                if !field.is_empty() {
                    fields.push(std::mem::take(&mut field));
                }
            }
            character => field.push(character),
        }
    }
    if quoted {
        return Err("unterminated quoted attribute");
    }
    if !field.is_empty() {
        fields.push(field);
    }
    Ok(fields)
}

#[derive(Clone)]
struct Entry {
    agent: Arc<Agent>,
    des_source: Option<&'static str>,
    aes_source: Option<&'static str>,
}

pub(super) struct Keyring {
    default: String,
    domain: String,
    role: Role,
    auth_server: Option<SocketAddr>,
    entries: RwLock<BTreeMap<String, Entry>>,
}

impl Keyring {
    pub(super) fn new(
        default: String,
        domain: String,
        role: Role,
        auth_server: Option<SocketAddr>,
        keys: HashMap<String, Credential>,
    ) -> Self {
        let entries = keys.into_iter().map(|(user, key)| {
            let entry = Entry {
                des_source: key.des.as_ref().map(|_| "!hex?"),
                aes_source: key.aes.as_ref().map(|_| "!hex?"),
                agent: Arc::new(Agent {
                    domain: domain.clone(),
                    user: user.clone(),
                    key,
                    role,
                    auth_server,
                }),
            };
            (user, entry)
        });
        Self {
            default,
            domain: domain.clone(),
            role,
            auth_server,
            entries: RwLock::new(entries.collect()),
        }
    }

    pub(super) fn select(&self, user: Option<&str>) -> Option<Arc<Agent>> {
        self.entries
            .read()
            .ok()?
            .get(user.unwrap_or(&self.default))
            .map(|entry| Arc::clone(&entry.agent))
    }

    pub(super) fn list(&self) -> Result<Vec<u8>, &'static str> {
        let entries = self.entries.read().map_err(|_| "keyring unavailable")?;
        let mut listing = String::new();
        for (user, entry) in entries.iter() {
            for (protocol, source) in [("dp9ik", entry.aes_source), ("p9sk1", entry.des_source)] {
                if let Some(source) = source {
                    writeln!(
                        listing,
                        "key proto={protocol} dom={} user={user} role={} {source}",
                        self.domain,
                        self.role.as_str()
                    )
                    .unwrap();
                }
            }
        }
        Ok(listing.into_bytes())
    }

    pub(super) fn control(&self, command: &[u8]) -> Result<(), &'static str> {
        let command = std::str::from_utf8(command).map_err(|_| "invalid control command")?;
        let command = command.strip_suffix('\n').unwrap_or(command);
        if command.contains(['\n', '\r', '\0']) {
            return Err("invalid control command");
        }
        let command = command.trim_start();
        if command.is_empty() || command.starts_with('#') {
            return Ok(());
        }
        let (verb, rest) = command
            .split_once(char::is_whitespace)
            .unwrap_or((command, ""));
        let fields = attributes(rest)?;
        match verb {
            "key" => self.add(&fields),
            "delkey" => self.delete(&fields),
            _ => Err("unknown control command"),
        }
    }

    fn add(&self, fields: &[Zeroizing<String>]) -> Result<(), &'static str> {
        let mut protocols = Vec::new();
        let (mut user, mut domain, mut role, mut secret) = (None, None, None, None);
        for field in fields {
            let (name, value) = field.split_once('=').ok_or("expected attribute value")?;
            match name {
                "proto" => match Protocol::parse(value) {
                    Some(protocol @ (Protocol::P9Sk1 | Protocol::Dp9ik))
                        if !protocols.contains(&protocol) =>
                    {
                        protocols.push(protocol)
                    }
                    _ => return Err("unsupported or repeated key protocol"),
                },
                "user" if user.is_none() && valid_user(value) => user = Some(value),
                "dom" if domain.is_none() && value == self.domain => domain = Some(value),
                "role" if role.is_none() && value == self.role.as_str() => role = Some(value),
                "!password" if secret.is_none() => secret = Some((value, "!password?")),
                "!hex" if secret.is_none() => secret = Some((value, "!hex?")),
                _ => return Err("invalid key attribute"),
            }
        }
        let user = user.ok_or("key without user")?;
        let (secret, source) = secret.ok_or("no key data")?;
        if protocols.is_empty() {
            return Err("key without protocol");
        }
        let mut des = None;
        let mut aes = None;
        for protocol in protocols {
            match protocol {
                Protocol::P9Sk1 => {
                    des = Some(if source == "!hex?" {
                        decode_hex_key(secret).ok_or("malformed p9sk1 key")?
                    } else {
                        Zeroizing::new(passtokey(secret.as_bytes()))
                    });
                }
                Protocol::Dp9ik => {
                    let key = if source == "!hex?" {
                        decode_hex_key(secret).ok_or("malformed dp9ik key")?
                    } else {
                        Zeroizing::new(dp9ik::password_key(secret.as_bytes()))
                    };
                    if *key == [0; 16] {
                        return Err("invalid dp9ik key");
                    }
                    aes = Some(key);
                }
                Protocol::P9Any => unreachable!(),
            }
        }
        let mut entries = self.entries.write().map_err(|_| "keyring unavailable")?;
        let current = entries.get(user);
        let replace_des = des.is_some();
        let replace_aes = aes.is_some();
        let key = Credential {
            des: des.or_else(|| current.and_then(|entry| entry.agent.key.des.clone())),
            aes: aes.or_else(|| current.and_then(|entry| entry.agent.key.aes.clone())),
        };
        let entry = Entry {
            agent: Arc::new(Agent {
                domain: self.domain.clone(),
                user: user.to_owned(),
                key,
                role: self.role,
                auth_server: self.auth_server,
            }),
            des_source: if replace_des {
                Some(source)
            } else {
                current.and_then(|entry| entry.des_source)
            },
            aes_source: if replace_aes {
                Some(source)
            } else {
                current.and_then(|entry| entry.aes_source)
            },
        };
        entries.insert(user.to_owned(), entry);
        Ok(())
    }

    fn delete(&self, fields: &[Zeroizing<String>]) -> Result<(), &'static str> {
        let mut filters = BTreeMap::new();
        for field in fields {
            let (name, value) = field
                .split_once('=')
                .map_or((field.as_str(), None), |(name, value)| (name, Some(value)));
            match (name, value) {
                ("proto" | "user" | "dom" | "role", Some(_)) => {}
                ("proto?" | "user?" | "dom?" | "role?" | "!hex?" | "!password?", None) => {}
                _ => return Err("invalid deletion pattern"),
            }
            if filters.insert(name, value).is_some() {
                return Err("repeated deletion attribute");
            }
        }
        let matches = |name, value: &str| {
            filters
                .get(name)
                .is_none_or(|expected| *expected == Some(value))
        };
        if !matches("dom", &self.domain) || !matches("role", self.role.as_str()) {
            return Err("found no keys to delete");
        }
        let mut entries = self.entries.write().map_err(|_| "keyring unavailable")?;
        let mut deleted = false;
        entries.retain(|user, entry| {
            let select = |protocol, source: Option<&str>| {
                source.is_some_and(|source| {
                    matches("user", user)
                        && matches("proto", protocol)
                        && ["!hex?", "!password?"]
                            .into_iter()
                            .all(|name| !filters.contains_key(name) || source == name)
                })
            };
            let des = select("p9sk1", entry.des_source);
            let aes = select("dp9ik", entry.aes_source);
            deleted |= des || aes;
            if des {
                Arc::make_mut(&mut entry.agent).key.des = None;
                entry.des_source = None;
            }
            if aes {
                Arc::make_mut(&mut entry.agent).key.aes = None;
                entry.aes_source = None;
            }
            entry.des_source.is_some() || entry.aes_source.is_some()
        });
        deleted.then_some(()).ok_or("found no keys to delete")
    }
}
