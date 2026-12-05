use super::{quote_field, wpapsk, Agent, Pattern, Protocol, Role, AUTH_RPC_MAX};
use plan9_userspace::auth::crypto::passtokey;
use plan9_userspace::auth::dp9ik;
use plan9_userspace::auth::p9sk1::{decode_hex_key, Credential, DOMLEN, NAMELEN};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use zeroize::Zeroizing;

pub(super) fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() < NAMELEN
        && !user.contains(['\0', '\''])
        && !user.contains(char::is_whitespace)
}

pub(super) fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() < DOMLEN
        && !domain.contains(['\'', '@', '='])
        && !domain.contains(|character: char| character.is_whitespace() || character.is_control())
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

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PasswordKey {
    protocol: Protocol,
    user: String,
    domain: String,
    server: Option<String>,
    service: Option<String>,
    realm: Option<String>,
    essid: Option<String>,
}

#[derive(Default)]
struct Entries {
    tickets: BTreeMap<(String, String), Entry>,
    passwords: BTreeMap<PasswordKey, Arc<Agent>>,
}

pub(super) struct Keyring {
    default: String,
    domain: String,
    role: Role,
    auth_server: Option<SocketAddr>,
    auth_domains: BTreeMap<String, SocketAddr>,
    entries: RwLock<Entries>,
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
                    password: None,
                    realm: None,
                    wpa_pmk: None,
                    role,
                    auth_server,
                }),
            };
            ((user, domain.clone()), entry)
        });
        Self {
            default,
            domain: domain.clone(),
            role,
            auth_server,
            auth_domains: BTreeMap::new(),
            entries: RwLock::new(Entries {
                tickets: entries.collect(),
                ..Entries::default()
            }),
        }
    }

    pub(super) fn add_auth_domain(
        &mut self,
        domain: String,
        address: SocketAddr,
    ) -> Result<(), &'static str> {
        if !valid_domain(&domain) || domain == self.domain || self.auth_domains.contains_key(&domain) {
            return Err("invalid or repeated authentication domain");
        }
        self.auth_domains.insert(domain, address);
        Ok(())
    }

    pub(super) fn select(&self, pattern: &Pattern<'_>) -> Vec<Arc<Agent>> {
        let Ok(entries) = self.entries.read() else {
            return Vec::new();
        };
        if pattern.protocol.uses_password() && !pattern.challenge_server() {
            let mut matches = entries.passwords.iter().filter(|(key, _)| {
                key.protocol == pattern.protocol
                    && pattern.user.is_none_or(|user| user == key.user)
                    && pattern.domain.is_none_or(|domain| domain == key.domain)
                    && pattern.server == key.server.as_deref()
                    && pattern.service == key.service.as_deref()
                    && pattern.realm == key.realm.as_deref()
                    && pattern.essid == key.essid.as_deref()
            });
            return matches
                .next()
                .filter(|_| matches.next().is_none())
                .map(|(_, agent)| Arc::clone(agent))
                .into_iter()
                .collect();
        }
        let user = if pattern.challenge_server() {
            &self.default
        } else {
            pattern.user.unwrap_or(&self.default)
        };
        let domain = pattern.domain.or_else(|| {
            (pattern.protocol != Protocol::P9Any).then_some(self.domain.as_str())
        });
        let mut agents: Vec<_> = entries
            .tickets
            .iter()
            .filter(|((name, key_domain), _)| {
                name == user && domain.is_none_or(|domain| domain == key_domain)
            })
            .map(|(_, entry)| Arc::clone(&entry.agent))
            .collect();
        agents.sort_by_key(|agent| agent.domain != self.domain);
        agents
    }

    pub(super) fn list(&self) -> Result<Vec<u8>, &'static str> {
        let entries = self.entries.read().map_err(|_| "keyring unavailable")?;
        let mut listing = String::new();
        for ((user, domain), entry) in &entries.tickets {
            for (protocol, source) in [("dp9ik", entry.aes_source), ("p9sk1", entry.des_source)] {
                if let Some(source) = source {
                    writeln!(
                        listing,
                        "key proto={protocol} dom={domain} user={user} role={} {source}",
                        self.role.as_str()
                    )
                    .unwrap();
                }
            }
        }
        let mut listing = listing.into_bytes();
        for key in entries.passwords.keys() {
            listing.extend_from_slice(b"key");
            for (name, value) in [
                ("proto", Some(key.protocol.name())),
                ("dom", Some(key.domain.as_str())),
                ("user", (!key.user.is_empty()).then_some(key.user.as_str())),
                ("role", (key.protocol != Protocol::Pass).then_some("client")),
                ("server", key.server.as_deref()),
                ("service", key.service.as_deref()),
                ("realm", key.realm.as_deref()),
                ("essid", key.essid.as_deref()),
            ] {
                if let Some(value) = value {
                    listing.push(b' ');
                    listing.extend_from_slice(name.as_bytes());
                    listing.push(b'=');
                    quote_field(&mut listing, value);
                }
            }
            listing.extend_from_slice(b" !password?\n");
        }
        Ok(listing)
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
        let (mut server, mut service, mut realm, mut essid) = (None, None, None, None);
        for field in fields {
            let (name, value) = field.split_once('=').ok_or("expected attribute value")?;
            match name {
                "proto" => match Protocol::parse(value) {
                    Some(protocol)
                        if !matches!(protocol, Protocol::P9Any | Protocol::P9Cr) && !protocols.contains(&protocol) =>
                    {
                        protocols.push(protocol)
                    }
                    _ => return Err("unsupported or repeated key protocol"),
                },
                "user" if user.is_none() && valid_user(value) => user = Some(value),
                "dom" if domain.is_none() && !value.is_empty() => domain = Some(value),
                "role" if role.is_none() => role = Some(value),
                "server" if server.is_none() && !value.is_empty() => server = Some(value),
                "service" if service.is_none() && !value.is_empty() => service = Some(value),
                "realm" if realm.is_none() && !value.is_empty() => realm = Some(value),
                "essid" if essid.is_none() => essid = Some(value),
                "!password" if secret.is_none() => secret = Some((value, "!password?")),
                "!hex" if secret.is_none() => secret = Some((value, "!hex?")),
                _ => return Err("invalid key attribute"),
            }
        }
        let (secret, source) = secret.ok_or("no key data")?;
        if protocols.is_empty() {
            return Err("key without protocol");
        }
        let domain = domain.unwrap_or(&self.domain);
        let mail = protocols
            .iter()
            .any(|protocol| matches!(protocol, Protocol::Apop | Protocol::Cram));
        let passwords = protocols.iter().any(|protocol| protocol.uses_password());
        let tickets = protocols.iter().any(|protocol| !protocol.uses_password());
        let wpa = protocols.contains(&Protocol::WpaPsk);
        let user = user.or((wpa || protocols.as_slice() == [Protocol::Vnc]).then_some("")).ok_or("key without user")?;
        if protocols.contains(&Protocol::HttpDigest) != realm.is_some() {
            return Err("invalid HTTP digest realm scope");
        }
        if (wpa && (essid.is_none() || server.is_some() || service.is_some()))
            || essid.is_some_and(|name| {
                !(1..=32).contains(&name.len()) || (!wpa && (protocols.as_slice() != [Protocol::Pass] || service != Some("wpa")))
            })
        {
            return Err("invalid WPA ESSID scope");
        }
        if tickets
            && (!valid_domain(domain)
                || (domain != self.domain && !self.auth_domains.contains_key(domain))
                || server.is_some()
                || service.is_some()
                || role.is_some_and(|role| role != self.role.as_str()))
        {
            return Err("invalid ticket key scope");
        }
        if passwords
            && (protocols.len() != 1
                || role.is_some_and(|role| role != "client")
                || source != "!password?"
                || secret.is_empty()
                || 2 * secret.len() + user.len() + 6 > AUTH_RPC_MAX
                || (mail && server.is_none()))
        {
            return Err("invalid password key scope or data");
        }
        let mut des = None;
        let mut aes = None;
        for &protocol in &protocols {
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
                Protocol::Pass | Protocol::Apop | Protocol::Chap | Protocol::Cram | Protocol::HttpDigest | Protocol::WpaPsk | Protocol::Vnc => {}
                Protocol::P9Any | Protocol::P9Cr => unreachable!(),
            }
        }
        let wpa_pmk = if wpa {
            Some(Arc::new(wpapsk::master_key(secret, essid.ok_or("missing WPA ESSID")?)?))
        } else {
            None
        };
        let mut entries = self.entries.write().map_err(|_| "keyring unavailable")?;
        if passwords {
            let agent = Arc::new(Agent {
                domain: domain.to_owned(),
                user: user.to_owned(),
                key: Credential {
                    des: None,
                    aes: None,
                },
                password: (!wpa).then(|| Arc::new(Zeroizing::new(secret.to_owned()))),
                realm: realm.map(str::to_owned),
                wpa_pmk,
                role: Role::Client,
                auth_server: None,
            });
            for protocol in protocols
                .into_iter()
                .filter(|protocol| protocol.uses_password())
            {
                entries.passwords.insert(
                    PasswordKey {
                        protocol,
                        user: user.to_owned(),
                        domain: domain.to_owned(),
                        server: server.map(str::to_owned),
                        service: service.map(str::to_owned),
                        realm: realm.map(str::to_owned),
                        essid: essid.map(str::to_owned),
                    },
                    Arc::clone(&agent),
                );
            }
        }
        if !tickets {
            return Ok(());
        }
        let scope = (user.to_owned(), domain.to_owned());
        let current = entries.tickets.get(&scope);
        let replace_des = des.is_some();
        let replace_aes = aes.is_some();
        let key = Credential {
            des: des.or_else(|| current.and_then(|entry| entry.agent.key.des.clone())),
            aes: aes.or_else(|| current.and_then(|entry| entry.agent.key.aes.clone())),
        };
        let entry = Entry {
            agent: Arc::new(Agent {
                domain: domain.to_owned(),
                user: user.to_owned(),
                key,
                password: None,
                realm: None,
                wpa_pmk: None,
                role: self.role,
                auth_server: if domain == self.domain {
                    self.auth_server
                } else {
                    self.auth_domains.get(domain).copied()
                },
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
        entries.tickets.insert(scope, entry);
        Ok(())
    }

    fn delete(&self, fields: &[Zeroizing<String>]) -> Result<(), &'static str> {
        let mut filters = BTreeMap::new();
        for field in fields {
            let (name, value) = field
                .split_once('=')
                .map_or((field.as_str(), None), |(name, value)| (name, Some(value)));
            match (name, value) {
                ("proto" | "user" | "dom" | "role" | "server" | "service" | "realm" | "essid", Some(_)) => {}
                (
                    "proto?" | "user?" | "dom?" | "role?" | "server?" | "service?" | "realm?" | "!hex?"
                    | "!password?" | "essid?",
                    None,
                ) => {}
                _ => return Err("invalid deletion pattern"),
            }
            if filters.insert(name, value).is_some() {
                return Err("repeated deletion attribute");
            }
        }
        let matches = |name, query, value: Option<&str>| {
            filters.get(name).is_none_or(|expected| *expected == value)
                && (!filters.contains_key(query) || value.is_some())
        };
        let mut entries = self.entries.write().map_err(|_| "keyring unavailable")?;
        let mut deleted = false;
        entries.tickets.retain(|(user, domain), entry| {
            let select = |protocol, source: Option<&str>| {
                source.is_some_and(|source| {
                    matches("user", "user?", Some(user))
                        && matches("proto", "proto?", Some(protocol))
                        && matches("dom", "dom?", Some(domain))
                        && matches("role", "role?", Some(self.role.as_str()))
                        && matches("server", "server?", None)
                        && matches("service", "service?", None)
                        && matches("realm", "realm?", None)
                        && matches("essid", "essid?", None)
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
        entries.passwords.retain(|key, _| {
            let selected = matches("proto", "proto?", Some(key.protocol.name()))
                && matches("user", "user?", (!key.user.is_empty()).then_some(key.user.as_str()))
                && matches("dom", "dom?", Some(&key.domain))
                && matches(
                    "role",
                    "role?",
                    (key.protocol != Protocol::Pass).then_some("client"),
                )
                && matches("server", "server?", key.server.as_deref())
                && matches("service", "service?", key.service.as_deref())
                && matches("realm", "realm?", key.realm.as_deref())
                && matches("essid", "essid?", key.essid.as_deref())
                && !filters.contains_key("!hex?");
            deleted |= selected;
            !selected
        });
        deleted.then_some(()).ok_or("found no keys to delete")
    }
}
