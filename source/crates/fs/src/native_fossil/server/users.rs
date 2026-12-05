use super::{FossilNode, Result};
use plan9_common::error::Error;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Default)]
pub(super) struct Users {
    ids: BTreeMap<String, Group>,
    names: BTreeMap<String, String>,
}

struct Group {
    name: String,
    leader: Option<String>,
    members: BTreeSet<String>,
}

pub(in crate::native_fossil) fn valid_id(id: &[u8]) -> bool {
    !id.is_empty()
        && id.len() < 28
        && id.iter().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
}

impl Users {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        let mut users = Self::default();
        for (index, line) in text.lines().enumerate() {
            let invalid = || io::Error::new(io::ErrorKind::InvalidData,
                std::format!("invalid Fossil users entry at line {}", index + 1));
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let fields: Vec<_> = line.split(':').map(str::trim).collect();
            let &[id, name, leader, members] = fields.as_slice() else {
                return Err(invalid());
            };
            if !valid_id(id.as_bytes()) || !valid_id(name.as_bytes())
                || (!leader.is_empty() && !valid_id(leader.as_bytes()))
                || users.ids.contains_key(id) || users.names.contains_key(name)
                || (id == "none") != (name == "none")
            {
                return Err(invalid());
            }
            let mut group = Group {
                name: name.to_string(),
                leader: (!leader.is_empty()).then(|| leader.to_string()),
                members: BTreeSet::new(),
            };
            if !members.is_empty() {
                for member in members.split(',').map(str::trim) {
                    if !valid_id(member.as_bytes()) || !group.members.insert(member.to_string()) {
                        return Err(invalid());
                    }
                }
            }
            users.ids.insert(id.to_string(), group);
            users.names.insert(name.to_string(), id.to_string());
        }
        if !users.names.keys().any(|name| name != "none") {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Fossil users file has no login identities"));
        }
        for group in users.ids.values() {
            if group.members.iter().chain(&group.leader).any(|name| !users.names.contains_key(name)) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown Fossil group member or leader"));
            }
        }
        Ok(users)
    }

    pub(super) fn login(&self, name: &str) -> Result<Access<'_>> {
        let (name, id) = self.names.get_key_value(name)
            .filter(|(name, _)| name.as_str() != "none")
            .ok_or("user is not authorized for this file system")?;
        Ok(Access::User { users: self, name, id })
    }

    fn group(&self, id: &[u8]) -> Option<&Group> {
        self.ids.get(core::str::from_utf8(id).ok()?)
    }

    fn member(&self, group_id: &[u8], name: &str) -> bool {
        self.group(group_id).is_some_and(|group| group.name == name || group.members.contains(name))
    }

    fn leader(&self, group_id: &[u8], name: &str) -> bool {
        self.group(group_id).is_some_and(|group| match &group.leader {
            Some(leader) => leader == name,
            None => self.member(group_id, name),
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Access<'a> {
    Other,
    Owner,
    User { users: &'a Users, name: &'a str, id: &'a str },
}

impl<'a> Access<'a> {
    pub(super) fn permit(self, node: &FossilNode, bits: u32) -> Result<()> {
        let mask = match self {
            Self::Other => node.mode,
            Self::Owner => node.mode >> 6,
            Self::User { users, name, id } => {
                let mut mask = if users.member(b"noworld", name) {
                    node.mode & u32::from(node.is_dir())
                } else {
                    node.mode
                };
                if users.member(&node.gid, name) {
                    mask |= node.mode >> 3;
                }
                if node.uid == id.as_bytes() {
                    mask |= node.mode >> 6;
                }
                mask
            }
        };
        if mask & bits != bits {
            return Err(Error::Eacces.strerror());
        }
        Ok(())
    }

    pub(super) fn writable(self) -> Result<()> {
        if let Self::User { users, name, .. } = self {
            if users.ids.contains_key("write") && !users.member(b"write", name) {
                return Err(Error::Erofs.strerror());
            }
        }
        Ok(())
    }

    pub(super) fn modifier(self) -> Option<&'a [u8]> {
        match self {
            Self::User { id, .. } => Some(id.as_bytes()),
            _ => None,
        }
    }

    pub(super) fn display(self, id: &[u8]) -> Result<String> {
        if let Self::User { users, .. } = self {
            if let Some(group) = users.group(id) {
                return Ok(group.name.clone());
            }
        }
        core::str::from_utf8(id).map(String::from).map_err(|_| "invalid Fossil text")
    }

    pub(super) fn set_metadata(self, node: &FossilNode, group: &str, owner_required: bool) -> Result<Option<&'a [u8]>> {
        let Self::User { users, name, id } = self else {
            return if group.is_empty() { Ok(None) } else { Err("unsupported stat fields") };
        };
        let new_group = if group.is_empty() {
            None
        } else {
            let new = users.names.get(group).ok_or("unknown Fossil group")?.as_bytes();
            (new != node.gid).then_some(new)
        };
        let owner = id.as_bytes() == node.uid;
        let leads_current = users.leader(&node.gid, name);
        let leads_new = new_group.is_some_and(|new| users.leader(new, name));
        if (owner_required && !(owner || leads_current || leads_new))
            || new_group.is_some_and(|new| !(owner && users.member(new, name) || leads_current && leads_new))
        {
            return Err(Error::Eacces.strerror());
        }
        Ok(new_group)
    }
}
