// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2020 Jon Gjengset
// Adapted from openssh 0.11.6 src/builder.rs (see SOURCE.md).

use alloc::{format, string::String};

use super::{
    common::Result,
    config::{parse_bool, parse_port},
};

#[derive(Clone, Copy, Default)]
pub enum StrictHostKeyChecking {
    #[default]
    Ask,
    Yes,
}

/// Connection options consumed directly by the Sunset client.
#[derive(Default)]
pub struct SessionBuilder {
    pub user: Option<String>,
    pub port: Option<u16>,
    pub keyfile: Option<String>,
    pub config_file: Option<String>,
    pub user_known_hosts_file: Option<String>,
    pub host_name: Option<String>,
    pub batch_mode: Option<bool>,
    pub password_authentication: Option<bool>,
    pub public_key_authentication: Option<bool>,
    pub strict_host_key_checking: Option<StrictHostKeyChecking>,
}

impl SessionBuilder {
    /// Apply a username and port from `[user@]host` or `ssh://[user@]host[:port]`.
    /// IPv6 addresses with an explicit URI port must use brackets.
    pub fn resolve<'a>(&mut self, destination: &'a str) -> Result<&'a str> {
        let uri = destination.strip_prefix("ssh://");
        let mut destination = uri.unwrap_or(destination);
        if let Some(at) = destination.rfind('@') {
            let user = &destination[..at];
            if user.is_empty() || user.contains('@') || user.contains(':') {
                return Err("invalid SSH username".into());
            }
            self.user = Some(user.into());
            destination = &destination[at + 1..];
        }

        if let Some(address) = destination.strip_prefix('[') {
            let (host, suffix) = address
                .split_once(']')
                .ok_or("invalid bracketed SSH address")?;
            if !suffix.is_empty() {
                let port = suffix
                    .strip_prefix(':')
                    .filter(|_| uri.is_some())
                    .ok_or("invalid SSH destination port")?;
                self.port = Some(parse_port(port)?);
            }
            destination = host;
        } else if uri.is_some() {
            if let Some((host, port)) = destination.rsplit_once(':') {
                if host.contains(':') {
                    return Err("use brackets around IPv6 addresses in SSH URIs".into());
                }
                self.port = Some(parse_port(port)?);
                destination = host;
            }
        }

        if !valid_host(destination) {
            return Err("invalid SSH destination".into());
        }
        Ok(destination)
    }

    /// Keep the first value provided by arguments, user config or system config.
    pub fn option(&mut self, name: &str, value: &str) -> Result<()> {
        match name.to_ascii_lowercase().as_str() {
            "user" => {
                self.user.get_or_insert_with(|| value.into());
            }
            "hostname" if valid_host(value) => {
                self.host_name.get_or_insert_with(|| value.into());
            }
            "port" => {
                self.port.get_or_insert(parse_port(value)?);
            }
            "identityfile" => {
                self.keyfile.get_or_insert_with(|| value.into());
            }
            "userknownhostsfile" => {
                self.user_known_hosts_file
                    .get_or_insert_with(|| value.into());
            }
            "batchmode" => {
                self.batch_mode.get_or_insert(parse_bool(value)?);
            }
            "passwordauthentication" => {
                self.password_authentication
                    .get_or_insert(parse_bool(value)?);
            }
            "pubkeyauthentication" => {
                self.public_key_authentication
                    .get_or_insert(parse_bool(value)?);
            }
            "stricthostkeychecking" => {
                let policy = if value.eq_ignore_ascii_case("ask") {
                    StrictHostKeyChecking::Ask
                } else if value.eq_ignore_ascii_case("yes") {
                    StrictHostKeyChecking::Yes
                } else {
                    return Err(format!("unsupported or invalid SSH option {name}"));
                };
                self.strict_host_key_checking.get_or_insert(policy);
            }
            _ => return Err(format!("unsupported or invalid SSH option {name}")),
        }
        Ok(())
    }
}

fn valid_host(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:%".contains(&byte))
}
