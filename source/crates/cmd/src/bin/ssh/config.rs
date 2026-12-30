use alloc::{format, string::String, vec::Vec};

use super::client_config::{expand_home, matches_host};
use super::common::{c_string, read_file, read_optional_file, File, Result};
use cmd::{syscall, DirReader};

/// The callback returns whether an Include at this position is active.
pub fn read(
    path: &str,
    required: bool,
    base: &str,
    home: Option<&str>,
    mut apply: impl FnMut(&str, &str, &mut bool) -> Result<()>,
) -> Result<()> {
    read_at(path, required, base, home, 0, true, &mut apply)
}

fn read_at(
    path: &str,
    required: bool,
    base: &str,
    home: Option<&str>,
    depth: usize,
    mut active: bool,
    apply: &mut impl FnMut(&str, &str, &mut bool) -> Result<()>,
) -> Result<()> {
    if depth == 16 {
        return Err(format!("{path}: Include nesting limit exceeded"));
    }
    let bytes = if required {
        read_file(path, 64 * 1024)?
    } else {
        read_optional_file(path, 64 * 1024)?.unwrap_or_default()
    };
    let contents = core::str::from_utf8(&bytes).map_err(|_| format!("{path}: invalid UTF-8"))?;
    for (index, line) in contents.lines().enumerate() {
        let mut quoted = false;
        let end = line.find(|ch| {
            if ch == '"' {
                quoted = !quoted;
            }
            ch == '#' && !quoted
        });
        let line = line[..end.unwrap_or(line.len())].trim();
        if line.is_empty() {
            continue;
        }
        let (name, value) = directive(line);
        let result = if name.eq_ignore_ascii_case("include") {
            include(value, base, home, depth, active, apply)
        } else {
            apply(name, value, &mut active)
        };
        result.map_err(|error| format!("{path}:{}: {error}", index + 1))?;
    }
    Ok(())
}

fn include(
    arguments: &str,
    base: &str,
    home: Option<&str>,
    depth: usize,
    active: bool,
    apply: &mut impl FnMut(&str, &str, &mut bool) -> Result<()>,
) -> Result<()> {
    for pattern in words(arguments)? {
        if !active {
            continue;
        }
        let path = if let Some(home) = home.filter(|_| pattern.starts_with("~/")) {
            expand_home(pattern, home)
        } else if pattern.starts_with('/') {
            pattern.into()
        } else if pattern.starts_with('~') {
            return Err("invalid Include path".into());
        } else {
            format!("{base}/{pattern}")
        };
        let (directory, leaf) = path.rsplit_once('/').ok_or("invalid Include path")?;
        if directory.contains(['*', '?']) {
            return Err("Include wildcards are supported in the filename".into());
        }
        if !leaf.contains(['*', '?']) {
            read_at(&path, false, base, home, depth + 1, true, apply)?;
            continue;
        }
        let directory = if directory.is_empty() { "/" } else { directory };
        let fd = syscall::open(c_string(directory)?.as_ptr(), syscall::OREAD | syscall::OCEXEC);
        if fd == syscall::ENOENT {
            continue;
        }
        if fd < 0 {
            return Err(format!("cannot open Include directory {directory}"));
        }
        let file = File(fd);
        let mut reader = DirReader::new(file.0);
        let mut names = Vec::<String>::new();
        while let Some((name, mode)) = reader.next_entry() {
            if mode & syscall::DMDIR != 0 {
                continue;
            }
            let Ok(name) = core::str::from_utf8(name) else { continue };
            if (!name.starts_with('.') || leaf.starts_with('.')) && matches_host(leaf, name) {
                names.push(name.into());
            }
        }
        names.sort_unstable();
        for name in names {
            read_at(&format!("{directory}/{name}"), true, base, home, depth + 1, true, apply)?;
        }
    }
    Ok(())
}

pub fn words(mut text: &str) -> Result<Vec<&str>> {
    let mut words = Vec::new();
    while !text.is_empty() {
        let end = if let Some(quoted) = text.strip_prefix('"') {
            let close = quoted.find('"').ok_or("unterminated quoted value")? + 2;
            if text[close..].starts_with(|ch: char| !ch.is_ascii_whitespace()) {
                return Err("expected whitespace after quoted value".into());
            }
            close
        } else {
            text.find(char::is_whitespace).unwrap_or(text.len())
        };
        words.push(value(&text[..end])?);
        text = text[end..].trim_start();
    }
    if words.is_empty() {
        return Err("configuration option requires a value".into());
    }
    Ok(words)
}

pub fn directive(line: &str) -> (&str, &str) {
    let end = line.find(|ch: char| ch == '=' || ch.is_ascii_whitespace()).unwrap_or(line.len());
    let (name, value) = line.split_at(end);
    let value = value.trim();
    let value = value.strip_prefix('=').unwrap_or(value).trim_start();
    (name, value)
}

pub fn value(word: &str) -> Result<&str> {
    if let Some(word) = word.strip_prefix('"').and_then(|word| word.strip_suffix('"')) {
        if !word.is_empty() && !word.contains('"') {
            return Ok(word);
        }
    } else if !word.is_empty() && !word.contains(|ch: char| ch.is_whitespace() || ch == '"') {
        return Ok(word);
    }
    Err("expected one configuration value".into())
}

pub fn parse_port(value: &str) -> Result<u16> {
    value.parse::<u16>().ok().filter(|&port| port != 0).ok_or_else(|| "invalid SSH port".into())
}

pub fn parse_bool(value: &str) -> Result<bool> {
    if value.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else if value.eq_ignore_ascii_case("no") {
        Ok(false)
    } else {
        Err("expected yes or no".into())
    }
}
