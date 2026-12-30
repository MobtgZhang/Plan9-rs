//! Interactive line editor for `rc`.
//!
//! The kernel deliberately has no terminal line discipline: `/dev/console`
//! hands the shell raw bytes, exactly like Plan 9's `cons` device.  All of
//! the interactive behaviour therefore lives here, in the user-space shell:
//!
//! * echo of typed characters,
//! * `DEL`/`BS` erase one character,
//! * `TAB` completes command names from the shell search path,
//! * `UP`/`DOWN` walk the command history, and
//! * `Ctrl-A/E/U/K/W/L` provide the usual line-editing shortcuts.
//!
//! Escape sequences use the ANSI/VT100 forms (`ESC [ A` …), which is what
//! QEMU's serial console and the PS/2 keyboard driver both produce.

use alloc::{collections::BTreeSet, string::String, vec::Vec};
use cmd::{hostname::system_name, syscall, DirReader};
use super::history::History;

/// Maximum length of one edited line.
pub const MAX_LINE: usize = 512;

// ---------------------------------------------------------------------------
// Console output helpers
// ---------------------------------------------------------------------------

fn put(b: &[u8]) {
    syscall::write_all(1, b);
}

/// Erase `n` characters to the left of the cursor.
fn erase_left(n: usize) {
    for _ in 0..n {
        put(b"\x08 \x08");
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// Read one byte from the console, blocking until it arrives.
fn read_byte(console: bool) -> Option<u8> {
    let mut b = 0u8;
    loop {
        let n = syscall::read(0, &mut b, 1);
        if n == 1 {
            return Some(b);
        }
        if matches!(n, syscall::EINTR | syscall::EAGAIN) {
            continue;
        }
        if n < 0 || !console {
            return None;
        }
        syscall::yield_cpu();
    }
}

// ---------------------------------------------------------------------------
// TAB completion
// ---------------------------------------------------------------------------

/// Complete a command or path from the same namespace used for execution.
fn complete(
    line: &mut [u8],
    len: usize,
    prompt: &[u8],
    paths: &[String],
    builtins: &[&str],
) -> usize {
    let word_start = line[..len]
        .iter()
        .rposition(|byte| byte.is_ascii_whitespace() || b";|&".contains(byte))
        .map_or(0, |position| position + 1);
    let Ok(prefix) = core::str::from_utf8(&line[word_start..len]) else { return 0 };
    let before = &line[..word_start];
    let is_command = before.iter().rev().find(|byte| !byte.is_ascii_whitespace())
        .is_none_or(|byte| b";|&".contains(byte));

    let mut candidates = BTreeSet::new();
    if is_command && !prefix.contains('/') {
        candidates.extend(builtins.iter().filter(|name| name.starts_with(prefix)).map(|name| String::from(*name)));
        candidates.extend(command_names(paths, prefix));
    } else {
        let (directory, base) = prefix.rfind('/').map_or(("", prefix), |slash| prefix.split_at(slash + 1));
        collect_entries(directory, directory, base, false, &mut candidates);
    }
    let Some(first) = candidates.first() else { return 0 };
    let common_length = candidates.iter().skip(1).fold(first.len(), |length, name| {
        first.bytes().take(length).zip(name.bytes()).take_while(|(a, b)| a == b).count()
    });
    let extension = &first.as_bytes()[prefix.len()..common_length];
    if candidates.len() > 1 && extension.is_empty() {
        put(b"\r\n");
        for candidate in &candidates {
            put(candidate.as_bytes());
            put(b"  ");
        }
        put(b"\r\n");
        put(prompt);
        put(&line[..len]);
    }
    let mut count = extension.len().min(line.len() - len);
    while !first.is_char_boundary(prefix.len() + count) {
        count -= 1;
    }
    line[len..len + count].copy_from_slice(&extension[..count]);
    put(&extension[..count]);
    if candidates.len() == 1 && count == extension.len() && !first.ends_with('/') && len + count < line.len() {
        line[len + count] = b' ';
        put(b" ");
        count += 1;
    }
    count
}

pub fn command_names(paths: &[String], prefix: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for path in paths {
        collect_entries(path, "", prefix, true, &mut names);
    }
    names
}

fn collect_entries(directory: &str, prefix: &str, base: &str, commands: bool, out: &mut BTreeSet<String>) {
    let directory = if directory.is_empty() { "." } else { directory };
    let fd = cmd::open_read(directory);
    if fd < 0 {
        return;
    }
    let mut reader = DirReader::new(fd);
    while let Some((name, mode)) = reader.next_entry() {
        let Ok(name) = core::str::from_utf8(name) else { continue };
        if !name.starts_with(base) || (name.starts_with('.') && !base.starts_with('.')) {
            continue;
        }
        let is_dir = mode & syscall::DMDIR != 0;
        if commands && (is_dir || mode & 0o111 == 0) {
            continue;
        }
        let mut entry = String::from(prefix);
        entry.push_str(name);
        if is_dir {
            entry.push('/');
        }
        out.insert(entry);
    }
    syscall::close(fd);
}

// ---------------------------------------------------------------------------
// Line editing
// ---------------------------------------------------------------------------

/// Outcome of one editing pass.
pub enum Edit {
    /// A complete line was entered (length in bytes).
    Line(usize),
    /// Ctrl-C canceled the current command.
    Interrupt,
    /// End of input: the console will deliver nothing more.
    Eof,
}

/// Edit one line interactively.
///
/// Characters are echoed as they are typed; the returned length excludes
/// the terminating newline.
pub fn edit_line(
    line: &mut [u8],
    hist: &History,
    prompt: &[u8],
    paths: &[String],
    builtins: &[&str],
    console: bool,
) -> Edit {
    let mut len = 0usize;
    let mut hist_pos = hist.len();
    let mut draft = Vec::new();
    let mut escape = Escape::Ground;

    loop {
        let Some(mut b) = read_byte(console) else {
            return Edit::Eof;
        };

        // A serial terminal or SSH connection can deliver each byte of
        // a single key in a different read.
        let previous = core::mem::replace(&mut escape, Escape::Ground);
        match (previous, b) {
            (_, 0x1b) => {
                escape = Escape::Start;
                continue;
            }
            (Escape::Start, b'[' | b'O') | (Escape::Sequence, 0x20..=0x3f) => {
                escape = Escape::Sequence;
                continue;
            }
            (Escape::Sequence, b'A') => b = 0x10, // Ctrl-P
            (Escape::Sequence, b'B') => b = 0x0e, // Ctrl-N
            (Escape::Sequence, 0x40..=0x7e) => continue,
            _ => {}
        }

        match b {
            b'\n' | b'\r' => {
                put(b"\r\n");
                return Edit::Line(len);
            }
            // Backspace: both DEL (0x7F, what most terminals send) and BS.
            0x7F | 0x08 => {
                if len > 0 {
                    len -= 1;
                    erase_left(1);
                }
            }
            b'\t' => {
                len += complete(line, len, prompt, paths, builtins);
            }
            // Ctrl-C: abandon the line.
            0x03 => {
                put(b"^C\r\n");
                return Edit::Interrupt;
            }
            // Ctrl-D: end of input on an empty line.
            0x04 => {
                if len == 0 {
                    put(b"\r\n");
                    return Edit::Eof;
                }
            }
            // Ctrl-A: beginning of line.  The cursor is tracked implicitly
            // at the end, so this simply erases what was typed.
            0x01 => {
                erase_left(len);
                len = 0;
            }
            // Ctrl-E: end of line (already there).
            0x05 => {}
            // Ctrl-U: erase the whole line.
            0x15 => {
                erase_left(len);
                len = 0;
            }
            // Ctrl-K: erase to end of line (already there).
            0x0B => {}
            // Ctrl-W: erase the previous word.
            0x17 => {
                let mut n = len;
                while n > 0 && line[n - 1] == b' ' {
                    n -= 1;
                }
                while n > 0 && line[n - 1] != b' ' {
                    n -= 1;
                }
                erase_left(len - n);
                len = n;
            }
            // Ctrl-L: clear the screen, keep the line.
            0x0C => {
                put(b"\x1b[2J\x1b[H");
                put(prompt);
                put(&line[..len]);
            }
            0x10 | 0x0e => {
                let next = if b == 0x10 {
                    hist_pos.saturating_sub(1)
                } else {
                    (hist_pos + 1).min(hist.len())
                };
                if next == hist_pos {
                    continue;
                }
                if hist_pos == hist.len() {
                    draft.clear();
                    draft.extend_from_slice(&line[..len]);
                }
                hist_pos = next;
                let entry = hist.at(hist_pos).unwrap_or(&draft);
                erase_left(len);
                len = entry.len().min(line.len());
                line[..len].copy_from_slice(&entry[..len]);
                put(&line[..len]);
            }
            // Printable ASCII (and UTF-8 continuation bytes, echoed raw).
            _ => {
                if len < line.len() {
                    line[len] = b;
                    len += 1;
                    put(&[b]);
                }
            }
        }
    }
}

enum Escape {
    Ground,
    Start,
    Sequence,
}

// ---------------------------------------------------------------------------
// Prompt
// ---------------------------------------------------------------------------

/// Render the default prompt using the effective user and the shell's home.
pub fn current_prompt(home: &str) -> String {
    let mut user = [0; 32];
    let count = syscall::getuser(&mut user).max(0) as usize;
    let user = core::str::from_utf8(user.get(..count).unwrap_or_default()).unwrap_or("?");
    let mut cwd = [0; 256];
    let count = syscall::getcwd(&mut cwd).max(0) as usize;
    let cwd = core::str::from_utf8(cwd.get(..count).unwrap_or_default()).unwrap_or("/");
    let mut host = [0; 128];
    let host = system_name(&mut host);
    let path = if !home.is_empty() && cwd == home {
        String::from("~")
    } else if let Some(suffix) = cwd.strip_prefix(home.trim_end_matches('/')).filter(|_| !home.is_empty())
        .filter(|suffix| suffix.starts_with('/'))
    {
        alloc::format!("~{suffix}")
    } else {
        String::from(cwd)
    };
    alloc::format!("{user}@{host}:{path}$ ")
}
