use alloc::{collections::VecDeque, format, string::String};
use cmd::syscall;

use super::{c_string, lineedit::MAX_LINE, Result};

pub const DEFAULT_SIZE: usize = 500;
pub const MAX_ENTRIES: usize = 4096;
const MAX_BYTES: usize = 96 * 1024;
const ORCLOSE: u32 = 0x40;
const EEXIST: i64 = -7;

struct Entry {
    text: String,
    pending: bool,
    erase_duplicates: bool,
}

pub struct History {
    entries: VecDeque<Entry>,
    bytes: usize,
    first: usize,
}

impl Default for History {
    fn default() -> Self {
        Self { entries: VecDeque::new(), bytes: 0, first: 1 }
    }
}

impl History {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn at(&self, index: usize) -> Option<&[u8]> {
        self.entries.get(index).map(|entry| entry.text.as_bytes())
    }

    pub fn show(&self, count: usize) {
        for (index, entry) in self.entries.iter().enumerate().skip(self.len().saturating_sub(count)) {
            cmd::outln(&format!("{:5}  {}", self.first + index, entry.text));
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn trim(&mut self, limit: usize) {
        while self.len() > limit || self.bytes > MAX_BYTES {
            self.discard_first();
        }
    }

    fn discard_first(&mut self) {
        if let Some(entry) = self.entries.pop_front() {
            self.bytes -= entry.text.len();
            self.first += 1;
        }
    }

    pub fn record(&mut self, line: &str, limit: usize, control: &str) {
        if line.trim().is_empty() || limit == 0 || line.len() > MAX_LINE || line.contains(['\n', '\r', '\0']) {
            return;
        }
        let control_has = |option| control.split(':').any(|value| value == option || value == "ignoreboth");
        if (control_has("ignorespace") && line.starts_with(' '))
            || (control_has("ignoredups") && self.entries.back().is_some_and(|entry| entry.text == line))
        {
            return;
        }
        let erase_duplicates = control.split(':').any(|value| value == "erasedups");
        if erase_duplicates {
            self.erase_duplicates(line);
        }
        self.push(line, limit, true, erase_duplicates);
    }

    fn erase_duplicates(&mut self, line: &str) {
        self.entries.retain(|entry| {
            if entry.text == line {
                self.bytes -= entry.text.len();
                return false;
            }
            true
        });
    }

    fn push(&mut self, line: &str, limit: usize, pending: bool, erase_duplicates: bool) {
        if limit == 0 {
            return;
        }
        while self.len() >= limit || self.bytes + line.len() > MAX_BYTES {
            self.discard_first();
        }
        self.bytes += line.len();
        self.entries.push_back(Entry { text: String::from(line), pending, erase_duplicates });
    }

    pub fn read(&mut self, path: &str, limit: usize, optional: bool) -> Result<()> {
        let path = c_string(String::from(path))?;
        let fd = syscall::open(path.as_ptr(), syscall::OREAD | syscall::OCEXEC);
        if fd == syscall::ENOENT && optional {
            return Ok(());
        }
        if fd < 0 {
            return Err("cannot open history file");
        }
        let file = File(fd);
        let mut chunk = [0; 1024];
        let mut line = [0; MAX_LINE];
        let mut used = 0;
        loop {
            let count = match syscall::read(file.0, chunk.as_mut_ptr(), chunk.len()) {
                syscall::EINTR => continue,
                count if count >= 0 => count as usize,
                _ => return Err("cannot read history file"),
            };
            for &byte in &chunk[..count] {
                if byte == b'\n' {
                    self.load_line(&line, used, limit);
                    used = 0;
                } else if used < line.len() {
                    line[used] = byte;
                    used += 1;
                } else {
                    used = line.len() + 1;
                }
            }
            if count == 0 {
                self.load_line(&line, used, limit);
                return Ok(());
            }
        }
    }

    fn load_line(&mut self, line: &[u8], used: usize, limit: usize) {
        if let Some(text) = line.get(..used).and_then(|line| core::str::from_utf8(line).ok()) {
            let text = text.trim_end_matches('\r');
            let timestamp = text.strip_prefix('#')
                .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
            if !text.is_empty() && !timestamp && !text.contains('\0') {
                self.push(text, limit, false, false);
            }
        }
    }

    pub fn save(&mut self, path: &str, limit: usize, replace: bool) -> Result<()> {
        if !replace && limit != 0 && !self.entries.iter().any(|entry| entry.pending) {
            return Ok(());
        }
        let path_c = c_string(String::from(path))?;
        let _lock = lock(path)?;
        let mut merged = History::default();
        if !replace && limit != 0 {
            merged.read(path, limit, true)?;
        }
        for entry in self.entries.iter().filter(|entry| replace || entry.pending) {
            if !replace && entry.erase_duplicates {
                merged.erase_duplicates(&entry.text);
            }
            merged.push(&entry.text, limit, false, false);
        }
        let fd = syscall::create3(path_c.as_ptr(), syscall::OWRITE | syscall::OCEXEC, 0o600);
        if fd < 0 {
            return Err("cannot write history file");
        }
        let file = File(fd);
        for entry in &merged.entries {
            let mut line = [0; MAX_LINE + 1];
            let size = entry.text.len();
            line[..size].copy_from_slice(entry.text.as_bytes());
            line[size] = b'\n';
            let mut rest = &line[..=size];
            while !rest.is_empty() {
                match syscall::write(file.0, rest.as_ptr(), rest.len()) {
                    syscall::EINTR => continue,
                    count if count > 0 => rest = &rest[count as usize..],
                    _ => return Err("cannot write history file"),
                }
            }
        }
        for entry in &mut self.entries {
            entry.pending = false;
        }
        Ok(())
    }
}

fn lock(path: &str) -> Result<File> {
    let path = c_string(format!("{path}.lock"))?;
    // create_into uses Plan 9 open modes and removes the lock when its descriptor closes.
    let fd = syscall::open(c"/dev/null".as_ptr().cast(), syscall::OREAD | syscall::OCEXEC);
    if fd < 0 {
        return Err("cannot open history lock descriptor");
    }
    let file = File(fd);
    for _ in 0..50 {
        match syscall::create_into(path.as_ptr(), syscall::OWRITE | syscall::OEXCL | syscall::OCEXEC | ORCLOSE, 0o600, file.0) {
            EEXIST => { syscall::sleep_ms(10); }
            result if result >= 0 => return Ok(file),
            _ => break,
        }
    }
    Err("cannot lock history file")
}

struct File(i64);

impl Drop for File {
    fn drop(&mut self) {
        syscall::close(self.0);
    }
}
