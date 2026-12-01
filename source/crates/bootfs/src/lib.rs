#![no_std]

pub mod handoff;

pub struct Entry<'archive> {
    pub name: &'archive [u8],
    pub data: &'archive [u8],
    pub mode: u32,
}

impl Entry<'_> {
    pub fn is_dir(&self) -> bool {
        self.mode & 0o170000 == 0o40000
    }

    pub fn is_trailer(&self) -> bool {
        self.name == b"TRAILER!!!"
    }
}

#[derive(Debug)]
pub struct InvalidArchive;

pub struct Entries<'archive> {
    remainder: Option<&'archive [u8]>,
}

impl<'archive> Entries<'archive> {
    pub fn new(archive: &'archive [u8]) -> Self {
        Self { remainder: Some(archive) }
    }
}

impl<'archive> Iterator for Entries<'archive> {
    type Item = Result<Entry<'archive>, InvalidArchive>;

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.remainder.take()?;
        match decode(remaining) {
            Some((entry, rest)) => {
                if !entry.is_trailer() {
                    self.remainder = Some(rest);
                }
                Some(Ok(entry))
            }
            None => Some(Err(InvalidArchive)),
        }
    }
}

fn decode(bytes: &[u8]) -> Option<(Entry<'_>, &[u8])> {
    const HEADER: usize = 110;
    if !matches!(bytes.get(..6)?, b"070701" | b"070702") {
        return None;
    }
    let mut fields = [0; 13];
    for (value, hex) in fields.iter_mut().zip(bytes.get(6..HEADER)?.chunks_exact(8)) {
        *value = read_hex(hex)?;
    }
    let mode = fields[1];
    let size = fields[6] as usize;
    let name_end = HEADER.checked_add(fields[11] as usize)?;
    let name = bytes.get(HEADER..name_end)?.strip_suffix(b"\0")?;
    if name.is_empty() || name.contains(&0) {
        return None;
    }
    let data_start = name_end.checked_next_multiple_of(4)?;
    let data_end = data_start.checked_add(size)?;
    let data = bytes.get(data_start..data_end)?;
    let remaining = bytes.get(data_end.checked_next_multiple_of(4)?..)?;
    Some((Entry { name, data, mode }, remaining))
}

fn read_hex(bytes: &[u8]) -> Option<u32> {
    bytes.iter().try_fold(0, |value, &byte| {
        let digit = char::from(byte).to_digit(16)?;
        Some(value * 16 + digit)
    })
}
