//! Executable image format used by the kernel's ELF loader.

use alloc::vec::Vec;
use core::ops::{Range, RangeInclusive};

#[path = "dynamic.rs"]
pub mod dynamic;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PT_GNU_RELRO: u32 = 0x6474_e552;

pub struct LoadSegment {
    pub file: Range<usize>,
    pub memory: Range<u64>,
    pub writable: bool,
    pub executable: bool,
}

pub struct Image {
    pub entry: u64,
    pub segments: Vec<LoadSegment>,
    /// Absolute interpreter pathname in the source file, without its NUL.
    pub interpreter: Option<Range<usize>>,
    pub program_headers: Option<ProgramHeaders>,
    pub(crate) dynamic: Option<Range<usize>>,
    relro: Option<Range<u64>>,
    linked_range: Range<u64>,
    pointer_sections: Vec<Range<usize>>,
    bias: u64,
    format: Format,
}

#[derive(Clone, Copy)]
pub struct ProgramHeaders {
    pub address: u64,
    pub size: usize,
    pub count: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Load {
    Static,
    Executable { pie_bias: u64 },
    Interpreter,
    Library,
}

impl Image {
    /// Load an image prepared by the native a.out parser without ELF relocations.
    pub fn fixed(entry: u64, segments: Vec<LoadSegment>) -> Self {
        Self {
            entry,
            segments,
            interpreter: None,
            program_headers: None,
            dynamic: None,
            relro: None,
            linked_range: 0..0,
            pointer_sections: Vec::new(),
            bias: 0,
            format: Format::new(false, true, 0, 1, 0),
        }
    }

    /// Pages sealed by the in-kernel eager linker.
    pub fn relro(&self) -> Option<&Range<u64>> {
        self.relro.as_ref()
    }

    /// Apply the bias to pointer slots in the original image buffer.
    pub fn relocate_pointers(&self, data: &mut [u8]) {
        for range in &self.pointer_sections {
            for slot in data[range.clone()].chunks_exact_mut(self.format.word_size()) {
                let address = self.format.word(slot, 0);
                if self.linked_range.contains(&address) {
                    let address = address + self.bias;
                    match (self.format.elf32, self.format.little_endian) {
                        (true, true) => slot.copy_from_slice(&(address as u32).to_le_bytes()),
                        (true, false) => slot.copy_from_slice(&(address as u32).to_be_bytes()),
                        (false, true) => slot.copy_from_slice(&address.to_le_bytes()),
                        (false, false) => slot.copy_from_slice(&address.to_be_bytes()),
                    }
                }
            }
        }
    }
}

/// ELF class, byte order and address-space constraints of the loader.
#[derive(Clone, Copy)]
pub struct Format {
    elf32: bool,
    little_endian: bool,
    machine: u16,
    page_size: usize,
    max_segments: usize,
}

impl Format {
    pub const fn new(
        elf32: bool,
        little_endian: bool,
        machine: u16,
        page_size: usize,
        max_segments: usize,
    ) -> Self {
        assert!(page_size.is_power_of_two());
        Self { elf32, little_endian, machine, page_size, max_segments }
    }

    pub fn parse(self, data: &[u8], bias: u64, memory: Range<u64>) -> Option<Image> {
        self.parse_image(data, bias, memory, Load::Static)
    }

    pub fn parse_executable(self, data: &[u8], bias: u64, pie_bias: u64, memory: Range<u64>) -> Option<Image> {
        self.parse_image(data, bias, memory, Load::Executable { pie_bias })
    }

    /// The interpreter owns its own dynamic relocations and cannot request
    /// a second interpreter. ET_DYN is based at the start of the supplied window.
    pub fn parse_interpreter(self, data: &[u8], memory: Range<u64>) -> Option<(Image, u64)> {
        let image = self.parse_image(data, 0, memory, Load::Interpreter)?;
        let base = image.bias;
        Some((image, base))
    }

    pub fn parse_library(self, data: &[u8], memory: Range<u64>) -> Option<Image> {
        self.parse_image(data, memory.start, memory, Load::Library)
    }

    fn parse_image(self, data: &[u8], bias: u64, memory: Range<u64>, load: Load) -> Option<Image> {
        let word = self.word_size();
        let header_size = if self.elf32 { 52 } else { 64 };
        let program_size = if self.elf32 { 32 } else { 56 };
        let header = data.get(..header_size)?;
        let class = if self.elf32 { 1 } else { 2 };
        let endian = if self.little_endian { 1 } else { 2 };
        if header[..7] != [0x7f, b'E', b'L', b'F', class, endian, 1]
            || !matches!(self.half(header, 16), 2 | 3) || self.half(header, 18) != self.machine
            || self.integer(header, 20) != 1
        {
            return None;
        }

        let program_offset = self.word(header, 24 + word);
        let program_stride = usize::from(self.half(header, header_size - 10));
        let program_count = usize::from(self.half(header, header_size - 8));
        if program_offset < header_size as u64 || program_stride < program_size || program_count == 0 {
            return None;
        }
        let program_file = file_range(program_offset, program_stride.checked_mul(program_count)? as u64)?;
        let programs = data.get(program_file.clone())?;
        let mut interpreter = None;
        let mut dynamic = None;
        let mut tls = false;
        let mut relro = None;
        for program in programs.chunks_exact(program_stride) {
            match self.integer(program, 0) {
                PT_DYNAMIC => {
                    if dynamic.is_some() || load == Load::Static {
                        return None;
                    }
                    let offset = self.word(program, if self.elf32 { 4 } else { 8 });
                    let size = self.word(program, if self.elf32 { 16 } else { 32 });
                    let range = file_range(offset, size)?;
                    data.get(range.clone())?;
                    dynamic = Some(range);
                }
                PT_INTERP if matches!(load, Load::Executable { .. }) && interpreter.is_none() => {
                    let offset = self.word(program, if self.elf32 { 4 } else { 8 });
                    let length = self.word(program, if self.elf32 { 16 } else { 32 });
                    if !(2..=4096).contains(&length) {
                        return None;
                    }
                    let mut range = file_range(offset, length)?;
                    let path = data.get(range.clone())?.strip_suffix(&[0])?;
                    if path.first() != Some(&b'/') || path.contains(&0) {
                        return None;
                    }
                    range.end -= 1;
                    interpreter = Some(range);
                }
                PT_INTERP => return None,
                PT_TLS => tls = true,
                PT_GNU_RELRO => {
                    if relro.is_some() {
                        return None;
                    }
                    let address = self.word(program, if self.elf32 { 8 } else { 16 });
                    let size = self.word(program, if self.elf32 { 20 } else { 40 });
                    relro = Some((address, size));
                }
                _ => {}
            }
        }
        let eager = load == Load::Library
            || interpreter.as_ref().is_some_and(|path| dynamic::is_eager_interpreter(&data[path.clone()]));
        if eager && (tls || dynamic.is_none()) {
            return None;
        }
        if dynamic.is_some() && interpreter.is_none() && !matches!(load, Load::Interpreter | Load::Library) {
            return None;
        }
        let pie = self.half(header, 16) == 3;
        if load == Load::Library && (!pie || dynamic.is_none()) {
            return None;
        }
        let bias = match load {
            Load::Executable { pie_bias } if interpreter.is_some() && pie => pie_bias,
            Load::Executable { .. } if interpreter.is_some() => 0,
            Load::Interpreter if pie => memory.start,
            _ => bias,
        };
        let entry = self.word(header, 24).checked_add(bias)?;
        let mut segments = Vec::new();
        for program in programs.chunks_exact(program_stride) {
            match self.integer(program, 0) {
                PT_LOAD => {}
                _ => continue,
            }
            let (flags, offset, address, file_size, memory_size) = if self.elf32 {
                (self.integer(program, 24), self.word(program, 4), self.word(program, 8), self.word(program, 16), self.word(program, 20))
            } else {
                (self.integer(program, 4), self.word(program, 8), self.word(program, 16), self.word(program, 32), self.word(program, 40))
            };
            if file_size > memory_size {
                return None;
            }
            if memory_size == 0 {
                continue;
            }
            if flags & 3 == 3 {
                return None;
            }
            let file = file_range(offset, file_size)?;
            let start = address.checked_add(bias)?;
            let end = start.checked_add(memory_size)?;
            if file.end > data.len() || start < memory.start || end > memory.end
                || segments.len() == self.max_segments
            {
                return None;
            }
            let pages = self.load_pages(&(start..end));
            // Segment replacement and protection operate on whole pages.
            // Give every loadable page exactly one segment owner.
            if segments.iter().any(|segment: &LoadSegment| {
                let existing = self.load_pages(&segment.memory);
                pages.start() <= existing.end() && existing.start() <= pages.end()
            }) {
                return None;
            }
            segments.try_reserve(1).ok()?;
            segments.push(LoadSegment { file, memory: start..end, writable: flags & 2 != 0, executable: flags & 1 != 0 });
        }
        if load != Load::Library && !segments.iter().any(|segment| segment.executable && segment.memory.contains(&entry)) {
            return None;
        }
        let relro = if let Some((address, size)) = relro.filter(|_| eager) {
            let start = address.checked_add(bias)?;
            let end = start.checked_add(size)?;
            let page_size = self.page_size as u64;
            if size == 0 || !segments.iter().any(|segment| {
                segment.writable && segment.memory.contains(&start)
                    && segment.memory.end.checked_next_multiple_of(page_size).is_some_and(|limit| end <= limit)
            }) {
                return None;
            }

            // A trailing partial page can contain ordinary writable data.
            let start = start & !(page_size - 1);
            let end = end & !(page_size - 1);
            (start < end).then_some(start..end)
        } else {
            None
        };
        let lo = segments.iter().map(|segment| segment.memory.start - bias).min()?;
        let hi = segments.iter().map(|segment| segment.memory.end - bias).max()?;
        let program_headers = if interpreter.is_some() {
            let segment = segments.iter().find(|segment| {
                segment.file.start <= program_file.start && program_file.end <= segment.file.end
            })?;
            Some(ProgramHeaders {
                address: segment.memory.start + (program_file.start - segment.file.start) as u64,
                size: program_stride,
                count: program_count,
            })
        } else {
            None
        };
        let pointer_sections = if bias != 0 && interpreter.is_none() && !matches!(load, Load::Interpreter | Load::Library) {
            self.pointer_sections(data, header)?
        } else {
            Vec::new()
        };
        Some(Image { entry, segments, interpreter, program_headers, dynamic, relro, linked_range: lo..hi,
            pointer_sections, bias, format: self })
    }

    fn pointer_sections(self, data: &[u8], header: &[u8]) -> Option<Vec<Range<usize>>> {
        let word = self.word_size();
        let header_size = header.len();
        let section_size = if self.elf32 { 40 } else { 64 };
        let mut ranges = Vec::new();
        let offset = self.word(header, 24 + 2 * word);
        let stride = usize::from(self.half(header, header_size - 6));
        let count = usize::from(self.half(header, header_size - 4));
        let names_index = usize::from(self.half(header, header_size - 2));
        if offset == 0 || count == 0 || names_index == 0 {
            return Some(ranges);
        }
        if stride < section_size || names_index >= count {
            return None;
        }
        let sections = data.get(file_range(offset, stride.checked_mul(count)? as u64)?)?;
        let bounds = |section: &[u8]| file_range(self.word(section, 8 + 2 * word), self.word(section, 8 + 3 * word));
        let names = data.get(bounds(&sections[names_index * stride..][..stride])?)?;
        for section in sections.chunks_exact(stride) {
            let name = names.get(self.integer(section, 0) as usize..)?;
            if name.starts_with(b".got\0") || name.starts_with(b".data.rel.ro\0") {
                let range = bounds(section)?;
                if range.end > data.len() || !ranges.iter().all(|previous: &Range<usize>| {
                    previous.end <= range.start || range.end <= previous.start
                }) {
                    return None;
                }
                ranges.try_reserve(1).ok()?;
                ranges.push(range);
            }
        }
        Some(ranges)
    }

    fn load_pages(self, memory: &Range<u64>) -> RangeInclusive<u64> {
        let page_size = self.page_size as u64;
        memory.start / page_size..=(memory.end - 1) / page_size
    }

    fn word_size(self) -> usize {
        if self.elf32 { 4 } else { 8 }
    }

    fn half(self, data: &[u8], offset: usize) -> u16 {
        let bytes = data[offset..][..2].try_into().unwrap();
        if self.little_endian { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) }
    }

    fn integer(self, data: &[u8], offset: usize) -> u32 {
        let bytes = data[offset..][..4].try_into().unwrap();
        if self.little_endian { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }
    }

    fn word(self, data: &[u8], offset: usize) -> u64 {
        if self.elf32 {
            return u64::from(self.integer(data, offset));
        }
        let bytes = data[offset..][..8].try_into().unwrap();
        if self.little_endian { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) }
    }
}

fn file_range(offset: u64, length: u64) -> Option<Range<usize>> {
    Some(usize::try_from(offset).ok()?..usize::try_from(offset.checked_add(length)?).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relro_seals_only_complete_pages_owned_by_a_writable_load() {
        let mut elf = [0u8; 256];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&3u16.to_le_bytes());

        let format = Format::new(false, true, 62, 8192, 4);
        let put = |program: &mut [u8], kind: u32, flags: u32, offset: u64, address: u64,
                   file_size: u64, memory_size: u64| {
            program[..4].copy_from_slice(&kind.to_le_bytes());
            program[4..8].copy_from_slice(&flags.to_le_bytes());
            for (field, value) in [(8, offset), (16, address), (32, file_size), (40, memory_size)] {
                program[field..field + 8].copy_from_slice(&value.to_le_bytes());
            }
        };
        put(&mut elf[64..120], PT_LOAD, 6, 0, 0x1f00, 256, 0x200);
        put(&mut elf[120..176], PT_DYNAMIC, 0, 232, 0x1fe8, 16, 16);
        put(&mut elf[176..232], PT_GNU_RELRO, 4, 128, 0x1f80, 0x90, 0x90);
        let parse = |bytes: &[u8]| format.parse_library(bytes, 0x4000..0x10000);

        assert_eq!(parse(&elf).unwrap().relro(), Some(&(0x4000..0x6000)));
        put(&mut elf[176..232], PT_GNU_RELRO, 4, 128, 0x1f80, 0x7f, 0x7f);
        assert_eq!(parse(&elf).unwrap().relro(), None);
        put(&mut elf[176..232], PT_GNU_RELRO, 4, 128, 0x1e00, 0x200, 0x200);
        assert!(parse(&elf).is_none());
        put(&mut elf[176..232], PT_GNU_RELRO, 4, 128, 0x1f80, 0x3000, 0x3000);
        assert!(parse(&elf).is_none());
        put(&mut elf[176..232], PT_GNU_RELRO, 4, 128, 0x1f80, 0x80, 0x80);
        elf[68] = 4;
        assert!(parse(&elf).is_none());
    }
}
