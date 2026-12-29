//! Static executable image format used by the kernel's ELF loader.

use alloc::vec::Vec;
use core::ops::{Range, RangeInclusive};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

pub struct LoadSegment {
    pub file: Range<usize>,
    pub memory: Range<u64>,
    pub writable: bool,
    pub executable: bool,
}

pub struct Image {
    pub entry: u64,
    pub segments: Vec<LoadSegment>,
    linked_range: Range<u64>,
    pointer_sections: Vec<Range<usize>>,
    bias: u64,
    format: Format,
}

impl Image {
    /// Load an image prepared by the native a.out parser without ELF relocations.
    pub fn fixed(entry: u64, segments: Vec<LoadSegment>) -> Self {
        Self {
            entry,
            segments,
            linked_range: 0..0,
            pointer_sections: Vec::new(),
            bias: 0,
            format: Format::new(false, true, 0, 1, 0),
        }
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

        let entry = self.word(header, 24).checked_add(bias)?;
        let program_offset = self.word(header, 24 + word);
        let program_stride = usize::from(self.half(header, header_size - 10));
        let program_count = usize::from(self.half(header, header_size - 8));
        if program_offset < header_size as u64 || program_stride < program_size || program_count == 0 {
            return None;
        }
        let programs = data.get(file_range(program_offset, (program_stride * program_count) as u64)?)?;
        let mut segments = Vec::new();
        for program in programs.chunks_exact(program_stride) {
            match self.integer(program, 0) {
                PT_LOAD => {}
                // Running without the interpreter or relocations would enter
                // user mode with an incomplete executable image.
                PT_DYNAMIC | PT_INTERP => return None,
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
        if !segments.iter().any(|segment| segment.executable && segment.memory.contains(&entry)) {
            return None;
        }
        let lo = segments.iter().map(|segment| segment.memory.start - bias).min()?;
        let hi = segments.iter().map(|segment| segment.memory.end - bias).max()?;
        let pointer_sections = if bias != 0 { self.pointer_sections(data, header)? } else { Vec::new() };
        Some(Image { entry, segments, linked_range: lo..hi, pointer_sections, bias, format: self })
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
        let sections = data.get(file_range(offset, (stride * count) as u64)?)?;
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
