use alloc::vec::Vec;
use core::ops::Range;

use plan9_arch::hal::paging::PAGESIZE;

const WORD: usize = core::mem::size_of::<usize>();
const ELF32: bool = WORD == 4;
const HEADER_SIZE: usize = if ELF32 { 52 } else { 64 };
const PROGRAM_SIZE: usize = if ELF32 { 32 } else { 56 };
const SECTION_SIZE: usize = if ELF32 { 40 } else { 64 };

#[cfg(target_arch = "x86")]
const MACHINE: u16 = 3;
#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = 62;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = 183;
#[cfg(target_arch = "riscv64")]
const MACHINE: u16 = 243;
#[cfg(target_arch = "loongarch64")]
const MACHINE: u16 = 258;
#[cfg(target_arch = "mips64")]
const MACHINE: u16 = 8;
#[cfg(target_arch = "sparc64")]
const MACHINE: u16 = 43;
#[cfg(target_arch = "powerpc64")]
const MACHINE: u16 = 21;

pub(crate) struct LoadSegment {
    pub file: Range<usize>,
    pub memory: Range<u64>,
    pub writable: bool,
    pub executable: bool,
}

impl LoadSegment {
    pub(crate) fn segtype(&self) -> crate::proc::SegType {
        use crate::proc::SegType;

        match (self.writable, self.executable) {
            (true, _) => SegType::Data,
            (false, true) => SegType::Text,
            (false, false) => SegType::Rodata,
        }
    }
}

pub(crate) struct Image {
    pub entry: u64,
    pub segments: Vec<LoadSegment>,
    linked_range: Range<u64>,
    pointer_sections: Vec<Range<usize>>,
    bias: u64,
}

impl Image {
    #[cfg(plan9_aout)]
    pub(crate) fn fixed(entry: u64, segments: Vec<LoadSegment>) -> Self {
        Self { entry, segments, linked_range: 0..0, pointer_sections: Vec::new(), bias: 0 }
    }

    pub(crate) fn parse(data: &[u8], bias: u64, memory: Range<u64>) -> Option<Self> {
        let header = data.get(..HEADER_SIZE)?;
        let class = if ELF32 { 1 } else { 2 };
        let endian = if cfg!(target_endian = "little") { 1 } else { 2 };
        if header[..7] != [0x7f, b'E', b'L', b'F', class, endian, 1]
            || !matches!(half(header, 16), 2 | 3) || half(header, 18) != MACHINE
            || integer(header, 20) != 1
        {
            return None;
        }

        let entry = word(header, 24).checked_add(bias)?;
        let program_offset = word(header, 24 + WORD);
        let program_stride = usize::from(half(header, HEADER_SIZE - 10));
        let program_count = usize::from(half(header, HEADER_SIZE - 8));
        if program_offset < HEADER_SIZE as u64 || program_stride < PROGRAM_SIZE || program_count == 0 {
            return None;
        }
        let programs = data.get(file_range(program_offset, (program_stride * program_count) as u64)?)?;
        let mut segments = Vec::new();
        for program in programs.chunks_exact(program_stride) {
            if integer(program, 0) != 1 {
                continue;
            }
            let (flags, offset, address, file_size, memory_size) = if ELF32 {
                (integer(program, 24), word(program, 4), word(program, 8), word(program, 16), word(program, 20))
            } else {
                (integer(program, 4), word(program, 8), word(program, 16), word(program, 32), word(program, 40))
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
                || segments.len() == crate::proc::NSEG - 1
            {
                return None;
            }
            let pages = load_pages(&(start..end));
            // Segment replacement and protection operate on whole pages.
            // Give every loadable page exactly one segment owner.
            if segments.iter().any(|segment: &LoadSegment| {
                let existing = load_pages(&segment.memory);
                pages.start() <= existing.end() && existing.start() <= pages.end()
            }) {
                return None;
            }
            segments.push(LoadSegment { file, memory: start..end, writable: flags & 2 != 0, executable: flags & 1 != 0 });
        }
        if !segments.iter().any(|segment| segment.executable && segment.memory.contains(&entry)) {
            return None;
        }
        let lo = segments.iter().map(|segment| segment.memory.start - bias).min()?;
        let hi = segments.iter().map(|segment| segment.memory.end - bias).max()?;
        let pointer_sections = if bias != 0 { pointer_sections(data, header)? } else { Vec::new() };
        Some(Self { entry, segments, linked_range: lo..hi, pointer_sections, bias })
    }

    pub(crate) fn relocate_pointers(&self, data: &mut [u8]) {
        for range in &self.pointer_sections {
            for slot in data[range.clone()].chunks_exact_mut(WORD) {
                let address = usize::from_ne_bytes(slot.try_into().unwrap()) as u64;
                if self.linked_range.contains(&address) {
                    let relocated = (address + self.bias) as usize;
                    slot.copy_from_slice(&relocated.to_ne_bytes());
                }
            }
        }
    }
}

fn load_pages(memory: &Range<u64>) -> core::ops::RangeInclusive<u64> {
    memory.start / PAGESIZE as u64..=(memory.end - 1) / PAGESIZE as u64
}

fn pointer_sections(data: &[u8], header: &[u8]) -> Option<Vec<Range<usize>>> {
    let mut ranges = Vec::new();
    let offset = word(header, 24 + 2 * WORD);
    let stride = usize::from(half(header, HEADER_SIZE - 6));
    let count = usize::from(half(header, HEADER_SIZE - 4));
    let names_index = usize::from(half(header, HEADER_SIZE - 2));
    if offset == 0 || count == 0 || names_index == 0 {
        return Some(ranges);
    }
    if stride < SECTION_SIZE || names_index >= count {
        return None;
    }
    let sections = data.get(file_range(offset, (stride * count) as u64)?)?;
    let bounds = |section: &[u8]| file_range(word(section, 8 + 2 * WORD), word(section, 8 + 3 * WORD));
    let names = data.get(bounds(&sections[names_index * stride..][..stride])?)?;
    for section in sections.chunks_exact(stride) {
        let name = names.get(integer(section, 0) as usize..)?;
        if name.starts_with(b".got\0") || name.starts_with(b".data.rel.ro\0") {
            let range = bounds(section)?;
            if range.end > data.len() || !ranges.iter().all(|previous: &Range<usize>| {
                previous.end <= range.start || range.end <= previous.start
            }) {
                return None;
            }
            ranges.push(range);
        }
    }
    Some(ranges)
}

fn file_range(offset: u64, length: u64) -> Option<Range<usize>> {
    Some(usize::try_from(offset).ok()?..usize::try_from(offset.checked_add(length)?).ok()?)
}

fn half(data: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes(data[offset..][..2].try_into().unwrap())
}

fn integer(data: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(data[offset..][..4].try_into().unwrap())
}

fn word(data: &[u8], offset: usize) -> u64 {
    usize::from_ne_bytes(data[offset..][..WORD].try_into().unwrap()) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test_case]
    fn load_segments_must_own_distinct_pages() {
        // Adjacent byte ranges share a page until the first segment ends
        // on a page boundary. The segments are deliberately out of order.
        let page = PAGESIZE;
        let text = 16 * page;
        let data = text + page;
        let mut elf = [0u8; HEADER_SIZE + 2 * PROGRAM_SIZE];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if ELF32 { 1 } else { 2 },
            if cfg!(target_endian = "little") { 1 } else { 2 }, 1]);
        elf[16..18].copy_from_slice(&2u16.to_ne_bytes());
        elf[18..20].copy_from_slice(&MACHINE.to_ne_bytes());
        elf[20..24].copy_from_slice(&1u32.to_ne_bytes());
        elf[24..24 + WORD].copy_from_slice(&text.to_ne_bytes());
        elf[24 + WORD..24 + 2 * WORD].copy_from_slice(&HEADER_SIZE.to_ne_bytes());
        elf[HEADER_SIZE - 10..HEADER_SIZE - 8].copy_from_slice(&(PROGRAM_SIZE as u16).to_ne_bytes());
        elf[HEADER_SIZE - 8..HEADER_SIZE - 6].copy_from_slice(&2u16.to_ne_bytes());

        let flags = if ELF32 { 24 } else { 4 };
        let address = if ELF32 { 8 } else { 16 };
        let length = if ELF32 { 20 } else { 40 };
        for (program, (base, permissions)) in elf[HEADER_SIZE..].chunks_exact_mut(PROGRAM_SIZE)
            .zip([(data, 6u32), (text, 5u32)])
        {
            program[..4].copy_from_slice(&1u32.to_ne_bytes());
            program[flags..flags + 4].copy_from_slice(&permissions.to_ne_bytes());
            program[address..address + WORD].copy_from_slice(&base.to_ne_bytes());
            program[length..length + WORD].copy_from_slice(&page.to_ne_bytes());
        }

        let memory = text as u64..(data + page) as u64;
        assert!(Image::parse(&elf, 0, memory.clone()).is_some());
        let data_flags = HEADER_SIZE + flags;
        elf[data_flags..data_flags + 4].copy_from_slice(&4u32.to_ne_bytes());
        let image = Image::parse(&elf, 0, memory.clone()).unwrap();
        assert!(!image.segments[0].executable);
        assert_ne!(image.segments[0].segtype(), crate::proc::SegType::Text);
        elf[data_flags..data_flags + 4].copy_from_slice(&7u32.to_ne_bytes());
        assert!(Image::parse(&elf, 0, memory.clone()).is_none());
        elf[data_flags..data_flags + 4].copy_from_slice(&6u32.to_ne_bytes());
        let data_start = HEADER_SIZE + address;
        let data_size = HEADER_SIZE + length;
        // The byte ranges are disjoint, but the data segment shares the
        // last byte of the text page.
        elf[data_start..data_start + WORD].copy_from_slice(&(data - 1).to_ne_bytes());
        let text_size = HEADER_SIZE + PROGRAM_SIZE + length;
        elf[text_size..text_size + WORD].copy_from_slice(&(page - 1).to_ne_bytes());
        assert!(Image::parse(&elf, 0, memory.clone()).is_none());
        // An empty PT_LOAD leaves no page ownership behind.
        elf[data_size..data_size + WORD].fill(0);
        assert!(Image::parse(&elf, 0, memory).is_some());
    }
}
