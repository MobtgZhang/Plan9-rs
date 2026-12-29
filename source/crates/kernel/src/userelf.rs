use core::ops::Range;
use plan9_arch::hal::paging::PAGESIZE;

pub(crate) use plan9_elf_abi::image::{Image, LoadSegment};

const FORMAT: plan9_elf_abi::image::Format = plan9_elf_abi::image::Format::new(
    core::mem::size_of::<usize>() == 4,
    cfg!(target_endian = "little"),
    MACHINE,
    PAGESIZE,
    crate::proc::NSEG - 1,
);

#[cfg(target_arch = "x86")]
pub(crate) const MACHINE: u16 = 3;
#[cfg(target_arch = "x86_64")]
pub(crate) const MACHINE: u16 = 62;
#[cfg(target_arch = "aarch64")]
pub(crate) const MACHINE: u16 = 183;
#[cfg(target_arch = "riscv64")]
pub(crate) const MACHINE: u16 = 243;
#[cfg(target_arch = "loongarch64")]
pub(crate) const MACHINE: u16 = 258;
#[cfg(target_arch = "mips64")]
pub(crate) const MACHINE: u16 = 8;
#[cfg(target_arch = "sparc64")]
pub(crate) const MACHINE: u16 = 43;
#[cfg(target_arch = "powerpc64")]
pub(crate) const MACHINE: u16 = 21;

pub(crate) fn parse(data: &[u8], bias: u64, memory: Range<u64>) -> Option<Image> {
    FORMAT.parse(data, bias, memory)
}

pub(crate) fn segment_type(segment: &LoadSegment) -> crate::proc::SegType {
    use crate::proc::SegType;

    match (segment.writable, segment.executable) {
        (true, _) => SegType::Data,
        (false, true) => SegType::Text,
        (false, false) => SegType::Rodata,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORD: usize = core::mem::size_of::<usize>();
    const ELF32: bool = WORD == 4;
    const HEADER_SIZE: usize = if ELF32 { 52 } else { 64 };
    const PROGRAM_SIZE: usize = if ELF32 { 32 } else { 56 };
    const SECTION_SIZE: usize = if ELF32 { 40 } else { 64 };
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;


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
        assert!(parse(&elf, 0, memory.clone()).is_some());
        let data_flags = HEADER_SIZE + flags;
        elf[data_flags..data_flags + 4].copy_from_slice(&4u32.to_ne_bytes());
        let image = parse(&elf, 0, memory.clone()).unwrap();
        assert!(!image.segments[0].executable);
        assert_ne!(segment_type(&image.segments[0]), crate::proc::SegType::Text);
        elf[data_flags..data_flags + 4].copy_from_slice(&7u32.to_ne_bytes());
        assert!(parse(&elf, 0, memory.clone()).is_none());
        elf[data_flags..data_flags + 4].copy_from_slice(&6u32.to_ne_bytes());
        let data_start = HEADER_SIZE + address;
        let data_size = HEADER_SIZE + length;
        // The byte ranges are disjoint, but the data segment shares the
        // last byte of the text page.
        elf[data_start..data_start + WORD].copy_from_slice(&(data - 1).to_ne_bytes());
        let text_size = HEADER_SIZE + PROGRAM_SIZE + length;
        elf[text_size..text_size + WORD].copy_from_slice(&(page - 1).to_ne_bytes());
        assert!(parse(&elf, 0, memory.clone()).is_none());
        // An empty PT_LOAD leaves no page ownership behind.
        elf[data_size..data_size + WORD].fill(0);
        assert!(parse(&elf, 0, memory.clone()).is_some());
        for kind in [PT_INTERP, PT_DYNAMIC] {
            elf[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&kind.to_ne_bytes());
            assert!(parse(&elf, 0, memory.clone()).is_none());
        }
    }
}
