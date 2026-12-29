#![no_main]

use libfuzzer_sys::fuzz_target;
use plan9_elf_abi::image::Format;

const TARGETS: [(bool, bool, u16, usize); 8] = [
    (true, true, 3, 4096),
    (false, true, 62, 4096),
    (false, true, 183, 4096),
    (false, true, 243, 4096),
    (false, true, 258, 4096),
    (false, true, 8, 4096),
    (false, false, 21, 4096),
    (false, false, 43, 8192),
];

fn exercise(format: Format, original: &[u8], page_size: usize, elf32: bool) {
    let end = if elf32 { 1 << 32 } else { 1 << 48 };
    for bias in [0, (page_size * 16) as u64] {
        if let Some(image) = format.parse(original, bias, 0..end) {
            let mut data = original.to_vec();
            image.relocate_pointers(&mut data);
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&control, input)) = input.split_first() else { return };
    let (elf32, little, machine, page_size) = TARGETS[usize::from(control & 7)];
    let format = Format::new(elf32, little, machine, page_size, 9);
    exercise(format, input, page_size, elf32);

    // Also exercise the input behind a valid identification and table
    // geometry so mutations reach the program and section records.
    let header = if elf32 { 52 } else { 64 };
    let program = if elf32 { 32 } else { 56 };
    let section = if elf32 { 40 } else { 64 };
    if input.len() < header + program {
        return;
    }
    let half = if little { u16::to_le_bytes } else { u16::to_be_bytes };
    let integer = if little { u32::to_le_bytes } else { u32::to_be_bytes };
    let mut data = input.to_vec();
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if elf32 { 1 } else { 2 },
        if little { 1 } else { 2 }, 1]);
    data[16..18].copy_from_slice(&half(2));
    data[18..20].copy_from_slice(&half(machine));
    data[20..24].copy_from_slice(&integer(1));
    if elf32 {
        data[28..32].copy_from_slice(&integer(header as u32));
    } else {
        let word = if little { u64::to_le_bytes } else { u64::to_be_bytes };
        data[32..40].copy_from_slice(&word(header as u64));
    }
    let count = ((data.len() - header) / program).min(1 + usize::from(control >> 3));
    data[header - 10..header - 8].copy_from_slice(&half(program as u16));
    data[header - 8..header - 6].copy_from_slice(&half(count as u16));
    data[header - 6..header - 4].copy_from_slice(&half(section));
    exercise(format, &data, page_size, elf32);
});
