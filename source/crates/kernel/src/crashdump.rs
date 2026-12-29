use alloc::sync::Arc;
use plan9_common::sync::Spinlock;

use crate::devsd::{SdDev, SdError, SdResult, StorageBackend, SD_MAX_UNITS};
use crate::entry::BootInfo;
use crate::userelf::MACHINE;

const PAGE: usize = 4096;
const NOTE_OFFSET: usize = 3072;
const NOTE_NAME: &[u8; 8] = b"Plan9rs\0";
const NOTE_HEADER: usize = 12 + NOTE_NAME.len();
pub(crate) const DIAGNOSTIC_LIMIT: usize = PAGE - NOTE_OFFSET - NOTE_HEADER;
const ELF32: bool = cfg!(target_pointer_width = "32");
const HEADER_SIZE: usize = if ELF32 { 52 } else { 64 };
const PROGRAM_SIZE: usize = if ELF32 { 32 } else { 56 };
const WORD_SIZE: usize = if ELF32 { 4 } else { 8 };
const FLAGS: usize = if ELF32 { 24 } else { 4 };
const OFFSET: usize = if ELF32 { 4 } else { 8 };
const ADDRESS: usize = OFFSET + WORD_SIZE;
const PHYSICAL: usize = ADDRESS + WORD_SIZE;
const FILE_SIZE: usize = PHYSICAL + WORD_SIZE;
const MEMORY_SIZE: usize = FILE_SIZE + WORD_SIZE;
const ALIGNMENT: usize = PROGRAM_SIZE - WORD_SIZE;
const PROGRAM_COUNT: usize = HEADER_SIZE - 8;
const MAX_RANGES: usize = (NOTE_OFFSET - HEADER_SIZE) / PROGRAM_SIZE - 1;
const MARKER: &[u8; 8] = b"P9DUMP1\0";

struct Capture {
    storage: Arc<dyn StorageBackend>,
    sectors_per_page: u64,
    elf: [u8; PAGE],
}

static CAPTURE: Spinlock<Option<Capture>> = Spinlock::new(None);

pub(crate) fn arm(boot: &BootInfo) {
    let mut page = alloc::vec![0; PAGE];
    for unit in (0..SD_MAX_UNITS).filter_map(|index| SdDev::get_global().get_unit(index)) {
        if !unit.supports_checkpoint() || unit.block_size == 0 || PAGE % unit.block_size != 0 {
            continue;
        }
        if !matches!(unit.read(0, &mut page), Ok(PAGE)) || &page[..8] != MARKER {
            continue;
        }
        let sectors_per_page = (PAGE / unit.block_size) as u64;
        if !matches!(unit.read(sectors_per_page, &mut page), Ok(PAGE)) {
            break;
        }
        if &page[..4] == b"\x7fELF" {
            crate::serial::put_bytes(b"[crashdump] preserving existing dump\n");
            return;
        }
        if let Some((elf, length)) = elf_header(boot) {
            if length / PAGE as u64 + 1 <= unit.sectors / sectors_per_page {
                if let Some(storage) = unit.try_backend() {
                    *CAPTURE.lock() = Some(Capture { storage, sectors_per_page, elf });
                    crate::serial::put_bytes(b"[crashdump] armed\n");
                    return;
                }
            }
        }
        crate::serial::put_bytes(b"[crashdump] unsuitable RAM map or dump disk capacity\n");
        return;
    }
}

fn elf_header(boot: &BootInfo) -> Option<([u8; PAGE], u64)> {
    if boot.memory_map.truncated {
        return None;
    }
    let mut descriptors = alloc::vec::Vec::new();
    for memory in boot.memory_map.iter() {
        if !matches!(memory.region_type, 1..=7 | 9 | 10) || memory.length == 0 {
            continue;
        }
        let end = memory.base.checked_add(memory.length)?;
        if memory.base % PAGE as u64 != 0 || end % PAGE as u64 != 0 {
            return None;
        }
        descriptors.push((memory.base, end));
    }
    descriptors.sort_unstable();
    let mut ranges = [(0u64, 0u64); MAX_RANGES];
    let mut count = 0;
    for (base, end) in descriptors {
        if count > 0 {
            let (_, previous_end) = &mut ranges[count - 1];
            if *previous_end == base {
                *previous_end = end;
                continue;
            }
            if *previous_end > base {
                return None;
            }
        }
        *ranges.get_mut(count)? = (base, end);
        count += 1;
    }
    if count == 0 {
        return None;
    }

    let mut elf = [0u8; PAGE];
    elf[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    if ELF32 {
        elf[4] = 1;
    }
    if cfg!(target_endian = "big") {
        elf[5] = 2;
    }
    elf[16..18].copy_from_slice(&4u16.to_ne_bytes());
    elf[18..20].copy_from_slice(&MACHINE.to_ne_bytes());
    elf[20..24].copy_from_slice(&1u32.to_ne_bytes());
    put_word(&mut elf, 24 + WORD_SIZE, HEADER_SIZE as u64);
    elf[PROGRAM_COUNT - 4..PROGRAM_COUNT - 2].copy_from_slice(&(HEADER_SIZE as u16).to_ne_bytes());
    elf[PROGRAM_COUNT - 2..PROGRAM_COUNT].copy_from_slice(&(PROGRAM_SIZE as u16).to_ne_bytes());
    elf[PROGRAM_COUNT..PROGRAM_COUNT + 2].copy_from_slice(&(count as u16).to_ne_bytes());
    let mut offset = PAGE as u64;
    for (program, &(base, end)) in elf[HEADER_SIZE..].chunks_exact_mut(PROGRAM_SIZE).zip(&ranges[..count]) {
        let length = end - base;
        let next = offset.checked_add(length)?;
        if ELF32 && (end > 1 << 32 || next > 1 << 32) {
            return None;
        }
        program[..4].copy_from_slice(&1u32.to_ne_bytes());
        program[FLAGS..FLAGS + 4].copy_from_slice(&7u32.to_ne_bytes());
        put_word(program, OFFSET, offset);
        put_word(program, ADDRESS, base);
        put_word(program, PHYSICAL, base);
        put_word(program, FILE_SIZE, length);
        put_word(program, MEMORY_SIZE, length);
        put_word(program, ALIGNMENT, PAGE as u64);
        offset = next;
    }
    Some((elf, offset))
}

fn put_word(bytes: &mut [u8], offset: usize, value: u64) {
    if ELF32 {
        bytes[offset..offset + WORD_SIZE].copy_from_slice(&(value as u32).to_ne_bytes());
    } else {
        bytes[offset..offset + WORD_SIZE].copy_from_slice(&value.to_ne_bytes());
    }
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    let field = &bytes[offset..offset + WORD_SIZE];
    if ELF32 {
        u32::from_ne_bytes(field.try_into().unwrap()).into()
    } else {
        u64::from_ne_bytes(field.try_into().unwrap())
    }
}

pub(crate) fn capture(diagnostic: &[u8]) -> SdResult<bool> {
    let mut config = CAPTURE.try_lock().ok_or(SdError::NotOnline)?;
    let Some(config) = config.as_mut() else { return Ok(false) };
    let count = u16::from_ne_bytes(config.elf[PROGRAM_COUNT..PROGRAM_COUNT + 2].try_into().unwrap()) as usize;
    for program in config.elf[HEADER_SIZE..].chunks_exact(PROGRAM_SIZE).take(count) {
        let offset = word(program, OFFSET);
        let base = word(program, PHYSICAL);
        let length = word(program, FILE_SIZE);
        for page in (0..length).step_by(PAGE) {
            let lba = (1 + (offset + page) / PAGE as u64) * config.sectors_per_page;
            unsafe { config.storage.panic_write_page(lba, base + page)? };
        }
    }
    config.storage.panic_flush()?;
    let diagnostic = &diagnostic[..diagnostic.len().min(DIAGNOSTIC_LIMIT)];
    let note_size = (NOTE_HEADER + diagnostic.len() + 3) & !3;
    let note = &mut config.elf[NOTE_OFFSET..];
    note[..4].copy_from_slice(&(NOTE_NAME.len() as u32).to_ne_bytes());
    note[4..8].copy_from_slice(&(diagnostic.len() as u32).to_ne_bytes());
    note[8..12].copy_from_slice(&1u32.to_ne_bytes());
    note[12..NOTE_HEADER].copy_from_slice(NOTE_NAME);
    note[NOTE_HEADER..NOTE_HEADER + diagnostic.len()].copy_from_slice(diagnostic);
    let program = &mut config.elf[HEADER_SIZE + count * PROGRAM_SIZE..][..PROGRAM_SIZE];
    program[..4].copy_from_slice(&4u32.to_ne_bytes());
    put_word(program, OFFSET, NOTE_OFFSET as u64);
    put_word(program, FILE_SIZE, note_size as u64);
    put_word(program, ALIGNMENT, 4);
    config.elf[PROGRAM_COUNT..PROGRAM_COUNT + 2].copy_from_slice(&((count + 1) as u16).to_ne_bytes());
    config.storage.panic_write(config.sectors_per_page, &config.elf)?;
    config.storage.panic_flush()?;
    Ok(true)
}
