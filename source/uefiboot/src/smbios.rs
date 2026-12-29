use crate::{st, EfiGuid, EfiMemoryDescriptor};

const SMBIOS2: EfiGuid = EfiGuid::new(
    0xeb9d2d31,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const SMBIOS3: EfiGuid = EfiGuid::new(
    0xf2fd1544,
    0x9794,
    0x4a2c,
    [0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94],
);

pub(crate) fn installed_memory(map: &[EfiMemoryDescriptor]) -> Option<u64> {
    let system = st();
    if system.config_table_count == 0 || system.config_tables.is_null() {
        return None;
    }
    // UEFI owns the configuration table array and its entry points until handoff.
    let tables =
        unsafe { core::slice::from_raw_parts(system.config_tables, system.config_table_count) };
    [SMBIOS3, SMBIOS2]
        .into_iter()
        .filter_map(|guid| {
            tables
                .iter()
                .find(|entry| entry.guid == guid && !entry.table.is_null())
                .map(|entry| (entry.table, guid == SMBIOS3))
        })
        .find_map(|(entry, modern)| unsafe { memory_devices(entry, modern, map) })
}

unsafe fn memory_devices(
    entry: *const u8,
    modern: bool,
    map: &[EfiMemoryDescriptor],
) -> Option<u64> {
    let (address, size) = if modern {
        let header = core::slice::from_raw_parts(entry, 24);
        if &header[..5] != b"_SM3_" || header[6] != 24 || !valid_checksum(header) {
            return None;
        }
        let address = u64::from_le_bytes(header[16..24].try_into().ok()?);
        let size = u32::from_le_bytes(header[12..16].try_into().ok()?);
        (usize::try_from(address).ok()?, size as usize)
    } else {
        let header = core::slice::from_raw_parts(entry, 31);
        if &header[..4] != b"_SM_"
            || header[5] != 31
            || !valid_checksum(header)
            || &header[16..21] != b"_DMI_"
            || !valid_checksum(&header[16..31])
        {
            return None;
        }
        let address = u32::from_le_bytes(header[24..28].try_into().ok()?);
        let size = u16::from_le_bytes(header[22..24].try_into().ok()?);
        (address as usize, size as usize)
    };
    if address == 0 || size == 0 {
        return None;
    }
    let mapped = map.iter().find_map(|region| {
        let start = region.phys_start;
        let end = start.checked_add(region.pages.checked_mul(4096)?)?;
        (start..end)
            .contains(&(address as u64))
            .then(|| end - address as u64)
    })?;
    let mapped = usize::try_from(mapped).ok()?;
    // SMBIOS 3 records the maximum table size, while version 2 gives its exact length.
    if !modern && size > mapped {
        return None;
    }
    let size = size.min(mapped).min(isize::MAX as usize);
    sum_devices(core::slice::from_raw_parts(address as *const u8, size))
}

fn valid_checksum(bytes: &[u8]) -> bool {
    bytes.iter().copied().fold(0u8, u8::wrapping_add) == 0
}

fn sum_devices(mut table: &[u8]) -> Option<u64> {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    let mut installed = 0u64;
    loop {
        let kind = *table.first()?;
        let length = usize::from(*table.get(1)?);
        if length < 4 {
            return None;
        }
        let formatted = table.get(..length)?;
        let strings = table.get(length..)?;
        let end = strings.windows(2).position(|pair| pair == [0, 0])?;
        if kind == 127 {
            return (installed != 0).then_some(installed);
        }
        if kind == 17 {
            let size = u16::from_le_bytes(formatted.get(12..14)?.try_into().ok()?);
            let bytes = match size {
                0xffff => return None,
                0x7fff => {
                    let extended = u32::from_le_bytes(formatted.get(28..32)?.try_into().ok()?);
                    if extended == 0 || extended & 0x8000_0000 != 0 {
                        return None;
                    }
                    u64::from(extended) * MIB
                }
                size if size & 0x8000 != 0 => u64::from(size & 0x7fff) * KIB,
                size => u64::from(size) * MIB,
            };
            installed = installed.checked_add(bytes)?;
        }
        table = &strings[end + 2..];
    }
}
