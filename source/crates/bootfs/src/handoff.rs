use core::ffi::CStr;
use core::ops::Range;

pub const LOADER_NAME: u32 = 2;
pub const MODULE: u32 = 3;
pub const MEMINFO: u32 = 4;
pub const MEMMAP: u32 = 6;
pub const RTC_UNIX_NS: u32 = 0x504c_0001;
pub const USABLE_MEMORY: u32 = 7;
pub const MAX_REGIONS: usize = 192;

#[repr(C)]
pub struct MemoryEntry {
    pub size: u32,
    pub padding: u32,
    pub address: u64,
    pub length: u64,
    pub kind: u32,
    pub reserved: u32,
}

#[repr(align(8))]
pub struct Block {
    bytes: [u8; 8 + 8 + MAX_REGIONS * size_of::<MemoryEntry>() + 256],
}

impl Block {
    pub const fn new() -> Self {
        Self { bytes: [0; 8 + 8 + MAX_REGIONS * size_of::<MemoryEntry>() + 256] }
    }

    pub fn generate(&mut self, name: &CStr, populate: impl FnOnce(&mut MemoryMap<'_>) -> Option<()>,
        modules: [(Range<u64>, &CStr); 2],
    ) -> Option<&[u8]> {
        const MAP_OFFSET: usize = 8;
        const ENTRIES_OFFSET: usize = MAP_OFFSET + 8;
        self.bytes.fill(0);
        let mut map = MemoryMap { bytes: &mut self.bytes[ENTRIES_OFFSET..], count: 0, total: 0, end: 0 };
        populate(&mut map)?;
        let ram_kib = u32::try_from(map.total / 1024).unwrap_or(u32::MAX);
        if ram_kib == 0 {
            return None;
        }
        let entries_end = ENTRIES_OFFSET + map.count * size_of::<MemoryEntry>();
        set_u32(&mut self.bytes, MAP_OFFSET, MEMMAP)?;
        set_u32(&mut self.bytes, MAP_OFFSET + 4, (entries_end - MAP_OFFSET) as u32)?;

        let mut end = entries_end;
        for (range, module_name) in modules {
            let start = u32::try_from(range.start).ok()?;
            let limit = u32::try_from(range.end).ok()?;
            if start == 0 || start >= limit {
                return None;
            }
            end = tag(&mut self.bytes, end, MODULE, &[&start.to_ne_bytes(), &limit.to_ne_bytes(), module_name.to_bytes_with_nul()])?;
        }
        end = tag(&mut self.bytes, end, MEMINFO, &[&0u32.to_ne_bytes(), &ram_kib.to_ne_bytes()])?;
        end = tag(&mut self.bytes, end, LOADER_NAME, &[name.to_bytes_with_nul()])?;
        end = tag(&mut self.bytes, end, 0, &[])?;
        set_u32(&mut self.bytes, 0, end as u32)?;
        Some(&self.bytes[..end])
    }
}

pub struct MemoryMap<'a> {
    bytes: &'a mut [u8],
    count: usize,
    total: u64,
    end: u64,
}

impl MemoryMap<'_> {
    pub fn push(&mut self, range: Range<u64>) -> Option<()> {
        if range.start < self.end || range.start >= range.end || self.count == MAX_REGIONS {
            return None;
        }
        let offset = self.count * size_of::<MemoryEntry>();
        let entry = self.bytes.get_mut(offset..offset + size_of::<MemoryEntry>())?;
        let length = range.end - range.start;
        set_u32(entry, 0, 24)?;
        entry[8..16].copy_from_slice(&range.start.to_ne_bytes());
        entry[16..24].copy_from_slice(&length.to_ne_bytes());
        set_u32(entry, 24, USABLE_MEMORY)?;
        self.count += 1;
        self.total = self.total.checked_add(length)?;
        self.end = range.end;
        Some(())
    }
}

fn tag(bytes: &mut [u8], offset: usize, kind: u32, parts: &[&[u8]]) -> Option<usize> {
    let mut end = offset + 8;
    for field in parts {
        let next = end.checked_add(field.len())?;
        bytes.get_mut(end..next)?.copy_from_slice(field);
        end = next;
    }
    set_u32(bytes, offset, kind)?;
    set_u32(bytes, offset + 4, (end - offset) as u32)?;
    end.checked_next_multiple_of(8).filter(|&end| end <= bytes.len())
}

fn set_u32(bytes: &mut [u8], offset: usize, value: u32) -> Option<()> {
    bytes.get_mut(offset..offset + 4)?.copy_from_slice(&value.to_ne_bytes());
    Some(())
}
