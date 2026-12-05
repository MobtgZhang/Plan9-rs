use core::ffi::CStr;
use core::ops::Range;

pub const LOADER_NAME: u32 = 2;
pub const MODULE: u32 = 3;
pub const MEMINFO: u32 = 4;
pub const MEMMAP: u32 = 6;
pub const RTC_UNIX_NS: u32 = 0x504c_0001;
pub const SABRE_INTX: u32 = 0x504c_0002;
pub const RNG_SEED: u32 = 0x504c_0003;
pub const PSERIES_PCI: u32 = 0x504c_0004;
pub const RNG_SEED_SIZE: usize = 32;
pub const USABLE_MEMORY: u32 = 7;
pub const MAX_REGIONS: usize = 192;
pub const MAX_SABRE_ROUTES: usize = 64;

#[derive(Clone, Copy, Debug, Default)]
pub struct PciWindow {
    pub bus: u64,
    pub host: u64,
    pub length: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct PseriesPci {
    pub buid: u64,
    pub read_token: u32,
    pub write_token: u32,
    pub last_bus: u8,
    pub liobn: u32,
    pub dma_base: u64,
    pub dma_length: u64,
    pub memory: [PciWindow; 2],
}

impl PseriesPci {
    pub const SIZE: usize = 88;

    pub fn encode(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        let config_tokens = u64::from(self.read_token) << 32 | u64::from(self.write_token);
        let bus_and_liobn = u64::from(self.last_bus) << 32 | u64::from(self.liobn);
        let words = [self.buid, config_tokens, bus_and_liobn, self.dma_base, self.dma_length,
            self.memory[0].bus, self.memory[0].host, self.memory[0].length,
            self.memory[1].bus, self.memory[1].host, self.memory[1].length];
        for (bytes, word) in bytes.chunks_exact_mut(8).zip(words) {
            bytes.copy_from_slice(&word.to_ne_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let word = |offset| Some(u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?));
        let tokens = word(8)?;
        let bus_and_liobn = word(16)?;
        let dma_base = word(24)?;
        let dma_length = word(32)?;
        dma_base.checked_add(dma_length)?;
        if dma_base % 4096 != 0 || dma_length == 0 || dma_length % 4096 != 0 ||
            tokens >> 32 == 0 || tokens as u32 == 0 {
            return None;
        }
        let window = |offset| {
            let bus = word(offset)?;
            let host = word(offset + 8)?;
            let length = word(offset + 16)?;
            bus.checked_add(length)?;
            host.checked_add(length)?;
            Some(PciWindow { bus, host, length })
        };
        Some(Self {
            buid: word(0)?, read_token: (tokens >> 32) as u32, write_token: tokens as u32,
            last_bus: (bus_and_liobn >> 32).try_into().ok()?, liobn: bus_and_liobn as u32,
            dma_base, dma_length, memory: [window(40)?, window(64)?],
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SabreRoute {
    mask: u32,
    key: u32,
    pub ino: u8,
}

impl SabreRoute {
    pub const SIZE: usize = 12;

    pub fn new(mask: u32, key: u32, ino: u32) -> Option<Self> {
        if !matches!(mask, 0x00ff_f807 | 0x00ff_ff07) || !(1..=4).contains(&(key & 7)) || ino >= 0x30 {
            return None;
        }
        Some(Self { mask, key: key & mask, ino: ino as u8 })
    }

    pub fn key(bus: u8, dev: u8, func: u8, pin: u8) -> u32 {
        (u32::from(bus) << 16) | (u32::from(dev) << 11) | (u32::from(func) << 8) | u32::from(pin)
    }

    pub fn matches(self, key: u32) -> bool {
        key & self.mask == self.key
    }

    pub fn encode(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..4].copy_from_slice(&self.mask.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.key.to_ne_bytes());
        bytes[8..].copy_from_slice(&u32::from(self.ino).to_ne_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let cell = |offset| Some(u32::from_ne_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?));
        Self::new(cell(0)?, cell(4)?, cell(8)?)
    }
}

#[repr(C)]
pub struct MemoryEntry {
    pub size: u32,
    pub padding: u32,
    pub address: u64,
    pub length: u64,
    pub kind: u32,
    pub reserved: u32,
}

const BLOCK_SIZE: usize = 8 + 8 + MAX_REGIONS * size_of::<MemoryEntry>() + 256
    + MAX_SABRE_ROUTES * SabreRoute::SIZE + 8 + RNG_SEED_SIZE + 8 + PseriesPci::SIZE;

#[repr(align(8))]
pub struct Block {
    bytes: [u8; BLOCK_SIZE],
}

impl Block {
    pub const fn new() -> Self {
        Self { bytes: [0; BLOCK_SIZE] }
    }

    pub fn generate(&mut self, name: &CStr, populate: impl FnOnce(&mut MemoryMap<'_>) -> Option<()>,
        modules: [(Range<u64>, &CStr); 2],
        sabre_routes: &[u8],
        seed: Option<&[u8; RNG_SEED_SIZE]>,
        pseries_pci: Option<PseriesPci>,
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
        if !sabre_routes.is_empty() {
            end = tag(&mut self.bytes, end, SABRE_INTX, &[sabre_routes])?;
        }
        if let Some(seed) = seed {
            end = tag(&mut self.bytes, end, RNG_SEED, &[seed])?;
        }
        if let Some(pci) = pseries_pci {
            end = tag(&mut self.bytes, end, PSERIES_PCI, &[&pci.encode()])?;
        }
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
