use core::ffi::CStr;
use core::ops::Range;

pub const CMDLINE: u32 = 1;
pub const LOADER_NAME: u32 = 2;
pub const MODULE: u32 = 3;
pub const MEMINFO: u32 = 4;
pub const MEMMAP: u32 = 6;
pub const RTC_UNIX_NS: u32 = 0x504c_0001;
pub const SABRE_INTX: u32 = 0x504c_0002;
pub const RNG_SEED: u32 = 0x504c_0003;
pub const PSERIES_PCI: u32 = 0x504c_0004;
pub const PSERIES_REBOOT: u32 = 0x504c_0005;
pub const PSERIES_POWEROFF: u32 = 0x504c_0006;
pub const UNI_NORTH_PCI: u32 = 0x504c_0007;
pub const PSERIES_CPUS: u32 = 0x504c_0008;
pub const MAX_BOOT_ARGS: usize = 256;
pub const RNG_SEED_SIZE: usize = 32;
pub const LOADER_MEMORY: u32 = 1;
pub const USABLE_MEMORY: u32 = 7;
pub const MAX_REGIONS: usize = 192;
pub const MAX_SABRE_ROUTES: usize = 64;

/// Reject obvious stuck-source patterns before accepting a trusted seed.
pub fn usable_rng_seed(seed: &[u8; RNG_SEED_SIZE]) -> bool {
    seed[8..].chunks_exact(8).any(|word| word != &seed[..8])
}

/// Upper bound for the native-endian handoff block shared by Plan9-rs loaders.
pub const MAX_HANDOFF_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default)]
pub struct PseriesPower {
    pub reboot: Option<u32>,
    pub poweroff: Option<u32>,
}

pub const MAX_PSERIES_CPUS: usize = 32;

#[derive(Clone, Debug)]
pub struct PseriesCpus {
    pub start: u32,
    pub stopped_state: u32,
    servers: [u32; MAX_PSERIES_CPUS],
    count: usize,
}

impl PseriesCpus {
    pub fn new(start: u32, stopped_state: u32) -> Option<Self> {
        (start != 0 && stopped_state != 0).then_some(Self {
            start, stopped_state, servers: [0; MAX_PSERIES_CPUS], count: 0,
        })
    }

    pub fn push(&mut self, server: u32) -> Option<()> {
        if self.servers().contains(&server) {
            return None;
        }
        *self.servers.get_mut(self.count)? = server;
        self.count += 1;
        Some(())
    }

    pub fn servers(&self) -> &[u32] { &self.servers[..self.count] }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut words = bytes.chunks_exact(4);
        if !words.remainder().is_empty() {
            return None;
        }
        let mut words = words.by_ref().map(|word| u32::from_ne_bytes(word.try_into().unwrap()));
        let mut cpus = Self::new(words.next()?, words.next()?)?;
        for server in words {
            cpus.push(server)?;
        }
        (cpus.count >= 2).then_some(cpus)
    }
}

pub fn handoff_size(header: &[u8]) -> Option<usize> {
    let total = u32::from_ne_bytes(header.get(..4)?.try_into().ok()?) as usize;
    let reserved = u32::from_ne_bytes(header.get(4..8)?.try_into().ok()?);
    ((16..=MAX_HANDOFF_SIZE).contains(&total) && total % 8 == 0 && reserved == 0).then_some(total)
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandoffError {
    Header,
    Tag,
}

pub struct Tags<'a> {
    remaining: Option<&'a mut [u8]>,
}

impl<'a> Tags<'a> {
    pub fn new(bytes: &'a mut [u8]) -> Result<Self, HandoffError> {
        let total = handoff_size(bytes).ok_or(HandoffError::Header)?;
        if total != bytes.len() {
            return Err(HandoffError::Header);
        }
        Ok(Self { remaining: Some(&mut bytes[8..]) })
    }
}

impl<'a> Iterator for Tags<'a> {
    type Item = Result<(u32, &'a mut [u8]), HandoffError>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.remaining.take()?;
        let tag = (|| {
            let kind = u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
            let size = u32::from_ne_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
            let next = size.checked_next_multiple_of(8)?;
            (size >= 8 && next <= bytes.len()).then_some((kind, size, next))
        })();
        match tag {
            Some((0, 8, 8)) if bytes.len() == 8 => None,
            Some((kind, size, next)) if kind != 0 => {
                let (tag, remaining) = bytes.split_at_mut(next);
                self.remaining = Some(remaining);
                Some(Ok((kind, &mut tag[8..size])))
            }
            _ => Some(Err(HandoffError::Tag)),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PciWindow {
    pub bus: u64,
    pub host: u64,
    pub length: u64,
}

/// The root PCI bus on the 32-bit UniNorth host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UniNorthPci {
    pub registers: u32,
    pub bus_start: u32,
    pub host_start: u32,
    pub length: u32,
}

impl UniNorthPci {
    fn encode(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        for (destination, value) in bytes.chunks_exact_mut(4).zip([
            self.registers, self.bus_start, self.host_start, self.length,
        ]) {
            destination.copy_from_slice(&value.to_ne_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let read = |offset| Some(u32::from_ne_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?));
        let pci = Self {
            registers: read(0)?,
            bus_start: read(4)?,
            host_start: read(8)?,
            length: read(12)?,
        };
        (bytes.len() == 16 && pci.valid()).then_some(pci)
    }

    pub fn valid(self) -> bool {
        self.registers >= 0x4000_0000 && self.registers % 4096 == 0
            && self.registers.checked_add(0xc0_1000).is_some()
            && self.bus_start != 0 && self.host_start >= 0x4000_0000 && self.length != 0
            && self.bus_start.checked_add(self.length).is_some()
            && self.host_start.checked_add(self.length).is_some()
    }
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
    + MAX_SABRE_ROUTES * SabreRoute::SIZE + 8 + RNG_SEED_SIZE + 8 + PseriesPci::SIZE
    + 16 + 4 * MAX_PSERIES_CPUS
    + 8 + MAX_BOOT_ARGS + 16;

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
        pseries_power: PseriesPower,
        pseries_cpus: Option<&PseriesCpus>,
        cmdline: Option<&CStr>,
        uni_north_pci: Option<UniNorthPci>,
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
        if let Some(pci) = uni_north_pci {
            if !pci.valid() {
                return None;
            }
            end = tag(&mut self.bytes, end, UNI_NORTH_PCI, &[&pci.encode()])?;
        }
        for (kind, token) in [(PSERIES_REBOOT, pseries_power.reboot), (PSERIES_POWEROFF, pseries_power.poweroff)] {
            if let Some(token) = token {
                end = tag(&mut self.bytes, end, kind, &[&token.to_ne_bytes()])?;
            }
        }
        if let Some(cpus) = pseries_cpus {
            let mut bytes = [0; 4 * (MAX_PSERIES_CPUS + 2)];
            let words = [cpus.start, cpus.stopped_state].into_iter().chain(cpus.servers().iter().copied());
            for (out, word) in bytes.chunks_exact_mut(4).zip(words) {
                out.copy_from_slice(&word.to_ne_bytes());
            }
            end = tag(&mut self.bytes, end, PSERIES_CPUS, &[&bytes[..4 * (cpus.count + 2)]])?;
        }
        if let Some(command) = cmdline {
            let command = command.to_bytes_with_nul();
            if command.len() > MAX_BOOT_ARGS {
                return None;
            }
            end = tag(&mut self.bytes, end, CMDLINE, &[command])?;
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
        self.push_region(range, USABLE_MEMORY)
    }

    /// Record RAM occupied by the loaded kernel without adding it to free RAM.
    pub fn push_loaded_kernel(&mut self, range: Range<u64>) -> Option<()> {
        self.push_region(range, LOADER_MEMORY)
    }

    fn push_region(&mut self, range: Range<u64>, kind: u32) -> Option<()> {
        if range.start < self.end || range.start >= range.end || self.count == MAX_REGIONS {
            return None;
        }
        let offset = self.count * size_of::<MemoryEntry>();
        let entry = self.bytes.get_mut(offset..offset + size_of::<MemoryEntry>())?;
        let length = range.end - range.start;
        set_u32(entry, 0, 24)?;
        entry[8..16].copy_from_slice(&range.start.to_ne_bytes());
        entry[16..24].copy_from_slice(&length.to_ne_bytes());
        set_u32(entry, 24, kind)?;
        self.count += 1;
        if kind == USABLE_MEMORY {
            self.total = self.total.checked_add(length)?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carries_a_bounded_uni_north_pci_window() {
        let pci = UniNorthPci {
            registers: 0xf200_0000,
            bus_start: 0x8000_0000,
            host_start: 0x8000_0000,
            length: 0x1000_0000,
        };
        let mut block = Block::new();
        let length = block.generate(
            c"firmware",
            |map| map.push(0x10_0000..0x20_0000),
            [(0x11_0000..0x11_1000, c"init"), (0x12_0000..0x12_1000, c"rootfs.cpio")],
            &[], None, None, PseriesPower::default(), None, None, Some(pci),
        ).unwrap().len();
        let (kind, bytes) = Tags::new(&mut block.bytes[..length]).unwrap().last().unwrap().unwrap();
        assert_eq!(kind, UNI_NORTH_PCI);
        assert_eq!(UniNorthPci::decode(bytes), Some(pci));
        assert_eq!(UniNorthPci::decode(&bytes[..15]), None);
        assert_eq!(UniNorthPci::decode(&UniNorthPci { host_start: 0xf000_0000, ..pci }.encode()), None);
        assert_eq!(UniNorthPci::decode(&UniNorthPci { registers: 0xff80_0000, ..pci }.encode()), None);
    }

    #[test]
    fn verifies_tag_bounds_and_terminal_marker() {
        let mut block = Block::new();
        let total = block.generate(
            c"firmware",
            |map| map.push(0x10_0000..0x20_0000),
            [(0x11_0000..0x11_1000, c"init"), (0x12_0000..0x12_1000, c"rootfs.cpio")],
            &[], None, None, PseriesPower { reboot: Some(0x1234), poweroff: Some(0x5678) }, None, Some(c"service=cpu"), None,
        ).unwrap().len();
        let mut good = block.bytes;
        let mut tags = Tags::new(&mut good[..total]).unwrap();
        assert_eq!(tags.next().unwrap().unwrap().0, MEMMAP);
        assert!(tags.by_ref().take(4).all(|tag| tag.is_ok()));
        let (kind, bytes) = tags.next().unwrap().unwrap();
        assert_eq!(kind, PSERIES_REBOOT);
        assert_eq!(bytes, &0x1234u32.to_ne_bytes());
        let (kind, bytes) = tags.next().unwrap().unwrap();
        assert_eq!(kind, PSERIES_POWEROFF);
        assert_eq!(bytes, &0x5678u32.to_ne_bytes());
        let (kind, bytes) = tags.next().unwrap().unwrap();
        assert_eq!(kind, CMDLINE);
        assert_eq!(bytes, b"service=cpu\0");
        assert!(tags.next().is_none());

        let mut bad = good;
        bad[12..16].copy_from_slice(&7u32.to_ne_bytes());
        assert!(Tags::new(&mut bad[..total]).unwrap().next().unwrap().is_err());

        let mut bad = good;
        bad[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(Tags::new(&mut bad[..total]).unwrap().next().unwrap().is_err());

        let mut bad = good;
        bad[8..12].copy_from_slice(&0u32.to_ne_bytes());
        assert!(Tags::new(&mut bad[..total]).unwrap().next().unwrap().is_err());

        let mut bad = good;
        bad[total - 8..total - 4].copy_from_slice(&123u32.to_ne_bytes());
        assert_eq!(Tags::new(&mut bad[..total]).unwrap().last().unwrap(), Err(HandoffError::Tag));
        assert!(Tags::new(&mut good[..total - 8]).is_err());
    }
}
