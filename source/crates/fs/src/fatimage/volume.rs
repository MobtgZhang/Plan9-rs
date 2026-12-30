//! Sector I/O and allocation for the FAT32 image adapter.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{Error, FatBootSector, FatDevice, Result};
use crate::{fat::FatType, le32};

pub(super) const EOC: u32 = 0x0fff_ffff;
const CLEAN: u32 = 0x0800_0000;
const NO_HARD_ERROR: u32 = 0x0400_0000;
// Leave a bounded amount of heap for other kernel work during a mutation.
const MAX_EDIT_BYTES: usize = 2 * 1024 * 1024;

pub(super) fn buffer(len: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| Error::Enomem)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

pub(super) struct Volume {
    pub boot: FatBootSector,
    pub cluster_limit: u32,
    device: Box<dyn FatDevice>,
}

impl Volume {
    pub fn new(device: Box<dyn FatDevice>) -> Result<Self> {
        let sector_size = device.sector_size();
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(Error::Einval);
        }
        let mut bytes = buffer(sector_size)?;
        device.read_sector(0, &mut bytes)?;
        let boot = FatBootSector::from_bytes(&bytes)?;
        let fats = u64::from(boot.num_fats) * u64::from(boot.fat_size_32);
        let total = u64::from(boot.total_sectors_32);
        let reserved = u64::from(boot.reserved_sectors);
        if !boot.is_valid()
            || !boot.sectors_per_cluster.is_power_of_two()
            || boot.sectors_per_cluster > 128
            || boot.bytes_per_sector() != sector_size
            || boot.fat_size_16 != 0
            || boot.root_entries != 0
            || boot.total_sectors_16 != 0
            || !matches!(boot.num_fats, 1 | 2)
            || boot.fs_version != 0
            || fats == 0
            || total > device.total_sectors()
            || reserved == 0
            || fats + reserved >= total
            || boot.fat_type() != FatType::Fat32
            || (boot.ext_flags & 0x80 != 0 && boot.ext_flags & 0xf >= u16::from(boot.num_fats))
        {
            return Err(Error::Einval);
        }
        let limit = 2 + (total - fats - reserved) / u64::from(boot.sectors_per_cluster);
        if limit > 0x0fff_fff0
            || limit * 4 > u64::from(boot.fat_size_32) * sector_size as u64
            || !(2..limit).contains(&u64::from(boot.root_cluster))
        {
            return Err(Error::Einval);
        }
        Ok(Self {
            boot,
            cluster_limit: limit as u32,
            device,
        })
    }

    pub fn cluster_sector(&self, cluster: u32) -> Result<u32> {
        if !(2..self.cluster_limit).contains(&cluster) {
            return Err(Error::Eio);
        }
        Ok(
            self.boot.first_data_sector()
                + (cluster - 2) * u32::from(self.boot.sectors_per_cluster),
        )
    }

    fn copies(&self) -> core::ops::Range<u32> {
        if self.boot.ext_flags & 0x80 != 0 {
            let active = u32::from(self.boot.ext_flags & 0xf);
            active..active + 1
        } else {
            0..u32::from(self.boot.num_fats)
        }
    }

    fn fat_slot(&self, copy: u32, cluster: u32) -> (u32, usize) {
        let sector_size = u32::from(self.boot.bytes_per_sector);
        let offset = cluster * 4;
        (
            self.boot.first_fat_sector() + copy * self.boot.fat_size_32 + offset / sector_size,
            (offset % sector_size) as usize,
        )
    }

    pub fn read(&self, sector: u32, bytes: &mut [u8]) -> Result<()> {
        self.device.read_sector(sector, bytes)
    }

    pub fn edits(&self, free_hint: u32) -> Edits<'_> {
        Edits {
            volume: self,
            sectors: Vec::new(),
            index: Vec::new(),
            free_delta: 0,
            free_hint,
        }
    }

    fn set_clean(&self, clean: bool, bytes: &mut [u8]) -> Result<()> {
        for copy in self.copies() {
            let (sector, offset) = self.fat_slot(copy, 1);
            self.read(sector, bytes)?;
            let previous = le32(bytes, offset);
            let value = if clean {
                previous | CLEAN
            } else {
                previous & !CLEAN
            };
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            self.device.write_sector(sector, bytes)?;
        }
        self.device.flush()
    }

    pub fn check_writable(&self) -> Result<()> {
        let mut bytes = buffer(self.boot.bytes_per_sector())?;
        for copy in self.copies() {
            let (sector, offset) = self.fat_slot(copy, 1);
            self.read(sector, &mut bytes)?;
            let healthy = CLEAN | NO_HARD_ERROR;
            if le32(&bytes, offset) & healthy != healthy {
                return Err(Error::Eio);
            }
        }
        self.device.flush()
    }
}

pub(super) struct Edits<'a> {
    volume: &'a Volume,
    sectors: Vec<SectorEdit>,
    index: Vec<(u32, usize)>,
    free_delta: i64,
    pub free_hint: u32,
}

struct SectorEdit {
    sector: u32,
    before: Vec<u8>,
    after: Vec<u8>,
}

impl Edits<'_> {
    fn sector_size(&self) -> usize {
        self.volume.boot.bytes_per_sector()
    }

    pub fn read(&self, sector: u32, bytes: &mut [u8]) -> Result<()> {
        if let Ok(i) = self.index.binary_search_by_key(&sector, |&(sector, _)| sector) {
            bytes.copy_from_slice(&self.sectors[self.index[i].1].after);
        } else {
            self.volume.read(sector, bytes)?;
        }
        Ok(())
    }

    fn edit(&mut self, sector: u32, clear: bool) -> Result<&mut [u8]> {
        let index = match self.index.binary_search_by_key(&sector, |&(sector, _)| sector) {
            Ok(i) => {
                let bytes = &mut self.sectors[self.index[i].1].after;
                if clear {
                    bytes.fill(0);
                }
                return Ok(bytes);
            }
            Err(index) => index,
        };
        if self.sectors.len() >= MAX_EDIT_BYTES / self.sector_size() {
            return Err(Error::E2big);
        }
        let mut before = buffer(self.sector_size())?;
        self.volume.read(sector, &mut before)?;
        let mut after = buffer(self.sector_size())?;
        if !clear {
            after.copy_from_slice(&before);
        }
        self.sectors.try_reserve(1).map_err(|_| Error::Enomem)?;
        self.index.try_reserve(1).map_err(|_| Error::Enomem)?;
        self.index.insert(index, (sector, self.sectors.len()));
        self.sectors.push(SectorEdit { sector, before, after });
        Ok(&mut self.sectors.last_mut().unwrap().after)
    }

    pub fn zero_cluster(&mut self, cluster: u32) -> Result<()> {
        let start = self.volume.cluster_sector(cluster)?;
        for sector in start..start + u32::from(self.volume.boot.sectors_per_cluster) {
            self.edit(sector, true)?;
        }
        Ok(())
    }

    pub fn patch(&mut self, sector: u32, offset: usize, bytes: &[u8]) -> Result<()> {
        self.edit(sector, false)?[offset..offset + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    pub fn zero(&mut self, sector: u32, offset: usize, len: usize) -> Result<()> {
        self.edit(sector, false)?[offset..offset + len].fill(0);
        Ok(())
    }

    fn fat_entry(&self, cluster: u32, cached: &mut (u32, Vec<u8>)) -> Result<u32> {
        self.volume.cluster_sector(cluster)?;
        let (sector, offset) = self.volume.fat_slot(self.volume.copies().start, cluster);
        if cached.0 != sector {
            self.read(sector, &mut cached.1)?;
            cached.0 = sector;
        }
        Ok(le32(&cached.1, offset) & EOC)
    }

    pub fn chain(&self, start: u32) -> Result<Vec<u32>> {
        let mut chain = Vec::new();
        if start == 0 {
            return Ok(chain);
        }
        let mut cached = (0, buffer(self.sector_size())?);
        let mut cluster = start;
        // A second cursor checks for cycles without allocating a set.
        let (mut anchor, mut distance, mut window) = (start, 0u32, 1u32);
        loop {
            let next = self.fat_entry(cluster, &mut cached)?;
            chain.try_reserve(1).map_err(|_| Error::Enomem)?;
            chain.push(cluster);
            if next >= 0x0fff_fff8 {
                return Ok(chain);
            }
            if next == anchor {
                return Err(Error::Eio);
            }
            distance += 1;
            if distance == window {
                anchor = next;
                distance = 0;
                window *= 2;
            }
            cluster = next;
        }
    }

    pub fn set_link(&mut self, cluster: u32, next: u32) -> Result<()> {
        for copy in self.volume.copies() {
            let (sector, offset) = self.volume.fat_slot(copy, cluster);
            let bytes = self.edit(sector, false)?;
            let value = (le32(bytes, offset) & !EOC) | next;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        Ok(())
    }

    pub fn allocate(&mut self) -> Result<u32> {
        let limit = self.volume.cluster_limit;
        let mut cached = (0, buffer(self.sector_size())?);
        for cluster in (self.free_hint..limit).chain(2..self.free_hint) {
            if self.fat_entry(cluster, &mut cached)? == 0 {
                self.zero_cluster(cluster)?;
                self.set_link(cluster, EOC)?;
                self.free_hint = if cluster + 1 == limit { 2 } else { cluster + 1 };
                self.free_delta -= 1;
                return Ok(cluster);
            }
        }
        Err(Error::Enospc)
    }

    pub fn free(&mut self, chain: &[u32]) -> Result<()> {
        for &cluster in chain {
            self.set_link(cluster, 0)?;
            self.free_hint = self.free_hint.min(cluster);
            self.free_delta += 1;
        }
        Ok(())
    }

    pub fn prepare(&mut self) -> Result<()> {
        if self.free_delta == 0 {
            return Ok(());
        }
        let primary = u32::from(self.volume.boot.fs_info);
        let backup = u32::from(self.volume.boot.backup_boot);
        let reserved = u32::from(self.volume.boot.reserved_sectors);
        for sector in [primary, backup + primary] {
            if primary == 0 || sector >= reserved || (sector != primary && backup == 0) {
                continue;
            }
            let mut probe = buffer(self.sector_size())?;
            self.read(sector, &mut probe)?;
            if le32(&probe, 0) != 0x4161_5252
                || le32(&probe, 484) != 0x6141_7272
                || le32(&probe, 508) != 0xaa55_0000
            {
                continue;
            }
            let count = i64::from(le32(&probe, 488));
            let limit = i64::from(self.volume.cluster_limit - 2);
            let updated = count + self.free_delta;
            let stored = if count <= limit && (0..=limit).contains(&updated) {
                updated as u32
            } else {
                u32::MAX
            };
            self.patch(sector, 488, &stored.to_le_bytes())?;
            self.patch(sector, 492, &self.free_hint.to_le_bytes())?;
            if backup == 0 {
                break;
            }
        }
        Ok(())
    }

    pub fn commit(mut self) -> core::result::Result<u32, (Error, bool)> {
        if self.sectors.is_empty() {
            return Ok(self.free_hint);
        }
        let mut scratch = buffer(self.sector_size()).map_err(|error| (error, false))?;
        // FAT sectors written during either phase must retain the dirty bit.
        for edit in &mut self.sectors {
            for copy in self.volume.copies() {
                let (header, offset) = self.volume.fat_slot(copy, 1);
                if header == edit.sector {
                    for bytes in [&mut edit.before, &mut edit.after] {
                        let value = le32(bytes, offset) & !CLEAN;
                        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                    }
                }
            }
        }
        let device = self.volume.device.as_ref();
        let mut attempted = 0;
        let result = (|| {
            self.volume.set_clean(false, &mut scratch)?;
            for edit in &self.sectors {
                // A device may write part of a sector before reporting an error.
                attempted += 1;
                device.write_sector(edit.sector, &edit.after)?;
            }
            device.flush()?;
            self.volume.set_clean(true, &mut scratch)?;
            Ok(self.free_hint)
        })();
        result.map_err(|error| {
            let restored = (|| {
                self.volume.set_clean(false, &mut scratch)?;
                for edit in self.sectors[..attempted].iter().rev() {
                    device.write_sector(edit.sector, &edit.before)?;
                }
                device.flush()?;
                self.volume.set_clean(true, &mut scratch)
            })();
            if restored.is_err() {
                let _ = self.volume.set_clean(false, &mut scratch);
            }
            (error, restored.is_err())
        })
    }
}
