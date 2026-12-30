//! Read-only replay of internal JBD2 journals.

use alloc::vec::Vec;

use super::{crc32c, Error, ExtFilesystem, Result};
use crate::block::{be16, be32, be64, le16};

const MAGIC: u32 = 0xc03b_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPERBLOCK_V2: u32 = 4;
const REVOKE: u32 = 5;

const HAS_CSUM_V1: u32 = 0x01; // Compatible feature word.
const HAS_REVOKE: u32 = 0x01;
const HAS_64BIT: u32 = 0x02;
const HAS_CSUM_V2: u32 = 0x08;
const HAS_CSUM_V3: u32 = 0x10;
const CRC32C_TYPE: u8 = 4;
const CRC32_TYPE: u8 = 1;
const CRC32_SIZE: u8 = 4;

const ESCAPE: u32 = 1;
const SAME_UUID: u32 = 2;
const LAST_TAG: u32 = 8;

pub(super) struct ReplayedBlock {
    pub target: u64,
    pub data: Vec<u8>,
}

struct Update {
    target: u64,
    transaction: u32,
    ordinal: u32,
    data: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Checksum {
    None,
    V1,
    V2,
    V3,
}

impl Checksum {
    fn has_block_checksums(self) -> bool {
        matches!(self, Self::V2 | Self::V3)
    }
}

struct Journal<'a> {
    fs: &'a ExtFilesystem,
    inode: Vec<u8>,
    first: u32,
    end: u32,
    next: u32,
    remaining: u32,
    sequence: u32,
    features: u32,
    checksum: Checksum,
    seed: u32,
    transaction_crc: u32,
}

pub(super) fn replay(fs: &ExtFilesystem, inode_id: u64) -> Result<Vec<ReplayedBlock>> {
    let inode = fs.read_inode(inode_id)?;
    let info = fs.inode_info(&inode, inode_id, Vec::new());
    if le16(&inode, 0) & 0xf000 != 0x8000 || info.size % fs.block_size != 0 {
        return Err(Error::Eio);
    }
    let sb = fs.logical_block(&inode, 0)?.ok_or(Error::Eio)?;
    if be32(&sb, 0) != MAGIC
        || be32(&sb, 4) != SUPERBLOCK_V2
        || u64::from(be32(&sb, 12)) != fs.block_size
        || be32(&sb, 64) != 1
    {
        return Err(Error::Einval);
    }

    let compat = be32(&sb, 36);
    let features = be32(&sb, 40);
    if compat & !HAS_CSUM_V1 != 0
        || be32(&sb, 44) != 0
        || features & !(HAS_REVOKE | HAS_64BIT | HAS_CSUM_V2 | HAS_CSUM_V3) != 0
    {
        return Err(Error::Einval);
    }
    let checksum = match (compat, features & (HAS_CSUM_V2 | HAS_CSUM_V3)) {
        (0, 0) => Checksum::None,
        (HAS_CSUM_V1, 0) => Checksum::V1,
        (0, HAS_CSUM_V2) => Checksum::V2,
        (0, HAS_CSUM_V3) => Checksum::V3,
        _ => return Err(Error::Einval),
    };
    if checksum.has_block_checksums() {
        if sb[80] != CRC32C_TYPE {
            return Err(Error::Einval);
        }
        verify_checksum(!0, &sb[..1024], 252)?;
    }

    let end = be32(&sb, 16);
    let first = be32(&sb, 20);
    let next = be32(&sb, 28);
    if first == 0 || first >= end || u64::from(end) > info.size / fs.block_size {
        return Err(Error::Eio);
    }
    if next == 0 {
        return Ok(Vec::new());
    }
    if !(first..end).contains(&next) {
        return Err(Error::Eio);
    }
    Journal {
        fs,
        inode,
        first,
        end,
        next,
        remaining: end - first,
        sequence: be32(&sb, 24),
        features,
        checksum,
        seed: crc32c(!0, &sb[48..64]),
        transaction_crc: !0,
    }
    .scan()
}

impl Journal<'_> {
    fn read_next(&mut self) -> Result<Vec<u8>> {
        if self.remaining == 0 {
            return Err(Error::Eio);
        }
        let index = self.next;
        self.remaining -= 1;
        self.next += 1;
        if self.next == self.end {
            self.next = self.first;
        }
        self.fs
            .logical_block(&self.inode, u64::from(index))?
            .ok_or(Error::Eio)
    }

    fn scan(mut self) -> Result<Vec<ReplayedBlock>> {
        let mut updates = Vec::new();
        let mut transaction = 0;
        let mut committed = 0;
        let mut data_valid = true;
        while self.remaining != 0 {
            let block = self.read_next()?;
            if be32(&block, 0) != MAGIC || be32(&block, 8) != self.sequence {
                break;
            }
            match be32(&block, 4) {
                DESCRIPTOR => {
                    data_valid &= self.read_descriptor(&block, transaction, &mut updates)?;
                }
                REVOKE if self.features & HAS_REVOKE != 0 => {
                    self.read_revokes(&block, transaction, &mut updates)?;
                }
                COMMIT => {
                    match self.checksum {
                        Checksum::None => {}
                        Checksum::V1 => {
                            if block[12] != CRC32_TYPE || block[13] != CRC32_SIZE
                                || be32(&block, 16) != self.transaction_crc
                            {
                                return Err(Error::Eio);
                            }
                            self.transaction_crc = !0;
                        }
                        Checksum::V2 | Checksum::V3 => verify_checksum(self.seed, &block, 16)?,
                    }
                    if !data_valid {
                        return Err(Error::Eio);
                    }
                    committed = updates.len();
                    transaction += 1;
                    self.sequence = self.sequence.wrapping_add(1);
                    data_valid = true;
                }
                _ => return Err(Error::Eio),
            }
        }
        updates.truncate(committed);
        // A revoke supersedes writes from its own and older transactions, but
        // a later transaction can write the block again.
        updates.sort_unstable_by_key(|entry| {
            (
                entry.target,
                core::cmp::Reverse((entry.transaction, entry.ordinal)),
            )
        });
        updates.dedup_by_key(|entry| entry.target);
        let mut replayed = Vec::new();
        replayed
            .try_reserve_exact(updates.len())
            .map_err(|_| Error::Enomem)?;
        for entry in updates {
            if let Some(data) = entry.data {
                replayed.push(ReplayedBlock {
                    target: entry.target,
                    data,
                });
            }
        }
        Ok(replayed)
    }

    fn read_descriptor(
        &mut self,
        block: &[u8],
        transaction: u32,
        updates: &mut Vec<Update>,
    ) -> Result<bool> {
        let end = self.record_data_end(block)?;
        let wide = self.features & HAS_64BIT != 0;
        let tag_size = match self.checksum {
            Checksum::None | Checksum::V1 => 8 + 4 * usize::from(wide),
            Checksum::V2 => 10 + 4 * usize::from(wide),
            Checksum::V3 => 16,
        };
        if self.checksum == Checksum::V1 {
            self.transaction_crc = crc32_be(self.transaction_crc, block);
        }
        let data_seed = crc32c(self.seed, &self.sequence.to_be_bytes());
        let mut offset = 12;
        let mut valid = true;
        loop {
            if offset + tag_size > end {
                return Err(Error::Eio);
            }
            let low = be32(block, offset);
            let flags = if self.checksum == Checksum::V3 {
                be32(block, offset + 4)
            } else {
                u32::from(be16(block, offset + 6))
            };
            if flags & !(ESCAPE | SAME_UUID | LAST_TAG) != 0 {
                return Err(Error::Eio);
            }
            let high = if wide { be32(block, offset + 8) } else { 0 };
            let target = u64::from(high) << 32 | u64::from(low);
            if target >= self.fs.block_count {
                return Err(Error::Eio);
            }
            let checksum_offset = offset;
            offset += tag_size;
            if flags & SAME_UUID == 0 {
                offset += 16;
                if offset > end {
                    return Err(Error::Eio);
                }
            }

            let mut data = self.read_next()?;
            valid &= match self.checksum {
                Checksum::None => true,
                Checksum::V1 => {
                    // The CRC covers the on-disk data, before unescaping.
                    self.transaction_crc = crc32_be(self.transaction_crc, &data);
                    true
                }
                Checksum::V2 => crc32c(data_seed, &data) as u16 == be16(block, checksum_offset + 4),
                Checksum::V3 => crc32c(data_seed, &data) == be32(block, checksum_offset + 12),
            };
            if flags & ESCAPE != 0 {
                data[..4].copy_from_slice(&MAGIC.to_be_bytes());
            }
            updates.try_reserve(1).map_err(|_| Error::Enomem)?;
            let ordinal = self.end - self.first - self.remaining;
            updates.push(Update {
                target,
                transaction,
                ordinal,
                data: Some(data),
            });
            if flags & LAST_TAG != 0 {
                return Ok(valid);
            }
        }
    }

    fn read_revokes(
        &self,
        block: &[u8],
        transaction: u32,
        updates: &mut Vec<Update>,
    ) -> Result<()> {
        let end = self.record_data_end(block)?;
        let used = be32(block, 12) as usize;
        let width = if self.features & HAS_64BIT != 0 { 8 } else { 4 };
        if !(16..=end).contains(&used) || (used - 16) % width != 0 {
            return Err(Error::Eio);
        }
        let records = block[16..used].chunks_exact(width);
        updates
            .try_reserve(records.len())
            .map_err(|_| Error::Enomem)?;
        for record in records {
            let target = if width == 8 {
                be64(record, 0)
            } else {
                u64::from(be32(record, 0))
            };
            if target >= self.fs.block_count {
                return Err(Error::Eio);
            }
            updates.push(Update {
                target,
                transaction,
                ordinal: u32::MAX,
                data: None,
            });
        }
        Ok(())
    }

    fn record_data_end(&self, block: &[u8]) -> Result<usize> {
        if !self.checksum.has_block_checksums() {
            return Ok(block.len());
        }
        let end = block.len() - 4;
        verify_checksum(self.seed, block, end)?;
        Ok(end)
    }
}

fn crc32_be(mut state: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        state ^= u32::from(byte) << 24;
        for _ in 0..8 {
            state = (state << 1) ^ (0x04c1_1db7 & 0u32.wrapping_sub(state >> 31));
        }
    }
    state
}

fn verify_checksum(seed: u32, block: &[u8], offset: usize) -> Result<()> {
    let state = crc32c(seed, &block[..offset]);
    let state = crc32c(state, &[0; 4]);
    if crc32c(state, &block[offset + 4..]) != be32(block, offset) {
        return Err(Error::Eio);
    }
    Ok(())
}
