use super::{
    be16, be32, meta_records, venti_block_type, DirectoryRecord, Entry, FossilReader, ACTIVE,
    DIR_BLOCK, EMPTY_SCORE, ENTRY_SIZE, LOCAL, META_MAGIC, SCORE_SIZE,
};
use crate::common::error::Error;
use alloc::collections::BTreeSet;
use plan9_libventi::{blocktype, Score, VentiConn, VentiError, MAXDATA};
use std::io;

const NO_ARCHIVE_9FRONT: u8 = 1 << 6;
const NO_ARCHIVE_PLAN9PORT: u8 = 1 << 7;
const MAX_LOCAL_PATH: usize = 256;

impl FossilReader<'_> {
    pub fn archive(&mut self) -> io::Result<Score> {
        if self.block_size > MAXDATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Fossil block size exceeds Venti limit",
            ));
        }
        let root = self.root_entries;
        if !root.directory || root.depth != 0 || root.size != (3 * ENTRY_SIZE) as u64 {
            return Err(invalid("invalid Fossil root entries"));
        }
        let root_stat = self.stream_entry(root, 2).map_err(fossil_error)?;
        if root_stat.directory
            || root_stat.depth != 0
            || root_stat.size != root_stat.data_size as u64
        {
            return Err(invalid("invalid Fossil root metadata stream"));
        }
        let mut stat_block = self.stream_block(root_stat, 0).map_err(fossil_error)?;
        let records = meta_records(&stat_block).map_err(fossil_error)?;
        let [record] = records.as_slice() else {
            return Err(invalid("invalid Fossil root metadata"));
        };
        let root_record = DirectoryRecord::parse(record).map_err(fossil_error)?;
        if (root_record.data_index, root_record.meta_index) != (0, 1) {
            return Err(invalid("invalid Fossil root source indexes"));
        }
        let existing_qid = root_record.qid_max;
        let next_qid = self
            .next_qid
            .max(existing_qid.map_or(0, |(value, _)| value));
        if next_qid <= root_record.qid || next_qid == u64::MAX {
            return Err(invalid("invalid Fossil Qid counter"));
        }
        if let Some((_, offset)) = existing_qid {
            let start = usize::from(be16(&stat_block, 12)) + offset;
            stat_block[start..start + 8].copy_from_slice(&next_qid.to_be_bytes());
        } else {
            append_qid_space(&mut stat_block, next_qid)?;
        }
        let mut entries = self.stream_block(root, 0).map_err(fossil_error)?;
        entries.truncate(3 * ENTRY_SIZE);
        let mut path = BTreeSet::new();
        for entry in entries[..2 * ENTRY_SIZE].chunks_exact_mut(ENTRY_SIZE) {
            self.archive_entry(entry, root.epoch, &mut path)?;
        }
        let stat_score = self.archive_write(&stat_block, 0)?;
        let stat_entry = &mut entries[2 * ENTRY_SIZE..];
        stat_entry[8] = ACTIVE;
        stat_entry[20..40].copy_from_slice(stat_score.as_bytes());
        let score = self
            .archive_venti()?
            .write(&entries, blocktype::DIR)
            .map_err(venti_error)?;

        let mut vac = [0u8; 300];
        vac[..2].copy_from_slice(&2u16.to_be_bytes());
        vac[2..8].copy_from_slice(b"fossil");
        vac[130..133].copy_from_slice(b"vac");
        vac[258..278].copy_from_slice(score.as_bytes());
        vac[278..280].copy_from_slice(&(self.block_size as u16).to_be_bytes());
        let venti = self.archive_venti()?;
        let score = venti.write(&vac, blocktype::ROOT).map_err(venti_error)?;
        venti.sync().map_err(venti_error)?;
        Ok(score)
    }

    fn archive_entry(
        &mut self,
        raw: &mut [u8],
        epoch: u32,
        path: &mut BTreeSet<Score>,
    ) -> io::Result<()> {
        let flags = raw[8];
        if flags & ACTIVE == 0 {
            return Ok(());
        }
        let entry = Entry::parse(raw, self.block_size, epoch).map_err(fossil_error)?;
        if flags & (NO_ARCHIVE_9FRONT | NO_ARCHIVE_PLAN9PORT) != 0
            || (flags & LOCAL != 0 && raw[27] == 0 && be32(raw, 28) != 0)
        {
            raw[8] &= 3;
            raw[14..20].fill(0);
            raw[20..40].copy_from_slice(EMPTY_SCORE.as_bytes());
        } else {
            let score = self.archive_block(entry, entry.score, entry.depth, entry.size, path)?;
            raw[8] &= !LOCAL;
            raw[20..40].copy_from_slice(score.as_bytes());
        }
        Ok(())
    }

    fn archive_block(
        &mut self,
        entry: Entry,
        score: Score,
        depth: u8,
        length: u64,
        path: &mut BTreeSet<Score>,
    ) -> io::Result<Score> {
        if score == EMPTY_SCORE || length == 0 {
            return Ok(EMPTY_SCORE);
        }
        self.check_epoch(entry).map_err(fossil_error)?;
        let kind = if entry.directory { DIR_BLOCK } else { 0 } | depth;
        let size = if depth == 0 {
            entry.data_size
        } else {
            entry.pointer_size
        };
        let mut block = self
            .load(score, kind, size, entry.tag, entry.epoch)
            .map_err(fossil_error)?;
        if score.0[..16] != [0; 16] {
            return Ok(score);
        }
        if path.len() >= MAX_LOCAL_PATH || !path.insert(score) {
            return Err(invalid("cycle or excessive depth in Fossil block tree"));
        }
        if depth == 0 {
            block.truncate(length as usize);
            if entry.directory {
                for raw in block.chunks_exact_mut(ENTRY_SIZE) {
                    self.archive_entry(raw, entry.epoch, path)?;
                }
            }
        } else {
            let fanout = (entry.pointer_size / SCORE_SIZE) as u64;
            let span = (entry.data_size as u64)
                .saturating_mul(fanout.saturating_pow(u32::from(depth - 1)));
            let mut remaining = length;
            block.truncate(length.div_ceil(span) as usize * SCORE_SIZE);
            for pointer in block.chunks_exact_mut(SCORE_SIZE) {
                let child = Score(pointer.try_into().unwrap());
                let child_len = span.min(remaining);
                let child = self.archive_block(entry, child, depth - 1, child_len, path)?;
                pointer.copy_from_slice(child.as_bytes());
                remaining -= child_len;
            }
        }
        path.remove(&score);
        self.archive_write(&block, kind)
    }

    fn archive_write(&mut self, block: &[u8], kind: u8) -> io::Result<Score> {
        let size = if kind & 7 == 0 {
            block
                .iter()
                .rposition(|byte| *byte != 0)
                .map_or(0, |last| last + 1)
        } else {
            block
                .chunks_exact(SCORE_SIZE)
                .rposition(|score| score != EMPTY_SCORE.as_bytes())
                .map_or(0, |last| (last + 1) * SCORE_SIZE)
        };
        if size == 0 {
            return Ok(EMPTY_SCORE);
        }
        self.archive_venti()?
            .write(&block[..size], venti_block_type(kind))
            .map_err(venti_error)
    }

    fn archive_venti(&mut self) -> io::Result<&mut VentiConn> {
        self.venti
            .as_deref_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "archive needs Venti"))
    }
}

fn append_qid_space(block: &mut [u8], next_qid: u64) -> io::Result<()> {
    let offset = usize::from(be16(block, 12));
    let length = usize::from(be16(block, 14));
    let end = offset + length;
    let size = end + 19;
    if size > block.len() {
        return Err(invalid("Fossil root metadata has no room for Qid space"));
    }
    block[end..end + 3].copy_from_slice(&[3, 0, 16]);
    block[end + 3..end + 11].fill(0);
    block[end + 11..size].copy_from_slice(&next_qid.to_be_bytes());
    block[..4].copy_from_slice(&META_MAGIC.to_be_bytes());
    block[4..6].copy_from_slice(&(size as u16).to_be_bytes());
    block[6..8].fill(0);
    block[14..16].copy_from_slice(&((length + 19) as u16).to_be_bytes());
    Ok(())
}

fn fossil_error(error: Error) -> io::Error {
    invalid(error.strerror())
}

fn venti_error(error: VentiError) -> io::Error {
    io::Error::other(alloc::format!("Venti: {error}"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        alloc::string::String::from(message),
    )
}
