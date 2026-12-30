//! NTFS read-only parser.
//!
//! This implementation reads the MFT stream from the boot-sector `$MFT`
//! location, parses resident and non-resident attributes, and reconstructs
//! directory entries from `$FILE_NAME` attributes. It is sufficient for the
//! test image and for small NTFS volumes; it does not implement the index
//! B-tree or journaling.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::block::{le16, le32, le64, read_block, read_exact, FsBlockReader};
use super::generic::{FsNode, Filesystem, Result};
use super::common::error::Error;

const ATTR_END: u32 = 0xFFFF_FFFF;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const MST_STRIDE: usize = 512;

struct Run {
    vcn: u64,
    lcn: Option<u64>,
    length: u64,
}

struct Attr {
    typ: u32,
    non_resident: bool,
    data_size: u64,
    initialized_size: u64,
    flags: u16,
    data_start: usize,
    mapping_start: usize,
    mapping_end: usize,
    name_len: u8,
}

pub struct NtfsFilesystem {
    source: Arc<dyn FsBlockReader>,
    cluster_size: u64,
    volume_bytes: u64,
    record_size: u64,
    mft_runs: Vec<Run>,
    mft_size: u64,
}

impl NtfsFilesystem {
    pub fn new(source: Arc<dyn FsBlockReader>) -> Result<Self> {
        let mut boot = [0u8; 512];
        read_exact(source.as_ref(), 0, &mut boot)?;
        if &boot[3..11] != b"NTFS    " || boot[510..] != [0x55, 0xaa] {
            return Err(Error::Einval);
        }

        let bytes_per_sector = u64::from(le16(&boot, 11));
        let sectors_per_cluster = u64::from(boot[13]);
        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two()
            || !sectors_per_cluster.is_power_of_two()
        {
            return Err(Error::Einval);
        }
        let cluster_size = bytes_per_sector * sectors_per_cluster;
        let volume_bytes = le64(&boot, 40).checked_mul(bytes_per_sector)
            .filter(|&bytes| bytes <= source.total_bytes()).ok_or(Error::Einval)?;
        let record_byte = boot[64] as i8;
        let record_size = if record_byte > 0 {
            u64::from(record_byte as u8) * cluster_size
        } else {
            1u64.checked_shl(u32::from(record_byte.unsigned_abs())).ok_or(Error::Einval)?
        };
        if !(512..=65536).contains(&record_size) || !record_size.is_power_of_two() {
            return Err(Error::Einval);
        }

        let mft_offset = le64(&boot, 48).checked_mul(cluster_size).ok_or(Error::Einval)?;
        if mft_offset >= volume_bytes || record_size > volume_bytes - mft_offset {
            return Err(Error::Einval);
        }
        let mut rec0 = read_block(source.as_ref(), mft_offset, record_size as usize)?;
        fixup_record(&mut rec0)?;
        let attrs = parse_attrs(&rec0)?;

        let mut mft_runs = Vec::new();
        let mut mft_size = 0u64;
        for a in attrs {
            if a.typ == ATTR_DATA && a.name_len == 0 && a.non_resident && a.flags == 0 {
                mft_runs = decode_runlist(&rec0[a.mapping_start..a.mapping_end])?;
                mft_size = a.initialized_size;
                break;
            }
        }
        if mft_runs.is_empty() || mft_size > volume_bytes || mft_size / record_size <= 5 {
            return Err(Error::Eio);
        }

        Ok(Self {
            source,
            cluster_size,
            volume_bytes,
            record_size,
            mft_runs,
            mft_size,
        })
    }

    fn record_count(&self) -> u64 {
        self.mft_size / self.record_size
    }

    fn read_mft_record(&self, record: u64) -> Result<Vec<u8>> {
        if record >= self.record_count() {
            return Err(Error::Enoent);
        }
        let offset = record * self.record_size;
        let mut buf = Vec::new();
        buf.try_reserve_exact(self.record_size as usize).map_err(|_| Error::Enomem)?;
        buf.resize(self.record_size as usize, 0);
        self.read_stream(&self.mft_runs, offset, &mut buf)?;
        if buf.starts_with(b"FILE") {
            fixup_record(&mut buf)?;
        }
        Ok(buf)
    }

    fn read_stream(&self, runs: &[Run], offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let pos = offset.checked_add(done as u64).ok_or(Error::Eio)?;
            let cluster = pos / self.cluster_size;
            let within = pos % self.cluster_size;
            let run = runs.iter().find(|r| cluster >= r.vcn && cluster - r.vcn < r.length)
                .ok_or(Error::Eio)?;
            let n = (buf.len() - done).min((self.cluster_size - within) as usize);
            let output = &mut buf[done..done + n];
            if let Some(lcn) = run.lcn {
                let physical = lcn.checked_add(cluster - run.vcn)
                    .and_then(|block| block.checked_mul(self.cluster_size))
                    .and_then(|start| start.checked_add(within)).ok_or(Error::Eio)?;
                if physical >= self.volume_bytes || n as u64 > self.volume_bytes - physical {
                    return Err(Error::Eio);
                }
                read_exact(self.source.as_ref(), physical, output)?;
            } else {
                output.fill(0);
            }
            done += n;
        }
        Ok(done)
    }

    fn parent_of(&self, rec: &[u8], a: &Attr) -> u64 {
        let data = a.data_start;
        if a.non_resident || a.data_size < 8 || data + 8 > rec.len() {
            return 0;
        }
        le64(rec, data) & 0x0000_FFFF_FFFF_FFFF
    }

    fn file_size(&self, attrs: &[Attr], id: u64) -> u64 {
        let mut best = 0u64;
        for a in attrs {
            if a.typ == ATTR_DATA && a.name_len == 0 {
                best = a.data_size;
            }
        }
        let _ = id;
        best
    }

    fn node_info(&self, id: u64) -> Result<FsNode> {
        let rec = self.read_mft_record(id)?;
        if !rec.starts_with(b"FILE") || le16(&rec, 22) & 1 == 0 {
            return Err(Error::Enoent);
        }
        let attrs = parse_attrs(&rec)?;
        let flags = le16(&rec, 22);
        let is_dir = (flags & 0x2) != 0;
        let size = if is_dir { 0 } else { self.file_size(&attrs, id) };
        Ok(FsNode {
            id,
            name: Vec::new(),
            size,
            mode: if is_dir { 0o755 } else { 0o666 },
            is_dir,
        })
    }

    fn list_names(&self, dir: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut out = Vec::new();
        let count = self.record_count();
        for r in 0..count {
            let rec = self.read_mft_record(r)?;
            if !rec.starts_with(b"FILE") || le16(&rec, 22) & 1 == 0 {
                continue;
            }
            let attrs = match parse_attrs(&rec) {
                Ok(attrs) => attrs,
                Err(Error::Eio) => continue,
                Err(error) => return Err(error),
            };
            for a in attrs {
                if a.typ == ATTR_FILE_NAME && !a.non_resident && a.data_size >= 66 {
                    if self.parent_of(&rec, &a) == dir {
                        let name = decode_file_name(&rec, &a)?;
                        if name == b"." || name == b".." || name.is_empty() {
                            continue;
                        }
                        out.try_reserve(1).map_err(|_| Error::Enomem)?;
                        out.push((r, name));
                    }
                }
            }
        }
        Ok(out)
    }
}

fn decode_file_name(rec: &[u8], attr: &Attr) -> Result<Vec<u8>> {
    let Some(header_end) = attr.data_start.checked_add(66) else { return Ok(Vec::new()) };
    if header_end > rec.len() {
        return Ok(Vec::new());
    }
    let name_len = rec[attr.data_start + 64] as usize;
    let Some(end) = header_end.checked_add(name_len * 2) else { return Ok(Vec::new()) };
    if end > rec.len() || end - attr.data_start > attr.data_size as usize {
        return Ok(Vec::new());
    }
    let units = rec[header_end..end]
        .chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
    let mut name = String::new();
    // A BMP character or a replacement may use three UTF-8 bytes per unit.
    name.try_reserve_exact(name_len * 3).map_err(|_| Error::Enomem)?;
    name.extend(char::decode_utf16(units).map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)));
    Ok(name.into_bytes())
}

impl Filesystem for NtfsFilesystem {
    fn root_id(&self) -> u64 {
        5
    }

    fn node_info(&self, id: u64) -> Result<FsNode> {
        NtfsFilesystem::node_info(self, id)
    }

    fn lookup(&self, dir: u64, name: &[u8]) -> Result<u64> {
        for (id, n) in self.list_names(dir)? {
            if n == name {
                return Ok(id);
            }
        }
        Err(Error::Enoent)
    }

    fn list_dir(&self, dir: u64) -> Result<Vec<FsNode>> {
        let entries = self.list_names(dir)?;
        let mut out = Vec::new();
        out.try_reserve_exact(entries.len()).map_err(|_| Error::Enomem)?;
        for (id, name) in entries {
            let info = self.node_info(id)?;
            out.push(FsNode { name, ..info });
        }
        Ok(out)
    }

    fn read_file(&self, id: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let rec = self.read_mft_record(id)?;
        if !rec.starts_with(b"FILE") || le16(&rec, 22) & 1 == 0 {
            return Err(Error::Enoent);
        }
        let attrs = parse_attrs(&rec)?;
        let flags = le16(&rec, 22);
        if (flags & 0x2) != 0 {
            return Err(Error::Eisdir);
        }
        let data = attrs.iter().find(|a| a.typ == ATTR_DATA && a.name_len == 0);
        let a = match data {
            Some(a) => a,
            None => return Ok(0),
        };
        // Compression and encryption require stream decoders.
        if a.flags & 0x40ff != 0 {
            return Err(Error::Eio);
        }
        if a.non_resident {
            let runs = decode_runlist(&rec[a.mapping_start..a.mapping_end])?;
            let size = a.data_size;
            if offset >= size {
                return Ok(0);
            }
            let want = core::cmp::min(buf.len() as u64, size - offset);
            let initialized = want.min(a.initialized_size.saturating_sub(offset)) as usize;
            self.read_stream(&runs, offset, &mut buf[..initialized])?;
            buf[initialized..want as usize].fill(0);
            return Ok(want as usize);
        } else {
            let start = a.data_start;
            let size = a.data_size as usize;
            if offset >= size as u64 {
                return Ok(0);
            }
            let begin = offset as usize;
            let end = core::cmp::min(begin + buf.len(), size);
            let n = end - begin;
            buf[..n].copy_from_slice(&rec[start + begin..start + begin + n]);
            return Ok(n);
        }
    }
}

fn fixup_record(record: &mut [u8]) -> Result<()> {
    if !record.starts_with(b"FILE") {
        return Err(Error::Eio);
    }
    let usa = usize::from(le16(record, 4));
    let count = usize::from(le16(record, 6));
    let sectors = record.len() / MST_STRIDE;
    if count != sectors + 1 || usa < 8 || usa + 2 * count > MST_STRIDE - 2 {
        return Err(Error::Eio);
    }
    let saved = le16(record, usa);
    for sector in 1..=sectors {
        let end = sector * MST_STRIDE;
        let replacement = le16(record, usa + sector * 2);
        if le16(record, end - 2) != saved {
            return Err(Error::Eio);
        }
        record[end - 2..end].copy_from_slice(&replacement.to_le_bytes());
    }
    Ok(())
}

fn parse_attrs(rec: &[u8]) -> Result<Vec<Attr>> {
    let used = le32(rec, 24) as usize;
    let mut start = usize::from(le16(rec, 20));
    if start < 24 || used > rec.len() {
        return Err(Error::Eio);
    }
    let mut out = Vec::new();
    while start + 4 <= used {
        let typ = le32(rec, start);
        if typ == ATTR_END {
            return Ok(out);
        }
        if start + 16 > used {
            return Err(Error::Eio);
        }
        let length = le32(rec, start + 4) as usize;
        let bytes = rec[start..used].get(..length).filter(|bytes| bytes.len() >= 24)
            .ok_or(Error::Eio)?;
        let non_resident = bytes[8] != 0;
        let mut attr = Attr {
            typ,
            non_resident,
            data_size: 0,
            initialized_size: 0,
            flags: le16(bytes, 12),
            data_start: 0,
            mapping_start: 0,
            mapping_end: 0,
            name_len: bytes[9],
        };
        if non_resident {
            if length < 64 {
                return Err(Error::Eio);
            }
            let mapping_off = usize::from(le16(bytes, 32));
            if mapping_off < 64 || mapping_off >= length {
                return Err(Error::Eio);
            }
            attr.data_size = le64(bytes, 48);
            attr.initialized_size = le64(bytes, 56).min(attr.data_size);
            attr.mapping_start = start + mapping_off;
            attr.mapping_end = start + length;
        } else {
            let data_off = usize::from(le16(bytes, 20));
            let size = le32(bytes, 16) as usize;
            if data_off < 24 || data_off > length || size > length - data_off {
                return Err(Error::Eio);
            }
            attr.data_size = size as u64;
            attr.data_start = start + data_off;
        }
        out.try_reserve(1).map_err(|_| Error::Enomem)?;
        out.push(attr);
        start += length;
    }
    Err(Error::Eio)
}

fn decode_runlist(mut bytes: &[u8]) -> Result<Vec<Run>> {
    let mut vcn = 0u64;
    let mut previous_lcn = 0i64;
    let mut runs = Vec::new();
    while let Some((&header, rest)) = bytes.split_first() {
        if header == 0 {
            return Ok(runs);
        }
        let len_bytes = usize::from(header & 15);
        let lcn_bytes = usize::from(header >> 4);
        if len_bytes == 0 || len_bytes > 8 || lcn_bytes > 8 || len_bytes + lcn_bytes > rest.len() {
            return Err(Error::Eio);
        }
        let mut value = [0; 8];
        value[..len_bytes].copy_from_slice(&rest[..len_bytes]);
        let length = u64::from_le_bytes(value);
        let end = vcn.checked_add(length).filter(|&end| end != vcn).ok_or(Error::Eio)?;
        let lcn = if lcn_bytes == 0 {
            None
        } else {
            let delta = &rest[len_bytes..len_bytes + lcn_bytes];
            let mut value = [if delta[lcn_bytes - 1] & 0x80 == 0 { 0 } else { 0xff }; 8];
            value[..lcn_bytes].copy_from_slice(delta);
            previous_lcn = previous_lcn.checked_add(i64::from_le_bytes(value))
                .filter(|&lcn| lcn >= 0).ok_or(Error::Eio)?;
            Some(previous_lcn as u64)
        };
        runs.try_reserve(1).map_err(|_| Error::Enomem)?;
        runs.push(Run { vcn, lcn, length });
        vcn = end;
        bytes = &rest[len_bytes + lcn_bytes..];
    }
    Err(Error::Eio)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use super::{decode_file_name, Attr};

    fn record_for_name(units: &[u16]) -> (Vec<u8>, Attr) {
        let mut record = vec![0; 66 + units.len() * 2];
        record[64] = units.len() as u8;
        for (index, unit) in units.iter().enumerate() {
            record[66 + index * 2..68 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let attr = Attr {
            typ: 0x30,
            non_resident: false,
            data_size: record.len() as u64,
            initialized_size: 0,
            flags: 0,
            data_start: 0,
            mapping_start: 0,
            mapping_end: 0,
            name_len: 0,
        };
        (record, attr)
    }

    #[test]
    fn decodes_bmp_and_surrogate_pair_as_utf8() {
        let (record, attr) = record_for_name(&[0x4e2d, 0xd83d, 0xde00]);
        assert_eq!(decode_file_name(&record, &attr).unwrap(), "中😀".as_bytes());
    }

    #[test]
    fn replaces_unpaired_surrogates_and_rejects_truncated_name() {
        let (record, attr) = record_for_name(&[0xd800]);
        assert_eq!(decode_file_name(&record, &attr).unwrap(), "�".as_bytes());
        assert!(decode_file_name(&record[..67], &attr).unwrap().is_empty());
    }
}
