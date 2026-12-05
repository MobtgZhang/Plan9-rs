use super::{
    be16, be32, meta_records, read_block, DirectoryRecord, Entry, Error, FossilNode, FossilReader,
    FsBlockReader, ACTIVE, DIRECTORY, DIR_BLOCK, DIR_MAGIC, DIR_MODE, EMPTY_SCORE, ENTRY_SIZE,
    HEADER_OFFSET, LABEL_SIZE, LOCAL, META_MAGIC, SCORE_SIZE,
};
use alloc::{vec, vec::Vec};
use plan9_libventi::Score;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs::File;
#[cfg(test)]
use std::fs::{self, DirBuilder};
use std::io::{self, Read};
#[cfg(target_os = "linux")]
use std::io::{Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
#[cfg(test)]
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ROOT_TAG: u32 = 1;
const MODE_SNAPSHOT: u32 = 1 << 20;
const CLOSED: u8 = 8;
const OPEN_EPOCH: u32 = u32::MAX;
const MAX_DIRECTORY_DEPTH: usize = 64;

/// One operation in an offline Fossil image transaction.
pub enum FossilEdit<'a> {
    Put {
        path: &'a [u8],
        source: &'a Path,
    },
    Create {
        path: &'a [u8],
        mode: u32,
        directory: bool,
    },
    Write {
        path: &'a [u8],
        offset: u64,
        data: &'a [u8],
    },
    Resize {
        path: &'a [u8],
        length: u64,
    },
    SetStat {
        path: &'a [u8],
        name: Option<&'a [u8]>,
        mode: Option<u32>,
        mtime: Option<u32>,
        length: Option<u64>,
        group: Option<&'a [u8]>,
    },
    Mkdir(&'a [u8]),
    Remove(&'a [u8]),
    Snapshot(&'a [u8]),
    DropSnapshot(&'a [u8]),
    Reclaim,
}

/// Atomically publish a batch of edits to a stopped, local Fossil image.
/// Errors before publication leave the old image intact. An error syncing the parent directory
/// after publication means its durability is unknown. The image must be on a filesystem
/// supporting atomic rename and fsync.
pub fn edit_image(path: &Path, edits: &[FossilEdit<'_>]) -> io::Result<()> {
    edit_before_publish(path, edits, || Ok(()))
}

fn edit_before_publish(
    path: &Path,
    edits: &[FossilEdit<'_>],
    before_publish: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let name = image_name(path)?;
    let directory = File::open(parent)?;
    directory.lock()?;
    edit_locked(&name, &directory, edits, None, before_publish)
}

fn edit_locked(
    name: &CStr,
    directory: &File,
    edits: &[FossilEdit<'_>],
    modifier: Option<&[u8]>,
    before_publish: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let Image { file: source, length } = open_image(directory, name)?;
    let stage = TransactionStage::new(directory)?;
    let file = stage.create_image()?;
    stage_image(source, &file)?;
    let image = Image { file, length };
    let mut editor = Editor::open(&image)?;
    editor.modifier = modifier;
    editor.reclaim()?;
    for edit in edits {
        editor.apply(edit)?;
        editor.reclaim()?;
    }
    reader(&image)?;
    image.file.sync_all()?;
    stage.directory.sync_all()?;
    before_publish()?;
    stage.publish(name)?;
    directory.sync_all()
}

fn image_name(path: &Path) -> io::Result<CString> {
    let name = path.file_name().ok_or_else(|| invalid("missing image name"))?;
    Ok(CString::new(name.as_bytes())?)
}

fn open_image(directory: &File, name: &CStr) -> io::Result<Image> {
    let file = open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(invalid("editing requires a regular image with one link"));
    }
    Ok(Image { file, length: meta.len() })
}

fn stage_image(mut source: File, mut destination: &File) -> io::Result<()> {
    let permissions = source.metadata()?.permissions();
    #[cfg(target_os = "linux")]
    {
        loop {
            let result = unsafe {
                libc::ioctl(
                    destination.as_raw_fd(),
                    libc::FICLONE,
                    source.as_raw_fd(),
                )
            };
            if result == 0 {
                return destination.set_permissions(permissions);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(
                    libc::EINVAL | libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::ENOSYS,
                ) => break,
                _ => return Err(error),
            }
        }
        match copy_sparse(&mut source, destination) {
            Ok(()) => return destination.set_permissions(permissions),
            Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                source.seek(SeekFrom::Start(0))?;
                destination.seek(SeekFrom::Start(0))?;
                destination.set_len(0)?;
            }
            Err(error) => return Err(error),
        }
    }
    io::copy(&mut source, &mut destination)?;
    destination.set_permissions(permissions)
}

fn open_at(directory: &File, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

struct TransactionStage<'a> {
    parent: &'a File,
    directory: File,
}

impl<'a> TransactionStage<'a> {
    const DIRECTORY: &'static CStr = c".rust-fossil-stage-v1";
    const IMAGE: &'static CStr = c"unpublished-image";

    fn new(parent: &'a File) -> io::Result<Self> {
        let created = unsafe { libc::mkdirat(parent.as_raw_fd(), Self::DIRECTORY.as_ptr(), 0o700) };
        if created != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        let directory = open_at(parent, Self::DIRECTORY, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let meta = directory.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
            return Err(invalid("unsafe Fossil transaction directory"));
        }
        let mut stat = core::mem::MaybeUninit::<libc::stat>::uninit();
        let result = unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                Self::IMAGE.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            let stat = unsafe { stat.assume_init() };
            if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_nlink != 1 || stat.st_uid != meta.uid() {
                return Err(invalid("unsafe unpublished Fossil image"));
            }
            if unsafe { libc::unlinkat(directory.as_raw_fd(), Self::IMAGE.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }
        Ok(Self { parent, directory })
    }

    fn create_image(&self) -> io::Result<File> {
        open_at(&self.directory, Self::IMAGE, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600)
    }

    fn publish(&self, name: &CStr) -> io::Result<()> {
        let result = unsafe {
            libc::renameat(
                self.directory.as_raw_fd(),
                Self::IMAGE.as_ptr(),
                self.parent.as_raw_fd(),
                name.as_ptr(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for TransactionStage<'_> {
    fn drop(&mut self) {
        unsafe {
            libc::unlinkat(self.directory.as_raw_fd(), Self::IMAGE.as_ptr(), 0);
            libc::unlinkat(self.parent.as_raw_fd(), Self::DIRECTORY.as_ptr(), libc::AT_REMOVEDIR);
        }
    }
}

#[cfg(target_os = "linux")]
fn copy_sparse(source: &mut File, mut destination: &File) -> io::Result<()> {
    let metadata = source.metadata()?;
    let length = metadata.len();
    let find = |file: &File, offset: u64, kind| loop {
        let offset = unsafe { libc::lseek64(file.as_raw_fd(), offset as i64, kind) };
        if offset >= 0 {
            break Ok(offset as u64);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            break Err(error);
        }
    };
    let mut position = 0;
    while position < length {
        let start = match find(source, position, libc::SEEK_DATA) {
            Ok(start) if (position..length).contains(&start) => start,
            Ok(_) => return Err(invalid("invalid data extent in Fossil image")),
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => break,
            Err(error) => return Err(error),
        };
        let end = find(source, start, libc::SEEK_HOLE)?.min(length);
        if end <= start {
            return Err(invalid("invalid hole offset in Fossil image"));
        }
        source.seek(SeekFrom::Start(start))?;
        destination.seek(SeekFrom::Start(start))?;
        if io::copy(&mut source.take(end - start), &mut destination)? != end - start {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short Fossil image extent",
            ));
        }
        position = end;
    }
    destination.set_len(length)
}

pub(super) struct LockedImage {
    name: CString,
    directory: File,
}

impl LockedImage {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let name = image_name(path)?;
        let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
        let directory = File::open(parent.unwrap_or_else(|| Path::new(".")))?;
        directory.lock()?;
        let image = Self { name, directory };
        Editor::open(&image.read_image()?)?;
        Ok(image)
    }

    pub(super) fn read_image(&self) -> io::Result<Image> {
        open_image(&self.directory, &self.name)
    }

    pub(super) fn edit(&self, edits: &[FossilEdit<'_>]) -> io::Result<()> {
        self.edit_as(edits, None)
    }

    pub(super) fn edit_as(&self, edits: &[FossilEdit<'_>], modifier: Option<&[u8]>) -> io::Result<()> {
        edit_locked(&self.name, &self.directory, edits, modifier, || Ok(()))
    }
}

#[cfg(test)]
struct Stage(PathBuf);

#[cfg(test)]
impl Stage {
    fn new(parent: &Path) -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let suffix = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(alloc::format!(
                ".rust-fossil-{}-{suffix}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(test)]
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("image"));
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) struct Image {
    file: File,
    length: u64,
}

impl FsBlockReader for Image {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> super::Result<usize> {
        self.file
            .read_exact_at(buffer, offset)
            .map_err(|_| Error::Eio)?;
        Ok(buffer.len())
    }

    fn total_bytes(&self) -> u64 {
        self.length
    }

    fn sector_size(&self) -> usize {
        512
    }
}

pub(super) fn reader(image: &Image) -> io::Result<FossilReader<'_>> {
    fs_result(FossilReader::open(image, None))
}

#[derive(Clone, Copy)]
struct Label {
    state: u8,
    kind: u8,
    start: u32,
    close: u32,
    tag: u32,
}

impl Label {
    const FREE: Self = Self {
        state: 0,
        kind: 0,
        start: 0,
        close: 0,
        tag: 0,
    };

    fn unpack(bytes: &[u8]) -> Self {
        Self {
            state: bytes[0],
            kind: bytes[1],
            start: be32(bytes, 2),
            close: be32(bytes, 6),
            tag: be32(bytes, 10),
        }
    }

    fn pack(self) -> [u8; LABEL_SIZE] {
        let mut bytes = [0; LABEL_SIZE];
        bytes[0] = self.state;
        bytes[1] = self.kind;
        put32(&mut bytes, 2, self.start);
        put32(&mut bytes, 6, self.close);
        put32(&mut bytes, 10, self.tag);
        bytes
    }

    fn contains(self, epoch: u32) -> bool {
        self.state & 1 != 0
            && self.state & !0xf == 0
            && self.start != 0
            && self.start <= epoch
            && epoch < self.close
            && (self.state & CLOSED != 0) == (self.close != OPEN_EPOCH)
    }
}

struct Editor<'a> {
    image: &'a Image,
    modifier: Option<&'a [u8]>,
    size: usize,
    labels_at: u32,
    data_at: u32,
    super_at: u32,
    superblock: Vec<u8>,
    low: u32,
    high: u32,
    root_address: u32,
    next_qid: u64,
    labels: Vec<Label>,
    free: Vec<u32>,
    next_tag: u32,
}

impl<'a> Editor<'a> {
    fn open(image: &'a Image) -> io::Result<Self> {
        let reader = reader(image)?;
        let size = reader.block_size;
        let header = fs_result(read_block(image, HEADER_OFFSET, 512))?;
        let super_at = be32(&header, 8);
        let superblock = fs_result(read_block(image, u64::from(super_at) * size as u64, size))?;
        if [26, 30]
            .into_iter()
            .any(|offset| be32(&superblock, offset) != u32::MAX)
        {
            return Err(invalid("cannot edit an image with an archive in progress"));
        }
        let low = reader.first_epoch;
        let high = be32(&superblock, 10);
        if high == OPEN_EPOCH || high - low >= reader.end - reader.data {
            return Err(invalid("invalid Fossil epoch range"));
        }
        let count = (reader.end - reader.data) as usize;
        let mut labels = Vec::new();
        labels.try_reserve_exact(count).map_err(io::Error::other)?;
        let per_block = size / LABEL_SIZE;
        for index in 0..count.div_ceil(per_block) {
            let offset = (u64::from(reader.label) + index as u64) * size as u64;
            let bytes = fs_result(read_block(image, offset, size))?;
            labels.extend(
                bytes
                    .chunks_exact(LABEL_SIZE)
                    .take(count - labels.len())
                    .map(Label::unpack),
            );
        }
        let next_tag = labels
            .iter()
            .map(|label| label.tag)
            .max()
            .unwrap_or(31)
            .max(31);
        let root_address = be32(&superblock, 22);
        Ok(Self {
            image,
            modifier: None,
            size,
            labels_at: reader.label,
            data_at: reader.data,
            super_at,
            superblock,
            low,
            high,
            root_address,
            next_qid: reader.next_qid,
            labels,
            free: Vec::new(),
            next_tag,
        })
    }

    fn write_super(&mut self) -> io::Result<()> {
        put32(&mut self.superblock, 6, self.low);
        put32(&mut self.superblock, 10, self.high);
        self.superblock[14..22].copy_from_slice(&self.next_qid.to_be_bytes());
        put32(&mut self.superblock, 22, self.root_address);
        self.image.file.write_all_at(
            &self.superblock,
            u64::from(self.super_at) * self.size as u64,
        )
    }

    fn block_offset(&self, address: u32) -> u64 {
        (u64::from(self.data_at) + u64::from(address)) * self.size as u64
    }

    fn write_label(&mut self, address: u32, label: Label) -> io::Result<()> {
        let per_block = (self.size / LABEL_SIZE) as u32;
        let offset = (u64::from(self.labels_at) + u64::from(address / per_block))
            * self.size as u64
            + u64::from(address % per_block) * LABEL_SIZE as u64;
        self.image.file.write_all_at(&label.pack(), offset)?;
        self.labels[address as usize] = label;
        Ok(())
    }

    fn allocate(&mut self, kind: u8, tag: u32, block: &[u8]) -> io::Result<Score> {
        let address = self
            .free
            .pop()
            .ok_or_else(|| io::Error::from(io::ErrorKind::StorageFull))?;
        let mut bytes = vec![0; self.size];
        bytes[..block.len()].copy_from_slice(block);
        self.image
            .file
            .write_all_at(&bytes, self.block_offset(address))?;
        self.write_label(
            address,
            Label {
                state: 1,
                kind,
                start: self.high,
                close: OPEN_EPOCH,
                tag,
            },
        )?;
        Ok(local_score(address))
    }

    fn stream(
        &mut self,
        generation: u32,
        directory: bool,
        length: u64,
        blocks: impl IntoIterator<Item = io::Result<Vec<u8>>>,
    ) -> io::Result<Source> {
        if length >= 1 << 48 {
            return Err(invalid("Fossil stream is too large"));
        }
        let base = if directory { DIR_BLOCK } else { 0 };
        let pointer_size = self.size / SCORE_SIZE * SCORE_SIZE;
        let tag = self.allocate_tag();
        let mut scores = Vec::new();
        for block in blocks {
            scores.push(self.allocate(base, tag, &block?)?);
        }
        if scores.is_empty() {
            scores.push(self.allocate(base, tag, &[])?);
        }
        let mut depth = 0;
        while scores.len() > 1 {
            depth += 1;
            if depth > 7 {
                return Err(invalid("Fossil stream exceeds maximum pointer depth"));
            }
            let mut parents = Vec::new();
            for chunk in scores.chunks(pointer_size / SCORE_SIZE) {
                let mut block = vec![0; pointer_size];
                for (index, slot) in block.chunks_exact_mut(SCORE_SIZE).enumerate() {
                    slot.copy_from_slice(&chunk.get(index).unwrap_or(&EMPTY_SCORE).0);
                }
                parents.push(self.allocate(base | depth, tag, &block)?);
            }
            scores = parents;
        }
        Ok(Source::local_stream(Entry {
            generation,
            pointer_size,
            data_size: self.size,
            depth,
            directory,
            size: length,
            score: scores[0],
            tag,
            epoch: self.high,
        }))
    }

    fn allocate_tag(&mut self) -> u32 {
        self.next_tag = self
            .next_tag
            .checked_add(1)
            .filter(|tag| *tag != u32::MAX)
            .unwrap_or(32);
        self.next_tag
    }

    fn entries(&mut self, generation: u32, entries: &[Source]) -> io::Result<Source> {
        let capacity = self.size / ENTRY_SIZE;
        let length = entries.len().checked_sub(1).map_or(0, |last| {
            (last / capacity * self.size + (last % capacity + 1) * ENTRY_SIZE) as u64
        });
        self.stream(
            generation,
            true,
            length,
            entries
                .chunks(capacity)
                .map(|chunk| Ok(chunk.iter().flat_map(|source| source.0).collect())),
        )
    }

    fn write_dir(
        &mut self,
        data_generation: u32,
        meta_generation: u32,
        children: BTreeMap<Vec<u8>, Child>,
    ) -> io::Result<(Source, Source)> {
        let mut entries = Vec::new();
        let mut records = Vec::new();
        for mut child in children.into_values() {
            let index = u32::try_from(entries.len()).map_err(io::Error::other)?;
            child.set_indices(index)?;
            entries.push(child.data);
            entries.extend(child.meta);
            records.push(child.record);
        }
        let data = self.entries(data_generation, &entries)?;
        let metadata = self.metadata(meta_generation, &records)?;
        Ok((data, metadata))
    }

    fn metadata(&mut self, generation: u32, records: &[Vec<u8>]) -> io::Result<Source> {
        let mut blocks = Vec::new();
        let mut remaining = records;
        while !remaining.is_empty() {
            let mut used = 12;
            let mut count = 0;
            for record in remaining {
                let next = used + 4 + record.len();
                if next > self.size {
                    break;
                }
                count += 1;
                used = next;
            }
            if count == 0 {
                return Err(invalid("directory record does not fit a Fossil block"));
            }
            let spare = ((self.size - used) / 4).min((self.size / 100).saturating_sub(count));
            let capacity = count + spare;
            let mut block = vec![0; self.size];
            put32(&mut block, 0, META_MAGIC);
            put16(&mut block, 8, capacity as u16);
            put16(&mut block, 10, count as u16);
            let mut start = 12 + 4 * capacity;
            for (index, record) in remaining[..count].iter().enumerate() {
                put16(&mut block, 12 + 4 * index, start as u16);
                put16(&mut block, 14 + 4 * index, record.len() as u16);
                block[start..start + record.len()].copy_from_slice(record);
                start += record.len();
            }
            put16(&mut block, 4, start as u16);
            blocks.push(Ok(block));
            remaining = &remaining[count..];
        }
        self.stream(generation, false, (blocks.len() * self.size) as u64, blocks)
    }

    fn apply(&mut self, edit: &FossilEdit<'_>) -> io::Result<()> {
        let mut reader = reader(self.image)?;
        match edit {
            FossilEdit::Reclaim => return Ok(()),
            FossilEdit::Snapshot(name) => return self.snapshot(name),
            FossilEdit::DropSnapshot(name) => {
                validate_name(name)?;
                return self.change(&mut reader, &[b"snapshot", name], |_, _, existing| {
                    let child = existing.ok_or(io::ErrorKind::NotFound)?;
                    if fs_result(DirectoryRecord::parse(&child.record))?.mode & MODE_SNAPSHOT == 0 {
                        return Err(invalid("not a Fossil snapshot"));
                    }
                    Ok(None)
                });
            }
            _ => {}
        }
        let path = match edit {
            FossilEdit::Put { path, .. }
            | FossilEdit::Create { path, .. }
            | FossilEdit::Write { path, .. }
            | FossilEdit::Resize { path, .. }
            | FossilEdit::SetStat { path, .. }
            | FossilEdit::Mkdir(path)
            | FossilEdit::Remove(path) => path,
            _ => unreachable!(),
        };
        let path = active_path(path)?;
        self.change(&mut reader, &path, |editor, parent, existing| match edit {
            FossilEdit::Put { source, .. } => {
                let mut file = File::open(source)?;
                let attrs = file.metadata()?;
                if !attrs.is_file() {
                    return Err(invalid("put requires a regular input file"));
                }
                let name = path.last().ok_or_else(|| invalid("missing file name"))?;
                let mut child = match existing {
                    Some(child) if child.meta.is_none() => child,
                    Some(_) => return Err(io::ErrorKind::IsADirectory.into()),
                    None => editor.create(parent, name, 0o644)?,
                };
                let length = attrs.len();
                let size = editor.size;
                let blocks = (0..length.div_ceil(size as u64)).map(|index| {
                    let count = (length - index * size as u64).min(size as u64) as usize;
                    let mut block = vec![0; count];
                    file.read_exact(&mut block)?;
                    Ok(block)
                });
                child.data = editor.stream(child.data.generation(), false, length, blocks)?;
                touch_record(&mut child.record, editor.modifier)?;
                Ok(Some(child))
            }
            FossilEdit::Write { offset, data, .. } => {
                let mut child = existing.ok_or(io::ErrorKind::NotFound)?;
                if child.meta.is_some() {
                    return Err(io::ErrorKind::IsADirectory.into());
                }
                if data.is_empty() {
                    return Ok(Some(child));
                }
                let mut source_reader = self::reader(editor.image)?;
                let node =
                    fs_result(source_reader.find(parent, path.last().ok_or_else(bad_image)?))?;
                let length = node.size().max(
                    offset
                        .checked_add(data.len() as u64)
                        .ok_or_else(|| invalid("write offset overflow"))?,
                );
                child.data = editor.rewrite(&mut source_reader, &node, length, *offset, data)?;
                touch_record(&mut child.record, editor.modifier)?;
                Ok(Some(child))
            }
            FossilEdit::Resize { length, .. } => {
                let mut child = existing.ok_or(io::ErrorKind::NotFound)?;
                if child.meta.is_some() {
                    return Err(io::ErrorKind::IsADirectory.into());
                }
                let mut source_reader = self::reader(editor.image)?;
                let node =
                    fs_result(source_reader.find(parent, path.last().ok_or_else(bad_image)?))?;
                child.data = editor.rewrite(&mut source_reader, &node, *length, 0, &[])?;
                touch_record(&mut child.record, editor.modifier)?;
                Ok(Some(child))
            }
            FossilEdit::SetStat {
                name,
                mode,
                mtime,
                length,
                group,
                ..
            } => {
                let mut child = existing.ok_or(io::ErrorKind::NotFound)?;
                if let Some(length) = length {
                    if child.meta.is_some() {
                        return Err(io::ErrorKind::IsADirectory.into());
                    }
                    let mut source_reader = self::reader(editor.image)?;
                    let node =
                        fs_result(source_reader.find(parent, path.last().ok_or_else(bad_image)?))?;
                    child.data = editor.rewrite(&mut source_reader, &node, *length, 0, &[])?;
                }
                child.set_stat(
                    *name,
                    *mode,
                    mtime.or_else(|| length.map(|_| now())),
                    *group,
                    editor.modifier,
                )?;
                Ok(Some(child))
            }
            FossilEdit::Create {
                mode, directory, ..
            } => {
                if existing.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                if mode & !0o777 != 0 {
                    return Err(invalid("unsupported create mode"));
                }
                let name = path.last().ok_or_else(bad_image)?;
                let mut child =
                    editor.create(parent, name, *mode | if *directory { DIR_MODE } else { 0 })?;
                if *directory {
                    child.data = editor.entries(0, &[])?;
                    child.meta = Some(editor.metadata(0, &[])?);
                } else {
                    child.data = editor.stream(0, false, 0, core::iter::empty())?;
                }
                Ok(Some(child))
            }
            FossilEdit::Mkdir(_) => {
                if existing.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                let name = path
                    .last()
                    .ok_or_else(|| invalid("missing directory name"))?;
                let mut child = editor.create(parent, name, DIR_MODE | 0o755)?;
                child.data = editor.entries(0, &[])?;
                child.meta = Some(editor.metadata(0, &[])?);
                Ok(Some(child))
            }
            FossilEdit::Remove(_) => {
                let child = existing.ok_or(io::ErrorKind::NotFound)?;
                if let Some(meta) = child.meta {
                    if meta.0[14..20] != [0; 6] {
                        return Err(io::ErrorKind::DirectoryNotEmpty.into());
                    }
                }
                Ok(None)
            }
            _ => unreachable!(),
        })
    }

    fn rewrite(
        &mut self,
        reader: &mut FossilReader<'_>,
        node: &FossilNode,
        length: u64,
        offset: u64,
        data: &[u8],
    ) -> io::Result<Source> {
        if length >= 1 << 48 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("write offset overflow"))?;
        let mut entry = node.data;
        if end > length || entry.directory || entry.epoch != self.high {
            return Err(bad_image());
        }
        if entry.tag == 0 {
            if entry.score != EMPTY_SCORE {
                return Err(invalid("editing requires local Fossil file blocks"));
            }
            entry.tag = self.allocate_tag();
        }
        let change = StreamMutation {
            length,
            offset,
            end,
            data,
        };
        while length > stream_span(entry, entry.depth) {
            if entry.depth == 7 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            entry.depth += 1;
            if entry.score != EMPTY_SCORE {
                let mut block = fs_result(reader.load(
                    EMPTY_SCORE,
                    entry.depth,
                    entry.pointer_size,
                    entry.tag,
                    entry.epoch,
                ))?;
                block[..SCORE_SIZE].copy_from_slice(&entry.score.0);
                entry.score = self.allocate(entry.depth, entry.tag, &block)?;
            }
        }
        entry.score = self.rewrite_block(reader, entry, 0, &change)?;
        if entry.score == EMPTY_SCORE {
            let size = if entry.depth == 0 {
                entry.data_size
            } else {
                entry.pointer_size
            };
            let block =
                fs_result(reader.load(EMPTY_SCORE, entry.depth, size, entry.tag, entry.epoch))?;
            entry.score = self.allocate(entry.depth, entry.tag, &block)?;
        }
        entry.size = length;
        Ok(Source::local_stream(entry))
    }

    fn rewrite_block(
        &mut self,
        reader: &mut FossilReader<'_>,
        entry: Entry,
        start: u64,
        change: &StreamMutation<'_>,
    ) -> io::Result<Score> {
        if start >= change.length {
            return Ok(EMPTY_SCORE);
        }
        let depth = entry.depth;
        let stop = start.saturating_add(stream_span(entry, depth));
        let from = start.max(change.offset);
        let to = stop.min(change.end);
        let writes = from < to;
        if !writes {
            if entry.score == EMPTY_SCORE || start >= entry.size {
                return Ok(EMPTY_SCORE);
            }
            if stop <= entry.size.min(change.length) {
                return Ok(entry.score);
            }
        }
        let previous = if start < entry.size {
            entry.score
        } else {
            EMPTY_SCORE
        };
        let size = if depth == 0 {
            entry.data_size
        } else {
            entry.pointer_size
        };
        let mut block = fs_result(reader.load(previous, depth, size, entry.tag, entry.epoch))?;
        if depth == 0 {
            let preserved = stop
                .min(entry.size)
                .min(change.length)
                .saturating_sub(start);
            block[preserved as usize..].fill(0);
            if writes {
                let data =
                    &change.data[(from - change.offset) as usize..(to - change.offset) as usize];
                block[(from - start) as usize..(to - start) as usize].copy_from_slice(data);
            }
            if block.iter().all(|&value| value == 0) {
                return Ok(EMPTY_SCORE);
            }
        } else {
            let span = stream_span(entry, depth - 1);
            let mut empty = true;
            let mut unchanged = true;
            for (slot, pointer) in block.chunks_exact_mut(SCORE_SIZE).enumerate() {
                let before = Score(pointer.try_into().unwrap());
                let position = start.saturating_add(span.saturating_mul(slot as u64));
                let child = Entry {
                    score: before,
                    depth: depth - 1,
                    ..entry
                };
                let after = self.rewrite_block(reader, child, position, change)?;
                pointer.copy_from_slice(&after.0);
                empty &= after == EMPTY_SCORE;
                unchanged &= after == before;
            }
            if empty {
                return Ok(EMPTY_SCORE);
            }
            if unchanged {
                return Ok(previous);
            }
        }
        self.allocate(depth, entry.tag, &block)
    }

    fn create(&mut self, parent: &FossilNode, name: &[u8], mode: u32) -> io::Result<Child> {
        let qid = self
            .next_qid
            .checked_sub(parent.qid_offset)
            .ok_or_else(bad_image)?;
        self.next_qid = self.next_qid.checked_add(1).ok_or_else(bad_image)?;
        let uid = self.modifier.unwrap_or(b"adm");
        let gid = self.modifier.map_or(b"adm".as_slice(), |_| parent.gid.as_slice());
        Ok(Child::new(name, qid, mode, uid, gid))
    }

    fn change(
        &mut self,
        reader: &mut FossilReader<'_>,
        path: &[&[u8]],
        edit: impl FnOnce(&mut Self, &FossilNode, Option<Child>) -> io::Result<Option<Child>>,
    ) -> io::Result<()> {
        let Some((name, ancestors)) = path.split_last() else {
            return Err(invalid("missing Fossil path"));
        };
        let mut parent = reader.root.clone();
        let mut stack = Vec::new();
        for name in ancestors {
            let children = children(reader, &parent)?;
            let next = fs_result(reader.find(&parent, name))?;
            if next.mode & MODE_SNAPSHOT != 0 {
                return Err(invalid("snapshots are read-only"));
            }
            stack.push((parent, children, *name));
            parent = next;
        }
        let mut entries = children(reader, &parent)?;
        let old = entries.remove(*name);
        if let Some(new) = edit(self, &parent, old)? {
            let name = fs_result(DirectoryRecord::parse(&new.record))?
                .name
                .to_vec();
            if entries.insert(name, new).is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
        }
        let mut sources = self.replace_dir(&parent, entries)?;
        while let Some((node, mut entries, name)) = stack.pop() {
            let child = entries.get_mut(name).ok_or_else(bad_image)?;
            child.data = sources.0;
            child.meta = Some(sources.1);
            touch_record(&mut child.record, self.modifier)?;
            sources = self.replace_dir(&node, entries)?;
        }
        let root_entries = reader.root_entries;
        let own = fs_result(reader.stream_entry(root_entries, 2))?;
        let block = fs_result(reader.stream_block(own, 0))?;
        let records = fs_result(meta_records(&block))?;
        let [record] = records.as_slice() else {
            return Err(bad_image());
        };
        let mut stat_bytes = record.to_vec();
        let stat = fs_result(DirectoryRecord::parse(&stat_bytes))?;
        if stat.data_index != 0
            || stat.meta_index != 1
            || root_entries.size != (3 * ENTRY_SIZE) as u64
        {
            return Err(invalid("unsupported Fossil root layout"));
        }
        if let Some((_, index)) = stat.qid_max {
            stat_bytes[index..index + 8].copy_from_slice(&self.next_qid.to_be_bytes());
        }
        touch_record(&mut stat_bytes, self.modifier)?;
        let stat = self.metadata(own.generation, &[stat_bytes])?;
        let tree = self.entries(root_entries.generation, &[sources.0, sources.1, stat])?;
        self.image
            .file
            .write_all_at(&tree.0, self.block_offset(self.root_address))?;
        self.write_super()
    }

    fn replace_dir(
        &mut self,
        node: &FossilNode,
        children: BTreeMap<Vec<u8>, Child>,
    ) -> io::Result<(Source, Source)> {
        let meta = node.metadata.ok_or(io::ErrorKind::NotADirectory)?;
        self.write_dir(node.data.generation, meta.generation, children)
    }

    fn snapshot(&mut self, name: &[u8]) -> io::Result<()> {
        validate_name(name)?;
        let mut reader = reader(self.image)?;
        let active = fs_result(reader.resolve(b"/active"))?;
        if active.data.score == EMPTY_SCORE
            || active
                .metadata
                .is_some_and(|meta| meta.score == EMPTY_SCORE)
        {
            self.change(&mut reader, &[b"active"], |editor, _, existing| {
                let mut child = existing.ok_or_else(bad_image)?;
                if active.data.score == EMPTY_SCORE {
                    child.data = editor.entries(child.data.generation(), &[])?;
                }
                if let Some(meta) = child.meta.as_mut() {
                    if Score(meta.0[20..40].try_into().unwrap()) == EMPTY_SCORE {
                        *meta = editor.metadata(meta.generation(), &[])?;
                    }
                }
                Ok(Some(child))
            })?;
            reader = self::reader(self.image)?;
        }
        let root = reader.root.clone();
        let child = children(&mut reader, &root)?
            .remove(b"active".as_slice())
            .ok_or_else(bad_image)?;
        let old_epoch = self.high;
        let old_root = self.root_address;
        let original = self.read_data(old_root)?;
        self.high = old_epoch
            .checked_add(1)
            .filter(|epoch| *epoch < OPEN_EPOCH)
            .ok_or_else(bad_image)?;
        let mut block = original;
        let hint = &mut block[ENTRY_SIZE..2 * ENTRY_SIZE];
        hint.fill(0);
        hint[8] = ACTIVE | DIRECTORY | LOCAL;
        put32(hint, 28, old_epoch);
        put32(hint, 32, ROOT_TAG);
        put32(hint, 36, old_root);
        self.root_address = score_address(self.allocate(DIR_BLOCK, ROOT_TAG, &block)?)?;
        self.write_super()?;
        let mut reader = self::reader(self.image)?;
        self.change(
            &mut reader,
            &[b"snapshot", name],
            |editor, parent, existing| {
                if existing.is_some() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                let mut snapshot = editor.create(parent, name, DIR_MODE | MODE_SNAPSHOT | 0o555)?;
                snapshot.data = child.data.snapshot(old_epoch)?;
                snapshot.meta = Some(child.meta.ok_or_else(bad_image)?.snapshot(old_epoch)?);
                Ok(Some(snapshot))
            },
        )
    }

    fn read_data(&self, address: u32) -> io::Result<Vec<u8>> {
        fs_result(read_block(
            self.image,
            self.block_offset(address),
            self.size,
        ))
    }

    fn reclaim(&mut self) -> io::Result<()> {
        let mut roots = BTreeMap::new();
        for (address, &label) in self.labels.iter().enumerate() {
            if label.tag == ROOT_TAG
                && label.kind == DIR_BLOCK
                && (self.low..=self.high).contains(&label.start)
                && label.contains(label.start)
                && roots.insert(label.start, address as u32).is_some()
            {
                return Err(invalid("duplicate Fossil epoch roots"));
            }
        }
        if roots.get(&self.high) != Some(&self.root_address) {
            return Err(invalid("missing active Fossil epoch root"));
        }
        let mut graph = Reachable::new(self.labels.len(), self.high)?;
        let mut epoch = self.high;
        while epoch >= graph.low {
            let address = *roots
                .get(&epoch)
                .ok_or_else(|| invalid("missing Fossil epoch root"))?;
            graph.latest[address as usize] = epoch;
            graph.epoch.clear();
            let root = self.read_data(address)?;
            self.trace_entry(&mut graph, &root[..ENTRY_SIZE], epoch, 0)?;
            if let Some(snapshots) = graph.snapshots.remove(&epoch) {
                for entry in snapshots {
                    let address = score_address(entry.score)?;
                    let label = self.labels.get(address as usize).ok_or_else(bad_image)?;
                    let kind = entry.depth | if entry.directory { DIR_BLOCK } else { 0 };
                    if !graph.epoch.contains(&address)
                        || label.tag != entry.tag
                        || label.kind != kind
                    {
                        return Err(invalid(
                            "snapshot source is not reachable in its Fossil epoch",
                        ));
                    }
                }
            }
            epoch -= 1;
        }
        self.low = graph.low;
        self.free.clear();
        for (address, latest) in graph.latest.into_iter().enumerate().rev() {
            let address = address as u32;
            let mut label = self.labels[address as usize];
            if latest == 0 {
                if label.state == u8::MAX {
                    continue;
                }
                if label.state != 0 || label.tag != 0 {
                    self.write_label(address, Label::FREE)?;
                }
                self.free.push(address);
            } else if latest < self.high && (label.close != latest + 1 || label.state & CLOSED == 0)
            {
                label.close = latest + 1;
                label.state |= CLOSED;
                self.write_label(address, label)?;
            }
        }
        self.write_super()
    }

    fn trace_entry(
        &self,
        graph: &mut Reachable,
        bytes: &[u8],
        epoch: u32,
        directory_depth: usize,
    ) -> io::Result<()> {
        if bytes[8] & ACTIVE == 0 {
            return Ok(());
        }
        if directory_depth > MAX_DIRECTORY_DEPTH + 2 {
            return Err(invalid("Fossil directory nesting exceeds editing limit"));
        }
        let entry = fs_result(Entry::parse(bytes, self.size, epoch))?;
        if bytes[8] & LOCAL != 0 && be32(bytes, 28) != 0 {
            if entry.epoch >= epoch {
                return Err(bad_image());
            }
            if epoch == self.high && entry.epoch >= self.low {
                graph.low = graph.low.min(entry.epoch);
                graph.snapshots.entry(entry.epoch).or_default().push(entry);
            }
            return Ok(());
        }
        self.trace_block(
            graph,
            entry,
            entry.score,
            entry.depth,
            epoch,
            directory_depth,
        )
    }

    fn trace_block(
        &self,
        graph: &mut Reachable,
        entry: Entry,
        score: Score,
        depth: u8,
        epoch: u32,
        directory_depth: usize,
    ) -> io::Result<()> {
        if score == EMPTY_SCORE {
            return Ok(());
        }
        let address = score_address(score)?;
        let label = *self.labels.get(address as usize).ok_or_else(bad_image)?;
        let kind = depth | if entry.directory { DIR_BLOCK } else { 0 };
        if !label.contains(epoch)
            || label.kind != kind
            || label.tag != entry.tag
            || label.tag == ROOT_TAG
        {
            return Err(bad_image());
        }
        if !graph.epoch.insert(address) {
            return Err(invalid("Fossil block has multiple parents in one epoch"));
        }
        graph.latest[address as usize] = graph.latest[address as usize].max(epoch);
        if depth != 0 {
            let block = self.read_data(address)?;
            for pointer in block[..entry.pointer_size].chunks_exact(SCORE_SIZE) {
                self.trace_block(
                    graph,
                    entry,
                    Score(pointer.try_into().unwrap()),
                    depth - 1,
                    epoch,
                    directory_depth,
                )?;
            }
        } else if entry.directory {
            let block = self.read_data(address)?;
            for child in block[..entry.data_size].chunks_exact(ENTRY_SIZE) {
                self.trace_entry(graph, child, epoch, directory_depth + 1)?;
            }
        }
        Ok(())
    }
}

struct StreamMutation<'a> {
    length: u64,
    offset: u64,
    end: u64,
    data: &'a [u8],
}

fn stream_span(entry: Entry, depth: u8) -> u64 {
    let fanout = (entry.pointer_size / SCORE_SIZE) as u64;
    (entry.data_size as u64).saturating_mul(fanout.saturating_pow(u32::from(depth)))
}

struct Reachable {
    low: u32,
    latest: Vec<u32>,
    epoch: BTreeSet<u32>,
    snapshots: BTreeMap<u32, Vec<Entry>>,
}

impl Reachable {
    fn new(count: usize, high: u32) -> io::Result<Self> {
        let mut latest = Vec::new();
        latest.try_reserve_exact(count).map_err(io::Error::other)?;
        latest.resize(count, 0);
        Ok(Self {
            low: high,
            latest,
            epoch: BTreeSet::new(),
            snapshots: BTreeMap::new(),
        })
    }
}

#[derive(Clone, Copy)]
struct Source([u8; ENTRY_SIZE]);

impl Source {
    fn local_stream(entry: Entry) -> Self {
        let mut bytes = [0; ENTRY_SIZE];
        put32(&mut bytes, 0, entry.generation);
        put16(&mut bytes, 4, entry.pointer_size as u16);
        put16(&mut bytes, 6, entry.data_size as u16);
        bytes[8] =
            ACTIVE | LOCAL | if entry.directory { DIRECTORY } else { 0 } | (entry.depth << 2);
        bytes[14..20].copy_from_slice(&entry.size.to_be_bytes()[2..]);
        put32(&mut bytes, 32, entry.tag);
        bytes[36..40].copy_from_slice(&entry.score.0[16..]);
        Self(bytes)
    }

    fn generation(&self) -> u32 {
        be32(&self.0, 0)
    }

    fn snapshot(mut self, epoch: u32) -> io::Result<Self> {
        if self.0[8] & LOCAL == 0 || be32(&self.0, 28) != 0 {
            return Err(invalid("snapshot requires a local active Fossil tree"));
        }
        put32(&mut self.0, 28, epoch);
        Ok(self)
    }
}

struct Child {
    record: Vec<u8>,
    data: Source,
    meta: Option<Source>,
}

impl Child {
    fn new(name: &[u8], qid: u64, mode: u32, uid: &[u8], gid: &[u8]) -> Self {
        let mut record = Vec::new();
        record.extend_from_slice(&DIR_MAGIC.to_be_bytes());
        record.extend_from_slice(&9u16.to_be_bytes());
        record.extend_from_slice(&(name.len() as u16).to_be_bytes());
        record.extend_from_slice(name);
        record.extend_from_slice(&[0; 16]);
        record.extend_from_slice(&qid.to_be_bytes());
        for identity in [uid, gid, uid] {
            record.extend_from_slice(&(identity.len() as u16).to_be_bytes());
            record.extend_from_slice(identity);
        }
        let now = now();
        for field in [now, 0, now, now, mode] {
            record.extend_from_slice(&field.to_be_bytes());
        }
        Self {
            record,
            data: Source([0; ENTRY_SIZE]),
            meta: None,
        }
    }

    fn set_indices(&mut self, index: u32) -> io::Result<()> {
        let record = fs_result(DirectoryRecord::parse(&self.record))?;
        if be16(&self.record, 4) != 9 {
            return Err(invalid(
                "editing requires Fossil directory records version 9",
            ));
        }
        let start = 8 + record.name.len();
        put32(&mut self.record, start, index);
        put32(&mut self.record, start + 4, self.data.generation());
        put32(
            &mut self.record,
            start + 8,
            if self.meta.is_some() {
                index + 1
            } else {
                u32::MAX
            },
        );
        put32(
            &mut self.record,
            start + 12,
            self.meta.map_or(0, |meta| meta.generation()),
        );
        Ok(())
    }

    fn set_stat(
        &mut self,
        name: Option<&[u8]>,
        mode: Option<u32>,
        mtime: Option<u32>,
        group: Option<&[u8]>,
        modifier: Option<&[u8]>,
    ) -> io::Result<()> {
        let parsed = fs_result(DirectoryRecord::parse(&self.record))?;
        if be16(&self.record, 4) != 9
            || parsed.mode & ((1 << 12) | (1 << 13) | (1 << 19) | MODE_SNAPSHOT) != 0
            || mode.is_some_and(|bits| bits & !0o777 != 0)
        {
            return Err(invalid("cannot modify this Fossil directory record"));
        }
        let old_name = parsed.name.len();
        let attrs = 38 + old_name + parsed.uid.len() + parsed.gid.len() + parsed.muid.len();
        let group_offset = 34 + old_name + parsed.uid.len();
        let modifier_offset = group_offset + 2 + parsed.gid.len();
        let version = parsed.version.wrapping_add(1);
        let mode = mode.map(|bits| (parsed.mode & !0o777) | bits);
        if let Some(name) = name {
            validate_name(name)?;
        }
        if group.is_some_and(|group| !super::server::valid_id(group)) {
            return Err(invalid("invalid Fossil group ID"));
        }
        if let Some(mtime) = mtime {
            put32(&mut self.record, attrs, mtime);
        }
        put32(&mut self.record, attrs + 4, version);
        put32(&mut self.record, attrs + 8, now());
        if let Some(mode) = mode {
            put32(&mut self.record, attrs + 16, mode);
        }
        if let Some(modifier) = modifier {
            replace_identity(&mut self.record, modifier_offset, modifier);
        }
        if let Some(group) = group {
            replace_identity(&mut self.record, group_offset, group);
        }
        if let Some(name) = name {
            self.record[6..8].copy_from_slice(&(name.len() as u16).to_be_bytes());
            self.record.splice(8..8 + old_name, name.iter().copied());
        }
        Ok(())
    }
}

fn replace_identity(record: &mut Vec<u8>, offset: usize, identity: &[u8]) {
    let length = be16(record, offset) as usize;
    record[offset..offset + 2].copy_from_slice(&(identity.len() as u16).to_be_bytes());
    record.splice(offset + 2..offset + 2 + length, identity.iter().copied());
}

fn touch_record(record: &mut Vec<u8>, modifier: Option<&[u8]>) -> io::Result<()> {
    let parsed = fs_result(DirectoryRecord::parse(record))?;
    if be16(record, 4) != 9 || parsed.mode & MODE_SNAPSHOT != 0 {
        return Err(invalid("cannot modify this Fossil directory record"));
    }
    let at = 38 + parsed.name.len() + parsed.uid.len() + parsed.gid.len() + parsed.muid.len();
    let modifier_offset = at - parsed.muid.len() - 2;
    let version = parsed.version.wrapping_add(1);
    put32(record, at, now());
    put32(record, at + 4, version);
    if let Some(modifier) = modifier {
        replace_identity(record, modifier_offset, modifier);
    }
    Ok(())
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(u32::MAX.into()) as u32
}

fn children(
    reader: &mut FossilReader<'_>,
    parent: &FossilNode,
) -> io::Result<BTreeMap<Vec<u8>, Child>> {
    let meta = parent.metadata.ok_or(io::ErrorKind::NotADirectory)?;
    let mut children = BTreeMap::new();
    for index in 0..meta.size.div_ceil(meta.data_size as u64) {
        let block = fs_result(reader.stream_block(meta, index))?;
        for raw in fs_result(meta_records(&block))? {
            let record = fs_result(DirectoryRecord::parse(raw))?;
            let name = record.name.to_vec();
            let data = source(reader, parent.data, record.data_index)?;
            let meta = if record.mode & DIR_MODE != 0 {
                Some(source(reader, parent.data, record.meta_index)?)
            } else {
                None
            };
            if record.data_generation != data.generation()
                || meta.is_some_and(|meta| record.meta_generation != meta.generation())
                || children
                    .insert(
                        name,
                        Child {
                            record: raw.to_vec(),
                            data,
                            meta,
                        },
                    )
                    .is_some()
            {
                return Err(bad_image());
            }
        }
    }
    Ok(children)
}

fn source(reader: &mut FossilReader<'_>, parent: Entry, index: u32) -> io::Result<Source> {
    fs_result(reader.stream_entry(parent, index))?;
    let per_block = (parent.data_size / ENTRY_SIZE) as u32;
    let block = fs_result(reader.stream_block(parent, u64::from(index / per_block)))?;
    let start = (index % per_block) as usize * ENTRY_SIZE;
    Ok(Source(block[start..start + ENTRY_SIZE].try_into().unwrap()))
}

fn active_path(path: &[u8]) -> io::Result<Vec<&[u8]>> {
    let path: Vec<_> = path
        .strip_prefix(b"/")
        .unwrap_or(path)
        .split(|byte| *byte == b'/')
        .collect();
    if path.len() < 2 || path.len() > MAX_DIRECTORY_DEPTH || path[0] != b"active" {
        return Err(invalid("write paths must be below /active"));
    }
    for component in &path {
        validate_name(component)?;
    }
    Ok(path)
}

fn validate_name(name: &[u8]) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 255
        || matches!(name, b"." | b"..")
        || name.contains(&b'/')
        || name.contains(&0)
    {
        return Err(invalid("invalid Fossil path component"));
    }
    Ok(())
}

fn local_score(address: u32) -> Score {
    let mut score = Score::new();
    score.0[16..].copy_from_slice(&address.to_be_bytes());
    score
}

fn score_address(score: Score) -> io::Result<u32> {
    if score.0[..16] != [0; 16] {
        return Err(invalid(
            "editing Venti-backed Fossil images is not supported",
        ));
    }
    Ok(be32(&score.0, 16))
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn fs_result<T>(result: super::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(error.strerror()))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn bad_image() -> io::Error {
    invalid("inconsistent Fossil image")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_fossil::format_image;
    use alloc::string::String;

    fn fixture() -> io::Result<(Stage, PathBuf, PathBuf)> {
        let stage = Stage::new(&std::env::temp_dir())?;
        let image = stage.0.join("image");
        let input = stage.0.join("input");
        format_image(&image, 2 << 20)?;
        Ok((stage, image, input))
    }

    fn image_file(path: &Path) -> io::Result<Image> {
        let file = File::open(path)?;
        let length = file.metadata()?.len();
        Ok(Image { file, length })
    }

    fn read(path: &Path, source: &[u8]) -> io::Result<Vec<u8>> {
        let image = image_file(path)?;
        let mut reader = reader(&image)?;
        let node = fs_result(reader.resolve(source))?;
        let mut data = vec![0; node.size() as usize];
        assert_eq!(fs_result(reader.read(&node, 0, &mut data))?, data.len());
        Ok(data)
    }

    #[test]
    fn online_reads_and_writes_follow_the_locked_directory() -> io::Result<()> {
        let (mut original, path, _) = fixture()?;
        let (mut replacement, _, _) = fixture()?;
        let locked = LockedImage::open(&path)?;
        let moved = replacement.0.with_extension("renamed");
        fs::rename(&original.0, &moved)?;
        let previous = core::mem::replace(&mut original.0, moved);
        fs::rename(&replacement.0, &previous)?;
        replacement.0 = previous;

        locked.edit(&[FossilEdit::Snapshot(b"online")])?;
        assert!(read(&path, b"/snapshot/online").is_err());
        let published = locked.read_image()?;
        assert!(fs_result(reader(&published)?.resolve(b"/snapshot/online"))?.is_dir());

        let original_image = original.0.join("image");
        fs::remove_file(&original_image)?;
        std::os::unix::fs::symlink(&path, &original_image)?;
        assert!(locked.read_image().is_err());
        assert!(locked.edit(&[FossilEdit::Reclaim]).is_err());
        Ok(())
    }

    fn space(path: &Path) -> io::Result<(u32, u32, usize)> {
        let image = image_file(path)?;
        let editor = Editor::open(&image)?;
        let free = editor
            .labels
            .iter()
            .filter(|label| label.state == 0)
            .count();
        Ok((editor.low, editor.high, free))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sparse_stage_copies_extents_and_preserves_the_trailing_hole() -> io::Result<()> {
        let stage = Stage::new(&std::env::temp_dir())?;
        let destination_stage = Stage::new(&std::env::temp_dir())?;
        let mut source = File::create_new(stage.0.join("image"))?;
        let destination = File::create_new(destination_stage.0.join("image"))?;
        let length = 32 << 20;
        let second = 16 << 20;
        source.set_len(length)?;
        source.write_all_at(b"first extent", 64)?;
        source.write_all_at(b"second extent", second)?;
        source.sync_all()?;
        match copy_sparse(&mut source, &destination) {
            Ok(()) => {}
            Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        assert_eq!(destination.metadata()?.len(), length);
        let mut data = [0; 13];
        destination.read_exact_at(&mut data, 64)?;
        assert_eq!(&data, b"first extent\0");
        destination.read_exact_at(&mut data, second)?;
        assert_eq!(&data, b"second extent");
        destination.read_exact_at(&mut data, 8 << 20)?;
        assert_eq!(data, [0; 13]);
        destination.read_exact_at(&mut data, length - 13)?;
        assert_eq!(data, [0; 13]);
        let source_blocks = source.metadata()?.blocks();
        assert!(destination.metadata()?.blocks() <= source_blocks + 16);
        Ok(())
    }

    #[test]
    fn partial_overwrite_reuses_blocks_on_a_nearly_full_image() -> io::Result<()> {
        let (stage, image, input) = fixture()?;
        let mut expected = vec![0x37; 1536 * 1024];
        fs::write(&input, &expected)?;
        let path = b"/active/large";
        edit_image(
            &image,
            &[
                FossilEdit::Put {
                    path,
                    source: &input,
                },
                FossilEdit::Snapshot(b"before"),
            ],
        )?;
        let original = read(&image, b"/snapshot/before/large")?;
        let (_, _, free_before) = space(&image)?;
        assert!(free_before < expected.len() / 8192);
        let offset = 8190;
        let data = b"four";
        edit_image(&image, &[FossilEdit::Write { path, offset, data }])?;
        expected[offset as usize..offset as usize + data.len()].copy_from_slice(data);
        assert_eq!(read(&image, path)?, expected);
        assert_eq!(read(&image, b"/snapshot/before/large")?, original);
        let (_, _, free_after) = space(&image)?;
        assert!(free_before.saturating_sub(free_after) < 20);
        edit_image(&image, &[FossilEdit::DropSnapshot(b"before")])?;
        assert!(space(&image)?.2 > free_after);
        fs::remove_file(input)?;
        drop(stage);
        Ok(())
    }

    #[test]
    fn sparse_resize_keeps_a_truncated_tail_zero_across_pointer_levels() -> io::Result<()> {
        let (_stage, image, _) = fixture()?;
        let path = b"/active/sparse";
        let boundary = (8192 / SCORE_SIZE * 8192) as u64;
        let offset = boundary - 2;
        let length = 64 << 20;
        edit_image(
            &image,
            &[
                FossilEdit::Create {
                    path,
                    mode: 0o644,
                    directory: false,
                },
                FossilEdit::Write {
                    path,
                    offset,
                    data: b"abcd",
                },
                FossilEdit::Resize { path, length },
                FossilEdit::Snapshot(b"wide"),
                FossilEdit::Resize {
                    path,
                    length: offset + 1,
                },
                FossilEdit::Resize { path, length },
            ],
        )?;
        let image_file = image_file(&image)?;
        let mut reader = reader(&image_file)?;
        let active = fs_result(reader.resolve(path))?;
        let snapshot = fs_result(reader.resolve(b"/snapshot/wide/sparse"))?;
        assert_eq!((active.size(), snapshot.size()), (length, length));
        let mut data = [0xff; 8];
        assert_eq!(
            fs_result(reader.read(&active, offset - 2, &mut data))?,
            data.len()
        );
        assert_eq!(&data, b"\0\0a\0\0\0\0\0");
        assert_eq!(
            fs_result(reader.read(&snapshot, offset - 2, &mut data))?,
            data.len()
        );
        assert_eq!(&data, b"\0\0abcd\0\0");
        assert_eq!(
            fs_result(reader.read(&active, length - 8, &mut data))?,
            data.len()
        );
        assert_eq!(data, [0; 8]);
        Ok(())
    }

    #[test]
    fn snapshots_survive_reopen_and_release_blocks() -> io::Result<()> {
        let (stage, image, input) = fixture()?;
        let put = FossilEdit::Put {
            path: b"/active/files/data",
            source: &input,
        };
        let original: Vec<_> = (0..260_000usize).map(|index| (index % 251) as u8).collect();
        fs::write(&input, &original)?;
        edit_image(
            &image,
            &[
                FossilEdit::Mkdir(b"/active/files"),
                put,
                FossilEdit::Snapshot(b"first"),
            ],
        )?;
        fs::write(&input, b"replacement")?;
        edit_image(
            &image,
            &[
                FossilEdit::Put {
                    path: b"/active/files/data",
                    source: &input,
                },
                FossilEdit::Snapshot(b"second"),
            ],
        )?;
        assert_eq!(read(&image, b"/snapshot/first/files/data")?, original);
        assert_eq!(
            read(&image, b"/snapshot/second/files/data")?,
            b"replacement"
        );
        assert_eq!(read(&image, b"/active/files/data")?, b"replacement");
        let (low, high, free) = space(&image)?;
        assert_eq!((low, high), (1, 3));
        edit_image(&image, &[FossilEdit::DropSnapshot(b"first")])?;
        let (low, high, after) = space(&image)?;
        assert_eq!((low, high), (2, 3));
        assert!(after >= free + original.len() / 8192);
        assert_eq!(
            read(&image, b"/snapshot/second/files/data")?,
            b"replacement"
        );
        for _ in 0..10 {
            fs::write(&input, &original)?;
            edit_image(
                &image,
                &[FossilEdit::Put {
                    path: b"/active/files/data",
                    source: &input,
                }],
            )?;
            assert_eq!(read(&image, b"/active/files/data")?, original);
        }
        edit_image(
            &image,
            &[
                FossilEdit::DropSnapshot(b"second"),
                FossilEdit::Remove(b"/active/files/data"),
                FossilEdit::Remove(b"/active/files"),
            ],
        )?;
        let (low, high, _) = space(&image)?;
        assert_eq!(low, high);
        fs::remove_file(input)?;
        drop(stage);
        Ok(())
    }

    #[test]
    fn directory_versions_follow_edits() -> io::Result<()> {
        let (_stage, path, _) = fixture()?;
        let before = image_file(&path)?;
        let mut before = reader(&before)?;
        let root = fs_result(before.resolve(b"/"))?;
        let active = fs_result(before.resolve(b"/active"))?;
        edit_image(&path, &[FossilEdit::Mkdir(b"/active/docs")])?;
        let after = image_file(&path)?;
        let mut after = reader(&after)?;
        let new_root = fs_result(after.resolve(b"/"))?;
        let new_active = fs_result(after.resolve(b"/active"))?;
        assert_eq!(new_root.qid, root.qid);
        assert_eq!(new_active.qid, active.qid);
        assert_eq!(new_root.version, root.version.wrapping_add(1));
        assert_eq!(new_active.version, active.version.wrapping_add(1));
        Ok(())
    }

    #[test]
    fn failed_batch_and_failed_publish_leave_original_image() -> io::Result<()> {
        let (_stage, image, _) = fixture()?;
        let before = fs::read(&image)?;
        let batch = [
            FossilEdit::Mkdir(b"/active/test"),
            FossilEdit::Snapshot(b"test"),
        ];
        let result = edit_before_publish(&image, &batch, || Err(io::ErrorKind::Interrupted.into()));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(fs::read(&image)?, before);
        let bad = [
            FossilEdit::Mkdir(b"/active/test"),
            FossilEdit::Remove(b"/active/missing"),
        ];
        assert_eq!(
            edit_image(&image, &bad).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(fs::read(&image)?, before);
        edit_image(&image, &batch)?;
        assert!(fs::read(&image)? != before);
        Ok(())
    }

    #[test]
    fn full_image_preserves_published_transaction() -> io::Result<()> {
        let (_stage, image, input) = fixture()?;
        fs::write(&input, b"original")?;
        edit_image(
            &image,
            &[
                FossilEdit::Put {
                    path: b"/active/data",
                    source: &input,
                },
                FossilEdit::Snapshot(b"kept"),
            ],
        )?;
        let before = fs::read(&image)?;
        File::options().write(true).open(&input)?.set_len(3 << 20)?;
        let result = edit_image(
            &image,
            &[
                FossilEdit::Mkdir(b"/active/unpublished"),
                FossilEdit::Put {
                    path: b"/active/data",
                    source: &input,
                },
            ],
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(&image)?, before);
        assert_eq!(read(&image, b"/snapshot/kept/data")?, b"original");
        fs::write(&input, b"next")?;
        edit_image(
            &image,
            &[FossilEdit::Put {
                path: b"/active/data",
                source: &input,
            }],
        )?;
        assert_eq!(read(&image, b"/active/data")?, b"next");
        assert_eq!(read(&image, b"/snapshot/kept/data")?, b"original");
        fs::remove_file(input)?;
        Ok(())
    }

    #[test]
    fn concurrent_transactions_do_not_lose_updates() -> io::Result<()> {
        const WORKERS: usize = 8;
        const EDITS: usize = 8;
        let (_stage, image, input) = fixture()?;
        fs::write(&input, b"shared content")?;
        let barrier = std::sync::Barrier::new(WORKERS);
        std::thread::scope(|scope| -> io::Result<()> {
            let mut workers = Vec::new();
            for worker in 0..WORKERS {
                let (image, input, barrier) = (&image, &input, &barrier);
                workers.push(scope.spawn(move || -> io::Result<()> {
                    barrier.wait();
                    for edit in 0..EDITS {
                        let path = alloc::format!("/active/file-{worker}-{edit}");
                        edit_image(
                            image,
                            &[FossilEdit::Put {
                                path: path.as_bytes(),
                                source: input,
                            }],
                        )?;
                    }
                    Ok(())
                }));
            }
            for worker in workers {
                worker.join().expect("Fossil editor panicked")?;
            }
            Ok(())
        })?;
        edit_image(&image, &[FossilEdit::Snapshot(b"all")])?;
        for worker in 0..WORKERS {
            for edit in 0..EDITS {
                let active = alloc::format!("/active/file-{worker}-{edit}");
                let snapshot = alloc::format!("/snapshot/all/file-{worker}-{edit}");
                assert_eq!(read(&image, active.as_bytes())?, b"shared content");
                assert_eq!(read(&image, snapshot.as_bytes())?, b"shared content");
            }
        }
        edit_image(
            &image,
            &[FossilEdit::DropSnapshot(b"all"), FossilEdit::Reclaim],
        )?;
        let (low, high, _) = space(&image)?;
        assert_eq!(low, high);
        fs::remove_file(input)?;
        Ok(())
    }

    #[test]
    fn crash_before_rename_keeps_published_image_readable() -> io::Result<()> {
        const CHILD_IMAGE: &str = "PLAN9_FOSSIL_TEST_CHILD_IMAGE";
        if let Some(path) = std::env::var_os(CHILD_IMAGE) {
            edit_before_publish(
                Path::new(&path),
                &[FossilEdit::Snapshot(b"incomplete")],
                || {
                    use std::io::Write;
                    let mut output = io::stdout().lock();
                    writeln!(output, "fossil editor ready to publish")?;
                    output.flush()?;
                    loop {
                        std::thread::park();
                    }
                },
            )?;
            return Err(io::Error::other("crash test child unexpectedly returned"));
        }
        use std::io::BufRead;
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        let (stage, image, _) = fixture()?;
        let before = fs::read(&image)?;
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "crash_before_rename_keeps_published_image_readable",
                "--nocapture",
            ])
            .env(CHILD_IMAGE, &image)
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while output.read_line(&mut line)? != 0 && !line.contains("fossil editor ready to publish")
        {
            line.clear();
        }
        assert!(line.contains("fossil editor ready to publish"));
        child.kill()?;
        assert_eq!(child.wait()?.signal(), Some(9));
        assert_eq!(fs::read(&image)?, before);
        assert!(read(&image, b"/snapshot/incomplete").is_err());
        let abandoned = stage.0.join(".rust-fossil-stage-v1");
        assert!(abandoned.join("unpublished-image").is_file());
        edit_image(&image, &[FossilEdit::Snapshot(b"complete")])?;
        assert!(read(&image, b"/snapshot/incomplete").is_err());
        assert!(!abandoned.exists());
        Ok(())
    }

    #[test]
    fn recovery_rejects_links_in_the_transaction_directory() -> io::Result<()> {
        let (stage, image, _) = fixture()?;
        let abandoned = stage.0.join(".rust-fossil-stage-v1");
        let before = fs::read(&image)?;
        std::os::unix::fs::symlink(&stage.0, &abandoned)?;
        assert!(edit_image(&image, &[FossilEdit::Reclaim]).is_err());
        assert!(abandoned.symlink_metadata()?.is_symlink());
        fs::remove_file(&abandoned)?;

        DirBuilder::new().mode(0o700).create(&abandoned)?;
        let linked = abandoned.join("unpublished-image");
        std::os::unix::fs::symlink(&image, &linked)?;
        assert!(edit_image(&image, &[FossilEdit::Reclaim]).is_err());
        assert!(linked.symlink_metadata()?.is_symlink());
        assert_eq!(fs::read(&image)?, before);
        fs::remove_file(linked)?;
        fs::remove_dir(abandoned)?;
        Ok(())
    }
}
