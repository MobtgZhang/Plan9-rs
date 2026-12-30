//! Shared pages of locally backed ELF file segments.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;

use plan9_common::{sync::Spinlock, types::PhysAddr};

use crate::dev::{self, Chan};
use crate::init_loader::{self, UserTlbBatch, PTE_NX};
use crate::proc::Proc;
use crate::segment::PAGE_SIZE;
use crate::syscall::{Error, Result as SysResult};
use crate::usersegment::Page;

pub(crate) type FileId = (usize, u64);
pub(crate) type Mapping = Arc<Spinlock<SharedFile>>;

static FILES: Spinlock<Vec<Mapping>> = Spinlock::new(Vec::new());

enum Source {
    Root(&'static crate::rootfs::RootFsDev, u64),
    Disk(crate::devfs::MappedFile),
}

impl Source {
    fn read(&self, output: &mut [u8], offset: u64) -> Result<usize, dev::Error> {
        match self {
            Self::Root(root, id) => root.mapped_read(*id, output, offset),
            Self::Disk(file) => file.read(output, offset),
        }
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        if let Self::Root(root, id) = self {
            root.release_mapping(*id);
        }
    }
}

struct FilePage {
    offset: u64,
    page: Arc<Page>,
    length: usize,
    dirty: bool,
}

pub(crate) struct SharedFile {
    id: FileId,
    source: Source,
    pages: Vec<FilePage>,
}

pub(crate) fn open(mut channel: Chan) -> SysResult<(FileId, Mapping)> {
    let index = channel.dev;
    let mode = channel.mode & 3;
    // Authorize using the current caller here. Paging I/O may later run
    // while an unrelated process owns the CPU.
    let device = dev::devs_mut().get_mut(index).ok_or(Error::Enoent)?;
    device.open(&mut channel, mode)?;
    let device = dev::devs().get(index).ok_or(Error::Enoent)?.as_any();
    let (path, source) = if let Some(root) = device.downcast_ref::<crate::rootfs::RootFsDev>() {
        root.retain_mapping(channel.qid.path)?;
        (channel.qid.path, Source::Root(root, channel.qid.path))
    } else if let Some(disk) = device.downcast_ref::<crate::devfs::FsDev>() {
        let (path, file) = disk.mapped_file(&channel)?;
        (path, Source::Disk(file))
    } else {
        return Err(Error::Einval);
    };

    let id = (index, path);
    let mut files = FILES.lock();
    if let Some(file) = files.iter().find(|file| file.lock().id == id) {
        return Ok((id, file.clone()));
    }
    files.try_reserve(1).map_err(|_| Error::Enomem)?;
    let file = Arc::try_new(Spinlock::new(SharedFile { id, source, pages: Vec::new() }))
        .map_err(|_| Error::Enomem)?;
    files.push(file.clone());
    Ok((id, file))
}

/// Flush dirty bytes before reading a local file or changing its backing data.
pub(crate) fn sync_io(id: FileId, bytes: Range<u64>, discard: bool) -> Result<(), dev::Error> {
    if bytes.is_empty() {
        return Ok(());
    }
    let file = FILES.lock().iter().find(|file| file.lock().id == id).cloned();
    let Some(file) = file else { return Ok(()) };
    let start = bytes.start & !(PAGE_SIZE - 1);
    let mut file = file.lock();
    if discard {
        file.discard(start..bytes.end)
    } else {
        file.flush(start..bytes.end)
    }
}

pub(crate) fn sync_all(root_only: bool) -> Result<(), dev::Error> {
    for mapping in &*FILES.lock() {
        let mut file = mapping.lock();
        if !root_only || matches!(file.source, Source::Root(..)) {
            file.flush(0..u64::MAX)?;
        }
    }
    Ok(())
}

impl SharedFile {
    pub(crate) fn read_private(&mut self, output: &mut [u8], offset: u64) -> SysResult<usize> {
        self.flush(offset..offset + output.len() as u64)?;
        Ok(self.source.read(output, offset)?)
    }

    pub(crate) fn fault(&mut self, root: PhysAddr, address: u64, offset: u64, write: bool) -> SysResult<()> {
        let index = match self.pages.binary_search_by_key(&offset, |entry| entry.offset) {
            Ok(index) => index,
            Err(index) => {
                self.pages.try_reserve(1).map_err(|_| Error::Enomem)?;
                let page = Page::zeroed().ok_or(Error::Enomem)?;
                let virtual_page = crate::vm::phys_to_virt(page.address);
                let bytes = unsafe { core::slice::from_raw_parts_mut(virtual_page.as_mut_ptr(), PAGE_SIZE as usize) };
                let mut length = 0;
                while length < bytes.len() {
                    let pos = offset + length as u64;
                    let remaining = &mut bytes[length..];
                    let count = self.source.read(remaining, pos)?;
                    if count > remaining.len() {
                        return Err(Error::Eio);
                    }
                    if count == 0 {
                        break;
                    }
                    length += count;
                }
                self.pages.insert(index, FilePage { offset, page, length, dirty: false });
                index
            }
        };
        let entry = &mut self.pages[index];
        let flags = 1 | 4 | PTE_NX | if write { 2 } else { 0 };
        unsafe { init_loader::map_attached_page(root, address, entry.page.clone(), flags) }
            .ok_or(Error::Enomem)?;
        entry.dirty |= write;
        Ok(())
    }

    pub(crate) fn flush(&mut self, range: Range<u64>) -> Result<(), dev::Error> {
        let start = self.pages.partition_point(|page| page.offset < range.start);
        let end = self.pages.partition_point(|page| page.offset < range.end);
        for page in &mut self.pages[start..end] {
            writeback(self.id, &self.source, page)?;
        }
        Ok(())
    }

    pub(crate) fn discard(&mut self, range: Range<u64>) -> Result<(), dev::Error> {
        self.flush(range.clone())?;
        let start = self.pages.partition_point(|page| page.offset < range.start);
        let end = self.pages.partition_point(|page| page.offset < range.end);
        for page in self.pages.drain(start..end) {
            unmap_aliases(self.id, page.offset);
        }
        Ok(())
    }
}

fn aliases(id: FileId, offset: u64) -> impl Iterator<Item = (&'static Proc, u64)> {
    crate::sched::scheduler().procs.iter().flat_map(move |process| {
        process.seg.iter().flatten().filter_map(move |segment| {
            if segment.attachment.as_ref()?.shared_file_id() != Some(id) {
                return None;
            }
            let address = segment.base + offset;
            (address < segment.top).then_some((process, address))
        })
    })
}

fn unmap_aliases(id: FileId, offset: u64) {
    for (process, address) in aliases(id, offset) {
        unsafe { init_loader::unmap_owned_user_range(process.mmupdb, address, address + PAGE_SIZE) };
    }
}

fn writeback(id: FileId, source: &Source, entry: &mut FilePage) -> Result<(), dev::Error> {
    if !entry.dirty {
        return Ok(());
    }
    // Wait for the write-protection shootdown before the device reads the
    // page. A later store faults and marks the page dirty again.
    let mut tlb = UserTlbBatch::default();
    for (process, address) in aliases(id, entry.offset) {
        init_loader::protect_user_page(process.mmupdb, address, &mut tlb);
    }
    drop(tlb);
    let page = crate::vm::phys_to_virt(entry.page.address);
    let data = unsafe { core::slice::from_raw_parts(page.as_ptr(), entry.length) };
    match source {
        Source::Root(root, id) => root.mapped_write(*id, data, entry.offset)?,
        Source::Disk(file) => file.write(data, entry.offset)?,
    }
    entry.dirty = false;
    Ok(())
}

pub(crate) fn reclaim(excluded_root: Option<PhysAddr>) -> bool {
    for file in &*FILES.lock() {
        let Some(mut file) = file.try_lock() else { continue };
        let SharedFile { id, source, pages } = &mut *file;
        let candidate = pages.iter_mut().position(|page| {
            !aliases(*id, page.offset).any(|(process, address)| {
                let window_stack = crate::arch::context::requires_writable_stack(
                    process, address, address + PAGE_SIZE,
                );
                (process.noswap || window_stack || excluded_root == Some(process.mmupdb))
                    && init_loader::has_resident_page(process.mmupdb, address, &page.page)
            }) && writeback(*id, source, page).is_ok()
        });
        if let Some(index) = candidate {
            unmap_aliases(*id, pages[index].offset);
            pages.remove(index);
            return true;
        }
    }
    false
}

pub(crate) fn poll() {
    FILES.lock().retain(|file| {
        if Arc::strong_count(file) != 1 {
            return true;
        }
        let mut file = file.lock();
        if file.flush(0..u64::MAX).is_err() {
            return true;
        }
        match &mut file.source {
            Source::Root(..) => false,
            Source::Disk(file) => file.release().is_err(),
        }
    });
}
