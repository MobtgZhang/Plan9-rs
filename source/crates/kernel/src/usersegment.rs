use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use plan9_common::sync::Spinlock;
use plan9_common::types::PhysAddr;

use crate::arch::userpage::{self, mapped_user_range, translate_user_paddr};
use crate::filemapping;
use crate::init_loader::{
    has_resident_page, map_attached_page, protect_user_page, replace_attached_page,
    resolve_copy_on_write, unmap_owned_user_range, UserTlbBatch, PTE_NX,
};
#[cfg(plan9_aout)]
use crate::init_loader::{map_user_page, retain_user_page};
#[cfg(plan9_aout)]
use crate::plan9native;
use crate::proc::{Proc, ProcSegment, SegType};
use crate::segment::PAGE_SIZE;
use crate::syscall::{Error, Result};

const READ_ONLY: u64 = 0o40;
const CLOSE_ON_EXEC: u64 = 0o100;
const NO_EXECUTE: u64 = 0o2000;
const MAX_SIZE: u64 = 8 << 30;

pub(crate) struct Page {
    pub(crate) address: PhysAddr,
}

impl Page {
    pub(crate) fn zeroed() -> Option<Arc<Self>> {
        let mut page = Arc::<Self>::try_new_uninit().ok()?;
        Arc::get_mut(&mut page)?.write(Self { address: crate::vm::alloc_frame_zeroed()? });
        Some(unsafe { page.assume_init() })
    }

    pub(crate) fn copy(source: PhysAddr) -> Option<Arc<Self>> {
        let target = Self::zeroed()?;
        let src = crate::vm::phys_to_virt(source);
        let dst = crate::vm::phys_to_virt(target.address).as_u64();
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr::<u8>(), dst as *mut u8, PAGE_SIZE as usize) };
        Some(target)
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        let _ = crate::vm::free_frame(self.address);
    }
}

type Pages = Vec<BackingPage>;

struct BackingPage {
    address: u64,
    storage: PageStorage,
    cow: bool,
}

enum PageStorage {
    Resident(Arc<Page>),
    Swapped(Arc<crate::swap::Slot>),
}

struct Backing {
    pages: Pages,
    program_break: Option<u64>,
    reclaim_next: usize,
}

#[derive(Clone)]
enum FileBacking {
    Private(filemapping::Mapping),
    Shared(filemapping::FileId, filemapping::Mapping),
}

pub(crate) struct Attachment {
    flags: u64,
    pub(crate) image: bool,
    backing: Arc<Spinlock<Backing>>,
    file: Option<FileBacking>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Attachment").field("flags", &self.flags).finish_non_exhaustive()
    }
}

impl Attachment {
    pub(crate) fn shared_file_id(&self) -> Option<filemapping::FileId> {
        match self.file {
            Some(FileBacking::Shared(id, _)) => Some(id),
            _ => None,
        }
    }

    pub(crate) fn identity(&self) -> usize {
        Arc::as_ptr(&self.backing) as usize
    }

    fn new(flags: u64, image: bool, pages: Pages, program_break: Option<u64>) -> Result<Self> {
        let backing = Arc::try_new(Spinlock::new(Backing { pages, program_break, reclaim_next: 0 }))
            .map_err(|_| Error::Enomem)?;
        Ok(Self { flags, image, backing, file: None })
    }

    fn is_heap(&self) -> bool {
        self.backing.lock().program_break.is_some()
    }

    #[cfg(plan9_aout)]
    pub(crate) fn from_image(root: PhysAddr, base: u64, top: u64) -> Result<Self> {
        let mut pages = Vec::new();
        for address in (base..top).step_by(PAGE_SIZE as usize) {
            if let Some(page) = retain_user_page(root, address)? {
                pages.try_reserve(1).map_err(|_| Error::Enomem)?;
                pages.push(BackingPage { address, storage: PageStorage::Resident(page), cow: false });
            }
        }
        Self::new(NO_EXECUTE | CLOSE_ON_EXEC, true, pages, None)
    }

    pub(crate) fn close_on_exec(&self) -> bool {
        self.flags & CLOSE_ON_EXEC != 0
    }

    pub(crate) fn share(&self) -> Self {
        Self { backing: Arc::clone(&self.backing), file: self.file.clone(), ..*self }
    }

    fn private_page(&self, root: PhysAddr, address: u64, page: &Arc<Page>) -> bool {
        let references = Arc::strong_count(page);
        if references <= 2 && references == 1 + usize::from(has_resident_page(root, address, page)) {
            return true;
        }
        // An RFMEM peer can hold a PTE reference through another root while
        // still sharing this backing. Each fork snapshot owns its own backing.
        if Arc::strong_count(&self.backing) == 1 {
            return false;
        }
        crate::init_loader::attachment_page_is_exclusive(address, page, |root| {
            crate::sched::scheduler().procs.iter().any(|peer| {
                peer.mmupdb == root && peer.find_segment(address).and_then(|segment| segment.attachment.as_ref())
                    .is_some_and(|other| Arc::ptr_eq(&self.backing, &other.backing))
            })
        })
    }

    pub(crate) fn fork(&self, proc: &Proc, segment: &ProcSegment) -> Option<Self> {
        let mut originals = self.backing.lock();
        let mut pages = Vec::new();
        pages.try_reserve_exact(originals.pages.len()).ok()?;
        let writable = self.flags & READ_ONLY == 0;
        let mut wired_stacks = Vec::new();
        if writable && crate::arch::context::WIRED_REGISTER_WINDOWS {
            for peer in crate::sched::scheduler().procs.iter() {
                let Some((start, end)) = crate::arch::context::writable_stack_range(peer) else { continue };
                if start < segment.top && segment.base < end &&
                    (peer.mmupdb == proc.mmupdb || peer.find_segment(segment.base)
                        .and_then(|other| other.attachment.as_ref())
                        .is_some_and(|other| Arc::ptr_eq(&self.backing, &other.backing)))
                {
                    wired_stacks.try_reserve(1).ok()?;
                    wired_stacks.push((start, end));
                }
            }
        }
        let is_wired = |address| wired_stacks.iter().any(|&(start, end)| {
            start < address + PAGE_SIZE && address < end
        });
        for original in &originals.pages {
            let (storage, cow) = match &original.storage {
                PageStorage::Resident(page) => {
                    let copy = is_wired(original.address);
                    let page = if copy { Page::copy(page.address)? } else { page.clone() };
                    (PageStorage::Resident(page), writable && !copy)
                }
                PageStorage::Swapped(slot) => (PageStorage::Swapped(slot.clone()), false),
            };
            pages.push(BackingPage { address: original.address, storage, cow });
        }
        let mut child = Self::new(self.flags, self.image, pages, originals.program_break).ok()?;
        child.file = self.file.clone();
        if writable {
            let root = proc.mmupdb;
            let mut tlb = UserTlbBatch::default();
            for original in &mut originals.pages {
                if !matches!(original.storage, PageStorage::Resident(_)) || is_wired(original.address) {
                    continue;
                }
                protect_user_page(root, original.address, &mut tlb);
                if Arc::strong_count(&self.backing) > 1 {
                    for peer in crate::sched::scheduler().procs.iter().filter(|peer| peer.mmupdb != root) {
                        if peer.find_segment(original.address).and_then(|segment| segment.attachment.as_ref())
                            .is_some_and(|other| Arc::ptr_eq(&self.backing, &other.backing))
                        {
                            protect_user_page(peer.mmupdb, original.address, &mut tlb);
                        }
                    }
                }
                original.cow = true;
            }
        }
        Some(child)
    }
}

pub(crate) fn elf_heap(image: &crate::userelf::Image) -> Result<ProcSegment> {
    let end = image.segments.iter().map(|segment| segment.memory.end).max().ok_or(Error::Ebadexec)?;
    let end = end.max(userpage::ELF_DATA_BASE);
    let base = end.checked_next_multiple_of(PAGE_SIZE).ok_or(Error::Ebadexec)?;
    let mut segment = ProcSegment::try_new(SegType::Bss, base, 0)?;
    segment.attachment = Some(Attachment::new(NO_EXECUTE | CLOSE_ON_EXEC, false, Vec::new(), Some(base))?);
    Ok(segment)
}

pub(crate) fn resize_elf_heap(proc: &mut Proc, new_break: u64) -> Result<usize> {
    let index = proc.seg.iter().position(|slot| slot.as_ref().is_some_and(|segment| {
        segment.attachment.as_ref().is_some_and(Attachment::is_heap)
    })).ok_or(Error::Einval)?;
    let segment = proc.seg[index].as_ref().unwrap();
    if new_break == 0 {
        return Ok(segment.attachment.as_ref().unwrap().backing.lock().program_break.unwrap() as usize);
    }
    let limit = crate::syscall::exec_stack_range(false).start - PAGE_SIZE;
    if !(segment.base..=limit).contains(&new_break) {
        return Err(Error::Einval);
    }
    resize_backing(proc, index, new_break)?;
    Ok(new_break as usize)
}

pub(crate) fn is_attached(proc: &Proc, address: u64) -> bool {
    proc.find_segment(address).is_some_and(|segment| segment.attachment.is_some())
}

pub(crate) fn overlaps_shared_file(proc: &Proc, start: u64, size: usize) -> bool {
    let end = start.saturating_add(size as u64);
    proc.seg.iter().flatten().any(|segment| {
        segment.base < end && start < segment.top
            && segment.attachment.as_ref().and_then(Attachment::shared_file_id).is_some()
    })
}

pub(crate) fn access_end(segment: &ProcSegment) -> u64 {
    segment.attachment.as_ref().and_then(|attachment| attachment.backing.lock().program_break)
        .unwrap_or(segment.top)
}

pub(crate) fn resize(proc: &mut Proc, address: u64, new_break: u64) -> Result<usize> {
    let index = proc.seg.iter().position(|slot| slot.as_ref().is_some_and(|segment| {
        address == segment.base || (segment.base..segment.top).contains(&address)
    })).ok_or(Error::Einval)?;
    let segment = proc.seg[index].as_ref().unwrap();
    if segment.attachment.as_ref().is_none_or(|attachment| attachment.image || attachment.is_heap()) {
        #[cfg(plan9_aout)]
        if proc.native_plan9 {
            return plan9native::resize_bss(proc, Some(address), new_break);
        }
        return Err(Error::Einval);
    }
    if new_break == 0 {
        return Ok(segment.base as usize);
    }

    let new_top = new_break.checked_next_multiple_of(PAGE_SIZE).ok_or(Error::Enomem)?;
    let stack_floor = crate::syscall::exec_stack_range(proc.native_plan9).start - PAGE_SIZE;
    let limit = userpage::segment_limit(proc.native_plan9, segment.base, stack_floor);
    if new_break < segment.base || new_top > limit || new_top - segment.base > MAX_SIZE {
        return Err(Error::Enomem);
    }
    resize_backing(proc, index, new_top)
}

pub(crate) fn resize_backing(proc: &mut Proc, index: usize, new_end: u64) -> Result<usize> {
    let segment = proc.seg[index].as_ref().ok_or(Error::Einval)?;
    let attachment = segment.attachment.as_ref().ok_or(Error::Einval)?;
    let program_break = attachment.backing.lock().program_break;
    let old_top = segment.top;
    let old_end = program_break.unwrap_or(old_top);
    if new_end == old_end {
        return Ok(0);
    }
    let new_top = new_end.checked_next_multiple_of(PAGE_SIZE).ok_or(Error::Enomem)?;
    let validate = |process: &Proc| {
        if new_top > old_top && (process.seg.iter().flatten().any(|other| other.base < new_top && old_top < other.top)
            || unsafe { mapped_user_range(process.mmupdb, old_top, new_top) }.is_some())
        {
            return Err(Error::Einval);
        }
        check_stack_range(process, new_end, old_end)
    };
    validate(proc)?;
    let mut peers = Vec::new();
    if Arc::strong_count(&attachment.backing) > 1 {
        for peer in crate::sched::scheduler().procs.iter().filter(|peer| peer.pid != proc.pid) {
            let Some(slot) = peer.seg.iter().position(|entry| entry.as_ref().is_some_and(|other| {
                other.attachment.as_ref().is_some_and(|other| Arc::ptr_eq(&attachment.backing, &other.backing))
            })) else { continue };
            // ELF heap aliases are resized together. Keep the existing
            // segbrk restriction on shrinking other cross-process segments.
            if new_top < old_top && peer.mmupdb != proc.mmupdb && program_break.is_none() {
                return Err(Error::Ebusy);
            }
            validate(peer)?;
            if new_top != old_top {
                peers.try_reserve(1).map_err(|_| Error::Enomem)?;
                peers.push((peer.pid, slot));
            }
        }
    }
    if new_top < old_top {
        free(proc, new_top, old_top - new_top)?;
    }
    if program_break.is_some() {
        attachment.backing.lock().program_break = Some(new_end);
    }
    let processes = &mut crate::sched::scheduler().procs;
    for (pid, slot) in peers {
        processes.get_mut_proc(pid).unwrap().seg[slot].as_mut().unwrap().top = new_top;
    }
    proc.seg[index].as_mut().unwrap().top = new_top;
    Ok(0)
}

#[cfg(plan9_aout)]
pub(crate) fn attach_native(proc: &mut Proc, flags: u64, name: &[u8], address: u64, len: u64) -> Result<usize> {
    let kind = match name {
        b"memory" => SegType::Bss,
        b"shared" => SegType::Shared,
        _ => return Err(Error::Einval),
    };
    attach(proc, kind, flags, address, len, None)
}

pub(crate) fn attach_elf(proc: &mut Proc, kind: u64, address: u64, len: u64, fd: u64) -> Result<usize> {
    let kind = match kind {
        2 => SegType::Data,
        3 => SegType::Bss,
        5 => SegType::Shared,
        _ => return Err(Error::Einval),
    };
    let mut flags = NO_EXECUTE | CLOSE_ON_EXEC;
    let file = if fd == u64::MAX || (usize::BITS == 32 && fd == u32::MAX as u64) {
        None
    } else {
        let fd = i32::try_from(fd).map_err(|_| Error::Ebadfd)?;
        let file = proc.fgrp.as_ref().ok_or(Error::Ebadfd)?.get_channel(fd)?.ok_or(Error::Ebadfd)?;
        let channel = file.io_device_chan().ok_or(Error::Einval)?;
        let devices = crate::dev::devs();
        if channel.qid.type_ != crate::dev::qidtype::FILE
            || !['/', 'f'].into_iter().any(|kind| devices.find_by_char(kind) == Some(channel.dev))
        {
            return Err(Error::Einval);
        }
        let mode = channel.mode & 3;
        if !matches!(mode, 0 | 2) {
            return Err(Error::Eperm);
        }
        let (id, mapping) = filemapping::open(channel)?;
        if kind == SegType::Shared {
            if mode == 0 {
                flags |= READ_ONLY;
            }
            Some(FileBacking::Shared(id, mapping))
        } else {
            Some(FileBacking::Private(mapping))
        }
    };
    attach(proc, kind, flags, address, len, file)
}

fn address_space_peers(proc: &Proc) -> impl Iterator<Item = &'static Proc> {
    let (root, pid) = (proc.mmupdb, proc.pid);
    crate::sched::scheduler().procs.iter().filter(move |peer| peer.mmupdb == root && peer.pid != pid)
}

fn attach(
    proc: &mut Proc, kind: SegType, flags: u64, address: u64, len: u64,
    file: Option<FileBacking>,
) -> Result<usize> {
    let slot = proc.seg.iter().position(Option::is_none).ok_or(Error::Enomem)?;
    if len == 0 {
        return Err(Error::Einval);
    }
    let base = address & !(PAGE_SIZE - 1);
    let size = len.checked_add(address - base).and_then(|len| len.checked_next_multiple_of(PAGE_SIZE))
        .filter(|&size| size != 0).ok_or(Error::Einval)?;
    if size > MAX_SIZE {
        return Err(Error::Enomem);
    }

    let root = proc.mmupdb;
    let stack_floor = crate::syscall::exec_stack_range(proc.native_plan9).start - PAGE_SIZE;
    let minimum = userpage::ELF_DATA_BASE;
    #[cfg(plan9_aout)]
    let minimum = if proc.native_plan9 { plan9native::TEXT_BASE } else { minimum };
    let conflict = |base, end| {
        proc.seg.iter().flatten().find(|segment| {
            segment.base < end && (base < segment.top || (base == segment.base
                && segment.attachment.as_ref().is_some_and(Attachment::is_heap)))
        })
            .map(|segment| segment.base)
            .or_else(|| unsafe { mapped_user_range(root, base, end) })
    };
    let base = if address == 0 {
        let mut end = stack_floor;
        loop {
            let base = end.checked_sub(size).ok_or(Error::Enomem)?;
            if base < minimum.max(userpage::AUTO_SEGMENT_BASE) {
                return Err(Error::Enomem);
            }
            match conflict(base, end) {
                Some(previous) => end = previous,
                None => break base,
            }
        }
    } else {
        let end = base.checked_add(size).ok_or(Error::Einval)?;
        if base < minimum || end > userpage::segment_limit(proc.native_plan9, base, stack_floor) {
            return Err(Error::Einval);
        }
        if conflict(base, end).is_some() {
            return Err(Error::Einval);
        }
        base
    };

    let mut segment = ProcSegment::try_new(kind, base, size as usize)?;
    let mut attachment = Attachment::new(
        flags & (READ_ONLY | CLOSE_ON_EXEC | NO_EXECUTE), false, Vec::new(), None,
    )?;
    attachment.file = file;
    segment.attachment = Some(attachment);
    let mut peers = Vec::new();
    for peer in address_space_peers(proc) {
        if peer.seg[slot].is_some() {
            return Err(Error::Ebusy);
        }
        peers.try_reserve(1).map_err(|_| Error::Enomem)?;
        peers.push((peer.pid, segment.fork_shared().ok_or(Error::Enomem)?));
    }
    for (pid, segment) in peers {
        crate::sched::scheduler().procs.get_mut_proc(pid).unwrap().seg[slot] = Some(segment);
    }
    proc.seg[slot] = Some(segment);
    Ok(base as usize)
}

pub(crate) fn fault(proc: &Proc, address: u64, write: bool, execute: bool) -> Result<()> {
    service_fault(proc, address, write, execute, Some(proc.mmupdb))
}

pub(crate) fn hardware_fault(proc: &Proc, address: u64, write: bool, execute: bool) -> Result<()> {
    service_fault(proc, address, write, execute, None)
}

fn service_fault(
    proc: &Proc, address: u64, write: bool, execute: bool, excluded_root: Option<PhysAddr>,
) -> Result<()> {
    // The first mapping in a region can require several intermediate tables.
    for _ in 0..5 {
        let result = fault_once(proc, address, write, execute);
        if !matches!(result, Err(Error::Enomem)) || !crate::swap::reclaim_one(excluded_root) {
            return result;
        }
    }
    fault_once(proc, address, write, execute)
}

fn fault_once(proc: &Proc, address: u64, write: bool, execute: bool) -> Result<()> {
    let segment = proc.find_segment(address).ok_or(Error::Efault)?;
    if address >= access_end(segment) {
        return Err(Error::Efault);
    }
    let address = address & !(PAGE_SIZE - 1);
    let Some(attachment) = &segment.attachment else {
        if crate::init_loader::restore_swapped_page(proc.mmupdb, address, write, execute)? {
            return Ok(());
        }
        if write && resolve_copy_on_write(proc.mmupdb, address)? {
            return Ok(());
        }
        if !write && crate::init_loader::retry_resident_read(proc.mmupdb, address, execute) {
            return Ok(());
        }
        #[cfg(not(plan9_aout))]
        return Err(Error::Efault);
        #[cfg(plan9_aout)]
        {
        let executable = segment.segtype == SegType::Text;
        if !proc.native_plan9 || (execute && !executable) || (write && executable)
            || !matches!(segment.segtype, SegType::Text | SegType::Data | SegType::Bss | SegType::Stack)
            || unsafe { mapped_user_range(proc.mmupdb, address, address + PAGE_SIZE) }.is_some()
        {
            return Err(Error::Efault);
        }
        let source = image_bytes(proc, segment, address)?;
        let page = crate::vm::alloc_frame_zeroed().ok_or(Error::Enomem)?;
        let destination = crate::vm::phys_to_virt(page).as_u64();
        unsafe { core::ptr::copy_nonoverlapping(source.as_ptr(), destination as *mut u8, source.len()) };
        if executable {
            crate::arch::sync_user_text(destination, PAGE_SIZE as usize);
        }
        let flags = 1 | 4 | if executable { 0 } else { 2 | PTE_NX };
        if unsafe { map_user_page(proc.mmupdb, address, page.as_u64(), flags) }.is_none() {
            let _ = crate::vm::free_frame(page);
            return Err(Error::Enomem);
        }
        plan9_arch::hal::mmu::invlpg(plan9_common::types::VirtAddr::new(address));
        return Ok(());
        }
    };
    let writable = attachment.flags & READ_ONLY == 0;
    let executable = attachment.flags & NO_EXECUTE == 0;
    if (write && !writable) || (execute && !executable) {
        return Err(Error::Efault);
    }
    if let Some(FileBacking::Shared(_, file)) = &attachment.file {
        return file.lock().fault(proc.mmupdb, address, address - segment.base, write);
    }

    let mut backing = attachment.backing.lock();
    let pages = &mut backing.pages;
    let mut replace = None;
    let (page, new, writable) = match pages.binary_search_by_key(&address, |page| page.address) {
        Ok(index) => match &pages[index].storage {
            PageStorage::Resident(page) if write && pages[index].cow => {
                let page = if attachment.private_page(proc.mmupdb, address, page) {
                    Arc::clone(page)
                } else {
                    Page::copy(page.address).ok_or(Error::Enomem)?
                };
                replace = Some(index);
                (page, None, true)
            }
            PageStorage::Resident(page) => (page.clone(), None, writable && !pages[index].cow),
            PageStorage::Swapped(slot) => {
                let page = Page::zeroed().ok_or(Error::Enomem)?;
                slot.read(page.address)?;
                replace = Some(index);
                (page, None, writable)
            }
        },
        Err(index) => {
            pages.try_reserve(1).map_err(|_| Error::Enomem)?;
            let page = Page::zeroed().ok_or(Error::Enomem)?;
            if let Some(FileBacking::Private(file)) = &attachment.file {
                let destination = crate::vm::phys_to_virt(page.address);
                let mut bytes = unsafe { core::slice::from_raw_parts_mut(destination.as_mut_ptr(), PAGE_SIZE as usize) };
                let mut offset = address - segment.base;
                let mut file = file.lock();
                while !bytes.is_empty() {
                    let count = file.read_private(bytes, offset)?;
                    if count == 0 {
                        break;
                    }
                    bytes = bytes.get_mut(count..).ok_or(Error::Eio)?;
                    offset += count as u64;
                }
            }
            #[cfg(plan9_aout)]
            if attachment.image {
                let source = image_bytes(proc, segment, address)?;
                let destination = crate::vm::phys_to_virt(page.address).as_u64();
                unsafe { core::ptr::copy_nonoverlapping(source.as_ptr(), destination as *mut u8, source.len()) };
            }
            (page, Some(index), writable)
        }
    };
    let flags = 1 | 4 | if writable { 2 } else { 0 } | if executable { 0 } else { PTE_NX };
    if executable {
        crate::arch::sync_user_text(crate::vm::phys_to_virt(page.address).as_u64(), PAGE_SIZE as usize);
    }
    unsafe { map_attached_page(proc.mmupdb, address, page.clone(), flags) }.ok_or(Error::Enomem)?;
    if let Some(index) = new {
        pages.insert(index, BackingPage { address, storage: PageStorage::Resident(page), cow: false });
    } else if let Some(index) = replace {
        if Arc::strong_count(&attachment.backing) > 1 {
            for peer in crate::sched::scheduler().procs.iter().filter(|peer| peer.mmupdb != proc.mmupdb) {
                if peer.find_segment(address).and_then(|seg| seg.attachment.as_ref())
                    .is_some_and(|other| Arc::ptr_eq(&attachment.backing, &other.backing))
                {
                    unsafe { replace_attached_page(peer.mmupdb, address, &page, flags) };
                }
            }
        }
        pages[index] = BackingPage { address, storage: PageStorage::Resident(page), cow: false };
    }
    Ok(())
}

pub(crate) fn reclaim(proc: &Proc, excluded_root: Option<PhysAddr>) -> bool {
    for segment in proc.seg.iter().flatten() {
        let Some(attachment) = &segment.attachment else { continue };
        let Some(mut backing) = attachment.backing.try_lock() else { continue };
        let count = backing.pages.len();
        for _ in 0..count {
            let index = backing.reclaim_next % count;
            backing.reclaim_next = index + 1;
            let entry = &mut backing.pages[index];
            let PageStorage::Resident(page) = &entry.storage else { continue };
            let Some(slot) = reclaim_attachment_page(proc, attachment, entry.address, page, excluded_root)
                else { continue };
            entry.storage = PageStorage::Swapped(slot);
            entry.cow = false;
            return true;
        }
    }
    false
}

fn reclaim_attachment_page(
    proc: &Proc, attachment: &Attachment, address: u64, page: &Arc<Page>, excluded_root: Option<PhysAddr>,
) -> Option<Arc<crate::swap::Slot>> {
    if crate::arch::context::requires_writable_stack(proc, address, address + PAGE_SIZE) {
        return None;
    }
    let mut snapshots = Vec::new();
    let references = Arc::strong_count(page);
    if references > 2 || (references == 2 && !crate::init_loader::has_resident_page(proc.mmupdb, address, page)) {
        for peer in crate::sched::scheduler().procs.iter() {
            let Some(other) = peer.find_segment(address).and_then(|segment| segment.attachment.as_ref())
                else { continue };
            if Arc::ptr_eq(&attachment.backing, &other.backing)
                || snapshots.iter().any(|snapshot| Arc::ptr_eq(snapshot, &other.backing))
            {
                continue;
            }
            let Some(backing) = other.backing.try_lock() else { return None };
            let Ok(index) = backing.pages.binary_search_by_key(&address, |entry| entry.address)
                else { continue };
            if matches!(&backing.pages[index].storage, PageStorage::Resident(resident) if Arc::ptr_eq(resident, page)) {
                snapshots.try_reserve(1).ok()?;
                snapshots.push(other.backing.clone());
            }
        }
    }
    let slot = crate::init_loader::swap_attachment_page(proc.mmupdb, address, page,
        1 + snapshots.len(), excluded_root)?;
    for snapshot in snapshots {
        let mut backing = snapshot.lock();
        let index = backing.pages.binary_search_by_key(&address, |entry| entry.address).unwrap();
        backing.pages[index].storage = PageStorage::Swapped(slot.clone());
        backing.pages[index].cow = false;
    }
    Some(slot)
}

#[cfg(plan9_aout)]
fn image_bytes<'a>(proc: &'a Proc, segment: &ProcSegment, address: u64) -> Result<&'a [u8]> {
    let offset = address - segment.base;
    if offset >= segment.flen {
        return Ok(&[]);
    }
    let data = proc.native_image.as_ref().ok_or(Error::Efault)?;
    let start = (segment.fstart + offset) as usize;
    let end = start + (segment.flen - offset).min(PAGE_SIZE) as usize;
    data.get(start..end).ok_or(Error::Efault)
}

pub(crate) fn detach(proc: &mut Proc, address: u64) -> Result<usize> {
    let index = proc.seg.iter().position(|slot| slot.as_ref().is_some_and(|segment| {
        segment.segtype != SegType::Stack
            && segment.attachment.as_ref().is_none_or(|attachment| !attachment.is_heap())
            && (proc.native_plan9 || segment.attachment.is_some()) && segment.base <= address
            && (address < segment.top || (segment.base == segment.top && address == segment.base))
    })).ok_or(Error::Einval)?;
    let segment = proc.seg[index].as_ref().unwrap();
    check_stack_range(proc, segment.base, segment.top)?;
    let mut peers = Vec::new();
    for peer in address_space_peers(proc) {
        check_stack_range(peer, segment.base, segment.top)?;
        peers.try_reserve(1).map_err(|_| Error::Enomem)?;
        peers.push(peer.pid);
    }
    flush_file(segment, segment.base, segment.top)?;
    unsafe { unmap_owned_user_range(proc.mmupdb, segment.base, segment.top) };
    for pid in peers {
        crate::sched::scheduler().procs.get_mut_proc(pid).unwrap().seg[index] = None;
    }
    proc.seg[index] = None;
    Ok(0)
}

fn check_stack_range(proc: &Proc, start: u64, end: u64) -> Result<()> {
    if start < end && proc.thread_stack.is_some_and(|(base, top)| base < end && start < top) {
        return Err(Error::Ebusy);
    }
    Ok(())
}

pub(crate) fn free(proc: &Proc, address: u64, size: u64) -> Result<usize> {
    let segment = proc.find_segment(address).ok_or(Error::Einval)?;
    let end = address.checked_add(size).ok_or(Error::Einval)? & !(PAGE_SIZE - 1);
    let start = address.next_multiple_of(PAGE_SIZE);
    if start >= end {
        return Ok(0);
    }
    if end > segment.top {
        return Err(Error::Einval);
    }
    check_stack_range(proc, start, end)?;
    let Some(attachment) = &segment.attachment else {
        if !proc.native_plan9 || !matches!(segment.segtype, SegType::Text | SegType::Data | SegType::Bss | SegType::Stack) {
            return Err(Error::Einval);
        }
        unsafe { unmap_owned_user_range(proc.mmupdb, start, end) };
        return Ok(0);
    };
    let peers = || crate::sched::scheduler().procs.iter().filter(|peer| {
        peer.pid != proc.pid && peer.find_segment(start).and_then(|segment| segment.attachment.as_ref())
            .is_some_and(|other| Arc::ptr_eq(&attachment.backing, &other.backing))
    });
    let shared = Arc::strong_count(&attachment.backing) > 1;
    if shared {
        for peer in peers() {
            check_stack_range(peer, start, end)?;
        }
    }
    if let Some(FileBacking::Shared(_, file)) = &attachment.file {
        file.lock().discard(start - segment.base..end - segment.base)?;
        return Ok(0);
    }
    unsafe { unmap_owned_user_range(proc.mmupdb, start, end) };
    if shared {
        for peer in peers() {
            if peer.mmupdb != proc.mmupdb {
                unsafe { unmap_owned_user_range(peer.mmupdb, start, end) };
            }
        }
    }
    let mut backing = attachment.backing.lock();
    let first = backing.pages.partition_point(|entry| entry.address < start);
    let last = backing.pages.partition_point(|entry| entry.address < end);
    backing.pages.drain(first..last);
    Ok(0)
}

pub(crate) fn flush(proc: &Proc, address: u64, size: u64) -> Result<usize> {
    if size == 0 {
        return Ok(0);
    }
    let end = address.checked_add(size).and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
        .ok_or(Error::Einval)?;
    let mut page = address & !(PAGE_SIZE - 1);
    let mut has_resident_text = false;
    while page < end {
        let segment = proc.find_segment(page.max(address)).ok_or(Error::Einval)?;
        let next = segment.top.next_multiple_of(PAGE_SIZE).min(end);
        flush_file(segment, page, next)?;
        let executable = segment.attachment.as_ref().map_or(segment.segtype == SegType::Text,
            |attachment| attachment.flags & NO_EXECUTE == 0);
        if executable {
            for address in (page..next).step_by(PAGE_SIZE as usize) {
                let physical = unsafe { translate_user_paddr(proc.mmupdb.as_u64(), address) };
                if physical != 0 {
                    has_resident_text = true;
                    if crate::arch::NEEDS_TEXT_SYNC {
                        let text = crate::vm::phys_to_virt(PhysAddr::new(physical));
                        crate::arch::sync_user_text(text.as_u64(), PAGE_SIZE as usize);
                    }
                }
            }
        }
        page = next;
    }
    if has_resident_text {
        crate::arch::sync_remote_user_text();
    }
    Ok(0)
}

fn flush_file(segment: &ProcSegment, start: u64, end: u64) -> Result<()> {
    if let Some(FileBacking::Shared(_, file)) = segment.attachment.as_ref().and_then(|attachment| attachment.file.as_ref()) {
        file.lock().flush(start - segment.base..end - segment.base)?;
    }
    Ok(())
}
