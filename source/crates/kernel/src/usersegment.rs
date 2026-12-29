use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use plan9_common::sync::Spinlock;
use plan9_common::types::PhysAddr;

use crate::init_loader::{map_attached_page, mapped_user_range, unmap_owned_user_page, PTE_NX};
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
    fn zeroed() -> Option<Arc<Self>> {
        Arc::try_new(Self { address: crate::vm::alloc_frame_zeroed()? }).ok()
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        let _ = crate::vm::free_frame(self.address);
    }
}

type Pages = Vec<(u64, Arc<Page>)>;

pub(crate) struct Attachment {
    flags: u64,
    pub(crate) image: bool,
    pages: Arc<Spinlock<Pages>>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Attachment").field("flags", &self.flags).finish_non_exhaustive()
    }
}

impl Attachment {
    pub(crate) fn identity(&self) -> usize {
        Arc::as_ptr(&self.pages) as usize
    }

    #[cfg(plan9_aout)]
    pub(crate) fn from_image(root: PhysAddr, base: u64, top: u64) -> Result<Self> {
        let mut pages = Vec::new();
        for address in (base..top).step_by(PAGE_SIZE as usize) {
            if let Some(page) = retain_user_page(root, address)? {
                pages.try_reserve(1).map_err(|_| Error::Enomem)?;
                pages.push((address, page));
            }
        }
        let pages = Arc::try_new(Spinlock::new(pages)).map_err(|_| Error::Enomem)?;
        Ok(Self { flags: NO_EXECUTE | CLOSE_ON_EXEC, image: true, pages })
    }

    pub(crate) fn close_on_exec(&self) -> bool {
        self.flags & CLOSE_ON_EXEC != 0
    }

    pub(crate) fn fork(&self, share: bool) -> Option<Self> {
        if share {
            return Some(Self { pages: Arc::clone(&self.pages), ..*self });
        }
        let originals = self.pages.lock();
        let mut pages = Vec::new();
        pages.try_reserve_exact(originals.len()).ok()?;
        for (address, original) in originals.iter() {
            let page = Page::zeroed()?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::vm::phys_to_virt(original.address).as_ptr::<u8>(),
                    crate::vm::phys_to_virt(page.address).as_u64() as *mut u8,
                    PAGE_SIZE as usize,
                );
            }
            pages.push((*address, page));
        }
        Some(Self { pages: Arc::try_new(Spinlock::new(pages)).ok()?, ..*self })
    }
}

pub(crate) fn is_attached(proc: &Proc, address: u64) -> bool {
    proc.find_segment(address).is_some_and(|segment| segment.attachment.is_some())
}

pub(crate) fn resize(proc: &mut Proc, address: u64, new_break: u64) -> Result<usize> {
    let index = proc.seg.iter().position(|slot| slot.as_ref().is_some_and(|segment| {
        address == segment.base || (segment.base..segment.top).contains(&address)
    })).ok_or(Error::Einval)?;
    let segment = proc.seg[index].as_ref().unwrap();
    if segment.attachment.as_ref().is_none_or(|attachment| attachment.image) {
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
    let limit = crate::syscall::exec_stack_range(proc.native_plan9).start - PAGE_SIZE;
    #[cfg(any(target_arch = "x86", target_arch = "sparc64"))]
    let limit = if proc.native_plan9 && segment.base < crate::USER_BASE { plan9native::IMAGE_LIMIT } else { limit };
    if new_break < segment.base || new_top > limit || new_top - segment.base > MAX_SIZE {
        return Err(Error::Enomem);
    }
    resize_backing(proc, index, new_top)
}

pub(crate) fn resize_backing(proc: &mut Proc, index: usize, new_top: u64) -> Result<usize> {
    let segment = proc.seg[index].as_ref().ok_or(Error::Einval)?;
    let attachment = segment.attachment.as_ref().ok_or(Error::Einval)?;
    let old_top = segment.top;
    if new_top < old_top {
        if Arc::strong_count(&attachment.pages) > 1 {
            return Err(Error::Ebusy);
        }
        free(proc, new_top, old_top - new_top)?;
    } else if new_top > old_top {
        let overlaps = |process: &Proc| {
            process.seg.iter().flatten().any(|other| other.base < new_top && old_top < other.top)
                || unsafe { mapped_user_range(process.mmupdb, old_top, new_top) }.is_some()
        };
        if overlaps(proc) {
            return Err(Error::Einval);
        }
        if Arc::strong_count(&attachment.pages) > 1 {
            let procs = &mut crate::sched::scheduler().procs;
            let mut peers = alloc::vec::Vec::new();
            for peer in procs.iter().filter(|peer| peer.pid != proc.pid) {
                let Some(slot) = peer.seg.iter().position(|entry| entry.as_ref().is_some_and(|other| {
                    other.attachment.as_ref().is_some_and(|other| Arc::ptr_eq(&attachment.pages, &other.pages))
                })) else { continue };
                if overlaps(peer) {
                    return Err(Error::Einval);
                }
                peers.try_reserve(1).map_err(|_| Error::Enomem)?;
                peers.push((peer.pid, slot));
            }
            for (pid, slot) in peers {
                procs.get_mut_proc(pid).unwrap().seg[slot].as_mut().unwrap().top = new_top;
            }
        }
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
    attach(proc, kind, flags, address, len)
}

pub(crate) fn attach_elf(proc: &mut Proc, kind: u64, address: u64, len: u64, fd: u64) -> Result<usize> {
    if fd != u64::MAX && !(cfg!(target_arch = "x86") && fd == u32::MAX as u64) {
        return Err(Error::Einval);
    }
    let kind = match kind {
        2 => SegType::Data,
        3 => SegType::Bss,
        5 => SegType::Shared,
        _ => return Err(Error::Einval),
    };
    attach(proc, kind, NO_EXECUTE | CLOSE_ON_EXEC, address, len)
}

fn attach(proc: &mut Proc, kind: SegType, flags: u64, address: u64, len: u64) -> Result<usize> {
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
    #[cfg(target_arch = "powerpc")]
    let minimum = crate::userelf::PPC32_DATA_BASE;
    #[cfg(not(target_arch = "powerpc"))]
    let minimum = crate::USER_BASE;
    #[cfg(plan9_aout)]
    let minimum = if proc.native_plan9 { plan9native::TEXT_BASE } else { minimum };
    let conflict = |base, end| {
        proc.seg.iter().flatten().find(|segment| segment.base < end && base < segment.top)
            .map(|segment| segment.base)
            .or_else(|| unsafe { mapped_user_range(root, base, end) })
    };
    let base = if address == 0 {
        let mut end = stack_floor;
        loop {
            let base = end.checked_sub(size).ok_or(Error::Enomem)?;
            if base < minimum || (base < crate::USER_BASE && cfg!(target_arch = "x86")) {
                return Err(Error::Enomem);
            }
            match conflict(base, end) {
                Some(previous) => end = previous,
                None => break base,
            }
        }
    } else {
        let end = base.checked_add(size).ok_or(Error::Einval)?;
        if base < minimum || end > stack_floor {
            return Err(Error::Einval);
        }
        #[cfg(any(target_arch = "x86", target_arch = "sparc64"))]
        if !(end <= plan9native::IMAGE_LIMIT || base >= crate::USER_BASE) {
            return Err(Error::Einval);
        }
        if conflict(base, end).is_some() {
            return Err(Error::Einval);
        }
        base
    };

    let mut segment = ProcSegment::try_new(kind, base, size as usize)?;
    segment.attachment = Some(Attachment {
        flags: flags & (READ_ONLY | CLOSE_ON_EXEC | NO_EXECUTE),
        image: false,
        pages: Arc::try_new(Spinlock::new(Vec::new())).map_err(|_| Error::Enomem)?,
    });
    proc.seg[slot] = Some(segment);
    Ok(base as usize)
}

pub(crate) fn fault(proc: &Proc, address: u64, write: bool, execute: bool) -> Result<()> {
    let segment = proc.find_segment(address).ok_or(Error::Efault)?;
    let address = address & !(PAGE_SIZE - 1);
    let Some(attachment) = &segment.attachment else {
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
            sync_text(destination);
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

    let mut pages = attachment.pages.lock();
    let (page, new) = match pages.binary_search_by_key(&address, |(address, _)| *address) {
        Ok(index) => (pages[index].1.clone(), None),
        Err(index) => {
            pages.try_reserve(1).map_err(|_| Error::Enomem)?;
            let page = Page::zeroed().ok_or(Error::Enomem)?;
            #[cfg(plan9_aout)]
            if attachment.image {
                let source = image_bytes(proc, segment, address)?;
                let destination = crate::vm::phys_to_virt(page.address).as_u64();
                unsafe { core::ptr::copy_nonoverlapping(source.as_ptr(), destination as *mut u8, source.len()) };
            }
            (page, Some(index))
        }
    };
    let flags = 1 | 4 | if writable { 2 } else { 0 } | if executable { 0 } else { PTE_NX };
    if execute {
        sync_text(crate::vm::phys_to_virt(page.address).as_u64());
    }
    unsafe { map_attached_page(proc.mmupdb, address, page.clone(), flags) }.ok_or(Error::Enomem)?;
    if let Some(index) = new {
        pages.insert(index, (address, page));
    }
    Ok(())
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
        segment.segtype != SegType::Stack && (proc.native_plan9 || segment.attachment.is_some()) && segment.base <= address
            && (address < segment.top || (segment.base == segment.top && address == segment.base))
    })).ok_or(Error::Einval)?;
    let segment = proc.seg[index].take().unwrap();
    if let Some(attachment) = &segment.attachment {
        for &(address, _) in attachment.pages.lock().iter() {
            unsafe { unmap_owned_user_page(proc.mmupdb, address) };
        }
    } else {
        for address in (segment.base..segment.top).step_by(PAGE_SIZE as usize) {
            unsafe { unmap_owned_user_page(proc.mmupdb, address) };
        }
    }
    Ok(0)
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
    let Some(attachment) = &segment.attachment else {
        if !proc.native_plan9 || !matches!(segment.segtype, SegType::Text | SegType::Data | SegType::Bss | SegType::Stack) {
            return Err(Error::Einval);
        }
        for page in (start..end).step_by(PAGE_SIZE as usize) {
            unsafe { unmap_owned_user_page(proc.mmupdb, page) };
        }
        return Ok(0);
    };
    let mut pages = attachment.pages.lock();
    pages.retain(|&(page, _)| {
        if !(start..end).contains(&page) {
            return true;
        }
        unsafe { unmap_owned_user_page(proc.mmupdb, page) };
        if Arc::strong_count(&attachment.pages) > 1 {
            for peer in crate::sched::scheduler().procs.iter().filter(|peer| peer.pid != proc.pid) {
                if peer.find_segment(page).and_then(|segment| segment.attachment.as_ref())
                    .is_some_and(|other| Arc::ptr_eq(&attachment.pages, &other.pages))
                {
                    unsafe { unmap_owned_user_page(peer.mmupdb, page) };
                }
            }
        }
        false
    });
    Ok(0)
}

pub(crate) fn flush(proc: &Proc, address: u64, size: u64) -> Result<usize> {
    if size == 0 {
        return Ok(0);
    }
    let end = address.checked_add(size).and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
        .ok_or(Error::Einval)?;
    let mut page = address & !(PAGE_SIZE - 1);
    while page < end {
        let segment = proc.find_segment(page.max(address)).ok_or(Error::Einval)?;
        let next = segment.top.next_multiple_of(PAGE_SIZE).min(end);
        #[cfg(any(target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        for address in (page..next).step_by(PAGE_SIZE as usize) {
            let physical = unsafe { crate::syscall::translate_user_paddr(proc.mmupdb.as_u64(), address) };
            if physical != 0 {
                sync_text(crate::vm::phys_to_virt(PhysAddr::new(physical)).as_u64());
            }
        }
        page = next;
    }
    Ok(0)
}

fn sync_text(_address: u64) {
    #[cfg(target_arch = "aarch64")]
    plan9_arch::aarch64::cpu::sync_text(_address, PAGE_SIZE as usize);
    #[cfg(target_arch = "powerpc")]
    plan9_arch::power32::cpu::sync_text(_address, PAGE_SIZE as usize);
    #[cfg(target_arch = "powerpc64")]
    plan9_arch::power64::cpu::sync_text(_address, PAGE_SIZE as usize);
    #[cfg(target_arch = "sparc64")]
    plan9_arch::sparc64::cpu::sync_text(_address, PAGE_SIZE as usize);
}
