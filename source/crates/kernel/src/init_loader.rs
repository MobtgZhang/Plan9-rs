//! init-process loader.
//!
//! Loads the user-mode `init` program from a Multiboot2 module tag and
//! sets up a fresh address space for it:
//!
//!   * A new PML4 page.
//!   * An empty low half (populated by the init ELF's segments).
//!   * A kernel-half mirror identical to the boot PML4 so the kernel can
//!     service page faults and system calls from init.
//!   * A user stack at `0x7FFF_FFFF_F000`.
//!
//! On success the function returns the virtual entry address, the user
//! stack pointer, and the new PML4 physical address so the caller can
//! invoke `switch_to_user`.

extern crate alloc;

use crate::arch::invalidate_user_page;
use crate::arch::userpage::{leaf_slot, populate_user_root, user_entry,
    PTE_PRESENT, PTE_RDONLY, PTE_USER, PTE_WRITABLE};
pub use crate::arch::userpage::{read_pte, write_pte, PTE_AF, PTE_RDONLY_CALLER};
pub(crate) use crate::arch::userpage::{PTE_NX, USER_STACK_BASE, USER_STACK_FLOOR, USER_STACK_TOP};

use alloc::vec::Vec;

use crate::entry::BootInfo;
use crate::plan9_arch::hal::paging::PAGESIZE;
use plan9_common::types::PhysAddr;
use crate::plan9_common::sync::Spinlock;

use crate::frame_alloc;

use crate::USER_BASE as USER_LOAD_BASE;
use crate::USER_ELF_BIAS;

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
static NATIVE_TEXT_AVAILABLE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(plan9_aout)]
pub(crate) fn native_text_available() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    return NATIVE_TEXT_AVAILABLE.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(any(target_arch = "powerpc64", target_arch = "sparc64", target_arch = "riscv64", target_arch = "mips64"))]
    true
}

/// Entry registers of a newly loaded init image.
pub struct InitImage {
    pub entry:     u64,
    pub user_sp:   u64,
}

pub(crate) struct InitProgram {
    data: &'static [u8],
    image: crate::userelf::Image,
}

/// Locate the "init" module in the boot info. We use the first module
/// (which is what grub.cfg's `module2 /path/to/init` produces). The user
/// can supply a command line of `init=<cmd>` to override this; we honour
/// it if non-empty.
pub fn find_init_module<'a>(boot: &'a BootInfo) -> Option<&'a crate::entry::RawModuleInfo> {
    if let Some(name) = boot.cmdline.as_str().strip_prefix("init=") {
        for i in 0..boot.modules.count as usize {
            if let Some(m) = &boot.modules.entries[i] {
                let n = core::str::from_utf8(&m.name[..m.name_len]).unwrap_or("");
                if n.ends_with(name) {
                    return Some(m);
                }
            }
        }
    }
    boot.modules.first()
}

/// Prepare the boot module once. Its pages are reserved by the frame allocator
/// and stay outside user mappings, including when a checkpoint supplies /boot.
pub(crate) fn prepare_init(boot: &BootInfo) -> Option<InitProgram> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    {
        use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};
        let overlaps = |start, end| start < IMAGE_LIMIT && end > TEXT_BASE;
        let module_conflict = boot.modules.entries.iter().flatten()
            .any(|module| overlaps(module.start, module.end));
        let framebuffer_conflict = boot.framebuffer.as_ref().is_some_and(|fb| {
            overlaps(fb.address, fb.address.saturating_add(u64::from(fb.pitch) * u64::from(fb.height)))
        });
        NATIVE_TEXT_AVAILABLE.store(!module_conflict && !framebuffer_conflict,
            core::sync::atomic::Ordering::Relaxed);
    }
    let module = match find_init_module(boot) {
        Some(m) => m,
        None => return None,
    };

    let size = usize::try_from(module.end.checked_sub(module.start)?).ok()?;
    if size == 0 || size > isize::MAX as usize || module.start == 0 {
        return None;
    }
    let base = crate::vm::boot_memory_virt(module.start).as_u64() as *mut u8;
    let image = {
        let data = unsafe { core::slice::from_raw_parts(base, size) };
        crate::userelf::parse(data, USER_ELF_BIAS, USER_LOAD_BASE..USER_STACK_FLOOR)?
    };
    // Unbiased binaries include the Open Firmware init ELF inside the
    // archive, whose contents can already be borrowed by the RAM root.
    if USER_ELF_BIAS != 0 {
        if module.name[..module.name_len].ends_with(b"rootfs.cpio") {
            return None;
        }
        image.relocate_pointers(unsafe { core::slice::from_raw_parts_mut(base, size) });
    }
    let data = unsafe { core::slice::from_raw_parts(base, size) };
    Some(InitProgram { data, image })
}

impl InitProgram {
    pub(crate) fn load(&self, proc: &mut crate::proc::Proc) -> Option<InitImage> {
        proc.try_set_segment_info(0, crate::proc::SegType::Stack, USER_STACK_BASE, USER_STACK_TOP).ok()?;
        for (index, segment) in self.image.segments.iter().enumerate() {
            proc.try_set_segment_info(index + 1, crate::userelf::segment_type(segment), segment.memory.start, segment.memory.end).ok()?;
        }
        proc.seg[self.image.segments.len() + 1] = Some(crate::usersegment::elf_heap(&self.image).ok()?);
        let root = alloc_exec_root()?;
        let mapped = (|| unsafe {
            for vaddr in (USER_STACK_BASE..USER_STACK_TOP).step_by(PAGESIZE) {
                let phys = crate::swap::alloc_exec_frame()?;
                if map_exec_page(root, vaddr, phys,
                                 PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX).is_none() {
                    let _ = crate::vm::free_frame(phys);
                    return None;
                }
            }
            map_elf_segments(root, self.data, &self.image)
        })();
        if mapped.is_none() {
            release_user_root(root);
            return None;
        }

        proc.mmupdb = root;
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        let user_sp = USER_STACK_TOP - 32;
        #[cfg(target_arch = "sparc64")]
        let user_sp = USER_STACK_TOP - 176;
        #[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
        let user_sp = USER_STACK_TOP;
        Some(InitImage { entry: self.image.entry, user_sp })
    }
}

// ============================================================================
// Paging helpers
// ============================================================================

/// Roots and owned mappings, indexed by the physical address of the root.
static ADDRESS_SPACES: Spinlock<Vec<(u64, OwnedMappings)>> = Spinlock::new(Vec::new());

#[cfg(test)]
static FAIL_MAPPING_RESERVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn reserve_mapping<T>(entries: &mut Vec<T>) -> Option<()> {
    #[cfg(test)]
    if FAIL_MAPPING_RESERVE.swap(false, core::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    entries.try_reserve(1).ok()
}

struct OwnedMappings {
    tables: Vec<PhysAddr>,
    pages: Vec<(u64, Mapping)>,
    references: usize,
    reclaim_next: usize,
}

struct Mapping {
    slot: (u64, usize),
    page: MappedPage,
    flags: u64,
    access: MappingAccess,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MappingAccess {
    Private,
    Shared,
    CopyOnWrite,
}

impl Default for OwnedMappings {
    fn default() -> Self {
        Self {
            tables: Vec::new(),
            pages: Vec::new(),
            references: 1,
            reclaim_next: 0,
        }
    }
}

/// Register the root before allocating any of its platform page tables so
/// even a failure on the first allocation can use the normal release path.
pub(crate) fn alloc_user_root() -> Option<PhysAddr> {
    alloc_user_root_with(frame_alloc::frame_alloc_zeroed)
}

pub(crate) fn alloc_exec_root() -> Option<PhysAddr> {
    alloc_user_root_with(crate::swap::alloc_exec_frame)
}

fn alloc_user_root_with(alloc_frame: fn() -> Option<PhysAddr>) -> Option<PhysAddr> {
    let root = alloc_frame()?;
    let mut spaces = ADDRESS_SPACES.lock();
    if reserve_mapping(&mut spaces).is_none() {
        drop(spaces);
        let _ = crate::vm::free_frame(root);
        return None;
    }
    let index = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
        .expect_err("fresh user root");
    spaces.insert(index, (root.as_u64(), OwnedMappings::default()));
    drop(spaces);
    if unsafe { populate_user_root(root, || alloc_pte_page(root, alloc_frame)) }.is_none() {
        release_user_root(root);
        return None;
    }
    Some(root)
}

enum MappedPage {
    Owned(PhysAddr),
    Attached(alloc::sync::Arc<crate::usersegment::Page>),
    Swapped(alloc::sync::Arc<crate::swap::Slot>),
}

impl MappedPage {
    fn address(&self) -> Option<PhysAddr> {
        match self {
            Self::Owned(address) => Some(*address),
            Self::Attached(page) => Some(page.address),
            Self::Swapped(_) => None,
        }
    }

    fn release(self) {
        match self {
            Self::Owned(address) => { let _ = crate::vm::free_frame(address); }
            Self::Attached(_) | Self::Swapped(_) => {}
        }
    }
}

fn alloc_pte_page(root: PhysAddr, alloc_frame: fn() -> Option<PhysAddr>) -> Option<u64> {
    let page = alloc_frame()?;
    let mut spaces = ADDRESS_SPACES.lock();
    let index = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
        .expect("live user root");
    let tables = &mut spaces[index].1.tables;
    if reserve_mapping(tables).is_none() {
        drop(spaces);
        let _ = crate::vm::free_frame(page);
        return None;
    }
    tables.push(page);
    Some(page.as_u64())
}

unsafe fn map_owned_page(
    root: PhysAddr, table: u64, index: usize, vaddr: u64, page: MappedPage, flags: u64,
) -> Option<()> {
    let address = page.address();
    let entry = address.map_or(0, |address| user_entry(address, flags));
    let mapping = Mapping { slot: (table, index), page, flags, access: MappingAccess::Private };
    let previous = {
        let mut spaces = ADDRESS_SPACES.lock();
        let space = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
            .expect("live user root");
        let pages = &mut spaces[space].1.pages;
        match pages.binary_search_by_key(&vaddr, |(address, _)| *address) {
            Ok(index) => Some(core::mem::replace(&mut pages[index].1, mapping).page),
            Err(index) => {
                reserve_mapping(pages)?;
                pages.insert(index, (vaddr, mapping));
                None
            }
        }
    };
    crate::arch::userpage::install_leaf(root, vaddr, table, index, entry, previous.is_some());
    if let Some(previous) = previous {
        match previous {
            MappedPage::Owned(old) if Some(old) == address => {}
            _ => previous.release(),
        }
    }
    Some(())
}

#[derive(Default)]
pub(crate) struct UserTlbBatch {
    first: Option<(PhysAddr, u64)>,
    multiple: bool,
}

impl UserTlbBatch {
    fn record(&mut self, root: PhysAddr, address: u64) {
        if crate::arch::BATCH_USER_TLB {
            self.multiple |= self.first.replace((root, address)).is_some();
        } else {
            invalidate_user_page(root, address);
        }
    }
}

impl Drop for UserTlbBatch {
    fn drop(&mut self) {
        let Some((root, address)) = self.first else { return };
        if !self.multiple {
            invalidate_user_page(root, address);
            return;
        }
        crate::arch::invalidate_user_tlb();
    }
}

fn with_mapping<T>(root: PhysAddr, address: u64, f: impl FnOnce(&mut Mapping) -> T) -> Option<T> {
    let mut spaces = ADDRESS_SPACES.lock();
    let space = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address).ok()?;
    let pages = &mut spaces[space].1.pages;
    let index = pages.binary_search_by_key(&address, |(address, _)| *address).ok()?;
    Some(f(&mut pages[index].1))
}

pub(crate) unsafe fn unmap_owned_user_range(root: PhysAddr, start: u64, end: u64) {
    let mut spaces = ADDRESS_SPACES.lock();
    let Ok(space) = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
        else { return };
    let pages = &mut spaces[space].1.pages;
    let first = pages.partition_point(|(address, _)| *address < start);
    let last = pages.partition_point(|(address, _)| *address < end);
    let mut tlb = UserTlbBatch::default();
    for (address, mapping) in &pages[first..last] {
        if mapping.page.address().is_some() {
            let (table, index) = mapping.slot;
            write_pte(table, index, 0);
            tlb.record(root, *address);
        }
    }
    drop(tlb);
    for (_, mapping) in pages.drain(first..last) {
        mapping.page.release();
    }
}

struct SwapPte {
    root: PhysAddr,
    table: u64,
    index: usize,
    entry: u64,
}

impl SwapPte {
    fn new(root: PhysAddr, (table, index): (u64, usize)) -> Self {
        Self { root, table, index, entry: unsafe { read_pte(table, index) } }
    }

    fn set(&self, address: u64, entry: u64) {
        unsafe { write_pte(self.table, self.index, entry) };
        invalidate_user_page(self.root, address);
    }
}

pub(crate) fn swap_attachment_page(
    root: PhysAddr, address: u64, page: &alloc::sync::Arc<crate::usersegment::Page>,
    backings: usize, excluded_root: Option<PhysAddr>,
) -> Option<alloc::sync::Arc<crate::swap::Slot>> {
    use alloc::sync::Arc;
    let local = with_mapping(root, address, |mapping| {
        matches_resident_page(mapping, page).then(|| SwapPte::new(root, mapping.slot))
    }).flatten();
    let aliases;
    let ptes = if Arc::strong_count(page) == backings + usize::from(local.is_some()) {
        local.as_slice()
    } else {
        aliases = page_aliases(address, |mapping| matches_resident_page(mapping, page))?;
        if Arc::strong_count(page) != backings + aliases.len() {
            return None;
        }
        &aliases
    };
    if ptes.iter().any(|pte| excluded_root == Some(pte.root) || swap_protected(pte.root, address)) {
        return None;
    }
    swap_out(address, page.address, ptes)
}

fn matches_resident_page(mapping: &Mapping, page: &alloc::sync::Arc<crate::usersegment::Page>) -> bool {
    matches!(&mapping.page, MappedPage::Attached(mapped) if alloc::sync::Arc::ptr_eq(mapped, page))
}

pub(crate) fn has_resident_page(root: PhysAddr, address: u64, page: &alloc::sync::Arc<crate::usersegment::Page>) -> bool {
    with_mapping(root, address, |mapping| matches_resident_page(mapping, page)).unwrap_or(false)
}

/// Retry a read or fetch that trapped before another CPU restored the mapping.
pub(crate) fn retry_resident_read(root: PhysAddr, address: u64, execute: bool) -> bool {
    let allowed = with_mapping(root, address, |mapping| {
        mapping.page.address().is_some() && (!execute || mapping.flags & PTE_NX == 0)
    });
    if allowed == Some(true) {
        plan9_arch::hal::mmu::invlpg(plan9_common::types::VirtAddr::new(address));
        return true;
    }
    false
}

fn mappings_at(spaces: &[(u64, OwnedMappings)], address: u64) -> impl Iterator<Item = (PhysAddr, &Mapping)> {
    spaces.iter().filter_map(move |(root, mappings)| {
        let index = mappings.pages.binary_search_by_key(&address, |(address, _)| *address).ok()?;
        Some((PhysAddr::new(*root), &mappings.pages[index].1))
    })
}

pub(crate) fn attachment_page_is_exclusive(
    address: u64, page: &alloc::sync::Arc<crate::usersegment::Page>, shares_backing: impl Fn(PhysAddr) -> bool,
) -> bool {
    let mut references = 1; // The faulting attachment owns one reference.
    for (root, mapping) in mappings_at(&ADDRESS_SPACES.lock(), address) {
        if matches_resident_page(mapping, page) {
            if !shares_backing(root) {
                return false;
            }
            references += 1;
        }
    }
    references == alloc::sync::Arc::strong_count(page)
}

fn page_aliases(address: u64, matches: impl Fn(&Mapping) -> bool) -> Option<Vec<SwapPte>> {
    let mut aliases = Vec::new();
    for (root, mapping) in mappings_at(&ADDRESS_SPACES.lock(), address) {
        if matches(mapping) {
            aliases.try_reserve(1).ok()?;
            aliases.push(SwapPte::new(root, mapping.slot));
        }
    }
    Some(aliases)
}

fn has_wired_stack_page(proc: &crate::proc::Proc, segment: &crate::proc::ProcSegment, address: u64) -> bool {
    crate::arch::context::WIRED_REGISTER_WINDOWS && (segment.segtype == crate::proc::SegType::Stack
        || crate::sched::scheduler().procs.iter().any(|peer| {
            peer.mmupdb == proc.mmupdb
                && crate::arch::context::requires_writable_stack(peer, address, address + PAGESIZE as u64)
        }))
}

fn swap_protected(root: PhysAddr, address: u64) -> bool {
    crate::sched::scheduler().procs.iter().filter(|proc| proc.mmupdb == root).any(|proc| {
        proc.noswap || crate::arch::context::requires_writable_stack(proc, address, address + PAGESIZE as u64)
    })
}

fn swap_out(
    address: u64, page: PhysAddr, ptes: &[SwapPte],
) -> Option<alloc::sync::Arc<crate::swap::Slot>> {
    let slot = crate::swap::Slot::allocate()?;
    for pte in ptes {
        pte.set(address, 0);
    }
    if slot.write(page).is_err() {
        for pte in ptes {
            pte.set(address, pte.entry);
        }
        return None;
    }
    for pte in ptes {
        with_mapping(pte.root, address, |mapping| {
            let previous = core::mem::replace(&mut mapping.page, MappedPage::Swapped(slot.clone()));
            previous.release();
        });
    }
    Some(slot)
}

pub(crate) fn reclaim_user_page(proc: &crate::proc::Proc, excluded_root: Option<PhysAddr>) -> bool {
    let root = proc.mmupdb;
    let (space, count) = {
        let spaces = ADDRESS_SPACES.lock();
        let Ok(space) = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
            else { return false };
        (space, spaces[space].1.pages.len())
    };
    let mut candidates = 0..count;
    loop {
        let candidate = {
            let mut spaces = ADDRESS_SPACES.lock();
            let mappings = &mut spaces[space].1;
            candidates.find_map(|_| {
                let index = mappings.reclaim_next % count;
                mappings.reclaim_next = index + 1;
                let (address, mapping) = &mappings.pages[index];
                let segment = proc.find_segment(*address)?;
                if segment.attachment.is_some() || has_wired_stack_page(proc, segment, *address)
                    || (mappings.references > 1 && swap_protected(root, *address))
                {
                    return None;
                }
                let (page, alias) = match &mapping.page {
                    MappedPage::Owned(page) => (*page, None),
                    MappedPage::Attached(page) => (page.address, Some(page.clone())),
                    MappedPage::Swapped(_) => return None,
                };
                Some((*address, page, alias, SwapPte::new(root, mapping.slot)))
            })
        };
        let Some((address, page, alias, pte)) = candidate else { return false };
        if let Some(alias) = alias {
            let references = alloc::sync::Arc::strong_count(&alias) - 1;
            if references > 1 {
                let Some(ptes) = page_aliases(address, |mapping| matches_resident_page(mapping, &alias))
                    else { continue };
                if ptes.len() != references || ptes.iter().any(|pte| {
                    excluded_root == Some(pte.root) || swap_protected(pte.root, address)
                }) {
                    continue;
                }
                drop(alias);
                return swap_out(address, page, &ptes).is_some();
            }
        }
        return swap_out(address, page, &[pte]).is_some();
    }
}

pub(crate) fn restore_swapped_page(
    root: PhysAddr, address: u64, write: bool, execute: bool,
) -> crate::syscall::Result<bool> {
    use crate::syscall::Error;
    let Some(Some((slot, flags, access, pte))) = with_mapping(root, address, |mapping| {
        match &mapping.page {
            MappedPage::Swapped(slot) => Some((slot.clone(), mapping.flags, mapping.access, mapping.slot)),
            _ => None,
        }
    }) else { return Ok(false) };
    if (write && flags & PTE_WRITABLE == 0) || (execute && flags & PTE_NX != 0) {
        return Err(Error::Efault);
    }
    let page = crate::usersegment::Page::zeroed().ok_or(Error::Enomem)?;
    slot.read(page.address)?;
    if flags & PTE_NX == 0 {
        crate::arch::sync_user_text(crate::vm::phys_to_virt(page.address).as_u64(), PAGESIZE);
    }
    let shared;
    let local = SwapPte::new(root, pte);
    let ptes = if access == MappingAccess::Shared {
        shared = page_aliases(address, |mapping| {
            mapping.access == MappingAccess::Shared && matches!(&mapping.page,
                MappedPage::Swapped(other) if alloc::sync::Arc::ptr_eq(other, &slot))
        }).ok_or(Error::Enomem)?;
        &shared
    } else {
        core::slice::from_ref(&local)
    };
    for pte in ptes {
        let resident = MappedPage::Attached(page.clone());
        unsafe { map_owned_page(pte.root, pte.table, pte.index, address, resident, flags) }
            .expect("restore an existing swap mapping");
        if access == MappingAccess::Shared {
            with_mapping(pte.root, address, |mapping| mapping.access = MappingAccess::Shared);
        }
    }
    Ok(true)
}

pub(crate) fn release_user_root(root: PhysAddr) {
    if root.as_u64() == 0 {
        return;
    }
    let mappings = {
        let mut spaces = ADDRESS_SPACES.lock();
        let Ok(index) = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
            else { return };
        let mappings = &mut spaces[index].1;
        if mappings.references > 1 {
            mappings.references -= 1;
            return;
        }
        spaces.remove(index).1
    };
    for (_, mapping) in mappings.pages {
        mapping.page.release();
    }
    for table in mappings.tables {
        let _ = crate::vm::free_frame(table);
    }
    let _ = crate::vm::free_frame(root);
}

pub(crate) fn retain_user_root(root: PhysAddr) -> bool {
    if root.as_u64() == 0 {
        return false;
    }
    let mut spaces = ADDRESS_SPACES.lock();
    let Ok(index) = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
        else { return false };
    let mappings = &mut spaces[index].1;
    mappings.references = mappings.references.saturating_add(1);
    true
}

pub unsafe fn map_user_page(root: PhysAddr, vaddr: u64, paddr: u64, flags: u64) -> Option<()> {
    map_user_frame(root, vaddr, MappedPage::Owned(PhysAddr::new(paddr)), flags)
}

pub(crate) unsafe fn map_exec_page(root: PhysAddr, vaddr: u64, page: PhysAddr, flags: u64) -> Option<()> {
    map_user_frame_with(root, vaddr, MappedPage::Owned(page), flags, crate::swap::alloc_exec_frame)
}

#[cfg(test)]
#[test_case]
fn mapping_metadata_failure_preserves_frames_and_installed_pages() {
    use core::sync::atomic::Ordering;
    use crate::arch::userpage::translate_user_paddr;

    let available = crate::vm::free_frames();
    FAIL_MAPPING_RESERVE.store(true, Ordering::Relaxed);
    assert!(alloc_user_root().is_none());
    assert_eq!(crate::vm::free_frames(), available);

    let root = alloc_user_root().unwrap();
    let mapped = frame_alloc::frame_alloc_zeroed().unwrap();
    let address = USER_STACK_BASE;
    let flags = PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX;
    unsafe { map_user_page(root, address, mapped.as_u64(), flags).unwrap() };
    let second = frame_alloc::frame_alloc_zeroed().unwrap();
    FAIL_MAPPING_RESERVE.store(true, Ordering::Relaxed);
    unsafe {
        assert!(map_user_page(root, address + PAGESIZE as u64, second.as_u64(), flags).is_none());
        assert_eq!(translate_user_paddr(root.as_u64(), address), mapped.as_u64());
        assert_eq!(translate_user_paddr(root.as_u64(), address + PAGESIZE as u64), 0);
    }
    let _ = crate::vm::free_frame(second);
    release_user_root(root);
    assert_eq!(crate::vm::free_frames(), available);
}

fn retain_mapped_page(
    root: PhysAddr, address: u64,
) -> Option<crate::syscall::Result<alloc::sync::Arc<crate::usersegment::Page>>> {
    use alloc::sync::Arc;
    use crate::syscall::Error;
    use crate::usersegment::Page;

    with_mapping(root, address, |mapping| {
        match &mapping.page {
            MappedPage::Owned(address) => {
                let mut page = Arc::<Page>::try_new_uninit().map_err(|_| Error::Enomem)?;
                Arc::get_mut(&mut page).unwrap().write(Page { address: *address });
                let page = unsafe { page.assume_init() };
                mapping.page = MappedPage::Attached(Arc::clone(&page));
                Ok(page)
            }
            MappedPage::Attached(page) => Ok(Arc::clone(page)),
            MappedPage::Swapped(_) => Err(Error::Efault),
        }
    })
}

#[cfg(plan9_aout)]
pub(crate) fn retain_user_page(
    root: PhysAddr, address: u64,
) -> crate::syscall::Result<Option<alloc::sync::Arc<crate::usersegment::Page>>> {
    retain_mapped_page(root, address).transpose()
}

pub(crate) unsafe fn map_attached_page(
    root: PhysAddr, vaddr: u64, page: alloc::sync::Arc<crate::usersegment::Page>, flags: u64,
) -> Option<()> {
    map_user_frame(root, vaddr, MappedPage::Attached(page), flags)?;
    plan9_arch::hal::mmu::invlpg(plan9_common::types::VirtAddr::new(vaddr));
    Some(())
}

unsafe fn map_user_frame(root: PhysAddr, address: u64, page: MappedPage, flags: u64) -> Option<()> {
    map_user_frame_with(root, address, page, flags, frame_alloc::frame_alloc_zeroed)
}

unsafe fn map_user_frame_with(
    root: PhysAddr, address: u64, page: MappedPage, flags: u64, alloc_frame: fn() -> Option<PhysAddr>,
) -> Option<()> {
    let (table, slot) = leaf_slot(root, address, page.address(), flags, || alloc_pte_page(root, alloc_frame))?;
    map_owned_page(root, table, slot, address, page, flags)
}

/// Downgrade an installed writable mapping before exposing a fork snapshot.
pub(crate) fn protect_user_page(root: PhysAddr, address: u64, tlb: &mut UserTlbBatch) {
    let changed = with_mapping(root, address, |mapping| {
        if mapping.flags & PTE_WRITABLE == 0 || mapping.access == MappingAccess::CopyOnWrite {
            return false;
        }
        let (table, slot) = mapping.slot;
        let Some(page) = mapping.page.address() else { return false };
        let entry = user_entry(page, mapping.flags & !PTE_WRITABLE);
        unsafe { write_pte(table, slot, entry) };
        mapping.access = MappingAccess::CopyOnWrite;
        true
    });
    if changed == Some(true) {
        tlb.record(root, address);
    }
}

pub(crate) fn resolve_copy_on_write(root: PhysAddr, address: u64) -> crate::syscall::Result<bool> {
    use crate::syscall::Error;

    let info = with_mapping(root, address, |mapping| {
        let shared = match &mapping.page {
            MappedPage::Owned(_) | MappedPage::Swapped(_) => false,
            MappedPage::Attached(page) => alloc::sync::Arc::strong_count(page) != 1,
        };
        (mapping.access, mapping.page.address(), mapping.flags, shared, mapping.slot)
    });
    let Some((access, Some(source), flags, shared, (table, index))) = info else {
        return Ok(false);
    };
    if access != MappingAccess::CopyOnWrite {
        // Another thread sharing this root may have resolved the fault while
        // this thread was entering the kernel.
        if flags & PTE_WRITABLE != 0 {
            invalidate_user_page(root, address);
            return Ok(true);
        }
        return Ok(false);
    }
    if shared {
        let target = crate::usersegment::Page::copy(source).ok_or(Error::Enomem)?;
        unsafe { map_user_frame(root, address, MappedPage::Attached(target), flags) }.ok_or(Error::Enomem)?;
    } else {
        unsafe { write_pte(table, index, user_entry(source, flags)) };
        with_mapping(root, address, |mapping| mapping.access = MappingAccess::Private);
        invalidate_user_page(root, address);
    }
    Ok(true)
}

pub(crate) fn private_text_page(root: PhysAddr, address: u64) -> crate::syscall::Result<PhysAddr> {
    use crate::syscall::Error;
    let (source, flags, shared) = with_mapping(root, address, |mapping| {
        let shared = match &mapping.page {
            MappedPage::Owned(_) | MappedPage::Swapped(_) => false,
            MappedPage::Attached(page) => alloc::sync::Arc::strong_count(page) > 1,
        };
        (mapping.page.address(), mapping.flags, shared)
    }).ok_or(Error::Efault)?;
    let source = source.ok_or(Error::Efault)?;
    if !shared {
        return Ok(source);
    }
    let page = crate::usersegment::Page::copy(source).ok_or(Error::Enomem)?;
    let target = page.address;
    if flags & PTE_NX == 0 {
        crate::arch::sync_user_text(crate::vm::phys_to_virt(target).as_u64(), PAGESIZE);
    }
    unsafe { map_user_frame(root, address, MappedPage::Attached(page), flags) }.ok_or(Error::Enomem)?;
    Ok(target)
}

pub(crate) unsafe fn replace_attached_page(
    root: PhysAddr, address: u64, page: &alloc::sync::Arc<crate::usersegment::Page>, flags: u64,
) {
    if with_mapping(root, address, |_| ()).is_some() {
        // This slot already exists, so remapping cannot allocate page tables or metadata.
        map_user_frame(root, address, MappedPage::Attached(page.clone()), flags)
            .expect("replace a live attachment mapping");
    }
}

pub(crate) fn reclaim_fork_frames(parent: &crate::proc::Proc, share_elf: bool) {
    let frames = {
        let spaces = ADDRESS_SPACES.lock();
        let Ok(index) = spaces.binary_search_by_key(&parent.mmupdb.as_u64(), |(root, _)| *root)
            else { return };
        let mappings = &spaces[index].1;
        let tables = mappings.tables.len() + 1;
        if crate::vm::free_frames() >= tables + mappings.pages.len() {
            return;
        }
        tables + mappings.pages.iter().filter(|(address, mapping)| {
            let Some(segment) = parent.find_segment(*address) else { return false };
            if segment.attachment.is_some() {
                return false;
            }
            let share = share_elf && mapping.flags & PTE_WRITABLE != 0 && *address < USER_STACK_FLOOR;
            has_wired_stack_page(parent, segment, *address) || share || mapping.access == MappingAccess::Shared
        }).count()
    };
    // Reclaim before cloning the parent's mappings. The child may temporarily
    // hold references to pages and slots that the scanner cannot evict.
    while crate::vm::free_frames() < frames && crate::swap::reclaim_one(None) {}
}

pub(crate) unsafe fn copy_user_mappings(
    parent: &crate::proc::Proc, child: PhysAddr, share_elf: bool,
) -> Option<()> {
    let root = parent.mmupdb;
    let mut tlb = UserTlbBatch::default();
    let mut index = 0;
    loop {
        let entry = {
            let spaces = ADDRESS_SPACES.lock();
            let space = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address).ok()?;
            spaces[space].1.pages.get(index).map(|(address, mapping)| {
                let shared = mapping.access == MappingAccess::Shared && match &mapping.page {
                    MappedPage::Attached(page) => alloc::sync::Arc::strong_count(page) > 1,
                    MappedPage::Owned(_) | MappedPage::Swapped(_) => false,
                };
                let slot = match &mapping.page {
                    MappedPage::Swapped(slot) => Some(slot.clone()),
                    _ => None,
                };
                (*address, mapping.flags, mapping.page.address(), shared, slot)
            })
        };
        let Some((address, flags, source, shared, slot)) = entry else { return Some(()) };
        index += 1;
        if crate::usersegment::is_attached(parent, address) {
            continue;
        }
        let writable = flags & PTE_WRITABLE != 0;
        let share = share_elf && writable && address < USER_STACK_FLOOR;
        if let Some(slot) = slot {
            if !share {
                map_user_frame(child, address, MappedPage::Swapped(slot), flags)?;
                continue;
            }
            restore_swapped_page(root, address, true, false).ok()?;
        }
        let wired_stack = parent.find_segment(address)
            .is_some_and(|segment| has_wired_stack_page(parent, segment, address));
        if (shared && !share) || wired_stack {
            let page = crate::usersegment::Page::copy(source?)?;
            if flags & PTE_NX == 0 {
                crate::arch::sync_user_text(crate::vm::phys_to_virt(page.address).as_u64(), PAGESIZE);
            }
            map_user_frame(child, address, MappedPage::Attached(page), flags)?;
        } else if share {
            resolve_copy_on_write(root, address).ok()?;
            let page = retain_mapped_page(root, address)?.ok()?;
            map_user_frame(child, address, MappedPage::Attached(page), flags)?;
            with_mapping(root, address, |mapping| mapping.access = MappingAccess::Shared);
            with_mapping(child, address, |mapping| mapping.access = MappingAccess::Shared);
        } else {
            let page = retain_mapped_page(root, address)?.ok()?;
            if writable {
                protect_user_page(root, address, &mut tlb);
            }
            let child_flags = flags & !PTE_WRITABLE;
            map_user_frame(child, address, MappedPage::Attached(page), child_flags)?;
            if writable {
                with_mapping(child, address, |mapping| {
                    mapping.flags = flags;
                    mapping.access = MappingAccess::CopyOnWrite;
                });
            }
        }
    }
}

/// Walk the ELF program headers and map every PT_LOAD segment into the
/// user half of the new address space.
pub(crate) unsafe fn map_elf_segments(pml4: PhysAddr, data: &[u8], image: &crate::userelf::Image) -> Option<()> {
    for segment in &image.segments {
        let seg_start_vaddr = segment.memory.start;
        let seg_end_vaddr = segment.memory.end;
        let data_end_vaddr = seg_start_vaddr + segment.file.len() as u64;

        let mut cur_vaddr = seg_start_vaddr & !(PAGESIZE as u64 - 1);

        while cur_vaddr < seg_end_vaddr {
            let phys = crate::swap::alloc_exec_frame()?;
            let page_end = cur_vaddr + PAGESIZE as u64;

            // Copy only the portion of this page that has file data.  Bytes
            // before the segment start (or after p_filesz) stay zero.
            let copy_start = core::cmp::max(cur_vaddr, seg_start_vaddr);
            let copy_end   = core::cmp::min(page_end, data_end_vaddr);
            if copy_start < copy_end {
                let dst_off = (copy_start - cur_vaddr) as usize;
                let file_off = segment.file.start + (copy_start - seg_start_vaddr) as usize;
                let copy_len = (copy_end - copy_start) as usize;
                let src = data.as_ptr().add(file_off);
                let dst = (crate::vm::boot_memory_virt(phys.as_u64()).as_u64() as *mut u8).add(dst_off);
                core::ptr::copy_nonoverlapping(src, dst, copy_len);
            }

            // Build PTE flags from program-header flags.
            let mut flags = PTE_PRESENT | PTE_USER | PTE_AF;
            if segment.writable && !image.relro().is_some_and(|range| range.contains(&cur_vaddr)) {
                flags |= PTE_WRITABLE;
            } else {
                flags |= PTE_RDONLY;
            }
            if !segment.executable { flags |= PTE_NX; }
            if segment.executable {
                let address = crate::vm::boot_memory_virt(phys.as_u64()).as_u64();
                crate::arch::sync_user_text(address, PAGESIZE);
            }
            if map_exec_page(pml4, cur_vaddr, phys, flags).is_none() {
                let _ = crate::vm::free_frame(phys);
                return None;
            }
            cur_vaddr += PAGESIZE as u64;
        }
    }

    Some(())
}
