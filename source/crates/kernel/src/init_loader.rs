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

#[cfg(target_arch = "x86")]
pub(crate) fn ia32_user_address(address: u64) -> bool {
    use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};
    (USER_LOAD_BASE..USER_STACK_TOP).contains(&address)
        || (native_text_available() && (TEXT_BASE..IMAGE_LIMIT).contains(&address))
}

/// Where the user stack lives.
// loongarch64: top of the VSEG 0xF user region (canonical: bit 47 is
// set); ~1 GiB below the region ceiling, far above USER_LOAD_BASE.
#[cfg(target_arch = "loongarch64")]
pub(crate) const USER_STACK_TOP: u64 = 0xFFFF_8000_7FFF_F000;
// Sv39: user VAs must lie in the lower canonical half (bits 63:38 all
// zero) and below the kernel's high-half root entries (root index >= 256),
// so the stack tops out just under 256 GiB.
#[cfg(target_arch = "riscv64")]
pub(crate) const USER_STACK_TOP: u64 = 0x0000_003F_FFFF_F000;
#[cfg(target_arch = "mips64")]
pub(crate) const USER_STACK_TOP: u64 = plan9_arch::hal::paging::USER_VIRT_END & !0xfff;
#[cfg(any(target_arch = "x86", target_arch = "powerpc", target_arch = "powerpc64"))]
pub(crate) const USER_STACK_TOP: u64 = 0x7fff_f000;
#[cfg(target_arch = "sparc64")]
pub(crate) const USER_STACK_TOP: u64 = 0x8000_0000 - PAGESIZE as u64;
#[cfg(not(any(target_arch = "x86", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
pub(crate) const USER_STACK_TOP: u64 = 0x0000_7FFF_FFFF_F000;
const USER_STACK_PAGES: u64 = 32;
const USER_STACK_SIZE:  u64 = USER_STACK_PAGES * PAGESIZE as u64;
pub(crate) const USER_STACK_FLOOR: u64 = USER_STACK_TOP - USER_STACK_SIZE;
pub(crate) const USER_STACK_BASE: u64 = USER_STACK_FLOOR + PAGESIZE as u64;

/// PTE flag bits used here.
const PTE_PRESENT:  u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER:     u64 = 1 << 2;
const PTE_PS:       u64 = 1 << 7;   // 2 MiB / 1 GiB huge-page bit
pub(crate) const PTE_NX: u64 = 1 << 63;
#[cfg(target_arch = "loongarch64")]
const LOONGARCH_PTE_NX: u64 = 1 << 62;
const PAGE_SHIFT: u32 = PAGESIZE.trailing_zeros();
const TABLE_ADDRESS: u64 = 0x000F_FFFF_FFFF_FFFF & !(PAGESIZE as u64 - 1);

// ============================================================================
// AArch64 descriptor translation
//
// The loader's flag vocabulary is x86_64 (PRESENT | WRITABLE | USER | NX,
// plus a PTE_RDONLY marker at bit 7 written by the exec loader).  On
// aarch64 those bit positions mean different things, so every entry is
// routed through `leaf_flags` (final-level descriptors) or given proper
// table descriptors (`PTE_MID_FLAGS`):
//
//   bit 0        Valid
//   bit 1        Table/Block select — set for level-3 (leaf) descriptors
//                and for L0–L2 *table* descriptors; clear for 1 GiB / 2 MiB
//                block descriptors.
//   bits [4:2]   AttrIndx (MAIR) — must be 0 (Normal cacheable) for user
//                memory; the x86 PTE_USER bit (1<<2) would otherwise select
//                Device memory, which is execute-never.
//   bit 6        AP[1] — EL0 accessibility.
//   bit 7        AP[2] — read-only.
//   bit 10       AF (access flag) — required, or the first access faults.
//   bit 54       UXN.
// ============================================================================

/// Intermediate (L0–L2) table descriptor flags.
#[cfg(target_arch = "aarch64")]
const PTE_MID_FLAGS: u64 = PTE_PRESENT | (1 << 1); // Valid + Table
#[cfg(target_arch = "riscv64")]
const PTE_MID_FLAGS: u64 = PTE_PRESENT; // Sv39: V=1, R/W/X=0 (non-leaf)
/// loongarch64: intermediate page-table entries must have PLV=3 (user)
/// so that a PLV3 page-table walk can traverse them; otherwise the walk
/// faults with ADEM at the first non-user intermediate entry.
#[cfg(target_arch = "loongarch64")]
const PTE_MID_FLAGS: u64 = PTE_PRESENT | PTE_WRITABLE | (0b11 << 2);
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
const PTE_MID_FLAGS: u64 = PTE_PRESENT | PTE_WRITABLE | PTE_USER;

/// aarch64 access flag (required on leaf descriptors).
#[cfg(target_arch = "aarch64")]
pub const PTE_AF:       u64 = 1 << 10;
#[cfg(not(target_arch = "aarch64"))]
pub const PTE_AF:       u64 = 0;

/// aarch64 UXN (bit 54) where x86 uses NX (bit 63).
#[cfg(target_arch = "aarch64")]
const PTE_UXN:      u64 = 1 << 54;
#[cfg(not(target_arch = "aarch64"))]
const PTE_UXN:      u64 = 0;

/// aarch64 AP[2] (read-only) marker in the caller flag vocabulary; a
/// no-op on x86_64 (where bit 7 is the PAT bit, left clear for user
/// pages).
#[cfg(target_arch = "aarch64")]
const PTE_RDONLY:   u64 = 1 << 7;
#[cfg(not(target_arch = "aarch64"))]
const PTE_RDONLY:   u64 = 0;

/// Read-only marker in the caller flag vocabulary (used by the exec
/// loader in `syscall.rs`).  No-op on x86_64.
pub const PTE_RDONLY_CALLER: u64 = PTE_RDONLY;

/// Translate an x86-style leaf flag set into arch-correct descriptor bits.
///
/// `flags` uses the x86 vocabulary: PRESENT | WRITABLE(bit1) | USER(bit2) |
/// RDONLY(bit7) | NX(bit63).  On aarch64 this maps to Valid + leaf + AF +
/// AP[1] (EL0) + nG + AP[2] (read-only) + UXN, with AttrIndx left at 0 (Normal
/// cacheable) so user code stays executable.
#[inline]
fn leaf_flags(flags: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let mut f = PTE_PRESENT          // Valid
            | (1 << 1)                   // leaf (level-3) descriptor
            | PTE_AF                     // Access flag
            | 0b11 << 8;                 // SH = inner-shareable
        if flags & PTE_USER != 0 {
            f |= plan9_arch::aarch64::paging::PteFlags::USER.bits();
        }
        if flags & PTE_WRITABLE == 0 || flags & PTE_RDONLY != 0 {
            f |= 1 << 7;                 // AP[2]: read-only
        }
        if flags & PTE_NX != 0 {
            f |= PTE_UXN;                // UXN
        }
        f
    }
    #[cfg(target_arch = "riscv64")]
    {
        // Sv39 leaf: V | R | W | X | U | A | D.  R is set for every user
        // page (user code is at least readable); W/X follow the caller's
        // WRITABLE/RDONLY/NX vocabulary.  A and D are set up front so the
        // first access never faults.
        let mut f = PTE_PRESENT          // V
            | (1 << 1)                   // R
            | (1 << 6)                   // A
            | (1 << 7);                  // D
        if flags & PTE_WRITABLE != 0 && flags & PTE_RDONLY == 0 {
            f |= 1 << 2;                 // W
        }
        if flags & PTE_NX == 0 {
            f |= 1 << 3;                 // X
        }
        if flags & PTE_USER != 0 {
            f |= 1 << 4;                 // U
        }
        f
    }
    #[cfg(target_arch = "loongarch64")]
    {
        // loongarch64 PTE leaf descriptor (TLBLO format):
        //   bit 0: V  (valid)
        //   bit 1: WE (writable)
        //   bits 2-3: PLV — PTE_USER (bit 2) means PLV=3 (user), i.e. 0b11<<2
        //   bit 4: MAT
        //   bit 6: G  (global)
        let mut f = flags & 0x3;            // V | WE
        if flags & PTE_USER != 0 {
            f |= 0b11 << 2;                 // PLV = 3 (user)
        }
        if flags & PTE_NX != 0 {
            f |= LOONGARCH_PTE_NX;
        }
        f
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
    {
        flags
    }
}

/// True when a descriptor read at an intermediate level is a block/huge
/// entry rather than a next-level table pointer (aarch64: TABLE bit clear;
/// x86: PS bit set).
#[inline]
fn is_block_desc(desc: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        desc & (1 << 1) == 0
    }
    #[cfg(target_arch = "riscv64")]
    {
        // Sv39: a leaf (block) descriptor has any of R/W/X set; a valid
        // non-leaf descriptor has only V.
        desc & ((1 << 1) | (1 << 2) | (1 << 3)) != 0
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    {
        desc & PTE_PS != 0
    }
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
        let root = alloc_user_root()?;
        let mapped = (|| unsafe {
            for vaddr in (USER_STACK_BASE..USER_STACK_TOP).step_by(PAGESIZE) {
                let phys = frame_alloc::frame_alloc_zeroed()?;
                if map_user_page(root, vaddr, phys.as_u64(),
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
    pages: Vec<((u64, usize), MappedPage)>,
    references: usize,
}

impl Default for OwnedMappings {
    fn default() -> Self {
        Self {
            tables: Vec::new(),
            pages: Vec::new(),
            references: 1,
        }
    }
}

/// Register the root before allocating any of its platform page tables so
/// even a failure on the first allocation can use the normal release path.
pub(crate) fn alloc_user_root() -> Option<PhysAddr> {
    let root = frame_alloc::frame_alloc_zeroed()?;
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
    if unsafe { copy_kernel_pml4_into(root) }.is_none() {
        release_user_root(root);
        return None;
    }
    Some(root)
}

enum MappedPage {
    Owned(PhysAddr),
    Attached(alloc::sync::Arc<crate::usersegment::Page>),
}

impl MappedPage {
    fn address(&self) -> PhysAddr {
        match self {
            Self::Owned(address) => *address,
            Self::Attached(page) => page.address,
        }
    }

    fn release(self) {
        match self {
            Self::Owned(address) => { let _ = crate::vm::free_frame(address); }
            Self::Attached(_) => {}
        }
    }
}

unsafe fn alloc_pte_page(root: PhysAddr) -> Option<u64> {
    let page = frame_alloc::frame_alloc_zeroed()?;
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
    root: PhysAddr, table: u64, index: usize, vaddr: u64, page: MappedPage, entry: u64,
) -> Option<()> {
    let address = page.address();
    let old_entry = read_pte(table, index);
    let previous = {
        let mut spaces = ADDRESS_SPACES.lock();
        let space = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
            .expect("live user root");
        let pages = &mut spaces[space].1.pages;
        let slot = (table, index);
        match pages.binary_search_by_key(&slot, |(slot, _)| *slot) {
            Ok(index) => Some(core::mem::replace(&mut pages[index].1, page)),
            Err(index) => {
                reserve_mapping(pages)?;
                pages.insert(index, (slot, page));
                None
            }
        }
    };
    #[cfg(target_arch = "aarch64")]
    if previous.is_some() && old_entry != entry {
        write_pte(table, index, 0);
        invalidate_user_page(root, vaddr);
    }
    write_pte(table, index, entry);
    #[cfg(not(target_arch = "aarch64"))]
    if previous.is_some() && old_entry != entry {
        invalidate_user_page(root, vaddr);
    }
    if let Some(previous) = previous.filter(|previous| previous.address() != address) {
        previous.release();
    }
    Some(())
}

fn invalidate_user_page(_root: PhysAddr, address: u64) {
    #[cfg(target_arch = "x86_64")]
    crate::smp::invalidate_page(address);
    #[cfg(target_arch = "mips64")]
    crate::smp::mips::invalidate_page(_root, address);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "mips64")))]
    crate::plan9_arch::hal::mmu::invlpg(plan9_common::types::VirtAddr::new(address));
}

#[cfg(not(target_arch = "x86"))]
unsafe fn owned_user_slot(root: PhysAddr, address: u64) -> Option<(u64, usize)> {
    let mut table = root.as_u64();
    for &(shift, mask) in USER_PAGE_LEVELS {
        let index = ((address >> shift) & mask) as usize;
        if shift == PAGE_SHIFT {
            return Some((table, index));
        }
        let entry = read_pte(table, index);
        if entry & PTE_PRESENT == 0 || is_block_desc(entry) {
            return None;
        }
        #[cfg(target_arch = "x86_64")]
        if entry & PTE_USER == 0 {
            return None;
        }
        table = table_address(entry);
    }
    None
}

#[cfg(target_arch = "x86")]
unsafe fn owned_user_slot(root: PhysAddr, address: u64) -> Option<(u64, usize)> {
    let entry = read_pte(root.as_u64(), (address >> 22) as usize);
    if entry & (PTE_PRESENT | PTE_USER | PTE_PS) != PTE_PRESENT | PTE_USER {
        return None;
    }
    Some((entry & !0xfff, ((address >> PAGE_SHIFT) & 0x3ff) as usize))
}

pub(crate) unsafe fn unmap_owned_user_page(root: PhysAddr, address: u64) {
    let Some((table, index)) = owned_user_slot(root, address) else { return };
    let frame = {
        let mut spaces = ADDRESS_SPACES.lock();
        let Ok(space) = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address)
            else { return };
        let pages = &mut spaces[space].1.pages;
        let Ok(slot) = pages.binary_search_by_key(&(table, index), |(slot, _)| *slot)
            else { return };
        pages.remove(slot).1
    };
    write_pte(table, index, 0);
    invalidate_user_page(root, address);
    frame.release();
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
    for (_, page) in mappings.pages {
        page.release();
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

#[cfg(test)]
#[test_case]
fn mapping_metadata_failure_preserves_frames_and_installed_pages() {
    use core::sync::atomic::Ordering;
    use crate::syscall::translate_user_paddr;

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

fn retain_mapped_page(root: PhysAddr, slot: (u64, usize)) -> Option<alloc::sync::Arc<crate::usersegment::Page>> {
    use alloc::sync::Arc;
    use crate::usersegment::Page;

    let mut spaces = ADDRESS_SPACES.lock();
    let space = spaces.binary_search_by_key(&root.as_u64(), |(address, _)| *address).ok()?;
    let pages = &mut spaces[space].1.pages;
    let index = pages.binary_search_by_key(&slot, |(slot, _)| *slot).ok()?;
    let mapping = &mut pages[index].1;
    match mapping {
        MappedPage::Owned(address) => {
            let mut page = Arc::<Page>::try_new_uninit().ok()?;
            Arc::get_mut(&mut page)?.write(Page { address: *address });
            let page = unsafe { page.assume_init() };
            *mapping = MappedPage::Attached(Arc::clone(&page));
            Some(page)
        }
        MappedPage::Attached(page) => Some(Arc::clone(page)),
    }
}

#[cfg(plan9_aout)]
pub(crate) fn retain_user_page(
    root: PhysAddr, address: u64,
) -> crate::syscall::Result<Option<alloc::sync::Arc<crate::usersegment::Page>>> {
    let Some(slot) = (unsafe { owned_user_slot(root, address) }) else { return Ok(None) };
    retain_mapped_page(root, slot).map(Some).ok_or(crate::syscall::Error::Enomem)
}

unsafe fn share_user_page(root: PhysAddr, child: PhysAddr, slot: (u64, usize), address: u64, flags: u64) -> Option<()> {
    let page = retain_mapped_page(root, slot)?;
    map_user_frame(child, address, MappedPage::Attached(page), flags)
}

pub(crate) unsafe fn map_attached_page(
    root: PhysAddr, vaddr: u64, page: alloc::sync::Arc<crate::usersegment::Page>, flags: u64,
) -> Option<()> {
    map_user_frame(root, vaddr, MappedPage::Attached(page), flags)?;
    plan9_arch::hal::mmu::invlpg(plan9_common::types::VirtAddr::new(vaddr));
    Some(())
}

#[cfg(target_arch = "x86")]
const USER_PAGE_LEVELS: &[(u32, u64)] = &[(22, 1023), (12, 1023)];
#[cfg(target_arch = "riscv64")]
const USER_PAGE_LEVELS: &[(u32, u64)] = &[(30, 511), (21, 511), (12, 511)];
#[cfg(not(any(target_arch = "x86", target_arch = "riscv64")))]
const USER_PAGE_LEVELS: &[(u32, u64)] = &[
    (PAGE_SHIFT + 27, 511), (PAGE_SHIFT + 18, 511), (PAGE_SHIFT + 9, 511), (PAGE_SHIFT, 511),
];

fn table_address(entry: u64) -> u64 {
    #[cfg(target_arch = "riscv64")]
    return ((entry >> 10) << 12) & TABLE_ADDRESS;
    #[cfg(not(target_arch = "riscv64"))]
    return entry & TABLE_ADDRESS;
}

pub(crate) unsafe fn mapped_user_range(root: PhysAddr, mut start: u64, end: u64) -> Option<u64> {
    while start < end {
        let mut table = root.as_u64();
        for &(shift, mask) in USER_PAGE_LEVELS {
            let entry = read_pte(table, ((start >> shift) & mask) as usize);
            let span = 1 << shift;
            let base = start & !(span - 1);
            if entry & PTE_PRESENT == 0 {
                start = base + span;
                break;
            }
            if shift == PAGE_SHIFT || is_block_desc(entry) {
                return Some(base);
            }
            table = table_address(entry);
        }
    }
    None
}

fn virt_indices(vaddr: u64) -> (usize, usize, usize, usize) {
    let pml4 = ((vaddr >> (PAGE_SHIFT + 27)) & 0x1FF) as usize;
    let pdpt = ((vaddr >> (PAGE_SHIFT + 18)) & 0x1FF) as usize;
    let pd   = ((vaddr >> (PAGE_SHIFT + 9)) & 0x1FF) as usize;
    let pt   = ((vaddr >> PAGE_SHIFT) & 0x1FF) as usize;
    (pml4, pdpt, pd, pt)
}

/// Map a single 4 KiB user page. Allocates intermediate page tables on
/// demand.
///
/// Intermediate entries may already contain huge (2 MiB or 1 GiB) mappings
/// inherited from GRUB.  A huge PDE cannot be used as a table pointer, so
/// replace it with a fresh, dedicated page table before writing the 4 KiB PTE.
#[cfg(not(any(target_arch = "x86", target_arch = "riscv64")))]
unsafe fn map_user_frame(
    pml4: PhysAddr,
    vaddr: u64,
    page: MappedPage,
    flags: u64,
) -> Option<()> {
    #[cfg(target_arch = "powerpc")]
    if !crate::userelf::ppc32_page_permissions(vaddr, flags & PTE_NX == 0, flags & PTE_WRITABLE != 0) {
        return None;
    }
    let (i4, i3, i2, i1) = virt_indices(vaddr);
    // x86_64: user space lives in the lower root half (entries 0..256),
    // 256.. is the kernel mirror.  loongarch64: the per-process root is
    // entirely user-controlled — the kernel runs inside the global DMW
    // direct-map windows and is never mapped here — so VSEG 0xF user
    // VAs legitimately land in root entries 256..512.
    #[cfg(target_arch = "loongarch64")]
    { if i4 >= 512 { return None; } }
    #[cfg(not(target_arch = "loongarch64"))]
    { if i4 >= 256 { return None; } }

    let pml4_base = pml4.as_u64();
    let pml4e = read_pte(pml4_base, i4);
    let pdpt_phys = if pml4e & PTE_PRESENT != 0 && !is_block_desc(pml4e) {
        pml4e & TABLE_ADDRESS
    } else {
        let new = alloc_pte_page(pml4)?;
        write_pte(pml4_base, i4, new | PTE_MID_FLAGS);
        new
    };

    let pdpte = read_pte(pdpt_phys, i3);
    let pd_phys = if (pdpte & PTE_PRESENT) != 0 && !is_block_desc(pdpte) {
        pdpte & TABLE_ADDRESS
    } else {
        // Allocate a fresh PD, replacing either a missing entry or a 1 GiB
        // huge-page entry.
        let new = alloc_pte_page(pml4)?;
        write_pte(pdpt_phys, i3, new | PTE_MID_FLAGS);
        new
    };

    let pde = read_pte(pd_phys, i2);
    let pt_phys = if (pde & PTE_PRESENT) != 0 && !is_block_desc(pde) {
        pde & TABLE_ADDRESS
    } else {
        // Allocate a fresh PT, replacing either a missing entry or a 2 MiB
        // huge-page entry.
        let new = alloc_pte_page(pml4)?;
        write_pte(pd_phys, i2, new | PTE_MID_FLAGS);
        new
    };

    let leaf_val = page.address().as_u64() | leaf_flags(flags);
    map_owned_page(pml4, pt_phys, i1, vaddr, page, leaf_val)
}

/// Sv39 variant: three table levels (root VA[38:30] → mid VA[29:21] →
/// leaf table VA[20:12]).  The root may hold kernel entries copied by
/// `copy_kernel_pml4_into`; user mappings must not replace kernel leaves.
#[cfg(target_arch = "riscv64")]
unsafe fn map_user_frame(
    pml4: PhysAddr,
    vaddr: u64,
    page: MappedPage,
    flags: u64,
) -> Option<()> {
    let root_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let mid_idx  = ((vaddr >> 21) & 0x1FF) as usize;
    let leaf_idx = ((vaddr >> 12) & 0x1FF) as usize;
    // Root indices 256.. hold the kernel's high-half direct map; user
    // mappings must stay below that.
    if root_idx >= 256 { return None; }

    let root_base = pml4.as_u64();
    let root_e = read_pte(root_base, root_idx);
    let mid_phys = if root_e & PTE_PRESENT != 0 {
        if is_block_desc(root_e) { return None; }
        // Sv39 PTE: PPN = PA >> 12, stored at bits [53:10].
        ((root_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000
    } else {
        let new = alloc_pte_page(pml4)?;
        write_pte(root_base, root_idx, ((new >> 12) << 10) | PTE_MID_FLAGS);
        new
    };

    let mid_e = read_pte(mid_phys, mid_idx);
    let leaf_phys = if mid_e & PTE_PRESENT != 0 {
        if is_block_desc(mid_e) { return None; }
        ((mid_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000
    } else {
        let new = alloc_pte_page(pml4)?;
        write_pte(mid_phys, mid_idx, ((new >> 12) << 10) | PTE_MID_FLAGS);
        new
    };

    const SV39_USER: u64 = 1 << 4;
    let old = read_pte(leaf_phys, leaf_idx);
    if old & (PTE_PRESENT | SV39_USER) == PTE_PRESENT { return None; }
    let descriptor = ((page.address().as_u64() >> 12) << 10) | leaf_flags(flags);
    map_owned_page(pml4, leaf_phys, leaf_idx, vaddr, page, descriptor)
}

#[cfg(target_arch = "x86")]
unsafe fn map_user_frame(root: PhysAddr, vaddr: u64, page: MappedPage, flags: u64) -> Option<()> {
    let paddr = page.address().as_u64();
    if !ia32_user_address(vaddr) || paddr > u32::MAX as u64 {
        return None;
    }
    let directory = root.as_u64();
    let slot = (vaddr >> 22) as usize;
    let descriptor = read_pte(directory, slot);
    let table = if descriptor & PTE_PRESENT == 0 {
        let table = alloc_pte_page(root)?;
        write_pte(directory, slot, table | PTE_MID_FLAGS);
        table
    } else {
        if descriptor & (PTE_PS | PTE_USER) != PTE_USER {
            return None;
        }
        descriptor & !0xfff
    };
    let index = ((vaddr >> 12) & 0x3ff) as usize;
    map_owned_page(root, table, index, vaddr, page, paddr | leaf_flags(flags))
}

#[cfg(target_arch = "x86")]
pub unsafe fn read_pte(table: u64, index: usize) -> u64 {
    u64::from((table as *const u32).add(index).read_volatile())
}

#[cfg(target_arch = "x86")]
pub unsafe fn write_pte(table: u64, index: usize, val: u64) {
    (table as *mut u32).add(index).write_volatile(val as u32);
}

#[cfg(not(target_arch = "x86"))]
pub unsafe fn read_pte(table: u64, index: usize) -> u64 {
    let ptr = crate::vm::boot_memory_virt(table).as_ptr::<u64>();
    core::ptr::read_volatile(ptr.add(index))
}

#[cfg(not(target_arch = "x86"))]
pub unsafe fn write_pte(table: u64, index: usize, val: u64) {
    let ptr = crate::vm::boot_memory_virt(table).as_u64() as *mut u64;
    core::ptr::write_volatile(ptr.add(index), val);
}

#[cfg(target_arch = "riscv64")]
unsafe fn copy_riscv_low_kernel_mapping(source: u64, root: PhysAddr) -> Option<()> {
    use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};

    const SV39_USER: u64 = 1 << 4;
    const MIDDLE_SHIFT: u32 = 21;
    let middle = alloc_pte_page(root)?;
    let block_page = |entry: u64, offset: u64| entry + ((offset >> PAGE_SHIFT) << 10);
    for middle_index in 0..512 {
        let base = (middle_index as u64) << MIDDLE_SHIFT;
        let entry = if is_block_desc(source) {
            block_page(source, base)
        } else {
            read_pte(table_address(source), middle_index)
        };
        if entry & PTE_PRESENT == 0 || entry & SV39_USER != 0 {
            continue;
        }
        let block = is_block_desc(entry);
        if block && !(base < IMAGE_LIMIT && TEXT_BASE < base + (1 << MIDDLE_SHIFT)) {
            write_pte(middle, middle_index, entry);
            continue;
        }
        let mut private_leaf = None;
        for leaf_index in 0..512 {
            let offset = (leaf_index as u64) << PAGE_SHIFT;
            let value = if block {
                if (TEXT_BASE..IMAGE_LIMIT).contains(&(base + offset)) {
                    continue;
                }
                block_page(entry, offset)
            } else {
                read_pte(table_address(entry), leaf_index)
            };
            if value & (PTE_PRESENT | SV39_USER) != PTE_PRESENT {
                continue;
            }
            let leaf = match private_leaf {
                Some(leaf) => leaf,
                None => {
                    let leaf = alloc_pte_page(root)?;
                    write_pte(middle, middle_index, ((leaf >> PAGE_SHIFT) << 10) | PTE_MID_FLAGS);
                    private_leaf = Some(leaf);
                    leaf
                }
            };
            write_pte(leaf, leaf_index, value);
        }
    }
    write_pte(root.as_u64(), 0, ((middle >> PAGE_SHIFT) << 10) | PTE_MID_FLAGS);
    Some(())
}

/// Copy the kernel PML4 mappings from the boot PML4 to the new PML4.
///
/// The kernel's low identity mapping (0..1 GiB, PDPT slot 0) is preserved so
/// kernel code, IDT, GDT, stacks and trap handlers remain addressable while
/// running in user mode.  A *new* PDPT page is created, and its slot 1 is
/// populated with a fresh PD reserved for the relocated user program
/// (USER_BASE = 1 GiB).  This avoids reusing GRUB's huge 2 MiB PDEs, which
/// would otherwise make `map_user_page` treat a huge mapping as a PT pointer.
/// The high canonical kernel mirror (PML4[256..511]) is copied verbatim.
#[cfg(not(any(target_arch = "x86", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64")))]
unsafe fn copy_kernel_pml4_into(new_pml4: PhysAddr) -> Option<()> {
    // Read the boot PML4 from the current root table.
    let boot_pml4: u64 = crate::plan9_arch::hal::mmu::cr3_read().as_u64();
    let boot = boot_pml4 & 0x000F_FFFF_FFFF_F000;
    let dst = new_pml4.as_u64();

    #[cfg(target_arch = "riscv64")]
    {
        // Sv39 root table. The boot root carries the kernel mappings at:
        //   * root index 0        — low-GiB device blocks and native image window
        //   * root indices 2..=5  — RAM identity blocks
        //   * root indices 256..  — the high-half direct-map window
        // Root indices 1..=255 cover the *user* region (exec images from
        // 1 GiB up, user stacks at the top of the lower canonical half).
        // Inherit only block descriptors there — the kernel's own RAM and
        // device identity maps — never a table pointer: inheriting the
        // parent's user mid-table would make the child share the parent's
        // mid/leaf tables, so the fork deep copy would land in the
        // parent's mappings, and a later exec in the child would remap
        // pages the parent is still running on.  Skipped slots stay empty,
        // so `map_user_page` builds the child fresh tables of its own.
        for i in 0..512usize {
            let v = read_pte(boot, i);
            if v & PTE_PRESENT == 0 {
                continue;
            }
            if i == 0 {
                copy_riscv_low_kernel_mapping(v, new_pml4)?;
                continue;
            }
            if i < 256 && !is_block_desc(v) {
                continue;
            }
            write_pte(dst, i, v);
        }
        Some(())
    }

    #[cfg(not(target_arch = "riscv64"))]
    {
    let boot_low = read_pte(boot, 0);
    if (boot_low & PTE_PRESENT) == 0 {
        return None;
    }

    // ------------------------------------------------------------------
    // aarch64: the boot root's L0[0] points at an L1 table whose entries
    // are 1 GiB *block* descriptors — the low Device window (PL011, GIC),
    // the RAM identity blocks, and the PCIe ECAM block.  Copy the whole
    // L1 table into a fresh table and link it with a proper table
    // descriptor (Valid + TABLE bit): the kernel keeps executing from its
    // identity mapping (kernel image, stacks, trap code) after the root
    // switch, and the ECAM stays reachable for run-time PCI access.
    // ------------------------------------------------------------------
    #[cfg(target_arch = "aarch64")]
    {
        let src_l1 = boot_low & 0x000F_FFFF_FFFF_F000;
        let new_l1 = alloc_pte_page(new_pml4)?;
        for i in 0..512usize {
            let v = read_pte(src_l1, i);
            if is_block_desc(v) {
                write_pte(new_l1, i, v);
            }
        }
        if native_text_available() {
            const BLOCK_SIZE: u64 = 1 << 21;
            const L1_BLOCK_ADDRESS: u64 = TABLE_ADDRESS & !((1 << 30) - 1);
            let native_slots = (crate::plan9native::IMAGE_LIMIT / BLOCK_SIZE) as usize;
            let low = read_pte(src_l1, 0);
            if low & PTE_PRESENT == 0 {
                return None;
            }
            let new_l2 = alloc_pte_page(new_pml4)?;
            for slot in native_slots..512 {
                let block = if is_block_desc(low) {
                    let address = (low & L1_BLOCK_ADDRESS) + slot as u64 * BLOCK_SIZE;
                    address | (low & !L1_BLOCK_ADDRESS)
                } else {
                    read_pte(low & TABLE_ADDRESS, slot)
                };
                if is_block_desc(block) {
                    write_pte(new_l2, slot, block);
                }
            }
            write_pte(new_l1, 0, new_l2 | PTE_MID_FLAGS);
        }
        write_pte(dst, 0, new_l1 | PTE_MID_FLAGS);
        Some(())
    }

    // ------------------------------------------------------------------
    // x86_64: keep the kernel's 0..1 GiB identity map (PDPT slot 0) but
    // do not reuse the boot PDPT page itself; slot 1 belongs to the user
    // image.
    // ------------------------------------------------------------------
    #[cfg(not(target_arch = "aarch64"))]
    {
        let boot_pdpt = boot_low & 0x000F_FFFF_FFFF_F000;
        let new_pdpt = alloc_pte_page(new_pml4)?;
        let low_pdpt0 = read_pte(boot_pdpt, 0);
        if (low_pdpt0 & PTE_PRESENT) == 0 {
            return None;
        }
        if native_text_available() {
            let kernel_pd = alloc_pte_page(new_pml4)?;
            use crate::plan9native::{IMAGE_LIMIT, SEGMENT_ALIGN, TEXT_BASE};
            let native_slots = (TEXT_BASE / SEGMENT_ALIGN) as usize..(IMAGE_LIMIT / SEGMENT_ALIGN) as usize;
            for slot in (0..512).filter(|slot| !native_slots.contains(slot)) {
                let entry = if is_block_desc(low_pdpt0) {
                    let block_address = TABLE_ADDRESS & !((1 << 30) - 1);
                    let address = (low_pdpt0 & block_address) + slot as u64 * SEGMENT_ALIGN;
                    address | (low_pdpt0 & !(block_address | PTE_USER))
                } else {
                    read_pte(low_pdpt0 & TABLE_ADDRESS, slot) & !PTE_USER
                };
                write_pte(kernel_pd, slot, entry);
            }
            write_pte(new_pdpt, 0, kernel_pd | PTE_MID_FLAGS);
        } else {
            write_pte(new_pdpt, 0, low_pdpt0);
        }

        // Preserve the boot kernel's PCI/MMIO mapping at PDPT slot 2
        // (0x80000000..0xBFFFFFFF).  Without this, the AHCI BAR at
        // 0x810c4000 is unavailable while a syscall runs in the user PML4,
        // and filesystem reads fault after user mode starts.
        let low_pdpt2 = read_pte(boot_pdpt, 2);
        if (low_pdpt2 & PTE_PRESENT) != 0 {
            write_pte(new_pdpt, 2, low_pdpt2);
        }

        // Dedicated PD for the user region 1..2 GiB.  Slot 1 is not inherited
        // from GRUB, so no huge 2 MiB PDEs can appear there.
        let new_pd = alloc_pte_page(new_pml4)?;
        write_pte(new_pdpt, 1, new_pd | PTE_PRESENT | PTE_WRITABLE | PTE_USER);

        write_pte(dst, 0, new_pdpt | PTE_PRESENT | PTE_WRITABLE | PTE_USER);

        // High-half kernel mirror.
        for i in 256..512 {
            let v = read_pte(boot, i);
            write_pte(dst, i, v);
        }
        Some(())
    }
    }
}

/// On LoongArch the kernel runs in global DMW windows; per-process page
/// tables contain only user mappings, installed on demand by `map_user_page`.
#[cfg(any(target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
unsafe fn copy_kernel_pml4_into(_new_pml4: PhysAddr) -> Option<()> {
    Some(())
}

/// Copy the parent's user-space mappings (virtual addresses >= USER_LOAD_BASE)
/// into a new child PML4.  Every mapped data page is copied to a fresh
/// physical frame, and new page-table pages are allocated for the child, so
/// exec/write in the child cannot modify the parent's image or stack.
#[cfg(target_arch = "x86")]
unsafe fn copy_kernel_pml4_into(root: PhysAddr) -> Option<()> {
    let current = plan9_arch::i386::mmu::cr3_read();
    plan9_arch::i386::paging::copy_kernel_mappings(root.as_u64(), current.as_u64());
    if native_text_available() {
        use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};
        let table = alloc_pte_page(root)?;
        for index in 0..1024 {
            let address = (index as u64) << PAGE_SHIFT;
            if !(TEXT_BASE..IMAGE_LIMIT).contains(&address) {
                write_pte(table, index, address | PTE_PRESENT | PTE_WRITABLE);
            }
        }
        write_pte(root.as_u64(), 0, table | PTE_MID_FLAGS);
    }
    Some(())
}

#[cfg(target_arch = "x86")]
pub unsafe fn copy_user_mappings(parent: &crate::proc::Proc, child: PhysAddr, share_elf: bool) -> Option<()> {
    let elf_start = (USER_LOAD_BASE >> 22) as usize;
    let elf_end = (USER_STACK_TOP >> 22) as usize;
    let native_start = native_text_available().then_some(0);
    for slot in native_start.into_iter().chain(elf_start..=elf_end) {
        let directory = read_pte(parent.mmupdb.as_u64(), slot);
        if directory & (PTE_PRESENT | PTE_USER | PTE_PS) != PTE_PRESENT | PTE_USER {
            continue;
        }
        let table = directory & !0xfff;
        for index in 0..1024 {
            let entry = read_pte(table, index);
            if entry & (PTE_PRESENT | PTE_USER) != PTE_PRESENT | PTE_USER {
                continue;
            }
            let vaddr = ((slot as u64) << 22) | ((index as u64) << 12);
            if crate::usersegment::is_attached(parent, vaddr) {
                continue;
            }
            if share_elf && vaddr < USER_STACK_FLOOR && entry & PTE_WRITABLE != 0 {
                share_user_page(parent.mmupdb, child, (table, index), vaddr, entry & 0xfff)?;
                continue;
            }
            let source = entry & !0xfff;
            let target = frame_alloc::frame_alloc()?.as_u64();
            core::ptr::copy_nonoverlapping(source as *const u8, target as *mut u8, PAGESIZE);
            if map_user_page(child, vaddr, target, entry & 0xfff).is_none() {
                let _ = crate::vm::free_frame(PhysAddr::new(target));
                return None;
            }
        }
    }
    Some(())
}

#[cfg(not(any(target_arch = "x86", target_arch = "riscv64")))]
pub unsafe fn copy_user_mappings(parent: &crate::proc::Proc, child_pml4: PhysAddr, share_elf: bool) -> Option<()> {
    let parent_pml4 = parent.mmupdb.as_u64();
    let page_size = PAGESIZE as usize;

    // x86_64/aarch64: root entries 256.. are the kernel mirror, user
    // space is the lower half.  loongarch64: the per-process root holds
    // ONLY user mappings (the kernel lives in the global DMW windows)
    // and VSEG 0xF user VAs occupy root entries 256..512, so the whole
    // root must be scanned.
    #[cfg(target_arch = "loongarch64")]
    let root_range = 0..512usize;
    #[cfg(not(target_arch = "loongarch64"))]
    let root_range = 0..256usize;
    for i4 in root_range {
        let pml4e = read_pte(parent_pml4, i4);
        if pml4e & PTE_PRESENT == 0 || is_block_desc(pml4e) {
            continue;
        }
        #[cfg(target_arch = "x86_64")]
        if pml4e & PTE_USER == 0 {
            continue;
        }
        let pdpt = pml4e & TABLE_ADDRESS;

        for i3 in 0..512usize {
            let pdpte = read_pte(pdpt, i3);
            if pdpte & PTE_PRESENT == 0 || is_block_desc(pdpte) {
                continue;
            }
            #[cfg(target_arch = "x86_64")]
            if pdpte & PTE_USER == 0 {
                continue;
            }
            let pd = pdpte & TABLE_ADDRESS;

            for i2 in 0..512usize {
                let pde = read_pte(pd, i2);
                if pde & PTE_PRESENT == 0 || is_block_desc(pde) {
                    continue;
                }
                #[cfg(target_arch = "x86_64")]
                if pde & PTE_USER == 0 {
                    continue;
                }
                let pt = pde & TABLE_ADDRESS;

                for i1 in 0..512usize {
                    let pte = read_pte(pt, i1);
                    if pte & PTE_PRESENT == 0 {
                        continue;
                    }
                    #[cfg(target_arch = "x86_64")]
                    if pte & PTE_USER == 0 {
                        continue;
                    }

                    let vaddr = ((i4 as u64) << (PAGE_SHIFT + 27))
                        | ((i3 as u64) << (PAGE_SHIFT + 18))
                        | ((i2 as u64) << (PAGE_SHIFT + 9))
                        | ((i1 as u64) << PAGE_SHIFT);
                    // loongarch64: the per-process root holds only user
                    // mappings (the kernel half lives in the global DMW
                    // windows), and the VSEG 0xF segment bits are implicit
                    // in the root slot index — so every entry found here
                    // is a user page and nothing is skipped.
                    #[cfg(target_arch = "aarch64")]
                    if pte & (1 << 6) == 0 {
                        continue;
                    }
                    #[cfg(target_arch = "loongarch64")]
                    let vaddr = vaddr | 0xffff_0000_0000_0000;
                    if crate::usersegment::is_attached(parent, vaddr) {
                        continue;
                    }

                    // Rebuild the x86-vocabulary caller flags from the
                    // *semantic* attributes of the parent descriptor.  On
                    // aarch64 the low 12 bits of a leaf PTE are Valid, leaf,
                    // AF, AP[2:1], SH and AttrIndx — NOT the x86 flag
                    // vocabulary that `map_user_page` expects.  Passing them
                    // through verbatim misreads AttrIndx bit 2 as "user" and
                    // drops the EL0 access bit, so forked children got
                    // supervisor-only stack pages and faulted on their first
                    // stack access.
                    #[cfg(target_arch = "aarch64")]
                    let flags = {
                        const AP_EL0: u64 = 1 << 6;
                        const AP_RDONLY: u64 = 1 << 7;
                        const UXN: u64 = 1 << 54;
                        let mut f: u64 = 1; // PRESENT
                        if pte & AP_EL0 != 0 {
                            f |= 1 << 2; // USER
                        }
                        if pte & AP_RDONLY != 0 {
                            f |= 1 << 7; // RDONLY
                        } else {
                            f |= 1 << 1; // WRITABLE
                        }
                        if pte & UXN != 0 {
                            f |= 1 << 63; // NX
                        }
                        f
                    };
                    #[cfg(target_arch = "loongarch64")]
                    let flags = (pte & (PAGESIZE as u64 - 1)) | ((pte & LOONGARCH_PTE_NX) << 1);
                    #[cfg(not(any(target_arch = "aarch64", target_arch = "loongarch64")))]
                    let flags = pte & ((PAGESIZE as u64 - 1) | PTE_NX);
                    if share_elf && vaddr < USER_STACK_FLOOR && flags & PTE_WRITABLE != 0 {
                        share_user_page(parent.mmupdb, child_pml4, (pt, i1), vaddr, flags)?;
                        continue;
                    }
                    let parent_frame = pte & TABLE_ADDRESS;

                    let new_frame = match frame_alloc::frame_alloc_zeroed() {
                        Some(f) => f,
                        None => return None,
                    };

                    let src = crate::vm::boot_memory_virt(parent_frame).as_ptr::<u8>();
                    let dst = crate::vm::boot_memory_virt(new_frame.as_u64()).as_u64() as *mut u8;
                    core::ptr::copy_nonoverlapping(src, dst, page_size);
                    #[cfg(target_arch = "aarch64")]
                    if flags & PTE_NX == 0 {
                        plan9_arch::aarch64::cpu::sync_text(dst as u64, page_size);
                    }
                    #[cfg(target_arch = "mips64")]
                    if flags & PTE_NX == 0 {
                        plan9_arch::mips64::cache::publish_text(dst as u64, page_size);
                    }
                    #[cfg(target_arch = "powerpc")]
                    if flags & PTE_NX == 0 {
                        plan9_arch::power32::cpu::sync_text(dst as u64, page_size);
                    }
                    #[cfg(target_arch = "powerpc64")]
                    if flags & PTE_NX == 0 {
                        plan9_arch::power64::cpu::sync_text(dst as u64, page_size);
                    }
                    #[cfg(target_arch = "sparc64")]
                    if flags & PTE_NX == 0 {
                        plan9_arch::sparc64::cpu::sync_text(dst as u64, page_size);
                    }

                    if map_user_page(child_pml4, vaddr, new_frame.as_u64(), flags).is_none() {
                        let _ = crate::vm::free_frame(new_frame);
                        return None;
                    }
                }
            }
        }
    }

    Some(())
}

/// Sv39 variant of `copy_user_mappings`: three table levels (root → mid →
/// leaf table), and the caller-flag vocabulary is rebuilt from the Sv39
/// leaf bits (V|R|W|X|U|A|D) so `map_user_page` → `leaf_flags` can
/// reconstruct an equivalent child descriptor.
#[cfg(target_arch = "riscv64")]
pub unsafe fn copy_user_mappings(parent: &crate::proc::Proc, child_pml4: PhysAddr, share_elf: bool) -> Option<()> {
    let parent_pml4 = parent.mmupdb.as_u64();
    let page_size = PAGESIZE as usize;

    for root_idx in 0..256usize {
        let root_e = read_pte(parent_pml4, root_idx);
        if root_e & PTE_PRESENT == 0 || is_block_desc(root_e) {
            continue;
        }
        // Sv39: a table entry's physical address is (PTE >> 10) << 12,
                // not a direct mask like the x86-64 vocabulary.
                let mid_table = ((root_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000;

        for mid_idx in 0..512usize {
            let mid_e = read_pte(mid_table, mid_idx);
            if mid_e & PTE_PRESENT == 0 || is_block_desc(mid_e) {
                continue;
            }
            let leaf_table = ((mid_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000;

            for leaf_idx in 0..512usize {
                let pte = read_pte(leaf_table, leaf_idx);
                const RSV_U: u64 = 1 << 4;
                if pte & PTE_PRESENT == 0 || pte & RSV_U == 0 {
                    continue;
                }

                let vaddr = ((root_idx as u64) << 30)
                    | ((mid_idx as u64) << 21)
                    | ((leaf_idx as u64) << 12);
                if crate::usersegment::is_attached(parent, vaddr) {
                    continue;
                }

                // Rebuild the x86-vocabulary caller flags from the Sv39
                // leaf descriptor: V|R|W|X|U|A|D (bits 0-4, 6, 7).
                const RSV_W: u64 = 1 << 2;
                const RSV_X: u64 = 1 << 3;
                let mut flags: u64 = PTE_PRESENT | PTE_USER;
                if pte & RSV_W != 0 {
                    flags |= 1 << 1; // WRITABLE
                } else {
                    flags |= 1 << 7; // RDONLY
                }
                if pte & RSV_X == 0 {
                    flags |= 1 << 63; // NX
                }
                if share_elf && vaddr < USER_STACK_FLOOR && flags & PTE_WRITABLE != 0 {
                    share_user_page(parent.mmupdb, child_pml4, (leaf_table, leaf_idx), vaddr, flags)?;
                    continue;
                }
                // Sv39 leaf PTE: frame PA = (PTE >> 10) << 12.
                let parent_frame = (pte >> 10) << 12;

                let new_frame = match frame_alloc::frame_alloc_zeroed() {
                    Some(f) => f,
                    None => return None,
                };

                let src = parent_frame as *const u8;
                let dst = new_frame.as_u64() as *mut u8;
                core::ptr::copy_nonoverlapping(src, dst, page_size);

                if map_user_page(child_pml4, vaddr, new_frame.as_u64(), flags).is_none() {
                    let _ = crate::vm::free_frame(new_frame);
                    return None;
                }
            }
        }
    }
    Some(())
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
            let phys = frame_alloc::frame_alloc_zeroed()?;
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
            #[cfg(target_arch = "aarch64")]
            if segment.executable {
                let address = crate::vm::boot_memory_virt(phys.as_u64()).as_u64();
                plan9_arch::aarch64::cpu::sync_text(address, PAGESIZE);
            }
            #[cfg(target_arch = "sparc64")]
            if segment.executable {
                plan9_arch::sparc64::cpu::sync_text(crate::vm::boot_memory_virt(phys.as_u64()).as_u64(), PAGESIZE);
            }
            #[cfg(target_arch = "mips64")]
            if flags & PTE_NX == 0 {
                let address = crate::vm::boot_memory_virt(phys.as_u64()).as_u64();
                plan9_arch::mips64::cache::publish_text(address, PAGESIZE as usize);
            }
            #[cfg(target_arch = "powerpc")]
            if flags & PTE_NX == 0 {
                plan9_arch::power32::cpu::sync_text(phys.as_u64(), PAGESIZE);
            }
            #[cfg(target_arch = "powerpc64")]
            if flags & PTE_NX == 0 {
                plan9_arch::power64::cpu::sync_text(phys.as_u64(), PAGESIZE as usize);
            }
            if map_user_page(pml4, cur_vaddr, phys.as_u64(), flags).is_none() {
                let _ = crate::vm::free_frame(phys);
                return None;
            }
            cur_vaddr += PAGESIZE as u64;
        }
    }

    Some(())
}
