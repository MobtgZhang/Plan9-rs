//! User page-table layouts, descriptor encodings, and address translation.

use plan9_arch::hal::paging::PAGESIZE;
use plan9_common::types::PhysAddr;

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
use crate::init_loader::native_text_available;

#[cfg(target_arch = "x86")]
pub(crate) fn ia32_user_address(address: u64) -> bool {
    use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};
    (crate::USER_BASE..USER_STACK_TOP).contains(&address)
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

// PPC32 reserves the first user segment register for executable mappings.
#[cfg(target_arch = "powerpc")]
pub(crate) const ELF_DATA_BASE: u64 = 0x5000_0000;
#[cfg(not(target_arch = "powerpc"))]
pub(crate) const ELF_DATA_BASE: u64 = crate::USER_BASE;

// IA32's low native image area is available only for explicit placements.
#[cfg(target_arch = "x86")]
pub(crate) const AUTO_SEGMENT_BASE: u64 = crate::USER_BASE;
#[cfg(not(target_arch = "x86"))]
pub(crate) const AUTO_SEGMENT_BASE: u64 = 0;

pub(crate) fn segment_limit(_native: bool, _base: u64, stack_floor: u64) -> u64 {
    #[cfg(any(target_arch = "x86", target_arch = "sparc64"))]
    if _native && _base < crate::USER_BASE {
        return stack_floor.min(crate::plan9native::IMAGE_LIMIT);
    }
    stack_floor
}

/// PTE flag bits used here.
pub(crate) const PTE_PRESENT:  u64 = 1 << 0;
pub(crate) const PTE_WRITABLE: u64 = 1 << 1;
pub(crate) const PTE_USER:     u64 = 1 << 2;
const PTE_PS:       u64 = 1 << 7;   // 2 MiB / 1 GiB huge-page bit
pub(crate) const PTE_NX: u64 = 1 << 63;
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
pub(crate) const PTE_RDONLY:   u64 = 1 << 7;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const PTE_RDONLY:   u64 = 0;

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
            f |= 1 << 62;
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

pub(crate) fn user_entry(address: PhysAddr, flags: u64) -> u64 {
    let address = address.as_u64();
    #[cfg(target_arch = "riscv64")]
    let address = (address >> 12) << 10;
    address | leaf_flags(flags)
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
pub(crate) unsafe fn leaf_slot(
    pml4: PhysAddr,
    vaddr: u64,
    _page: Option<PhysAddr>,
    _flags: u64,
    mut alloc_table: impl FnMut() -> Option<u64>,
) -> Option<(u64, usize)> {
    #[cfg(target_arch = "powerpc")]
    if !crate::userelf::ppc32_page_permissions(vaddr, _flags & PTE_NX == 0, _flags & PTE_WRITABLE != 0) {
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
        let new = alloc_table()?;
        write_pte(pml4_base, i4, new | PTE_MID_FLAGS);
        new
    };

    let pdpte = read_pte(pdpt_phys, i3);
    let pd_phys = if (pdpte & PTE_PRESENT) != 0 && !is_block_desc(pdpte) {
        pdpte & TABLE_ADDRESS
    } else {
        // Allocate a fresh PD, replacing either a missing entry or a 1 GiB
        // huge-page entry.
        let new = alloc_table()?;
        write_pte(pdpt_phys, i3, new | PTE_MID_FLAGS);
        new
    };

    let pde = read_pte(pd_phys, i2);
    let pt_phys = if (pde & PTE_PRESENT) != 0 && !is_block_desc(pde) {
        pde & TABLE_ADDRESS
    } else {
        // Allocate a fresh PT, replacing either a missing entry or a 2 MiB
        // huge-page entry.
        let new = alloc_table()?;
        write_pte(pd_phys, i2, new | PTE_MID_FLAGS);
        new
    };

    Some((pt_phys, i1))
}

/// Sv39 variant: three table levels (root VA[38:30] → mid VA[29:21] →
/// leaf table VA[20:12]).  The root may hold kernel entries copied by
/// `populate_user_root`; user mappings must not replace kernel leaves.
#[cfg(target_arch = "riscv64")]
pub(crate) unsafe fn leaf_slot(
    pml4: PhysAddr,
    vaddr: u64,
    _page: Option<PhysAddr>,
    _flags: u64,
    mut alloc_table: impl FnMut() -> Option<u64>,
) -> Option<(u64, usize)> {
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
        let new = alloc_table()?;
        write_pte(root_base, root_idx, ((new >> 12) << 10) | PTE_MID_FLAGS);
        new
    };

    let mid_e = read_pte(mid_phys, mid_idx);
    let leaf_phys = if mid_e & PTE_PRESENT != 0 {
        if is_block_desc(mid_e) { return None; }
        ((mid_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000
    } else {
        let new = alloc_table()?;
        write_pte(mid_phys, mid_idx, ((new >> 12) << 10) | PTE_MID_FLAGS);
        new
    };

    const SV39_USER: u64 = 1 << 4;
    let old = read_pte(leaf_phys, leaf_idx);
    if old & (PTE_PRESENT | SV39_USER) == PTE_PRESENT { return None; }
    Some((leaf_phys, leaf_idx))
}

#[cfg(target_arch = "x86")]
pub(crate) unsafe fn leaf_slot(
    root: PhysAddr,
    vaddr: u64,
    page: Option<PhysAddr>,
    _flags: u64,
    mut alloc_table: impl FnMut() -> Option<u64>,
) -> Option<(u64, usize)> {
    if !ia32_user_address(vaddr) || page.is_some_and(|page| page.as_u64() > u32::MAX as u64) {
        return None;
    }
    let directory = root.as_u64();
    let slot = (vaddr >> 22) as usize;
    let descriptor = read_pte(directory, slot);
    let table = if descriptor & PTE_PRESENT == 0 {
        let table = alloc_table()?;
        write_pte(directory, slot, table | PTE_MID_FLAGS);
        table
    } else {
        if descriptor & (PTE_PS | PTE_USER) != PTE_USER {
            return None;
        }
        descriptor & !0xfff
    };
    let index = ((vaddr >> 12) & 0x3ff) as usize;
    Some((table, index))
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

/// Publish a leaf entry before the caller can release the previous frame.
pub(crate) unsafe fn install_leaf(root: PhysAddr, address: u64, table: u64, index: usize, entry: u64, replace: bool) {
    let changed = replace && read_pte(table, index) != entry;
    #[cfg(target_arch = "aarch64")]
    if changed {
        write_pte(table, index, 0);
        super::invalidate_user_page(root, address);
    }
    write_pte(table, index, entry);
    #[cfg(not(target_arch = "aarch64"))]
    if changed {
        super::invalidate_user_page(root, address);
    }
}

#[cfg(target_arch = "riscv64")]
unsafe fn copy_riscv_low_kernel_mapping(
    source: u64,
    root: PhysAddr,
    alloc_table: &mut impl FnMut() -> Option<u64>,
) -> Option<()> {
    use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};

    const SV39_USER: u64 = 1 << 4;
    const MIDDLE_SHIFT: u32 = 21;
    let middle = alloc_table()?;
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
                    let leaf = alloc_table()?;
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
pub(crate) unsafe fn populate_user_root(
    new_pml4: PhysAddr,
    mut alloc_table: impl FnMut() -> Option<u64>,
) -> Option<()> {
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
                copy_riscv_low_kernel_mapping(v, new_pml4, &mut alloc_table)?;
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
        let new_l1 = alloc_table()?;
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
            let new_l2 = alloc_table()?;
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
        let new_pdpt = alloc_table()?;
        let low_pdpt0 = read_pte(boot_pdpt, 0);
        if (low_pdpt0 & PTE_PRESENT) == 0 {
            return None;
        }
        if native_text_available() {
            let kernel_pd = alloc_table()?;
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
        let new_pd = alloc_table()?;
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
pub(crate) unsafe fn populate_user_root(
    _new_pml4: PhysAddr,
    _alloc_table: impl FnMut() -> Option<u64>,
) -> Option<()> {
    Some(())
}

/// Reuse the supervisor mappings in each IA32 address space.
#[cfg(target_arch = "x86")]
pub(crate) unsafe fn populate_user_root(
    root: PhysAddr,
    mut alloc_table: impl FnMut() -> Option<u64>,
) -> Option<()> {
    let current = plan9_arch::i386::mmu::cr3_read();
    plan9_arch::i386::paging::copy_kernel_mappings(root.as_u64(), current.as_u64());
    if native_text_available() {
        use crate::plan9native::{IMAGE_LIMIT, TEXT_BASE};
        let table = alloc_table()?;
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

/// Check if an address is in user space
pub(crate) fn is_user_addr(addr: u64) -> bool {
    // loongarch64: user space is VSEG 0xF (bits [63:60] == 0xF) — see
    // init_loader's USER_LOAD_BASE.
    #[cfg(target_arch = "loongarch64")]
    {
        (addr >> 60) == 0xF
    }
    // User space is 0x0 to 0x7FFFFFFFFFFF
    #[cfg(target_arch = "riscv64")]
    {
        addr < 1 << 38
    }
    #[cfg(target_arch = "mips64")]
    {
        addr <= plan9_arch::hal::paging::USER_VIRT_END
    }
    #[cfg(target_arch = "powerpc")]
    {
        (crate::USER_BASE..USER_STACK_TOP).contains(&addr)
    }
    #[cfg(not(any(target_arch = "loongarch64", target_arch = "riscv64", target_arch = "mips64", target_arch = "powerpc")))]
    {
        addr < 0x8000_0000_0000
    }
}

/// Translate a user virtual address through a process PML4 to a
/// physical address (0 if unmapped).  Used by exec to validate that the
/// new image and stack are really mapped before returning to user mode.
///
/// aarch64 note: block descriptors are detected by `bit0=1 && bit1=0`
/// (table descriptors have bits[1:0]=0b11), not by the x86 PS bit.
pub(crate) unsafe fn translate_user_paddr(pml4_phys: u64, vaddr: u64) -> u64 {
    translate_user_page(pml4_phys, vaddr, false)
}

fn user_leaf(entry: u64, writable: bool) -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
    let allowed = entry & 4 != 0 && (!writable || entry & 2 != 0);
    #[cfg(target_arch = "aarch64")]
    let allowed = entry & (1 << 6) != 0 && (!writable || entry & (1 << 7) == 0);
    #[cfg(target_arch = "loongarch64")]
    let allowed = entry & (3 << 2) == (3 << 2) && entry & (1 << 61) == 0 && (!writable || entry & 2 != 0);
    #[cfg(target_arch = "riscv64")]
    let allowed = entry & 0x12 == 0x12 && (!writable || entry & 4 != 0);
    allowed
}

#[cfg(target_arch = "x86")]
pub(crate) unsafe fn translate_user_page(root: u64, vaddr: u64, writable: bool) -> u64 {
    use plan9_arch::i386::paging::walk_page_table_entry;
    use plan9_common::types::{PhysAddr, VirtAddr};
    if !ia32_user_address(vaddr) {
        return 0;
    }
    walk_page_table_entry(PhysAddr::new(root), VirtAddr::new(vaddr))
        .filter(|entry| entry.flags().is_user() && (!writable || entry.flags().is_writable()))
        .map_or(0, |entry| entry.addr().as_u64() | (vaddr & 0xfff))
}

#[cfg(target_arch = "sparc64")]
pub(crate) unsafe fn translate_user_page(root: u64, vaddr: u64, writable: bool) -> u64 {
    use plan9_arch::sparc64::paging::walk_page_table_entry;
    use plan9_common::types::{PhysAddr, VirtAddr};
    let valid = (crate::USER_BASE..USER_STACK_TOP).contains(&vaddr)
        || (crate::plan9native::TEXT_BASE..crate::plan9native::IMAGE_LIMIT).contains(&vaddr);
    if root == 0 || !valid { return 0; }
    walk_page_table_entry(PhysAddr::new(root), VirtAddr::new(vaddr))
        .filter(|entry| user_leaf(entry.flags().bits(), writable))
        .map_or(0, |entry| entry.addr().as_u64() | (vaddr & (PAGESIZE as u64 - 1)))
}

#[cfg(not(any(target_arch = "x86", target_arch = "riscv64", target_arch = "sparc64")))]
pub(crate) unsafe fn translate_user_page(pml4_phys: u64, vaddr: u64, writable: bool) -> u64 {
    #[cfg(target_arch = "powerpc")]
    if pml4_phys == 0 || !is_user_addr(vaddr) {
        return 0;
    }
    const PRESENT: u64 = 1;
    #[cfg(target_arch = "aarch64")]
    const PS: u64 = 0; // unused on aarch64; block test below
    #[cfg(not(target_arch = "aarch64"))]
    const PS: u64 = 1 << 7;
    #[cfg(target_arch = "aarch64")]
    #[inline]
    fn is_block(e: u64) -> bool {
        e & 1 != 0 && e & 2 == 0
    }
    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn is_block(e: u64) -> bool {
        e & (1 << 7) != 0
    }
    let mask = 0x000F_FFFF_FFFF_F000;
    let i4 = ((vaddr >> 39) & 0x1FF) as usize;
    let i3 = ((vaddr >> 30) & 0x1FF) as usize;
    let i2 = ((vaddr >> 21) & 0x1FF) as usize;
    let i1 = ((vaddr >> 12) & 0x1FF) as usize;
    let table_valid = |entry| {
        entry & PRESENT != 0 && (!cfg!(target_arch = "x86_64") || user_leaf(entry, writable))
    };
    let leaf = |entry, offset| if user_leaf(entry, writable) { (entry & mask) + offset } else { 0 };

    let pml4e = read_pte(pml4_phys, i4);
    if !table_valid(pml4e) { return 0; }
    #[cfg(target_arch = "aarch64")]
    if is_block(pml4e) {
        // L0-level 512 GiB block (never created, but be consistent).
        return leaf(pml4e, vaddr & 0x7F_FFFF_FFFF);
    }
    let pdpt = pml4e & mask;
    let pdpte = read_pte(pdpt, i3);
    if !table_valid(pdpte) { return 0; }
    if is_block(pdpte) {
        return leaf(pdpte, vaddr & 0x3FFF_FFFF);
    }
    let pd = pdpte & mask;
    let pde = read_pte(pd, i2);
    if !table_valid(pde) { return 0; }
    if is_block(pde) {
        return leaf(pde, vaddr & 0x1F_FFFF);
    }
    let pt = pde & mask;
    let pte = read_pte(pt, i1);
    if pte & PRESENT == 0 { return 0; }
    leaf(pte, vaddr & 0xFFF)
}

/// Sv39 variant: root → mid → leaf table.  A block descriptor (R/W/X set)
/// at any level is a huge mapping; the loader never creates those for the
/// user image, but 1 GiB blocks inherited in the kernel half are possible —
/// those addresses are never translated here (user VA only).
#[cfg(target_arch = "riscv64")]
pub(crate) unsafe fn translate_user_page(pml4_phys: u64, vaddr: u64, writable: bool) -> u64 {
    const PRESENT: u64 = 1;
    // R|W|X — a leaf (block) descriptor has any of these set.
    const R_WX: u64 = (1 << 1) | (1 << 2) | (1 << 3);
    let root_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let mid_idx  = ((vaddr >> 21) & 0x1FF) as usize;
    let leaf_idx = ((vaddr >> 12) & 0x1FF) as usize;
    let leaf = |entry, offset| {
        if user_leaf(entry, writable) { (((entry >> 10) << 12) & 0x000F_FFFF_FFFF_F000) + offset } else { 0 }
    };

    let root_e = read_pte(pml4_phys, root_idx);
    if root_e & PRESENT == 0 { return 0; }
    if root_e & R_WX != 0 {
        // 1 GiB block.
        return leaf(root_e, vaddr & 0x3FFF_FFFF);
    }
    let mid_table = ((root_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000;
    let mid_e = read_pte(mid_table, mid_idx);
    if mid_e & PRESENT == 0 { return 0; }
    if mid_e & R_WX != 0 {
        // 2 MiB block.
        return leaf(mid_e, vaddr & 0x1F_FFFF);
    }
    let leaf_table = ((mid_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000;
    let pte = read_pte(leaf_table, leaf_idx);
    if pte & PRESENT == 0 { return 0; }
    leaf(pte, vaddr & 0xFFF)
}

