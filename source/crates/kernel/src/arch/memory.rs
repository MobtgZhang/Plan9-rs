//! Boot memory limits and physical device mappings for the active platform.

use plan9_arch::hal::paging::PAGE_SHIFT;
#[cfg(target_arch = "x86_64")]
use plan9_arch::hal::paging::PHYS_MEMORY_VIRT;
#[cfg(not(any(target_arch = "loongarch64", target_arch = "mips64")))]
use plan9_common::types::PhysAddr;
use plan9_common::types::VirtAddr;

use crate::serial;
#[cfg(not(any(target_arch = "x86_64", target_arch = "loongarch64", target_arch = "mips64")))]
use crate::vm::phys_to_virt;

/// These pools must stay accessible under the boot and process page tables.
pub(crate) fn frame_limit() -> u64 {
    #[cfg(target_arch = "x86")]
    return crate::USER_BASE;
    #[cfg(target_arch = "x86_64")]
    return PHYS_MAP_LIMIT;
    #[cfg(target_arch = "aarch64")]
    return plan9_arch::aarch64::MAPPED_PHYS_END;
    #[cfg(target_arch = "riscv64")]
    return plan9_arch::riscv64::MAPPED_PHYS_END;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
    return u64::MAX;
}

/// Access a physical address supplied by the boot loader.
pub fn boot_memory_virt(address: u64) -> VirtAddr {
    #[cfg(target_arch = "x86_64")]
    let address = PHYS_MEMORY_VIRT | address;
    #[cfg(target_arch = "mips64")]
    let address = plan9_arch::mips64::mmu::firmware_pointer(address);
    VirtAddr::new(address)
}

/// Read x86 firmware tables during boot, before starting secondary CPUs.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) unsafe fn copy_boot_physical(address: u64, output: &mut [u8]) -> Option<()> {
    #[cfg(target_arch = "x86")]
    return super::ia32::copy_boot_physical(address, output);
    #[cfg(target_arch = "x86_64")]
    {
        if address.checked_add(output.len() as u64)? > PHYS_MAP_LIMIT {
            return None;
        }
        core::ptr::copy_nonoverlapping(
            boot_memory_virt(address).as_u64() as *const u8,
            output.as_mut_ptr(),
            output.len(),
        );
        Some(())
    }
}

/// Phys-map windows served by the kernel's own page table (see
/// `init_kernel_page_table`): each is a PML4 slot backed by a PDPT of
/// 1 GiB huge pages, so `window | phys` translates directly to `phys`
/// for any address below 512 GiB.
#[cfg(target_arch = "x86_64")]
const PHYS_MAP_9000: u64 = 0xFFFF_9000_0000_0000; // MMIO window (UC)
#[cfg(target_arch = "x86_64")]
const PHYS_MAP_LIMIT: u64 = 512 << 30; // PDPT covers 512 GiB
#[cfg(target_arch = "x86_64")]
const MMIO_MAP_LIMIT: u64 = 2 * PHYS_MAP_LIMIT;

/// PML4 slot indices for the phys-map windows (bits 47:39 of the VA).
#[cfg(target_arch = "x86_64")]
const PML4_IDX_8800: usize = 272; // 0xFFFF_8800_0000_0000 >> 39 & 0x1FF
#[cfg(target_arch = "x86_64")]
const PML4_IDX_9000: usize = 288; // 0xFFFF_9000_0000_0000 >> 39 & 0x1FF

/// Build a kernel-owned PML4 and switch to it.
///
/// The firmware (OVMF) hands us a page table whose pages are mapped
/// READ-ONLY, so we cannot install MMIO mappings by appending entries to
/// it — the write faults with a write-protection violation (QEMU: #PF
/// e=3, CR2 inside the firmware page-table page).  Instead we create our
/// own PML4:
///
///   * PML4[0]   -> own PDPT, PDPT[0] = 1 GiB identity huge page (RW, WB),
///                  covering everything the kernel itself runs in.
///   * PML4[272] -> own PDPT of 1 GiB huge pages (RW, WB) serving the
///                  0xFFFF_8800 phys_to_virt window (normal RAM access).
///   * PML4[288] -> own PDPT of 1 GiB huge pages (RW, PCD=UC) serving
///                  the 0xFFFF_9000 MMIO window.
///   * every other non-zero PML4 entry is copied verbatim from the
///     firmware table (e.g. the GOP framebuffer window at PML4[511]),
///     which we use but never modify.
///
/// The firmware's entries are only *read* (through the low 1 GiB identity
/// mapping, still live until we switch CR3), so the read-only protection
/// does not matter.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn init_kernel_page_table() {
    #[repr(C, align(4096))]
    struct Table([u64; 512]);
    static mut ROOT: Table = Table([0; 512]);
    static mut IDENTITY: Table = Table([0; 512]);
    static mut RAM: Table = Table([0; 512]);
    static mut MMIO: Table = Table([0; 512]);
    static mut MMIO_HIGH: Table = Table([0; 512]);

    let pml4 = &raw mut ROOT as u64;
    let pdpt_low = &raw mut IDENTITY as u64;
    let pdpt_ram = &raw mut RAM as u64;
    let pdpt_mmio = &raw mut MMIO as u64;
    let pdpt_mmio_high = &raw mut MMIO_HIGH as u64;

    // The boot root identity-maps physical addresses used directly by the
    // platform discovery code. Process roots inherit the low kernel and
    // PCI windows while the high direct map provides access to all frames.
    core::ptr::write_volatile(pml4 as *mut u64, pdpt_low | 0x3u64);
    for i in 0..512usize {
        core::ptr::write_volatile(
            (pdpt_low as *mut u64).add(i),
            ((i as u64) << 30) | 0x83u64, // 1 GiB huge page, P | RW | PS, WB
        );
    }

    // PDPT for the phys_to_virt window: entry i maps [i*1GiB, (i+1)*1GiB)
    // as a WB huge page — 0x83 = P | RW | PS with PWT/PCD clear (WB).
    for i in 0..512usize {
        core::ptr::write_volatile(
            (pdpt_ram as *mut u64).add(i),
            ((i as u64) << 30) | 0x83u64,
        );
    }
    core::ptr::write_volatile((pml4 as *mut u64).add(PML4_IDX_8800), pdpt_ram | 0x3u64);

    // PDPT for the MMIO window: same layout but with PCD (uncacheable)
    // set — 0x93 = P | RW | PS | PCD.
    for i in 0..512usize {
        core::ptr::write_volatile(
            (pdpt_mmio as *mut u64).add(i),
            ((i as u64) << 30) | 0x93u64,
        );
        core::ptr::write_volatile(
            (pdpt_mmio_high as *mut u64).add(i),
            (PHYS_MAP_LIMIT + ((i as u64) << 30)) | 0x93u64,
        );
    }
    core::ptr::write_volatile((pml4 as *mut u64).add(PML4_IDX_9000), pdpt_mmio | 0x3u64);
    core::ptr::write_volatile((pml4 as *mut u64).add(PML4_IDX_9000 + 1), pdpt_mmio_high | 0x3u64);

    // Copy the firmware's remaining PML4 entries (GOP framebuffer window,
    // any firmware-reserved higher mappings).  Reading the firmware PML4
    // is fine: it is identity-mapped in the low 1 GiB and we only read.
    let old_cr3 = crate::plan9_arch::hal::mmu::cr3_read().as_u64() & 0x000F_FFFF_FFFF_F000;
    for i in 0..512usize {
        if i == 0 || i == PML4_IDX_8800 || (PML4_IDX_9000..=PML4_IDX_9000 + 1).contains(&i) {
            continue;
        }
        let v = core::ptr::read_volatile((old_cr3 as *const u64).add(i));
        if v != 0 {
            core::ptr::write_volatile((pml4 as *mut u64).add(i), v);
        }
    }

    serial::put_bytes(b"[vm] kernel page table installed, pml4=");
    serial::put_hex_u64(pml4);
    serial::put_bytes(b" (was ");
    serial::put_hex_u64(old_cr3);
    serial::put_bytes(b")\n");

    // Switch CR3 (also flushes the whole TLB).
    crate::plan9_arch::hal::mmu::cr3_write(PhysAddr::new(pml4));
}

/// Map a physical address range into kernel virtual memory.
///
/// x86_64: with the kernel-owned page table (see `init_kernel_page_table`)
/// the phys-map windows are direct 1 GiB huge-page translations, so this is a
/// pure address computation for any physical address below 1 TiB.
///
/// aarch64/riscv64/loongarch64: the kernel's TTBR1/PGD direct-map window
/// (`PHYS_MEMORY_VIRT`) covers physical RAM, and the firmware hands us the
/// framebuffer inside RAM, so this is likewise a pure address computation.
///
/// Returns the kernel virtual address of `phys`, or null on failure.
///
/// # Safety
/// Must be called after the frame allocator is initialised.  The mapping
/// is uncacheable (PCD), which is what MMIO and framebuffers want.
pub unsafe fn map_phys_range(phys: u64, size: u64) -> *mut u8 {
    serial::put_bytes(b"[map_phys_range] phys=");
    serial::put_hex_u64(phys);
    serial::put_bytes(b" size=");
    serial::put_hex_u64(size);
    serial::put_bytes(b"\n");

    let page_size: u64 = 1u64 << PAGE_SHIFT;
    let phys_aligned = phys & !(page_size - 1);
    let Some(end) = phys.checked_add(size).and_then(|end| end.checked_add(page_size - 1)) else {
        return core::ptr::null_mut();
    };
    let end = end & !(page_size - 1);

    #[cfg(target_arch = "x86")]
    if phys_aligned < 0x8000_0000 && end > crate::USER_BASE {
        return core::ptr::null_mut();
    }

    #[cfg(target_arch = "x86_64")]
    {
        if phys_aligned >= MMIO_MAP_LIMIT || end > MMIO_MAP_LIMIT {
            serial::put_bytes(b"[map_phys_range] FAILED: phys outside 1TiB window\n");
            return core::ptr::null_mut();
        }

        let base_virt = PHYS_MAP_9000 + phys_aligned;
        let result_virt = base_virt + (phys - phys_aligned);
        serial::put_bytes(b"[map_phys_range] DONE, virt=");
        serial::put_hex_u64(result_virt);
        serial::put_bytes(b"\n");
        return result_virt as *mut u8;
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        // Firmware framebuffers and PCI MMIO below the direct-map limit
        // are reachable through the existing mappings.
        let direct_map_limit = {
            #[cfg(target_arch = "aarch64")]
            { crate::plan9_arch::aarch64::MAPPED_PHYS_END }
            #[cfg(target_arch = "riscv64")]
            { crate::plan9_arch::riscv64::MAPPED_PHYS_END }
            #[cfg(target_arch = "loongarch64")]
            { u64::MAX }
            #[cfg(target_arch = "mips64")]
            { u64::MAX }
            #[cfg(target_arch = "sparc64")]
            { u64::MAX }
            #[cfg(target_arch = "powerpc64")]
            { u64::MAX }
            #[cfg(any(target_arch = "x86", target_arch = "powerpc"))]
            { 1u64 << 32 }
        };
        if end > direct_map_limit {
            #[cfg(target_arch = "riscv64")]
            if crate::plan9_arch::riscv64::map_boot_mmio(phys_aligned.max(direct_map_limit), end) {
                return phys_to_virt(PhysAddr::new(phys)).as_u64() as *mut u8;
            }
            serial::put_bytes(b"[map_phys_range] FAILED: phys outside direct map\n");
            return core::ptr::null_mut();
        }
        #[cfg(any(target_arch = "loongarch64", target_arch = "mips64"))]
        let base_virt = crate::plan9_arch::hal::mmu::mmio_phys_to_virt(phys_aligned);
        #[cfg(not(any(target_arch = "loongarch64", target_arch = "mips64")))]
        let base_virt = phys_to_virt(PhysAddr::new(phys_aligned)).as_u64();
        let result_virt = base_virt + (phys - phys_aligned);
        serial::put_bytes(b"[map_phys_range] DONE, virt=");
        serial::put_hex_u64(result_virt);
        serial::put_bytes(b"\n");
        return result_virt as *mut u8;
    }
}
