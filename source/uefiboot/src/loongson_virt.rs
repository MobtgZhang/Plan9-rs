use core::ptr::{read_volatile, write_volatile};

use crate::EfiMemoryDescriptor;

const FW_CFG_SELECTOR: *mut u16 = 0x9000_0000_1008_0100 as *mut u16;
const FW_CFG_DATA: *const u8 = 0x9000_0000_1008_0108 as *const u8;
const FW_CFG_SIGNATURE: u16 = 0;
const FW_CFG_RAM_SIZE: u16 = 3;
const LOW_RAM_ALIAS: u64 = 0x1000_0000;
const HIGH_RAM_BASE: u64 = 0x8000_0000;
const PHYS_MASK: u64 = 0x0000_ffff_ffff_ffff;
const PAGE_BYTES: u64 = 4096;
const EFI_CONVENTIONAL_MEMORY: u32 = 7;

fn read_fw_cfg<const N: usize>(selector: u16) -> [u8; N] {
    // loongson3-virt uses a big-endian MMIO selector and sequential data bytes.
    unsafe {
        write_volatile(FW_CFG_SELECTOR, selector.to_be());
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::array::from_fn(|_| read_volatile(FW_CFG_DATA))
    }
}

pub(crate) fn installed_memory() -> Option<u64> {
    if read_fw_cfg::<4>(FW_CFG_SIGNATURE) != *b"QEMU" {
        return None;
    }
    let size = u64::from_le_bytes(read_fw_cfg(FW_CFG_RAM_SIZE));
    let end = HIGH_RAM_BASE.checked_add(size)?;
    (size != 0 && size.is_multiple_of(PAGE_BYTES) && end - 1 <= PHYS_MASK).then_some(size)
}

/// Older loongson3-virt UEFI gives the OS only the 256 MiB low RAM window.
/// QEMU maps all RAM at HIGH_RAM_BASE and mirrors its first 256 MiB at zero.
pub(crate) fn additional_memory(map: &[EfiMemoryDescriptor]) -> Option<EfiMemoryDescriptor> {
    let start = HIGH_RAM_BASE + LOW_RAM_ALIAS;
    let end = HIGH_RAM_BASE.checked_add(installed_memory()?)?;
    if start >= end {
        return None;
    }
    // Prefer any firmware-reported extent in the high window. Never assign
    // pages to both the low allocator and the physical alias.
    for descriptor in map {
        let base = descriptor.phys_start & PHYS_MASK;
        let limit = base.checked_add(descriptor.pages.checked_mul(PAGE_BYTES)?)?;
        if base < end && limit > start {
            return None;
        }
    }
    Some(EfiMemoryDescriptor {
        kind: EFI_CONVENTIONAL_MEMORY,
        _pad: 0,
        phys_start: start,
        virt_start: 0,
        pages: (end - start) / PAGE_BYTES,
        attribute: 0,
    })
}
