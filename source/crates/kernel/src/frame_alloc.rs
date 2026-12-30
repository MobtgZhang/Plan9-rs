//! Initialize the physical frame pools from firmware-described usable RAM.

use alloc::vec::Vec;
use core::ops::Range;
use plan9_common::error::{Error, Result};
use plan9_common::types::{PhysAddr, VirtAddr};

use crate::entry::BootInfo;
use crate::plan9_arch::hal::paging::PAGESIZE;
use crate::{heap, serial, vm};

const PAGE: u64 = PAGESIZE as u64;
const MIN_HEAP_BYTES: u64 = 8 * 1024 * 1024;
const MAX_HEAP_BYTES: u64 = 64 * 1024 * 1024;

extern "C" {
    static _kernel_start: u8;
    static _kernel_end: u8;
    static _bootstack_bottom: u8;
    static _bootstack_top: u8;
}

fn merge(ranges: &mut Vec<Range<u64>>) {
    ranges.sort_unstable_by_key(|range| range.start);
    ranges.dedup_by(|next, current| {
        if next.start <= current.end {
            current.end = current.end.max(next.end);
            true
        } else {
            false
        }
    });
}

fn usable_pages(ram: &[Range<u64>], reserved: &[Range<u64>]) -> Result<Vec<Range<u64>>> {
    let mut result = Vec::new();
    // Both inputs contain sorted, coalesced ranges. A reservation can add
    // at most one fragment to the input.
    result.try_reserve_exact(ram.len() + reserved.len()).map_err(|_| Error::Enomem)?;
    let mut push = |start: u64, end: u64| {
        let Some(start) = start.checked_next_multiple_of(PAGE) else { return };
        let end = end & !(PAGE - 1);
        if start < end {
            result.push(start..end);
        }
    };
    let mut holes = reserved.iter().peekable();
    for range in ram {
        let mut start = range.start;
        while let Some(hole) = holes.peek() {
            if hole.end <= start {
                holes.next();
                continue;
            }
            if hole.start >= range.end {
                break;
            }
            push(start, hole.start);
            start = hole.end;
            if start >= range.end {
                break;
            }
            holes.next();
        }
        push(start, range.end);
    }
    Ok(result)
}

/// Budget one eighth of mapped, unreserved RAM for the heap, with an
/// 8 MiB minimum and a 64 MiB ceiling. Leave at least half of the
/// selected region available for frames, even on fragmented machines.
fn heap_range(free: &[Range<u64>]) -> Result<Range<u64>> {
    let largest = free.iter().max_by_key(|range| range.end - range.start)
        .ok_or(Error::Enomem)?;
    let total: u64 = free.iter().map(|range| range.end - range.start).sum();
    let budget = (total / 8).clamp(MIN_HEAP_BYTES, MAX_HEAP_BYTES)
        .min((largest.end - largest.start) / 2) & !(PAGE - 1);
    if budget < MIN_HEAP_BYTES {
        return Err(Error::Enomem);
    }
    Ok(largest.end - budget..largest.end)
}

/// Initialize the main heap and frame pools before drivers and user processes.
///
/// # Safety
/// Must run once, after the bootstrap heap and boot page tables are active.
pub(crate) unsafe fn frame_init_from_bootinfo(boot: &BootInfo) -> Result<()> {
    if boot.memory_map.truncated {
        return Err(Error::Einval);
    }
    let mut ram = Vec::new();
    let mut reserved = Vec::new();
    let regions = boot.memory_map.iter().count();
    ram.try_reserve_exact(regions).map_err(|_| Error::Enomem)?;
    // Kernel, boot stack, optional framebuffer, and low memory.
    reserved.try_reserve_exact(regions + boot.modules.len() + 4).map_err(|_| Error::Enomem)?;
    for entry in boot.memory_map.iter() {
        let end = entry.base.checked_add(entry.length).ok_or(Error::Einval)?;
        let range = entry.base..end;
        if range.start < range.end {
            if entry.is_available() {
                ram.push(range);
            } else {
                reserved.push(range);
            }
        }
    }

    let kernel_phys = |address: u64| {
        #[cfg(target_arch = "mips64")]
        let address = address & 0x1fff_ffff;
        address
    };
    reserved.push(kernel_phys(&raw const _kernel_start as u64)..kernel_phys(&raw const _kernel_end as u64));
    reserved.push(kernel_phys(&raw const _bootstack_bottom as u64)..kernel_phys(&raw const _bootstack_top as u64));
    for module in boot.modules.entries.iter().flatten() {
        reserved.push(module.start..module.end);
    }
    if let Some(fb) = &boot.framebuffer {
        let bytes = u64::from(fb.pitch) * u64::from(fb.height);
        let end = fb.address.checked_add(bytes).ok_or(Error::Einval)?;
        if bytes > 0 {
            reserved.push(fb.address..end);
        }
    }
    // Native execution uses low user virtual addresses, and AMD64 also
    // needs a real-mode trampoline there. Keep ordinary frames above them.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    reserved.push(0..crate::plan9native::IMAGE_LIMIT);
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    reserved.push(0..PAGE);

    merge(&mut ram);
    merge(&mut reserved);
    let firmware_available = ram.iter().map(|range| range.end - range.start).sum::<u64>();
    let limit = crate::arch::memory::frame_limit();
    ram.retain_mut(|range| {
        range.end = range.end.min(limit);
        range.start < range.end
    });
    let discovered = ram.iter().map(|range| range.end - range.start).sum::<u64>();
    if firmware_available != discovered {
        serial::put_bytes(b"[kernel] firmware available memory bytes=");
        serial::put_hex_u64(firmware_available);
        serial::put_bytes(b" (above mapped frame limit excluded)\n");
    }
    serial::put_bytes(b"[kernel] discovered usable memory bytes=");
    serial::put_hex_u64(discovered);
    serial::put_bytes(b"\n");
    let free = usable_pages(&ram, &reserved)?;
    let heap_range = heap_range(&free)?;
    let pools = usable_pages(&free, core::slice::from_ref(&heap_range))?;
    heap::heap_init(vm::boot_memory_virt(heap_range.start), vm::boot_memory_virt(heap_range.end));
    vm::init_allocator(&pools)?;
    serial::put_bytes(b"[kernel] frame pool count=");
    serial::put_hex_u32(pools.len() as u32);
    serial::put_bytes(b" free pages=");
    serial::put_hex_u64(vm::free_frames() as u64);
    serial::put_bytes(b"\n");
    Ok(())
}

pub fn frame_alloc() -> Option<PhysAddr> {
    vm::alloc_frame()
}

pub fn frame_alloc_zeroed() -> Option<PhysAddr> {
    vm::alloc_frame_zeroed()
}

pub fn phys_to_virt(paddr: PhysAddr) -> VirtAddr {
    crate::plan9_arch::hal::paging::phys_to_virt(paddr)
}

#[cfg(test)]
#[test_case]
fn subtract_reserved_and_partial_pages() {
    let mut ram = alloc::vec![0..9 * PAGE, 8 * PAGE..14 * PAGE, 20 * PAGE..23 * PAGE - 1];
    merge(&mut ram);
    let mut reserved = alloc::vec![0..1, 3 * PAGE + 1..5 * PAGE - 1, 5 * PAGE - 1..6 * PAGE];
    merge(&mut reserved);
    assert_eq!(usable_pages(&ram, &reserved).unwrap(), [PAGE..3 * PAGE, 6 * PAGE..14 * PAGE, 20 * PAGE..22 * PAGE]);
}

#[cfg(test)]
#[test_case]
fn fragmented_firmware_memory_does_not_reuse_reserved_pages() {
    let mut ram = alloc::vec![32 * PAGE..44 * PAGE, PAGE..12 * PAGE, 16 * PAGE..24 * PAGE];
    let mut reserved = alloc::vec![38 * PAGE..39 * PAGE + 1, 10 * PAGE..18 * PAGE, 4 * PAGE..5 * PAGE];
    merge(&mut ram);
    merge(&mut reserved);
    assert_eq!(usable_pages(&ram, &reserved).unwrap(), [
        PAGE..4 * PAGE, 5 * PAGE..10 * PAGE, 18 * PAGE..24 * PAGE,
        32 * PAGE..38 * PAGE, 40 * PAGE..44 * PAGE,
    ]);
}

#[cfg(test)]
#[test_case]
fn heap_budget_uses_mapped_ram_and_preserves_frames() {
    let mib = 1024 * 1024;
    assert_eq!(heap_range(&[mib..65 * mib]), Ok(57 * mib..65 * mib));
    assert_eq!(heap_range(&[mib..257 * mib, 512 * mib..768 * mib]), Ok(704 * mib..768 * mib));
    assert_eq!(heap_range(&[mib..17 * mib, 32 * mib..44 * mib]), Ok(9 * mib..17 * mib));
    assert!(matches!(heap_range(&[mib..16 * mib, 32 * mib..47 * mib]), Err(Error::Enomem)));
}
