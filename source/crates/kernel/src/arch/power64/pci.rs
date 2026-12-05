use plan9_arch::power64;
use plan9_bootfs::handoff::PseriesPci;
use plan9_common::{sync::Spinlock, types::PhysAddr};

static HOST: Spinlock<Option<PseriesPci>> = Spinlock::new(None);

pub(crate) fn configure(host: PseriesPci) {
    unsafe { plan9_drivers::pci::configure_pseries(host.buid, host.last_bus, host.read_token, host.write_token) };
    *HOST.lock() = Some(host);
}

pub(crate) fn memory_address(base: u64, length: u64) -> Option<u64> {
    let host = (*HOST.lock())?;
    host.memory.iter().find_map(|window| {
        let offset = base.checked_sub(window.bus)?;
        (length != 0 && offset.checked_add(length)? <= window.length).then(|| window.host + offset)
    })
}

pub(crate) fn map_owned_dma<const COUNT: usize>(pages: [PhysAddr; COUNT]) -> Option<[u64; COUNT]> {
    let host = *HOST.lock();
    let Some(host) = host else {
        free_dma_frames(&pages);
        return None;
    };
    if pages.iter().any(|page| {
        let physical = page.as_u64();
        physical % 4096 != 0 || physical >= host.dma_length
    }) {
        free_dma_frames(&pages);
        return None;
    }
    let addresses = pages.map(|page| host.dma_base + page.as_u64());
    for (index, (physical, bus)) in pages.iter().zip(addresses).enumerate() {
        if !power64::set_dma_page(host.liobn, bus, physical.as_u64() | 3) {
            if unmap_dma(&addresses[..=index]) {
                free_dma_frames(&pages);
            } else {
                free_dma_frames(&pages[index + 1..]);
                crate::serial::put_bytes(b"[pci] pSeries TCE rollback failed; mapped DMA frames reserved\n");
            }
            return None;
        }
    }
    Some(addresses)
}

fn free_dma_frames(pages: &[PhysAddr]) {
    for &page in pages {
        let _ = crate::vm::free_frame(page);
    }
}

pub(crate) fn unmap_dma(addresses: &[u64]) -> bool {
    let Some(host) = *HOST.lock() else { return false; };
    let mut cleared = true;
    for &address in addresses {
        cleared &= power64::set_dma_page(host.liobn, address, 0);
    }
    cleared
}
