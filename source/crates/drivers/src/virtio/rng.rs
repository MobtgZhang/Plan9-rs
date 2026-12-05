use core::{
    ptr,
    sync::atomic::{fence, Ordering},
};

use super::pci::{enable_queue, mmio_write16, mmio_write8, negotiate, regions, reset};
use crate::network::DmaPage;
use crate::pci::{pci_config_read, pci_config_write_word, PciConfigAddr};

const AVAILABLE: u64 = 16;
const USED: u64 = 24;
const BUFFER: u64 = 64;
const SEED_SIZE: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum SeedError {
    Transport,
    Queue,
    Entropy,
    ResetTimeout,
}

pub fn matches(vendor: u16, device: u16) -> bool {
    vendor == 0x1af4 && matches!(device, 0x1044 | 0x1005)
}

/// # Safety
/// The PCI function must be exclusively owned and be a VirtIO RNG. `page` must
/// refer to a dedicated writable DMA frame with matching CPU and bus mappings.
/// After `ResetTimeout` the caller must retain the frame and its DMA mapping.
pub unsafe fn seed(
    (bus, slot, function): (u8, u8, u8),
    page: DmaPage,
    access_platform: bool,
    map: impl Fn(u64, u32) -> Option<u64>,
    output: &mut [u8; SEED_SIZE],
) -> Result<(), SeedError> {
    let config = |offset| pci_config_read(PciConfigAddr::new(bus, slot, function, offset));
    let transport = regions(config, map).ok_or(SeedError::Transport)?;
    let common = transport.common.base;
    let command = (config(4) as u16 | 0x402) & !4;
    let write_command = |value| pci_config_write_word(bus, slot, function, 4, value);
    write_command(command);

    let result = if negotiate(common, 0, access_platform) {
        transport.select_queue(0, 1).ok_or(SeedError::Queue).and_then(|notify| {
            unsafe { ptr::write_bytes(page.cpu as *mut u8, 0, BUFFER as usize + SEED_SIZE) };
            unsafe { ptr::write_volatile((page.cpu + AVAILABLE) as *mut u16, 1u16.to_le()) };
            fence(Ordering::SeqCst);
            enable_queue(common, 1, page.bus, page.bus + AVAILABLE, page.bus + USED);
            write_command(command | 4);
            mmio_write8(common + 20, 15);
            read_seed(page, notify).then_some(()).ok_or(SeedError::Entropy)
        })
    } else {
        Err(SeedError::Transport)
    };
    let stopped = reset(common);
    write_command(command);
    let _ = config(4);
    if !stopped {
        return Err(SeedError::ResetTimeout);
    }
    fence(Ordering::SeqCst);
    for index in 0..SEED_SIZE {
        let byte = (page.cpu + BUFFER + index as u64) as *mut u8;
        unsafe {
            if result.is_ok() {
                output[index] = ptr::read_volatile(byte);
            }
            ptr::write_volatile(byte, 0);
        }
    }
    result
}

fn read_seed(page: DmaPage, notify: u64) -> bool {
    let mut filled = 0;
    let mut index = 0u16;
    let started = plan9_arch::hal::timer::ms_since_boot();
    while filled < SEED_SIZE {
        let remaining = SEED_SIZE - filled;
        unsafe {
            ptr::write_volatile(
                page.cpu as *mut u64,
                (page.bus + BUFFER + filled as u64).to_le(),
            );
            ptr::write_volatile((page.cpu + 8) as *mut u32, (remaining as u32).to_le());
            ptr::write_volatile(
                (page.cpu + 12) as *mut u16,
                super::VIRTQ_DESC_F_WRITE.to_le(),
            );
        }
        index += 1;
        fence(Ordering::SeqCst);
        unsafe { ptr::write_volatile((page.cpu + AVAILABLE + 2) as *mut u16, index.to_le()) };
        fence(Ordering::SeqCst);
        mmio_write16(notify, 0);

        let mut used = index - 1;
        for _ in 0..(64_000_000 / 256) {
            for _ in 0..256 {
                used = u16::from_le(unsafe { ptr::read_volatile((page.cpu + USED + 2) as *const u16) });
                if used != index - 1 {
                    break;
                }
                core::hint::spin_loop();
            }
            if used != index - 1 || plan9_arch::hal::timer::ms_since_boot().wrapping_sub(started) >= 1000 {
                break;
            }
        }
        if used != index {
            return false;
        }
        fence(Ordering::SeqCst);
        let id = u32::from_le(unsafe { ptr::read_volatile((page.cpu + USED + 4) as *const u32) });
        let length =
            u32::from_le(unsafe { ptr::read_volatile((page.cpu + USED + 8) as *const u32) })
                as usize;
        if id != 0 || length == 0 || length > remaining {
            return false;
        }
        filled += length;
    }
    true
}
