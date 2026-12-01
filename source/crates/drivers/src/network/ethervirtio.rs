//! Modern PCI VirtIO Ethernet with polled split virtqueues.

use core::{ptr, sync::atomic::{fence, Ordering}};
use plan9_common::error::{Error, Result};

use super::DmaPage;
use crate::pci::{pci_config_read, pci_config_write_word, PciConfigAddr};

const SLOTS: usize = 8;
const AVAIL: u64 = 128;
const USED: u64 = 152;
const HEADER: usize = 12;
const BUFFER: usize = 2048;
const MAC: u32 = 1 << 5;
const VERSION_1: u32 = 1;
const ACCESS_PLATFORM: u32 = 1 << 1;
const QUEUE_PAGES: usize = 1 + SLOTS / 2;
pub const DMA_PAGES: usize = 2 * QUEUE_PAGES;

struct Region {
    base: u64,
    length: u32,
}

struct Regions {
    common: Region,
    notify: Region,
    stride: u32,
    device: Region,
    isr: Option<u64>,
}

fn regions(config: impl Fn(u8) -> u32, map: impl Fn(u64, u32) -> Option<u64>) -> Option<Regions> {
    if config(4) & (1 << 20) == 0 {
        return None;
    }
    let mut offset = config(0x34) as u8 & !3;
    let (mut common, mut notify, mut device, mut isr) = (None, None, None, None);
    for _ in 0..48 {
        if !(0x40..=0xfc).contains(&offset) {
            break;
        }
        let [id, next, length, kind] = config(offset).to_le_bytes();
        if id == 9 && length >= 16 && u16::from(offset) + u16::from(length) <= 256 {
            let bar_index = config(offset + 4) as u8;
            if bar_index < 6 {
                let bar_offset = 0x10 + 4 * bar_index;
                let low = config(bar_offset);
                let high = match low & 7 {
                    0 => Some(0),
                    4 if bar_index < 5 => Some(u64::from(config(bar_offset + 4)) << 32),
                    _ => None,
                };
                if let Some(high) = high {
                    let bar = high | u64::from(low & !15);
                    let length_bytes = config(offset + 12);
                    let base = bar.checked_add(u64::from(config(offset + 8)))?;
                    base.checked_add(u64::from(length_bytes))?;
                    if bar != 0 && low != u32::MAX && kind == 3 && length_bytes != 0 {
                        isr = map(base, length_bytes);
                    }
                    if bar != 0 && low != u32::MAX && matches!(kind, 1 | 2 | 4) {
                        let region = Region { base: map(base, length_bytes)?, length: length_bytes };
                        match kind {
                            1 if length_bytes >= 56 && base % 8 == 0 => common = Some(region),
                            2 if length >= 20 => notify = Some((region, config(offset + 16))),
                            4 if length_bytes >= 6 => device = Some(region),
                            _ => {}
                        }
                    }
                }
            }
        }
        offset = next & !3;
    }
    let (notify, stride) = notify?;
    Some(Regions { common: common?, notify, stride, device: device?, isr })
}

fn read16(address: u64) -> u16 {
    u16::from_le(unsafe { ptr::read_volatile(address as *const u16) })
}

fn read32(address: u64) -> u32 {
    u32::from_le(unsafe { ptr::read_volatile(address as *const u32) })
}

fn write16(address: u64, value: u16) {
    unsafe { ptr::write_volatile(address as *mut u16, value.to_le()) }
}

fn write32(address: u64, value: u32) {
    unsafe { ptr::write_volatile(address as *mut u32, value.to_le()) }
}

fn write64(address: u64, value: u64) {
    write32(address, value as u32);
    write32(address + 4, (value >> 32) as u32);
}

macro_rules! mmio_access {
    ($read:ident, $write:ident, $value:ty, $load:literal, $store:literal) => {
        fn $read(address: u64) -> $value {
            #[cfg(target_arch = "sparc64")]
            {
                let value: u64;
                unsafe {
                    core::arch::asm!($load, address = in(reg) address, value = out(reg) value,
                        options(nostack, preserves_flags));
                }
                value as $value
            }
            #[cfg(not(target_arch = "sparc64"))]
            <$value>::from_le(unsafe { ptr::read_volatile(address as *const $value) })
        }

        fn $write(address: u64, value: $value) {
            #[cfg(target_arch = "sparc64")]
            unsafe {
                core::arch::asm!($store, address = in(reg) address, value = in(reg) u64::from(value),
                    options(nostack, preserves_flags));
            }
            #[cfg(not(target_arch = "sparc64"))]
            unsafe { ptr::write_volatile(address as *mut $value, value.to_le()) }
        }
    };
}

mmio_access!(mmio_read8, mmio_write8, u8, "lduba [{address}] 0x1d, {value}", "stba {value}, [{address}] 0x1d");
mmio_access!(mmio_read16, mmio_write16, u16, "lduha [{address}] 0x1d, {value}", "stha {value}, [{address}] 0x1d");
mmio_access!(mmio_read32, mmio_write32, u32, "lda [{address}] 0x1d, {value}", "sta {value}, [{address}] 0x1d");

fn mmio_write64(address: u64, value: u64) {
    mmio_write32(address, value as u32);
    mmio_write32(address + 4, (value >> 32) as u32);
}

struct Queue {
    ring: u64,
    buffers: [DmaPage; SLOTS],
    notify: u64,
    index: u16,
    avail: u16,
    used: u16,
}

impl Queue {
    fn configure(common: u64, notify: &Region, stride: u32, index: u16, pages: &[DmaPage]) -> Option<Self> {
        mmio_write16(common + 22, index);
        if usize::from(mmio_read16(common + 24)) < SLOTS || mmio_read16(common + 28) != 0 {
            return None;
        }
        let delta = u64::from(mmio_read16(common + 30)) * u64::from(stride);
        let notify_address = notify.base.checked_add(delta)?;
        if delta + 2 > u64::from(notify.length) || notify_address % 2 != 0 {
            return None;
        }
        let ring = pages[0];
        let buffers = core::array::from_fn(|slot| {
            let page = pages[1 + slot / 2];
            let offset = (slot % 2 * BUFFER) as u64;
            DmaPage { cpu: page.cpu + offset, bus: page.bus + offset }
        });
        write16(ring.cpu + AVAIL, 1);
        mmio_write16(common + 24, SLOTS as u16);
        mmio_write16(common + 26, u16::MAX);
        mmio_write64(common + 32, ring.bus);
        mmio_write64(common + 40, ring.bus + AVAIL);
        mmio_write64(common + 48, ring.bus + USED);
        mmio_write16(common + 28, 1);
        Some(Self { ring: ring.cpu, buffers, notify: notify_address, index, avail: 0, used: 0 })
    }

    fn enqueue(&mut self, slot: usize, length: usize, writable: bool) {
        let descriptor = self.ring + (slot * 16) as u64;
        write64(descriptor, self.buffers[slot].bus);
        write32(descriptor + 8, length as u32);
        write16(descriptor + 12, if writable { 2 } else { 0 });
        write16(self.ring + AVAIL + 4 + 2 * (u64::from(self.avail) % SLOTS as u64), slot as u16);
        self.avail = self.avail.wrapping_add(1);
        fence(Ordering::SeqCst);
        write16(self.ring + AVAIL + 2, self.avail);
    }

    fn kick(&self) {
        fence(Ordering::SeqCst);
        mmio_write16(self.notify, self.index);
    }

    fn complete(&mut self) -> Option<(usize, usize)> {
        if self.used == read16(self.ring + USED + 2) {
            return None;
        }
        fence(Ordering::SeqCst);
        let entry = self.ring + USED + 4 + 8 * (u64::from(self.used) % SLOTS as u64);
        self.used = self.used.wrapping_add(1);
        Some((read32(entry) as usize, read32(entry + 4) as usize))
    }
}

pub struct VirtioNet {
    mac: [u8; 6],
    rx: Queue,
    tx: Queue,
    tx_free: u8,
    isr: Option<u64>,
}

impl VirtioNet {
    /// # Safety
    /// `pages` must be zeroed DMA frames owned by this device, with matching CPU and bus mappings.
    /// Non-identity bus mappings require `access_platform`.
    /// The PCI function must be an exclusively owned VirtIO network controller.
    pub unsafe fn attach(bus: u8, slot: u8, function: u8, pages: [DmaPage; DMA_PAGES], access_platform: bool, map: impl Fn(u64, u32) -> Option<u64>) -> Option<Self> {
        let address = |offset| PciConfigAddr::new(bus, slot, function, offset);
        let config = |offset| pci_config_read(address(offset));
        let Regions { common, notify, stride, device, isr } = regions(config, map)?;
        let command = config(4) as u16;
        let write_command = |value| pci_config_write_word(bus, slot, function, 4, value);
        write_command((command | 0x402) & !4);
        let status = common.base + 20;
        let result = (|| {
            mmio_write8(status, 0);
            for _ in 0..1000 {
                if mmio_read8(status) == 0 { break; }
                core::hint::spin_loop();
            }
            if mmio_read8(status) != 0 { return None; }
            mmio_write8(status, 1);
            mmio_write8(status, 3);
            let features = VERSION_1 | if access_platform { ACCESS_PLATFORM } else { 0 };
            mmio_write32(common.base, 1);
            if mmio_read32(common.base + 4) & features != features { return None; }
            mmio_write32(common.base, 0);
            if mmio_read32(common.base + 4) & MAC == 0 { return None; }
            mmio_write32(common.base + 8, 0);
            mmio_write32(common.base + 12, MAC);
            mmio_write32(common.base + 8, 1);
            mmio_write32(common.base + 12, features);
            mmio_write8(status, 11);
            if mmio_read8(status) & 8 == 0 { return None; }
            let mut rx = Queue::configure(common.base, &notify, stride, 0, &pages[..QUEUE_PAGES])?;
            let tx = Queue::configure(common.base, &notify, stride, 1, &pages[QUEUE_PAGES..])?;
            let mac = core::array::from_fn(|index| mmio_read8(device.base + index as u64));
            if mac == [0; 6] || mac[0] & 1 != 0 { return None; }
            for slot in 0..SLOTS {
                rx.enqueue(slot, BUFFER, true);
            }
            write_command(command | 0x406);
            fence(Ordering::SeqCst);
            mmio_write8(status, 15);
            rx.kick();
            Some(Self { mac, rx, tx, tx_free: u8::MAX, isr })
        })();
        if result.is_none() {
            mmio_write8(status, 0);
            write_command(command & !4);
        }
        result
    }

    pub fn mac_address(&self) -> [u8; 6] { self.mac }

    pub fn interrupt_status_address(&self) -> Option<u64> { self.isr }

    /// # Safety
    /// The caller must install a handler that reads the ISR before enabling PCI INTx.
    pub unsafe fn enable_queue_interrupts(&self) {
        write16(self.rx.ring + AVAIL, 0);
        write16(self.tx.ring + AVAIL, 0);
        fence(Ordering::SeqCst);
    }

    pub fn tx_ready(&mut self) -> bool {
        for _ in 0..SLOTS {
            let Some((slot, _)) = self.tx.complete() else { break; };
            if slot < SLOTS { self.tx_free |= 1 << slot; }
        }
        self.tx_free != 0
    }

    pub fn transmit(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() < 14 || frame.len() > 1514 { return Err(Error::Einval); }
        if !self.tx_ready() { return Err(Error::Eagain); }
        let slot = self.tx_free.trailing_zeros() as usize;
        self.tx_free &= !(1 << slot);
        let target = self.tx.buffers[slot].cpu as *mut u8;
        unsafe {
            ptr::write_bytes(target, 0, HEADER);
            ptr::copy_nonoverlapping(frame.as_ptr(), target.add(HEADER), frame.len());
        }
        self.tx.enqueue(slot, HEADER + frame.len(), false);
        self.tx.kick();
        Ok(())
    }

    pub fn receive(&mut self, frame: &mut [u8]) -> Result<usize> {
        for _ in 0..SLOTS {
            let Some((slot, bytes)) = self.rx.complete() else { break; };
            if slot >= SLOTS { continue; }
            let length = bytes.saturating_sub(HEADER);
            let valid = (14..=1514).contains(&length) && length <= frame.len();
            if valid {
                let source = self.rx.buffers[slot].cpu as *const u8;
                unsafe { ptr::copy_nonoverlapping(source.add(HEADER), frame.as_mut_ptr(), length) };
            }
            self.rx.enqueue(slot, BUFFER, true);
            self.rx.kick();
            if valid { return Ok(length); }
        }
        Ok(0)
    }
}
