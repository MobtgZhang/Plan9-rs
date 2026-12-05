//! Modern PCI VirtIO Ethernet with polled split virtqueues.

use core::{ptr, sync::atomic::{fence, Ordering}};
use plan9_common::error::{Error, Result};

use super::DmaPage;
use crate::pci::{pci_config_read, pci_config_write_word, PciConfigAddr};
use crate::virtio::pci::{enable_queue, mmio_read8, mmio_write8, mmio_write16, negotiate, regions, reset, Regions};

const SLOTS: usize = 8;
const AVAIL: u64 = 128;
const USED: u64 = 152;
const HEADER: usize = 12;
const BUFFER: usize = 2048;
const MAC: u32 = 1 << 5;
const QUEUE_PAGES: usize = 1 + SLOTS / 2;
pub const DMA_PAGES: usize = 2 * QUEUE_PAGES;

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

struct Queue {
    ring: u64,
    buffers: [DmaPage; SLOTS],
    notify: u64,
    index: u16,
    avail: u16,
    used: u16,
}

impl Queue {
    fn configure(transport: &Regions, index: u16, pages: &[DmaPage]) -> Option<Self> {
        let notify_address = transport.select_queue(index, SLOTS as u16)?;
        let ring = pages[0];
        let buffers = core::array::from_fn(|slot| {
            let page = pages[1 + slot / 2];
            let offset = (slot % 2 * BUFFER) as u64;
            DmaPage { cpu: page.cpu + offset, bus: page.bus + offset }
        });
        write16(ring.cpu + AVAIL, 1);
        enable_queue(transport.common.base, SLOTS as u16, ring.bus, ring.bus + AVAIL, ring.bus + USED);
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

#[derive(Debug, PartialEq, Eq)]
pub enum AttachError {
    Unavailable,
    ResetTimeout,
}

impl VirtioNet {
    /// # Safety
    /// `pages` must be zeroed DMA frames owned by this device, with matching CPU and bus mappings.
    /// Non-identity bus mappings require `access_platform`.
    /// The PCI function must be an exclusively owned VirtIO network controller.
    /// The DMA frames and mappings must remain reserved after `ResetTimeout`.
    pub unsafe fn attach(bus: u8, slot: u8, function: u8, pages: [DmaPage; DMA_PAGES], access_platform: bool, map: impl Fn(u64, u32) -> Option<u64>) -> core::result::Result<Self, AttachError> {
        let address = |offset| PciConfigAddr::new(bus, slot, function, offset);
        let config = |offset| pci_config_read(address(offset));
        let transport = regions(config, map).ok_or(AttachError::Unavailable)?;
        let device = transport.device.as_ref().ok_or(AttachError::Unavailable)?.base;
        let common = transport.common.base;
        let command = config(4) as u16;
        let write_command = |value| pci_config_write_word(bus, slot, function, 4, value);
        write_command((command | 0x402) & !4);
        let result = (|| {
            if !negotiate(common, MAC, access_platform) { return None; }
            let mut rx = Queue::configure(&transport, 0, &pages[..QUEUE_PAGES])?;
            let tx = Queue::configure(&transport, 1, &pages[QUEUE_PAGES..])?;
            let mac = core::array::from_fn(|index| mmio_read8(device + index as u64));
            if mac == [0; 6] || mac[0] & 1 != 0 { return None; }
            for slot in 0..SLOTS {
                rx.enqueue(slot, BUFFER, true);
            }
            write_command(command | 0x406);
            fence(Ordering::SeqCst);
            mmio_write8(common + 20, 15);
            rx.kick();
            Some(Self { mac, rx, tx, tx_free: u8::MAX, isr: transport.isr })
        })();
        if let Some(nic) = result {
            return Ok(nic);
        }
        let stopped = reset(common);
        write_command(command & !4);
        let _ = config(4);
        Err(if stopped { AttachError::Unavailable } else { AttachError::ResetTimeout })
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
