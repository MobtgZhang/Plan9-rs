//! Kernel-side storage backends for the Plan 9 SD device.
//!
//! The driver crate provides PCI, ATA and AHCI primitives.  This module
//! adapts those primitives to the kernel's `StorageBackend` trait and
//! registers the resulting backends with `SdDev`.
//!
//! ATA uses polling PIO through legacy or PCI-assigned ports. AHCI is wired
//! through the driver's MMIO controller.  NVMe is a small, self-contained
//! controller implementation that submits commands through its admin and
//! I/O queues.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use plan9_common::{sync::Spinlock, types::PhysAddr};
use plan9_drivers::storage::{AtaChannel, AtaDevice};

use crate::devsd::{SdError, SdResult, StorageBackend};
use crate::dev::PciDeviceInfo;

// ============================================================================
// ATA / IDE backend
// ============================================================================

pub struct AtaBackend {
    channel: Arc<Spinlock<AtaChannel>>,
    slave: bool,
    sectors: u64,
    block_size: usize,
    model: [u8; 40],
    serial: [u8; 20],
}

impl AtaBackend {
    fn new(channel: Arc<Spinlock<AtaChannel>>, device: &AtaDevice) -> Self {
        Self {
            channel,
            slave: device.slave,
            sectors: device.sectors,
            block_size: device.block_size.max(512),
            model: device.model,
            serial: device.serial,
        }
    }

    fn transfer_size(&self, lba: u64, count: usize, len: usize) -> SdResult<usize> {
        if lba.checked_add(count as u64).is_none_or(|end| end > self.sectors) {
            return Err(SdError::Invalid);
        }
        count.checked_mul(self.block_size).filter(|&bytes| bytes <= len).ok_or(SdError::Invalid)
    }

    fn write(&self, channel: &mut AtaChannel, lba: u64, count: usize, buf: &[u8]) -> SdResult<usize> {
        let block = self.block_size;
        let bytes = self.transfer_size(lba, count, buf.len())?;
        #[cfg(target_arch = "sparc64")]
        let _interrupts = crate::sparc64::AtaInterrupts::enable(channel.base + 7);
        for (index, chunk) in buf[..bytes].chunks(128 * block).enumerate() {
            channel.write_sectors(
                self.slave,
                lba + index as u64 * 128,
                (chunk.len() / block) as u8,
                chunk,
            ).map_err(|_| SdError::IoError)?;
        }
        Ok(bytes)
    }
}

impl StorageBackend for AtaBackend {
    fn read_sectors(&self, lba: u64, count: usize, buf: &mut [u8]) -> SdResult<usize> {
        let block = self.block_size;
        let bytes = self.transfer_size(lba, count, buf.len())?;

        let mut channel = self.channel.lock();
        #[cfg(target_arch = "sparc64")]
        let _interrupts = crate::sparc64::AtaInterrupts::enable(channel.base + 7);
        for (index, chunk) in buf[..bytes].chunks_mut(128 * block).enumerate() {
            channel.read_sectors(
                self.slave,
                lba + index as u64 * 128,
                (chunk.len() / block) as u8,
                chunk,
            ).map_err(|_| SdError::IoError)?;
        }
        Ok(bytes)
    }

    fn write_sectors(&self, lba: u64, count: usize, buf: &[u8]) -> SdResult<usize> {
        self.write(&mut self.channel.lock(), lba, count, buf)
    }

    fn flush(&self) -> SdResult<()> {
        // Every PIO write already waits for FLUSH CACHE on the ATA device.
        Ok(())
    }

    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc"))]
    fn supports_checkpoint(&self) -> bool {
        self.block_size == 512
    }

    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc"))]
    fn panic_write(&self, lba: u64, buf: &[u8]) -> SdResult<()> {
        let mut channel = self.channel.try_lock().ok_or(SdError::NotOnline)?;
        if buf.len() % self.block_size != 0 {
            return Err(SdError::Invalid);
        }
        self.write(&mut channel, lba, buf.len() / self.block_size, buf)?;
        Ok(())
    }

    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc"))]
    unsafe fn panic_write_page(&self, lba: u64, phys: u64) -> SdResult<()> {
        let addr = crate::vm::boot_memory_virt(phys).as_u64() as *const u8;
        self.panic_write(lba, unsafe { core::slice::from_raw_parts(addr, 4096) })
    }

    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc"))]
    fn panic_flush(&self) -> SdResult<()> {
        self.flush()
    }

    fn capacity(&self) -> u64 {
        self.sectors
    }

    fn block_size(&self) -> usize {
        self.block_size
    }

    fn is_online(&self) -> bool {
        self.sectors > 0
    }

    fn model(&self) -> [u8; 40] {
        self.model
    }

    fn serial(&self) -> [u8; 20] {
        self.serial
    }
}

// ============================================================================
// AHCI backend
// ============================================================================

pub struct AhciBackend {
    port: Spinlock<plan9_drivers::ahci::AhciPort>,
    dma_frames: [PhysAddr; 4],
    sectors: u64,
    block_size: usize,
    model: [u8; 40],
    serial: [u8; 20],
}

impl AhciBackend {
    fn transfer_size(&self, lba: u64, count: usize, len: usize) -> SdResult<usize> {
        if lba.checked_add(count as u64).is_none_or(|end| end > self.sectors) {
            return Err(SdError::Invalid);
        }
        count.checked_mul(self.block_size).filter(|&bytes| bytes <= len).ok_or(SdError::Invalid)
    }

    fn dma_chunk_size(&self) -> usize {
        (plan9_arch::hal::paging::PAGESIZE / self.block_size).min(256) * self.block_size
    }
}

impl StorageBackend for AhciBackend {
    fn read_sectors(&self, lba: u64, count: usize, buf: &mut [u8]) -> SdResult<usize> {
        let bytes = self.transfer_size(lba, count, buf.len())?;
        let mut port = self.port.lock();
        let mut sector = lba;
        let phys = self.dma_frames[3].as_u64();
        let virt = crate::vm::boot_memory_virt(phys).as_u64();
        for chunk in buf[..bytes].chunks_mut(self.dma_chunk_size()) {
            let sectors = chunk.len() / self.block_size;
            if port.read_sectors_phys(sector, sectors, phys).map_err(|_| SdError::IoError)? != chunk.len() {
                return Err(SdError::IoError);
            }
            let src = unsafe { core::slice::from_raw_parts(virt as *const u8, chunk.len()) };
            chunk.copy_from_slice(src);
            sector += sectors as u64;
        }
        Ok(bytes)
    }

    fn write_sectors(&self, lba: u64, count: usize, buf: &[u8]) -> SdResult<usize> {
        let bytes = self.transfer_size(lba, count, buf.len())?;
        let mut port = self.port.lock();
        let mut sector = lba;
        let phys = self.dma_frames[3].as_u64();
        let virt = crate::vm::boot_memory_virt(phys).as_u64();
        for chunk in buf[..bytes].chunks(self.dma_chunk_size()) {
            if !port.is_online() || port.is_busy() {
                return Err(SdError::IoError);
            }
            let sectors = chunk.len() / self.block_size;
            let dst = unsafe { core::slice::from_raw_parts_mut(virt as *mut u8, chunk.len()) };
            dst.copy_from_slice(chunk);
            if port.write_sectors_phys(sector, sectors, phys).map_err(|_| SdError::IoError)? != chunk.len() {
                return Err(SdError::IoError);
            }
            sector += sectors as u64;
        }
        Ok(bytes)
    }

    fn flush(&self) -> SdResult<()> {
        self.port.lock().flush_cache_phys().map_err(|_| SdError::IoError)
    }

    fn capacity(&self) -> u64 {
        self.sectors
    }

    fn block_size(&self) -> usize {
        self.block_size
    }

    fn is_online(&self) -> bool {
        self.sectors > 0 && self.port.lock().is_online()
    }

    fn model(&self) -> [u8; 40] {
        self.model
    }

    fn serial(&self) -> [u8; 20] {
        self.serial
    }
}

impl Drop for AhciBackend {
    fn drop(&mut self) {
        if self.port.lock().stop().is_ok() {
            for frame in self.dma_frames {
                let _ = crate::vm::free_frame(frame);
            }
        }
    }
}

// ============================================================================
// NVMe backend
// ============================================================================

/// Minimal NVMe controller state.  Only one I/O queue is created, which is
/// sufficient for the SD device's synchronous block reads and writes.
#[derive(Clone, Copy, Default)]
struct NvmePage {
    phys: u64,
    bus: u64,
}

struct NvmeController {
    base: usize,
    asq: NvmePage,
    acq: NvmePage,
    sq_tail: u32,
    cq_head: u32,
    io_sq: NvmePage,
    io_cq: NvmePage,
    io_sq_tail: u32,
    io_cq_head: u32,
    admin_phase: bool,
    io_phase: bool,
    stride: usize,
    bounce: NvmePage,
    online: bool,
    next_cid: u16,
    sectors: u64,
    block_size: usize,
}

impl NvmeController {
    fn write(&mut self, lba: u64, count: usize, buffer: &[u8]) -> SdResult<usize> {
        let bytes = self.transfer_size(lba, count, buffer.len())?;
        let per_page = 4096 / self.block_size;
        for (index, chunk) in buffer[..bytes].chunks(4096).enumerate() {
            unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), Self::dma(self.bounce.phys), chunk.len()) };
            if !self.submit_io(0x01, lba + (index * per_page) as u64, chunk.len() / self.block_size, self.bounce.bus) {
                return Err(SdError::IoError);
            }
        }
        Ok(bytes)
    }

    fn transfer_size(&self, lba: u64, count: usize, length: usize) -> SdResult<usize> {
        if !self.online {
            return Err(SdError::NotOnline);
        }
        if lba.checked_add(count as u64).is_none_or(|end| end > self.sectors) {
            return Err(SdError::Invalid);
        }
        self.block_size.checked_mul(count).filter(|bytes| *bytes <= length).ok_or(SdError::Invalid)
    }

    fn dma(address: u64) -> *mut u8 {
        crate::frame_alloc::phys_to_virt(PhysAddr::new(address)).as_u64() as *mut u8
    }

    fn read32(&self, off: usize) -> u32 {
        u32::from_le(unsafe { core::ptr::read_volatile((self.base + off) as *const u32) })
    }
    fn read64(&self, off: usize) -> u64 {
        u64::from_le(unsafe { core::ptr::read_volatile((self.base + off) as *const u64) })
    }
    fn write32(&self, off: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.base + off) as *mut u32, val.to_le()) }
    }
    fn write64(&self, off: usize, val: u64) {
        unsafe { core::ptr::write_volatile((self.base + off) as *mut u64, val.to_le()) }
    }

    fn wait_ready(&self, ready: bool) -> bool {
        let timeout = ((self.read64(0) >> 24) & 0xff).max(1) * 500;
        let deadline = plan9_arch::hal::timer::ms_since_boot().saturating_add(timeout);
        for attempt in 0..100_000_000u32 {
            let status = self.read32(0x1c);
            if (status & 1 != 0) == ready {
                return !ready || status & 2 == 0;
            }
            if (ready && status & 2 != 0)
                || (attempt % 256 == 0 && plan9_arch::hal::timer::ms_since_boot() >= deadline)
            {
                break;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn init(base: usize) -> Option<Self> {
        let mut c = Self {
            base,
            asq: NvmePage::default(),
            acq: NvmePage::default(),
            sq_tail: 0,
            cq_head: 0,
            io_sq: NvmePage::default(),
            io_cq: NvmePage::default(),
            io_sq_tail: 0,
            io_cq_head: 0,
            admin_phase: true,
            io_phase: true,
            stride: 0,
            bounce: NvmePage::default(),
            online: true,
            next_cid: 1,
            sectors: 0,
            block_size: 512,
        };

        let cap = c.read64(0x0);
        if cap == 0 || cap & 0xffff < 3 || (cap >> 48) & 0xf != 0 {
            return None;
        }
        c.stride = 4 << ((cap >> 32) & 0xf);

        // Reset controller.
        c.write32(0x14, 0);
        if !c.wait_ready(false) {
            return None;
        }

        let mut frames = [PhysAddr::new(0); 5];
        for index in 0..frames.len() {
            let Some(frame) = crate::frame_alloc::frame_alloc_zeroed() else {
                for &frame in &frames[..index] {
                    let _ = crate::vm::free_frame(frame);
                }
                return None;
            };
            frames[index] = frame;
        }
        #[cfg(target_arch = "powerpc64")]
        let bus = crate::power64::pci::map_owned_dma(frames)?;
        #[cfg(not(target_arch = "powerpc64"))]
        let bus = frames.map(PhysAddr::as_u64);
        [c.asq, c.acq, c.io_sq, c.io_cq, c.bounce] = core::array::from_fn(|index| {
            NvmePage { phys: frames[index].as_u64(), bus: bus[index] }
        });

        // Admin queue size: 4 entries => AQA value 3.
        c.write32(0x24, (3 << 16) | 3);
        c.write64(0x28, c.asq.bus);
        c.write64(0x30, c.acq.bus);

        // Enable controller.
        c.write32(0x14, (4 << 20) | (6 << 16) | 1);
        if !c.wait_ready(true) {
            return None;
        }

        // Identify namespace 1.  Identify Controller is not required for
        // block I/O, but Identify Namespace gives the sector count and LBA
        // format.
        if !c.submit_admin(0x06, 1, c.bounce.bus, 0, 0) {
            return None;
        }
        let ns_data = unsafe { core::slice::from_raw_parts(Self::dma(c.bounce.phys), 4096) };

        let nsze = u64::from_le_bytes([
            ns_data[0], ns_data[1], ns_data[2], ns_data[3],
            ns_data[4], ns_data[5], ns_data[6], ns_data[7],
        ]);
        c.sectors = nsze;
        let format = usize::from((ns_data[26] & 0xf) | ((ns_data[26] & 0x60) >> 1));
        let offset = 128 + format * 4;
        let block_shift = ns_data[offset + 2];
        if c.sectors == 0 || format > usize::from(ns_data[25])
            || ns_data[offset..offset + 2] != [0, 0] || !(9..=12).contains(&block_shift)
        {
            return None;
        }
        c.block_size = 1 << block_shift;

        // Create the I/O completion and submission queues (QID 1, depth 4).
        if !c.submit_admin(0x05, 0, c.io_cq.bus, (3 << 16) | 1, 1) {
            return None;
        }
        if !c.submit_admin(0x01, 0, c.io_sq.bus, (3 << 16) | 1, (1 << 16) | 1) {
            return None;
        }

        Some(c)
    }

    fn submit_admin(&mut self, opcode: u32, nsid: u32, prp1: u64, cdw10: u32, cdw11: u32) -> bool {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);

        let cmd = self.asq.phys + (self.sq_tail as u64) * 64;
        let words: [u32; 16] = [
            opcode | ((cid as u32) << 16),
            nsid,
            0,
            0,
            0,
            0,
            (prp1 & 0xFFFF_FFFF) as u32,
            (prp1 >> 32) as u32,
            0,
            0,
            cdw10,
            cdw11,
            0,
            0,
            0,
            0,
        ];
        for (i, w) in words.iter().enumerate() {
            unsafe {
                Self::dma(cmd).cast::<u32>().add(i).write_volatile(w.to_le());
            }
        }

        self.sq_tail = (self.sq_tail + 1) & 3;
        fence(Ordering::SeqCst);
        self.write32(0x1000, self.sq_tail);
        self.complete(false, cid)
    }

    fn submit_io(&mut self, opcode: u32, lba: u64, count: usize, buf_ptr: u64) -> bool {
        if !self.online {
            return false;
        }
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);

        let cmd = self.io_sq.phys + (self.io_sq_tail as u64) * 64;
        let nlb = (count as u32).saturating_sub(1);
        let words: [u32; 16] = [
            opcode | ((cid as u32) << 16),
            1,
            0,
            0,
            0,
            0,
            (buf_ptr & 0xFFFF_FFFF) as u32,
            (buf_ptr >> 32) as u32,
            0,
            0,
            (lba & 0xFFFF_FFFF) as u32,
            (lba >> 32) as u32,
            nlb,
            0,
            0,
            0,
        ];
        for (i, w) in words.iter().enumerate() {
            unsafe {
                Self::dma(cmd).cast::<u32>().add(i).write_volatile(w.to_le());
            }
        }

        self.io_sq_tail = (self.io_sq_tail + 1) & 3;
        fence(Ordering::SeqCst);
        self.write32(0x1000 + 2 * self.stride, self.io_sq_tail);
        self.complete(true, cid)
    }

    fn complete(&mut self, io: bool, cid: u16) -> bool {
        let (queue, head, phase, doorbell) = if io {
            (self.io_cq.phys, self.io_cq_head, self.io_phase, 3)
        } else {
            (self.acq.phys, self.cq_head, self.admin_phase, 1)
        };
        let entry = Self::dma(queue + u64::from(head) * 16);
        let deadline = plan9_arch::hal::timer::ms_since_boot().saturating_add(2_000);
        for attempt in 0u32.. {
            let result = u32::from_le(unsafe { entry.add(12).cast::<u32>().read_volatile() });
            let status = (result >> 16) as u16;
            if (status & 1 != 0) == phase {
                fence(Ordering::SeqCst);
                let next_head = (head + 1) & 3;
                let next_phase = if next_head == 0 { !phase } else { phase };
                if io {
                    self.io_cq_head = next_head;
                    self.io_phase = next_phase;
                } else {
                    self.cq_head = next_head;
                    self.admin_phase = next_phase;
                }
                self.write32(0x1000 + doorbell * self.stride, next_head);
                self.online &= result as u16 == cid;
                if !self.online || status & 0x0ffe != 0 {
                    crate::serial::put_bytes(b"[nvme] completion error, command and result: ");
                    crate::serial::put_hex_u32(u32::from(cid));
                    crate::serial::put_bytes(b" ");
                    crate::serial::put_hex_u32(result);
                    crate::serial::put_bytes(b"\n");
                }
                return self.online && status & 0x0ffe == 0;
            }
            if attempt % 256 == 0 && (self.read32(0x1c) & 2 != 0 || attempt >= 100_000_000
                || plan9_arch::hal::timer::ms_since_boot() >= deadline)
            {
                break;
            }
            core::hint::spin_loop();
        }
        crate::serial::put_bytes(b"[nvme] completion timeout, command: ");
        crate::serial::put_hex_u32(u32::from(cid));
        crate::serial::put_bytes(b"\n");
        self.online = false;
        false
    }
}

impl Drop for NvmeController {
    fn drop(&mut self) {
        let frames = [self.asq, self.acq, self.io_sq, self.io_cq, self.bounce];
        if self.asq.phys == 0 {
            return;
        }
        self.write32(0x14, 0);
        if self.wait_ready(false) {
            #[cfg(target_arch = "powerpc64")]
            if !crate::power64::pci::unmap_dma(&frames.map(|page| page.bus)) {
                crate::serial::put_bytes(b"[nvme] TCE removal failed; DMA pages reserved\n");
                return;
            }
            for frame in frames {
                let _ = crate::vm::free_frame(PhysAddr::new(frame.phys));
            }
        }
    }
}

pub struct NvmeBackend {
    ctrl: Spinlock<NvmeController>,
    model: [u8; 40],
    serial: [u8; 20],
}

impl StorageBackend for NvmeBackend {
    fn read_sectors(&self, lba: u64, count: usize, buf: &mut [u8]) -> SdResult<usize> {
        let mut ctrl = self.ctrl.lock();
        let block = ctrl.block_size;
        let bytes = ctrl.transfer_size(lba, count, buf.len())?;
        let bounce = ctrl.bounce;
        let per_page = 4096 / block;
        for (index, chunk) in buf[..bytes].chunks_mut(4096).enumerate() {
            if !ctrl.submit_io(0x02, lba + (index * per_page) as u64, chunk.len() / block, bounce.bus) {
                return Err(SdError::IoError);
            }
            chunk.copy_from_slice(unsafe { core::slice::from_raw_parts(NvmeController::dma(bounce.phys), chunk.len()) });
        }
        Ok(bytes)
    }

    fn write_sectors(&self, lba: u64, count: usize, buf: &[u8]) -> SdResult<usize> {
        self.ctrl.lock().write(lba, count, buf)
    }

    fn flush(&self) -> SdResult<()> {
        self.ctrl.lock().submit_io(0x00, 0, 0, 0).then_some(()).ok_or(SdError::IoError)
    }

    fn capacity(&self) -> u64 {
        self.ctrl.lock().sectors
    }

    fn block_size(&self) -> usize {
        self.ctrl.lock().block_size
    }

    fn is_online(&self) -> bool {
        self.ctrl.lock().online
    }

    fn supports_checkpoint(&self) -> bool { true }

    fn panic_write(&self, lba: u64, buf: &[u8]) -> SdResult<()> {
        let mut ctrl = self.ctrl.try_lock().ok_or(SdError::NotOnline)?;
        let count = buf.len() / ctrl.block_size;
        if ctrl.write(lba, count, buf)? != buf.len() {
            return Err(SdError::Invalid);
        }
        Ok(())
    }

    unsafe fn panic_write_page(&self, lba: u64, phys: u64) -> SdResult<()> {
        let mut ctrl = self.ctrl.try_lock().ok_or(SdError::NotOnline)?;
        let count = 4096 / ctrl.block_size;
        ctrl.transfer_size(lba, count, 4096)?;
        #[cfg(not(target_arch = "powerpc64"))]
        let bus = phys;
        #[cfg(target_arch = "powerpc64")]
        let bus = {
            // Only the queue and bounce pages have TCEs. The dump includes the
            // bounce page itself, so skip copying when it is the source.
            if phys != ctrl.bounce.phys {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        NvmeController::dma(phys),
                        NvmeController::dma(ctrl.bounce.phys),
                        4096,
                    );
                }
            }
            ctrl.bounce.bus
        };
        ctrl.submit_io(0x01, lba, count, bus).then_some(()).ok_or(SdError::IoError)
    }

    fn panic_flush(&self) -> SdResult<()> {
        let mut ctrl = self.ctrl.try_lock().ok_or(SdError::NotOnline)?;
        ctrl.submit_io(0x00, 0, 0, 0).then_some(()).ok_or(SdError::IoError)
    }

    fn model(&self) -> [u8; 40] {
        self.model
    }

    fn serial(&self) -> [u8; 20] {
        self.serial
    }
}

// ============================================================================
// Probing
// ============================================================================


#[cfg(any(target_arch = "x86_64", target_arch = "sparc64", target_arch = "powerpc"))]
fn probe_ata_channel(mut channel: AtaChannel, backends: &mut Vec<Arc<dyn StorageBackend>>) {
    use plan9_drivers::storage::AtaDeviceType;

    let devices = {
        #[cfg(target_arch = "sparc64")]
        let _interrupts = crate::sparc64::AtaInterrupts::enable(channel.base + 7);
        [channel.identify(false).ok(), channel.identify(true).ok()]
    };
    let channel = Arc::new(Spinlock::new(channel));
    for device in devices.into_iter().flatten() {
        if device.device_type == AtaDeviceType::Pata && device.sectors != 0 {
            backends.push(Arc::new(AtaBackend::new(Arc::clone(&channel), &device)));
        }
    }
}

#[cfg(target_arch = "sparc64")]
fn probe_sabre_ata(backends: &mut Vec<Arc<dyn StorageBackend>>) {
    use crate::sparc64::sabre;
    use plan9_drivers::pci::{pci_config_read_byte, pci_config_read_word, pci_config_write_word};

    for device in crate::dev::pci_iter().filter(|device|
        (device.vendor_id, device.device_id, device.class_code, device.subclass) == (0x1095, 0x0646, 1, 1))
    {
        let Some(bars) = crate::devpci::bar_resources(&device) else { continue };
        let enabled = pci_config_read_byte(device.bus, device.dev, device.func, 0x51);
        let ino = sabre::intx(&device);
        for channel in 0..2 {
            if device.prog_if & (1 << (2 * channel)) == 0 || enabled & (4 << channel) == 0 {
                continue;
            }
            let command = bars[2 * channel];
            let control = bars[2 * channel + 1];
            let io_port = |bar: plan9_drivers::pci::PciBarResource, size: u64| {
                let base = bar.raw & !3;
                (bar.raw & 1 != 0 && bar.size >= size && base != 0 && base <= 0x10000 - size)
                    .then_some(base as u16)
            };
            let (Some(base), Some(ctrl)) = (io_port(command, 8), io_port(control, 4)) else { continue };
            let flags = pci_config_read_word(device.bus, device.dev, device.func, 4) | 1;
            pci_config_write_word(device.bus, device.dev, device.func, 4, flags);
            let mut ata = AtaChannel::new(base, ctrl + 2);
            ata.disable_interrupts();
            ata.status();
            let interrupt = ino.filter(|&ino| sabre::register_io_ack(ino, base + 7));
            let before = interrupt.map(sabre::interrupt_count);
            if interrupt.is_some() {
                pci_config_write_word(device.bus, device.dev, device.func, 4, flags & !(1 << 10));
                ata.enable_interrupts();
            }
            probe_ata_channel(ata, backends);
            if interrupt.map(sabre::interrupt_count) != before {
                crate::serial::put_bytes(b"[sd] Sabre ATA interrupt on channel ");
                crate::serial::put_bytes(if channel == 0 { b"0\n" } else { b"1\n" });
            }
        }
    }
}

unsafe fn storage_registers(base: u64, size: u64) -> *mut u8 {
    #[cfg(target_arch = "powerpc")]
    if plan9_arch::power32::booke::active() {
        return plan9_arch::power32::pci::memory_address(base, size).unwrap_or(0) as *mut u8;
    }
    crate::vm::map_phys_range(base, size)
}

pub fn probe_ahci(device: &PciDeviceInfo) -> Vec<Arc<dyn StorageBackend>> {
    use plan9_drivers::ahci::AhciController;
    use plan9_drivers::pci::{pci_config_read, pci_config_write_word, PciConfigAddr};

    let mut out: Vec<Arc<dyn StorageBackend>> = Vec::new();
    let config = |register| PciConfigAddr::new(device.bus, device.dev, device.func, register);
    let Some(bars) = crate::devpci::bar_resources(device) else { return out };
    let Some((base, size)) = bars[5].memory_range(0x100) else { return out };
    let size = size.min(0x1100);
    let registers = unsafe { storage_registers(base, size) };
    if registers.is_null() {
        return out;
    }
    let command = pci_config_read(config(4)) as u16;
    pci_config_write_word(device.bus, device.dev, device.func, 4, command | 2);
    let mut controller = AhciController::new(registers as usize, size as usize);
    if controller.init().is_err() {
        return out;
    }
    pci_config_write_word(device.bus, device.dev, device.func, 4, command | 6);
    controller.probe_ports();
    let supports_64bit = controller.capability().supports_64bit();

    for port_index in 0..32 {
        let Some(mut port) = controller.take_port(port_index) else { continue };
        let mut frames = Vec::with_capacity(4);
        for _ in 0..4 {
            let Some(frame) = crate::frame_alloc::frame_alloc_zeroed() else { break };
            if !supports_64bit && frame.as_u64() >= (1u64 << 32) {
                let _ = crate::vm::free_frame(frame);
                break;
            }
            frames.push(frame);
        }
        if frames.len() != 4 || port.init(frames[0].as_u64(), frames[1].as_u64(), frames[2].as_u64()).is_err() {
            for frame in frames { let _ = crate::vm::free_frame(frame); }
            continue;
        }
        let identify = match port.identify_device(frames[3].as_u64()) {
            Ok(identify) if identify.supports_lba48() && identify.supports_dma()
                && identify.lba_capacity() > 0 && identify.lba_capacity() <= (1u64 << 48)
                && identify.block_size() >= 512 && identify.block_size().is_power_of_two()
                && identify.block_size() <= plan9_arch::hal::paging::PAGESIZE => identify,
            _ => {
                if port.stop().is_ok() {
                    for frame in frames { let _ = crate::vm::free_frame(frame); }
                }
                continue;
            }
        };
        let block_size = identify.block_size();
        let sectors = identify.lba_capacity();
        let model = identify.model();
        let serial = identify.serial();
        port.identify = Some(identify);
        let backend = AhciBackend { port: Spinlock::new(port), dma_frames: [frames[0], frames[1], frames[2], frames[3]], sectors, block_size, model, serial };
        let mut buffer = alloc::vec![0; block_size];
        if matches!(backend.read_sectors(0, 1, &mut buffer), Ok(bytes) if bytes == block_size) {
            out.push(Arc::new(backend));
        }
    }
    out
}


pub fn probe_nvme(device: &PciDeviceInfo) -> Option<Arc<dyn StorageBackend>> {
    use plan9_drivers::pci::{pci_config_read, pci_config_write_word, PciConfigAddr};

    let config = |register| PciConfigAddr::new(device.bus, device.dev, device.func, register);
    let bars = crate::devpci::bar_resources(device)?;
    let (base, bar_size) = bars[0].memory_range(0x1000)?;
    let map_registers = |size| {
        #[cfg(target_arch = "powerpc64")]
        let registers = crate::power64::pci::memory_address(base, size)? as *mut u8;
        #[cfg(not(target_arch = "powerpc64"))]
        let registers = unsafe { storage_registers(base, size) };
        (!registers.is_null()).then_some(registers)
    };
    let registers = map_registers(0x1000)?;
    let command = pci_config_read(config(4)) as u16;
    pci_config_write_word(device.bus, device.dev, device.func, 4, command | 2);
    let cap = u64::from_le(unsafe { registers.cast::<u64>().read_volatile() });
    let size = 0x1000 + (12 << ((cap >> 32) & 0xf)) + 4;
    if cap == 0 || cap == u64::MAX || size > bar_size {
        pci_config_write_word(device.bus, device.dev, device.func, 4, command);
        return None;
    }
    let Some(registers) = map_registers(size) else {
        pci_config_write_word(device.bus, device.dev, device.func, 4, command);
        return None;
    };
    pci_config_write_word(device.bus, device.dev, device.func, 4, command | 6);
    let ctrl = Spinlock::new(NvmeController::init(registers as usize)?);
    let model = [0u8; 40];
    let serial = [0u8; 20];
    Some(Arc::new(NvmeBackend { ctrl, model, serial }))
}

/// Probe all storage devices on the PCI bus and return the backends.
pub fn probe_all() -> Vec<Arc<dyn StorageBackend>> {
    let mut out = Vec::new();
    #[cfg(target_arch = "sparc64")]
    probe_sabre_ata(&mut out);
    #[cfg(target_arch = "powerpc")]
    for base in crate::power32::ata_channels() {
        // The loader validated the physical Mac I/O window before handoff.
        let mut channel = unsafe { AtaChannel::macio(base) };
        channel.disable_interrupts();
        probe_ata_channel(channel, &mut out);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut channel = AtaChannel::primary();
        channel.disable_interrupts();
        probe_ata_channel(channel, &mut out);
    }

    #[cfg(not(target_arch = "sparc64"))]
    for d in crate::dev::pci_iter() {
        if d.class_code == 0x01 {
            if d.subclass == 0x06 {
                for be in probe_ahci(&d) {
                    out.push(be);
                }
            } else if d.subclass == 0x08 {
                if let Some(be) = probe_nvme(&d) {
                    out.push(be);
                }
            }
        }
    }
    out
}
