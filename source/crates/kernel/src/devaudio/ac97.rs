use alloc::{boxed::Box, vec, vec::Vec};
use core::sync::atomic::{fence, Ordering};
use plan9_arch::hal::io::{inb, inl, inw, outb, outl, outw};
use plan9_arch::x86_64::timer::ms_since_boot;
use plan9_common::types::PhysAddr;
use plan9_drivers::pci::{pci_config_read, pci_config_write, PciConfigAddr};

use crate::dev::{self, Error as DevError};
use crate::proc::{Chan, Proc};
use crate::syscall::{self, Error};

const PAGE: usize = 4096;
const SAMPLE_PAGES: usize = 4;
const CAPACITY: usize = SAMPLE_PAGES * PAGE;
const FRAME: usize = 4;
const GLOBAL_CONTROL: u16 = 0x2c;
const GLOBAL_STATUS: u16 = 0x30;
const CODEC_SEMAPHORE: u16 = 0x34;
const CODEC_READY: u32 = 1 << 8;
const CAPTURE_IRQ: u32 = 1 << 5;
const PLAYBACK_IRQ: u32 = 1 << 6;
const STATUS: u16 = 6;
const CONTROL: u16 = 0x0b;
const HALTED: u16 = 1;
const LAST_VALID: u16 = 1 << 2;
const COMPLETE: u16 = 1 << 3;
const FIFO_ERROR: u16 = 1 << 4;
const ACK: u16 = LAST_VALID | COMPLETE | FIFO_ERROR;
const RESET: u8 = 1 << 1;
const RUN_INTERRUPTS: u8 = 1 | (1 << 2) | (1 << 3) | (1 << 4);
const IOC: u32 = 1 << 31;

static DEVICE: spin::Mutex<Option<Controller>> = spin::Mutex::new(None);

struct DmaPage(u32);

impl DmaPage {
    fn alloc() -> Option<Self> {
        let frame = crate::vm::alloc_frame()?;
        if let Ok(address) = u32::try_from(frame.as_u64()) {
            Some(Self(address))
        } else {
            let _ = crate::vm::free_frame(frame);
            None
        }
    }

    fn ptr(&self) -> *mut u8 {
        crate::vm::phys_to_virt(PhysAddr::new(u64::from(self.0))).as_mut_ptr()
    }
}

impl Drop for DmaPage {
    fn drop(&mut self) {
        let _ = crate::vm::free_frame(PhysAddr::new(u64::from(self.0)));
    }
}

struct Stream {
    port: u16,
    descriptors: DmaPage,
    samples: [DmaPage; SAMPLE_PAGES],
    active: bool,
    events: u16,
    interrupts: u64,
}

impl Stream {
    fn new(port: u16) -> Option<Self> {
        Some(Self {
            port,
            descriptors: DmaPage::alloc()?,
            samples: [
                DmaPage::alloc()?,
                DmaPage::alloc()?,
                DmaPage::alloc()?,
                DmaPage::alloc()?,
            ],
            active: false,
            events: 0,
            interrupts: 0,
        })
    }

    fn load_samples(&self, from: &[u8]) {
        for (page, chunk) in self.samples.iter().zip(from.chunks(PAGE)) {
            unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), page.ptr(), chunk.len()) };
        }
    }

    fn store_samples(&self, to: &mut [u8]) {
        for (page, chunk) in self.samples.iter().zip(to.chunks_mut(PAGE)) {
            unsafe { core::ptr::copy_nonoverlapping(page.ptr(), chunk.as_mut_ptr(), chunk.len()) };
        }
    }

    fn reset(&self) -> bool {
        outb(self.port + CONTROL, 0);
        outb(self.port + CONTROL, RESET);
        wait(|| inb(self.port + CONTROL) & RESET == 0 && inw(self.port + STATUS) & HALTED != 0)
    }

    fn submit(&mut self, count: usize) {
        let mut remaining = count;
        let mut index = 0;
        let descriptors = self.descriptors.ptr().cast::<u32>();
        while remaining != 0 {
            let length = remaining.min(PAGE);
            remaining -= length;
            let address = self.samples[index].0;
            let control = (length / 2) as u32 | if remaining == 0 { IOC } else { 0 };
            unsafe {
                descriptors.add(2 * index).write_volatile(address.to_le());
                descriptors
                    .add(2 * index + 1)
                    .write_volatile(control.to_le());
            }
            index += 1;
        }
        self.active = true;
        self.events = 0;
        fence(Ordering::Release);
        outl(self.port, self.descriptors.0);
        outb(self.port + 5, (index - 1) as u8);
        outb(self.port + CONTROL, RUN_INTERRUPTS);
    }

    fn interrupt(&mut self) {
        let status = inw(self.port + STATUS);
        outw(self.port + STATUS, status & ACK);
        if self.active {
            self.events |= status;
            self.interrupts += 1;
        }
    }

    fn stop(&mut self) {
        outb(self.port + CONTROL, 0);
        outw(self.port + STATUS, ACK);
        self.active = false;
        self.events = 0;
    }
}

struct Controller {
    mixer: u16,
    bus: u16,
    irq: u8,
    variable_rate: bool,
    rate: u16,
    volume: u8,
    master: u8,
    capture: Stream,
    playback: Stream,
}

impl Controller {
    fn stream(&mut self, write: bool) -> &mut Stream {
        if write {
            &mut self.playback
        } else {
            &mut self.capture
        }
    }

    fn codec_write(&self, register: u16, value: u16) -> bool {
        if !wait(|| inb(self.bus + CODEC_SEMAPHORE) & 1 == 0) {
            return false;
        }
        outw(self.mixer + register, value);
        true
    }

    fn codec_read(&self, register: u16) -> Option<u16> {
        wait(|| inb(self.bus + CODEC_SEMAPHORE) & 1 == 0).then(|| inw(self.mixer + register))
    }

    fn set_rate(&mut self, rate: u16) -> Result<(), DevError> {
        if self.capture.active || self.playback.active {
            return Err(DevError::Eagain);
        }
        if rate == self.rate {
            return Ok(());
        }
        if !self.variable_rate || !(8000..=48000).contains(&rate) {
            return Err(DevError::Einval);
        }
        for register in [0x2c, 0x32] {
            if !self.codec_write(register, rate) || self.codec_read(register) != Some(rate) {
                for undo in [0x2c, 0x32] {
                    self.codec_write(undo, self.rate);
                }
                return Err(DevError::Eio);
            }
        }
        self.rate = rate;
        Ok(())
    }

    fn set_volume(&mut self, volume: u8, master: u8) -> Result<(), DevError> {
        for (register, value) in [(0x18, volume), (0x02, master)] {
            let attenuation = u16::from(100 - value) * 31 / 100;
            let setting = if value == 0 {
                1 << 15
            } else {
                (attenuation << 8) | attenuation
            };
            if !self.codec_write(register, setting) {
                return Err(DevError::Eio);
            }
            if register == 0x18 {
                self.volume = value
            } else {
                self.master = value
            }
        }
        Ok(())
    }
}

fn wait(ready: impl Fn() -> bool) -> bool {
    let deadline = ms_since_boot() + 100;
    loop {
        if ready() {
            return true;
        }
        if ms_since_boot() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

fn io_bar(value: u32, size: u32) -> Option<u16> {
    let base = value & !3;
    (value & 1 != 0 && base != 0 && base <= 0x10000 - size).then_some(base as u16)
}

fn probe() -> Option<Controller> {
    let pci =
        dev::pci_iter().find(|device| device.vendor_id == 0x8086 && device.device_id == 0x2415)?;
    let register = |offset| PciConfigAddr::new(pci.bus, pci.dev, pci.func, offset);
    let mixer = io_bar(pci_config_read(register(0x10)), 0x100)?;
    let bus = io_bar(pci_config_read(register(0x14)), 0x40)?;
    let irq = pci_config_read(register(0x3c)) as u8;
    if !matches!(irq, 3..=7 | 9..=12 | 14..=15) {
        return None;
    }
    let command = pci_config_read(register(4)) & 0xffff;
    pci_config_write(register(4), (command | 5) & !(1 << 10));
    let result = (|| {
        outl(bus + GLOBAL_CONTROL, 0);
        plan9_arch::hal::io::io_delay();
        outl(bus + GLOBAL_CONTROL, 2);
        if !wait(|| inl(bus + GLOBAL_STATUS) & CODEC_READY != 0) {
            return None;
        }
        let mut controller = Controller {
            mixer,
            bus,
            irq,
            variable_rate: false,
            rate: 48000,
            volume: 0,
            master: 0,
            capture: Stream::new(bus)?,
            playback: Stream::new(bus + 0x10)?,
        };
        if !controller.capture.reset()
            || !controller.playback.reset()
            || !controller.codec_write(0, 0)
            || !controller.codec_write(0x26, 0)
            || !wait(|| {
                controller
                    .codec_read(0x26)
                    .is_some_and(|power| power & 0xf == 0xf)
            })
            || !controller.codec_write(0x1a, 0x0404)
            || !controller.codec_write(0x1c, 0)
            || controller.set_volume(100, 100).is_err()
        {
            return None;
        }
        controller.variable_rate = controller
            .codec_read(0x28)
            .is_some_and(|caps| caps & 1 != 0)
            && controller.codec_write(0x2a, 1)
            && controller
                .codec_read(0x2a)
                .is_some_and(|control| control & 1 != 0);
        Some(controller)
    })();
    if result.is_none() {
        pci_config_write(register(4), command);
    }
    result
}

pub(super) fn init() {
    let Some(controller) = probe() else { return };
    let irq = controller.irq;
    *DEVICE.lock() = Some(controller);
    let port = 0x4d0 + u16::from(irq / 8);
    outb(port, inb(port) | (1 << (irq % 8)));
    if irq >= 8 {
        outb(0x21, inb(0x21) & !(1 << 2));
    }
    let mask = if irq < 8 { 0x21 } else { 0xa1 };
    outb(mask, inb(mask) & !(1 << (irq % 8)));
    crate::serial::put_bytes(b"[ac97] Intel ICH PCM DMA enabled\n");
}

pub(crate) fn interrupt(irq: u8) -> bool {
    let mut device = DEVICE.lock();
    let Some(controller) = device.as_mut().filter(|controller| controller.irq == irq) else {
        return false;
    };
    let status = inl(controller.bus + GLOBAL_STATUS);
    if status & CAPTURE_IRQ != 0 {
        controller.capture.interrupt();
    }
    if status & PLAYBACK_IRQ != 0 {
        controller.playback.interrupt();
    }
    true
}

pub(super) fn status() -> Option<(u16, u8, u8, u64, u64)> {
    DEVICE.lock().as_ref().map(|controller| {
        (
            controller.rate,
            controller.volume,
            controller.master,
            controller.playback.interrupts,
            controller.capture.interrupts,
        )
    })
}

pub(super) fn configure_rate(rate: u16) -> Result<(), DevError> {
    DEVICE
        .lock()
        .as_mut()
        .ok_or(DevError::Enoent)?
        .set_rate(rate)
}

pub(super) fn configure_volume(volume: u8, master: Option<u8>) -> Result<(), DevError> {
    let mut device = DEVICE.lock();
    let controller = device.as_mut().ok_or(DevError::Enoent)?;
    controller.set_volume(volume, master.unwrap_or(controller.master))
}

pub(crate) struct PendingAudio {
    channel: Box<dyn Chan>,
    address: u64,
    count: usize,
    write: bool,
    deadline: Option<u64>,
    buffer: Vec<u8>,
}

impl PendingAudio {
    pub(crate) fn start(
        channel: Box<dyn Chan>,
        address: u64,
        count: usize,
        write: bool,
        positioned: bool,
    ) -> Result<Self, Box<dyn Chan>> {
        if positioned
            || !channel.io_device_chan().as_ref().is_some_and(super::is_pcm)
            || DEVICE.lock().is_none()
        {
            return Err(channel);
        }
        let size = count.min(CAPACITY);
        Ok(Self {
            channel,
            address,
            count,
            write,
            deadline: None,
            buffer: vec![0; size],
        })
    }

    pub(crate) fn poll(&mut self, proc: &Proc) -> syscall::Result<Option<usize>> {
        if proc.has_pending_signals() {
            return Err(Error::Eintr);
        }
        if self.count % FRAME != 0 {
            return Err(Error::Einval);
        }
        if (self.write && self.channel.access_mode() == 0)
            || (!self.write && self.channel.access_mode() == 1)
        {
            return Err(Error::Ebadusefd);
        }
        if self.count == 0 {
            return Ok(Some(0));
        }
        let mut device = DEVICE.lock();
        let stream = device.as_mut().ok_or(Error::Eio)?.stream(self.write);
        if let Some(deadline) = self.deadline {
            if stream.events & FIFO_ERROR != 0 || ms_since_boot() >= deadline {
                return Err(Error::Eio);
            }
            if stream.events & (HALTED | COMPLETE | LAST_VALID) != HALTED | COMPLETE | LAST_VALID {
                return Ok(None);
            }
            fence(Ordering::Acquire);
            if !self.write {
                stream.store_samples(&mut self.buffer);
            }
            stream.stop();
            self.deadline = None;
            drop(device);
            if !self.write {
                syscall::put_user_bytes(proc, self.address, &self.buffer)?;
            }
            return Ok(Some(self.buffer.len()));
        }
        if stream.active {
            return Ok(None);
        }
        if !stream.reset() {
            return Err(Error::Eio);
        }
        if self.write {
            syscall::get_user_bytes(proc, self.address, &mut self.buffer)?;
            stream.load_samples(&self.buffer);
        }
        stream.submit(self.buffer.len());
        self.deadline = Some(ms_since_boot() + 2000);
        Ok(None)
    }
}

impl Drop for PendingAudio {
    fn drop(&mut self) {
        if self.deadline.is_some() {
            if let Some(controller) = DEVICE.lock().as_mut() {
                controller.stream(self.write).stop();
            }
        }
    }
}
