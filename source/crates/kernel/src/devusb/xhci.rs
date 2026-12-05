use alloc::{vec, vec::Vec};
use core::sync::atomic::{fence, Ordering};
use plan9_arch::hal::timer::{frequency, ms_since_boot};
use plan9_common::types::PhysAddr;
use plan9_drivers::{
    pci,
    usb::boot_hid::{boot_interface, BootHid},
    usb::mass_storage::BulkEndpoint,
};

use crate::dev::{Error, PciDeviceInfo};

mod hub;
mod serial;
mod storage;
use self::hub::{Hub, Translator};
use self::serial::{Serial, SerialKind};
use self::storage::Storage;
use super::{Geometry, MAX_LUNS};

const PAGE: usize = 4096;
const RING_COUNT: usize = PAGE / 16;
const PORT_CONNECTED: u32 = 1;
const PORT_ENABLED: u32 = 2;
const PORT_OVERCURRENT: u32 = 1 << 3;
const PORT_RESET: u32 = 1 << 4;
const PORT_POWER: u32 = 1 << 9;
const PORT_CONNECT_CHANGE: u32 = 1 << 17;
const PORT_WARM_RESET_CHANGE: u32 = 1 << 19;
const PORT_CHANGES: u32 = 0x7f << 17;
const PORT_WARM_RESET: u32 = 1 << 31;
const HOST_FAILURE: u32 = (1 << 2) | (1 << 12);
const IOC: u32 = 1 << 5;
const ISP: u32 = 1 << 2;
const SUCCESS: u8 = 1;
const STALL: u8 = 6;
const SHORT: u8 = 13;

fn wait(timeout_ms: u64, mut ready: impl FnMut() -> bool) -> Result<(), Error> {
    let start = ms_since_boot();
    loop {
        if ready() {
            return Ok(());
        }
        if ms_since_boot().saturating_sub(start) >= timeout_ms {
            return Err(Error::Eio);
        }
        core::hint::spin_loop();
    }
}

struct Dma {
    physical: PhysAddr,
    #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
    bus: u64,
}

impl Dma {
    fn new(address64: bool) -> Result<Self, Error> {
        let physical = crate::vm::alloc_frame().ok_or(Error::Enomem)?;
        #[cfg(target_arch = "sparc64")]
        let Some([bus]) = crate::sparc64::sabre::map_dma(&[physical]) else {
            let _ = crate::vm::free_frame(physical);
            return Err(Error::Enomem);
        };
        #[cfg(target_arch = "powerpc64")]
        let Some([bus]) = crate::power64::pci::map_owned_dma([physical]) else {
            return Err(Error::Enomem);
        };
        let page = Self {
            physical,
            #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
            bus,
        };
        if !address64 && page.addr() > u64::from(u32::MAX) {
            return Err(Error::Enomem);
        }
        page.zero();
        Ok(page)
    }

    fn addr(&self) -> u64 {
        #[cfg(any(target_arch = "sparc64", target_arch = "powerpc64"))]
        return self.bus;
        #[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
        self.physical.as_u64()
    }

    fn ptr(&self) -> *mut u8 {
        #[cfg(target_arch = "mips64")]
        return pci::dma_address(self.physical.as_u64()) as *mut u8;
        #[cfg(not(target_arch = "mips64"))]
        crate::vm::phys_to_virt(self.physical).as_mut_ptr()
    }

    fn write(&self, at: usize, value: u32) {
        debug_assert!(at <= PAGE - 4 && at % 4 == 0);
        unsafe {
            self.ptr()
                .add(at)
                .cast::<u32>()
                .write_volatile(value.to_le())
        };
    }

    fn read(&self, at: usize) -> u32 {
        debug_assert!(at <= PAGE - 4 && at % 4 == 0);
        u32::from_le(unsafe { self.ptr().add(at).cast::<u32>().read_volatile() })
    }

    fn write64(&self, at: usize, value: u64) {
        self.write(at, value as u32);
        self.write(at + 4, (value >> 32) as u32);
    }

    fn zero(&self) {
        unsafe { self.ptr().write_bytes(0, PAGE) };
    }

    fn copy_in(&self, bytes: &[u8]) {
        assert!(bytes.len() <= PAGE);
        for (index, byte) in bytes.iter().enumerate() {
            unsafe { self.ptr().add(index).write_volatile(*byte) };
        }
    }

    fn copy_out(&self, bytes: &mut [u8]) {
        assert!(bytes.len() <= PAGE);
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = unsafe { self.ptr().add(index).read_volatile() };
        }
    }
}

impl Drop for Dma {
    fn drop(&mut self) {
        #[cfg(target_arch = "sparc64")]
        crate::sparc64::sabre::unmap_dma(&[self.bus]);
        #[cfg(target_arch = "powerpc64")]
        if !crate::power64::pci::unmap_dma(&[self.bus]) {
            return;
        }
        let _ = crate::vm::free_frame(self.physical);
    }
}

#[derive(Clone, Copy, Default)]
struct Trb(u64, u32, u32);

impl Trb {
    fn kind(self) -> u32 {
        (self.2 >> 10) & 63
    }

    fn slot(self) -> u8 {
        (self.2 >> 24) as u8
    }

    fn code(self) -> u8 {
        (self.1 >> 24) as u8
    }
}

struct Ring {
    page: Dma,
    next: usize,
    cycle: bool,
}

impl Ring {
    fn dequeue(&self) -> u64 {
        (self.page.addr() + (self.next * 16) as u64) | u64::from(self.cycle)
    }

    fn new(address64: bool) -> Result<Self, Error> {
        Ok(Self {
            page: Dma::new(address64)?,
            next: 0,
            cycle: true,
        })
    }

    fn enqueue<const COUNT: usize>(&mut self, entries: [Trb; COUNT]) -> [u64; COUNT] {
        let first = self.next * 16;
        let mut addresses = [0; COUNT];
        for (index, Trb(parameter, status, flags)) in entries.into_iter().enumerate() {
            let offset = self.next * 16;
            let cycle = u32::from(self.cycle);
            self.page.write64(offset, parameter);
            self.page.write(offset + 8, status);
            self.page
                .write(offset + 12, flags | (cycle ^ u32::from(index == 0)));
            addresses[index] = self.page.addr() + offset as u64;
            self.next += 1;
            if self.next == RING_COUNT - 1 {
                let link = self.next * 16;
                self.page.write64(link, self.page.addr());
                self.page.write(link + 8, 0);
                self.page.write(
                    link + 12,
                    (6 << 10) | 2 | cycle | if index + 1 < COUNT { 16 } else { 0 },
                );
                self.cycle = !self.cycle;
                self.next = 0;
            }
        }
        fence(Ordering::Release);
        self.page.write(first + 12, self.page.read(first + 12) ^ 1);
        fence(Ordering::SeqCst);
        addresses
    }
}

struct PciCommand {
    bus: u8,
    device: u8,
    function: u8,
    saved: u16,
}

impl PciCommand {
    fn new(device: &PciDeviceInfo) -> Self {
        let saved = pci::pci_config_read_word(device.bus, device.dev, device.func, 4);
        Self {
            bus: device.bus,
            device: device.dev,
            function: device.func,
            saved,
        }
    }

    fn set(&self, value: u16) {
        pci::pci_config_write_word(self.bus, self.device, self.function, 4, value);
    }
}

impl Drop for PciCommand {
    fn drop(&mut self) {
        self.set(self.saved & !4);
    }
}

struct Registers {
    base: usize,
    size: usize,
}

#[derive(Clone, Copy)]
struct PortProtocol {
    major: u8,
    slot_type: u8,
    speeds: [u8; 16],
}

impl PortProtocol {
    const UNKNOWN: Self = Self {
        major: 0,
        slot_type: 0,
        speeds: [0; 16],
    };

    fn speed_id(self, speed: u8) -> Option<u8> {
        if self.major == 0 {
            return Some(speed);
        }
        self.speeds.iter().position(|&kind| kind == speed).map(|index| index as u8)
    }

    fn new(major: u8, minor: u8, slot_type: u8, ids: impl ExactSizeIterator<Item = u32>) -> Self {
        Self {
            major,
            slot_type,
            speeds: plan9_drivers::usb::hub::xhci_speeds(major, minor, ids),
        }
    }
}

impl Registers {
    fn contains(&self, offset: usize, length: usize) -> bool {
        offset
            .checked_add(length)
            .is_some_and(|end| end <= self.size)
    }

    fn read(&self, offset: usize) -> u32 {
        debug_assert!(self.contains(offset, 4));
        #[cfg(target_arch = "sparc64")]
        {
            let value: u64;
            unsafe {
                core::arch::asm!("lda [{address}] 0x1d, {value}",
                    address = in(reg) self.base + offset, value = out(reg) value,
                    options(nostack, preserves_flags));
            }
            value as u32
        }
        #[cfg(target_arch = "powerpc64")]
        return u32::from_le(unsafe { plan9_arch::power64::pci_mmio_read((self.base + offset) as u64, 4) } as u32);
        #[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
        {
            let value = unsafe { ((self.base + offset) as *const u32).read_volatile() };
            #[cfg(target_arch = "riscv64")]
            plan9_arch::riscv64::cpu::fence_io();
            #[cfg(target_arch = "loongarch64")]
            plan9_arch::loongarch64::cpu::dbar();
            #[cfg(target_arch = "mips64")]
            plan9_arch::mips64::cpu::sync();
            u32::from_le(value)
        }
    }

    fn write(&self, offset: usize, value: u32) {
        debug_assert!(self.contains(offset, 4));
        #[cfg(target_arch = "sparc64")]
        unsafe {
            core::arch::asm!("sta {value}, [{address}] 0x1d",
                address = in(reg) self.base + offset, value = in(reg) u64::from(value),
                options(nostack, preserves_flags));
        }
        #[cfg(target_arch = "powerpc64")]
        unsafe { plan9_arch::power64::pci_mmio_write((self.base + offset) as u64, 4, u64::from(value.to_le())) };
        #[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
        {
            #[cfg(target_arch = "aarch64")]
            plan9_arch::aarch64::cpu::dmb_sy();
            #[cfg(target_arch = "riscv64")]
            plan9_arch::riscv64::cpu::fence_io();
            #[cfg(target_arch = "loongarch64")]
            plan9_arch::loongarch64::cpu::dbar();
            #[cfg(target_arch = "mips64")]
            plan9_arch::mips64::cpu::sync();
            unsafe { ((self.base + offset) as *mut u32).write_volatile(value.to_le()) };
            #[cfg(target_arch = "riscv64")]
            plan9_arch::riscv64::cpu::fence_io();
            #[cfg(target_arch = "loongarch64")]
            plan9_arch::loongarch64::cpu::dbar();
            #[cfg(target_arch = "mips64")]
            plan9_arch::mips64::cpu::sync();
        }
    }

    fn write64(&self, offset: usize, value: u64) {
        self.write(offset, value as u32);
        self.write(offset + 4, (value >> 32) as u32);
    }

    fn take_ownership(&self, mut offset: usize, ports: &mut [PortProtocol]) -> Result<(), Error> {
        for _ in 0..256 {
            if offset == 0 {
                return Ok(());
            }
            if !self.contains(offset, 4) || offset < 0x20 {
                return Err(Error::Eio);
            }
            let header = self.read(offset);
            let next = ((header >> 8) & 0xff) as usize * 4;
            if header & 0xff == 1 {
                if !self.contains(offset, 8) {
                    return Err(Error::Eio);
                }
                self.write(offset, header | (1 << 24));
                wait(1000, || self.read(offset) & (1 << 16) == 0)?;
                self.write(offset + 4, self.read(offset + 4) & 0xe000_1fee);
            } else if header & 0xff == 2 {
                if !self.contains(offset, 16) || (next != 0 && next < 16) {
                    return Err(Error::Eio);
                }
                if self.read(offset + 4) == u32::from_le_bytes(*b"USB ") {
                    let info = self.read(offset + 8);
                    let start = (info & 0xff) as usize;
                    let count = ((info >> 8) & 0xff) as usize;
                    let speeds = (info >> 28) as usize;
                    let length = 16 + speeds * 4;
                    if start == 0
                        || count == 0
                        || start + count > ports.len() + 1
                        || !self.contains(offset, length)
                        || (next != 0 && next < length)
                    {
                        return Err(Error::Eio);
                    }
                    let range = &mut ports[start - 1..start - 1 + count];
                    if range.iter().any(|protocol| protocol.major != 0) {
                        return Err(Error::Eio);
                    }
                    range.fill(PortProtocol::new(
                        (header >> 24) as u8,
                        (header >> 16) as u8,
                        (self.read(offset + 12) & 31) as u8,
                        (0..speeds).map(|index| self.read(offset + 16 + index * 4)),
                    ));
                }
            }
            offset = if next == 0 { 0 } else { offset + next };
        }
        Err(Error::Eio)
    }
}

struct Hid {
    descriptor: BootHid,
    ring: Ring,
    data: Dma,
    pending: Option<u64>,
    completion: Option<Trb>,
    failed: bool,
}

struct BulkPipe {
    descriptor: BulkEndpoint,
    ring: Ring,
}

impl BulkPipe {
    fn new(descriptor: BulkEndpoint, address64: bool) -> Result<Self, Error> {
        Ok(Self { descriptor, ring: Ring::new(address64)? })
    }

    fn id(&self) -> u8 {
        (self.descriptor.address & 15) * 2 + (self.descriptor.address >> 7)
    }
}

impl Hid {
    fn endpoint_id(&self) -> u8 {
        (self.descriptor.endpoint & 15) * 2 + 1
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Location {
    pub root: u8,
    pub route: u32,
}

impl Location {
    fn depth(self) -> u32 {
        (u32::BITS - self.route.leading_zeros()).div_ceil(4)
    }

    fn child(self, port: u8) -> Option<Self> {
        let depth = self.depth();
        (depth < 5 && (1..=15).contains(&port)).then(|| Self {
            root: self.root,
            route: self.route | (u32::from(port) << (depth * 4)),
        })
    }

    fn contains(self, other: Self) -> bool {
        let mask = (1 << (self.depth() * 4)) - 1;
        self.root == other.root && other.route & mask == self.route
    }
}

pub(super) struct Device {
    pub location: Location,
    pub generation: u32,
    pub descriptors: Vec<u8>,
    pub speed: u8,
    slot: u8,
    input: Dma,
    output: Dma,
    control: Ring,
    control_failed: bool,
    data: Dma,
    hub: Option<Hub>,
    translator: Option<Translator>,
    hid: Option<Hid>,
    serial: Option<Serial>,
    storage: Option<storage::Storage>,
}

impl Device {
    fn new(location: Location, generation: u32, speed: u8, address64: bool) -> Result<Self, Error> {
        Ok(Self {
            location,
            generation,
            speed,
            slot: 0,
            descriptors: Vec::new(),
            input: Dma::new(address64)?,
            output: Dma::new(address64)?,
            control: Ring::new(address64)?,
            control_failed: false,
            data: Dma::new(address64)?,
            hub: None,
            translator: None,
            hid: None,
            serial: None,
            storage: None,
        })
    }

    pub fn protocol(&self) -> Option<u8> {
        self.hid.as_ref().map(|hid| hid.descriptor.protocol)
    }

    pub fn is_hub(&self) -> bool {
        self.hub.is_some()
    }

    pub fn serial_label(&self) -> Option<&'static str> {
        self.serial.as_ref().filter(|serial| serial.online()).map(Serial::label)
    }

    fn needs_probe(&self) -> bool {
        self.control_failed
            || self.storage.as_ref().is_some_and(Storage::needs_probe)
            || self.serial.as_ref().is_some_and(|serial| !serial.online())
    }

    pub fn disks(&self) -> [Option<Geometry>; MAX_LUNS] {
        self.storage.as_ref().map_or([None; MAX_LUNS], Storage::disks)
    }
}

pub(super) struct Controller {
    pci: PciCommand,
    registers: Registers,
    operational: usize,
    doorbells: usize,
    interrupt: usize,
    ports: u8,
    protocols: Vec<PortProtocol>,
    address64: bool,
    context: usize,
    dcbaa: Dma,
    commands: Ring,
    events: Ring,
    _erst: Dma,
    _scratch: Vec<Dma>,
    devices: Vec<Device>,
    generation: u32,
    failed: bool,
}

impl Controller {
    pub fn online(&self) -> bool {
        !self.failed
    }

    pub fn start(device: &PciDeviceInfo) -> Result<Self, Error> {
        if frequency() < 1000 {
            return Err(Error::Enotsup);
        }
        let bars = crate::devpci::bar_resources(device).ok_or(Error::Enoent)?;
        let (physical, size) = bars[0].memory_range(0x1000).ok_or(Error::Enotsup)?;
        let size = size.min(1024 * 1024) as usize;
        #[cfg(target_arch = "aarch64")]
        let base = {
            if physical + size as u64 > plan9_arch::aarch64::RAM_PHYS_BASE {
                return Err(Error::Enotsup);
            }
            pci::mmio_address(physical) as usize
        };
        #[cfg(target_arch = "sparc64")]
        let base = crate::sparc64::sabre::memory_address(physical, size as u64)
            .ok_or(Error::Enotsup)?.as_u64() as usize;
        #[cfg(target_arch = "powerpc64")]
        let base = crate::power64::pci::memory_address(physical, size as u64).ok_or(Error::Enotsup)? as usize;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "sparc64", target_arch = "powerpc64")))]
        let base = unsafe { crate::vm::map_phys_range(physical, size as u64) } as usize;
        if base == 0 {
            return Err(Error::Enomem);
        }
        let pci = PciCommand::new(device);
        pci.set((pci.saved | 2 | (1 << 10)) & !4);
        let registers = Registers { base, size };
        let caps = registers.read(0x10);
        let operational = (registers.read(0) & 0xff) as usize;
        let topology = registers.read(4);
        let slots = ((topology & 0xff) as usize).min(32);
        let ports = (topology >> 24) as u8;
        let doorbells = (registers.read(0x14) & !3) as usize;
        let interrupt = (registers.read(0x18) & !31) as usize + 0x20;
        if slots == 0
            || ports == 0
            || operational < 0x20
            || operational % 4 != 0
            || doorbells < 0x20
            || interrupt < 0x40
            || !registers.contains(operational, 0x400 + usize::from(ports) * 16)
            || !registers.contains(doorbells, (slots + 1) * 4)
            || !registers.contains(interrupt, 0x20)
        {
            return Err(Error::Enotsup);
        }
        let mut protocols = vec![PortProtocol::UNKNOWN; usize::from(ports)];
        registers.take_ownership(((caps >> 16) as usize) * 4, &mut protocols)?;
        wait(1000, || registers.read(operational + 4) & (1 << 11) == 0)?;
        registers.write(operational, 0);
        wait(100, || registers.read(operational + 4) & 1 != 0)?;
        registers.write(operational, 2);
        wait(1000, || {
            registers.read(operational) & 2 == 0 && registers.read(operational + 4) & (1 << 11) == 0
        })?;
        if registers.read(operational + 8) & 1 == 0 {
            return Err(Error::Enotsup);
        }
        let address64 = caps & 1 != 0;
        let dcbaa = Dma::new(address64)?;
        let commands = Ring::new(address64)?;
        let events = Ring::new(address64)?;
        let erst = Dma::new(address64)?;
        let scratch_caps = registers.read(8);
        let scratch_count = (((scratch_caps >> 16) & 0x3e0) | (scratch_caps >> 27)) as usize;
        let mut scratch = Vec::new();
        if scratch_count > PAGE / 8 {
            return Err(Error::Enotsup);
        }
        if scratch_count != 0 {
            let array = Dma::new(address64)?;
            for index in 0..scratch_count {
                let page = Dma::new(address64)?;
                array.write64(index * 8, page.addr());
                scratch.push(page);
            }
            dcbaa.write64(0, array.addr());
            scratch.push(array);
        }
        erst.write64(0, events.page.addr());
        erst.write(8, RING_COUNT as u32);
        fence(Ordering::SeqCst);
        pci.set(pci.saved | 6 | (1 << 10));
        registers.write64(operational + 0x30, dcbaa.addr());
        registers.write64(operational + 0x18, commands.page.addr() | 1);
        registers.write(operational + 0x38, slots as u32);
        registers.write(interrupt, 1);
        registers.write(interrupt + 8, 1);
        registers.write64(interrupt + 0x18, events.page.addr());
        registers.write64(interrupt + 0x10, erst.addr());
        let mut controller = Self {
            pci,
            registers,
            operational,
            doorbells,
            interrupt,
            ports,
            protocols,
            address64,
            context: if caps & 4 != 0 { 64 } else { 32 },
            dcbaa,
            commands,
            events,
            _erst: erst,
            _scratch: scratch,
            devices: Vec::new(),
            generation: 0,
            failed: false,
        };
        controller.registers.write(operational, 1);
        wait(100, || controller.registers.read(operational + 4) & 1 == 0)?;
        controller.command(Trb(0, 0, 23 << 10))?;
        if caps & (1 << 3) != 0 {
            for port in 1..=ports {
                let register = controller.port_register(port);
                if controller.registers.read(register) & PORT_POWER == 0 {
                    controller.registers.write(register, PORT_POWER);
                }
            }
        }
        Ok(controller)
    }

    fn next_event(&mut self) -> Option<Trb> {
        let offset = self.events.next * 16;
        let flags = self.events.page.read(offset + 12);
        if flags & 1 != u32::from(self.events.cycle) {
            return None;
        }
        fence(Ordering::Acquire);
        let parameter = u64::from(self.events.page.read(offset))
            | (u64::from(self.events.page.read(offset + 4)) << 32);
        let event = Trb(parameter, self.events.page.read(offset + 8), flags);
        self.events.next += 1;
        if self.events.next == RING_COUNT {
            self.events.next = 0;
            self.events.cycle = !self.events.cycle;
        }
        self.registers.write64(
            self.interrupt + 0x18,
            (self.events.page.addr() + (self.events.next * 16) as u64) | 8,
        );
        if event.kind() == 37 {
            self.fail();
        }
        Some(event)
    }

    fn health(&mut self) -> Result<(), Error> {
        if self.failed || self.registers.read(self.operational + 4) & HOST_FAILURE != 0 {
            self.fail();
            return Err(Error::Eio);
        }
        Ok(())
    }

    fn fail(&mut self) {
        self.failed = true;
        self.registers.write(self.operational, 0);
        self.pci.set((self.pci.saved | 2 | (1 << 10)) & !4);
    }

    fn route(&mut self, event: Trb) {
        if event.kind() != 32 {
            return;
        }
        let Some(device) = self.devices.iter_mut().find(|device| device.slot == event.slot()) else {
            return;
        };
        if let Some(hid) = device.hid.as_mut() {
            if u32::from(hid.endpoint_id()) == (event.2 >> 16) & 31 && hid.pending == Some(event.0)
            {
                hid.pending = None;
                hid.completion = Some(event);
            }
        }
        if let Some(serial) = device.serial.as_mut() {
            serial.complete(event);
        }
    }

    fn command(&mut self, command: Trb) -> Result<Trb, Error> {
        let result = self.command_result(command)?;
        if result.code() == SUCCESS { Ok(result) } else { Err(Error::Eio) }
    }

    fn command_result(&mut self, command: Trb) -> Result<Trb, Error> {
        self.health()?;
        let [address] = self.commands.enqueue([command]);
        self.registers.write(self.doorbells, 0);
        let mut result = None;
        if wait(500, || {
            while let Some(event) = self.next_event() {
                if event.kind() == 33 && event.0 == address {
                    result = Some(event);
                    return true;
                }
                self.route(event);
            }
            self.health().is_err()
        })
        .is_err()
        {
            self.fail();
        }
        self.health()?;
        result.ok_or(Error::Eio)
    }

    fn control(
        &mut self,
        device: &mut Device,
        request: [u8; 8],
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        self.control_transfer(device, request, buffer)?.ok_or(Error::Eio)
    }

    fn control_transfer(
        &mut self,
        device: &mut Device,
        request: [u8; 8],
        buffer: &mut [u8],
    ) -> Result<Option<usize>, Error> {
        self.health()?;
        if device.control_failed {
            return Err(Error::Eio);
        }
        let input = request[0] & 0x80 != 0;
        let length = buffer.len();
        if length > PAGE || length != usize::from(u16::from_le_bytes([request[6], request[7]])) {
            return Err(Error::Einval);
        }
        let setup_type = if length == 0 {
            0
        } else if input {
            3
        } else {
            2
        };
        let setup = Trb(
            u64::from_le_bytes(request),
            8,
            (2 << 10) | (1 << 6) | (setup_type << 16),
        );
        let status = Trb(
            0,
            0,
            (4 << 10) | IOC | (u32::from(length == 0 || !input) << 16),
        );
        let (data, last) = if length == 0 {
            let [_, last] = device.control.enqueue([setup, status]);
            (None, last)
        } else {
            if !input {
                device.data.copy_in(buffer);
            }
            let [_, data, last] = device.control.enqueue([
                setup,
                Trb(
                    device.data.addr(),
                    length as u32,
                    (3 << 10) | ISP | (u32::from(input) << 16),
                ),
                status,
            ]);
            (Some(data), last)
        };
        self.registers
            .write(self.doorbells + usize::from(device.slot) * 4, 1);
        let mut transferred = length;
        let mut completion = None;
        let result = wait(250, || {
            while let Some(event) = self.next_event() {
                if event.kind() == 32 && event.slot() == device.slot && (event.2 >> 16) & 31 == 1 {
                    if Some(event.0) == data && event.code() == SHORT {
                        transferred = length.saturating_sub((event.1 & 0xff_ffff) as usize);
                        continue;
                    }
                    completion = Some(event);
                    return true;
                }
                if event.kind() == 32 && event.slot() == device.slot {
                    if let Some(serial) = device.serial.as_mut() {
                        serial.complete(event);
                    }
                }
                self.route(event);
            }
            self.health().is_err()
        });
        if result.is_err() || self.health().is_err() {
            device.control_failed = true;
            return Err(Error::Eio);
        }
        match completion {
            Some(event) if event.0 == last && event.code() == SUCCESS => (),
            Some(event) if event.code() == STALL => {
                let flags = (u32::from(device.slot) << 24) | (1 << 16);
                device.control_failed = true;
                self.command(Trb(0, 0, flags | (14 << 10)))?;
                self.command(Trb(device.control.dequeue(), 0, flags | (16 << 10)))?;
                device.control_failed = false;
                return Ok(None);
            }
            _ => {
                device.control_failed = true;
                return Err(Error::Eio);
            }
        }
        if input {
            device.data.copy_out(&mut buffer[..transferred]);
        }
        Ok(Some(transferred))
    }

    fn port_register(&self, port: u8) -> usize {
        self.operational + 0x400 + (usize::from(port) - 1) * 16
    }

    fn port_live(&self, port: u8) -> bool {
        self.registers.read(self.port_register(port))
            & (PORT_CONNECTED | PORT_ENABLED | PORT_CONNECT_CHANGE | PORT_OVERCURRENT)
            == PORT_CONNECTED | PORT_ENABLED
    }

    fn prepare_port(&self, port: u8, protocol: PortProtocol) -> Result<(u8, u8), Error> {
        let register = self.port_register(port);
        let mut status = self.registers.read(register);
        if status & PORT_POWER == 0 {
            self.registers.write(register, PORT_POWER);
            let start = ms_since_boot();
            wait(100, || ms_since_boot().saturating_sub(start) >= 20)?;
            status = self.registers.read(register);
        }
        if status & PORT_CONNECTED == 0 || status & PORT_OVERCURRENT != 0 {
            return Err(Error::Enoent);
        }
        let superspeed = protocol.major == 3 || (protocol.major == 0 && (status >> 10) & 15 >= 4);
        if !superspeed {
            self.registers
                .write(register, PORT_POWER | (status & PORT_CHANGES));
            let start = ms_since_boot();
            wait(150, || {
                let value = self.registers.read(register);
                value & PORT_CONNECTED == 0
                    || value & PORT_CONNECT_CHANGE != 0
                    || ms_since_boot().saturating_sub(start) >= 100
            })?;
            status = self.registers.read(register);
            if status & (PORT_CONNECTED | PORT_CONNECT_CHANGE | PORT_OVERCURRENT) != PORT_CONNECTED
            {
                return Err(Error::Enoent);
            }
        }
        if !superspeed || status & PORT_ENABLED == 0 {
            let reset = if superspeed {
                PORT_WARM_RESET
            } else {
                PORT_RESET
            };
            self.registers
                .write(register, PORT_POWER | (status & PORT_CHANGES) | reset);
            wait(150, || {
                let value = self.registers.read(register);
                value & PORT_CONNECTED == 0
                    || if superspeed {
                        value & PORT_WARM_RESET_CHANGE != 0
                    } else {
                        value & PORT_RESET == 0
                    }
            })?;
            let start = ms_since_boot();
            wait(100, || ms_since_boot().saturating_sub(start) >= 10)?;
            status = self.registers.read(register);
        }
        self.registers
            .write(register, PORT_POWER | (status & PORT_CHANGES));
        if status & (PORT_CONNECTED | PORT_ENABLED | PORT_OVERCURRENT)
            != PORT_CONNECTED | PORT_ENABLED
        {
            return Err(Error::Enoent);
        }
        let id = ((status >> 10) & 15) as u8;
        let speed = if protocol.major == 0 && (1..=7).contains(&id) {
            id
        } else {
            protocol.speeds[usize::from(id)]
        };
        if speed == 0 {
            return Err(Error::Enotsup);
        }
        Ok((id, speed))
    }

    fn describe(&mut self, device: &mut Device, speed_id: u8) -> Result<(), Error> {
        let stride = self.context;
        let initial_packet = match device.speed {
            3 => 64,
            4..=7 => 512,
            _ => 8,
        };
        device.input.write(4, 3);
        let slot_flags = device.translator.map_or(0, Translator::slot_flags);
        device.input.write(
            stride,
            device.location.route | (u32::from(speed_id) << 20) | slot_flags | (1 << 27),
        );
        device.input.write(stride + 4, u32::from(device.location.root) << 16);
        if let Some(translator) = device.translator {
            device.input.write(stride + 8, translator.context());
        }
        device
            .input
            .write(stride * 2 + 4, (3 << 1) | (4 << 3) | (initial_packet << 16));
        device
            .input
            .write64(stride * 2 + 8, device.control.page.addr() | 1);
        device.input.write(stride * 2 + 16, 8);
        self.dcbaa
            .write64(usize::from(device.slot) * 8, device.output.addr());
        self.command(Trb(
            device.input.addr(),
            0,
            (11 << 10) | (u32::from(device.slot) << 24),
        ))?;

        let mut descriptor = [0; 18];
        if self.control(device, [0x80, 6, 0, 1, 0, 0, 8, 0], &mut descriptor[..8])? != 8
            || descriptor[..2] != [18, 1]
        {
            return Err(Error::Eio);
        }
        let packet = match (device.speed, descriptor[7]) {
            (1, packet @ (8 | 16 | 32 | 64)) => u32::from(packet),
            (2, 8) | (3, 64) | (4..=7, 9) => initial_packet,
            _ => return Err(Error::Enotsup),
        };
        if packet != initial_packet {
            device.input.zero();
            device.input.write(4, 2);
            device.input.write(stride * 2 + 4, packet << 16);
            self.command(Trb(
                device.input.addr(),
                0,
                (13 << 10) | (u32::from(device.slot) << 24),
            ))?;
        }
        if self.control(device, [0x80, 6, 0, 1, 0, 0, 18, 0], &mut descriptor)? != 18
            || descriptor[..2] != [18, 1]
            || descriptor[17] == 0
        {
            return Err(Error::Eio);
        }
        let mut header = [0; 9];
        if self.control(device, [0x80, 6, 0, 2, 0, 0, 9, 0], &mut header)? != 9
            || header[..2] != [9, 2]
        {
            return Err(Error::Eio);
        }
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if !(9..=PAGE).contains(&length) {
            return Err(Error::Enotsup);
        }
        let mut config = vec![0; length];
        if self.control(
            device,
            [0x80, 6, 0, 2, 0, 0, header[2], header[3]],
            &mut config,
        )? != length
            || config[..9] != header
        {
            return Err(Error::Eio);
        }
        if descriptor[4] == 9 {
            if device.location.depth() < 5 {
                self.configure_hub(device, header[5], &descriptor)?;
            }
        } else if let Some(interface) = boot_interface(&config).filter(|_| device.speed <= 3) {
            self.configure_hid(device, header[5], interface)?;
        } else if let Some(interface) =
            plan9_drivers::usb::mass_storage::bulk_only(&config, device.speed)
        {
            self.configure_storage(device, header[5], interface)?;
        } else if let Some(interface) = plan9_drivers::usb::ftdi::interface(&descriptor, &config, device.speed) {
            self.configure_serial(device, header[5], interface, SerialKind::Ftdi)?;
        } else if let Some(interface) = plan9_drivers::usb::cdc_acm::interface(&config, device.speed) {
            self.configure_serial(device, header[5], interface.data, SerialKind::CdcAcm(interface.control))?;
        } else if let Some(interface) = plan9_drivers::usb::cp210x::interface(&descriptor, &config, device.speed) {
            self.configure_serial(device, header[5], interface, SerialKind::Cp210x(interface.interface))?;
        }
        device.descriptors.extend_from_slice(&descriptor);
        device.descriptors.extend_from_slice(&config);
        Ok(())
    }

    fn configure_bulk_pipes(&mut self, device: &Device, input: &BulkPipe, output: &BulkPipe) -> Result<(), Error> {
        let stride = self.context;
        let last = u32::from(input.id().max(output.id()));
        device.input.zero();
        device.input.write(4, 1 | (1 << input.id()) | (1 << output.id()));
        device.input.write(stride, (device.output.read(0) & !(31 << 27)) | (last << 27));
        device.input.write(stride + 4, device.output.read(4));
        device.input.write(stride + 8, device.output.read(8));
        for (endpoint, kind) in [(input, 6), (output, 2)] {
            let offset = (usize::from(endpoint.id()) + 1) * stride;
            let flags = (u32::from(endpoint.descriptor.packet) << 16)
                | (u32::from(endpoint.descriptor.burst) << 8)
                | (kind << 3)
                | (3 << 1);
            device.input.write(offset + 4, flags);
            device.input.write64(offset + 8, endpoint.ring.page.addr() | 1);
            device.input.write(offset + 16, PAGE as u32);
        }
        self.command(Trb(device.input.addr(), 0, (12 << 10) | (u32::from(device.slot) << 24)))?;
        Ok(())
    }

    fn configure_hid(
        &mut self,
        device: &mut Device,
        config: u8,
        descriptor: BootHid,
    ) -> Result<(), Error> {
        let interval = match device.speed {
            1 | 2 => 3 + descriptor.interval.ilog2().min(7),
            3 if descriptor.interval <= 16 => u32::from(descriptor.interval - 1),
            _ => return Err(Error::Enotsup),
        };
        device.hid = Some(Hid {
            descriptor,
            ring: Ring::new(self.address64)?,
            data: Dma::new(self.address64)?,
            pending: None,
            completion: None,
            failed: false,
        });
        let hid = device.hid.as_ref().unwrap();
        let endpoint = usize::from(hid.endpoint_id());
        let stride = self.context;
        let offset = (endpoint + 1) * stride;
        device.input.zero();
        device.input.write(4, 1 | (1 << endpoint));
        device.input.write(
            stride,
            (device.output.read(0) & !(31 << 27)) | ((endpoint as u32) << 27),
        );
        device.input.write(stride + 4, device.output.read(4));
        device.input.write(stride + 8, device.output.read(8));
        device.input.write(offset, interval << 16);
        device.input.write(
            offset + 4,
            (3 << 1) | (7 << 3) | (u32::from(descriptor.packet) << 16),
        );
        device.input.write64(offset + 8, hid.ring.page.addr() | 1);
        device
            .input
            .write(offset + 16, u32::from(descriptor.packet) * 0x1_0001);
        self.command(Trb(
            device.input.addr(),
            0,
            (12 << 10) | (u32::from(device.slot) << 24),
        ))?;
        self.control(device, [0, 9, config, 0, 0, 0, 0, 0], &mut [])?;
        self.control(
            device,
            [0x21, 11, 0, 0, descriptor.interface, 0, 0, 0],
            &mut [],
        )?;
        Ok(())
    }

    pub fn scan(&mut self) -> Result<usize, Error> {
        self.health()?;
        for port in 1..=self.ports {
            let location = Location { root: port, route: 0 };
            let status = self.registers.read(self.port_register(port));
            let protocol = self.protocols[usize::from(port) - 1];
            if let Ok(index) = self.device_index(location, None) {
                if self.port_live(port) && !self.devices[index].needs_probe() {
                    self.scan_hub(location, protocol)?;
                    continue;
                }
                self.remove_subtree(location)?;
            }
            if status & PORT_CONNECTED == 0 {
                continue;
            }
            let Ok((speed_id, speed)) = self.prepare_port(port, protocol) else {
                continue;
            };
            if self.enumerate(location, protocol, speed_id, speed, None)? {
                self.scan_hub(location, protocol)?;
            }
        }
        Ok(self.devices.len())
    }

    fn enumerate(
        &mut self,
        location: Location,
        protocol: PortProtocol,
        speed_id: u8,
        speed: u8,
        translator: Option<Translator>,
    ) -> Result<bool, Error> {
        let generation = self.generation.checked_add(1).ok_or(Error::Eio)?;
        let mut device = Device::new(location, generation, speed, self.address64)?;
        let result = self.command_result(Trb(0, 0, (9 << 10) | (u32::from(protocol.slot_type) << 16)))?;
        if result.code() == 9 {
            return Ok(false);
        }
        if result.code() != SUCCESS || !(1..=32).contains(&result.slot()) {
            self.fail();
            return Err(Error::Eio);
        }
        self.generation = generation;
        device.slot = result.slot();
        device.translator = translator;
        if self.describe(&mut device, speed_id).is_err() {
            if let Err(error) = self.disable(device.slot) {
                self.fail();
                self.devices.push(device);
                return Err(error);
            }
            return Ok(false);
        }
        self.devices.push(device);
        Ok(true)
    }

    fn remove_subtree(&mut self, location: Location) -> Result<(), Error> {
        while let Some(index) = self.devices.iter().rposition(|device| location.contains(device.location)) {
            if let Err(error) = self.disable(self.devices[index].slot) {
                self.fail();
                return Err(error);
            }
            self.devices.remove(index);
        }
        Ok(())
    }

    fn device_index(&self, location: Location, generation: Option<u32>) -> Result<usize, Error> {
        self.devices.iter().position(|device| {
            device.location == location && generation.is_none_or(|value| device.generation == value)
        }).ok_or(Error::Enoent)
    }

    fn disable(&mut self, slot: u8) -> Result<(), Error> {
        self.command(Trb(0, 0, (10 << 10) | (u32::from(slot) << 24)))?;
        self.dcbaa.write64(usize::from(slot) * 8, 0);
        Ok(())
    }

    pub fn devices(&self) -> impl Iterator<Item = &Device> {
        self.devices.iter().filter(|device| {
            !self.failed
                && !device.descriptors.is_empty()
                && self.port_live(device.location.root)
        })
    }

    pub fn report(&mut self, location: Location, generation: u32, output: &mut [u8]) -> Result<usize, Error> {
        self.health()?;
        let index = self.device_index(location, Some(generation))?;
        if !self.location_live(location)? {
            return Err(Error::Enoent);
        }
        while let Some(event) = self.next_event() {
            self.route(event);
        }
        self.health()?;
        let device = &mut self.devices[index];
        let hid = device.hid.as_mut().ok_or(Error::Enotsup)?;
        let required = if hid.descriptor.protocol == 1 { 8 } else { 3 };
        if output.is_empty() {
            return Ok(0);
        }
        if output.len() < required {
            return Err(Error::Einval);
        }
        if hid.failed {
            return Err(Error::Eio);
        }
        if let Some(completion) = hid.completion.take() {
            let residual = (completion.1 & 0xff_ffff) as usize;
            if !matches!(completion.code(), SUCCESS | SHORT)
                || usize::from(hid.descriptor.packet)
                    .checked_sub(residual)
                    .is_none_or(|length| length < required)
            {
                hid.failed = true;
                return Err(Error::Eio);
            }
            hid.data.copy_out(&mut output[..required]);
            return Ok(required);
        }
        if hid.pending.is_none() {
            let [address] = hid.ring.enqueue([Trb(
                hid.data.addr(),
                u32::from(hid.descriptor.packet),
                (1 << 10) | IOC | ISP,
            )]);
            hid.pending = Some(address);
            self.registers.write(
                self.doorbells + usize::from(device.slot) * 4,
                u32::from(hid.endpoint_id()),
            );
        }
        Err(Error::Eagain)
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.fail();
        let _ = self.registers.read(self.operational + 4);
    }
}
