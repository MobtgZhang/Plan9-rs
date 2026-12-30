use alloc::{collections::BTreeMap, format, vec::Vec};
use core::fmt::Write;

use plan9_common::sync::Spinlock;
use plan9_drivers::pci::{self, PciBarResource, PciConfigAddr, PciDevice};

use crate::dev::{self, Chan, Dev, DirEntry, Error, PciDeviceInfo, Qid, qidtype};

const ROOT: u64 = 0;
const PCI: u64 = 1;
const CTL: u64 = 2;
const RAW: u64 = 3;
const CONFIG_SIZE: usize = 256;

static BARS: Spinlock<BTreeMap<u64, [PciBarResource; 6]>> = Spinlock::new(BTreeMap::new());

pub struct PciDev;

pub(crate) fn virtio_mmio(bars: &[PciBarResource; 6], base: u64, length: u32) -> Option<u64> {
    let length = u64::from(length);
    let end = base.checked_add(length)?;
    if length == 0 || !bars.iter().filter_map(|bar| bar.memory_range(16)).any(|(start, size)| {
        start <= base && end <= start + size
    }) {
        return None;
    }
    #[cfg(target_arch = "sparc64")]
    return crate::sparc64::sabre::memory_address(base, length).map(|address| address.as_u64());
    #[cfg(target_arch = "powerpc64")]
    return crate::power64::pci::memory_address(base, length);
    #[cfg(target_arch = "powerpc")]
    return plan9_arch::power32::pci::memory_address(base, length);
    #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
    {
        let address = unsafe { crate::vm::map_phys_range(base, length) };
        (!address.is_null()).then_some(address as u64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        (end <= plan9_arch::aarch64::RAM_PHYS_BASE)
            .then(|| pci::mmio_address(base))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "sparc64", target_arch = "powerpc", target_arch = "powerpc64")))]
    {
        (end <= (4u64 << 30)).then(|| pci::mmio_address(base))
    }
}

fn path(bus: u8, device: u8, function: u8) -> u64 {
    u64::from(bus) << 12 | u64::from(device) << 7 | u64::from(function) << 4
}

pub(crate) fn record_bars(device: &PciDevice) {
    let bars = device.probe_bars();
    #[cfg(target_arch = "powerpc")]
    let bars = crate::power32::pci::assign_booke_bars(device, bars);
    BARS.lock().insert(path(device.bus, device.dev, device.func), bars);
}

pub(crate) fn bar_resources(device: &PciDeviceInfo) -> Option<[PciBarResource; 6]> {
    BARS.lock().get(&path(device.bus, device.dev, device.func)).copied()
}

fn device(qid: Qid) -> Result<PciDeviceInfo, Error> {
    dev::pci_iter().find(|device| path(device.bus, device.dev, device.func) == qid.path & !15)
        .ok_or(Error::Enoent)
}

fn privileged() -> bool {
    crate::proc::curproc().is_some_and(|proc| proc.uid == 0)
}

fn control(qid: Qid, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    let PciDeviceInfo { bus, dev, func, class_code, subclass, prog_if, vendor_id, device_id, .. } = device(qid)?;
    let irq = pci::pci_config_read_byte(bus, dev, func, 0x3c);
    let mut line = format!("{class_code:02x}.{subclass:02x}.{prog_if:02x} {vendor_id:04x}/{device_id:04x} {irq:3}");
    if let Some(bars) = BARS.lock().get(&(qid.path & !15)) {
        for (index, bar) in bars.iter().enumerate().filter(|(_, bar)| bar.size != 0) {
            let _ = write!(line, " {index}:{:08x} {}", bar.raw, bar.size);
        }
    }
    line.push('\n');
    Ok(dev::read_bytes(line.as_bytes(), buffer, offset))
}

fn raw_read(qid: Qid, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    let PciDeviceInfo { bus, dev, func, .. } = device(qid)?;
    let count = buffer.len().min((CONFIG_SIZE as u64).saturating_sub(offset) as usize);
    let register = offset as u8;
    match &mut buffer[..count] {
        bytes @ [_, _, _, _] if register & 3 == 0 => {
            bytes.copy_from_slice(&pci::pci_config_read(PciConfigAddr::new(bus, dev, func, register)).to_le_bytes());
        }
        bytes @ [_, _] if register & 1 == 0 => {
            bytes.copy_from_slice(&pci::pci_config_read_word(bus, dev, func, register).to_le_bytes());
        }
        bytes => {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = pci::pci_config_read_byte(bus, dev, func, register + index as u8);
            }
        }
    }
    Ok(count)
}

fn raw_write(qid: Qid, buffer: &[u8], offset: u64) -> Result<usize, Error> {
    let PciDeviceInfo { bus, dev, func, .. } = device(qid)?;
    let count = buffer.len().min(CONFIG_SIZE - 1).min((CONFIG_SIZE as u64).saturating_sub(offset) as usize);
    let register = offset as u8;
    match &buffer[..count] {
        &[first, second, third, fourth] if register & 3 == 0 => {
            pci::pci_config_write(PciConfigAddr::new(bus, dev, func, register), u32::from_le_bytes([first, second, third, fourth]));
        }
        &[first, second] if register & 1 == 0 => {
            pci::pci_config_write_word(bus, dev, func, register, u16::from_le_bytes([first, second]));
        }
        bytes => {
            for (index, &byte) in bytes.iter().enumerate() {
                pci::pci_config_write_byte(bus, dev, func, register + index as u8, byte);
            }
        }
    }
    Ok(count)
}

impl Dev for PciDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> {
        Ok(Chan::new(dev::devtype::PCI, Qid::new(ROOT, 0, qidtype::DIR), 0))
    }

    fn walk(&mut self, chan: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        let qid = match (chan.qid.path, name) {
            (_, ".") => chan.qid,
            (ROOT | PCI, "..") => Qid::new(ROOT, 0, qidtype::DIR),
            (ROOT, "pci") => Qid::new(PCI, 0, qidtype::DIR),
            (ROOT, _) => return Err(Error::Enoent),
            (PCI, name) => {
                let (slot, kind) = name.strip_suffix("ctl").map(|slot| (slot, CTL))
                    .or_else(|| name.strip_suffix("raw").map(|slot| (slot, RAW))).ok_or(Error::Enoent)?;
                let info = dev::pci_iter().find(|dev| format!("{}.{}.{}", dev.bus, dev.dev, dev.func) == slot)
                    .ok_or(Error::Enoent)?;
                Qid::new(path(info.bus, info.dev, info.func) | kind, 0, qidtype::FILE)
            }
            _ => return Err(Error::Enotdir),
        };
        chan.qid = qid;
        Ok(Some(qid))
    }

    fn open(&mut self, chan: &mut Chan, mode: u8) -> Result<(), Error> {
        if mode & 0x50 != 0 {
            return Err(Error::Eperm);
        }
        match chan.qid.path & 15 {
            ROOT | PCI if mode & 3 != 0 => return Err(Error::Eisdir),
            CTL if mode & 3 != 0 => return Err(Error::Eperm),
            RAW if !privileged() || mode & 3 == 3 => return Err(Error::Eperm),
            _ => {},
        }
        Ok(())
    }

    fn read(&mut self, chan: &mut Chan, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
        match chan.qid.path & 15 {
            ROOT => Ok(dev::read_bytes(b"pci\n", buffer, offset)),
            PCI => {
                let mut entries = Vec::new();
                for dev in dev::pci_iter() {
                    let slot = format!("{}.{}.{}", dev.bus, dev.dev, dev.func);
                    entries.extend_from_slice(format!("{slot}ctl\n{slot}raw\n").as_bytes());
                }
                Ok(dev::read_bytes(&entries, buffer, offset))
            }
            CTL => control(chan.qid, buffer, offset),
            RAW if privileged() && chan.mode & 3 != 1 => raw_read(chan.qid, buffer, offset),
            _ => Err(Error::Eperm),
        }
    }

    fn write(&mut self, chan: &mut Chan, buffer: &[u8], offset: u64) -> Result<usize, Error> {
        if chan.qid.path & 15 != RAW || !privileged() || !matches!(chan.mode & 3, 1 | 2) {
            return Err(Error::Eperm);
        }
        raw_write(chan.qid, buffer, offset)
    }

    fn stat(&mut self, chan: &mut Chan) -> Result<DirEntry, Error> {
        let kind = chan.qid.path & 15;
        let (name, mode, length) = match kind {
            ROOT => (b"#$".to_vec(), 0x8000_0000 | 0o555, 0),
            PCI => (b"pci".to_vec(), 0x8000_0000 | 0o555, 0),
            CTL | RAW => {
                let info = device(chan.qid)?;
                let suffix = if kind == CTL { "ctl" } else { "raw" };
                let name = format!("{}.{}.{}{suffix}", info.bus, info.dev, info.func).into_bytes();
                if kind == CTL { (name, 0o444, 0) } else { (name, 0o660, CONFIG_SIZE as u64) }
            }
            _ => return Err(Error::Enoent),
        };
        Ok(DirEntry { dev: chan.dev, qid: chan.qid, mode, atime: 0, mtime: 0, length, name, uid: 0, gid: 0 })
    }

    fn dev_char(&self) -> char { '$' }
    fn name(&self) -> &'static str { "pci" }
}
