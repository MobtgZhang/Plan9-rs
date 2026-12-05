use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use plan9_drivers::usb::mass_storage::MAX_LUNS;

use crate::dev::{self, qidtype, Chan, Dev, DirEntry, Error, Qid};

#[cfg(plan9_pci_xhci)]
mod xhci;

#[cfg(plan9_pci_xhci)]
static CONTROLLERS: spin::Mutex<Vec<xhci::Controller>> = spin::Mutex::new(Vec::new());

const ROOT: u64 = 0;
const ROOT_CTL: u64 = 1;
const DEVICE: u64 = 0;
const INFO: u64 = 1;
const DESCRIPTORS: u64 = 2;
const HID: u64 = 3;
const DISK: u64 = 4;
const SERIAL: u64 = 5;
const SERIAL_CTL: u64 = 6;
const LUN_DATA: u64 = 16;
const LUN_CTL: u64 = LUN_DATA + MAX_LUNS as u64;

pub struct UsbDev;

#[derive(Clone)]
struct DeviceInfo {
    number: u64,
    generation: u32,
    speed: u8,
    protocol: Option<u8>,
    hub: bool,
    serial: Option<&'static str>,
    disks: [Option<Geometry>; MAX_LUNS],
    descriptors: Vec<u8>,
}

fn disk_file(kind: u64) -> Option<(u8, bool)> {
    match kind {
        DISK => Some((0, false)),
        INFO => Some((0, true)),
        kind if (LUN_DATA + 1..LUN_CTL).contains(&kind) => Some(((kind - LUN_DATA) as u8, false)),
        kind if (LUN_CTL + 1..LUN_CTL + MAX_LUNS as u64).contains(&kind) => {
            Some(((kind - LUN_CTL) as u8, true))
        }
        _ => None,
    }
}

fn lun_file_kind(device: &DeviceInfo, name: &str) -> Option<u64> {
    let (base, suffix) = if let Some(suffix) = name.strip_prefix("data") {
        (LUN_DATA, suffix)
    } else {
        (LUN_CTL, name.strip_prefix("ctl")?)
    };
    let lun = suffix.parse::<u8>().ok()?;
    if !matches!(suffix.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    device.disk(lun)?;
    Some(base + u64::from(lun))
}

impl DeviceInfo {
    fn disk(&self, lun: u8) -> Option<Geometry> {
        self.disks.get(usize::from(lun)).copied().flatten()
    }

    fn disks(&self) -> impl Iterator<Item = (usize, Geometry)> + '_ {
        self.disks.iter().enumerate().filter_map(|(lun, disk)| disk.map(|disk| (lun, disk)))
    }
}

#[derive(Clone, Copy)]
struct Geometry {
    block: usize,
    length: u64,
    writable: bool,
}

fn devices() -> Result<Vec<DeviceInfo>, Error> {
    #[cfg(plan9_pci_xhci)]
    {
        let controllers = CONTROLLERS.try_lock().ok_or(Error::Eagain)?;
        let mut devices = Vec::new();
        for (index, controller) in controllers.iter().enumerate() {
            devices.extend(controller.devices().map(|device| DeviceInfo {
                number: (u64::from(device.location.route) << 32) | ((index as u64) << 8) | u64::from(device.location.root),
                generation: device.generation,
                speed: device.speed,
                protocol: device.protocol(),
                hub: device.is_hub(),
                serial: device.serial_label(),
                disks: device.disks(),
                descriptors: device.descriptors.clone(),
            }));
        }
        return Ok(devices);
    }
    #[cfg(not(plan9_pci_xhci))]
    Ok(Vec::new())
}

fn device(qid: Qid) -> Result<DeviceInfo, Error> {
    let number = qid.path >> 8;
    devices()?
        .into_iter()
        .find(|device| device.number == number && device.generation == qid.vers)
        .ok_or(Error::Enoent)
}

fn rescan() -> Result<(), Error> {
    #[cfg(plan9_pci_xhci)]
    {
        let mut controllers = CONTROLLERS.try_lock().ok_or(Error::Eagain)?;
        let mut first_error = None;
        let mut success = false;
        for controller in controllers.iter_mut() {
            match controller.scan() {
                Ok(_) => success = true,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        return if success { Ok(()) } else { Err(first_error.unwrap_or(Error::Enotsup)) };
    }
    #[cfg(not(plan9_pci_xhci))]
    Err(Error::Enotsup)
}

#[cfg(plan9_pci_xhci)]
fn with_controller<T>(
    device: &DeviceInfo,
    action: impl FnOnce(&mut xhci::Controller, xhci::Location) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut controllers = CONTROLLERS.try_lock().ok_or(Error::Eagain)?;
    let controller = controllers.get_mut((device.number as u32 >> 8) as usize).ok_or(Error::Enoent)?;
    action(controller, xhci::Location { root: device.number as u8, route: (device.number >> 32) as u32 })
}

fn controller_status() -> Result<&'static str, Error> {
    #[cfg(plan9_pci_xhci)]
    {
        let controllers = CONTROLLERS.try_lock().ok_or(Error::Eagain)?;
        if controllers.iter().any(xhci::Controller::online) {
            return Ok("xhci online");
        }
        if !controllers.is_empty() {
            return Ok("xhci failed");
        }
    }
    Ok("unavailable")
}

fn disk_read(device: &DeviceInfo, lun: u8, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    #[cfg(plan9_pci_xhci)]
    return with_controller(device, |controller, port| {
        controller.disk_read((port, device.generation, lun), buffer, offset)
    });
    #[cfg(not(plan9_pci_xhci))]
    {
        let _ = (device, lun, buffer, offset);
        Err(Error::Enotsup)
    }
}

fn disk_write(device: &DeviceInfo, lun: u8, buffer: &[u8], offset: u64) -> Result<usize, Error> {
    #[cfg(plan9_pci_xhci)]
    return with_controller(device, |controller, port| {
        controller.disk_write((port, device.generation, lun), buffer, offset)
    });
    #[cfg(not(plan9_pci_xhci))]
    {
        let _ = (device, lun, buffer, offset);
        Err(Error::Enotsup)
    }
}

fn disk_sync(device: &DeviceInfo, lun: u8) -> Result<(), Error> {
    #[cfg(plan9_pci_xhci)]
    return with_controller(device, |controller, port| controller.disk_sync((port, device.generation, lun)));
    #[cfg(not(plan9_pci_xhci))]
    {
        let _ = (device, lun);
        Err(Error::Enotsup)
    }
}

fn hid_report(device: &DeviceInfo, buffer: &mut [u8]) -> Result<usize, Error> {
    #[cfg(plan9_pci_xhci)]
    return with_controller(device, |controller, port| {
        controller.report(port, device.generation, buffer)
    });
    #[cfg(not(plan9_pci_xhci))]
    {
        let _ = (device, buffer);
        Err(Error::Enotsup)
    }
}

fn privileged() -> bool {
    crate::proc::curproc().is_some_and(|proc| proc.uid == 0)
}

fn file_qid(device: &DeviceInfo, kind: u64) -> Qid {
    Qid::new(
        device.number << 8 | kind,
        device.generation,
        if kind == DEVICE { qidtype::DIR } else { 0 },
    )
}

impl UsbDev {
    pub const fn new() -> Self {
        Self
    }
}

impl Dev for UsbDev {
    fn attach(&mut self, _spec: Option<&str>) -> Result<Chan, Error> {
        Ok(Chan::new(
            dev::devtype::MNT,
            Qid::new(ROOT, 0, qidtype::DIR),
            0,
        ))
    }

    fn walk(&mut self, chan: &mut Chan, name: &str) -> Result<Option<Qid>, Error> {
        let qid = match (chan.qid.path, name) {
            (_, "" | ".") => chan.qid,
            (_, "..") if chan.qid.type_ & qidtype::DIR != 0 => Qid::new(ROOT, 0, qidtype::DIR),
            (ROOT, "ctl") => Qid::new(ROOT_CTL, 0, 0),
            (ROOT, name) => {
                let number = name.parse::<u64>().map_err(|_| Error::Enoent)?;
                let device = devices()?
                    .into_iter()
                    .find(|device| device.number == number)
                    .ok_or(Error::Enoent)?;
                file_qid(&device, DEVICE)
            }
            (path, name) if path & 255 == DEVICE => {
                let device = device(chan.qid)?;
                let kind = match name {
                    "ctl" => INFO,
                    "desc" => DESCRIPTORS,
                    "hid" if device.protocol.is_some() => HID,
                    "serial" if device.serial.is_some() => SERIAL,
                    "serialctl" if device.serial.is_some() => SERIAL_CTL,
                    "data" if device.disk(0).is_some() => DISK,
                    _ => lun_file_kind(&device, name).ok_or(Error::Enoent)?,
                };
                file_qid(&device, kind)
            }
            _ => return Err(Error::Enoent),
        };
        chan.qid = qid;
        Ok(Some(qid))
    }

    fn open(&mut self, chan: &mut Chan, mode: u8) -> Result<(), Error> {
        let access = mode & 3;
        let kind = chan.qid.path & 255;
        let file = disk_file(kind);
        let raw = file.is_some_and(|(_, control)| !control);
        if mode & 16 != 0
            || access == 3
            || ((access != 0 || matches!(kind, HID | SERIAL | SERIAL_CTL) || raw) && !privileged())
        {
            return Err(Error::Eperm);
        }
        if chan.qid.path != ROOT_CTL {
            if matches!(kind, SERIAL | SERIAL_CTL) {
                if device(chan.qid)?.serial.is_none() || (kind == SERIAL_CTL && access != 1) {
                    return Err(Error::Eperm);
                }
            } else if let Some((lun, _)) = file.filter(|_| kind != INFO || access != 0) {
                let disk = device(chan.qid)?.disk(lun).ok_or(Error::Enoent)?;
                if access != 0 && !disk.writable {
                    return Err(Error::Eperm);
                }
            } else if access != 0 {
                return Err(Error::Eperm);
            }
        }
        chan.mode = mode;
        Ok(())
    }

    fn read(&mut self, chan: &mut Chan, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
        match chan.qid.path {
            ROOT => {
                let mut names = String::from("ctl\n");
                for device in devices()? {
                    let _ = writeln!(names, "{}", device.number);
                }
                Ok(dev::read_bytes(names.as_bytes(), buffer, offset))
            }
            ROOT_CTL => {
                let count = devices()?.len();
                let state = controller_status()?;
                let text = format!("{state} devices {count}\n");
                Ok(dev::read_bytes(text.as_bytes(), buffer, offset))
            }
            path => {
                let device = device(chan.qid)?;
                match path & 255 {
                    DEVICE => {
                        let mut names = String::from("ctl\ndesc\n");
                        if device.protocol.is_some() {
                            names.push_str("hid\n");
                        }
                        if device.serial.is_some() {
                            names.push_str("serial\nserialctl\n");
                        }
                        for (lun, _) in device.disks() {
                            if lun == 0 {
                                names.push_str("data\n");
                            } else {
                                let _ = write!(names, "ctl{lun}\ndata{lun}\n");
                            }
                        }
                        Ok(dev::read_bytes(names.as_bytes(), buffer, offset))
                    }
                    INFO => {
                        let vendor =
                            u16::from_le_bytes([device.descriptors[8], device.descriptors[9]]);
                        let product =
                            u16::from_le_bytes([device.descriptors[10], device.descriptors[11]]);
                        let driver = match device.protocol {
                            Some(1) => "boot-keyboard",
                            Some(2) => "boot-mouse",
                            _ if device.hub && device.speed >= 4 => "usb3-hub",
                            _ if device.hub => "usb2-hub",
                            _ => device.serial.unwrap_or_else(|| {
                                if device.disks().next().is_some() { "mass-storage" } else { "unbound" }
                            }),
                        };
                        let mut info = format!(
                            "port {} speed {} {:04x}:{:04x} {}",
                            device.number, device.speed, vendor, product, driver
                        );
                        if let Some(disk) = device.disk(0) {
                            let mode = if disk.writable { "rw" } else { "ro" };
                            let _ =
                                write!(info, " block {} bytes {} {mode}", disk.block, disk.length);
                        }
                        info.push('\n');
                        Ok(dev::read_bytes(info.as_bytes(), buffer, offset))
                    }
                    DESCRIPTORS => Ok(dev::read_bytes(&device.descriptors, buffer, offset)),
                    HID if privileged() => hid_report(&device, buffer),
                    HID => Err(Error::Eperm),
                    #[cfg(plan9_pci_xhci)]
                    SERIAL if privileged() && matches!(chan.mode & 3, 0 | 2) => {
                        with_controller(&device, |controller, port| {
                            controller.serial_read(port, device.generation, buffer)
                        })
                    }
                    SERIAL | SERIAL_CTL => Err(Error::Eperm),
                    kind => match disk_file(kind).ok_or(Error::Enoent)? {
                        (lun, false) if privileged() && matches!(chan.mode & 3, 0 | 2) => {
                            disk_read(&device, lun, buffer, offset)
                        }
                        (_, false) => Err(Error::Eperm),
                        (lun, true) => {
                            let disk = device.disk(lun).ok_or(Error::Enoent)?;
                            let mode = if disk.writable { "rw" } else { "ro" };
                            let info = format!("lun {lun} block {} bytes {} {mode}\n", disk.block, disk.length);
                            Ok(dev::read_bytes(info.as_bytes(), buffer, offset))
                        }
                    },
                }
            }
        }
    }

    fn write(&mut self, chan: &mut Chan, buffer: &[u8], offset: u64) -> Result<usize, Error> {
        if !privileged() || !matches!(chan.mode & 3, 1 | 2) {
            return Err(Error::Eperm);
        }
        if chan.qid.path == ROOT_CTL {
            if !matches!(buffer, b"probe" | b"probe\n") {
                return Err(Error::Einval);
            }
            rescan()?;
        } else {
            let device = device(chan.qid)?;
            let kind = chan.qid.path & 255;
            #[cfg(plan9_pci_xhci)]
            match kind {
                SERIAL => return with_controller(&device, |controller, port| {
                    controller.serial_write(port, device.generation, buffer)
                }),
                SERIAL_CTL => {
                    let command = core::str::from_utf8(buffer).map_err(|_| Error::Einval)?;
                    let baud = command.trim_end().strip_prefix("baud ")
                        .and_then(|value| value.parse::<u32>().ok()).ok_or(Error::Einval)?;
                    with_controller(&device, |controller, port| {
                        controller.serial_baud(port, device.generation, baud)
                    })?;
                    return Ok(buffer.len());
                }
                _ => {}
            }
            match disk_file(kind).ok_or(Error::Eperm)? {
                (lun, false) => return disk_write(&device, lun, buffer, offset),
                (lun, true) if device.disk(lun).is_some_and(|disk| disk.writable) => {
                    if !matches!(buffer, b"sync" | b"sync\n") {
                        return Err(Error::Einval);
                    }
                    disk_sync(&device, lun)?;
                }
                _ => return Err(Error::Eperm),
            }
        }
        Ok(buffer.len())
    }

    fn stat(&mut self, chan: &mut Chan) -> Result<DirEntry, Error> {
        let (name, mode, length) = match chan.qid.path {
            ROOT => (b"usb".to_vec(), 0o40555, 0),
            ROOT_CTL => (b"ctl".to_vec(), 0o644, 0),
            path => {
                let device = device(chan.qid)?;
                match path & 255 {
                    DEVICE => (format!("{}", device.number).into_bytes(), 0o40555, 0),
                    INFO => (
                        b"ctl".to_vec(),
                        if device.disk(0).is_some_and(|disk| disk.writable) {
                            0o644
                        } else {
                            0o444
                        },
                        0,
                    ),
                    DESCRIPTORS => (b"desc".to_vec(), 0o444, device.descriptors.len() as u64),
                    HID if device.protocol.is_some() => (b"hid".to_vec(), 0o400, 0),
                    SERIAL if device.serial.is_some() => (b"serial".to_vec(), 0o600, 0),
                    SERIAL_CTL if device.serial.is_some() => (b"serialctl".to_vec(), 0o200, 0),
                    kind => {
                        let (lun, control) = disk_file(kind).ok_or(Error::Enoent)?;
                        let disk = device.disk(lun).ok_or(Error::Enoent)?;
                        if control {
                            (format!("ctl{lun}").into_bytes(), if disk.writable { 0o644 } else { 0o444 }, 0)
                        } else {
                            let name = if lun == 0 { b"data".to_vec() } else { format!("data{lun}").into_bytes() };
                            (name, if disk.writable { 0o600 } else { 0o400 }, disk.length)
                        }
                    }
                }
            }
        };
        Ok(DirEntry {
            dev: chan.dev,
            qid: chan.qid,
            mode,
            atime: 0,
            mtime: 0,
            length,
            name,
            uid: 0,
            gid: 0,
        })
    }

    fn init(&mut self) {
        #[cfg(plan9_pci_xhci)]
        {
            let mut controllers = CONTROLLERS.lock();
            if !controllers.is_empty() {
                return;
            }
            for pci in dev::pci_iter().filter(|device| {
                (device.class_code, device.subclass, device.prog_if) == (0x0c, 3, 0x30)
            }) {
                match xhci::Controller::start(&pci) {
                    Ok(mut controller) => {
                        crate::serial::put_bytes(b"[xhci] command ring online\n");
                        if controller.scan().is_err() {
                            crate::serial::put_bytes(b"[xhci] initial USB scan failed\n");
                        }
                        controllers.push(controller);
                    }
                    Err(error) => {
                        crate::serial::put_bytes(b"[xhci] initialization failed: ");
                        crate::serial::put_bytes(format!("{error:?}").as_bytes());
                        crate::serial::put_bytes(b"\n");
                    }
                }
            }
        }
    }

    fn dev_char(&self) -> char {
        'u'
    }
    fn name(&self) -> &'static str {
        "usb"
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
