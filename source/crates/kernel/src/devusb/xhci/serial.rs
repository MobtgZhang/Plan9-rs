use plan9_drivers::usb::{cdc_acm, cp210x, ftdi, mass_storage::BulkOnly};

use super::*;

#[derive(Clone, Copy)]
pub(super) enum SerialKind {
    Ftdi,
    CdcAcm(u8),
    Cp210x(u8),
}

pub(super) struct Serial {
    kind: SerialKind,
    input: BulkPipe,
    output: BulkPipe,
    receive: Dma,
    pending: Option<u64>,
    completion: Option<Trb>,
    packet: [u8; 1024],
    start: usize,
    end: usize,
    failed: bool,
}

impl Serial {
    pub(super) fn label(&self) -> &'static str {
        match self.kind {
            SerialKind::Ftdi => "ftdi-serial",
            SerialKind::CdcAcm(_) => "cdc-acm",
            SerialKind::Cp210x(_) => "cp210x-serial",
        }
    }

    pub(super) fn online(&self) -> bool {
        !self.failed
    }

    pub(super) fn complete(&mut self, event: Trb) {
        if (event.2 >> 16) & 31 == u32::from(self.input.id()) && self.pending == Some(event.0) {
            self.pending = None;
            self.completion = Some(event);
        }
    }
}

impl Controller {
    pub(super) fn configure_serial(
        &mut self,
        device: &mut Device,
        configuration: u8,
        interface: BulkOnly,
        kind: SerialKind,
    ) -> Result<(), Error> {
        device.serial = Some(Serial {
            kind,
            input: BulkPipe::new(interface.input, self.address64)?,
            output: BulkPipe::new(interface.output, self.address64)?,
            receive: Dma::new(self.address64)?,
            pending: None,
            completion: None,
            packet: [0; 1024],
            start: 0,
            end: 0,
            failed: false,
        });
        let serial = device.serial.as_ref().ok_or(Error::Eio)?;
        self.configure_bulk_pipes(device, &serial.input, &serial.output)?;
        self.control(device, [0, 9, configuration, 0, 0, 0, 0, 0], &mut [])?;
        match kind {
            SerialKind::Ftdi => {
                for request in [
                    ftdi::request(0, 0, 1),
                    ftdi::request(4, 8, 1),
                    ftdi::request(2, 0, 1),
                    ftdi::request(1, 0x0303, 1),
                ] {
                    self.control(device, request, &mut [])?;
                }
                self.set_serial_baud(device, kind, 9600)?;
            }
            SerialKind::CdcAcm(control) => {
                self.set_serial_baud(device, kind, 9600)?;
                self.control(device, cdc_acm::control_line_state(control, true, true), &mut [])?;
            }
            SerialKind::Cp210x(interface) => {
                for request in cp210x::configure(interface) {
                    self.control(device, request, &mut [])?;
                }
                self.set_serial_baud(device, kind, 9600)?;
            }
        }
        Ok(())
    }

    fn serial_index(&mut self, location: Location, generation: u32) -> Result<usize, Error> {
        self.health()?;
        if !self.location_live(location)? {
            return Err(Error::Enoent);
        }
        let index = self.device_index(location, Some(generation))?;
        let serial = self.devices[index].serial.as_ref().ok_or(Error::Enotsup)?;
        if !serial.online() {
            return Err(Error::Eio);
        }
        Ok(index)
    }

    pub fn serial_read(&mut self, location: Location, generation: u32, output: &mut [u8]) -> Result<usize, Error> {
        let index = self.serial_index(location, generation)?;
        if output.is_empty() {
            return Ok(0);
        }
        while let Some(event) = self.next_event() {
            self.route(event);
        }
        self.health()?;
        let device = &mut self.devices[index];
        let serial = device.serial.as_mut().ok_or(Error::Eio)?;
        let packet_size = usize::from(serial.input.descriptor.packet);
        if let Some(event) = serial.completion.take() {
            let length = packet_size.checked_sub((event.1 & 0xff_ffff) as usize);
            let Some(length) = length.filter(|_| matches!(event.code(), SUCCESS | SHORT)) else {
                serial.failed = true;
                return Err(Error::Eio);
            };
            serial.receive.copy_out(&mut serial.packet[..length]);
            serial.start = match serial.kind {
                SerialKind::Ftdi => {
                    ftdi::receive_payload(&serial.packet[..length]).ok_or(Error::Eio)?;
                    2
                }
                SerialKind::CdcAcm(_) | SerialKind::Cp210x(_) => 0,
            };
            serial.end = length;
        }
        if serial.start < serial.end {
            let count = output.len().min(serial.end - serial.start);
            output[..count].copy_from_slice(&serial.packet[serial.start..serial.start + count]);
            serial.start += count;
            return Ok(count);
        }
        if serial.pending.is_none() {
            let [address] = serial.input.ring.enqueue([Trb(
                serial.receive.addr(),
                packet_size as u32,
                (1 << 10) | IOC | ISP,
            )]);
            serial.pending = Some(address);
            self.registers.write(self.doorbells + usize::from(device.slot) * 4, u32::from(serial.input.id()));
        }
        Err(Error::Eagain)
    }

    pub fn serial_write(&mut self, location: Location, generation: u32, input: &[u8]) -> Result<usize, Error> {
        let index = self.serial_index(location, generation)?;
        if input.is_empty() {
            return Ok(0);
        }
        let device = &mut self.devices[index];
        let serial = device.serial.as_mut().ok_or(Error::Eio)?;
        let size = input.len().min(PAGE);
        let endpoint = u32::from(serial.output.id());
        let slot = device.slot;
        device.data.copy_in(&input[..size]);
        let [address] = serial.output.ring.enqueue([Trb(device.data.addr(), size as u32, (1 << 10) | IOC)]);
        self.registers.write(self.doorbells + usize::from(slot) * 4, endpoint);
        let mut completion = None;
        let result = wait(1000, || {
            while let Some(event) = self.next_event() {
                if event.kind() == 32 && event.slot() == slot && (event.2 >> 16) & 31 == endpoint && event.0 == address {
                    completion = Some(event);
                    return true;
                }
                self.route(event);
            }
            self.health().is_err() || !self.port_live(location.root)
        });
        self.health()?;
        if result.is_ok() && completion.is_some_and(|event| event.code() == SUCCESS && event.1 & 0xff_ffff == 0) {
            return Ok(size);
        }
        if let Some(serial) = self.devices[index].serial.as_mut() {
            serial.failed = true;
        }
        if !self.port_live(location.root) {
            return Err(Error::Enoent);
        }
        Err(Error::Eio)
    }

    pub fn serial_baud(&mut self, location: Location, generation: u32, baud: u32) -> Result<(), Error> {
        let index = self.serial_index(location, generation)?;
        let kind = self.devices[index].serial.as_ref().ok_or(Error::Eio)?.kind;
        let mut device = self.devices.remove(index);
        let result = self.set_serial_baud(&mut device, kind, baud);
        self.devices.insert(index, device);
        result
    }

    fn set_serial_baud(&mut self, device: &mut Device, kind: SerialKind, baud: u32) -> Result<(), Error> {
        match kind {
            SerialKind::Ftdi => self.control(device, ftdi::baud_request(baud).ok_or(Error::Einval)?, &mut []),
            SerialKind::CdcAcm(control) if baud != 0 => {
                let (request, mut coding) = cdc_acm::line_coding(control, baud);
                self.control(device, request, &mut coding)
            }
            SerialKind::CdcAcm(_) => return Err(Error::Einval),
            SerialKind::Cp210x(interface) => {
                let (request, mut rate) = cp210x::baud_rate(interface, baud).ok_or(Error::Einval)?;
                self.control(device, request, &mut rate)
            }
        }.map(|_| ())
    }
}
