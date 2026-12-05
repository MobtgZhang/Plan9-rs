use super::{wait, Controller, Device, Error, Location, PortProtocol, Trb};
use plan9_arch::hal::timer::ms_since_boot;
use plan9_drivers::usb::hub::{
    multi_tt_request, HubDescriptor, HubProtocol, PortStatus, SuperSpeedPlus,
};

#[derive(Clone, Copy)]
pub(super) struct Translator {
    slot: u8,
    port: u8,
    multi: bool,
}

impl Translator {
    pub(super) fn context(self) -> u32 {
        u32::from(self.slot) | (u32::from(self.port) << 8)
    }

    pub(super) fn slot_flags(self) -> u32 {
        u32::from(self.multi) << 25
    }
}

pub(super) struct Hub {
    ports: u8,
    protocol: HubProtocol,
    superspeedplus: Option<SuperSpeedPlus>,
    multi_tt: bool,
}

impl Controller {
    pub(super) fn configure_hub(
        &mut self,
        device: &mut Device,
        config: u8,
        device_descriptor: &[u8; 18],
    ) -> Result<(), Error> {
        self.control(device, [0, 9, config, 0, 0, 0, 0, 0], &mut [])?;
        let protocol = if device.speed >= 4 {
            HubProtocol::SuperSpeed
        } else {
            HubProtocol::Usb2
        };
        let superspeedplus = if protocol == HubProtocol::SuperSpeed
            && device_descriptor[6] == 3
            && u16::from_le_bytes([device_descriptor[2], device_descriptor[3]]) >= 0x0310
        {
            self.hub_bos(device)?
        } else {
            None
        };
        let mut buffer = [0; 12];
        let request = protocol.descriptor_request();
        let bytes = self.control(device, request, &mut buffer[..usize::from(request[6])])?;
        let descriptor = HubDescriptor::parse(protocol, buffer.get(..bytes).ok_or(Error::Eio)?)
            .ok_or(Error::Eio)?;
        let multi_tt = if let Some(request) = multi_tt_request(device.speed, device_descriptor[6]) {
            self.control_transfer(device, request, &mut [])? == Some(0)
        } else {
            false
        };
        let ports = descriptor.ports;
        let stride = self.context;
        device.input.zero();
        device.input.write(4, 1);
        device.input.write(
            stride,
            (device.output.read(0) & !(1 << 25)) | (1 << 26) | (u32::from(multi_tt) << 25),
        );
        device.input.write(
            stride + 4,
            (device.output.read(4) & 0x00ff_ffff) | (u32::from(ports) << 24),
        );
        let think_time = if device.speed == 3 {
            u32::from((descriptor.characteristics >> 5) & 3) << 16
        } else {
            0
        };
        device
            .input
            .write(stride + 8, device.output.read(8) | think_time);
        self.command(Trb(
            device.input.addr(),
            0,
            (12 << 10) | (u32::from(device.slot) << 24),
        ))?;
        if let Some(request) = protocol.set_depth_request(device.location.depth() as u8) {
            self.control(device, request, &mut [])?;
        }
        if descriptor.characteristics & 2 == 0 {
            for port in 1..=ports {
                self.control(device, [0x23, 3, 8, 0, port, 0, 0, 0], &mut [])?;
            }
        }
        let delay = descriptor.power_good_ms.max(100);
        let start = ms_since_boot();
        wait(delay + 50, || {
            ms_since_boot().saturating_sub(start) >= delay
        })?;
        device.hub = Some(Hub {
            ports: ports.min(15),
            protocol,
            superspeedplus,
            multi_tt,
        });
        Ok(())
    }

    fn hub_bos(&mut self, device: &mut Device) -> Result<Option<SuperSpeedPlus>, Error> {
        let mut header = [0; 5];
        if self.control_transfer(device, [0x80, 6, 0, 15, 0, 0, 5, 0], &mut header)?
            != Some(header.len())
            || header[..2] != [5, 15]
        {
            return Ok(None);
        }
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if !(5..=super::PAGE).contains(&length) {
            return Ok(None);
        }
        let mut bos = alloc::vec![0; length];
        if self.control_transfer(
            device,
            [0x80, 6, 0, 15, 0, 0, header[2], header[3]],
            &mut bos,
        )? != Some(length)
            || bos[..5] != header
        {
            return Ok(None);
        }
        Ok(SuperSpeedPlus::from_bos(&bos))
    }

    fn hub_request(
        &mut self,
        hub: Location,
        request: [u8; 8],
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        let index = self.device_index(hub, None)?;
        let mut device = self.devices.remove(index);
        let result = self.control(&mut device, request, buffer);
        self.devices.insert(index, device);
        result
    }

    fn downstream_status(&mut self, hub: Location, port: u8) -> Result<PortStatus, Error> {
        let mut status = [0; 4];
        if self.hub_request(hub, [0xa3, 0, 0, 0, port, 0, 4, 0], &mut status)? != status.len() {
            return Err(Error::Eio);
        }
        Ok(PortStatus::from_bytes(status))
    }

    fn downstream_speed(
        &mut self,
        hub: Location,
        port: u8,
        protocol: HubProtocol,
        status: PortStatus,
    ) -> Result<Option<u8>, Error> {
        let index = self.device_index(hub, None)?;
        if self.devices[index]
            .hub
            .as_ref()
            .ok_or(Error::Enoent)?
            .superspeedplus
            .is_none()
        {
            return Ok(status.device_speed(protocol));
        }
        let mut bytes = [0; 8];
        if self.hub_request(hub, SuperSpeedPlus::port_status_request(port), &mut bytes)?
            != bytes.len()
        {
            return Err(Error::Eio);
        }
        let status = PortStatus::from_bytes(bytes[..4].try_into().unwrap());
        if !status.live(protocol) {
            return Ok(None);
        }
        let capability = self.devices[index]
            .hub
            .as_ref()
            .unwrap()
            .superspeedplus
            .as_ref()
            .unwrap();
        Ok(capability
            .port_speed(bytes[4..].try_into().unwrap())
            .or_else(|| status.device_speed(protocol)))
    }

    fn clear_changes(
        &mut self,
        hub: Location,
        port: u8,
        protocol: HubProtocol,
        changes: u16,
    ) -> Result<(), Error> {
        for feature in protocol.change_features(changes) {
            self.hub_request(hub, [0x23, 1, feature, 0, port, 0, 0, 0], &mut [])?;
        }
        Ok(())
    }

    pub(super) fn location_live(&mut self, location: Location) -> Result<bool, Error> {
        if !self.port_live(location.root) {
            return Ok(false);
        }
        let mut prefix = Location {
            root: location.root,
            route: 0,
        };
        for shift in 0..location.depth() {
            let port = ((location.route >> (shift * 4)) & 15) as u8;
            let index = self.device_index(prefix, None)?;
            let protocol = self.devices[index]
                .hub
                .as_ref()
                .ok_or(Error::Enoent)?
                .protocol;
            if !self.downstream_status(prefix, port)?.live(protocol) {
                return Ok(false);
            }
            prefix = prefix.child(port).ok_or(Error::Eio)?;
        }
        Ok(true)
    }

    fn reset_downstream(
        &mut self,
        hub: Location,
        port: u8,
        protocol: HubProtocol,
    ) -> Result<PortStatus, Error> {
        let start = ms_since_boot();
        let feature = loop {
            let status = self.downstream_status(hub, port)?;
            if !status.connected() || status.connection_changed() {
                return Err(Error::Enoent);
            }
            if ms_since_boot().saturating_sub(start) >= 100 {
                break status.reset_feature(protocol);
            }
            let interval = ms_since_boot();
            wait(50, || ms_since_boot().saturating_sub(interval) >= 10)?;
        };
        self.hub_request(hub, [0x23, 3, feature, 0, port, 0, 0, 0], &mut [])?;
        let start = ms_since_boot();
        let status = loop {
            let status = self.downstream_status(hub, port)?;
            if !status.connected() || status.connection_changed() {
                return Err(Error::Enoent);
            }
            if status.reset_finished(protocol, feature) {
                break status;
            }
            if ms_since_boot().saturating_sub(start) >= 150 {
                return Err(Error::Enoent);
            }
            let interval = ms_since_boot();
            wait(50, || ms_since_boot().saturating_sub(interval) >= 10)?;
        };
        self.clear_changes(hub, port, protocol, status.changes)?;
        let start = ms_since_boot();
        wait(100, || ms_since_boot().saturating_sub(start) >= 10)?;
        let status = self.downstream_status(hub, port)?;
        if !status.live(protocol) {
            return Err(Error::Enoent);
        }
        Ok(status)
    }

    pub(super) fn scan_hub(&mut self, hub: Location, protocol: PortProtocol) -> Result<(), Error> {
        if self.scan_hub_ports(hub, protocol).is_err() {
            self.health()?;
            self.remove_subtree(hub)?;
        }
        Ok(())
    }

    fn scan_hub_ports(&mut self, hub: Location, protocol: PortProtocol) -> Result<(), Error> {
        let index = self.device_index(hub, None)?;
        let parent = &self.devices[index];
        let Some(Hub {
            ports,
            protocol: hub_protocol,
            multi_tt,
            ..
        }) = &parent.hub
        else {
            return Ok(());
        };
        let (ports, hub_protocol, multi_tt) = (*ports, *hub_protocol, *multi_tt);
        let (parent_slot, parent_speed, inherited_tt) =
            (parent.slot, parent.speed, parent.translator);
        for port in 1..=ports {
            let Some(child) = hub.child(port) else { break };
            let status = self.downstream_status(hub, port)?;
            if let Ok(index) = self.device_index(child, None) {
                if status.live(hub_protocol) && !self.devices[index].needs_probe() {
                    self.scan_hub(child, protocol)?;
                    continue;
                }
                self.remove_subtree(child)?;
            }
            self.clear_changes(hub, port, hub_protocol, status.changes)?;
            if !status.connected() {
                continue;
            }
            let status = match self.reset_downstream(hub, port, hub_protocol) {
                Ok(status) => status,
                Err(Error::Enoent) => continue,
                Err(error) => return Err(error),
            };
            let Some(speed) = self.downstream_speed(hub, port, hub_protocol, status)? else {
                continue;
            };
            let Some(speed_id) = protocol.speed_id(speed) else {
                continue;
            };
            let translator = if speed >= 3 {
                None
            } else if parent_speed == 3 {
                Some(Translator {
                    slot: parent_slot,
                    port,
                    multi: multi_tt,
                })
            } else {
                inherited_tt
            };
            if self.enumerate(child, protocol, speed_id, speed, translator)? {
                self.scan_hub(child, protocol)?;
            }
        }
        Ok(())
    }
}
