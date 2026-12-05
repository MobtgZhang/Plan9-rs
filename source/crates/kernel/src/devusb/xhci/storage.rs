use plan9_drivers::usb::mass_storage::{
    command_status, command_wrapper, BulkOnly, CommandStatus,
};

use super::*;

pub(super) struct Storage {
    input: BulkPipe,
    output: BulkPipe,
    tag: u32,
    disks: [Option<Geometry>; MAX_LUNS],
    needs_probe: bool,
    failed: bool,
}

impl Storage {
    pub(super) fn disks(&self) -> [Option<Geometry>; MAX_LUNS] {
        if self.failed { [None; MAX_LUNS] } else { self.disks }
    }

    pub(super) fn needs_probe(&self) -> bool {
        self.failed || self.needs_probe
    }
}

impl Controller {
    pub(super) fn configure_storage(
        &mut self,
        device: &mut Device,
        configuration: u8,
        interface: BulkOnly,
    ) -> Result<(), Error> {
        device.storage = Some(Storage {
            input: BulkPipe::new(interface.input, self.address64)?,
            output: BulkPipe::new(interface.output, self.address64)?,
            tag: 0,
            disks: [None; MAX_LUNS],
            needs_probe: false,
            failed: false,
        });
        let storage = device.storage.as_ref().ok_or(Error::Eio)?;
        self.configure_bulk_pipes(device, &storage.input, &storage.output)?;
        self.control(device, [0, 9, configuration, 0, 0, 0, 0, 0], &mut [])?;
        let mut max_lun = [0];
        let count = match self.control_transfer(device, [0xa1, 0xfe, 0, 0, interface.interface, 0, 1, 0], &mut max_lun)? {
            None => 1,
            Some(1) if usize::from(max_lun[0]) < MAX_LUNS => max_lun[0] + 1,
            Some(_) => return Err(Error::Eio),
        };
        for lun in 0..count {
            let geometry = self.probe_disk(device, lun).ok();
            let storage = device.storage.as_mut().ok_or(Error::Eio)?;
            storage.disks[usize::from(lun)] = geometry;
            if storage.failed {
                break;
            }
        }
        let storage = device.storage.as_mut().ok_or(Error::Eio)?;
        storage.needs_probe = storage.disks.iter().all(Option::is_none);
        self.health()
    }

    fn bulk(
        &mut self,
        device: &mut Device,
        input: bool,
        bytes: &mut [u8],
    ) -> Result<Option<usize>, Error> {
        self.health()?;
        if !self.port_live(device.location.root) {
            return Err(Error::Enoent);
        }
        if bytes.is_empty() || bytes.len() > PAGE {
            return Err(Error::Einval);
        }
        let storage = device.storage.as_mut().ok_or(Error::Enotsup)?;
        let endpoint = if input {
            &mut storage.input
        } else {
            &mut storage.output
        };
        let endpoint_id = u32::from(endpoint.id());
        if !input {
            device.data.copy_in(bytes);
        }
        let [address] = endpoint.ring.enqueue([Trb(
            device.data.addr(),
            bytes.len() as u32,
            (1 << 10) | IOC | if input { ISP } else { 0 },
        )]);
        self.registers
            .write(self.doorbells + usize::from(device.slot) * 4, endpoint_id);
        let mut completion = None;
        wait(1000, || {
            while let Some(event) = self.next_event() {
                if event.kind() == 32
                    && event.slot() == device.slot
                    && (event.2 >> 16) & 31 == endpoint_id
                    && event.0 == address
                {
                    completion = Some(event);
                    return true;
                }
                self.route(event);
            }
            self.health().is_err() || !self.port_live(device.location.root)
        })?;
        self.health()?;
        if !self.port_live(device.location.root) {
            return Err(Error::Enoent);
        }
        let event = completion.ok_or(Error::Eio)?;
        match event.code() {
            STALL => return Ok(None),
            SUCCESS | SHORT => (),
            _ => return Err(Error::Eio),
        }
        let completed = bytes
            .len()
            .checked_sub((event.1 & 0xff_ffff) as usize)
            .ok_or(Error::Eio)?;
        if input {
            device.data.copy_out(&mut bytes[..completed]);
        }
        Ok(Some(completed))
    }

    fn clear_bulk_halt(&mut self, device: &mut Device, input: bool) -> Result<(), Error> {
        let storage = device.storage.as_ref().ok_or(Error::Eio)?;
        let endpoint = if input {
            &storage.input
        } else {
            &storage.output
        };
        let address = endpoint.descriptor.address;
        let flags = (u32::from(device.slot) << 24) | (u32::from(endpoint.id()) << 16);
        let dequeue = endpoint.ring.dequeue();
        self.control(device, [2, 1, 0, 0, address, 0, 0, 0], &mut [])?;
        self.command(Trb(0, 0, flags | (14 << 10)))?;
        self.command(Trb(dequeue, 0, flags | (16 << 10)))?;
        Ok(())
    }

    fn bot(
        &mut self,
        device: &mut Device,
        lun: u8,
        input: bool,
        command: &[u8],
        bytes: &mut [u8],
    ) -> Result<CommandStatus, Error> {
        let storage = device.storage.as_mut().ok_or(Error::Enotsup)?;
        if storage.failed {
            return Err(Error::Eio);
        }
        storage.tag = storage.tag.wrapping_add(1);
        let tag = storage.tag;
        let result = self.bot_transfer(device, (lun, tag), input, command, bytes);
        if result.is_err() {
            device.storage.as_mut().ok_or(Error::Eio)?.failed = true;
        }
        result
    }

    fn bot_transfer(
        &mut self,
        device: &mut Device,
        (lun, tag): (u8, u32),
        input: bool,
        command: &[u8],
        bytes: &mut [u8],
    ) -> Result<CommandStatus, Error> {
        let mut wrapper =
            command_wrapper(tag, lun, input, bytes.len() as u32, command).ok_or(Error::Einval)?;
        if self.bulk(device, false, &mut wrapper)? != Some(wrapper.len()) {
            return Err(Error::Eio);
        }
        let transferred = if bytes.is_empty() {
            Some(0)
        } else {
            let count = self.bulk(device, input, bytes)?;
            if count.is_none() {
                self.clear_bulk_halt(device, input)?;
            }
            count
        };
        let mut status = [0; 13];
        let actual = match self.bulk(device, true, &mut status)? {
            Some(actual) => actual,
            None => {
                self.clear_bulk_halt(device, true)?;
                self.bulk(device, true, &mut status)?.ok_or(Error::Eio)?
            }
        };
        if actual != status.len() {
            return Err(Error::Eio);
        }
        match command_status(&status, tag, bytes.len()) {
            Some(CommandStatus::Passed(processed)) if processed <= transferred.unwrap_or(0) => {
                Ok(CommandStatus::Passed(processed))
            }
            Some(CommandStatus::Failed) => Ok(CommandStatus::Failed),
            _ => Err(Error::Eio),
        }
    }

    fn request_sense(&mut self, device: &mut Device, lun: u8) -> Result<Option<u8>, Error> {
        let mut sense = [0; 18];
        let status = self.bot(device, lun, true, &[3, 0, 0, 0, 18, 0], &mut sense)?;
        Ok(match (status, sense[0] & 0x7f) {
            (CommandStatus::Passed(3..), 0x70 | 0x71) => Some(sense[2] & 15),
            (CommandStatus::Passed(2..), 0x72 | 0x73) => Some(sense[1] & 15),
            _ => None,
        })
    }

    fn check_disk_sense(&mut self, device: &mut Device, lun: u8) -> Result<(), Error> {
        if matches!(self.request_sense(device, lun)?, None | Some(2 | 6 | 7)) {
            let storage = device.storage.as_mut().ok_or(Error::Eio)?;
            storage.disks[usize::from(lun)] = None;
            storage.needs_probe = true;
        }
        Ok(())
    }

    fn probe_disk(&mut self, device: &mut Device, lun: u8) -> Result<Geometry, Error> {
        let mut inquiry = [0; 36];
        if self.bot(device, lun, true, &[0x12, 0, 0, 0, 36, 0], &mut inquiry)?
            != CommandStatus::Passed(36)
            || inquiry[0] != 0
        {
            return Err(Error::Enotsup);
        }
        let mut ready = false;
        for _ in 0..3 {
            if self.bot(device, lun, false, &[0; 6], &mut [])? == CommandStatus::Passed(0) {
                ready = true;
                break;
            }
            self.request_sense(device, lun)?;
        }
        if !ready {
            return Err(Error::Eio);
        }
        let mut capacity = [0; 8];
        if self.bot(
            device,
            lun,
            true,
            &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &mut capacity,
        )? != CommandStatus::Passed(8)
        {
            return Err(Error::Eio);
        }
        let last = u32::from_be_bytes(capacity[..4].try_into().map_err(|_| Error::Eio)?);
        let (last, block) = if last == u32::MAX {
            let mut command = [0; 16];
            command[..2].copy_from_slice(&[0x9e, 0x10]);
            command[13] = 32;
            let mut capacity = [0; 32];
            if self.bot(device, lun, true, &command, &mut capacity)? != CommandStatus::Passed(32) {
                return Err(Error::Eio);
            }
            (
                u64::from_be_bytes(capacity[..8].try_into().map_err(|_| Error::Eio)?),
                u32::from_be_bytes(capacity[8..12].try_into().map_err(|_| Error::Eio)?),
            )
        } else {
            (
                u64::from(last),
                u32::from_be_bytes(capacity[4..].try_into().map_err(|_| Error::Eio)?),
            )
        };
        if !(512..=PAGE as u32).contains(&block) || !block.is_power_of_two() {
            return Err(Error::Enotsup);
        }
        let length = last
            .checked_add(1)
            .and_then(|count| count.checked_mul(u64::from(block)))
            .ok_or(Error::Enotsup)?;
        let mut mode = [0; 4];
        let writable = self.bot(device, lun, true, &[0x1a, 8, 0x3f, 0, 4, 0], &mut mode)?
            == CommandStatus::Passed(4)
            && mode[2] & 0x80 == 0;
        Ok(Geometry {
            block: block as usize,
            length,
            writable,
        })
    }

    fn disk_io(
        &mut self,
        device: &mut Device,
        (lun, read): (u8, bool),
        lba: u64,
        block: usize,
        bytes: &mut [u8],
    ) -> Result<(), Error> {
        let blocks = (bytes.len() / block) as u32;
        let mut command = [0; 16];
        let command = if lba + u64::from(blocks) - 1 <= u64::from(u32::MAX) {
            command[0] = if read { 0x28 } else { 0x2a };
            command[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
            command[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
            &command[..10]
        } else {
            command[0] = if read { 0x88 } else { 0x8a };
            command[2..10].copy_from_slice(&lba.to_be_bytes());
            command[10..14].copy_from_slice(&blocks.to_be_bytes());
            &command[..]
        };
        match self.bot(device, lun, read, command, bytes)? {
            CommandStatus::Passed(count) if count == bytes.len() => Ok(()),
            CommandStatus::Failed => {
                self.check_disk_sense(device, lun)?;
                Err(Error::Eio)
            }
            _ => Err(Error::Eio),
        }
    }

    fn with_disk<T>(
        &mut self,
        (location, generation, lun): (Location, u32, u8),
        action: impl FnOnce(&mut Self, &mut Device, Geometry) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.health()?;
        let index = self.device_index(location, Some(generation))?;
        if !self.location_live(location)? {
            return Err(Error::Enoent);
        }
        let geometry = self.devices[index].disks().get(usize::from(lun)).copied().flatten().ok_or(Error::Enoent)?;
        let mut device = self.devices.remove(index);
        let result = action(self, &mut device, geometry);
        self.devices.insert(index, device);
        if result.is_err() && matches!(self.location_live(location), Ok(false)) {
            return Err(Error::Enoent);
        }
        result
    }

    pub(in crate::devusb) fn disk_read(
        &mut self,
        target: (Location, u32, u8),
        output: &mut [u8],
        offset: u64,
    ) -> Result<usize, Error> {
        self.with_disk(target, |controller, device, disk| {
            let within = (offset % disk.block as u64) as usize;
            let count = output
                .len()
                .min(PAGE - within)
                .min(usize::try_from(disk.length.saturating_sub(offset)).unwrap_or(usize::MAX));
            if count == 0 {
                return Ok(0);
            }
            let mut aligned = vec![0; (within + count).next_multiple_of(disk.block)];
            controller.disk_io(
                device,
                (target.2, true),
                offset / disk.block as u64,
                disk.block,
                &mut aligned,
            )?;
            output[..count].copy_from_slice(&aligned[within..within + count]);
            Ok(count)
        })
    }

    pub(in crate::devusb) fn disk_write(
        &mut self,
        target: (Location, u32, u8),
        input: &[u8],
        offset: u64,
    ) -> Result<usize, Error> {
        self.with_disk(target, |controller, device, disk| {
            if !disk.writable {
                return Err(Error::Eperm);
            }
            if input.is_empty() {
                return Ok(0);
            }
            if offset % disk.block as u64 != 0
                || input.len() % disk.block != 0
                || offset
                    .checked_add(input.len() as u64)
                    .is_none_or(|end| end > disk.length)
            {
                return Err(Error::Einval);
            }
            let mut bytes = input[..input.len().min(PAGE)].to_vec();
            controller.disk_io(
                device,
                (target.2, false),
                offset / disk.block as u64,
                disk.block,
                &mut bytes,
            )?;
            Ok(bytes.len())
        })
    }

    pub(in crate::devusb) fn disk_sync(&mut self, target: (Location, u32, u8)) -> Result<(), Error> {
        self.with_disk(target, |controller, device, _| {
            let command = [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            match controller.bot(device, target.2, false, &command, &mut [])? {
                CommandStatus::Passed(0) => Ok(()),
                CommandStatus::Failed => {
                    controller.check_disk_sense(device, target.2)?;
                    Err(Error::Eio)
                }
                _ => Err(Error::Eio),
            }
        })
    }
}
