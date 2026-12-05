#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BulkEndpoint {
    pub address: u8,
    pub packet: u16,
    pub burst: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BulkOnly {
    pub interface: u8,
    pub input: BulkEndpoint,
    pub output: BulkEndpoint,
}

pub fn bulk_only(config: &[u8], speed: u8) -> Option<BulkOnly> {
    bulk_pair(config, speed, [8, 6, 0x50])
}

pub(super) fn bulk_pair(config: &[u8], speed: u8, class: [u8; 3]) -> Option<BulkOnly> {
    bulk_pair_matching(config, speed, |descriptor| descriptor[5..8] == class)
}

pub(super) fn bulk_pair_matching(
    config: &[u8],
    speed: u8,
    matches: impl Fn(&[u8]) -> bool,
) -> Option<BulkOnly> {
    let packet = match speed {
        1 => 8..=64,
        3 => 512..=512,
        4..=7 => 1024..=1024,
        _ => return None,
    };
    if config.len() < 9
        || config[..2] != [9, 2]
        || config[5] == 0
        || usize::from(u16::from_le_bytes([config[2], config[3]])) != config.len()
    {
        return None;
    }
    let mut descriptors = &config[9..];
    let mut interface = None;
    let mut input = None;
    let mut output = None;
    let mut result = None;
    while !descriptors.is_empty() {
        let size = usize::from(descriptors[0]);
        if size < 2 {
            return None;
        }
        let descriptor = descriptors.get(..size)?;
        descriptors = &descriptors[size..];
        match descriptor[1] {
            4 if size >= 9 => {
                if let (Some(interface), Some(input), Some(output)) = (interface, input, output) {
                    result.get_or_insert(BulkOnly {
                        interface,
                        input,
                        output,
                    });
                }
                interface = (descriptor[3..5] == [0, 2] && matches(descriptor)).then_some(descriptor[2]);
                input = None;
                output = None;
            }
            4 => return None,
            5 if interface.is_some() => {
                if size < 7 || descriptor[3] != 2 {
                    return None;
                }
                let address = descriptor[2];
                let bytes = u16::from_le_bytes([descriptor[4], descriptor[5]]);
                if address & 0x70 != 0
                    || address & 15 == 0
                    || !packet.contains(&bytes)
                    || !bytes.is_power_of_two()
                {
                    return None;
                }
                let burst = if speed >= 4 {
                    let companion = descriptors.get(..6)?;
                    if companion[..2] != [6, 48] || companion[2] > 15 {
                        return None;
                    }
                    descriptors = &descriptors[6..];
                    companion[2]
                } else {
                    0
                };
                let endpoint = BulkEndpoint {
                    address,
                    packet: bytes,
                    burst,
                };
                let direction = if address & 0x80 != 0 {
                    &mut input
                } else {
                    &mut output
                };
                if direction.replace(endpoint).is_some() {
                    return None;
                }
            }
            _ => {}
        }
    }
    result.or_else(|| {
        Some(BulkOnly {
            interface: interface?,
            input: input?,
            output: output?,
        })
    })
}

pub const MAX_LUNS: usize = 16;

pub fn command_wrapper(tag: u32, lun: u8, input: bool, length: u32, command: &[u8]) -> Option<[u8; 31]> {
    if usize::from(lun) >= MAX_LUNS || !(1..=16).contains(&command.len()) {
        return None;
    }
    let mut wrapper = [0; 31];
    wrapper[..4].copy_from_slice(b"USBC");
    wrapper[4..8].copy_from_slice(&tag.to_le_bytes());
    wrapper[8..12].copy_from_slice(&length.to_le_bytes());
    wrapper[12] = u8::from(input) << 7;
    wrapper[13] = lun;
    wrapper[14] = command.len() as u8;
    wrapper[15..15 + command.len()].copy_from_slice(command);
    Some(wrapper)
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommandStatus {
    Passed(usize),
    Failed,
}

pub fn command_status(wrapper: &[u8; 13], tag: u32, length: usize) -> Option<CommandStatus> {
    if &wrapper[..4] != b"USBS" || wrapper[4..8] != tag.to_le_bytes() {
        return None;
    }
    let residue = u32::from_le_bytes(wrapper[8..12].try_into().ok()?) as usize;
    let processed = length.checked_sub(residue)?;
    match wrapper[12] {
        0 => Some(CommandStatus::Passed(processed)),
        1 => Some(CommandStatus::Failed),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIGH_SPEED: [u8; 32] = [
        9, 2, 32, 0, 1, 1, 0, 0x80, 25, 9, 4, 2, 0, 2, 8, 6, 0x50, 0, 7, 5, 0x81, 2, 0, 2, 0, 7, 5,
        0x01, 2, 0, 2, 0,
    ];

    #[test]
    fn requires_two_bulk_directions_and_valid_descriptors() {
        let bot = bulk_only(&HIGH_SPEED, 3).unwrap();
        assert_eq!(bot.interface, 2);
        assert_eq!(bot.input.address, 0x81);
        assert_eq!(bot.output.packet, 512);
        for (index, invalid) in [(16, 0x62), (18, 0), (20, 0x80), (23, 1), (27, 0x82)] {
            let mut malformed = HIGH_SPEED;
            malformed[index] = invalid;
            assert!(bulk_only(&malformed, 3).is_none(), "byte {index}");
        }
        for end in 0..HIGH_SPEED.len() {
            assert!(bulk_only(&HIGH_SPEED[..end], 3).is_none());
        }
    }

    #[test]
    fn superspeed_requires_both_companions() {
        let mut config = [0; 44];
        config[..25].copy_from_slice(&HIGH_SPEED[..25]);
        config[2] = 44;
        config[23] = 4;
        config[25..31].copy_from_slice(&[6, 48, 15, 0, 0, 0]);
        config[31..38].copy_from_slice(&HIGH_SPEED[25..]);
        config[36] = 4;
        config[38..].copy_from_slice(&[6, 48, 0, 0, 0, 0]);
        assert_eq!(bulk_only(&config, 4).unwrap().input.burst, 15);
        config[40] = 16;
        assert!(bulk_only(&config, 4).is_none());
        assert!(bulk_only(&HIGH_SPEED, 4).is_none());
    }

    #[test]
    fn validates_wrapper_tag_status_and_residue() {
        let cbw = command_wrapper(7, 15, true, 4096, &[0x28; 10]).unwrap();
        assert_eq!(&cbw[..15], b"USBC\x07\0\0\0\0\x10\0\0\x80\x0f\x0a");
        assert!(command_wrapper(7, 16, true, 4096, &[0x28; 10]).is_none());
        assert_eq!(&cbw[15..], b"((((((((((\0\0\0\0\0\0");
        let mut csw = *b"USBS\x07\0\0\0\0\x02\0\0\0";
        assert_eq!(
            command_status(&csw, 7, 4096),
            Some(CommandStatus::Passed(3584))
        );
        assert_eq!(command_status(&csw, 8, 4096), None);
        assert_eq!(command_status(&csw, 7, 511), None);
        csw[12] = 1;
        assert_eq!(command_status(&csw, 7, 4096), Some(CommandStatus::Failed));
        csw[12] = 2;
        assert_eq!(command_status(&csw, 7, 4096), None);
    }
}
