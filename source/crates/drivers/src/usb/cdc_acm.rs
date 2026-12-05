use super::mass_storage::{bulk_pair_matching, BulkOnly};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcmInterface {
    pub control: u8,
    pub data: BulkOnly,
}

pub fn interface(config: &[u8], speed: u8) -> Option<AcmInterface> {
    if config.get(..2)? != [9, 2]
        || u16::from_le_bytes(config.get(2..4)?.try_into().ok()?) as usize != config.len()
    {
        return None;
    }
    let mut descriptors = config.get(9..)?;
    let mut control = None;
    let mut line_coding = false;
    let mut data = None;
    loop {
        let descriptor = if let Some(&length) = descriptors.first() {
            let length = usize::from(length);
            if length < 2 {
                return None;
            }
            let descriptor = descriptors.get(..length)?;
            descriptors = &descriptors[length..];
            descriptor
        } else {
            &[]
        };
        match descriptor {
            [] | [_, 4, ..] => {
                if let (Some(control), true, Some(data_interface)) = (control, line_coding, data) {
                    if let Some(data) = bulk_pair_matching(config, speed, |candidate| {
                        candidate[2] == data_interface && candidate[5..8] == [0x0a, 0, 0]
                    }) {
                        return Some(AcmInterface { control, data });
                    }
                }
                if descriptor.is_empty() {
                    return None;
                }
                if descriptor.len() < 9 {
                    return None;
                }
                control = (descriptor[3] == 0 && descriptor[5..7] == [2, 2]).then_some(descriptor[2]);
                line_coding = false;
                data = None;
            }
            [4, 0x24, 2, capability] if control.is_some() => line_coding = capability & 2 != 0,
            [5, 0x24, 6, master, slave] if Some(*master) == control && master != slave => {
                data = Some(*slave);
            }
            _ => {}
        }
    }
}

pub fn line_coding(control: u8, baud: u32) -> ([u8; 8], [u8; 7]) {
    let [rate0, rate1, rate2, rate3] = baud.to_le_bytes();
    (
        [0x21, 0x20, 0, 0, control, 0, 7, 0],
        [rate0, rate1, rate2, rate3, 0, 0, 8],
    )
}

pub fn control_line_state(control: u8, dtr: bool, rts: bool) -> [u8; 8] {
    [0x21, 0x22, u8::from(dtr) | (u8::from(rts) << 1), 0, control, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: [u8; 70] = [
        9, 2, 70, 0, 2, 1, 0, 0x80, 25,
        8, 11, 3, 2, 2, 2, 0, 0,
        9, 4, 3, 0, 1, 2, 2, 0, 0,
        5, 0x24, 0, 0x10, 1,
        4, 0x24, 2, 2,
        5, 0x24, 6, 3, 4,
        7, 5, 0x83, 3, 16, 0, 8,
        9, 4, 4, 0, 2, 0x0a, 0, 0, 0,
        7, 5, 0x84, 2, 64, 0, 0,
        7, 5, 4, 2, 64, 0, 0,
    ];

    #[test]
    fn follows_union_to_the_data_interface_and_checks_speed() {
        let serial = interface(&CONFIG, 1).unwrap();
        assert_eq!(serial.control, 3);
        assert_eq!(serial.data.interface, 4);
        assert_eq!(serial.data.input.address, 0x84);
        assert_eq!(serial.data.output.address, 4);
        assert_eq!(serial.data.input.packet, 64);
        assert_eq!(interface(&CONFIG, 2), None);
        assert_eq!(interface(&CONFIG, 3), None);
        let mut high_speed = CONFIG;
        high_speed[60..62].copy_from_slice(&512u16.to_le_bytes());
        high_speed[67..69].copy_from_slice(&512u16.to_le_bytes());
        assert_eq!(interface(&high_speed, 3).unwrap().data.input.packet, 512);
    }

    #[test]
    fn rejects_wrong_union_unavailable_line_coding_and_truncation() {
        let mut config = CONFIG;
        config[39] = 5;
        assert!(interface(&config, 1).is_none());
        config = CONFIG;
        config[34] = 0;
        assert!(interface(&config, 1).is_none());
        for length in 0..CONFIG.len() {
            assert!(interface(&CONFIG[..length], 1).is_none());
        }
    }

    #[test]
    fn writes_eight_n_one_and_control_signals_to_the_master_interface() {
        assert_eq!(line_coding(3, 115200), ([0x21, 0x20, 0, 0, 3, 0, 7, 0], [0, 0xc2, 1, 0, 0, 0, 8]));
        assert_eq!(control_line_state(3, true, true), [0x21, 0x22, 3, 0, 3, 0, 0, 0]);
    }
}
