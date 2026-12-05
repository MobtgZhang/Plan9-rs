#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootHid {
    pub interface: u8,
    pub protocol: u8,
    pub endpoint: u8,
    pub packet: u16,
    pub interval: u8,
}

pub fn boot_interface(config: &[u8]) -> Option<BootHid> {
    if config.len() < 9
        || config[0] < 9
        || config[1] != 2
        || usize::from(u16::from_le_bytes([config[2], config[3]])) != config.len()
        || config[5] == 0
    {
        return None;
    }

    let mut remaining = config.get(usize::from(config[0])..)?;
    let mut interface = None;
    let mut result = None;
    while !remaining.is_empty() {
        let size = usize::from(remaining[0]);
        if size < 2 {
            return None;
        }
        let descriptor = remaining.get(..size)?;
        remaining = &remaining[size..];
        match descriptor[1] {
            4 => {
                if size < 9 {
                    return None;
                }
                interface = (descriptor[3] == 0
                    && descriptor[5] == 3
                    && descriptor[6] == 1
                    && matches!(descriptor[7], 1 | 2))
                .then_some((descriptor[2], descriptor[7]));
            }
            5 => {
                if size < 7 {
                    return None;
                }
                let endpoint = descriptor[2];
                let packet = u16::from_le_bytes([descriptor[4], descriptor[5]]);
                let interval = descriptor[6];
                if let Some((number, protocol)) = interface {
                    if endpoint & 0xf0 == 0x80
                        && endpoint & 15 != 0
                        && descriptor[3] & 3 == 3
                        && ((if protocol == 1 { 8 } else { 3 })..=64).contains(&packet)
                        && interval != 0
                        && result.is_none()
                    {
                        result = Some(BootHid {
                            interface: number,
                            protocol,
                            endpoint,
                            packet,
                            interval,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: [u8; 25] = [
        9, 2, 25, 0, 1, 1, 0, 0x80, 25, 9, 4, 2, 0, 1, 3, 1, 1, 0, 7, 5, 0x81, 3, 8, 0, 10,
    ];

    #[test]
    fn selects_a_boot_interrupt_in_endpoint() {
        assert_eq!(
            boot_interface(&CONFIG),
            Some(BootHid {
                interface: 2,
                protocol: 1,
                endpoint: 0x81,
                packet: 8,
                interval: 10,
            })
        );
        for (index, invalid) in [
            (1, 3),
            (2, 24),
            (5, 0),
            (12, 1),
            (14, 8),
            (18, 0),
            (18, 8),
            (20, 0x01),
            (20, 0x80),
            (21, 2),
            (22, 7),
            (24, 0),
        ] {
            let mut config = CONFIG;
            config[index] = invalid;
            assert_eq!(boot_interface(&config), None, "byte {index}");
        }
        for end in 0..CONFIG.len() {
            assert!(boot_interface(&CONFIG[..end]).is_none());
        }
    }
}
