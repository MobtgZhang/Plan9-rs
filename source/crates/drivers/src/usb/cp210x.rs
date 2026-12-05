use super::mass_storage::{bulk_pair, BulkOnly};

pub fn interface(device: &[u8; 18], config: &[u8], speed: u8) -> Option<BulkOnly> {
    if !matches!(device[8..12], [0xc4, 0x10, 0x60 | 0x61, 0xea])
        || config.get(4) != Some(&1)
        || !matches!(speed, 1 | 3)
    {
        return None;
    }
    bulk_pair(config, speed, [0xff, 0, 0])
}

pub fn request(interface: u8, operation: u8, value: u16, length: u8) -> [u8; 8] {
    let [low, high] = value.to_le_bytes();
    [0x41, operation, low, high, interface, 0, length, 0]
}

pub fn configure(interface: u8) -> [[u8; 8]; 3] {
    [request(interface, 0, 1, 0), request(interface, 3, 0x0800, 0), request(interface, 7, 0x0303, 0)]
}

pub fn baud_rate(interface: u8, baud: u32) -> Option<([u8; 8], [u8; 4])> {
    (300..=1_000_000).contains(&baud).then(|| (request(interface, 0x1e, 0, 4), baud.to_le_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_a_single_silicon_labs_uart_interface() {
        let mut device = [0; 18];
        device[8..12].copy_from_slice(&[0xc4, 0x10, 0x60, 0xea]);
        let mut config = [
            9, 2, 32, 0, 1, 1, 0, 0x80, 25, 9, 4, 3, 0, 2, 0xff, 0, 0, 0,
            7, 5, 0x84, 2, 64, 0, 0, 7, 5, 4, 2, 64, 0, 0,
        ];
        assert_eq!(interface(&device, &config, 1).unwrap().interface, 3);
        assert!(interface(&device, &config, 3).is_none());
        config[22..24].copy_from_slice(&512u16.to_le_bytes());
        config[29..31].copy_from_slice(&512u16.to_le_bytes());
        assert_eq!(interface(&device, &config, 3).unwrap().input.packet, 512);
        config[4] = 2;
        assert!(interface(&device, &config, 3).is_none());
        config[4] = 1;
        device[10] = 0x70;
        assert!(interface(&device, &config, 3).is_none());
    }

    #[test]
    fn serial_setup_addresses_the_interface_and_encodes_little_endian_rates() {
        assert_eq!(configure(3), [
            [0x41, 0, 1, 0, 3, 0, 0, 0],
            [0x41, 3, 0, 8, 3, 0, 0, 0],
            [0x41, 7, 3, 3, 3, 0, 0, 0],
        ]);
        assert_eq!(baud_rate(3, 115200), Some(([0x41, 0x1e, 0, 0, 3, 0, 4, 0], [0, 0xc2, 1, 0])));
        assert!(baud_rate(3, 0).is_none());
    }
}
