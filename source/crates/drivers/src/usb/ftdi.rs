use super::mass_storage::{bulk_pair, BulkOnly};

pub fn interface(device: &[u8; 18], configuration: &[u8], speed: u8) -> Option<BulkOnly> {
    let release = u16::from_le_bytes([device[12], device[13]]);
    if device[8..12] != [0x03, 0x04, 0x01, 0x60]
        || !matches!(release, 0x0400 | 0x0600)
        || speed != 1
    {
        return None;
    }
    let pair = [[0xff, 0xff, 0xff], [0xff, 0xff, 0]]
        .into_iter()
        .find_map(|class| bulk_pair(configuration, speed, class))?;
    (pair.interface == 0 && pair.input.packet == 64 && pair.output.packet == 64).then_some(pair)
}

pub fn request(operation: u8, value: u16, index: u16) -> [u8; 8] {
    let [value_low, value_high] = value.to_le_bytes();
    let [index_low, index_high] = index.to_le_bytes();
    [0x40, operation, value_low, value_high, index_low, index_high, 0, 0]
}

pub fn baud_request(baud: u32) -> Option<[u8; 8]> {
    if !(184..=3_000_000).contains(&baud) {
        return None;
    }
    let eighths = (24_000_000 + baud / 2) / baud;
    let fraction = [0, 3, 2, 4, 1, 5, 6, 7][(eighths & 7) as usize];
    let divisor = match (eighths >> 3) | (fraction << 14) {
        1 => 0,
        0x4001 => 1,
        divisor => divisor,
    };
    Some(request(3, divisor as u16, (divisor >> 16) as u16))
}

pub fn receive_payload(packet: &[u8]) -> Option<&[u8]> {
    let [_, line, payload @ ..] = packet else {
        return None;
    };
    (line & 0x1e == 0).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baud_divisors_encode_special_rates_and_fraction_bits() {
        assert_eq!(baud_request(9600), Some(request(3, 0x4138, 0)));
        assert_eq!(baud_request(115200), Some(request(3, 26, 0)));
        assert_eq!(baud_request(1_843_200), Some(request(3, 0x4001, 1)));
        assert_eq!(baud_request(2_000_000), Some(request(3, 1, 0)));
        assert_eq!(baud_request(2_700_000), Some(request(3, 0xc001, 0)));
        assert_eq!(baud_request(3_000_000), Some(request(3, 0, 0)));
        assert_eq!(baud_request(921_600), Some(request(3, 0x8003, 0)));
        assert_eq!(baud_request(230_400), Some(request(3, 13, 0)));
        assert_eq!(baud_request(0), None);
        assert_eq!(baud_request(u32::MAX), None);
    }

    #[test]
    fn strips_status_and_rejects_line_errors() {
        assert_eq!(receive_payload(b"\x01\x60abc"), Some(&b"abc"[..]));
        assert_eq!(receive_payload(b"\x01\x60"), Some(&b""[..]));
        assert_eq!(receive_payload(b"\x01\x08abc"), None);
        assert_eq!(receive_payload(b"\x01"), None);
    }
}
