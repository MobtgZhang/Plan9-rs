const CONNECTION: u16 = 1;
const ENABLE: u16 = 1 << 1;
const OVERCURRENT: u16 = 1 << 3;
const RESET: u16 = 1 << 4;
const WARM_RESET_CHANGE: u16 = 1 << 5;
const CONFIG_ERROR_CHANGE: u16 = 1 << 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubProtocol {
    Usb2,
    SuperSpeed,
}

impl HubProtocol {
    pub fn descriptor_request(self) -> [u8; 8] {
        let (kind, bytes) = match self {
            Self::Usb2 => (0x29, 7),
            Self::SuperSpeed => (0x2a, 12),
        };
        [0xa0, 6, 0, kind, 0, 0, bytes, 0]
    }

    pub fn set_depth_request(self, depth: u8) -> Option<[u8; 8]> {
        match self {
            Self::SuperSpeed if depth < 5 => Some([0x20, 12, depth, 0, 0, 0, 0, 0]),
            _ => None,
        }
    }

    pub fn change_features(self, changes: u16) -> impl Iterator<Item = u8> {
        let features = match self {
            Self::Usb2 => &[16, 17, 18, 19, 20][..],
            Self::SuperSpeed => &[16, 17, 0, 19, 20, 29, 25, 26][..],
        };
        features
            .iter()
            .enumerate()
            .filter_map(move |(bit, &feature)| {
                (feature != 0 && changes & (1 << bit) != 0).then_some(feature)
            })
    }
}

pub fn multi_tt_request(speed: u8, protocol: u8) -> Option<[u8; 8]> {
    (speed == 3 && protocol == 2).then_some([1, 11, 1, 0, 0, 0, 0, 0])
}

pub struct HubDescriptor {
    pub ports: u8,
    pub characteristics: u16,
    pub power_good_ms: u64,
}

impl HubDescriptor {
    pub fn parse(protocol: HubProtocol, bytes: &[u8]) -> Option<Self> {
        let request = protocol.descriptor_request();
        if bytes.len() != usize::from(request[6])
            || bytes[1] != request[3]
            || bytes[0] < request[6]
            || bytes[2] == 0
            || (protocol == HubProtocol::SuperSpeed && (bytes[0] != 12 || bytes[2] > 15))
        {
            return None;
        }
        Some(Self {
            ports: bytes[2],
            characteristics: u16::from_le_bytes([bytes[3], bytes[4]]),
            power_good_ms: u64::from(bytes[5]) * 2,
        })
    }
}

pub struct SuperSpeedPlus {
    receive: [u64; 16],
    transmit: [u64; 16],
}

impl SuperSpeedPlus {
    pub fn from_bos(mut bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 5
            || bytes[..2] != [5, 15]
            || usize::from(u16::from_le_bytes([bytes[2], bytes[3]])) != bytes.len()
        {
            return None;
        }
        let count = bytes[4];
        bytes = &bytes[5..];
        let mut capability = None;
        for _ in 0..count {
            let length = usize::from(*bytes.first()?);
            let descriptor = bytes.get(..length)?;
            if length < 3 || descriptor[1] != 16 {
                return None;
            }
            if descriptor[2] == 10 {
                if capability.is_some() {
                    return None;
                }
                capability = Some(Self::parse(descriptor)?);
            }
            bytes = &bytes[length..];
        }
        bytes.is_empty().then_some(capability).flatten()
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let count = usize::from(*bytes.get(4)? & 31) + 1;
        if bytes.len() != 12 + count * 4 {
            return None;
        }
        let mut capability = Self {
            receive: [0; 16],
            transmit: [0; 16],
        };
        for entry in bytes[12..].chunks_exact(4) {
            let attribute = u32::from_le_bytes(entry.try_into().ok()?);
            let direction = (attribute >> 6) & 3;
            if (attribute >> 14) & 3 != 1 || direction & 1 != 0 {
                continue;
            }
            let speeds = if direction == 0 {
                &mut capability.receive
            } else {
                &mut capability.transmit
            };
            let id = (attribute & 15) as usize;
            let rate = u64::from(attribute >> 16) * 1000u64.pow((attribute >> 4) & 3);
            if rate == 0 || speeds[id] != 0 {
                return None;
            }
            speeds[id] = rate;
        }
        Some(capability)
    }

    pub fn port_status_request(port: u8) -> [u8; 8] {
        [0xa3, 0, 2, 0, port, 0, 8, 0]
    }

    pub fn port_speed(&self, extended: [u8; 4]) -> Option<u8> {
        let receive = self.receive[usize::from(extended[0] & 15)];
        let transmit = self.transmit[usize::from(extended[0] >> 4)];
        let rx_lanes = (extended[1] & 15) + 1;
        let tx_lanes = (extended[1] >> 4) + 1;
        if receive != transmit || rx_lanes != tx_lanes {
            return None;
        }
        match (receive, rx_lanes) {
            (10_000_000_000, 1) => Some(5),
            (5_000_000_000, 2) => Some(6),
            (10_000_000_000, 2) => Some(7),
            _ => None,
        }
    }
}

pub fn xhci_speeds(major: u8, minor: u8, ids: impl ExactSizeIterator<Item = u32>) -> [u8; 16] {
    let mut speeds = [0; 16];
    if ids.len() == 0 {
        match (major, minor) {
            (2, _) => speeds[1..4].copy_from_slice(&[1, 2, 3]),
            (3, 0) => speeds[4] = 4,
            (3, 1..=0x1f) => speeds[4..6].copy_from_slice(&[4, 5]),
            (3, _) => speeds[4..8].copy_from_slice(&[4, 5, 6, 7]),
            _ => {}
        }
        return speeds;
    }
    for entry in ids {
        let id = (entry & 15) as usize;
        if id == 0 || (entry >> 6) & 3 != 0 {
            continue;
        }
        let rate = u64::from(entry >> 16) * 1000u64.pow((entry >> 4) & 3);
        speeds[id] = match (major, rate) {
            (2, 12_000_000) => 1,
            (2, 1_500_000) => 2,
            (2, 480_000_000) => 3,
            (3, 5_000_000_000) => 4,
            (3, 10_000_000_000) => 5,
            (3, 20_000_000_000) if minor >= 0x20 => 7,
            _ => 0,
        };
    }
    if major == 3 && minor >= 0x20 && speeds[5] == 5 && speeds[6] == 5 {
        speeds[6] = 6;
    }
    speeds
}

pub struct PortStatus {
    state: u16,
    pub changes: u16,
}

impl PortStatus {
    pub fn from_bytes(bytes: [u8; 4]) -> Self {
        Self {
            state: u16::from_le_bytes([bytes[0], bytes[1]]),
            changes: u16::from_le_bytes([bytes[2], bytes[3]]),
        }
    }

    pub fn connected(&self) -> bool {
        self.state & (CONNECTION | OVERCURRENT) == CONNECTION
    }

    pub fn connection_changed(&self) -> bool {
        self.changes & CONNECTION != 0
    }

    pub fn live(&self, protocol: HubProtocol) -> bool {
        let mut bad_changes = CONNECTION | ENABLE | OVERCURRENT | RESET;
        if protocol == HubProtocol::SuperSpeed {
            bad_changes |= WARM_RESET_CHANGE | CONFIG_ERROR_CHANGE;
            if self.state & 0x01e0 > 3 << 5 {
                return false;
            }
        }
        self.connected()
            && self.state & (ENABLE | RESET) == ENABLE
            && self.changes & bad_changes == 0
    }

    pub fn reset_feature(&self, protocol: HubProtocol) -> u8 {
        if protocol == HubProtocol::SuperSpeed && matches!((self.state >> 5) & 15, 6 | 10) {
            return 28;
        }
        4
    }

    pub fn reset_finished(&self, protocol: HubProtocol, feature: u8) -> bool {
        if self.state & RESET != 0 {
            return false;
        }
        match protocol {
            HubProtocol::Usb2 => true,
            HubProtocol::SuperSpeed if feature == 28 => self.changes & WARM_RESET_CHANGE != 0,
            HubProtocol::SuperSpeed => self.changes & RESET != 0,
        }
    }

    pub fn device_speed(&self, protocol: HubProtocol) -> Option<u8> {
        if !self.live(protocol) {
            return None;
        }
        match protocol {
            HubProtocol::Usb2 => match self.state & 0x0600 {
                0 => Some(1),
                0x0200 => Some(2),
                0x0400 => Some(3),
                _ => None,
            },
            HubProtocol::SuperSpeed => (self.state & 0x1c00 == 0).then_some(4),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superspeed_descriptor_and_depth_use_usb3_requests() {
        let protocol = HubProtocol::SuperSpeed;
        assert_eq!(
            protocol.descriptor_request(),
            [0xa0, 6, 0, 0x2a, 0, 0, 12, 0]
        );
        assert_eq!(
            protocol.set_depth_request(0),
            Some([0x20, 12, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            protocol.set_depth_request(4),
            Some([0x20, 12, 4, 0, 0, 0, 0, 0])
        );
        assert_eq!(protocol.set_depth_request(5), None);
        assert_eq!(HubProtocol::Usb2.set_depth_request(0), None);
        let mut bytes = [12, 0x2a, 4, 1, 0, 20, 0, 0, 0, 0, 0, 0];
        let descriptor = HubDescriptor::parse(protocol, &bytes).unwrap();
        assert_eq!(descriptor.ports, 4);
        assert_eq!(descriptor.power_good_ms, 40);
        assert!(HubDescriptor::parse(protocol, &bytes[..7]).is_none());
        bytes[2] = 16;
        assert!(HubDescriptor::parse(protocol, &bytes).is_none());
    }

    #[test]
    fn superspeed_port_power_bit_does_not_indicate_low_speed() {
        let status = PortStatus::from_bytes([3, 2, 0, 0]);
        assert_eq!(status.device_speed(HubProtocol::Usb2), Some(2));
        assert_eq!(status.device_speed(HubProtocol::SuperSpeed), Some(4));
        let status = PortStatus::from_bytes([3, 6, 0, 0]);
        assert_eq!(status.device_speed(HubProtocol::SuperSpeed), None);
    }

    #[test]
    fn superspeed_reset_and_change_selectors_follow_usb3() {
        let protocol = HubProtocol::SuperSpeed;
        let inactive = PortStatus::from_bytes([0xc1, 2, 0, 0]);
        assert!(!inactive.live(protocol));
        assert_eq!(inactive.reset_feature(protocol), 28);
        assert!(!inactive.reset_finished(protocol, 28));
        let reset = PortStatus::from_bytes([3, 2, 0xe0, 0]);
        assert!(reset.reset_finished(protocol, 28));
        assert!(!reset.reset_finished(protocol, 4));
        assert!(!reset.live(protocol));
        let mut features = protocol.change_features(reset.changes);
        assert_eq!(features.next(), Some(29));
        assert_eq!(features.next(), Some(25));
        assert_eq!(features.next(), Some(26));
        assert_eq!(features.next(), None);
        let hot_reset = PortStatus::from_bytes([3, 2, 0x10, 0]);
        assert!(hot_reset.reset_finished(protocol, 4));
    }

    #[test]
    fn superspeedplus_matches_hub_speed_ids_and_lane_counts() {
        let mut bos = [0; 33];
        bos[..5].copy_from_slice(&[5, 15, 33, 0, 1]);
        bos[5..10].copy_from_slice(&[28, 16, 10, 0, 3]);
        for (index, entry) in [0x0005_4039u32, 0x0005_40b9, 0x000a_403a, 0x000a_40ba]
            .into_iter()
            .enumerate()
        {
            let start = 17 + index * 4;
            bos[start..start + 4].copy_from_slice(&entry.to_le_bytes());
        }
        let capability = SuperSpeedPlus::from_bos(&bos).unwrap();
        assert_eq!(
            SuperSpeedPlus::port_status_request(7),
            [0xa3, 0, 2, 0, 7, 0, 8, 0]
        );
        assert_eq!(capability.port_speed([0x99, 0, 0, 0]), None);
        assert_eq!(capability.port_speed([0x99, 0x11, 0, 0]), Some(6));
        assert_eq!(capability.port_speed([0xaa, 0, 0, 0]), Some(5));
        assert_eq!(capability.port_speed([0xaa, 0x11, 0, 0]), Some(7));
        assert_eq!(capability.port_speed([0x9a, 0x11, 0, 0]), None);
        assert_eq!(capability.port_speed([0xaa, 0x01, 0, 0]), None);
        assert_eq!(capability.port_speed([0xbb, 0x11, 0, 0]), None);
        assert!(SuperSpeedPlus::from_bos(&bos[..32]).is_none());
        bos[9] = 4;
        assert!(SuperSpeedPlus::from_bos(&bos).is_none());
    }

    #[test]
    fn xhci_usb32_preserves_distinct_default_and_custom_speed_ids() {
        use core::iter::empty;

        assert_eq!(xhci_speeds(3, 0x10, empty())[4..8], [4, 5, 0, 0]);
        assert_eq!(xhci_speeds(3, 0x20, empty())[4..8], [4, 5, 6, 7]);
        let ids = [0x0005_0034, 0x000a_4036, 0x000a_4035, 0x0014_403b];
        let speeds = xhci_speeds(3, 0x20, ids.into_iter());
        assert_eq!(speeds[4..8], [4, 5, 6, 0]);
        assert_eq!(speeds[11], 7);
        assert_eq!(xhci_speeds(3, 0x10, ids.into_iter())[11], 0);
    }

    #[test]
    fn multi_tt_selects_the_high_speed_hubs_second_alternate_setting() {
        assert_eq!(multi_tt_request(3, 2), Some([1, 11, 1, 0, 0, 0, 0, 0]));
        assert_eq!(multi_tt_request(3, 1), None);
        assert_eq!(multi_tt_request(1, 2), None);
        assert_eq!(multi_tt_request(4, 3), None);
    }
}
