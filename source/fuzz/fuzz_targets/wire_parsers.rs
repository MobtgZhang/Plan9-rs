#![no_main]

use libfuzzer_sys::fuzz_target;
use plan9_net::{
    dhcp::DhcpPacket, dns::DnsPacket, eth::EthFrame, icmp::IcmpPacket, ipv4::Ipv4Packet,
    ipv6::Ipv6Packet, protocol::P9Decoder, tcp::TcpSegment, udp::UdpPacket,
};

fuzz_target!(|input: &[u8]| {
    let _ = EthFrame::parse(input);
    let _ = Ipv4Packet::parse(input);
    let _ = Ipv6Packet::parse(input);
    let _ = IcmpPacket::parse(input);
    let _ = TcpSegment::parse(input);
    let _ = UdpPacket::parse(input);
    let _ = DnsPacket::from_bytes(input);
    let _ = DhcpPacket::from_bytes(input);
    let _ = P9Decoder::decode(input);
    if input.len() >= 7 {
        let mut frame = input.to_vec();
        frame[..4].copy_from_slice(&(input.len() as u32).to_le_bytes());
        let _ = P9Decoder::decode(&frame);
    }
});
