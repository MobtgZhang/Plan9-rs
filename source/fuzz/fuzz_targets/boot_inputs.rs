#![no_main]

use libfuzzer_sys::fuzz_target;
use plan9_bootfs::handoff::{self, PseriesPci, SabreRoute, Tags};
use plan9_bootfs::Entries;

fn parse_handoff(bytes: &mut [u8]) {
    let Ok(tags) = Tags::new(bytes) else { return };
    for tag in tags {
        match tag {
            Ok((handoff::PSERIES_PCI, payload)) => {
                let _ = PseriesPci::decode(payload);
            }
            Ok((handoff::SABRE_INTX, payload)) => {
                for route in payload.chunks_exact(SabreRoute::SIZE) {
                    let _ = SabreRoute::decode(route);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

fuzz_target!(|input: &[u8]| {
    for entry in Entries::new(input) {
        let Ok(entry) = entry else { break };
        let _ = (entry.is_dir(), entry.is_trailer());
    }
    let _ = PseriesPci::decode(input);
    let _ = SabreRoute::decode(input);
    if input.len() > handoff::MAX_HANDOFF_SIZE {
        return;
    }

    let mut bytes = input.to_vec();
    parse_handoff(&mut bytes);
    if bytes.len() >= 16 {
        // Keep the mutated tag table while passing the outer header checks.
        let size = bytes.len() & !7;
        bytes.truncate(size);
        bytes[..4].copy_from_slice(&(size as u32).to_ne_bytes());
        bytes[4..8].fill(0);
        parse_handoff(&mut bytes);
    }
});
