use crate::{Cell, Firmware};
use plan9_bootfs::handoff::{SabreRoute, MAX_SABRE_ROUTES};

const ROUTE_BYTES: usize = MAX_SABRE_ROUTES * SabreRoute::SIZE;

pub(super) fn sabre_routes(firmware: &Firmware) -> ([u8; ROUTE_BYTES], usize) {
    let mut output = [0; ROUTE_BYTES];
    let mut length = 0;
    if let Some(root) = firmware.find(c"/") {
        let mut child = firmware.relation(c"child", root);
        for _ in 0..128 {
            let Some(node) = child else { break };
            let mut model = [0; 32];
            let mut registers = [0; 64];
            if firmware.property(node, c"model", &mut model) == Some(11)
                && &model[..11] == b"SUNW,sabre\0"
                && firmware.property(node, c"reg", &mut registers).is_some_and(|size| size >= 8)
                && registers[..8] == 0x01fe_0000_0000u64.to_be_bytes()
            {
                let mut budget = 256;
                visit(firmware, node, node, 0, &mut budget, &mut output, &mut length);
                break;
            }
            child = firmware.relation(c"peer", node);
        }
    }
    (output, length)
}

fn visit(firmware: &Firmware, controller: Cell, node: Cell, depth: usize, budget: &mut usize,
         output: &mut [u8; ROUTE_BYTES], length: &mut usize) {
    *budget -= 1;
    let mut kind = [0; 4];
    if firmware.property(node, c"device_type", &mut kind) != Some(4) || &kind != b"pci\0" {
        return;
    }
    collect_map(firmware, controller, node, output, length);
    if depth == 8 {
        return;
    }

    let mut child = firmware.relation(c"child", node);
    while let Some(next) = child.filter(|_| *budget != 0 && *length < output.len()) {
        visit(firmware, controller, next, depth + 1, budget, output, length);
        child = firmware.relation(c"peer", next);
    }
}

fn collect_map(firmware: &Firmware, controller: Cell, node: Cell, output: &mut [u8], length: &mut usize) {
    let mut mask = [0; 16];
    let mut map = [0; MAX_SABRE_ROUTES * 24];
    if firmware.property_u32(node, c"#address-cells") != Some(3)
        || firmware.property_u32(node, c"#interrupt-cells") != Some(1)
        || firmware.property(node, c"interrupt-map-mask", &mut mask) != Some(16)
        || mask[4..12] != [0; 8]
        || mask[12..] != 7u32.to_be_bytes()
    {
        return;
    }
    let Some(size) = firmware.property(node, c"interrupt-map", &mut map) else { return };
    let parent = |row: &[u8]| u32::from_be_bytes(row[16..20].try_into().unwrap());
    if size % 24 != 0 || map[..size].chunks_exact(24).any(|row| parent(row) != controller as u32) {
        return;
    }
    let mask = u32::from_be_bytes(mask[..4].try_into().unwrap()) | 7;
    for row in map[..size].chunks_exact(24) {
        let cell = |offset| u32::from_be_bytes(row[offset..offset + 4].try_into().unwrap());
        let pin = cell(12);
        if !(1..=4).contains(&pin) {
            continue;
        }
        let Some(route) = SabreRoute::new(mask, (cell(0) & !7) | pin, cell(20)) else { continue };
        let Some(slot) = output.get_mut(*length..*length + SabreRoute::SIZE) else { break };
        slot.copy_from_slice(&route.encode());
        *length += SabreRoute::SIZE;
    }
}
