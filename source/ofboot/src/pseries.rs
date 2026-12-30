use plan9_bootfs::handoff::{PciWindow, PseriesCpus, PseriesPci, PseriesPower, MAX_PSERIES_CPUS};

use crate::{be_cells, Firmware};

fn qemu_rtas(firmware: &Firmware) -> Option<(crate::Cell, crate::Cell)> {
    let root = firmware.find(c"/")?;
    let mut bytes = [0; 112];
    let length = firmware.property(root, c"compatible", &mut bytes)?;
    if !bytes[..length].split(|&byte| byte == 0).any(|name| name == b"qemu,pseries") {
        return None;
    }
    Some((root, firmware.find(c"/rtas")?))
}

pub(super) fn power_tokens(firmware: &Firmware) -> PseriesPower {
    let Some((_, rtas)) = qemu_rtas(firmware) else { return PseriesPower::default() };
    let token = |name| firmware.property_u32(rtas, name).filter(|&token| token != 0);
    PseriesPower { reboot: token(c"system-reboot"), poweroff: token(c"power-off") }
}

pub(super) fn cpus(firmware: &Firmware) -> Option<PseriesCpus> {
    let (_, rtas) = qemu_rtas(firmware)?;
    let mut cpus = PseriesCpus::new(
        firmware.property_u32(rtas, c"start-cpu")?,
        firmware.property_u32(rtas, c"query-cpu-stopped-state")?,
    )?;
    let mut node = firmware.relation(c"child", firmware.find(c"/cpus")?);
    let mut servers = [0; 4 * MAX_PSERIES_CPUS];
    while let Some(cpu) = node {
        if let Some(length) = firmware.property(cpu, c"ibm,ppc-interrupt-server#s", &mut servers) {
            if length % 4 != 0 {
                return None;
            }
            for server in servers[..length].chunks_exact(4) {
                cpus.push(u32::from_be_bytes(server.try_into().unwrap()))?;
            }
        }
        node = firmware.relation(c"peer", cpu);
    }
    (cpus.servers().len() >= 2).then_some(cpus)
}

pub(super) fn pci(firmware: &Firmware) -> Option<PseriesPci> {
    let (root, rtas) = qemu_rtas(firmware)?;
    let mut bytes = [0; 112];
    let mut node = firmware.relation(c"child", root)?;
    loop {
        if firmware.property(node, c"device_type", &mut bytes) == Some(4) && &bytes[..4] == b"pci\0"
            && firmware.property(node, c"bus-range", &mut bytes) == Some(8)
            && be_cells(&bytes[..4]) == 0
        {
            break;
        }
        node = firmware.relation(c"peer", node)?;
    }
    let last_bus = be_cells(&bytes[4..8]).try_into().ok()?;
    if firmware.property(node, c"reg", &mut bytes)? < 8 {
        return None;
    }
    let buid = be_cells(&bytes[..8]);
    if firmware.property(node, c"ibm,dma-window", &mut bytes)? != 20 {
        return None;
    }
    let liobn = be_cells(&bytes[..4]) as u32;
    let dma_base = be_cells(&bytes[4..12]);
    let dma_length = be_cells(&bytes[12..20]);
    let length = firmware.property(node, c"ranges", &mut bytes)?;
    if length % 28 != 0 {
        return None;
    }
    let mut memory = [PciWindow::default(); 2];
    for entry in bytes[..length].chunks_exact(28) {
        let kind = (entry[0] & 3) as usize;
        if kind == 2 || kind == 3 {
            memory[kind - 2] = PciWindow {
                bus: be_cells(&entry[4..12]),
                host: be_cells(&entry[12..20]),
                length: be_cells(&entry[20..28]),
            };
        }
    }
    PseriesPci::decode(&PseriesPci {
        buid, last_bus, liobn, dma_base, dma_length, memory,
        read_token: firmware.property_u32(rtas, c"ibm,read-pci-config")?,
        write_token: firmware.property_u32(rtas, c"ibm,write-pci-config")?,
    }.encode())
}
