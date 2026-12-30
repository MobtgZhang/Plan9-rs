//! Open Firmware bring-up for the 32-bit Mac mini G4.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::CStr;
use core::fmt::Write;
use plan9_arch::power32;

use crate::{
    clock, halt, image_memory, memory_ranges, payload, prepare_handoff, probe_mapped_memory,
};
use crate::{Client, Console, Firmware, PAGE_SIZE, PLATFORM};
use plan9_bootfs::handoff;

// The platform probe and loader use fixed storage. plan9-arch also links
// kernel interfaces that reference alloc so supply an allocator that fails
// immediately if any of the loader code attempts dynamic allocation.
struct NoHeap;

unsafe impl GlobalAlloc for NoHeap {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static NO_HEAP: NoHeap = NoHeap;

const MIB: u64 = 1024 * 1024;

fn probe(firmware: &Firmware, console: &mut Console<'_>) -> Option<u32> {
    let root = firmware.find(c"/")?;
    let mut model = [0u8; 128];
    if let Some(name) = firmware
        .property(root, c"model", &mut model)
        .and_then(|length| CStr::from_bytes_until_nul(&model[..length]).ok())
        .and_then(|name| name.to_str().ok())
    {
        writeln!(console, "open-firmware {PLATFORM}: model {name}").ok()?;
    }

    let cpus = firmware.find(c"/cpus")?;
    let cpu = firmware.relation(c"child", cpus)?;
    if firmware.relation(c"peer", cpu).is_some() {
        return None;
    }
    let image = image_memory();
    let mut installed = 0u64;
    let mut previous_end = 0;
    let mut contains_image = false;
    memory_ranges(firmware, c"reg", |range| {
        if range.start < previous_end || range.end > 1 << 32 {
            return None;
        }
        installed = installed.checked_add(range.end - range.start)?;
        contains_image |= range.start <= image.start && image.end <= range.end;
        previous_end = range.end;
        Some(())
    })?;
    if !contains_image || !(256 * MIB..=1024 * MIB).contains(&installed) {
        return None;
    }
    writeln!(
        console,
        "open-firmware {PLATFORM}: {installed} bytes installed"
    )
    .ok()?;

    let mut available = 0u64;
    memory_ranges(firmware, c"available", |range| {
        available = available.checked_add(range.end - range.start)?;
        Some(())
    })?;
    if available == 0 || available > installed {
        return None;
    }
    writeln!(
        console,
        "open-firmware {PLATFORM}: {available} bytes firmware-available"
    )
    .ok()?;

    let address = probe_mapped_memory(firmware)?;
    writeln!(
        console,
        "open-firmware {PLATFORM}: claimed, tested and released {PAGE_SIZE} bytes at {address:#x}"
    )
    .ok()?;
    let hz = clock::probe(firmware)?;
    writeln!(
        console,
        "open-firmware {PLATFORM}: hardware clock advanced ({hz} Hz)"
    )
    .ok()?;
    // SAFETY: the firmware boot program runs in supervisor mode on the G4's
    // single CPU, with its ELF image loaded at the identity address in ppc32.ld.
    match unsafe { power32::probe::run(hz, image) } {
        Ok(()) => writeln!(console, "open-firmware {PLATFORM}: timer interrupt, user syscall, 4 KiB page permissions and non-executable data passed").ok()?,
        Err(code) => {
            let _ = writeln!(console, "open-firmware {PLATFORM}: platform test failed ({code})");
            return None;
        }
    }
    Some(hz)
}

#[no_mangle]
extern "C" fn ofboot_main(archive_address: u32, archive_size: u32, client: Client) -> ! {
    let firmware = Firmware(client);
    let mut boot_info = handoff::Block::new();
    if let Some((chosen, mut console)) = firmware
        .find(c"/chosen")
        .and_then(|chosen| Some((chosen, firmware.console(chosen)?)))
    {
        let _ = writeln!(console, "Plan 9 Rust Open Firmware entry ({PLATFORM})");
        if let Some(hz) = probe(&firmware, &mut console) {
            if archive_size == 0 {
                let _ = writeln!(console, "open-firmware {PLATFORM}: probe passed");
            } else {
                let address = u64::from(archive_address);
                let result = payload::Payload::from_address(
                    &firmware,
                    address,
                    u64::from(archive_size),
                    address,
                )
                .and_then(|archive| {
                    handoff(
                        &firmware,
                        &mut console,
                        chosen,
                        &mut boot_info,
                        &archive,
                        hz,
                    )
                });
                if result.is_none() {
                    let _ = writeln!(console, "open-firmware {PLATFORM}: RAM root handoff failed");
                }
            }
        } else {
            let _ = writeln!(console, "open-firmware {PLATFORM}: probe failed");
        }
    }
    core::hint::black_box(&boot_info);
    let _ = firmware.call(c"exit", &[], &mut []);
    halt()
}

fn handoff(
    firmware: &Firmware,
    console: &mut Console<'_>,
    chosen: u32,
    block: &mut handoff::Block,
    archive: &payload::Payload,
    hz: u32,
) -> Option<()> {
    #[cfg(plan9_of_kernel)]
    {
        let Some((control, macio)) = escc_control(firmware, console.handle) else {
            let _ = writeln!(
                console,
                "open-firmware {PLATFORM}: configured ESCC console unavailable"
            );
            return None;
        };
        writeln!(
            console,
            "open-firmware {PLATFORM}: ESCC console control {control:#x}"
        )
        .ok()?;
        let (ata, pmu) = macio_devices(firmware, macio);
        writeln!(
            console,
            "open-firmware {PLATFORM}: Mac I/O ATA {:#x}, {:#x}; PMU {pmu:#x}",
            ata[0], ata[1]
        ).ok()?;
        let Some((entry, loaded_kernel)) = load_kernel(firmware, archive) else {
            let _ = writeln!(
                console,
                "open-firmware {PLATFORM}: ELF32 kernel load failed"
            );
            return None;
        };
        let pci = uni_north_pci(firmware, macio);
        if let Some(pci) = pci {
            writeln!(console, "open-firmware {PLATFORM}: UniNorth PCI at {:#x}", pci.registers).ok()?;
        }
        let info = prepare_handoff(firmware, console, chosen, block, archive, Some(loaded_kernel), pci)?;
        writeln!(console, "open-firmware {PLATFORM}: probe passed").ok()?;
        writeln!(
            console,
            "open-firmware {PLATFORM}: entering kernel at {entry:#x}"
        )
        .ok()?;
        firmware.call(c"quiesce", &[], &mut [])?;
        unsafe extern "C" {
            fn enter_power32_kernel(
                entry: u32, info: u32, console: u32, hz: u32, ata0: u32, ata1: u32, pmu: u32,
            ) -> !;
        }
        unsafe { enter_power32_kernel(entry, u32::try_from(info).ok()?, control, hz, ata[0], ata[1], pmu) }
    }
    #[cfg(not(plan9_of_kernel))]
    {
        let _ = hz;
        prepare_handoff(firmware, console, chosen, block, archive, None, None)?;
        writeln!(console, "open-firmware {PLATFORM}: probe passed").ok()
    }
}

#[cfg(plan9_of_kernel)]
fn load_kernel(firmware: &Firmware, archive: &payload::Payload) -> Option<(u32, core::ops::Range<u64>)> {
    let (entry, segments) = crate::kernel::segments()?;
    let mut start = u64::MAX;
    let mut end = 0;
    for segment in segments {
        start = start.min(segment.memory.start);
        end = end.max(segment.memory.end);
    }
    let page = u64::from(PAGE_SIZE);
    start &= !(page - 1);
    end = end.checked_next_multiple_of(page)?;
    let mut available = false;
    crate::available_memory(firmware, archive, |range| {
        available |= range.start <= start && end <= range.end;
        Some(())
    })?;
    if !available
        || firmware.value(c"claim", &[start as u32, (end - start) as u32, 0])? != start as u32
    {
        return None;
    }

    let (_, segments) = crate::kernel::segments()?;
    for segment in segments {
        // SAFETY: the client reservation above supplies an identity mapping
        // in the available physical range, disjoint from the ELF payload.
        unsafe { segment.load() };
    }
    Some((u32::try_from(entry).ok()?, start..end))
}

#[cfg(plan9_of_kernel)]
fn escc_control(firmware: &Firmware, stdout: u32) -> Option<(u32, u32)> {
    let channel = firmware.value(c"instance-to-package", &[stdout])?;
    let mut name = [0; 16];
    let len = firmware.property(channel, c"name", &mut name)?;
    if !matches!(
        name[..len].split(|&byte| byte == 0).next()?,
        b"ch-a" | b"ch-b"
    ) {
        return None;
    }
    let escc = firmware.relation(c"parent", channel)?;
    let len = firmware.property(escc, c"name", &mut name)?;
    if name[..len].split(|&byte| byte == 0).next()? != b"escc" {
        return None;
    }
    let macio = firmware.relation(c"parent", escc)?;
    let len = firmware.property(macio, c"name", &mut name)?;
    if name[..len].split(|&byte| byte == 0).next()? != b"mac-io" {
        return None;
    }

    let mut reg = [0; 64];
    if firmware.property(channel, c"reg", &mut reg)? < 16 {
        return None;
    }
    let control = u32::from_be_bytes(reg[..4].try_into().ok()?);
    let data = u32::from_be_bytes(reg[8..12].try_into().ok()?);
    if control.checked_add(16)? != data {
        return None;
    }

    let address = macio_registers(firmware, macio, control..data.checked_add(1)?)?;
    Some((address, macio))
}

#[cfg(plan9_of_kernel)]
fn macio_devices(firmware: &Firmware, macio: u32) -> ([u32; 2], u32) {
    let mut ata = [0; 2];
    let mut pmu = 0;
    let mut count = 0;
    let mut child = firmware.relation(c"child", macio);
    while let Some(node) = child {
        child = firmware.relation(c"peer", node);
        let mut kind = [0; 32];
        let Some(len) = firmware.property(node, c"device_type", &mut kind) else { continue };
        let kind = kind[..len].split(|&byte| byte == 0).next().unwrap_or_default();
        let minimum = match kind {
            b"ata" | b"ide" if count < ata.len() => 0x161,
            b"via-pmu" if pmu == 0 => 0x1601,
            _ => continue,
        };
        let mut reg = [0; 64];
        if firmware.property(node, c"reg", &mut reg).unwrap_or(0) < 8 {
            continue;
        }
        let offset = u32::from_be_bytes(reg[..4].try_into().unwrap());
        let size = u32::from_be_bytes(reg[4..8].try_into().unwrap());
        if size < minimum || offset & 0xf != 0 {
            continue;
        }
        let Some(end) = offset.checked_add(size) else { continue };
        if let Some(address) = macio_registers(firmware, macio, offset..end) {
            if kind == b"via-pmu" {
                pmu = address;
            } else if !ata.contains(&address) {
                ata[count] = address;
                count += 1;
            }
        }
    }
    (ata, pmu)
}

#[cfg(plan9_of_kernel)]
fn macio_registers(
    firmware: &Firmware,
    macio: u32,
    registers: core::ops::Range<u32>,
) -> Option<u32> {
    // Mac I/O BAR0 is a 32-bit memory BAR on the A1103 and on mac99.
    let mut addresses = [0; 100];
    let len = firmware.property(macio, c"assigned-addresses", &mut addresses)?;
    for address in addresses[..len].chunks_exact(20) {
        let tag = u32::from_be_bytes(address[..4].try_into().ok()?);
        let base = u64::from_be_bytes(address[4..12].try_into().ok()?);
        let size = u64::from_be_bytes(address[12..20].try_into().ok()?);
        if tag & 0x0300_00ff == 0x0200_0010 && u64::from(registers.end) <= size {
            let first = base.checked_add(u64::from(registers.start))?;
            let end = base.checked_add(u64::from(registers.end))?;
            return pci_memory_address(firmware, macio, first..end);
        }
    }
    None
}

#[cfg(plan9_of_kernel)]
fn pci_memory_address(
    firmware: &Firmware,
    device: u32,
    registers: core::ops::Range<u64>,
) -> Option<u32> {
    // The A1103 Mac I/O controller sits on a root PCI bus.
    let bus = firmware.relation(c"parent", device)?;
    let root = firmware.find(c"/")?;
    if firmware.relation(c"parent", bus)? != root {
        return None;
    }

    let root_cells = firmware.property_u32(root, c"#address-cells").unwrap_or(1);
    if !(1..=2).contains(&root_cells) {
        return None;
    }
    let size_offset = 12 + 4 * root_cells as usize;
    let stride = size_offset + 8;
    let mut ranges = [0; 128];
    let len = firmware.property(bus, c"ranges", &mut ranges)?;
    if len == 0 {
        return u32::try_from(registers.start).ok();
    }
    if len % stride != 0 {
        return None;
    }
    for range in ranges[..len].chunks_exact(stride) {
        let flags = u32::from_be_bytes(range[..4].try_into().ok()?);
        if flags & 0x0300_0000 != 0x0200_0000 {
            continue;
        }
        let first = crate::be_cells(&range[4..12]);
        let physical = crate::be_cells(&range[12..size_offset]);
        let length = crate::be_cells(&range[size_offset..]);
        if first <= registers.start && registers.end <= first.checked_add(length)? {
            let start = physical.checked_add(registers.start - first)?;
            let end = start.checked_add(registers.end - registers.start)?;
            if end <= 1 << 32 {
                return u32::try_from(start).ok();
            }
        }
    }
    None
}

#[cfg(plan9_of_kernel)]
fn uni_north_pci(firmware: &Firmware, device: u32) -> Option<handoff::UniNorthPci> {
    let bus = firmware.relation(c"parent", device)?;
    let root = firmware.find(c"/")?;
    if firmware.relation(c"parent", bus)? != root {
        return None;
    }
    let mut compatible = [0; 64];
    let length = firmware.property(bus, c"compatible", &mut compatible)?;
    if !compatible[..length].split(|&byte| byte == 0).any(|name| name == b"uni-north") {
        return None;
    }
    let mut buses = [0; 8];
    if firmware.property(bus, c"bus-range", &mut buses)? != buses.len() || buses != [0; 8] {
        return None;
    }
    let root_cells = firmware.property_u32(root, c"#address-cells").unwrap_or(1);
    if !(1..=2).contains(&root_cells) || firmware.property_u32(root, c"#size-cells").unwrap_or(1) != 1 {
        return None;
    }
    let address_bytes = root_cells as usize * 4;
    let mut reg = [0; 12];
    if firmware.property(bus, c"reg", &mut reg)? != address_bytes + 4
        || crate::be_cells(&reg[address_bytes..address_bytes + 4]) < 0xc0_1000
    {
        return None;
    }
    let registers = u32::try_from(crate::be_cells(&reg[..address_bytes])).ok()?;
    let size_offset = 12 + address_bytes;
    let stride = size_offset + 8;
    let mut ranges = [0; 128];
    let length = firmware.property(bus, c"ranges", &mut ranges)?;
    if length % stride != 0 {
        return None;
    }
    for range in ranges[..length].chunks_exact(stride) {
        let flags = u32::from_be_bytes(range[..4].try_into().ok()?);
        if flags & 0x4300_0000 != 0x0200_0000 {
            continue;
        }
        let pci = handoff::UniNorthPci {
            registers,
            bus_start: u32::try_from(crate::be_cells(&range[4..12])).ok()?,
            host_start: u32::try_from(crate::be_cells(&range[12..size_offset])).ok()?,
            length: u32::try_from(crate::be_cells(&range[size_offset..])).ok()?,
        };
        if pci.valid() {
            return Some(pci);
        }
    }
    None
}
