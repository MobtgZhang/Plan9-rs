//! Direct ePAPR handoff on Freescale e500mc systems.

use core::ffi::CStr;
use core::slice;
use core::sync::atomic::Ordering;

use plan9_arch::power32::{booke, cpu, timer, uart};
use plan9_bootfs::{handoff, Entries};

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_LIMIT: usize = 1024 * 1024;
const RAM_LIMIT: u32 = 1024 * 1024 * 1024;
const UART_MMIO: u32 = 0xf100_0000;
pub(super) const SPIN_MMIO: u32 = 0xf200_0000;

pub(super) const DATA_MISS: u32 = 0x1300;
pub(super) const INSTRUCTION_MISS: u32 = 0x1400;

struct Platform<'a> {
    ram_end: u32,
    initrd_start: u32,
    initrd_end: u32,
    args: Option<&'a CStr>,
    frequency: u32,
    soc_base: u64,
    uart_offset: Option<u32>,
    pci: Option<super::pci::BookeHost>,
    release: [u64; booke::MAX_CPUS],
}

impl<'a> Platform<'a> {
    fn parse(fdt: &'a [u8]) -> Option<Self> {
        let fields = |offset: usize| word(fdt.get(offset..)?).map(|value| value as usize);
        let nodes = fields(8)?;
        let strings = fields(12)?;
        let mut nodes = fdt.get(nodes..nodes.checked_add(fields(36)?)?)?;
        let strings = fdt.get(strings..strings.checked_add(fields(32)?)?)?;
        let mut platform = Self {
            ram_end: 0, initrd_start: 0, initrd_end: 0, args: None, frequency: 0,
            soc_base: 0, uart_offset: None, pci: None, release: [0; booke::MAX_CPUS],
        };
        let mut path: [&[u8]; 12] = [&[]; 12];
        let mut depth = 0usize;
        let mut cpu_id = None;
        let mut release = 0;
        let mut timebase = 0;
        let mut spin_table = false;
        let mut pci_registers = None;
        let mut pci_ranges = None;
        let mut freescale_pci = false;
        while let Some(token) = word(nodes) {
            nodes = nodes.get(4..)?;
            match token {
                1 => {
                    let len = nodes.iter().position(|&byte| byte == 0)?;
                    *path.get_mut(depth)? = nodes.get(..len)?;
                    depth += 1;
                    nodes = nodes.get((len + 1).next_multiple_of(4)..)?;
                }
                2 => {
                    if depth == 2 && path[1].starts_with(b"pci@") {
                        if freescale_pci && platform.pci.is_none() {
                            platform.pci = pci_registers.zip(pci_ranges).and_then(
                                |(registers, ranges)| super::pci::BookeHost::parse(registers, ranges),
                            );
                        }
                        pci_registers = None;
                        pci_ranges = None;
                        freescale_pci = false;
                    }
                    if depth == 3 && path[1] == b"cpus" {
                        if let Some(id) = cpu_id {
                            if id == 0 {
                                platform.frequency = timebase;
                            } else if spin_table {
                                *platform.release.get_mut(id)? = release;
                            }
                        }
                        cpu_id = None;
                        release = 0;
                        timebase = 0;
                        spin_table = false;
                    }
                    depth = depth.checked_sub(1)?;
                }
                3 => {
                    let len = word(nodes)? as usize;
                    let name = strings.get(word(nodes.get(4..)?)? as usize..)?;
                    let name = name.get(..name.iter().position(|&byte| byte == 0)?)?;
                    let value = nodes.get(8..8 + len)?;
                    nodes = nodes.get(8 + len.checked_next_multiple_of(4)?..)?;
                    match (depth, path[1], name) {
                        (2, node, b"reg") if node == b"memory" || node.starts_with(b"memory@") => {
                            if value.len() == 16 && double_word(value)? == 0 {
                                platform.ram_end = double_word(value.get(8..)?)?.min(u64::from(RAM_LIMIT)) as u32;
                            }
                        }
                        (2, b"chosen", b"linux,initrd-start") => platform.initrd_start = address(value)?,
                        (2, b"chosen", b"linux,initrd-end") => platform.initrd_end = address(value)?,
                        (2, b"chosen", b"bootargs") => platform.args = CStr::from_bytes_with_nul(value).ok(),
                        (2, node, b"ranges") if node.starts_with(b"soc@") && word(value)? == 0 => {
                            platform.soc_base = double_word(value.get(4..)?)?;
                        }
                        (3, node, b"reg") if node.starts_with(b"soc@") && path[2].starts_with(b"serial@") => {
                            let offset = word(value)?;
                            platform.uart_offset = Some(platform.uart_offset.map_or(offset, |old| old.min(offset)));
                        }
                        (3, b"cpus", b"reg") => cpu_id = Some(word(value)? as usize),
                        (3, b"cpus", b"timebase-frequency") => timebase = word(value)?,
                        (3, b"cpus", b"cpu-release-addr") => release = double_word(value)?,
                        (3, b"cpus", b"enable-method") => spin_table = value == b"spin-table\0",
                        (2, node, b"compatible") if node.starts_with(b"pci@") => {
                            freescale_pci = value.split(|&byte| byte == 0).any(|name| name == b"fsl,mpc8540-pci");
                        }
                        (2, node, b"reg") if node.starts_with(b"pci@") => pci_registers = Some(value),
                        (2, node, b"ranges") if node.starts_with(b"pci@") => pci_ranges = Some(value),
                        _ => {}
                    }
                }
                4 => {}
                9 if depth == 0 => return Some(platform),
                _ => return None,
            }
        }
        None
    }
}

pub(super) fn word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?))
}

pub(super) fn double_word(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(..8)?.try_into().ok()?))
}

fn address(bytes: &[u8]) -> Option<u32> {
    match bytes.len() {
        4 => word(bytes),
        8 => u32::try_from(double_word(bytes)?).ok(),
        _ => None,
    }
}

static SOC_BASE: crate::atomic::AtomicU64 = crate::atomic::AtomicU64::new(0);

static mut HANDOFF: handoff::Block = handoff::Block::new();

#[no_mangle]
unsafe extern "C" fn power32_epapr_boot(fdt: u32, initial_map: u32) -> ! {
    // e500v1/v2 do not have the double-precision FPU required by the PPC32 ABI.
    if cpu::read_spr::<287>() >> 16 != 0x8023 {
        crate::entry::hlt_loop();
    }
    if let Some(info) = prepare(fdt, initial_map) {
        crate::entry::kstart(crate::entry::MB2_MAGIC, info);
    }
    uart::write_bytes(b"[ePAPR] invalid boot handoff\n");
    crate::entry::hlt_loop()
}

unsafe fn prepare(fdt: u32, initial_map: u32) -> Option<u64> {
    unsafe extern "C" {
        static _kernel_start: u8;
        static _kernel_end: u8;
        static _power32_trap_top: u8;
    }

    if fdt == 0 || fdt.checked_add(40)? > initial_map {
        return None;
    }
    let header = slice::from_raw_parts(fdt as *const u8, 40);
    let len = word(header.get(4..)?)? as usize;
    if word(header)? != FDT_MAGIC || !(40..=FDT_LIMIT).contains(&len)
        || fdt.checked_add(len as u32)? > initial_map
    {
        return None;
    }
    let platform = Platform::parse(slice::from_raw_parts(fdt as *const u8, len))?;
    let uart_offset = platform.uart_offset?;
    if platform.soc_base == 0 || uart_offset >= 0x10_0000
        || platform.soc_base & 0xf_ffff != 0 || platform.frequency < 1_000
    {
        return None;
    }

    booke::enable();
    booke::map_kernel(0, 0, 0, RAM_LIMIT, false);
    SOC_BASE.store(platform.soc_base, Ordering::Release);
    map_uart();
    uart::configure_ns16550(UART_MMIO + uart_offset);
    configure_cpu(&raw const _power32_trap_top as u32);
    timer::configure(platform.frequency);
    uart::write_bytes(b"[ePAPR] Freescale e500mc\n");
    if let Some(host) = platform.pci {
        super::pci::configure_booke(host, platform.soc_base, UART_MMIO, platform.ram_end);
    }

    let start = u64::from(platform.initrd_start);
    let end = u64::from(platform.initrd_end);
    let kernel_start = &raw const _kernel_start as u64;
    let kernel_end = &raw const _kernel_end as u64;
    let ram_end = u64::from(platform.ram_end);
    if !(kernel_end <= start && start < end && end <= ram_end) {
        return None;
    }
    let archive = slice::from_raw_parts(start as *const u8, (end - start) as usize);
    let init = Entries::new(archive).find_map(|entry| {
        let entry = entry.ok()?;
        (entry.name.strip_prefix(b"./").unwrap_or(entry.name) == b"boot/init").then_some(entry.data)
    })?;
    let init_start = init.as_ptr() as u64;
    let info = (&mut *(&raw mut HANDOFF)).generate(c"ePAPR", |map| {
        map.push(0x10_0000..kernel_start)?;
        map.push_loaded_kernel(kernel_start..kernel_end)?;
        // Handoff arguments and initrd are read during kstart. Keep the
        // firmware data between these images out of the frame allocator.
        map.push(end.next_multiple_of(4096)..ram_end)?;
        Some(())
    }, [(init_start..init_start + init.len() as u64, c"boot/init"), (start..end, c"rootfs.cpio")],
        &[], None, None, handoff::PseriesPower::default(), None, platform.args, None)?;
    super::smp::configure(&platform.release);
    Some(info.as_ptr() as u64)
}

pub(super) unsafe fn map_uart() {
    booke::map_kernel(2, UART_MMIO, SOC_BASE.load(Ordering::Acquire), 0x10_0000, true);
}

pub(super) unsafe fn configure_cpu(trap_stack: u32) {
    unsafe extern "C" { static booke_vectors: u8; }
    cpu::write_spr::<272>(trap_stack);
    cpu::write_spr::<63>(&raw const booke_vectors as u32);
    // IVOR0..15 point to 16-byte stubs in the aligned IVPR page.
    core::arch::asm!(
        ".irp vector,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "li {offset},16*\\vector",
        "mtspr 400+\\vector,{offset}",
        ".endr",
        "isync",
        offset = out(reg) _,
        options(nostack),
    );
}
