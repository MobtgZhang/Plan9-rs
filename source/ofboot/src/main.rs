#![no_std]
#![no_main]
#![cfg_attr(target_arch = "sparc64", feature(asm_experimental_arch))]

use core::ffi::CStr;
use core::fmt::{self, Write};
use core::ops::Range;
use core::panic::PanicInfo;
use plan9_bootfs::handoff;

mod clock;
#[cfg(any(not(target_arch = "powerpc"), plan9_of_kernel))]
mod kernel;
#[cfg(target_arch = "powerpc")]
mod macg4;
mod payload;
#[cfg(not(target_arch = "powerpc"))]
mod serial;
#[cfg(target_arch = "powerpc64")]
mod pseries;
#[cfg(target_arch = "sparc64")]
mod pci;

#[cfg(target_arch = "powerpc")]
core::arch::global_asm!(include_str!("ppc32.S"));
#[cfg(target_arch = "powerpc64")]
core::arch::global_asm!(include_str!("power64.S"));
#[cfg(target_arch = "sparc64")]
core::arch::global_asm!(include_str!("sparc64.S"));

#[cfg(target_arch = "powerpc")]
const PLATFORM: &str = "ppc32";
#[cfg(target_arch = "powerpc64")]
const PLATFORM: &str = "power64";
#[cfg(target_arch = "sparc64")]
const PLATFORM: &str = "sparc64";

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const PAGE_SIZE: Cell = 4096;
#[cfg(target_arch = "sparc64")]
const PAGE_SIZE: Cell = 8192;

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
type Cell = u32;
#[cfg(target_arch = "sparc64")]
type Cell = u64;

type Client = unsafe extern "C" fn(*mut Cell) -> i32;

extern "C" {
    static __image_phys_start: u8;
    static __image_phys_end: u8;
    static __image_virt_start: u8;
    static __stack_top: u8;
}

struct Firmware(Client);

impl Firmware {
    fn call(&self, service: &CStr, args: &[Cell], returns: &mut [Cell]) -> Option<()> {
        let end_args = 3 + args.len();
        let end_returns = end_args + returns.len();
        let mut packet = [Cell::MAX; 8];
        packet[0] = service.as_ptr() as Cell;
        packet[1] = args.len() as Cell;
        packet[2] = returns.len() as Cell;
        packet.get_mut(3..end_args)?.copy_from_slice(args);
        packet.get(end_args..end_returns)?;
        if unsafe { (self.0)(packet.as_mut_ptr()) } != 0 {
            return None;
        }
        returns.copy_from_slice(&packet[end_args..end_returns]);
        Some(())
    }

    fn value(&self, service: &CStr, args: &[Cell]) -> Option<Cell> {
        let mut result = [0];
        self.call(service, args, &mut result)?;
        (result[0] != Cell::MAX).then_some(result[0])
    }

    fn find(&self, path: &CStr) -> Option<Cell> {
        self.value(c"finddevice", &[path.as_ptr() as Cell])
            .filter(|handle| *handle != 0)
    }

    fn relation(&self, service: &CStr, node: Cell) -> Option<Cell> {
        self.value(service, &[node]).filter(|&handle| handle != 0)
    }

    fn property(&self, node: Cell, name: &CStr, output: &mut [u8]) -> Option<usize> {
        let name = name.as_ptr() as Cell;
        let len = usize::try_from(self.value(c"getproplen", &[node, name])?).ok()?;
        if len > output.len() {
            return None;
        }
        let copied = self.value(
            c"getprop",
            &[node, name, output.as_mut_ptr() as Cell, len as Cell],
        )?;
        (copied as usize == len).then_some(len)
    }

    fn property_u32(&self, node: Cell, name: &CStr) -> Option<u32> {
        let mut bytes = [0; 4];
        (self.property(node, name, &mut bytes)? == bytes.len()).then(|| u32::from_be_bytes(bytes))
    }

    fn take_seed(&self, chosen: Cell, seed: &mut [u8; handoff::RNG_SEED_SIZE]) -> bool {
        if self.property(chosen, c"rng-seed", seed) != Some(seed.len()) {
            return false;
        }
        let empty = [0u8; handoff::RNG_SEED_SIZE];
        self.value(c"setprop", &[
            chosen, c"rng-seed".as_ptr() as Cell, empty.as_ptr() as Cell, empty.len() as Cell,
        ]) == Some(empty.len() as Cell) && seed.iter().any(|&byte| byte != 0)
    }

    fn console(&self, chosen: Cell) -> Option<Console<'_>> {
        let mut bytes = [0; 8];
        let handle = match self.property(chosen, c"stdout", &mut bytes)? {
            4 => u32::from_be_bytes(bytes[..4].try_into().ok()?) as Cell,
            8 => Cell::try_from(u64::from_be_bytes(bytes)).ok()?,
            _ => return None,
        };
        (handle != 0).then_some(Console {
            firmware: self,
            handle,
        })
    }
}

struct Console<'a> {
    firmware: &'a Firmware,
    handle: Cell,
}

impl Write for Console<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut remaining = text.as_bytes();
        while !remaining.is_empty() {
            let written = self
                .firmware
                .value(
                    c"write",
                    &[
                        self.handle,
                        remaining.as_ptr() as Cell,
                        remaining.len() as Cell,
                    ],
                )
                .and_then(|count| usize::try_from(count).ok())
                .filter(|&count| count != 0 && count <= remaining.len())
                .ok_or(fmt::Error)?;
            remaining = &remaining[written..];
        }
        Ok(())
    }
}

fn be_cells(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

fn memory_ranges(firmware: &Firmware, property: &CStr, mut visit: impl FnMut(core::ops::Range<u64>) -> Option<()>) -> Option<()> {
    let root = firmware.find(c"/")?;
    let memory = firmware.find(c"/memory")?;
    let default_addr_cells = if cfg!(target_arch = "powerpc") { 1 } else { 2 };
    let addr_cells = firmware.property_u32(root, c"#address-cells").unwrap_or(default_addr_cells);
    let size_cells = firmware.property_u32(root, c"#size-cells").unwrap_or(1);
    if !(1..=2).contains(&addr_cells) || !(1..=2).contains(&size_cells) {
        return None;
    }

    let addr_bytes = addr_cells as usize * 4;
    let stride = addr_bytes + size_cells as usize * 4;
    let mut bytes = [0; 4096];
    let len = firmware.property(memory, property, &mut bytes)?;
    if len == 0 || len % stride != 0 {
        return None;
    }

    for entry in bytes[..len].chunks_exact(stride) {
        let (address, size) = entry.split_at(addr_bytes);
        let address = be_cells(address);
        let end = address.checked_add(be_cells(size))?;
        if address < end {
            visit(address..end)?;
        }
    }
    Some(())
}

fn available_memory(firmware: &Firmware, archive: &payload::Payload, mut visit: impl FnMut(Range<u64>) -> Option<()>) -> Option<()> {
    let mut reservations = [image_memory(), archive.reserved()];
    reservations.sort_unstable_by_key(|range| range.start);
    let page = u64::from(PAGE_SIZE);
    let mut record = |start, end| {
        let start = u64::checked_next_multiple_of(start, page)?;
        let end = end & !(page - 1);
        if start < end {
            visit(start..end)?;
        }
        Some(())
    };
    memory_ranges(firmware, c"available", |range| {
        let mut start = range.start;
        for reserved in &reservations {
            if reserved.start < reserved.end && reserved.start < range.end && start < reserved.end {
                record(start, reserved.start)?;
                start = reserved.end;
            }
        }
        record(start, range.end)
    })
}

#[cfg(not(target_arch = "powerpc"))]
fn check_memory_capacity(firmware: &Firmware, console: &mut Console<'_>) -> Option<()> {
    const MINIMUM: u64 = 512 * 1024 * 1024;
    let mut installed = 0u64;
    let mut end = 0;
    memory_ranges(firmware, c"reg", |range| {
        if range.start < end {
            return None;
        }
        installed = installed.checked_add(range.end - range.start)?;
        end = range.end;
        Some(())
    })?;
    if installed < MINIMUM {
        let _ = writeln!(console, "open-firmware {PLATFORM}: requires at least 512 MiB of RAM");
        return None;
    }
    Some(())
}

fn prepare_handoff(
    firmware: &Firmware,
    console: &mut Console<'_>,
    chosen: Cell,
    block: &mut handoff::Block,
    archive: &payload::Payload,
    mut loaded_kernel: Option<Range<u64>>,
    uni_north_pci: Option<handoff::UniNorthPci>,
) -> Option<u64> {
    let rootfs = archive.rootfs()?;
    let root_range = archive.physical_range();
    let modules = [(rootfs.init_module.clone(), c"boot/init"), (root_range.clone(), c"rootfs.cpio")];
    let mut total = 0u64;
    #[cfg(target_arch = "sparc64")]
    let (routes, route_len) = pci::sabre_routes(firmware);
    #[cfg(target_arch = "sparc64")]
    let routes = &routes[..route_len];
    #[cfg(not(target_arch = "sparc64"))]
    let routes = &[];
    let mut seed = [0; handoff::RNG_SEED_SIZE];
    let have_seed = firmware.take_seed(chosen, &mut seed);
    #[cfg(target_arch = "powerpc64")]
    let pseries_pci = pseries::pci(firmware);
    #[cfg(target_arch = "powerpc64")]
    let pseries_power = pseries::power_tokens(firmware);
    #[cfg(target_arch = "powerpc64")]
    let pseries_cpus = pseries::cpus(firmware);
    #[cfg(not(target_arch = "powerpc64"))]
    let pseries_cpus: Option<handoff::PseriesCpus> = None;
    #[cfg(not(target_arch = "powerpc64"))]
    let pseries_power = handoff::PseriesPower::default();
    #[cfg(not(target_arch = "powerpc64"))]
    let pseries_pci: Option<handoff::PseriesPci> = None;
    if let Some(pci) = pseries_pci {
        writeln!(console, "open-firmware {PLATFORM}: pSeries PCI host {:#x}", pci.buid).ok()?;
    }
    let mut bootargs = [0; handoff::MAX_BOOT_ARGS];
    let cmdline = firmware.property(chosen, c"bootargs", &mut bootargs[..handoff::MAX_BOOT_ARGS - 1])
        .and_then(|_| CStr::from_bytes_until_nul(&bootargs).ok())
        .filter(|args| !args.is_empty() && args.to_str().is_ok());
    if let Some(kernel) = &loaded_kernel {
        writeln!(console, "open-firmware {PLATFORM}: loaded kernel {:#x}..{:#x}", kernel.start, kernel.end).ok()?;
    }
    let generated = block.generate(c"Plan 9 Rust Open Firmware", |map| {
        available_memory(firmware, archive, |range| {
            if loaded_kernel.as_ref().is_some_and(|kernel| kernel.start < range.start) {
                map.push_loaded_kernel(loaded_kernel.take()?)?;
            }
            total = total.checked_add(range.end - range.start)?;
            writeln!(console, "  {:#018x}..{:#018x}", range.start, range.end).ok()?;
            map.push(range)
        })?;
        if let Some(kernel) = loaded_kernel {
            map.push_loaded_kernel(kernel)?;
        }
        Some(())
    }, modules, routes, have_seed.then_some(&seed), pseries_pci, pseries_power, pseries_cpus.as_ref(), cmdline, uni_north_pci);
    for byte in &mut seed {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    let bytes = generated?;
    writeln!(console, "open-firmware {PLATFORM}: {total} bytes available").ok()?;
    writeln!(console, "open-firmware {PLATFORM}: rootfs.cpio {:#x}..{:#x}, {} entries",
        root_range.start, root_range.end, rootfs.entries).ok()?;
    writeln!(console, "open-firmware {PLATFORM}: validated boot/init at {:#x} and rc/bin/rc at {:#x}",
        rootfs.init_entry, rootfs.rc_entry).ok()?;
    let offset = (bytes.as_ptr() as u64).checked_sub(core::ptr::addr_of!(__image_virt_start) as u64)?;
    let address = image_memory().start.checked_add(offset)?;
    if address.checked_add(bytes.len() as u64)? > image_memory().end {
        return None;
    }
    writeln!(console, "open-firmware {PLATFORM}: boot info at physical {address:#x}, {} bytes",
        bytes.len()).ok()?;
    Some(address)
}

fn image_memory() -> core::ops::Range<u64> {
    (core::ptr::addr_of!(__image_phys_start) as u64)..(core::ptr::addr_of!(__image_phys_end) as u64)
}

fn probe_mapped_memory(firmware: &Firmware) -> Option<Cell> {
    let address = firmware.value(c"claim", &[0, PAGE_SIZE, PAGE_SIZE])?;
    let result = (|| {
        let end = address.checked_add(PAGE_SIZE)?;
        let image_start = core::ptr::addr_of!(__image_virt_start) as Cell;
        let image_end = core::ptr::addr_of!(__stack_top) as Cell;
        if address == 0 || address % PAGE_SIZE != 0 || (address < image_end && end > image_start) {
            return None;
        }
        let first_word = address as *mut u32;
        let last_word = (end - size_of::<u32>() as Cell) as *mut u32;
        // SAFETY: firmware granted a writable, mapped page with this alignment.
        unsafe {
            first_word.write_volatile(0x504c_414e);
            last_word.write_volatile(0x3952_5553);
            (first_word.read_volatile() == 0x504c_414e && last_word.read_volatile() == 0x3952_5553)
                .then_some(address)
        }
    })();
    firmware.call(c"release", &[address, PAGE_SIZE], &mut [])?;
    result
}

#[cfg(not(target_arch = "powerpc"))]
fn probe_serial(firmware: &Firmware, frequency: u32) -> Option<()> {
    #[cfg(target_arch = "powerpc64")]
    let mut serial = serial::Serial::open(firmware)?;
    #[cfg(target_arch = "sparc64")]
    let mut serial = {
        let _ = firmware;
        serial::Serial
    };

    write!(serial, "open-firmware {PLATFORM}: direct console ready\r\n").ok()?;
    let start = clock::counter();
    let timeout = 2 * u64::from(frequency);
    let mut input = [0; 16];
    while clock::counter().wrapping_sub(start) < timeout {
        if serial.read(&mut input) > 0 {
            write!(serial, "open-firmware {PLATFORM}: direct console received {:02x}\r\n", input[0]).ok()?;
            break;
        }
        core::hint::spin_loop();
    }
    Some(())
}

#[cfg(target_arch = "powerpc64")]
fn boot_kernel(firmware: &Firmware, console: &mut Console<'_>, info: u64, archive: &payload::Payload, hz: u32) -> Option<()> {
    let (entry, segments) = kernel::segments()?;
    let terminal = serial::Serial::open(firmware)?.terminal();
    for segment in segments {
        let mut available = false;
        available_memory(firmware, archive, |memory| {
            available |= memory.start <= segment.memory.start && segment.memory.end <= memory.end;
            Some(())
        })?;
        if !available { return None; }
        unsafe { segment.load(); }
    }
    writeln!(console, "open-firmware {PLATFORM}: entering kernel at {entry:#x}").ok()?;
    firmware.call(c"quiesce", &[], &mut [])?;
    unsafe extern "C" { fn enter_power64_kernel(entry: u64, info: u64, terminal: u64, hz: u64) -> !; }
    unsafe { enter_power64_kernel(entry, info, u64::from(terminal), u64::from(hz)); }
}

#[cfg(target_arch = "sparc64")]
fn boot_kernel(firmware: &Firmware, console: &mut Console<'_>, info: u64, archive: &payload::Payload, hz: u32) -> Option<()> {
    let (entry, segments) = kernel::segments()?;
    let mut ram_end = 0;
    memory_ranges(firmware, c"reg", |range| {
        ram_end = ram_end.max(range.end);
        Some(())
    })?;
    if ram_end < 0x0600_0000 { return None; }
    for segment in segments {
        let mut available = false;
        available_memory(firmware, archive, |memory| {
            available |= memory.start <= segment.memory.start && segment.memory.end <= memory.end;
            Some(())
        })?;
        if !available { return None; }
        unsafe { segment.load(); }
    }
    writeln!(console, "open-firmware {PLATFORM}: entering kernel at {entry:#x}").ok()?;
    unsafe extern "C" { fn enter_sparc64_kernel(entry: u64, info: u64, hz: u64, ram_end: u64) -> !; }
    unsafe { enter_sparc64_kernel(entry, info, u64::from(hz), ram_end); }
}

#[no_mangle]
#[cfg(not(target_arch = "powerpc"))]
extern "C" fn ofboot_main(client: Client) -> ! {
    let firmware = Firmware(client);
    let mut boot_info = handoff::Block::new();
    if let Some((chosen, mut console)) = firmware.find(c"/chosen").and_then(|chosen| Some((chosen, firmware.console(chosen)?))) {
        let _ = writeln!(console, "Plan 9 Rust Open Firmware entry ({PLATFORM})");
        let handoff = check_memory_capacity(&firmware, &mut console)
            .and_then(|()| payload::Payload::locate(&firmware, chosen)).and_then(|archive| {
            let info = prepare_handoff(&firmware, &mut console, chosen, &mut boot_info, &archive, None, None)?;
            Some((info, archive))
        });
        if handoff.is_none() {
            let _ = writeln!(console, "open-firmware {PLATFORM}: boot info preparation failed");
        }
        if let Some(address) = probe_mapped_memory(&firmware) {
            let _ = writeln!(console, "open-firmware {PLATFORM}: claimed, tested and released {PAGE_SIZE} bytes at {address:#x}");
        } else {
            let _ = writeln!(
                console,
                "open-firmware {PLATFORM}: mapped memory test failed"
            );
        }
        if let Some(hz) = clock::probe(&firmware) {
            let _ = writeln!(console, "open-firmware {PLATFORM}: hardware clock advanced ({hz} Hz)");
            if probe_serial(&firmware, hz).is_none() {
                let _ = writeln!(console, "open-firmware {PLATFORM}: direct console unavailable");
            }
            #[cfg(target_arch = "sparc64")]
            {
                unsafe extern "C" { fn sparc64_platform_probe(tick_interval: u64) -> i64; }
                let result = unsafe { sparc64_platform_probe(u64::from(hz).div_ceil(1000)) };
                if result == 42 {
                    let _ = writeln!(console, "open-firmware {PLATFORM}: timer interrupt, user syscall and 8 KiB page permissions passed");
                } else {
                    let _ = writeln!(console, "open-firmware {PLATFORM}: platform test failed ({result})");
                }
            }
            if let Some((info, ref archive)) = handoff {
                let _ = boot_kernel(&firmware, &mut console, info, archive, hz);
                let _ = writeln!(console, "open-firmware {PLATFORM}: kernel load failed");
            }
        } else {
            let _ = writeln!(console, "open-firmware {PLATFORM}: hardware clock test failed");
        }
    }
    core::hint::black_box(&boot_info);
    let _ = firmware.call(c"exit", &[], &mut []);
    halt()
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    halt()
}

fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
