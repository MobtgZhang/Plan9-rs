//! Kernel Entry Point
//!
//! Implements the early boot path that runs after GRUB hands control to
//! `arch/x86_64/boot.S::kstart`.
//!
//! Boot flow:
//!   1. Verify the Multiboot2 magic.
//!   2. Parse the Multiboot2 information structure into a `BootInfo`.
//!   3. Set up the serial port (so a fault during early init is visible
//!      on QEMU's `-serial` console).
//!   4. Run the architecture-level early init: GDT → paging → IDT.
//!   5. Initialise the VGA console and the global frame allocator.
//!   6. Initialise the kernel heap.
//!   7. Load the `init` ELF (if a MODULE tag was supplied) and switch to
//!      user mode.
//!   8. If no init was supplied, fall back to the legacy "kernel shell"
//!      message so we can still observe boot progress.

#![allow(dead_code)]

extern crate alloc;
extern crate plan9_common;
extern crate plan9_arch;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::frame_alloc;
use crate::heap;
use crate::init_loader;
use crate::serial;


// ============================================================================
// Multiboot2 Constants
// ============================================================================

/// Multiboot2 magic (passed in RAX by GRUB).
pub const MB2_MAGIC: u64 = 0x36D76289;

/// Snapshot of the magic/info registers at the very entry to `kstart()`.
/// Set before any other function runs so we can observe what GRUB handed
/// us even if subsequent init code clobbers the stack frame.
static mut SAVED_MAGIC: u64 = 0;
static mut SAVED_INFO: u64 = 0;

// Multiboot2 info-structure tag types
pub mod tag_type {
    pub const END: u32               = 0;
    pub const CMDLINE: u32           = 1;
    pub use plan9_bootfs::handoff::{LOADER_NAME as BOOT_LOADER_NAME, MEMINFO as BASIC_MEMINFO, MODULE, MEMMAP};
    pub const BOOTDEV: u32           = 5;
    pub const FRAMEBUFFER: u32       = 8;
    pub const ACPI_OLD: u32          = 14;
    pub const ACPI_NEW: u32          = 15;
}

// ============================================================================
// Boot Information Structures
// ============================================================================

/// A single multiboot module (e.g. the `init` ELF).
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    /// Physical base address of the module.
    pub start: u64,
    /// End (exclusive) physical address of the module.
    pub end:   u64,
    /// Module name as given in the GRUB command line.
    pub name:  String,
}

/// A temporary structure to hold module data during early boot
#[derive(Copy, Clone, Debug)]
pub struct RawModuleInfo {
    pub start: u64,
    pub end: u64,
    pub name: [u8; 64],
    pub name_len: usize,
}

impl RawModuleInfo {
    fn new(start: u64, end: u64, name: &str) -> Self {
        let mut n = [0u8; 64];
        let bytes = name.as_bytes();
        let len = bytes.len().min(63);
        n[..len].copy_from_slice(&bytes[..len]);
        Self {
            start,
            end,
            name: n,
            name_len: len,
        }
    }

    fn conflicts_with(&self, other: &Self) -> bool {
        if self.end <= other.start || other.end <= self.start {
            return false;
        }
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        {
            // Open Firmware points its init tag at the ELF inside the archive.
            let is_embedded_init = |init: &Self, archive: &Self| {
                &init.name[..init.name_len] == b"boot/init"
                    && &archive.name[..archive.name_len] == b"rootfs.cpio"
                    && archive.start < init.start && init.end < archive.end
            };
            if is_embedded_init(self, other) || is_embedded_init(other, self) {
                return false;
            }
        }
        true
    }
    fn to_module_info(&self) -> ModuleInfo {
        let name_str = core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("").to_string();
        ModuleInfo {
            start: self.start,
            end: self.end,
            name: name_str,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BootInfo {
    /// Kernel command-line string (after the `--`).
    pub cmdline:         BootString,
    /// Bootloader name.
    pub bootloader_name: Option<BootString>,
    /// Lower (below 1 MiB) memory in KiB.
    pub mem_lower: u32,
    /// Upper (above 1 MiB) memory in KiB.
    pub mem_upper: u32,
    /// BIOS boot device.
    pub boot_device: Option<u32>,
    /// Memory map (heapless, bounded).
    pub memory_map: BootMemoryMap,
    /// Framebuffer config.
    pub framebuffer: Option<FramebufferConfig>,
    pub wallclock_ns: Option<i64>,
    #[cfg(target_arch = "powerpc64")]
    pseries_pci: Option<plan9_bootfs::handoff::PseriesPci>,
    #[cfg(target_arch = "powerpc64")]
    pseries_reboot: Option<u32>,
    #[cfg(target_arch = "sparc64")]
    sabre_routes: [Option<plan9_bootfs::handoff::SabreRoute>; plan9_bootfs::handoff::MAX_SABRE_ROUTES],
    /// Modules loaded by GRUB (`module2 /path`).
    pub modules: BootModules,
}

/// Heapless, bounded memory map used by `BootInfo`.
#[derive(Debug, Clone, Copy)]
pub struct BootMemoryMap {
    pub entries: [Option<MemoryRegion>; plan9_bootfs::handoff::MAX_REGIONS],
    pub count: u16,
    pub truncated: bool,
}

impl BootMemoryMap {
    pub const fn new() -> Self { Self { entries: [None; plan9_bootfs::handoff::MAX_REGIONS], count: 0, truncated: false } }
    pub fn push(&mut self, r: MemoryRegion) {
        if (self.count as usize) < self.entries.len() {
            self.entries[self.count as usize] = Some(r);
            self.count += 1;
        } else {
            self.truncated = true;
        }
    }
    pub fn len(&self) -> usize { self.count as usize }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn iter(&self) -> impl Iterator<Item = &MemoryRegion> {
        self.entries[..self.count as usize].iter().filter_map(|e| e.as_ref())
    }
}

/// Heapless, bounded module list (max 16 entries) used by `BootInfo`.
#[derive(Debug, Clone, Copy)]
pub struct BootModules {
    pub entries: [Option<RawModuleInfo>; 16],
    pub count: u16,
}

impl BootModules {
    pub const fn new() -> Self { Self { entries: [None; 16], count: 0 } }
    pub fn push(&mut self, m: RawModuleInfo) {
        if (self.count as usize) < self.entries.len() {
            self.entries[self.count as usize] = Some(m);
            self.count += 1;
        }
    }
    pub fn len(&self) -> usize { self.count as usize }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn first(&self) -> Option<&RawModuleInfo> {
        if self.count > 0 { self.entries[0].as_ref() } else { None }
    }
}

/// Heapless, bounded string used by `BootInfo` while the global allocator
/// is not yet initialised. Stored inline (256 bytes max), no allocation.
#[derive(Debug, Clone, Copy)]
pub struct BootString {
    pub len: u16,
    pub buf: [u8; 256],
}

impl BootString {
    pub const fn new() -> Self { Self { len: 0, buf: [0; 256] } }
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }
    pub fn is_empty(&self) -> bool { self.len == 0 }
}

impl BootInfo {
    fn new() -> Self {
        // Note: memory_map and modules will be populated after we parse the multiboot info
        let result = Self {
            cmdline:         BootString::new(),
            bootloader_name: None,
            mem_lower: 0,
            mem_upper: 0,
            boot_device: None,
            memory_map: BootMemoryMap::new(),
            framebuffer: None,
            wallclock_ns: None,
            #[cfg(target_arch = "powerpc64")]
            pseries_pci: None,
            #[cfg(target_arch = "powerpc64")]
            pseries_reboot: None,
            #[cfg(target_arch = "sparc64")]
            sabre_routes: [None; plan9_bootfs::handoff::MAX_SABRE_ROUTES],
            modules: BootModules::new(),
        };
        result
    }
    pub fn total_memory_kb(&self) -> u64 {
        self.mem_upper as u64
    }
}

/// A simple struct to hold parsed memory regions during boot info parsing.
/// This avoids the issue with Vec during early boot.
#[derive(Debug)]
struct RawMemoryRegions {
    regions: [Option<MemoryRegion>; 32],
    count: usize,
}

impl RawMemoryRegions {
    fn new() -> Self {
        Self {
            regions: [None; 32],
            count: 0,
        }
    }
    fn push(&mut self, r: MemoryRegion) {
        if self.count < 32 {
            self.regions[self.count] = Some(r);
            self.count += 1;
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryRegion {
    pub base:        u64,
    pub length:      u64,
    pub region_type: u32,
}
impl MemoryRegion {
    pub fn is_available(&self) -> bool { self.region_type == plan9_bootfs::handoff::USABLE_MEMORY }
}

#[derive(Debug, Clone)]
pub struct FramebufferConfig {
    pub address: u64,
    pub pitch:   u32,
    pub width:   u32,
    pub height:  u32,
    pub format: crate::gpu::PixelFormat,
}

impl FramebufferConfig {
    fn from_payload(bytes: &[u8]) -> Option<Self> {
        use crate::gpu::PixelFormat;
        if bytes.get(20..22)? != [32, 1] {
            return None;
        }
        let format = match bytes.get(24..30)? {
            [16, 8, 8, 8, 0, 8] => PixelFormat::BGRA8888,
            [0, 8, 8, 8, 16, 8] => PixelFormat::RGBA8888,
            _ => return None,
        };
        let address = read_u64(bytes, 0)?;
        let pitch = read_u32(bytes, 8)?;
        let width = read_u32(bytes, 12)?;
        let height = read_u32(bytes, 16)?;
        if address == 0 || width == 0 || height == 0 || width.checked_mul(4)? > pitch {
            return None;
        }
        address.checked_add(u64::from(pitch) * u64::from(height))?;
        Some(Self { address, pitch, width, height, format })
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?))
}

fn boot_name(bytes: &[u8]) -> Option<&str> {
    core::ffi::CStr::from_bytes_until_nul(bytes).ok()?.to_str().ok()
}

fn boot_string(bytes: &[u8]) -> Option<BootString> {
    let name = boot_name(bytes)?.as_bytes();
    let mut output = BootString::new();
    output.buf.get_mut(..name.len())?.copy_from_slice(name);
    output.len = name.len() as u16;
    Some(output)
}

fn parse_boot_info(bytes: &mut [u8]) -> Option<BootInfo> {
    use plan9_bootfs::handoff::{self, Tags};

    let mut boot = BootInfo::new();
    let mut has_memory_map = false;
    for tag in Tags::new(bytes).ok()? {
        let (kind, payload) = tag.ok()?;
        match kind {
            handoff::RNG_SEED => {
                if crate::krandom::init(payload.try_into().ok()?) {
                    serial::put_bytes(b"[kernel] firmware RNG initialized\n");
                }
            }
            #[cfg(target_arch = "sparc64")]
            handoff::SABRE_INTX => {
                use handoff::{SabreRoute, MAX_SABRE_ROUTES};
                if payload.len() % SabreRoute::SIZE != 0 || payload.len() > MAX_SABRE_ROUTES * SabreRoute::SIZE {
                    return None;
                }
                boot.sabre_routes.fill(None);
                for (route, bytes) in boot.sabre_routes.iter_mut().zip(payload.chunks_exact(SabreRoute::SIZE)) {
                    *route = Some(SabreRoute::decode(bytes)?);
                }
            }
            handoff::RTC_UNIX_NS => {
                let ns = i64::from_ne_bytes(payload.try_into().ok()?);
                boot.wallclock_ns = (ns > 0).then_some(ns);
            }
            #[cfg(target_arch = "powerpc64")]
            handoff::PSERIES_PCI => {
                if payload.len() != handoff::PseriesPci::SIZE {
                    return None;
                }
                boot.pseries_pci = Some(handoff::PseriesPci::decode(payload)?);
            }
            #[cfg(target_arch = "powerpc64")]
            handoff::PSERIES_REBOOT => {
                let token = u32::from_ne_bytes(payload.try_into().ok()?);
                if token == 0 || boot.pseries_reboot.replace(token).is_some() {
                    return None;
                }
            }
            tag_type::BASIC_MEMINFO => {
                boot.mem_lower = read_u32(payload, 0)?;
                boot.mem_upper = read_u32(payload, 4)?;
            }
            tag_type::CMDLINE => boot.cmdline = boot_string(payload)?,
            tag_type::BOOT_LOADER_NAME => boot.bootloader_name = Some(boot_string(payload)?),
            tag_type::BOOTDEV => boot.boot_device = Some(read_u32(payload, 0)?),
            tag_type::MEMMAP => {
                const STRIDE: usize = size_of::<handoff::MemoryEntry>();
                if has_memory_map || payload.len() % STRIDE != 0 || payload.len() / STRIDE > handoff::MAX_REGIONS {
                    return None;
                }
                has_memory_map = true;
                for entry in payload.chunks_exact(STRIDE) {
                    let base = read_u64(entry, 8)?;
                    let length = read_u64(entry, 16)?;
                    base.checked_add(length)?;
                    if read_u32(entry, 0)? != 24 || read_u32(entry, 4)? != 0 || read_u32(entry, 28)? != 0 {
                        return None;
                    }
                    boot.memory_map.push(MemoryRegion { base, length, region_type: read_u32(entry, 24)? });
                }
            }
            tag_type::MODULE => {
                let start = u64::from(read_u32(payload, 0)?);
                let end = u64::from(read_u32(payload, 4)?);
                let name = boot_name(payload.get(8..)?)?;
                if start == 0 || start >= end || end - start > isize::MAX as u64 ||
                    name.is_empty() || name.len() >= 64 || boot.modules.len() == boot.modules.entries.len()
                {
                    return None;
                }
                let module = RawModuleInfo::new(start, end, name);
                if boot.modules.entries.iter().flatten().any(|other| module.conflicts_with(other)) {
                    return None;
                }
                boot.modules.push(module);
            }
            tag_type::FRAMEBUFFER => {
                if payload.len() < 24 {
                    return None;
                }
                boot.framebuffer = FramebufferConfig::from_payload(payload);
            }
            tag_type::ACPI_OLD | tag_type::ACPI_NEW => {
                if payload.len() < 20 {
                    return None;
                }
                #[cfg(target_arch = "x86_64")]
                crate::smp::store_rsdp_copy(payload);
            }
            _ => {}
        }
    }

    if !boot.memory_map.iter().any(|entry| entry.is_available() && entry.length > 0) {
        return None;
    }
    // Kernel test media intentionally carry the kernel alone.
    #[cfg(not(test))]
    if init_loader::find_init_module(&boot).is_none() {
        return None;
    }
    Some(boot)
}

/// The loader must supply a writable, mapped handoff block. Validate its
/// declared size before reading any tag; all subsequent reads are bounded.
unsafe fn load_boot_info(address: u64) -> Option<BootInfo> {
    let start = usize::try_from(address).ok()?;
    if start == 0 || start % 8 != 0 {
        return None;
    }
    start.checked_add(8)?;
    let ptr = start as *mut u8;
    let header = core::ptr::read(ptr.cast::<[u8; 8]>());
    let length = plan9_bootfs::handoff::handoff_size(&header)?;
    start.checked_add(length)?;
    parse_boot_info(core::slice::from_raw_parts_mut(ptr, length))
}

// ============================================================================
// Kernel Entry Point
// ============================================================================

extern "C" {
    static _kernel_start: u8;
    static _kernel_end:   u8;
    #[cfg(target_arch = "x86_64")]
    static _scratch_start: u8;
}

/// Kernel entry point called by `arch/x86_64/boot.S::_start` after GRUB has
/// transferred control. This is the very first Rust code that runs.
///
/// # Safety
/// Called once from the Multiboot2 entry stub with valid magic and
/// information pointer. Never returns.
#[no_mangle]
pub extern "C" fn kstart(magic: u64, info: u64) -> ! {
    #[cfg(target_arch = "mips64")]
    let info = crate::plan9_arch::mips64::mmu::firmware_pointer(info);
    serial::put_bytes(b"[kernel] kstart entered\n");
    serial::put_bytes(b"[kernel] magic=");
    serial::put_hex_u64(magic);
    serial::put_bytes(b" info=");
    serial::put_hex_u64(info);
    serial::put_bytes(b"\n");

    /* Read what boot.S stored in the .scratch section (the raw
     * RAX and RBX values that GRUB handed us, untouched by the BSS
     * zeroing operation). We use the _scratch_start symbol so this
     * works regardless of where GRUB loads the kernel. */
    #[cfg(target_arch = "x86_64")]
    {
        let scratch: *const u64 = unsafe { &_scratch_start as *const u8 as *const u64 };
        let m: u64 = unsafe { core::ptr::read_volatile(scratch) };
        let i: u64 = unsafe { core::ptr::read_volatile(scratch.add(1)) };
        serial::put_bytes(b"[kernel] scratch_magic=");
        serial::put_hex_u64(m);
        serial::put_bytes(b" scratch_info=");
        serial::put_hex_u64(i);
        serial::put_bytes(b"\n");
    }

    serial::init();
    serial::put_bytes(b"[kernel] after_init\n");

    // LoongArch64 direct boot (QEMU `-bios none -kernel`, no firmware
    // loader): synthesize a real Multiboot2 info blob from the modules
    // planted in RAM with `-device loader`, then fall through to the
    // common bootinfo path below as if a bootloader had handed it to us.
    #[cfg(target_arch = "loongarch64")]
    let (magic, info) = if magic != MB2_MAGIC && magic != 0x36D7620A {
        serial::put_bytes(b"[kernel] loongarch64: synthesizing Multiboot2 blob\n");
        unsafe { crate::directboot::synthesize() }
    } else {
        (magic, info)
    };

    if magic != MB2_MAGIC && magic != 0x36D7620A {
        serial::put_bytes(b"[kernel] unrecognized boot handoff magic\n");
        hlt_loop();
    }

    // 1. Architecture-level early init: GDT, paging, IDT. GRUB handed
    //    us a working 64-bit long-mode environment, but with a NULL
    //    IDT, so we still need our own IDT (for page fault / double
    //    fault reporters) before we touch any new virtual addresses
    //    installed via `vm::map_phys_range`.
    serial::put_bytes(b"[kernel] calling plan9_arch::early_init...\n");
    plan9_arch::early_init();
    #[cfg(target_arch = "x86")]
    unsafe { crate::ia32::init() };
    serial::put_bytes(b"[kernel] arch early_init done\n");

    // Non-x86_64: GRUB left x86_64 with paging already on, but the UEFI
    // loader drops us on aarch64 with the MMU disabled (VA = PA).  Bring
    // the MMU up now — identity mappings keep every kernel address valid,
    // and the user image will need real translation once we ERET to EL0.
    #[cfg(not(target_arch = "x86_64"))]
    {
        serial::put_bytes(b"[kernel] non-x86_64: paging_init (enable MMU)\n");
        plan9_arch::paging_init();
        serial::put_bytes(b"[kernel] non-x86_64: MMU enabled\n");
    }

    let Some(boot_info) = (unsafe { load_boot_info(info) }) else {
        serial::put_bytes(b"[kernel] invalid boot handoff; expected memory map and init module\n");
        hlt_loop();
    };
    #[cfg(target_arch = "x86_64")]
    unsafe { crate::vm::init_kernel_page_table() };
    let cpu_service = boot_info.cmdline.as_str().split_ascii_whitespace()
        .any(|word| word == "service=cpu");
    REBOOT_ON_PANIC.store(cpu_service, Ordering::Relaxed);
    #[cfg(target_arch = "powerpc64")]
    PSERIES_REBOOT_TOKEN.store(boot_info.pseries_reboot.unwrap_or(0), Ordering::Relaxed);
    let fb_cfg: Option<crate::entry::FramebufferConfig> = boot_info.framebuffer.clone();

    // GOP framebuffer is at physical 0x80000000. `early_paging_init`
    // installs PML4[511] -> pdpt_gop (canonical upper half) and
    // pdpt_gop[256] -> 1 GiB huge page, which gives a 1:1 window
    // 0xFFFF_8080_0000_0000..0xFFFF_80FF_FFFF_FFFF into physical
    // 0x8000_0000..0xBFFF_FFFF — note however that PML4[511] is
    // actually indexed by VAs of the form 0xFFFF_FF80_0000_0000..,
    // so we construct the window by adding the physical offset to
    // the base 0xFFFF_FF80_8000_0000.
    const GOP_PHYS_BASE: u64 = 0x8000_0000u64;
    // PML4[511] PDPT[256] -> 1 GiB huge page covers
    // 0xFFFF_FFC0_0000_0000..0xFFFF_FFFE_FFFF_FFFF mapped to physical
    // 0x8000_0000..0xBFFF_FFFF (1 GiB). We use GOP_VA_BASE =
    // 0xFFFF_FFC0_0000_0000 so that `fb_virt = GOP_VA_BASE + phys_offset`
    // routes a framebuffer at physical 0x8000_0000 + offset to
    // GOP_VA_BASE + offset.
    const GOP_VA_BASE:   u64 = 0xFFFF_FFC0_0000_0000u64;
    serial::put_bytes(b"[kernel] GOP VA base=");
    serial::put_hex_u64(GOP_VA_BASE);
    serial::put_bytes(b" (phys=");
    serial::put_hex_u64(GOP_PHYS_BASE);
    serial::put_bytes(b")\n");

    // 6. GOP framebuffer is optional.  The boot path uses the serial and
    //    VGA consoles; the framebuffer itself is not written during boot.
    if fb_cfg.is_some() {
        serial::put_bytes(b"[kernel] GOP framebuffer configured\n");
    } else {
        serial::put_bytes(b"[kernel] no GOP config\n");
    }

    // === Boot path after arch init ==============================================
//
// At this point:
//   * GDT + IDT are loaded
//   * 64-bit long mode + 4-level paging are on
//   * Multiboot2 boot info has been parsed
//   * The GOP framebuffer (if any) is reachable at GOP_VA_BASE + phys_offset
//
// Next steps (in order):
//   1. Initialise the physical frame allocator
//   2. Initialise the kernel heap so Vec/Box/String work
//   3. Bring up ACPI (LAPIC base) and the timer
//   4. Initialise the scheduler (proc0, ready queues)
//   5. Load the init ELF and switch into ring 3
//
// Anything that fails here degrades to a `hlt_loop()` with a serial
// marker so the failure is visible.

    // Step 1 — bootstrap heap. `frame_init_from_bootinfo` uses Vecs, so the
    // global allocator must already have a small region before it runs.
    serial::put_bytes(b"[kstart] bootstrap heap\n");
    let static_heap = core::ptr::addr_of_mut!(crate::heap::STATIC_HEAP) as u64;
    unsafe {
        heap::heap_init(
            plan9_common::types::VirtAddr::new(static_heap),
            plan9_common::types::VirtAddr::new(static_heap + crate::heap::STATIC_HEAP_SIZE as u64),
        );
    }

    // Reserve the main heap and initialise the frame pools from the handoff.
    if unsafe { frame_alloc::frame_init_from_bootinfo(&boot_info) }.is_err() {
        serial::put_bytes(b"[kernel] invalid or insufficient boot memory\n");
        hlt_loop();
    }
    #[cfg(target_arch = "riscv64")]
    plan9_arch::hal::register_frame_allocator(|| frame_alloc::frame_alloc().map(|frame| frame.as_u64()));

    // Step 4 — PCI scan.  Device drivers consume the kernel's PCI iterator,
    // so the real bus must be published before `dev::init_devs()` runs.
    serial::put_bytes(b"[kstart] pci scan\n");
    #[cfg(target_arch = "sparc64")]
    crate::sparc64::sabre::set_firmware_routes(boot_info.sabre_routes);
    #[cfg(target_arch = "powerpc64")]
    if let Some(host) = boot_info.pseries_pci {
        crate::power64::pci::configure(host);
    }
    scan_pci();

    #[cfg(not(target_arch = "sparc64"))]
    init_network();

    // Step 4 — devices, root file system, and namespace mounts.
    // These allocate Boxes/Vectors, so they must run after heap_init().
    serial::put_bytes(b"[kstart] dev::init_devs\n");
    let boot_arch = (cfg!(target_arch = "x86_64")
        && boot_info.cmdline.as_str().split_ascii_whitespace().any(|word| word == "bootarch=x86"))
        .then_some("x86");
    crate::dev::init_devs(boot_arch);
    init_registered_devices();
    crate::krandom::init_pci();

    #[cfg(target_arch = "sparc64")]
    init_network();

    crate::vfs::init_vfs();

    // Install the UART/console read path.  Without this, serial_getchar()
    // returns None and the user shell can never receive terminal input.
    crate::cons::init_serial();

    serial::put_bytes(b"[kstart] rootfs setup\n");
    install_rootfs(&boot_info);
    crate::crashdump::arm(&boot_info);
    mount_standard_devices();

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64"))]
    if fb_cfg.is_some() && !crate::vkey::init() {
        serial::put_bytes(b"[vkey] no virtio-keyboard found\n");
    }

    // Bring up the graphical text console that /dev/console uses for the
    // Ring3 terminal page.  Fall back to the serial/VGA text path when no
    // GPU framebuffer is available (e.g. QEMU -display none).
    serial::put_bytes(b"[kstart] gpu::manager::init_from_bootinfo\n");
    crate::gpu::manager::init_from_bootinfo(fb_cfg.as_ref());
    serial::put_bytes(b"[kstart] console::init_console\n");
    crate::console::init_console();

    // Only PC machines expose the legacy VGA text aperture at 0xB8000.
    #[cfg(target_arch = "x86_64")]
    if !crate::console::is_initialised() {
        serial::put_bytes(b"[kstart] vga_init fallback\n");
        crate::vga::vga_init();
        if let Some(idx) = crate::dev::devs().find_by_char('c') {
            if let Some(dev) = crate::dev::devs_mut().get_mut(idx) {
                if let Some(cons) = dev.as_any().downcast_ref::<crate::dev::ConsDev>() {
                    cons.set_vga_available(true);
                }
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    if !crate::console::is_initialised() {
        serial::put_bytes(b"[kstart] no framebuffer; console stays serial-only\n");
    }

    // Step 4 — ACPI + timer. We do this after the heap because the
    // tables are allocated from it.
    #[cfg(target_arch = "x86_64")]
    if let Some(rsdp) = crate::smp::rsdp_from_copy() {
        if let Err(reason) = crate::acpi::init_acpi(rsdp) {
            serial::put_bytes(b"[kstart] ACPI unavailable: ");
            serial::put_bytes(reason.as_bytes());
            serial::put_bytes(b"\n");
        }
    }
    serial::put_bytes(b"[kstart] timer::init_timer\n");
    crate::timer::init_timer();

    #[cfg(feature = "panic-smoke")]
    panic_smoke();

    // Step 4 — scheduler. `schedinit` builds the run queues and proc0.
    serial::put_bytes(b"[kstart] sched::schedinit\n");
    crate::sched::schedinit();

    #[cfg(test)]
    crate::kernel_test_main();

    #[cfg(target_arch = "x86")]
    {
        plan9_arch::i386::timer::init_timer();
        plan9_arch::i386::interrupts::enable_keyboard();
    }

    // Now that the scheduler and device registry exist, boot-time IRQ
    // handlers (timer, keyboard) are safe. The IDT was installed earlier
    // with every PIC IRQ masked, so deferred interrupts are delivered here.
    #[cfg(target_arch = "x86_64")]
    {
        serial::put_bytes(b"[kstart] enabling interrupts\n");
        plan9_arch::hal::idt::start_interrupts();
        crate::devaudio::init_ac97();
    }

    // aarch64: bring up the GIC and arm the generic-timer tick so the
    // scheduler gets preemption points in user mode.
    #[cfg(target_arch = "aarch64")]
    {
        serial::put_bytes(b"[kstart] gic::init\n");
        crate::trap::init_interrupts_aarch64();
        plan9_arch::aarch64::timer::set_oneshot(1);
        serial::put_bytes(b"[kstart] enabling interrupts\n");
        unsafe { core::arch::asm!("msr daifclr, #2", options(nomem, nostack)) };
    }

    #[cfg(target_arch = "riscv64")]
    {
        plan9_arch::riscv64::timer::set_oneshot(1);
        unsafe { plan9_arch::riscv64::cpu::enable_timer_interrupts() };
    }

    #[cfg(target_arch = "loongarch64")]
    {
        plan9_arch::loongarch64::timer::init_timer();
        plan9_arch::loongarch64::timer::clear_interrupt();
        plan9_arch::loongarch64::timer::set_oneshot(1);
    }
    #[cfg(target_arch = "mips64")]
    {
        plan9_arch::mips64::timer::init_timer();
    }
    #[cfg(target_arch = "powerpc")]
    plan9_arch::power32::timer::init_timer();
    #[cfg(target_arch = "powerpc64")]
    plan9_arch::power64::timer::init_timer();
    #[cfg(target_arch = "sparc64")]
    plan9_arch::sparc64::timer::init_timer();

    if let Some(ns) = boot_info.wallclock_ns {
        crate::rtc::set_boot_clock(ns);
    }

    // Step 5 — load init and switch to user mode.
    #[cfg(target_arch = "x86_64")]
    {
        serial::put_bytes(b"[kstart] smp::init_aps\n");
        crate::smp::init_aps();
    }

    serial::put_bytes(b"[kstart] loading boot init\n");
    let proc = crate::proc::curproc_mut().expect("missing init process");
    let Some(program) = init_loader::prepare_init(&boot_info) else {
        serial::put_bytes(b"[kstart] invalid init module - halting\n");
        hlt_loop();
    };
    let init_image = match program.load(proc) {
        Some(img) => img,
        None => {
            serial::put_bytes(b"[kstart] cannot load init - halting\n");
            hlt_loop();
        }
    };
    setup_init(proc, cpu_service).expect("prepare initial process environment");
    crate::sched::scheduler().remove_boot_queue_entry(proc);

    serial::put_bytes(b"[kstart] switching to user mode (entry=");
    serial::put_hex_u64(init_image.entry);
    serial::put_bytes(b", sp=");
    serial::put_hex_u64(init_image.user_sp);
    serial::put_bytes(b")\n");

    switch_to_user(init_image, program, cpu_service);
}

fn setup_init(proc: &mut crate::proc::Proc, cpu_service: bool) -> crate::syscall::Result<()> {
    proc.set_text(b"init");
    proc.exec_image = match crate::vfs::open(b"/boot/init", 0) {
        Ok(image) => Some(image),
        Err(crate::vfs::VfsError::Enomem) => return Err(crate::syscall::Error::Enomem),
        Err(_) => None,
    };
    if let Some(group) = &proc.egrp {
        group.values.set_boot_value("cputype", crate::devenv::CPU_TYPE)?;
        group.values.set_boot_value("objtype", crate::devenv::CPU_TYPE)?;
        group.values.set_boot_value("service", if cpu_service { b"cpu" } else { b"terminal" })?;
    }
    Ok(())
}

fn prepare_init_recovery(id: crate::proc::ProcId, cpu_service: bool) -> crate::syscall::Result<alloc::boxed::Box<crate::proc::Proc>> {
    let mut proc = crate::proc::Proc::try_boxed(None)?;
    proc.set_id(id);
    proc.fork_groups(None, 0)?;
    crate::proc::with_syscall_proc(&mut proc, |proc| {
        setup_init(proc, cpu_service)?;
        crate::sched::setup_console_stdio(proc)
    })?;
    Ok(proc)
}

#[cfg(test)]
#[test_case]
fn init_recovery_heap_failure_releases_unpublished_process() {
    use crate::{heap, proc, syscall};

    let id = proc::ProcId::from_qid(1 << 8);
    let running = proc::curproc().map(|proc| proc as *const proc::Proc);
    let initial = heap::stats();
    drop(prepare_init_recovery(id, false).unwrap());
    let prepared = heap::stats();
    assert_eq!(prepared.live_bytes, initial.live_bytes);
    assert!(prepared.allocs > initial.allocs);

    for allocation in 1..=prepared.allocs - initial.allocs {
        let result = heap::fail_allocation_on(allocation, || prepare_init_recovery(id, false));
        assert!(matches!(result, Err(syscall::Error::Enomem)), "allocation {allocation}");
        assert_eq!(heap::stats().live_bytes, initial.live_bytes, "allocation {allocation}");
        assert_eq!(proc::curproc().map(|proc| proc as *const proc::Proc), running);
    }

    drop(prepare_init_recovery(id, false).unwrap());
    assert_eq!(heap::stats().live_bytes, initial.live_bytes);
}

struct InitRecovery {
    program: init_loader::InitProgram,
    frame: crate::proc::SavedUserFrame,
    cpu_service: bool,
    pending: Option<(crate::proc::ProcId, u64)>,
    #[cfg(feature = "init-recovery-heap-fault")]
    inject_heap_fault: bool,
}

static INIT_RECOVERY: plan9_common::sync::Spinlock<Option<InitRecovery>> =
    plan9_common::sync::Spinlock::new(None);

const INIT_RETRY_MS: u64 = 500;

pub(crate) fn schedule_init_restart(id: crate::proc::ProcId) {
    if let Some(init) = INIT_RECOVERY.lock().as_mut() {
        let now = plan9_arch::hal::timer::ms_since_boot();
        init.pending = Some((id, now.saturating_add(INIT_RETRY_MS)));
        #[cfg(feature = "init-recovery-heap-fault")]
        { init.inject_heap_fault = true; }
        serial::put_bytes(b"[init] PID 1 terminated; scheduling recovery\n");
    }
}

pub(crate) fn poll_init_restart(now: u64) {
    let mut recovery = INIT_RECOVERY.lock();
    let Some(init) = recovery.as_mut() else { return };
    let Some((old_id, deadline)) = init.pending else { return };
    if now < deadline {
        return;
    }
    init.pending = Some((old_id, now.saturating_add(INIT_RETRY_MS)));
    let Some(id) = old_id.next_init_generation() else {
        init.pending = None;
        serial::put_bytes(b"[init] PID 1 identity generation exhausted\n");
        return;
    };
    let cpu_service = init.cpu_service;
    let prepare = || prepare_init_recovery(id, cpu_service);
    #[cfg(feature = "init-recovery-heap-fault")]
    let prepared = if core::mem::take(&mut init.inject_heap_fault) {
        heap::fail_allocation_on(2, prepare)
    } else {
        prepare()
    };
    #[cfg(not(feature = "init-recovery-heap-fault"))]
    let prepared = prepare();
    let Ok(mut proc) = prepared else {
        serial::put_bytes(b"[init] PID 1 recovery cannot prepare process and console; retrying\n");
        return;
    };
    if init.program.load(&mut proc).is_none() {
        serial::put_bytes(b"[init] PID 1 recovery lacks pages; retrying\n");
        return;
    }
    proc.user_frame = Some(init.frame);
    crate::syscall::set_user_ready(&mut proc);
    proc.wtime = now;
    let table = &mut crate::sched::scheduler().procs;
    // Keep an existing login shell and its namespace. The new init drains
    // inherited children before opening a second reader on the console.
    for child in table.iter_mut().filter(|child| child.parent == Some(old_id)) {
        if child.state == crate::proc::State::Broken {
            child.parent = None;
            continue;
        }
        child.parent = Some(id);
        proc.nchild += 1;
    }
    table.add(proc).expect("reserved PID 1 slot");
    init.pending = None;
    serial::put_bytes(b"[init] PID 1 recovered from boot image\n");
}
/// Load the `rootfs.cpio` module and import it into the RAM root file
/// system. The root channel is then installed in the VFS.
fn install_rootfs(boot: &BootInfo) {
    let idx = match crate::dev::devs().find_by_char('/') {
        Some(i) => i,
        None => {
            serial::put_bytes(b"[kstart] no root device registered\n");
            return;
        }
    };

    let dev = match crate::dev::devs_mut().get_mut(idx) {
        Some(d) => d,
        None => return,
    };

    let rootfs = dev.as_any().downcast_ref::<crate::rootfs::RootFsDev>();
    if let Some(rf) = rootfs {
        let recovered = matches!(crate::rootdisk::recover(rf), crate::rootdisk::Recovery::Checkpoint);
        let mut found = false;
        for i in 0..boot.modules.count as usize {
            if let Some(m) = boot.modules.entries[i].as_ref() {
                let name = core::str::from_utf8(&m.name[..m.name_len]).unwrap_or("");
                if name.ends_with("rootfs.cpio") {
                    let size = (m.end - m.start) as usize;
                    // The boot mapping remains available, and frame initialization
                    // reserves the entire module for the life of the kernel.
                    let bytes: &'static [u8] = unsafe {
                        core::slice::from_raw_parts(crate::vm::boot_memory_virt(m.start).as_ptr(), size)
                    };
                    let _font_loaded = crate::font::load_font_from_cpio(bytes);
                    let count = if recovered { 0 } else { rf.import_cpio(bytes) };
                    serial::put_bytes(b"[kstart] rootfs imported entries=");
                    serial::put_hex_u32(count as u32);
                    serial::put_bytes(b"\n");
                    // Boot-time heap usage report (milestone: memory mgmt).
                    let st = crate::heap::stats();
                    serial::put_bytes(b"[kstart] heap allocs=");
                    serial::put_hex_u32(st.allocs as u32);
                    serial::put_bytes(b" frees=");
                    serial::put_hex_u32(st.frees as u32);
                    serial::put_bytes(b" live=");
                    serial::put_hex_u32(st.live_bytes as u32);
                    serial::put_bytes(b" total=");
                    serial::put_hex_u32(st.total_bytes as u32);
                    serial::put_bytes(b"\n");
                    found = true;
                    break;
                }
            }
        }
        if !found {
            serial::put_bytes(b"[kstart] no rootfs.cpio module; using empty RAM root\n");
        }
    }

    // Install the root channel.
    let dev = match crate::dev::devs_mut().get_mut(idx) {
        Some(d) => d,
        None => return,
    };
    if let Some(mut chan) = dev.attach(None).ok() {
        chan.dev = idx;
        crate::vfs::set_root_chan(chan);
        serial::put_bytes(b"[kstart] root channel installed\n");
    }

    // Seed /etc/passwd, /etc/group and the home directories.  This runs
    // after the archive import so that a shipped /etc is never clobbered.
    crate::upasswd::bootstrap();
    if crate::rootdisk::rescue_active() {
        if let Some(root) = crate::dev::devs().get(idx)
            .and_then(|dev| dev.as_any().downcast_ref::<crate::rootfs::RootFsDev>())
        {
            root.seal();
        }
        serial::put_bytes(b"[rootdisk] read-only rescue root\n");
    }
    serial::put_bytes(b"[kstart] user database ready\n");
}

/// Bind the kernel devices into the Plan 9 `/dev` namespace.
fn mount_standard_devices() {
    let mounts: &[(&[u8], &[u8], &[u8])] = &[
        (b"#ccons", b"/dev/console", b"cons"),
        (b"#ccons", b"/dev/cons", b"cons"),
        (b"#ctime", b"/dev/time", b"cons"),
        (b"#cbintime", b"/dev/bintime", b"cons"),
        (b"#crandom", b"/dev/random", b"cons"),
        (b"#csmpstat", b"/dev/smpstat", b"cons"),
        (b"#n", b"/dev/null", b"null"),
        (b"#z", b"/dev/zero", b"zero"),
        (b"#e", b"/env", b"env"),
        (b"#i", b"/dev/draw", b"draw"),
        (b"#d", b"/fd", b"fd"),
        (b"#m", b"/dev/mouse", b"mouse"),
        (b"#k", b"/dev/kbd", b"kbd"),
        (b"#a", b"/dev/audio", b"audio"),
        (b"#actl", b"/dev/audioctl", b"audio"),
        (b"#avolume", b"/dev/volume", b"audio"),
        (b"#S", b"/dev/sd", b"sd"),
        (b"#f/sd1", b"/mnt", b"fs"),
        (b"#p", b"/proc", b"proc"),
        (b"#s", b"/srv", b"srv"),
        (b"#|", b"/dev/pipe", b"pipe"),
        (b"#U", b"/dev/uart", b"uart"),
        (b"#u", b"/dev/usb", b"usb"),
        (b"#I", b"/net", b"net"),
    ];

    for (source, target, fs_type) in mounts {
        match crate::vfs::mount(Some(source), target, fs_type, crate::vfs::MREPL) {
            Ok(()) => {
                serial::put_bytes(b"[kstart] mounted ");
                serial::put_bytes(target);
                serial::put_bytes(b"\n");
            }
            Err(_) => {
                serial::put_bytes(b"[kstart] mount failed: ");
                serial::put_bytes(target);
                serial::put_bytes(b"\n");
            }
        }
    }
}

/// Enumerate the real PCI bus through `plan9_drivers::pci` and publish the
/// results in the kernel's own `PciDeviceInfo` iterator.
fn scan_pci() {
    let mut items: Vec<crate::dev::PciDeviceInfo> = Vec::new();
    for d in plan9_drivers::pci::PciDeviceIter::new() {
        crate::devpci::record_bars(&d);
        items.push(crate::dev::PciDeviceInfo {
            bus: d.bus,
            dev: d.dev,
            func: d.func,
            vendor_id: d.vendor_id,
            device_id: d.device_id,
            class_code: d.class_code,
            subclass: d.subclass,
            prog_if: d.prog_if,
            revision: d.revision,
        });
    }

    serial::put_bytes(b"[kstart] pci devices=");
    serial::put_hex_u64(items.len() as u64);
    serial::put_bytes(b"\n");
    crate::dev::set_pci_iterator(Some(items));

    for d in crate::dev::pci_iter() {
        serial::put_bytes(b"[pci] bus=");
        serial::put_hex_u32(d.bus as u32);
        serial::put_bytes(b" dev=");
        serial::put_hex_u32(d.dev as u32);
        serial::put_bytes(b" func=");
        serial::put_hex_u32(d.func as u32);
        serial::put_bytes(b" vendor=");
        serial::put_hex_u32(d.vendor_id as u32);
        serial::put_bytes(b" device=");
        serial::put_hex_u32(d.device_id as u32);
        serial::put_bytes(b" class=");
        serial::put_hex_u32(d.class_code as u32);
        serial::put_bytes(b" subclass=");
        serial::put_hex_u32(d.subclass as u32);
        serial::put_bytes(b" prog_if=");
        serial::put_hex_u32(d.prog_if as u32);
        serial::put_bytes(b"\n");
    }
}

/// Run the trait-level `init` hooks for every registered device.  This lets
/// USB (and later storage) drivers consume the PCI list published above.
fn init_network() {
    serial::put_bytes(b"[kstart] netdrv::init\n");
    crate::netstack::init();
}

fn init_registered_devices() {
    let n = crate::dev::devs().device_count();
    for i in 0..n {
        if let Some(dev) = crate::dev::devs_mut().get_mut(i) {
            dev.init();
        }
    }
}

fn switch_to_user(image: crate::init_loader::InitImage, program: init_loader::InitProgram, cpu_service: bool) -> ! {
    #[cfg(not(target_arch = "riscv64"))]
    #[cfg(not(target_arch = "sparc64"))]
    use plan9_arch::hal::switch_to_user;

    let proc = crate::proc::curproc_mut().expect("missing init process");
    let mut frame = crate::proc::SavedUserFrame::default();
    frame.set_entry(image.entry);
    frame.set_stack(image.user_sp);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        frame.cs = switch_to_user::USER_CS as u64;
        frame.ss = switch_to_user::USER_DS as u64;
        frame.rflags = switch_to_user::USER_RFLAGS_INIT;
    }
    #[cfg(target_arch = "aarch64")]
    { frame.pstate = switch_to_user::USER_PSTATE_INIT; }
    #[cfg(target_arch = "loongarch64")]
    { frame.prmd = switch_to_user::USER_PRMD_INIT; }
    #[cfg(target_arch = "mips64")]
    { frame.status = switch_to_user::user_status(); }
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    { frame.status = switch_to_user::USER_MSR; }
    unsafe {
        crate::userfp::init_boot();
        #[cfg(target_arch = "riscv64")]
        { frame.sstatus = crate::userfp::user_sstatus(); }
        proc.user_frame = Some(frame);
        *INIT_RECOVERY.lock() = Some(InitRecovery {
            program, frame, cpu_service, pending: None,
            #[cfg(feature = "init-recovery-heap-fault")]
            inject_heap_fault: false,
        });
        #[cfg(target_arch = "mips64")]
        {
            crate::smp::mips::enter_kernel();
            crate::smp::mips::start_aps();
            crate::syscall::resume_user(proc)
        }
        #[cfg(target_arch = "x86_64")]
        {
            crate::smp::start_scheduling();
            crate::syscall::resume_user(proc)
        }
        #[cfg(target_arch = "aarch64")]
        {
            crate::smp::aarch64::start_scheduling();
            crate::syscall::resume_user(proc)
        }
        #[cfg(not(any(target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64")))]
        crate::userfp::resume(proc)
    }
}

fn round_up(v: u64, align: u64) -> u64 { (v + align - 1) & !(align - 1) }

pub(crate) fn hlt_loop() -> ! {
    loop {
        plan9_arch::hal::hlt();
    }
}

// ============================================================================
// Panic Handler
// ============================================================================

static PANICKING: AtomicBool = AtomicBool::new(false);
static REBOOT_ON_PANIC: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "powerpc64")]
static PSERIES_REBOOT_TOKEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "panic-smoke")]
#[inline(never)]
fn panic_smoke() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    unsafe {
        core::arch::asm!("ud2", options(noreturn));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(".inst 0", options(noreturn));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!(".4byte 0", options(noreturn));
    }
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        core::arch::asm!(".word 0", options(noreturn));
    }
    #[cfg(target_arch = "mips64")]
    unsafe {
        core::arch::asm!(".word 0x00000037", options(noreturn));
    }
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    unsafe {
        core::arch::asm!(".long 0", options(noreturn));
    }
    #[cfg(target_arch = "sparc64")]
    unsafe {
        core::arch::asm!("unimp 0", options(noreturn));
    }
}

struct PanicConsole {
    diagnostic: [u8; crate::crashdump::DIAGNOSTIC_LIMIT],
    len: usize,
}

impl core::fmt::Write for PanicConsole {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let mut count = text.len().min(self.diagnostic.len() - self.len);
        while !text.is_char_boundary(count) {
            count -= 1;
        }
        self.diagnostic[self.len..self.len + count].copy_from_slice(&text.as_bytes()[..count]);
        self.len += count;
        for byte in text.bytes() {
            #[cfg(target_arch = "x86_64")]
            serial::putc(byte);
            #[cfg(not(target_arch = "x86_64"))]
            plan9_arch::hal::console::try_putc(byte);
        }
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    use core::fmt::Write;

    plan9_arch::hal::cli();
    if PANICKING.swap(true, Ordering::AcqRel) {
        hlt_loop();
    }
    let mut console = PanicConsole { diagnostic: [0; crate::crashdump::DIAGNOSTIC_LIMIT], len: 0 };
    let _ = writeln!(console, "PANIC: {info}");
    panic_backtrace(&mut console);
    match crate::crashdump::capture(&console.diagnostic[..console.len]) {
        Ok(true) => { let _ = writeln!(console, "Saved kernel memory dump."); }
        Err(_) => { let _ = writeln!(console, "Kernel memory dump failed."); }
        Ok(false) => {}
    }
    if REBOOT_ON_PANIC.load(Ordering::Relaxed) {
        let _ = writeln!(console, "CPU server: attempting reboot");
        let start = plan9_arch::hal::timer::ms_since_boot();
        for _ in 0..100_000_000 {
            if plan9_arch::hal::timer::ms_since_boot().saturating_sub(start) >= 1000 {
                break;
            }
            core::hint::spin_loop();
        }
        reboot_after_panic();
    }
    let _ = writeln!(console, "System halted.");
    hlt_loop();
}

#[inline(never)]
#[cfg(target_arch = "mips64")]
fn panic_backtrace(console: &mut PanicConsole) {
    use core::fmt::Write;
    use plan9_arch::mips64::cpu::read_cp0;

    unsafe extern "C" {
        static _bootstack_bottom: u8;
        static _bootstack_top: u8;
        static _mips_trap_stacks: u8;
        static _text_start: u8;
        static _text_end: u8;
    }
    let epc = read_cp0::<14, 0>();
    let _ = writeln!(console, "CP0 EPC={:#x} Cause={:#x} BadVAddr={:#x}",
        epc, read_cp0::<13, 0>(), read_cp0::<8, 0>());

    let stack: usize;
    unsafe {
        core::arch::asm!("move {stack}, $sp", stack = out(reg) stack, options(nomem, nostack));
    }
    let boot_stack = (&raw const _bootstack_bottom as usize)..(&raw const _bootstack_top as usize);
    let stack_size = crate::smp::mips::STACK_SIZE;
    let trap_base = &raw const _mips_trap_stacks as usize;
    let trap_start = trap_base + plan9_arch::mips64::cpu::cpu_id() * stack_size;
    let trap_stack = trap_start..trap_start + stack_size;
    let text = (&raw const _text_start as usize)..(&raw const _text_end as usize);

    let _ = writeln!(console, "Kernel backtrace (return PCs, sp={stack:#x}):");
    let bounds = [boot_stack, trap_stack];
    let Some(bounds) = bounds.iter().find(|range| range.contains(&stack)) else { return };
    if stack & 7 != 0 {
        return;
    }
    let mut depth = 0;
    for address in (stack..bounds.end).step_by(8) {
        let return_pc = unsafe { (address as *const usize).read_volatile() };
        if return_pc & 3 != 0 || !text.contains(&return_pc) || return_pc < text.start + 8 {
            continue;
        }
        let call = unsafe { ((return_pc - 8) as *const u32).read_volatile() };
        let jal = call >> 26 == 3;
        let jalr_ra = call & 0xfc1f_ffff == 0x0000_f809;
        let bal = call & 0xffff_0000 == 0x0411_0000;
        if jal || jalr_ra || bal {
            let _ = writeln!(console, "  #{depth} {return_pc:#018x}");
            depth += 1;
            if depth == 32 {
                break;
            }
        }
    }
}

#[cfg(not(target_arch = "mips64"))]
fn panic_backtrace(console: &mut PanicConsole) {
    use core::fmt::Write;

    extern "C" {
        static _bootstack_bottom: u8;
        static _bootstack_top: u8;
        static _text_start: u8;
        static _text_end: u8;
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        static _user_trap_area: u8;
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        static _user_trap_end: u8;
        #[cfg(target_arch = "powerpc")]
        static _power32_trap_bottom: u8;
        #[cfg(target_arch = "powerpc")]
        static _power32_trap_top: u8;
        #[cfg(target_arch = "powerpc64")]
        static _power64_trap_bottom: u8;
        #[cfg(target_arch = "powerpc64")]
        static _power64_trap_top: u8;
        #[cfg(target_arch = "sparc64")]
        static _sparc_trap_bottom: u8;
        #[cfg(target_arch = "sparc64")]
        static _sparc_trap_top: u8;
    }
    let boot_stack = (&raw const _bootstack_bottom as usize)..(&raw const _bootstack_top as usize);
    #[cfg(target_arch = "x86_64")]
    let trap_stack = plan9_arch::hal::gdt::interrupt_stack_range();
    #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
    let trap_stack = (&raw const _user_trap_area as usize)..(&raw const _user_trap_end as usize);
    #[cfg(target_arch = "powerpc")]
    let trap_stack = (&raw const _power32_trap_bottom as usize)..(&raw const _power32_trap_top as usize);
    #[cfg(target_arch = "powerpc64")]
    let trap_stack = (&raw const _power64_trap_bottom as usize)..(&raw const _power64_trap_top as usize);
    #[cfg(target_arch = "sparc64")]
    let trap_stack = (&raw const _sparc_trap_bottom as usize)..(&raw const _sparc_trap_top as usize);
    let text = (&raw const _text_start as usize)..(&raw const _text_end as usize);
    let (mut frame, stack): (usize, usize);
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {frame}, rbp", "mov {stack}, rsp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {frame}, ebp", "mov {stack}, esp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {frame}, x29", "mov {stack}, sp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("mv {frame}, s0", "mv {stack}, sp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("move {frame}, $fp", "move {stack}, $sp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack));
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        core::arch::asm!("mr {frame}, 1", "mr {stack}, 1", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack));
        #[cfg(target_arch = "sparc64")]
        core::arch::asm!("flushw", "add %fp, 2047, {frame}", "add %sp, 2047, {stack}", frame = out(reg) frame, stack = out(reg) stack, options(nostack));
    }
    let _ = writeln!(console, "Kernel backtrace (return PCs, sp={stack:#x}):");
    #[cfg(not(any(target_arch = "x86", target_arch = "aarch64")))]
    let bounds = [boot_stack, trap_stack];
    #[cfg(target_arch = "x86")]
    let bounds = [boot_stack];
    #[cfg(target_arch = "aarch64")]
    let bounds = [crate::smp::aarch64::stack_range().unwrap_or(boot_stack)];
    let Some(bounds) = bounds.iter().find(|range| range.contains(&stack)) else { return };
    for depth in 0..32 {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        let record = frame;
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        let record = frame.saturating_sub(16);
        let link_offset = if cfg!(target_arch = "sparc64") { 15 } else if cfg!(target_arch = "powerpc64") { 2 } else { 1 };
        if record % size_of::<usize>() != 0 || record < stack || record > bounds.end - (link_offset + 1) * size_of::<usize>() {
            break;
        }
        let (parent, return_pc) = unsafe {
            let ptr = record as *const usize;
            #[cfg(target_arch = "sparc64")]
            let ptr = ptr.add(14);
            #[cfg(target_arch = "sparc64")]
            let (parent, link_offset) = (ptr.read_volatile().wrapping_add(2047), 1);
            #[cfg(not(target_arch = "sparc64"))]
            let parent = ptr.read_volatile();
            (parent, ptr.add(link_offset).read_volatile())
        };
        if !text.contains(&return_pc) {
            break;
        }
        let _ = writeln!(console, "  #{depth} {return_pc:#018x}");
        if parent <= frame {
            break;
        }
        frame = parent;
    }
}

fn reboot_after_panic() {
    #[cfg(target_arch = "powerpc")]
    crate::power32::reboot();
    #[cfg(target_arch = "powerpc64")]
    {
        let token = PSERIES_REBOOT_TOKEN.load(Ordering::Relaxed);
        if token != 0 {
            let mut packet = [token, 0, 1, u32::MAX];
            // The kernel stack is in identity-mapped real memory.
            unsafe { plan9_arch::power64::qemu_rtas(packet.as_mut_ptr()); }
        }
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    plan9_arch::hal::outb(0xcf9, 0x06);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("hvc #0", inout("x0") 0x8400_0009u64 => _, clobber_abi("C"), options(nostack));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("ecall", in("a7") 0x5352_5354usize, in("a6") 0usize,
            inout("a0") 1usize => _, inout("a1") 1usize => _, options(nostack));
    }
    #[cfg(target_arch = "loongarch64")]
    unsafe {
        let register = plan9_arch::loongarch64::mmu::mmio_phys_to_virt(0x100e_001e);
        (register as *mut u8).write_volatile(0x42);
    }
    #[cfg(target_arch = "mips64")]
    unsafe {
        let register = plan9_arch::mips64::mmu::mmio_phys_to_virt(0x1008_0010);
        (register as *mut u8).write_volatile(0);
    }
    #[cfg(target_arch = "sparc64")]
    {
        // QEMU sun4u exposes an i8042 command port on the Sabre EBus.
        const COMMAND_PORT: u16 = 0x64;
        const INPUT_BUFFER_FULL: u8 = 1 << 1;
        const PULSE_RESET: u8 = 0xfe;
        for _ in 0..1024 {
            if plan9_arch::sparc64::io::inb(COMMAND_PORT) & INPUT_BUFFER_FULL == 0 {
                plan9_arch::sparc64::io::outb(COMMAND_PORT, PULSE_RESET);
                break;
            }
            core::hint::spin_loop();
        }
    }
}
