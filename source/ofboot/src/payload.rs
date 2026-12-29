use core::ops::Range;

#[cfg(not(target_arch = "powerpc"))]
use crate::Cell;
use crate::{image_memory, memory_ranges, Firmware, PAGE_SIZE};

pub(crate) struct RootFs {
    pub(crate) entries: usize,
    pub(crate) init_entry: u64,
    pub(crate) rc_entry: u64,
    pub(crate) init_module: Range<u64>,
}

pub(crate) struct Payload {
    pub(crate) physical: u64,
    pub(crate) size: usize,
    virtual_address: usize,
}

impl Payload {
    #[cfg(not(target_arch = "powerpc"))]
    pub(crate) fn locate(firmware: &Firmware, chosen: Cell) -> Option<Self> {
        let (physical, size, virtual_address) = platform_payload(firmware, chosen)?;
        Self::from_address(firmware, physical, size, virtual_address)
    }

    pub(crate) fn from_address(
        firmware: &Firmware,
        physical: u64,
        size: u64,
        virtual_address: u64,
    ) -> Option<Self> {
        if size == 0 || size > isize::MAX as u64 || physical == 0 || virtual_address == 0 {
            return None;
        }
        let end = physical.checked_add(size)?;
        end.checked_next_multiple_of(u64::from(PAGE_SIZE))?;
        let virtual_address = usize::try_from(virtual_address).ok()?;
        let size = usize::try_from(size).ok()?;
        virtual_address.checked_add(size)?;
        let image = image_memory();
        let mut in_ram = false;
        memory_ranges(firmware, c"reg", |range| {
            in_ram |= range.start <= physical && end <= range.end;
            Some(())
        })?;
        (in_ram && (end <= image.start || image.end <= physical))
            .then_some(Self { physical, size, virtual_address })
    }

    pub(crate) fn reserved(&self) -> Range<u64> {
        let page_size = u64::from(PAGE_SIZE);
        let start = self.physical & !(page_size - 1);
        let end = (self.physical + self.size as u64).next_multiple_of(page_size);
        start..end
    }

    pub(crate) fn physical_range(&self) -> Range<u64> {
        self.physical..self.physical + self.size as u64
    }

    pub(crate) fn rootfs(&self) -> Option<RootFs> {
        let bytes = unsafe { core::slice::from_raw_parts(self.virtual_address as *const u8, self.size) };
        let mut entries = 0;
        let mut rcmain = false;
        let mut init_entry = None;
        let mut rc_entry = None;
        let mut init_module = None;
        for entry in plan9_bootfs::Entries::new(bytes) {
            let entry = entry.ok()?;
            if entry.is_trailer() {
                return rcmain.then_some(RootFs {
                    entries, init_entry: init_entry?, rc_entry: rc_entry?, init_module: init_module?,
                });
            }
            entries += 1;
            let name = entry.name.strip_prefix(b"./").unwrap_or(entry.name);
            let binary = match name {
                b"boot/init" => {
                    let start = self.physical + (entry.data.as_ptr() as usize - self.virtual_address) as u64;
                    init_module = Some(start..start + entry.data.len() as u64);
                    &mut init_entry
                }
                b"rc/bin/rc" => &mut rc_entry,
                b"rc/lib/rcmain" => {
                    rcmain = !entry.data.is_empty();
                    continue;
                }
                _ => continue,
            };
            if binary.is_some() || entry.mode & 0o170000 != 0o100000 || entry.mode & 0o111 == 0 {
                return None;
            }
            *binary = Some(user_entry(entry.data)?);
        }
        None
    }
}

fn user_entry(bytes: &[u8]) -> Option<u64> {
    const ELF32: bool = cfg!(target_arch = "powerpc");
    const CLASS: u8 = if ELF32 { 1 } else { 2 };
    const HEADER_SIZE: usize = if ELF32 { 52 } else { 64 };
    const PROGRAM_SIZE: usize = if ELF32 { 32 } else { 56 };
    #[cfg(target_arch = "powerpc")]
    const MACHINE: [u8; 2] = 20u16.to_be_bytes();
    #[cfg(target_arch = "sparc64")]
    const MACHINE: [u8; 2] = 43u16.to_be_bytes();
    #[cfg(target_arch = "powerpc64")]
    const MACHINE: [u8; 2] = 21u16.to_be_bytes();

    let header = bytes.get(..HEADER_SIZE)?;
    if header[..7] != [0x7f, b'E', b'L', b'F', CLASS, 2, 1] || header[16..18] != [0, 2]
        || header[18..20] != MACHINE || header[20..24] != [0, 0, 0, 1]
        || header[HEADER_SIZE - 12..HEADER_SIZE - 10] != (HEADER_SIZE as u16).to_be_bytes()
        || header[HEADER_SIZE - 10..HEADER_SIZE - 8] != (PROGRAM_SIZE as u16).to_be_bytes()
    {
        return None;
    }
    #[cfg(target_arch = "powerpc64")]
    if header[48..52] != [0, 0, 0, 2] {
        return None;
    }

    let entry = word(header, 24);
    let offset = usize::try_from(word(header, if ELF32 { 28 } else { 32 })).ok()?;
    let count = u16::from_be_bytes(header[HEADER_SIZE - 8..HEADER_SIZE - 6].try_into().ok()?) as usize;
    let programs = bytes.get(offset..offset.checked_add(count * PROGRAM_SIZE)?)?;
    let mut executable = false;
    let mut previous_end: u64 = 0;
    for program in programs.chunks_exact(PROGRAM_SIZE) {
        let kind = u32::from_be_bytes(program[..4].try_into().ok()?);
        if matches!(kind, 2 | 3) {
            return None;
        }
        if kind != 1 {
            continue;
        }
        let flags = if ELF32 { integer(program, 24) } else { integer(program, 4) };
        let offset = word(program, if ELF32 { 4 } else { 8 });
        let address = word(program, if ELF32 { 8 } else { 16 });
        let file_size = word(program, if ELF32 { 16 } else { 32 });
        let memory_size = word(program, if ELF32 { 20 } else { 40 });
        let end = address.checked_add(memory_size)?;
        let page = u64::from(PAGE_SIZE);
        if !matches!(flags, 4 | 5 | 6) || address < previous_end || address < 0x4000_0000
            || (address % page) != (offset % page) || file_size > memory_size
            || offset.checked_add(file_size)? > bytes.len() as u64
        {
            return None;
        }
        #[cfg(target_arch = "powerpc")]
        {
            let segment = if flags == 5 { 0x4000_0000..0x5000_0000 } else { 0x5000_0000..0x6000_0000 };
            if memory_size == 0 || address < segment.start || end > segment.end {
                return None;
            }
        }
        previous_end = end.checked_next_multiple_of(page)?;
        executable |= flags == 5 && (address..address + file_size).contains(&entry);
    }
    executable.then_some(entry)
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    if cfg!(target_arch = "powerpc") {
        u64::from(integer(bytes, offset))
    } else {
        u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }
}

fn integer(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(target_arch = "powerpc64")]
fn platform_payload(firmware: &Firmware, chosen: Cell) -> Option<(u64, u64, u64)> {
    let start = u64::from(firmware.property_u32(chosen, c"linux,initrd-start")?);
    let end = u64::from(firmware.property_u32(chosen, c"linux,initrd-end")?);
    Some((start, end.checked_sub(start)?, start))
}

#[cfg(target_arch = "sparc64")]
fn platform_payload(_: &Firmware, _: Cell) -> Option<(u64, u64, u64)> {
    const FW_CFG_INITRD_ADDR: u16 = 0x0a;
    const FW_CFG_INITRD_SIZE: u16 = 0x0b;
    const OPENBIOS_INITRD_VIRT: u64 = 0x40c0_0000;
    if &fw_cfg::<4>(0) != b"QEMU" {
        return None;
    }
    let address = u64::from_le_bytes(fw_cfg(FW_CFG_INITRD_ADDR));
    let size = u64::from_le_bytes(fw_cfg(FW_CFG_INITRD_SIZE));
    (address % PAGE_SIZE == 0 && size <= u32::MAX as u64 && address <= u32::MAX as u64)
        .then_some((address, size, OPENBIOS_INITRD_VIRT))
}

#[cfg(target_arch = "sparc64")]
fn fw_cfg<const COUNT: usize>(selector: u16) -> [u8; COUNT] {
    const SELECTOR: u64 = 0x01fe_0200_0510;
    const DATA: u64 = SELECTOR + 1;
    let mut bytes = [0; COUNT];
    unsafe {
        core::arch::asm!("stha {selector}, [{port}] 0x1d", selector = in(reg) u64::from(selector),
            port = in(reg) SELECTOR, options(nostack, preserves_flags));
        for byte in &mut bytes {
            let value: u64;
            core::arch::asm!("lduba [{port}] 0x15, {value}", port = in(reg) DATA,
                value = out(reg) value, options(nostack, preserves_flags));
            *byte = value as u8;
        }
    }
    bytes
}
