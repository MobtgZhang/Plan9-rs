#[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
use core::ptr;

pub(crate) struct Region {
    pub(crate) base: u64,
    length: u32,
}

pub(crate) struct Regions {
    pub(crate) common: Region,
    notify: Region,
    stride: u32,
    pub(crate) device: Option<Region>,
    pub(crate) isr: Option<u64>,
}

pub(crate) fn regions(
    config: impl Fn(u8) -> u32,
    map: impl Fn(u64, u32) -> Option<u64>,
) -> Option<Regions> {
    if config(4) & (1 << 20) == 0 {
        return None;
    }
    let mut offset = config(0x34) as u8 & !3;
    let (mut common, mut notify, mut device, mut isr) = (None, None, None, None);
    for _ in 0..48 {
        if !(0x40..=0xfc).contains(&offset) {
            break;
        }
        let [id, next, length, kind] = config(offset).to_le_bytes();
        if id == 9 && length >= 16 && u16::from(offset) + u16::from(length) <= 256 {
            let bar_index = config(offset + 4) as u8;
            if bar_index < 6 {
                let bar_offset = 0x10 + 4 * bar_index;
                let low = config(bar_offset);
                let high = match low & 7 {
                    0 => Some(0),
                    4 if bar_index < 5 => Some(u64::from(config(bar_offset + 4)) << 32),
                    _ => None,
                };
                if let Some(high) = high {
                    let bar = high | u64::from(low & !15);
                    let length_bytes = config(offset + 12);
                    let base = bar.checked_add(u64::from(config(offset + 8)))?;
                    base.checked_add(u64::from(length_bytes))?;
                    if bar != 0 && low != u32::MAX && kind == 3 && length_bytes != 0 {
                        isr = map(base, length_bytes);
                    }
                    let valid = match kind {
                        1 => length_bytes >= 56 && base % 8 == 0,
                        2 => length >= 20 && length_bytes >= 2,
                        4 => length_bytes >= 6,
                        _ => false,
                    };
                    if bar != 0 && low != u32::MAX && valid {
                        let region = Region {
                            base: map(base, length_bytes)?,
                            length: length_bytes,
                        };
                        match kind {
                            1 => common = Some(region),
                            2 => notify = Some((region, config(offset + 16))),
                            4 => device = Some(region),
                            _ => {}
                        }
                    }
                }
            }
        }
        if next == 0 {
            break;
        }
        offset = next & !3;
    }
    let (notify, stride) = notify?;
    Some(Regions {
        common: common?,
        notify,
        stride,
        device,
        isr,
    })
}

macro_rules! mmio_access {
    ($read:ident, $write:ident, $value:ty, $load:literal, $store:literal) => {
        pub(crate) fn $read(address: u64) -> $value {
            #[cfg(target_arch = "sparc64")]
            {
                let value: u64;
                unsafe {
                    core::arch::asm!($load, address = in(reg) address, value = out(reg) value,
                        options(nostack, preserves_flags));
                }
                value as $value
            }
            #[cfg(target_arch = "powerpc64")]
            return <$value>::from_le(unsafe { plan9_arch::power64::pci_mmio_read(address, size_of::<$value>() as u64) } as $value);
            #[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
            <$value>::from_le(unsafe { ptr::read_volatile(address as *const $value) })
        }

        pub(crate) fn $write(address: u64, value: $value) {
            #[cfg(target_arch = "sparc64")]
            unsafe {
                core::arch::asm!($store, address = in(reg) address, value = in(reg) u64::from(value),
                    options(nostack, preserves_flags));
            }
            #[cfg(target_arch = "powerpc64")]
            unsafe { plan9_arch::power64::pci_mmio_write(address, size_of::<$value>() as u64, u64::from(value.to_le())) };
            #[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
            unsafe { ptr::write_volatile(address as *mut $value, value.to_le()) }
        }
    };
}

mmio_access!(
    mmio_read8,
    mmio_write8,
    u8,
    "lduba [{address}] 0x1d, {value}",
    "stba {value}, [{address}] 0x1d"
);
mmio_access!(
    mmio_read16,
    mmio_write16,
    u16,
    "lduha [{address}] 0x1d, {value}",
    "stha {value}, [{address}] 0x1d"
);
mmio_access!(
    mmio_read32,
    mmio_write32,
    u32,
    "lda [{address}] 0x1d, {value}",
    "sta {value}, [{address}] 0x1d"
);

pub(crate) fn mmio_write64(address: u64, value: u64) {
    mmio_write32(address, value as u32);
    mmio_write32(address + 4, (value >> 32) as u32);
}

impl Regions {
    pub(crate) fn select_queue(&self, index: u16, size: u16) -> Option<u64> {
        let common = self.common.base;
        mmio_write16(common + 22, index);
        if mmio_read16(common + 24) < size || mmio_read16(common + 28) != 0 {
            return None;
        }
        let offset = u64::from(mmio_read16(common + 30)) * u64::from(self.stride);
        let address = self.notify.base.checked_add(offset)?;
        (offset + 2 <= u64::from(self.notify.length) && address % 2 == 0).then_some(address)
    }
}

pub(crate) fn reset(common: u64) -> bool {
    let status = common + 20;
    mmio_write8(status, 0);
    for _ in 0..10_000 {
        if mmio_read8(status) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

pub(crate) fn negotiate(common: u64, low_features: u32, access_platform: bool) -> bool {
    const VERSION_1: u32 = 1;
    const ACCESS_PLATFORM: u32 = 1 << 1;
    let status = common + 20;
    if !reset(common) {
        return false;
    }
    mmio_write8(status, 1);
    mmio_write8(status, 3);
    let high_features = VERSION_1 | if access_platform { ACCESS_PLATFORM } else { 0 };
    mmio_write32(common, 1);
    let offered_high = mmio_read32(common + 4);
    mmio_write32(common, 0);
    let offered_low = mmio_read32(common + 4);
    if offered_high & high_features != high_features || offered_low & low_features != low_features {
        return false;
    }
    mmio_write32(common + 8, 0);
    mmio_write32(common + 12, low_features);
    mmio_write32(common + 8, 1);
    mmio_write32(common + 12, high_features);
    mmio_write8(status, 11);
    mmio_read8(status) & 8 != 0
}

pub(crate) fn enable_queue(common: u64, size: u16, desc: u64, avail: u64, used: u64) {
    mmio_write16(common + 24, size);
    mmio_write16(common + 26, u16::MAX);
    mmio_write64(common + 32, desc);
    mmio_write64(common + 40, avail);
    mmio_write64(common + 48, used);
    mmio_write16(common + 28, 1);
}
