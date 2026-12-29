use core::ffi::CStr;

use crate::{Cell, Firmware};

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const FREQUENCY: &CStr = c"timebase-frequency";
#[cfg(target_arch = "sparc64")]
const FREQUENCY: &CStr = c"clock-frequency";

fn cpu_frequency(firmware: &Firmware, mut node: Cell, depth: usize) -> Option<u32> {
    if depth == 0 {
        return None;
    }
    loop {
        let mut device_type = [0; 4];
        if firmware.property(node, c"device_type", &mut device_type) == Some(4)
            && device_type == *b"cpu\0"
        {
            if let Some(frequency) = firmware.property_u32(node, FREQUENCY).filter(|&hz| hz > 0) {
                return Some(frequency);
            }
        }
        if let Some(child) = firmware.relation(c"child", node) {
            if let Some(frequency) = cpu_frequency(firmware, child, depth - 1) {
                return Some(frequency);
            }
        }
        node = firmware.relation(c"peer", node)?;
    }
}

#[cfg(target_arch = "powerpc64")]
pub(crate) fn counter() -> u64 {
    let value;
    unsafe { core::arch::asm!("mftb {value}", value = out(reg) value, options(nomem, nostack)) };
    value
}

#[cfg(target_arch = "powerpc")]
pub(crate) use plan9_arch::power32::timer::counter;

#[cfg(target_arch = "sparc64")]
pub(crate) fn counter() -> u64 {
    let value: u64;
    unsafe { core::arch::asm!("rd %tick, {value}", value = out(reg) value, options(nomem, nostack)) };
    value & (u64::MAX >> 1)
}

pub(crate) fn probe(firmware: &Firmware) -> Option<u32> {
    let frequency = cpu_frequency(firmware, firmware.find(c"/")?, 32)?;
    let start = counter();
    let ticks = u64::from(frequency).div_ceil(1000);
    for _ in 0..1_000_000 {
        if counter().checked_sub(start).is_some_and(|elapsed| elapsed >= ticks) {
            return Some(frequency);
        }
        core::hint::spin_loop();
    }
    None
}
