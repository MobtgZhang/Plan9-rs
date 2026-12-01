use core::fmt::{self, Write};

#[cfg(target_arch = "powerpc64")]
use crate::{Cell, Firmware};

#[cfg(target_arch = "powerpc64")]
pub(crate) struct Serial {
    terminal: u32,
}

#[cfg(target_arch = "powerpc64")]
impl Serial {
    const H_GET_TERM_CHAR: u64 = 0x54;
    const H_PUT_TERM_CHAR: u64 = 0x58;
    const H_BUSY: i64 = 1;

    pub(crate) fn terminal(&self) -> u32 { self.terminal }

    pub(crate) fn open(firmware: &Firmware) -> Option<Self> {
        let stdout = firmware.find(c"/chosen")?;
        let stdout = firmware.property_u32(stdout, c"stdout")?;
        let preferred = firmware.value(c"instance-to-package", &[stdout]);
        let mut node = firmware.relation(c"child", firmware.find(c"/vdevice")?);
        let mut default = None::<Self>;
        while let Some(handle) = node {
            if let Some(terminal) = Self::from_node(firmware, handle) {
                if Some(handle) == preferred {
                    return Some(terminal);
                }
                if default.as_ref().is_none_or(|other| terminal.terminal < other.terminal) {
                    default = Some(terminal);
                }
            }
            node = firmware.relation(c"peer", handle);
        }
        default
    }

    fn from_node(firmware: &Firmware, node: Cell) -> Option<Self> {
        let mut compatible = [0; 64];
        let length = firmware.property(node, c"compatible", &mut compatible)?;
        if !compatible[..length].split(|byte| *byte == 0).any(|name| name == b"hvterm1") {
            return None;
        }
        Some(Self {
            terminal: firmware.property_u32(node, c"reg")?,
        })
    }

    fn call(&self, operation: u64, count: u64, first: u64, second: u64) -> (i64, u64, u64, u64) {
        let status: i64;
        let received: u64;
        let high: u64;
        let low: u64;
        unsafe {
            core::arch::asm!(
                "sc 1",
                inlateout("r3") operation => status,
                inlateout("r4") u64::from(self.terminal) => received,
                inlateout("r5") count => high,
                inlateout("r6") first => low,
                inlateout("r7") second => _,
                lateout("r0") _,
                lateout("r8") _, lateout("r9") _, lateout("r10") _,
                lateout("r11") _, lateout("r12") _,
                options(nostack),
            );
        }
        (status, received, high, low)
    }

    pub(crate) fn read(&mut self, buffer: &mut [u8; 16]) -> usize {
        let (status, count, first, second) = self.call(Self::H_GET_TERM_CHAR, 0, 0, 0);
        if status != 0 || count > buffer.len() as u64 {
            return 0;
        }
        buffer[..8].copy_from_slice(&first.to_be_bytes());
        buffer[8..].copy_from_slice(&second.to_be_bytes());
        count as usize
    }
}

#[cfg(target_arch = "powerpc64")]
impl Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for chunk in text.as_bytes().chunks(16) {
            let mut packet = [0; 16];
            packet[..chunk.len()].copy_from_slice(chunk);
            let first = u64::from_be_bytes(packet[..8].try_into().unwrap());
            let second = u64::from_be_bytes(packet[8..].try_into().unwrap());
            let mut status = Self::H_BUSY;
            for _ in 0..1024 {
                (status, ..) = self.call(Self::H_PUT_TERM_CHAR, chunk.len() as u64, first, second);
                if status != Self::H_BUSY {
                    break;
                }
            }
            if status != 0 {
                return Err(fmt::Error);
            }
        }
        Ok(())
    }
}

#[cfg(target_arch = "sparc64")]
pub(crate) struct Serial;

#[cfg(target_arch = "sparc64")]
impl Serial {
    const ISA_SERIAL_PORT: u64 = 0x01fe_0200_03f8;
    const LINE_STATUS: u64 = 5;
    const DATA_READY: u8 = 0x01;
    const TRANSMIT_READY: u8 = 0x20;

    fn load(register: u64) -> u8 {
        let value: u64;
        unsafe {
            core::arch::asm!("lduba [{address}] 0x15, {value}",
                address = in(reg) Self::ISA_SERIAL_PORT + register,
                value = out(reg) value, options(nostack, preserves_flags));
        }
        value as u8
    }

    pub(crate) fn read(&mut self, buffer: &mut [u8; 16]) -> usize {
        if Self::load(Self::LINE_STATUS) & Self::DATA_READY == 0 {
            return 0;
        }
        buffer[0] = Self::load(0);
        1
    }

    fn put_byte(byte: u8) -> fmt::Result {
        for _ in 0..100_000 {
            if Self::load(Self::LINE_STATUS) & Self::TRANSMIT_READY != 0 {
                unsafe {
                    core::arch::asm!("stba {value}, [{address}] 0x15", value = in(reg) u64::from(byte),
                        address = in(reg) Self::ISA_SERIAL_PORT, options(nostack, preserves_flags));
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(fmt::Error)
    }
}

#[cfg(target_arch = "sparc64")]
impl Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            Self::put_byte(byte)?;
        }
        Ok(())
    }
}
