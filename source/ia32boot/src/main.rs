#![no_std]
#![no_main]

use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm, x86::__cpuid};
use core::fmt::{self, Write};
use plan9_arch::i386::{cpu, uart};

mod protected;

global_asm!(
    ".section .text.entry,\"ax\",@progbits",
    ".global _start",
    ".type _start,@function",
    "_start:",
    "mov esp, offset __stack_top",
    "sub esp, 8",
    "push ebx",
    "push eax",
    "call ia32_boot",
    ".size _start, . - _start",
);

const MULTIBOOT_MAGIC: u32 = 0x36d7_6289;
const CONVENTIONAL_MEMORY: u32 = 7;

extern "C" {
    static __image_start: u8;
    static __image_end: u8;
}

struct Serial;

struct NoHeap;

#[global_allocator]
static ALLOCATOR: NoHeap = NoHeap;

unsafe impl GlobalAlloc for NoHeap {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        core::ptr::null_mut()
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

impl Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        uart::write_bytes(text.as_bytes());
        Ok(())
    }
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap())
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn conventional_bytes(mut tags: &[u8], info_address: u64, info_end: u64) -> Option<u64> {
    let image_start = core::ptr::addr_of!(__image_start) as u64;
    let image_end = core::ptr::addr_of!(__image_end) as u64;
    let mut total = 0u64;
    while tags.len() >= 8 {
        let kind = read_u32(&tags[..4]);
        let size = read_u32(&tags[4..8]) as usize;
        if !(8..=tags.len()).contains(&size) {
            return None;
        }
        if kind == 0 {
            return (size == 8 && tags.len() == 8 && total > 0).then_some(total);
        }
        if kind == 6 {
            let entries = &tags[8..size];
            if total != 0 || entries.len() % 32 != 0 {
                return None;
            }
            for entry in entries.chunks_exact(32) {
                if read_u32(&entry[24..28]) != CONVENTIONAL_MEMORY {
                    continue;
                }
                let start = read_u64(&entry[8..16]);
                let end = start.checked_add(read_u64(&entry[16..24]))?.min(1 << 32);
                if start >= end {
                    continue;
                }
                if (start < image_end && image_start < end)
                    || (start < info_end && info_address < end)
                {
                    return None;
                }
                total = total.checked_add(end - start)?;
            }
        }
        tags = tags.get(size.checked_add(7)? & !7..)?;
    }
    None
}

unsafe fn boot_memory(magic: u32, address: u32) -> Option<u64> {
    if magic != MULTIBOOT_MAGIC || address == 0 || address % 8 != 0 {
        return None;
    }
    let size = (address as *const u32).read() as usize;
    if !(16..=32 * 1024).contains(&size) || size % 8 != 0 {
        return None;
    }
    let end = (address as usize).checked_add(size)?;
    let info = core::slice::from_raw_parts(address as *const u8, size);
    conventional_bytes(&info[8..], u64::from(address), end as u64)
}

fn halt() -> ! {
    loop {
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) }
    }
}

#[no_mangle]
unsafe extern "C" fn ia32_boot(magic: u32, address: u32) -> ! {
    uart::init();
    if cpu::cr0_read() & 0x8000_0001 != 1 {
        let _ = Serial.write_str("ia32: bad CPU mode\n");
        halt();
    }

    let extended = __cpuid(0x8000_0000).eax;
    let long_mode = extended >= 0x8000_0001 && __cpuid(0x8000_0001).edx & (1 << 29) != 0;
    let _ = writeln!(
        Serial,
        "Plan 9 Rust IA32 protected-mode entry (long mode available: {long_mode})"
    );
    let Some(bytes) = boot_memory(magic, address) else {
        let _ = Serial.write_str("ia32: invalid UEFI memory handoff\n");
        halt();
    };
    let _ = writeln!(Serial, "ia32: {bytes} conventional bytes below 4 GiB");
    protected::run()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    let _ = Serial.write_str("ia32: panic\n");
    halt()
}
