#![no_std]
#![no_main]
#![cfg_attr(
    any(target_arch = "mips64", target_arch = "sparc64"),
    feature(asm_experimental_arch)
)]

use core::ffi::CStr;
use plan9_libsys as sys;

include!("../../../../crates/elf-start.rs");

const WORD: usize = core::mem::size_of::<usize>();
const IMPLICIT_ADDEND: bool = cfg!(any(target_arch = "x86", target_arch = "mips64"));

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const RELATIVE: usize = 8;
#[cfg(target_arch = "aarch64")]
const RELATIVE: usize = 1027;
#[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
const RELATIVE: usize = 3;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
const RELATIVE: usize = 22;
#[cfg(target_arch = "mips64")]
const RELATIVE: usize = 0x0312_0000_0000_0000; // R_MIPS_REL32 / R_MIPS_64

/// Relocate the paired C fixture. Its PIE is linked from zero and starts its
/// program headers immediately after the ELF header.
unsafe fn relocate_fixture(phdr: usize, phent: usize, phnum: usize) -> Option<()> {
    unsafe {
        let bias = phdr.checked_sub(if WORD == 4 { 52 } else { 64 })?;
        let mut dynamic = core::ptr::null();
        let mut dynamic_words = 0;
        for index in 0..phnum {
            let header = (phdr + index * phent) as *const u32;
            if *header == 2 { // PT_DYNAMIC
                let header = header.cast::<usize>();
                dynamic = (bias + *header.add(2)) as *const usize;
                dynamic_words = *header.add(4) / WORD;
                break;
            }
        }
        if dynamic.is_null() {
            return None;
        }
        let mut tags = [0; 20];
        #[cfg(target_arch = "mips64")]
        let mut local_got_count = 0;
        for pair in core::slice::from_raw_parts(dynamic, dynamic_words).chunks_exact(2) {
            if pair[0] == 0 {
                break;
            }
            if let Some(value) = tags.get_mut(pair[0]) {
                *value = pair[1];
            }
            #[cfg(target_arch = "mips64")]
            if pair[0] == 0x7000_000a { // DT_MIPS_LOCAL_GOTNO
                local_got_count = pair[1];
            }
        }
        let tag = if IMPLICIT_ADDEND { 17 } else { 7 }; // DT_REL / DT_RELA
        let (table, length, stride) = (tags[tag], tags[tag + 1], tags[tag + 2]);
        let entry_words = if IMPLICIT_ADDEND { 2 } else { 3 };
        if table == 0 || length == 0 || stride != entry_words * WORD || length % stride != 0 {
            return None;
        }
        let entries = core::slice::from_raw_parts((bias + table) as *const usize, length / WORD);
        for relocation in entries.chunks_exact(entry_words) {
            if relocation[1] != RELATIVE {
                return None;
            }
            let target = (bias + relocation[0]) as *mut usize;
            let addend = if IMPLICIT_ADDEND { *target } else { relocation[2] };
            *target = bias + addend;
        }
        #[cfg(target_arch = "mips64")]
        {
            if tags[3] == 0 || local_got_count < 2 {
                return None;
            }
            let got = (bias + tags[3]) as *mut usize;
            for index in 2..local_got_count {
                *got.add(index) += bias;
            }
        }
        Some(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> i32 {
    if argc != 2 {
        return 1;
    }
    // SAFETY: The kernel supplies argv, envp and the auxiliary vector on
    // the initial stack. Each vector ends in a zero word or AT_NULL entry.
    unsafe {
        let argv = argv as *const usize;
        if CStr::from_ptr((*argv.add(1) as *const u8).cast()) != c"elf-auxv" {
            return 2;
        }
        let mut cursor = argv.add(argc as usize + 1);
        while *cursor != 0 {
            cursor = cursor.add(1);
        }
        cursor = cursor.add(1);
        let mut entries = [None; 10];
        while *cursor != 0 {
            if let Some(entry) = entries.get_mut(*cursor) {
                *entry = Some(*cursor.add(1));
            }
            cursor = cursor.add(2);
        }
        let [_, _, _, Some(phdr), Some(phent), Some(phnum), Some(page), Some(base), _, Some(entry)] = entries
        else {
            return 3;
        };
        if base != 0 || !matches!(page, 4096 | 8192) || phnum == 0
            || phent != if WORD == 4 { 32 } else { 56 } || entry <= phdr
        {
            return 4;
        }
        if relocate_fixture(phdr, phent, phnum).is_none() {
            return 6;
        }
        let entry: extern "C" fn(usize) -> i32 = core::mem::transmute(entry);
        if entry(argc as usize) != 73 {
            return 5;
        }
    }
    sys::write_all(1, b"elf-interpreter-smoke-ok\n");
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    sys::exit(1)
}
