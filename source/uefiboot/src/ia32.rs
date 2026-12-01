use core::arch::{asm, x86::__cpuid};

use crate::{
    allocate_pages, EFI_LOAD_ERROR, EFI_SUCCESS, MB2_BOOTLOADER_MAGIC, MEM_TYPE_LOADER_DATA,
};

const ALLOCATE_MAX_ADDRESS: usize = 1;
const PAGE_SIZE: usize = 4096;
const ENTRIES_PER_TABLE: usize = PAGE_SIZE / size_of::<u64>();
const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
const DIRECTORY_COUNT: usize = 4;
const PRESENT_WRITABLE: u64 = 0x03;
const LARGE_PAGE: u64 = 0x80;

pub fn supports_kernel() -> bool {
    let max_extended = __cpuid(0x8000_0000).eax;
    let required_features = (1 << 29) | (1 << 27) | (1 << 26) | (1 << 20);
    max_extended >= 0x8000_0001 && __cpuid(0x8000_0001).edx & required_features == required_features
}

/// Identity-map the first 4 GiB during the switch to the kernel's own tables.
pub fn allocate_page_tables() -> Result<u32, usize> {
    let table_count = 2 + DIRECTORY_COUNT;
    let mut address = u64::from(u32::MAX);
    let status = allocate_pages(
        ALLOCATE_MAX_ADDRESS,
        MEM_TYPE_LOADER_DATA,
        table_count,
        &mut address,
    );
    if status != EFI_SUCCESS {
        return Err(status);
    }
    let base = u32::try_from(address).map_err(|_| EFI_LOAD_ERROR)?;
    let tables = base as *mut [u64; ENTRIES_PER_TABLE];
    unsafe {
        tables.write_bytes(0, table_count);
        (*tables)[0] = (address + PAGE_SIZE as u64) | PRESENT_WRITABLE;
        let pdpt = tables.add(1);
        for directory_index in 0..DIRECTORY_COUNT {
            let table_index = 2 + directory_index;
            let directory = tables.add(table_index);
            (*pdpt)[directory_index] =
                (address + (table_index * PAGE_SIZE) as u64) | PRESENT_WRITABLE;
            for (entry_index, entry) in (*directory).iter_mut().enumerate() {
                let page_index = directory_index * ENTRIES_PER_TABLE + entry_index;
                *entry = (page_index as u64 * LARGE_PAGE_SIZE) | PRESENT_WRITABLE | LARGE_PAGE;
            }
        }
    }
    Ok(base)
}

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u32,
}

pub unsafe fn handoff_native(entry: u32, info: u32) -> ! {
    let gdt = [0u64, 0x00cf_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
    let gdtr = DescriptorTablePointer {
        limit: (size_of_val(&gdt) - 1) as u16,
        base: gdt.as_ptr() as u32,
    };
    asm!(
        "cli",
        "cld",
        "lgdt [eax]",
        "mov al, 0xff",
        "out 0x21, al",
        "out 0xa1, al",
        "mov eax, cr0",
        "and eax, 0x7ffffff3",
        "or eax, 2",
        "mov cr0, eax",
        "mov eax, cr4",
        "or eax, 0x600",
        "mov cr4, eax",
        "call 2f",
        "2:",
        "pop eax",
        ".set protected_mode_offset, 3f - 2b",
        "lea eax, [eax + protected_mode_offset]",
        "push 8",
        "push eax",
        "retf",
        "3:",
        "mov ax, 0x10",
        "mov ss, ax",
        "mov ds, ax",
        "mov es, ax",
        "mov fs, ax",
        "mov gs, ax",
        "mov eax, {magic}",
        "mov ebx, edi",
        "jmp edx",
        in("eax") &gdtr,
        in("edx") entry,
        in("edi") info,
        magic = const MB2_BOOTLOADER_MAGIC,
        options(noreturn),
    );
}

/// Enter the regular x86_64 Multiboot2 entry with the IA32 firmware exited.
pub unsafe fn handoff(entry: u32, info: u32, page_tables: u32) -> ! {
    let gdt = [0u64, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
    let gdtr = DescriptorTablePointer {
        limit: (size_of_val(&gdt) - 1) as u16,
        base: gdt.as_ptr() as u32,
    };
    asm!(
        "cli",
        "cld",
        "mov esi, edx",
        "lgdt [eax]",
        "mov al, 0xff",
        "out 0x21, al",
        "out 0xa1, al",
        "xor eax, eax",
        "push eax",
        "push eax",
        "lidt [esp]",
        "add esp, 8",
        "mov eax, cr0",
        "and eax, 0x7ffffff3",
        "or eax, 2",
        "mov cr0, eax",
        "mov eax, cr4",
        "or eax, 0x620",
        "mov cr4, eax",
        "mov cr3, ecx",
        "mov ecx, 0xc0000080",
        "rdmsr",
        "or eax, 0x900",
        "wrmsr",
        "mov eax, cr0",
        "or eax, 0x80000000",
        "mov cr0, eax",
        "call 2f",
        "2:",
        "pop eax",
        ".set long_mode_offset, 3f - 2b",
        "lea eax, [eax + long_mode_offset]",
        "push 8",
        "push eax",
        "retf",
        ".code64",
        "3:",
        "mov ax, 0x10",
        "mov ss, ax",
        "mov ds, ax",
        "mov es, ax",
        "mov eax, {magic}",
        "mov ebx, edi",
        "mov esi, esi",
        "jmp rsi",
        ".code32",
        in("eax") &gdtr,
        in("ecx") page_tables,
        in("edx") entry,
        in("edi") info,
        magic = const MB2_BOOTLOADER_MAGIC,
        options(noreturn),
    );
}
