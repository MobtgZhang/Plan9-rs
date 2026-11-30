OUTPUT_FORMAT("elf64-tradlittlemips")
OUTPUT_ARCH(mips)
ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS
{
    . = 0x10000;
    .text : { *(.text._start) *(.text.efi_main) *(.text .text.*) *(.rodata .rodata.*) } :text
    __efi_main_delta = efi_main - (_start + 12);
    .MIPS.abiflags : { *(.MIPS.abiflags) } :text
    .MIPS.options : { *(.MIPS.options) } :text
    . = ALIGN(4K);
    .data : { *(.data .data.*) *(.sdata .sdata.*) } :data
    .got : { *(.got .got.*) } :data
    .bss : { *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) } :data
    /DISCARD/ : { *(.eh_frame*) *(.pdr) *(.note*) }
}
