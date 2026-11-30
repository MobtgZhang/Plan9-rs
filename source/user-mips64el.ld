OUTPUT_FORMAT("elf64-tradlittlemips")
OUTPUT_ARCH(mips)
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x40010000;
    .text : { *(.text.start .text .text.*) } :text
    .MIPS.abiflags : { *(.MIPS.abiflags) } :text
    .MIPS.options : { *(.MIPS.options) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(4096);
    .data : { *(.data .data.* .sdata .sdata.*) } :data
    .got : { *(.got .got.*) } :data
    .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) } :data
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .pdr .comment) }
}
