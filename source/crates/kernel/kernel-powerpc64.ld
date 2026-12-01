OUTPUT_ARCH(powerpc:common64)
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x01000000;
    _kernel_start = .;
    .text : {
        _text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
        _text_end = .;
    } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(4096);
    .data : { *(.data .data.*) *(.got .got.*) *(.toc .toc.*) } :data
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        _bootstack_bottom = .;
        . += 128K;
        _bootstack_top = .;
        _power64_trap_bottom = .;
        . += 128K;
        _power64_trap_top = .;
    } :data
    _kernel_end = ALIGN(4096);
    ASSERT(_kernel_end < 0x04000000, "kernel overlaps boot heap")
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.*) }
}
