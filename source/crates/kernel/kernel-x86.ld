ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x04000000;
    _kernel_start = .;
    .text : {
        _text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
        _text_end = .;
    } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(4096);
    .data : { *(.data .data.*) *(.got .got.*) } :data
    .bss (NOLOAD) : {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        _bootstack_bottom = .;
        . += 128K;
        _bootstack_top = .;
        . = ALIGN(4096);
        _boot_heap_start = .;
        . += 32M;
        _boot_heap_end = .;
    } :data
    _kernel_end = ALIGN(4096);
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
