OUTPUT_ARCH(powerpc:common)
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    /* Leave room for the firmware-loaded root archive below the kernel. */
    . = 0x03000000;
    _kernel_start = .;
    .text : {
        _text_start = .;
        KEEP(*(.text.entry))
        KEEP(*(.text.power32.trap))
        KEEP(*(.text.power32.booke))
        *(.text .text.*)
        _text_end = .;
    } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(4096);
    .data : { *(.data .data.* .sdata .sdata.*) *(.got .got.*) *(.toc .toc.*) *(.branch_lt) } :data
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.* .sbss .sbss.* COMMON)
        . = ALIGN(16);
        _bootstack_bottom = .;
        . += 128K;
        _bootstack_top = .;
        _power32_trap_bottom = .;
        . += 128K;
        _power32_trap_top = .;
    } :data
    _kernel_end = ALIGN(4096);
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.*) }
}
