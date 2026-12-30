OUTPUT_ARCH(sparc:v9)
ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    /* Leave room for the OpenBIOS loader and the initrd it places after it. */
    . = 0x02000000;
    _kernel_start = .;
    .text : {
        _text_start = .;
        KEEP(*(.text.entry))
        . = ALIGN(0x8000);
        KEEP(*(.sparc_kernel_traps))
        KEEP(*(.sparc_sun4v_traps))
        *(.text .text.*)
        _text_end = .;
    } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(8192);
    .data : { *(.data .data.*) *(.got .got.*) } :data
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        _bootstack_bottom = .;
        . += 128K;
        _bootstack_top = .;
        _sparc_trap_bottom = .;
        . += 128K;
        _sparc_trap_top = .;
    } :data
    _kernel_end = ALIGN(8192);
    ASSERT((_kernel_start & 0x003fffff) == 0, "kernel must start on a 4 MiB boundary")
    ASSERT(_kernel_end - _kernel_start <= 4M, "kernel exceeds locked 4 MiB mapping")
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.*) }
}
