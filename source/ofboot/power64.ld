OUTPUT_ARCH(powerpc:common64)
ENTRY(_start)

PHDRS { image PT_LOAD FLAGS(7); }

SECTIONS {
    . = 0x00400000;
    __image_virt_start = .;
    .text : AT(0) { KEEP(*(.text.entry)) *(.text .text.*) } :image
    .rodata : { *(.rodata .rodata.*) *(.kernel_payload) } :image
    .data : { *(.data .data.*) *(.got .got.*) *(.toc .toc.*) } :image
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        . += 64K;
        __stack_top = .;
    } :image
    __image_phys_start = ADDR(.text);
    __image_phys_end = ALIGN(__stack_top, 0x1000);
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.*) }
}
