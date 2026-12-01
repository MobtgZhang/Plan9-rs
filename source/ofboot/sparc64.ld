OUTPUT_ARCH(sparc:v9)
ENTRY(firmware_entry)

PHDRS {
    image PT_LOAD FLAGS(7);
    kernel PT_LOAD FLAGS(4);
}

SECTIONS {
    . = 0x40000000;
    __image_virt_start = .;
    .text : AT(0x00400000) {
        . += 0x4000;
        KEEP(*(.text.entry))
        *(.text .text.*)
        . = ALIGN(0x8000);
        KEEP(*(.sparc_traps))
        . = ALIGN(0x2000);
        KEEP(*(.sparc_user_text))
        . = ALIGN(0x2000);
        KEEP(*(.sparc_user_data))
    } :image
    firmware_entry = LOADADDR(.text) + (_start - ADDR(.text));
    .rodata : { *(.rodata .rodata.*) } :image
    .data : { *(.data .data.*) *(.got .got.*) } :image
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        . += 64K;
        __stack_top = .;
    } :image
    __image_phys_start = LOADADDR(.text);
    __loader_phys_end = ALIGN(LOADADDR(.bss) + SIZEOF(.bss), 0x2000);
    ASSERT(__loader_phys_end <= 0x00480000, "SPARC platform entry exceeds its 512 KiB trap mapping")
    .kernel_payload ALIGN(0x2000) : AT(__loader_phys_end) {
        KEEP(*(.kernel_payload))
    } :kernel
    __image_phys_end = ALIGN(LOADADDR(.kernel_payload) + SIZEOF(.kernel_payload), 0x2000);
    ASSERT(__image_phys_end <= 0x01000000, "SPARC loader overlaps the kernel destination")
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.*) }
}
