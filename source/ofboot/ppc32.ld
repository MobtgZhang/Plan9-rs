OUTPUT_ARCH(powerpc:common)
ENTRY(_start)

PHDRS { image PT_LOAD FLAGS(7); }

SECTIONS {
    /* mac99 adds 16 MiB to p_paddr when it preloads the image. */
    . = 0x01000000;
    __image_virt_start = .;
    .text : AT(0) {
        KEEP(*(.text.entry))
        *(.text.ppc32_platform)
        . = ALIGN(4096);
        __ppc32_user_start = .;
        *(.text.ppc32_probe_user .text.ppc32_probe_user.*)
        __ppc32_user_end = .;
        . = ALIGN(4096);
        *(.text .text.*)
    } :image
    .rodata : { *(.rodata .rodata.*) *(.sdata2 .sdata2.*) } :image
    .kernel_payload : { KEEP(*(.kernel_payload)) } :image
    .data : { *(.data .data.*) *(.sdata .sdata.*) *(.got .got.*) } :image
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.* .sbss .sbss.* COMMON)
        . = ALIGN(16);
        . += 64K;
        __stack_top = .;
    } :image
    __image_phys_start = ADDR(.text);
    __image_phys_end = ALIGN(__stack_top, 0x1000);
    ASSERT(__image_phys_end <= 0x02000000, "PPC32 exception branches must fit signed 26-bit targets")
    ASSERT(__ppc32_user_end - __ppc32_user_start <= 4096, "PPC32 user probe must fit in one page")
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .note.*) }
}
