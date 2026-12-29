OUTPUT_ARCH(powerpc:common)
ENTRY(_start)

PROVIDE(user_text_base = 0x40010000);
PROVIDE(user_data_base = 0x50000000);

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = user_text_base;
    .text : { *(.text.start .text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) *(.sdata2 .sdata2.*) } :text
    ASSERT(. <= 0x50000000, "PPC32 user text must fit in its executable segment")

    /* The G4 controls instruction fetch at 256 MiB segment granularity. */
    . = user_data_base;
    .data : { *(.data .data.*) *(.sdata .sdata.*) *(.got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) } :data
    ASSERT(. <= 0x60000000, "PPC32 user data must fit in its non-executable segment")

    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
