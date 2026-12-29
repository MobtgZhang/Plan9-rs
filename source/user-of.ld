ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x40010000;
    .text : { *(.text.start .text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    . = ALIGN(8192);
    .data : { *(.data .data.*) *(.got .got.*) *(.toc .toc.*) *(.branch_lt) } :data
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) } :data
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
