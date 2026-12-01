ENTRY(_start)

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x04000000;
    __image_start = .;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) *(.rodata .rodata.*) } :text
    . = ALIGN(4096);
    .user : { KEEP(*(.user.probe)) . = ALIGN(4096); } :text
    ASSERT(SIZEOF(.user) == 4096, "user probe must occupy one page")
    __writable_start = .;
    .data : { *(.data .data.*) *(.got .got.*) } :data
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        . = ALIGN(16);
        . += 16K;
        __stack_top = .;
    } :data
    __image_end = .;
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
