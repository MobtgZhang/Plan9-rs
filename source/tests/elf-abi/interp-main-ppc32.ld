OUTPUT_ARCH(powerpc:common)
ENTRY(interp_main)

PHDRS {
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    data PT_LOAD FLAGS(6);
    interp PT_INTERP FLAGS(4);
    dynamic PT_DYNAMIC FLAGS(6);
    relro PT_GNU_RELRO FLAGS(4);
}

SECTIONS {
    . = SIZEOF_HEADERS;
    .interp : { *(.interp) } :text :interp
    .text : { *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    .dynsym : { *(.dynsym) } :text
    .gnu.version : { *(.gnu.version) } :text
    .gnu.version_r : { *(.gnu.version_r) } :text
    .gnu.hash : { *(.gnu.hash) } :text
    .hash : { *(.hash) } :text
    .dynstr : { *(.dynstr) } :text
    .rela.dyn : { *(.rela.dyn) } :text
    .rela.plt : { *(.rela.plt) } :text

    /* The kernel bases the PIE at 0x40000000. Place writable pages in the G4's next segment. */
    . = 0x10000000;
    .dynamic : { *(.dynamic) } :data :dynamic :relro
    .got2 : { *(.got2) } :data :relro
    .got : { *(.got .got.*) } :data :relro
    .preinit_array : { KEEP(*(.preinit_array)) } :data :relro
    .init_array : { KEEP(*(.init_array)) } :data :relro
    .fini_array : { KEEP(*(.fini_array)) } :data :relro
    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) . = ALIGN(8192); } :data :relro
    .data : { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) } :data

    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
