OUTPUT_ARCH(powerpc:common)

PHDRS {
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    data PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(6);
}

SECTIONS {
    . = SIZEOF_HEADERS;
    .text : { *(.text .text.*) } :text
    .rodata : { *(.rodata .rodata.*) } :text
    .dynsym : { *(.dynsym) } :text
    .gnu.version : { *(.gnu.version) } :text
    .gnu.version_d : { *(.gnu.version_d) } :text
    .gnu.version_r : { *(.gnu.version_r) } :text
    .gnu.hash : { *(.gnu.hash) } :text
    .hash : { *(.hash) } :text
    .dynstr : { *(.dynstr) } :text
    .rela.dyn : { *(.rela.dyn) } :text
    .rela.plt : { *(.rela.plt) } :text

    /* G4 segment registers enforce the executable/writable split. */
    . = 0x10000000;
    .dynamic : { *(.dynamic) } :data :dynamic
    .got2 : { *(.got2) } :data
    .got : { *(.got .got.* .plt) } :data
    .init_array : { KEEP(*(.init_array)) } :data
    .fini_array : { KEEP(*(.fini_array)) } :data
    .data : { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) } :data

    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
