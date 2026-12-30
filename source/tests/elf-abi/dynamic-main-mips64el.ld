OUTPUT_ARCH(mips)

PHDRS {
    headers PT_LOAD FILEHDR PHDRS FLAGS(4);
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    interp PT_INTERP FLAGS(4);
    dynamic PT_DYNAMIC FLAGS(4);
    relro PT_GNU_RELRO FLAGS(4);
}

SECTIONS {
    . = SIZEOF_HEADERS;
    .interp : { *(.interp) } :headers :interp
    .MIPS.abiflags : { *(.MIPS.abiflags) } :headers
    .MIPS.options : { *(.MIPS.options) } :headers
    .dynsym : { *(.dynsym) } :headers
    .gnu.version : { *(.gnu.version) } :headers
    .gnu.version_r : { *(.gnu.version_r) } :headers
    .hash : { *(.hash) } :headers
    .dynamic : { *(.dynamic) } :headers :dynamic
    .dynstr : { *(.dynstr) } :headers
    .rel.dyn : { *(.rel.dyn) } :headers
    .rodata : { *(.rodata .rodata.*) } :headers

    . = ALIGN(8192);
    .text : { *(.text .text.*) } :text

    . = ALIGN(8192);
    .preinit_array : { KEEP(*(.preinit_array)) } :data :relro
    .init_array : { KEEP(*(.init_array)) } :data :relro
    .fini_array : { KEEP(*(.fini_array)) } :data :relro
    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) } :data :relro
    .got : { *(.got .got.*) . = ALIGN(8192); } :data :relro
    .data : { *(.data .data.*) } :data
    .rld_map : { *(.rld_map) } :data
    .bss : { *(.bss .bss.*) } :data

    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment) }
}
