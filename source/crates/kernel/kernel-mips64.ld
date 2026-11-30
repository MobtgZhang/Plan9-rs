OUTPUT_FORMAT("elf64-tradlittlemips")
OUTPUT_ARCH(mips)
ENTRY(_start)

KSEG0 = 0xffffffff80000000;
KERNEL_PHYS_BASE = 0x200000;

PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = KSEG0 + KERNEL_PHYS_BASE;
    .text : AT(ADDR(.text) - KSEG0) {
        _text_start = .;
        KEEP(*(.text.vectors))
        KEEP(*(.text._start))
        *(.text .text.*)
        _text_end = .;
    } :text

    .MIPS.abiflags : AT(ADDR(.MIPS.abiflags) - KSEG0) { *(.MIPS.abiflags) } :text
    .MIPS.options : AT(ADDR(.MIPS.options) - KSEG0) { *(.MIPS.options) } :text
    .rodata : AT(ADDR(.rodata) - KSEG0) { *(.rodata .rodata.*) } :text

    . = ALIGN(4096);
    .data : AT(ADDR(.data) - KSEG0) { *(.data .data.* .sdata .sdata.*) } :data
    .got : AT(ADDR(.got) - KSEG0) { *(.got .got.*) } :data
    .bss : AT(ADDR(.bss) - KSEG0) {
        _bss_start = .;
        *(.bss .bss.* .sbss .sbss.* COMMON)
        _bss_end = .;
        . = ALIGN(16);
        _bootstack_bottom = .;
        . += 128K;
        _bootstack_top = .;
    } :data

    _kernel_start = KSEG0 + KERNEL_PHYS_BASE;
    _kernel_end = ALIGN(4096);
    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .pdr .comment) }
}
