.section .rodata.ia32_ap,"a",@progbits
.code16
.global ia32_ap_start
ia32_ap_start:
    cli
    cld
    # Load the full 32-bit GDT base, even in real mode.
    .byte 0x66
    lgdt cs:[0x828]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xea
    .long 0x50000 + (.Lprotected - ia32_ap_start)
    .word 0x08

.code32
.Lprotected:
    mov ax, 0x10
    mov ss, ax
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov eax, cr4
    or eax, 0x10
    mov cr4, eax
    mov eax, [0x50818]
    mov cr3, eax
    mov eax, cr0
    and eax, 0x9fffffff
    or eax, 0x80010000
    mov cr0, eax
    mov esp, [0x50808]
    xor ebp, ebp
    sub esp, 8
    push dword ptr [0x50808]
    push dword ptr [0x50830]
    call dword ptr [0x50810]
    ud2

.global ia32_ap_end
ia32_ap_end:
