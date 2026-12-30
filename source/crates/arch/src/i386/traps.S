.section .text.i386.traps,"ax",@progbits

.p2align 4
.global i386_reload_segments
i386_reload_segments:
    push 0x08
    .byte 0x68
    .long .Lreload_cs
    retf
.Lreload_cs:
    mov ax, 0x10
    mov ss, ax
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    ret

.macro vector number
.Lvector\number:
    .if \number != 8 && (\number < 10 || \number > 14) && \number != 17 && \number != 21 && \number != 29 && \number != 30
    push 0
    .endif
    push \number
    jmp .Lsave_trap
.endm

.irp number,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47
    vector \number
.endr

.macro apic_entry name, number
.global \name
\name:
    push 0
    push \number
    jmp .Lsave_trap
.endm

apic_entry i386_apic_timer, 0x41
apic_entry i386_tlb_ipi, 0x42
apic_entry i386_apic_spurious, 0xff

.global i386_syscall_entry
i386_syscall_entry:
    push 0
    push 0x40
.Lsave_trap:
    cld
    pushad
    xor eax, eax
    mov ax, ds
    push eax
    mov ax, es
    push eax
    mov ax, fs
    push eax
    mov ax, gs
    push eax
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ebx, esp
    and esp, -16
    sub esp, 512
    fxsave [esp]
    sub esp, 12
    push ebx
    call i386_dispatch_trap
    add esp, 16
    fxrstor [esp]
    mov esp, ebx
.global i386_restore_trap
i386_restore_trap:
    pop eax
    mov gs, ax
    pop eax
    mov fs, ax
    pop eax
    mov es, ax
    pop eax
    mov ds, ax
    popad
    add esp, 8
    iretd

.section .rodata.i386.traps,"a",@progbits
.balign 4
.global i386_vector_table
i386_vector_table:
.irp number,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47
    .long .Lvector\number
.endr
