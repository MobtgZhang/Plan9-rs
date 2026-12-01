.section .text.entry,"ax",@progbits
.global _start
.type _start,@function
_start:
    cli
    cld
    mov esp, offset _bootstack_top
    push 0
    push ebx
    push 0
    push eax
    call kstart
    ud2
.size _start, . - _start
