.section .user.probe,"ax",@progbits
.global ia32_user_probe
.global ia32_probe_read, ia32_probe_after_read
.global ia32_probe_write, ia32_probe_after_write
.global ia32_probe_guard, ia32_probe_after_guard
ia32_user_probe:
    mov eax, 1
    push eax
    int 0x40
    pop ecx
    cmp ecx, 1
    jne .Lfailed
    cmp eax, 0x12345678
    jne .Lfailed
ia32_probe_read:
    mov ecx, [ebx]
ia32_probe_after_read:
ia32_probe_write:
    mov [edx], eax
ia32_probe_after_write:
ia32_probe_guard:
    mov ecx, [esi]
ia32_probe_after_guard:
    mov eax, 2
    int 0x40
.Lfailed:
    xor eax, eax
    int 0x40
    ud2
