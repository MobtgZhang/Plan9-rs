    .text

    .macro call9 number
    mov x0, #\number
    svc #0
    .endm

    .macro path reg, label
    adr \reg, \label
    .endm

    mov w22, #'A'
    ldr x9, =0x7fffeffb8
    cmp x0, x9
    b.ne fail
    ldr w9, [x0, #64]
    cbz w9, fail
    ldr x9, [sp]
    cmp x9, #2
    b.ne fail
    ldr x9, [sp, #16]
    ldr w10, [x9]
    ldr w11, =0x63657865
    cmp w10, w11
    b.eq after_native_exec
    ldr w11, =0x64677261
    cmp w10, w11
    b.ne fail
    ldrb w10, [x9, #4]
    cbnz w10, fail
    ldr x9, [sp, #24]
    cbnz x9, fail

    mov w22, #'B'
    mov x19, #0x20000
    ldrb w9, [x19]
    cmp w9, #0xa9
    b.ne fail
    ldr w9, [x19, #8]
    cbnz w9, fail
    sub sp, sp, #96

    mov w22, #'T'
    call9 53
    ldr x9, =0x1b391b79e267ae00
    cmp x0, x9
    b.lo fail
    ldr x9, =0x1b391bbfbbcc6600
    cmp x0, x9
    b.hs fail
    str x0, [sp, #48]
    mov x9, #100
    str x9, [sp, #8]
    call9 17
    cbnz x0, fail
    call9 53
    tbnz x0, #63, fail
    ldr x9, [sp, #48]
    cmp x0, x9
    b.ls fail

    mov w22, #'B'
    str xzr, [sp, #8]
    call9 24
    ldr x9, =0x21000
    cmp x0, x9
    b.ne fail
    mov x20, x0
    add x9, x20, #4
    str x9, [sp, #8]
    call9 24
    cbnz x0, fail
    ldr w9, [x20]
    cbnz w9, fail
    mov w9, #71
    str w9, [x20]

    mov w22, #'C'
    path x9, note_handler
    str x9, [sp, #8]
    call9 28
    cbnz x0, fail
    brk #0x123
    cmp x0, #111
    b.ne fail

    mov w22, #'D'
    path x9, data_path
    mov x10, #2
    stp x9, x10, [sp, #8]
    call9 14
    tbnz x0, #63, fail
    mov x21, x0
    add x9, x19, #64
    stp x21, x9, [sp, #8]
    mov x9, #5
    str x9, [sp, #24]
    call9 23
    cbnz x0, fail
    ldr w9, [x19, #64]
    ldr w10, =0x706d742f
    cmp w9, w10
    b.ne fail
    ldrb w9, [x19, #68]
    cbnz w9, fail
    path x9, patch
    stp x21, x9, [sp, #8]
    mov x9, #2
    mov x10, #1
    stp x9, x10, [sp, #24]
    call9 51
    cmp x0, #2
    b.ne fail
    add x9, x19, #16
    str x9, [sp, #16]
    mov x9, #4
    mov x10, #-1
    stp x9, x10, [sp, #24]
    call9 50
    cmp x0, #4
    b.ne fail
    ldr w9, [x19, #16]
    ldr w10, =0x0a595861
    cmp w9, w10
    b.ne fail
    mov w9, #-1
    stp x21, x9, [sp, #8]
    mov x9, #1
    str x9, [sp, #24]
    call9 16
    cmp x0, #3
    b.ne fail
    add x9, x19, #32
    stp x9, x21, [sp, #8]
    mov x9, #-2
    mov x10, #2
    stp x9, x10, [sp, #24]
    call9 39
    cbnz x0, fail
    ldr x9, [x19, #32]
    cmp x9, #2
    b.ne fail
    str x21, [sp, #8]
    call9 4
    cbnz x0, fail

    mov w22, #'M'
    path x9, shared_name
    stp xzr, x9, [sp, #8]
    mov x9, #8192
    stp xzr, x9, [sp, #24]
    call9 30
    cbz x0, fail
    tbnz x0, #63, fail
    mov x23, x0
    ldr w9, [x23]
    cbnz w9, fail
    mov w9, #41
    str w9, [x23]
    mov w22, #'C'
    mov x9, #64
    path x10, memory_name
    stp x9, x10, [sp, #8]
    mov x9, #4096
    ldr x10, =0x401000
    stp x10, x9, [sp, #24]
    call9 30
    ldr x10, =0x401000
    cmp x0, x10
    b.ne fail
    mov x24, x0
    mov w9, #42
    str w9, [x24]

    mov w22, #'E'
    mov x9, #20
    str x9, [sp, #8]
    call9 19
    tbnz x0, #63, fail
    cbz x0, child
    add x9, x19, #64
    mov x10, #128
    stp x9, x10, [sp, #8]
    call9 47
    cmp x0, #2
    b.lt fail
    add x9, x19, #62
    ldrh w9, [x9, x0]
    mov w10, #0x2727
    cmp w9, w10
    b.ne fail
    ldr w9, [x20]
    cmp w9, #71
    b.ne fail
    mov w22, #'B'
    mov x9, #4096
    stp x20, x9, [sp, #8]
    call9 32
    cbnz x0, fail
    ldr w9, [x20]
    cbnz w9, fail
    mov w22, #'H'
    ldr w9, [x24]
    cmp w9, #42
    b.ne fail
    ldr w9, [x23]
    cbnz w9, fail
    ldr w9, [x23, #4096]
    cmp w9, #43
    b.ne fail
    mov x9, #1
    stp x23, x9, [sp, #8]
    call9 32
    cbnz x0, fail
    ldr w9, [x23, #4096]
    cmp w9, #43
    b.ne fail
    str x23, [sp, #8]
    call9 31
    cbnz x0, fail
    call9 31
    cmn x0, #1
    b.ne fail

    mov w22, #'V'
    add x9, x19, #64
    ldr x10, =0x742e303030325039
    str x10, [x9]
    str xzr, [x9, #8]
    mov x10, #7
    mov x11, #2048
    stp x10, x11, [sp, #8]
    mov x10, #16
    stp x9, x10, [sp, #24]
    call9 40
    cmp x0, #6
    b.ne fail
    str xzr, [x19, #64]
    call9 40
    cmp x0, #6
    b.ne fail
    ldr x9, [x19, #64]
    ldr x10, =0x303030325039
    cmp x9, x10
    b.ne fail

    mov w22, #'M'
    mov x9, #7
    path x10, mount_path
    stp x9, x10, [sp, #8]
    stp xzr, xzr, [sp, #24]
    call9 13
    cbnz x0, fail

    mov w22, #'P'
    path x9, shared_name
    stp xzr, x9, [sp, #8]
    mov x9, #0x400000
    mov x10, #4096
    stp x9, x10, [sp, #24]
    call9 30
    cmp x0, #0x400000
    b.ne fail
    mov w9, #45
    str w9, [x0]
    path x9, self_path
    path x10, exec_argument
    stp x9, x10, [sp, #32]
    str xzr, [sp, #48]
    add x10, sp, #32
    stp x9, x10, [sp, #8]
    mov w22, #'X'
    call9 7
    b fail

after_native_exec:
    sub sp, sp, #96
    mov w22, #'K'
    mov x9, #0x400000
    ldr w9, [x9]
    cmp w9, #45
    b.ne fail
    mov w22, #'G'
    mov x9, #0x400000
    mov x10, #0
    stp x9, x10, [sp, #8]
    call9 12
    cmp x0, #0x400000
    b.ne fail
    ldr x9, =0x403000
    str x9, [sp, #16]
    call9 12
    cbnz x0, fail
    ldr x24, =0x402000
    ldr w9, [x24]
    cbnz w9, fail
    mov w9, #51
    str w9, [x24]
    mov x9, #20
    str x9, [sp, #8]
    call9 19
    tbnz x0, #63, fail
    cbz x0, resize_child
    ldr x9, =0x20040
    mov x10, #128
    stp x9, x10, [sp, #8]
    call9 47
    cmp x0, #2
    b.lt fail
    ldr x9, =0x20040
    sub x10, x0, #2
    ldrh w9, [x9, x10]
    mov w10, #0x2727
    cmp w9, w10
    b.ne fail
    ldr w9, [x24]
    cmp w9, #52
    b.ne fail
    ldr w9, [x24, #4096]
    cmp w9, #53
    b.ne fail
    mov x9, #0x400000
    ldr x10, =0x401000
    stp x9, x10, [sp, #8]
    call9 12
    cbnz x0, fail
    mov w22, #'Z'
    path x9, memory_name
    stp xzr, x9, [sp, #8]
    ldr x9, =0x401000
    mov x10, #4096
    stp x9, x10, [sp, #24]
    call9 30
    ldr x9, =0x401000
    cmp x0, x9
    b.ne fail
    ldr w9, [x0]
    cbnz w9, fail
    ldr w9, =0x528005a0
    ldr w10, =0xd65f03c0
    stp w9, w10, [x0]
    mov x24, x0
    mov x9, #8
    stp x0, x9, [sp, #8]
    mov w22, #'I'
    call9 33
    cbnz x0, fail
    blr x24
    cmp x0, #45
    b.ne fail

    mov w22, #'D'
    mov x19, #0x20000
    mov w22, #'M'
    mov x9, #48
    str x9, [sp, #8]
    call9 19
    tbnz x0, #63, fail
    cbz x0, shared_child
    mov x21, x0
    mov x9, #0x1337
    mov x10, #71
    stp x9, x10, [sp, #8]
    call9 34
    cmp x0, #72
    b.ne fail
    ldr w9, [x19]
    cmp w9, #0x6b
    b.ne fail
    add x9, x19, #32
    mov x10, #1500
    stp x9, x10, [sp, #8]
    call9 52
    cmp x0, #1
    b.ne fail
    ldr w9, [x19, #32]
    cbnz w9, fail
    add x9, x19, #64
    str x9, [sp, #8]
    call9 36
    cmp x0, x21
    b.ne fail
    ldrb w9, [x19, #75]
    cmp w9, #' '
    b.ne fail
    ldrb w9, [x19, #112]
    cbnz w9, fail

    mov w22, #'D'
    str wzr, [x19]
    mov x9, #4096
    stp x19, x9, [sp, #8]
    call9 32
    cbnz x0, fail
    ldr w9, [x19]
    cmp w9, #0xa9
    b.ne fail

    mov w22, #'L'
    mov x10, #0x10000
    mov x9, #4096
    stp x10, x9, [sp, #8]
    call9 32
    cbnz x0, fail

    mov w22, #'F'
    mov x9, #1
    path x10, success
    stp x9, x10, [sp, #8]
    mov x9, #success_len
    str x9, [sp, #24]
    call9 20
    cmp x0, #success_len
    b.ne fail

    path x9, echo
    path x10, back_to_elf
    stp x9, x10, [sp, #32]
    str xzr, [sp, #48]
    add x10, sp, #32
    stp x9, x10, [sp, #8]
    call9 7
    b fail

resize_child:
    mov w22, #'g'
    mov x9, #0x400000
    ldr x10, =0x401000
    stp x9, x10, [sp, #8]
    call9 12
    cmn x0, #1
    b.ne fail
    ldr x9, =0x404000
    str x9, [sp, #16]
    call9 12
    cbnz x0, fail
    ldr w9, [x24]
    cmp w9, #51
    b.ne fail
    mov w9, #52
    str w9, [x24]
    mov w9, #53
    str w9, [x24, #4096]
    str xzr, [sp, #8]
    call9 8
    b fail

shared_child:
    mov w9, #0x6b
    str w9, [x19]
    mov x9, #0x1337
    mov x10, #72
    stp x9, x10, [sp, #8]
    call9 34
    cmp x0, #71
    b.ne fail
    mov x9, #50
    str x9, [sp, #8]
    call9 17
    add x9, x19, #32
    mov x10, #1
    stp x9, x10, [sp, #8]
    call9 38
    cmp x0, #1
    b.ne fail
    str xzr, [sp, #8]
    call9 8
    b fail

child:
    mov w22, #'h'
    ldr w9, [x24]
    cmp w9, #42
    b.ne fail
    mov w9, #44
    str w9, [x24]
    ldr w9, [x23]
    cmp w9, #41
    b.ne fail
    mov w9, #43
    str w9, [x23, #4096]
    mov x9, #4096
    stp x23, x9, [sp, #8]
    call9 32
    cbnz x0, fail
    ldr w9, [x20]
    cmp w9, #71
    b.ne fail
    mov w9, #72
    str w9, [x20]
    str xzr, [sp, #8]
    call9 8
    b fail

note_handler:
    ldr x9, [sp, #8]
    cmp x9, x0
    b.ne fail
    cbnz x30, fail
    ldr x9, [x0, #272]
    ldr w10, =0xf2000123
    cmp x9, x10
    b.ne fail
    ldr x9, [sp, #16]
    ldr w10, [x9]
    ldr w11, =0x3a737973
    cmp w10, w11
    b.ne fail
    mov x9, #111
    str x9, [x0]
    ldr x9, [x0, #256]
    add x9, x9, #4
    str x9, [x0, #256]
    str xzr, [sp, #8]
    call9 29
    b fail

fail:
    sub sp, sp, #48
    mov x9, #1
    add x10, sp, #32
    stp x9, x10, [sp, #8]
    mov x9, #2
    str x9, [sp, #24]
    strb w22, [sp, #32]
    mov w9, #10
    strb w9, [sp, #33]
    call9 20
    path x9, failure
    str x9, [sp, #8]
    call9 8
    .inst 0

data_path:
    .asciz "/tmp/native/native-data"
patch:
    .ascii "XY"
echo:
    .asciz "/bin/echo"
back_to_elf:
    .asciz "native-exec-elf-ok"
success:
    .ascii "native-plan9-ok\n"
    .set success_len, . - success
failure:
    .asciz "native-arm64-failed"
memory_name:
    .asciz "memory"
shared_name:
    .asciz "shared"
self_path:
    .asciz "/tmp/native/native-smoke"
mount_path:
    .asciz "/tmp/version"
exec_argument:
    .asciz "exec"
