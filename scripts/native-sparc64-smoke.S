.text
.globl _start

.macro call_native number, first
    stw \first, [%g1 + 4]
    mov \number, %g7
    ta 0
.endm

.macro stage message
    set \message, %l7
.endm

_start:
    stage stage_tos
    lduw [%g7 + 48], %l0
    brz %l0, fail
     nop
    stage stage_args
    lduw [%g1], %l0
    cmp %l0, 2
    bne fail
     lduw [%g1 + 8], %l0
    ldub [%l0], %l1
    cmp %l1, 'a'
    bne fail
     ldub [%l0 + 1], %l1
    cmp %l1, 'r'
    bne fail
     ldub [%l0 + 2], %l1
    cmp %l1, 'g'
    bne fail
     ldub [%l0 + 3], %l1
    cmp %l1, 'd'
    bne fail
     sub %g1, 256, %g1

    stage stage_note
    set note_handler, %l0
    call_native 28, %l0
    brnz %g7, fail
     nop
    ta 1
    ba fail
     nop
after_trap:
    stage stage_segment
    set 0x4000, %l0
    ldub [%l0], %l1
    cmp %l1, 0xa9
    bne fail
     mov 0x5a, %l1
    stb %l1, [%l0]
    set 0x2000, %l1
    stw %l1, [%g1 + 8]
    call_native 32, %l0
    brnz %g7, fail
     nop
    ldub [%l0], %l1
    cmp %l1, 0xa9
    bne fail
     nop
    set 0x2000, %l0
    set 0x2000, %l1
    stw %l1, [%g1 + 8]
    call_native 32, %l0
    brnz %g7, fail
     nop

    stage stage_seek
    set path_data, %l0
    stw %g0, [%g1 + 8]
    call_native 14, %l0
    cmp %g7, 0
    bl fail
     mov %g7, %l2
    stw %l2, [%g1 + 8]
    mov 1, %l1
    stw %l1, [%g1 + 12]
    mov 3, %l1
    stw %l1, [%g1 + 16]
    stw %g0, [%g1 + 20]
    add %g1, 96, %l0
    call_native 39, %l0
    brnz %g7, fail
     ldx [%g1 + 96], %l0
    mov 1, %l1
    sllx %l1, 32, %l1
    or %l1, 3, %l1
    cmp %l0, %l1
    bne %xcc, fail
     nop
    add %g1, 96, %l0
    stw %l0, [%g1 + 8]
    mov 1, %l1
    stw %l1, [%g1 + 12]
    stw %g0, [%g1 + 16]
    stw %l1, [%g1 + 20]
    call_native 50, %l2
    cmp %g7, 1
    bne fail
     ldub [%g1 + 96], %l0
    cmp %l0, 'b'
    bne fail
     nop

    stage stage_fork
    mov 16, %l0
    call_native 19, %l0
    cmp %g7, 0
    bl fail
     nop
    be child
     nop
    mov 128, %l0
    stw %l0, [%g1 + 8]
    add %g1, 96, %l0
    call_native 47, %l0
    cmp %g7, 0
    ble fail
     add %g1, 95, %l0
    ldub [%l0 + %g7], %l0
    cmp %l0, 39
    bne fail
     set 0x4000, %l0
    ldub [%l0], %l1
    cmp %l1, 0xa9
    bne fail
     nop

    stage stage_rfmem
    mov 48, %l0
    call_native 19, %l0
    cmp %g7, 0
    bl fail
     nop
    be shared_child
     mov 71, %l1
    mov %g7, %l3
    stw %l1, [%g1 + 8]
    set 0x1337, %l0
    call_native 34, %l0
    cmp %g7, 72
    bne fail
     set 0x4000, %l0
    ldub [%l0], %l1
    cmp %l1, 0x6b
    bne fail
     mov 1500, %l1
    stw %l1, [%g1 + 8]
    set 0x4020, %l0
    call_native 52, %l0
    cmp %g7, 1
    bne fail
     lduw [%l0], %l1
    brnz %l1, fail
     nop
    add %g1, 96, %l0
    call_native 36, %l0
    cmp %g7, %l3
    bne fail
     ldub [%l0 + 11], %l1
    cmp %l1, ' '
    bne fail
     ldub [%l0 + 48], %l1
    brnz %l1, fail
     nop

    stage stage_nsec
    add %g1, 96, %l0
    stx %g0, [%l0]
    call_native 53, %l0
    brnz %g7, fail
     ldx [%g1 + 96], %l0
    brz %l0, fail
     nop

    stage stage_exec
    mov 1, %l0
    set success, %l1
    stw %l1, [%g1 + 8]
    mov success_end - success, %l1
    stw %l1, [%g1 + 12]
    call_native 20, %l0
    cmp %g7, success_end - success
    bne fail
     nop
    set path_echo, %l0
    stw %l0, [%g1 + 96]
    set elf_result, %l1
    stw %l1, [%g1 + 100]
    stw %g0, [%g1 + 104]
    add %g1, 96, %l1
    stw %l1, [%g1 + 8]
    call_native 7, %l0
    ba fail
     nop

note_handler:
    lduw [%g1 + 4], %l0
    cmp %g7, %l0
    bne fail
     lduw [%l0 + 132], %l1
    cmp %l1, 0x101
    bne fail
     lduw [%g1 + 8], %l1
    ldub [%l1], %l1
    cmp %l1, 's'
    bne fail
     nop
    set after_trap, %l1
    stw %l1, [%l0 + 144]
    add %l1, 4, %l1
    stw %l1, [%l0 + 140]
    call_native 29, %g0
    ba fail
     nop

child:
    set 0x4000, %l0
    mov 0x5a, %l1
    stb %l1, [%l0]
    call_native 8, %g0

shared_child:
    set 0x4000, %l0
    mov 0x6b, %l1
    stb %l1, [%l0]
    mov 72, %l1
    stw %l1, [%g1 + 8]
    set 0x1337, %l0
    call_native 34, %l0
    cmp %g7, 71
    bne fail
     mov 50, %l0
    call_native 17, %l0
    mov 1, %l1
    stw %l1, [%g1 + 8]
    set 0x4020, %l0
    call_native 38, %l0
    cmp %g7, 1
    bne fail
     nop
    call_native 8, %g0

fail:
    call_native 8, %l7
    ba fail
     nop

path_data:
    .asciz "/tmp/native-data"
path_echo:
    .asciz "/bin/echo"
elf_result:
    .asciz "native-exec-elf-ok"
success:
    .ascii "native-plan9-ok\n"
success_end:
stage_tos:
    .asciz "SPARC64 native Tos"
stage_args:
    .asciz "SPARC64 native arguments"
stage_note:
    .asciz "SPARC64 native note frame"
stage_segment:
    .asciz "SPARC64 native segment reload"
stage_seek:
    .asciz "SPARC64 native seek and pread"
stage_fork:
    .asciz "SPARC64 native fork and await"
stage_rfmem:
    .asciz "SPARC64 native RFMEM and rendezvous"
stage_nsec:
    .asciz "SPARC64 native nsec"
stage_exec:
    .asciz "SPARC64 native write and exec"
