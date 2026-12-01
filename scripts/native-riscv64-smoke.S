.option norvc
.option norelax
.text
.global _start
.set success_len, 16

.macro call9 number
    li s0, \number
    ecall
.endm

.macro pwrite buffer, count
    li t0, 1
    sw t0, 8(sp)
    la t0, \buffer
    sd t0, 16(sp)
    li t0, \count
    sw t0, 24(sp)
    li t0, -1
    sd t0, 32(sp)
    call9 51
.endm

_start:
    la s11, wrong_start
    ld t0, 0(sp)
    li t1, 2
    bne t0, t1, fail
    ld t0, 16(sp)
    lwu t0, 0(t0)
    li t1, 0x64677261
    bne t0, t1, fail
    ld t0, 24(sp)
    bnez t0, fail
    lw t0, 64(s0)
    blez t0, fail

    addi sp, sp, -96
    la s11, wrong_data
    li s1, 0x2000
    lbu t0, 0(s1)
    li t1, 0xa9
    bne t0, t1, fail
    ld t0, 8(s1)
    bnez t0, fail
    li s2, 0x3000
    li t0, 0x4000
    sd t0, 8(sp)
    call9 24
    bnez s0, fail
    li t0, 0x2929
    sd t0, 0(s2)

    la s11, wrong_io
    la t0, local_path
    sd t0, 8(sp)
    sw zero, 16(sp)
    call9 14
    bltz s0, fail
    mv s3, s0
    addi t0, sp, 64
    sd t0, 8(sp)
    sw s3, 16(sp)
    li t0, 1
    sd t0, 24(sp)
    sw zero, 32(sp)
    call9 39
    bnez s0, fail
    ld t0, 64(sp)
    li t1, 1
    bne t0, t1, fail

    sw s3, 8(sp)
    addi t0, sp, 64
    sd t0, 16(sp)
    li t0, 2
    sw t0, 24(sp)
    li t0, -1
    sd t0, 32(sp)
    call9 50
    li t0, 2
    bne s0, t0, fail
    lhu t0, 64(sp)
    li t1, 0x6362
    bne t0, t1, fail

    la t0, remote_path
    sd t0, 8(sp)
    li t0, 2
    sw t0, 16(sp)
    call9 14
    bltz s0, fail
    mv s3, s0
    sw s3, 8(sp)
    la t0, remote_byte
    sd t0, 16(sp)
    li t0, 1
    sw t0, 24(sp)
    sd zero, 32(sp)
    call9 51
    li t0, 1
    bne s0, t0, fail
    sw s3, 8(sp)
    call9 4
    bnez s0, fail

    call9 53
    li t0, 1000000000000000000
    blt s0, t0, fail

    la s11, wrong_note
    la t0, note_handler
    sd t0, 8(sp)
    call9 28
    bnez s0, fail
fault:
    .word 0
after_fault:
    li t0, 12345
    bne s0, t0, fail

    la s11, wrong_child
    li t0, 16
    sw t0, 8(sp)
    call9 19
    bltz s0, fail
    beqz s0, child
    addi t0, sp, 40
    sd t0, 8(sp)
    li t0, 56
    sw t0, 16(sp)
    call9 47
    blez s0, fail
    addi t0, sp, 40
    add t1, t0, s0
    lhu t0, -2(t1)
    li t1, 0x2727
    bne t0, t1, fail
    ld t0, 0(s2)
    li t1, 0x2929
    bne t0, t1, fail

    la s11, wrong_exec
    pwrite success, success_len
    li t0, success_len
    bne s0, t0, fail
    la t0, echo
    sd t0, 8(sp)
    sd t0, 64(sp)
    la t0, back_to_elf
    sd t0, 72(sp)
    sd zero, 80(sp)
    addi t0, sp, 64
    sd t0, 16(sp)
    call9 7
    j fail

child:
    lbu t0, 0(s1)
    li t1, 0xa9
    bne t0, t1, fail
    li t0, 0x2929
    ld t1, 0(s2)
    bne t0, t1, fail
    sd zero, 0(s2)
    sd zero, 8(sp)
    call9 8
    j fail

note_handler:
    ld t0, 8(sp)
    bne t0, s0, fail
    bnez ra, fail
    ld t0, 0(s0)
    la t1, fault
    bne t0, t1, fail
    la t0, after_fault
    sd t0, 0(s0)
    li t0, 12345
    sd t0, 64(s0)
    li t0, 2
    ld t1, 272(s0)
    bne t0, t1, fail
    li t0, -1
    sd t0, 256(s0)
    sw zero, 8(sp)
    call9 29
    j fail

fail:
    addi sp, sp, -16
    sd s11, 8(sp)
    call9 8
    .word 0

local_path:  .asciz "/tmp/native-local"
remote_path: .asciz "/tmp/native/native-data"
remote_byte: .ascii "A"
echo:        .asciz "/bin/echo"
back_to_elf: .asciz "native-exec-elf-ok"
success:     .ascii "native-plan9-ok\n"
.if . - success != success_len
.error "invalid success_len"
.endif
wrong_start: .asciz "riscv64 native entry"
wrong_data:  .asciz "riscv64 native data or brk"
wrong_io:    .asciz "riscv64 native IO"
wrong_note:  .asciz "riscv64 native note"
wrong_child: .asciz "riscv64 native fork or await"
wrong_exec:  .asciz "riscv64 native exec"
