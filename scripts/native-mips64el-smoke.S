.set noreorder
.set noat
.option pic0
.text
.globl _start
.equ success_len, 16

.macro call9 number
    daddiu $sp, $sp, 8
    li $1, \number
    syscall
    daddiu $sp, $sp, -8
.endm

_start:
    dla $23, wrong_start
    lwu $8, 4($sp)
    li $9, 2
    bne $8, $9, fail
     nop
    ld $8, 16($sp)
    lwu $8, 0($8)
    li $9, 0x64677261
    bne $8, $9, fail
     nop
    ld $8, 24($sp)
    bnez $8, fail
     nop
    lw $8, 64($1)
    blez $8, fail
     nop

    daddiu $sp, $sp, -144
    dla $23, wrong_data
    li $16, 0x8000
    lbu $8, 0($16)
    li $9, 0xa9
    bne $8, $9, fail
     nop
    ld $8, 8($16)
    bnez $8, fail
     nop
    li $17, 0x9000
    li $8, 0xa000
    sd $8, 8($sp)
    call9 24
    bnez $1, fail
     nop
    li $8, 0x2929
    sd $8, 0($17)

    dla $23, wrong_io
    dla $8, remote_path
    sd $8, 8($sp)
    li $8, 2
    sd $8, 16($sp)
    call9 14
    bltz $1, fail
     nop
    move $18, $1

    daddiu $8, $sp, 64
    sd $8, 8($sp)
    sd $18, 16($sp)
    li $8, 1
    sd $8, 24($sp)
    sd $zero, 32($sp)
    call9 39
    bnez $1, fail
     nop
    ld $8, 64($sp)
    li $9, 1
    bne $8, $9, fail
     nop

    sd $18, 8($sp)
    daddiu $8, $sp, 64
    sd $8, 16($sp)
    li $8, 2
    sd $8, 24($sp)
    li $8, -1
    sd $8, 32($sp)
    call9 50
    li $8, 2
    bne $1, $8, fail
     nop
    lhu $8, 64($sp)
    li $9, 0x6362
    bne $8, $9, fail
     nop

    sd $18, 8($sp)
    dla $8, remote_byte
    sd $8, 16($sp)
    li $8, 1
    sd $8, 24($sp)
    sd $zero, 32($sp)
    call9 51
    li $8, 1
    bne $1, $8, fail
     nop
    sd $18, 8($sp)
    call9 4
    bnez $1, fail
     nop

    daddiu $8, $sp, 64
    sd $8, 8($sp)
    call9 53
    bnez $1, fail
     nop
    ld $8, 64($sp)
    dli $9, 1000000000000000000
    slt $8, $8, $9
    bnez $8, fail
     nop

    dla $23, wrong_note
    dla $8, note_handler
    sd $8, 8($sp)
    call9 28
    bnez $1, fail
     nop
fault:
    break 0
after_fault:
    li $8, 12345
    bne $1, $8, fail
     nop

    dla $23, wrong_fork
    li $8, 16
    sd $8, 8($sp)
    call9 19
    bltz $1, fail
     nop
    beqz $1, child
     nop
    daddiu $8, $sp, 64
    sd $8, 8($sp)
    li $8, 80
    sd $8, 16($sp)
    call9 47
    blez $1, fail
     nop
    daddiu $8, $sp, 64
    daddu $8, $8, $1
    lbu $9, -1($8)
    lbu $8, -2($8)
    li $10, 39
    bne $9, $10, fail
     nop
    bne $8, $10, fail
     nop
    ld $8, 0($17)
    li $9, 0x2929
    bne $8, $9, fail
     nop

    dla $23, wrong_exec
    li $8, 1
    sd $8, 8($sp)
    dla $8, success
    sd $8, 16($sp)
    li $8, success_len
    sd $8, 24($sp)
    li $8, -1
    sd $8, 32($sp)
    call9 51
    li $8, success_len
    bne $1, $8, fail
     nop
    dla $8, echo
    sd $8, 8($sp)
    sd $8, 64($sp)
    dla $8, back_to_elf
    sd $8, 72($sp)
    sd $zero, 80($sp)
    daddiu $8, $sp, 64
    sd $8, 16($sp)
    call9 7
    b fail
     nop

child:
    ld $8, 0($17)
    li $9, 0x2929
    bne $8, $9, fail
     nop
    sd $zero, 0($17)
    sd $zero, 8($sp)
    call9 8
    b fail
     nop

note_handler:
    ld $8, 8($sp)
    bne $1, $8, fail
     nop
    ld $8, 8($1)
    dla $9, fault
    bne $8, $9, fail
     nop
    ld $8, 24($1)
    andi $8, $8, 0x7c
    li $9, 9 << 2
    bne $8, $9, fail
     nop
    dla $8, after_fault
    sd $8, 8($1)
    li $8, 12345
    sd $8, 296($1)
    sd $zero, 8($sp)
    call9 29

fail:
    sd $23, 8($sp)
    call9 8
    break 0

remote_path: .asciz "/tmp/native/native-data"
remote_byte: .ascii "A"
echo:        .asciz "/bin/echo"
back_to_elf: .asciz "native-exec-elf-ok"
success:     .ascii "native-plan9-ok\n"
.if . - success != success_len
.error "invalid success_len"
.endif
wrong_start: .asciz "mips64 native entry"
wrong_data:  .asciz "mips64 native data or brk"
wrong_io:    .asciz "mips64 native IO"
wrong_note:  .asciz "mips64 native note"
wrong_fork:  .asciz "mips64 native fork or await"
wrong_exec:  .asciz "mips64 native exec"
