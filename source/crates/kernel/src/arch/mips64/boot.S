.set noreorder
.set noat
.option pic0

.section .text._start,"ax",@progbits
.globl _start
_start:
    di
    ehb
    dla $sp, _bootstack_top
    dla $25, kstart
    jr $25
     nop

.globl mips_ap_start
mips_ap_start:
    di
    ehb
    dla $25, mips_ap_main
    jr $25
     nop

.section .text.vectors,"ax",@progbits
.balign 4096
.globl mips_vectors
mips_vectors:
    b mips_trap_entry
     nop
    .org 0x80
    b mips_trap_entry
     nop
    .org 0x180
    b mips_trap_entry
     nop
    .org 0x200
    b mips_trap_entry
     nop

.text
mips_trap_entry:
    move $26, $sp
    mfc0 $27, $12
    andi $27, $27, 0x18
    beqz $27, 1f
     nop
    dla $sp, _mips_trap_stacks
    mfc0 $27, $15, 1
    andi $27, $27, 0x3ff
    addiu $27, $27, 1
    dsll $27, $27, 17
    daddu $sp, $sp, $27
1:
    daddiu $sp, $sp, -320
    sd $26, 232($sp)
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,28,30,31
    sd $\reg, (8*\reg)($sp)
    .endr
    sd $zero, 208($sp)
    sd $zero, 216($sp)
    dmfc0 $26, $14
    sd $26, 256($sp)
    mfc0 $26, $12
    sd $26, 264($sp)
    mfhi $26
    sd $26, 272($sp)
    mflo $26
    sd $26, 280($sp)
    mfc0 $26, $13
    sd $26, 288($sp)
    dmfc0 $26, $8
    sd $26, 296($sp)
    dmfc0 $26, $10
    sd $26, 304($sp)
    lw $26, 264($sp)
    li $27, -32
    and $26, $26, $27
    mtc0 $26, $12
    ehb
    dla $25, mips_trap
    jalr $25
     move $4, $sp
    move $4, $sp

.globl mips_resume_user
mips_resume_user:
    di
    ehb
    move $27, $4
    ld $26, 256($27)
    dmtc0 $26, $14
    ld $26, 264($27)
    ori $26, $26, 2
    mtc0 $26, $12
    ehb
    ld $26, 272($27)
    mthi $26
    ld $26, 280($27)
    mtlo $26
    .irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,28,29,30,31
    ld $\reg, (8*\reg)($27)
    .endr
    eret

.bss
.balign 16
.globl _mips_trap_stacks
_mips_trap_stacks:
    .space (16 * 131072)
