.abiversion 2
.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
    lis 1,_bootstack_top@ha
    addi 1,1,_bootstack_top@l
    li 0,0
    stdu 0,-32(1)
    lis 12,power64_boot@ha
    addi 12,12,power64_boot@l
    mtctr 12
    bctr
.size _start, .-_start

.globl power64_secondary_entry
.type power64_secondary_entry,@function
power64_secondary_entry:
    /* RTAS starts in real mode with r3 pointing to the CPU's boot record. */
    clrldi 3,3,32
    ld 1,0(3)
    ld 4,8(3)
    ld 3,16(3)
    li 0,0
    stdu 0,-32(1)
    lis 12,power64_secondary@ha
    addi 12,12,power64_secondary@l
    mtctr 12
    bctr
.size power64_secondary_entry, .-power64_secondary_entry

.text
.p2align 4
.globl power64_trap_entry
.type power64_trap_entry,@function
power64_trap_entry:
    mtspr 274,1
    mfspr 1,272
    stdu 0,-352(1)
    mfspr 0,273
    std 0,48(1)
    mfspr 0,274
    std 0,56(1)
    .irp n,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    std \n,(48+8*\n)(1)
    .endr
    mfsrr0 0
    std 0,304(1)
    mfsrr1 0
    std 0,312(1)
    mflr 0
    std 0,320(1)
    mfctr 0
    std 0,328(1)
    mfxer 0
    std 0,336(1)
    mfcr 0
    std 0,344(1)
    ld 3,0(1)
    li 0,0
    std 0,0(1)

    mfmsr 0
    ori 0,0,0x2000
    oris 0,0,0x0280
    mtmsrd 0
    isync
    mfspr 4,272
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63
    li 0,16*\n
    stxvd2x \n,4,0
    .endr
    mffs 0
    stfd 0,1024(4)
    mfvscr 0
    li 0,1040
    stvx 0,4,0
    mfspr 0,256
    std 0,1032(4)

    addi 4,1,48
    lis 12,power64_trap@ha
    addi 12,12,power64_trap@l
    mtctr 12
    bctr
.size power64_trap_entry, .-power64_trap_entry

.globl power64_return
.type power64_return,@function
power64_return:
    lfd 0,1024(4)
    mtfsf 255,0
    li 0,1040
    lvx 0,4,0
    mtvscr 0
    ld 0,1032(4)
    mtspr 256,0
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63
    li 0,16*\n
    lxvd2x \n,4,0
    .endr
    ld 0,256(3)
    mtsrr0 0
    ld 0,264(3)
    mtsrr1 0
    ld 0,272(3)
    mtlr 0
    ld 0,280(3)
    mtctr 0
    ld 0,288(3)
    mtxer 0
    ld 0,296(3)
    mtcr 0
    .irp n,0,1,2,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld \n,(8*\n)(3)
    .endr
    ld 3,24(3)
    rfid
.size power64_return, .-power64_return
