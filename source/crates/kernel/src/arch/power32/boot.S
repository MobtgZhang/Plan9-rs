.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
    lis 1,_bootstack_top@ha
    addi 1,1,_bootstack_top@l
    li 0,0
    stwu 0,-32(1)
    lis 0,0x4550
    ori 0,0,0x4150
    cmpw 6,0
    beq 1f
    b power32_boot
1:
    mr 4,7
    li 0,0x2000
    mtmsr 0
    isync
    b power32_epapr_boot
.size _start, .-_start

.globl power32_secondary_entry
.type power32_secondary_entry,@function
power32_secondary_entry:
    mr 1,3
    li 0,0
    stwu 0,-32(1)
    li 0,0x2000
    mtmsr 0
    isync
    b power32_secondary
.size power32_secondary_entry, .-power32_secondary_entry

.section .text.power32.booke,"ax",@progbits
.balign 65536
.globl booke_vectors
booke_vectors:
    .irp vector,0x200,0x200,0x300,0x400,0x500,0x600,0x700,0x800,0xc00,0xd00,0x900,0xa00,0xb00,0x1300,0x1400,0x1500
    mtspr 273,0
    li 0,\vector
    b booke_trap_entry
    nop
    .endr

.section .text.power32.trap,"ax",@progbits
.p2align 4
.globl power32_trap_entry
.type power32_trap_entry,@function
booke_trap_entry:
    mtspr 274,0
    mfctr 0
    mtspr 275,0
    b 3f

power32_trap_entry:
    /* The vector saved r0 in SPRG1, CTR in SPRG3, and put its number in r0. */
    mtspr 274,0
3:
    mfcr 0
    mtctr 0
    mfsrr1 0
    andi. 0,0,0x4000
    mr 0,1
    beq 1f
    mfspr 1,272
1:
    /* 32-byte ABI area, 304-byte SavedUserFrame, and 272-byte FP area. */
    stwu 0,-608(1)
    stw 0,44(1)
    mfspr 0,273
    stw 0,36(1)
    .irp n,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    stw \n,(36+8*\n)(1)
    .endr
    mfsrr0 0
    stw 0,292(1)
    mfsrr1 0
    stw 0,300(1)
    mflr 0
    stw 0,308(1)
    mfspr 0,275
    stw 0,316(1)
    mfxer 0
    stw 0,324(1)
    mfctr 0
    stw 0,332(1)
    li 0,0
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37
    stw 0,(32+8*\n)(1)
    .endr
    mfmsr 0
    ori 0,0,0x2000
    mtmsr 0
    isync

    lwz 0,300(1)
    andi. 0,0,0x4000
    addi 5,1,336
    beq 2f
    li 0,0
    stw 0,0(1)
    /* Keep the user FP save area above this CPU's private trap frame. */
    addi 5,1,336
2:
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    stfd \n,(8*\n)(5)
    .endr
    mffs 0
    stfd 0,256(5)
    mfspr 3,274
    addi 4,1,32
    b power32_trap
.size power32_trap_entry, .-power32_trap_entry

.text
.globl power32_return
.type power32_return,@function
power32_return:
    lfd 0,256(4)
    mtfsf 255,0
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    lfd \n,(8*\n)(4)
    .endr
    lwz 0,260(3)
    mtsrr0 0
    lwz 0,268(3)
    mtsrr1 0
    lwz 0,276(3)
    mtlr 0
    lwz 0,284(3)
    mtctr 0
    lwz 0,292(3)
    mtxer 0
    lwz 0,300(3)
    mtcr 0
    .irp n,0,1,2,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    lwz \n,(4+8*\n)(3)
    .endr
    lwz 3,28(3)
    rfi
.size power32_return, .-power32_return
