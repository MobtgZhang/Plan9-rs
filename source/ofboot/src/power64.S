.abiversion 2
.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
    li 0,1
    sldi 0,0,63
    mfmsr 12
    or 12,12,0
    oris 12,12,0x0280
    mtmsrd 12
    isync
    lis 1,__stack_top@ha
    addi 1,1,__stack_top@l
    li 0,0
    stdu 0,-32(1)
    mr 3,5
    lis 12,ofboot_main@ha
    addi 12,12,ofboot_main@l
    mtctr 12
    bctr
.size _start, .-_start

.text
.globl enter_power64_kernel
.type enter_power64_kernel,@function
enter_power64_kernel:
    mtctr 3
    mr 3,4
    mr 4,5
    mr 5,6
    li 11,0
    ori 11,11,0x8030
    mfmsr 0
    andc 0,0,11
    mtmsrd 0
    isync
    bctr
.size enter_power64_kernel, .-enter_power64_kernel
