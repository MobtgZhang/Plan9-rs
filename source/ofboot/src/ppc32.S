.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
    lis 1,__stack_top@ha
    addi 1,1,__stack_top@l
    li 0,0
    stwu 0,-32(1)
    /* OpenBIOS uses r3/r4 for the RAM root address/size and r5 for the client. */
    b ofboot_main
.size _start, .-_start

.text
.globl enter_power32_kernel
.type enter_power32_kernel,@function
/* r3: entry, r4: boot info, r5: console I/O, r6: timebase frequency,
   r7/r8: ATA register windows, r9: PMU register window. */
enter_power32_kernel:
    mtctr 3
    mr 3,4
    mr 4,5
    mr 5,6
    mr 6,7
    mr 7,8
    mr 8,9
    sync
    li 0,0x2000
    mtmsr 0
    isync
    bctr
.size enter_power32_kernel, .-enter_power32_kernel
