.text
.globl _start
.hidden init_main
_start:
#if defined(__x86_64__)
    mov %rsp, %rdi
    call init_main
#elif defined(__i386__)
    mov %esp, %eax
    sub $12, %esp
    push %eax
    call init_main
#elif defined(__aarch64__)
    mov x0, sp
    bl init_main
#elif defined(__riscv)
    mv a0, sp
    call init_main
#elif defined(__loongarch64)
    or $a0, $sp, $zero
    bl init_main
#elif defined(__mips__)
    .set noreorder
    .cpsetup $25, $24, _start
    ld $25, %got_disp(init_main)($gp)
    jalr $25
     move $4, $sp
#elif defined(__powerpc64__)
    .abiversion 2
    bl 1f
1:  mflr 12
    addis 12,12,(init_main-1b)@ha
    addi 12,12,(init_main-1b)@l
    mr 3,1
    stdu 1,-32(1)
    mtctr 12
    bctrl
#elif defined(__powerpc__)
    mr 3,1
    stwu 1,-16(1)
    bl init_main
#elif defined(__sparc__)
    add %sp, 2047, %o0
    sub %sp, 176, %sp
    call init_main
     nop
#endif
