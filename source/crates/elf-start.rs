use core::arch::global_asm;

// ---------------------------------------------------------------------------
// crt0: the kernel jumps to `_start` with the SysV argument stack.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    mov     rdi, qword ptr [rsp]        # argc
    lea     rsi, [rsp + 8]              # argv
    call    cmd_main
    # cmd_main returned an exit status in eax -> exits(status)
    mov     rdi, rax
    mov     rax, 2                      # SYS_EXITS
    int     0x80
.halt:
    hlt
    jmp     .halt
    .size _start, . - _start
"#
);

#[cfg(target_arch = "x86")]
global_asm!(
    ".section .text.start,\"ax\",@progbits",
    ".global _start",
    ".type _start,@function",
    "_start:",
    "mov eax, [esp]",
    "lea edx, [esp + 4]",
    "and esp, -16",
    "push 0",
    "push edx",
    "push 0",
    "push eax",
    "call cmd_main",
    "cdq",
    "sub esp, 48",
    "mov [esp], eax",
    "mov [esp + 4], edx",
    "mov eax, 2",
    "mov edx, esp",
    "int 0x40",
    "ud2",
    ".size _start, . - _start",
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    ldr     x0, [sp]                    /* argc */
    add     x1, sp, #8                  /* argv */
    bl      cmd_main
    /* exit status in x0 -> exits(status) */
    mov     x19, x0
    mov     x8, #2                      /* SYS_EXITS */
    svc     #0
.halt_a64:
    wfi
    b       .halt_a64
    .size _start, . - _start
"#
);

#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    ld      a0, 0(sp)                   /* argc */
    addi    a1, sp, 8                   /* argv */
    call    cmd_main
    /* exit status in a0 -> exits(status) */
    li      a7, 2                       /* SYS_EXITS */
    ecall
.halt_rv64:
    wfi
    j       .halt_rv64
    .size _start, . - _start
"#
);

#[cfg(target_arch = "loongarch64")]
global_asm!(
    r#"
    .section .text.start, "ax", @progbits
    .global _start
    .type _start, @function
_start:
    ld.d    $a0, $sp, 0                 /* argc */
    addi.d  $a1, $sp, 8                 /* argv */
    bl      cmd_main
    /* exit status in a0 -> exits(status) */
    li.d    $a7, 2                      /* SYS_EXITS */
    syscall 0x0                         /* Plan 9 syscall gate (ECODE=SYS) */
.halt_la:
    b       .halt_la
    .size _start, . - _start
"#
);

#[cfg(target_arch = "mips64")]
global_asm!(
    r#"
    .set push
    .set noreorder
    .option pic0
    .section .text.start,"ax",@progbits
    .globl _start
    .type _start, @function
_start:
    ld $4, 0($sp)
    daddiu $5, $sp, 8
    dla $25, cmd_main
    jalr $25
     nop
    move $4, $2
    li $2, 2
    syscall
1:
    b 1b
     nop
    .size _start, . - _start
    .set pop
"#
);

#[cfg(target_arch = "powerpc64")]
global_asm!(
    ".abiversion 2",
    ".section .text.start,\"ax\",@progbits",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "lis 2,.TOC.@ha",
    "addi 2,2,.TOC.@l",
    "ld 3,0(1)",
    "addi 4,1,8",
    "li 0,0",
    "stdu 0,-32(1)",
    "bl cmd_main",
    "nop",
    "extsw 3,3",
    "li 0,2",
    "sc",
    "1: b 1b",
    ".size _start, .-_start",
);

#[cfg(target_arch = "powerpc")]
global_asm!(
    ".section .text.start,\"ax\",@progbits",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    // cmd_main takes two u64 arguments. Pass the ELF32 stack values in
    // the low words of the big-endian r3:r4 and r5:r6 argument pairs.
    "li 3,0",
    "lwz 4,0(1)",
    "li 5,0",
    "addi 6,1,4",
    "li 0,0",
    "stwu 0,-16(1)",
    "bl cmd_main",
    "b {exit}",
    ".size _start, .-_start",
    exit = sym power32_elf_exit,
);

#[cfg(target_arch = "powerpc")]
extern "C" fn power32_elf_exit(status: i32) -> ! {
    plan9_libsys::exit(status)
}

#[cfg(target_arch = "sparc64")]
global_asm!(
    ".section .text.start,\"ax\",@progbits",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "ldx [%sp + 2047], %o0",
    "add %sp, 2047 + 8, %o1",
    "sub %sp, 176, %sp",
    "call cmd_main",
    " nop",
    "sra %o0, 0, %o0",
    "mov 2, %g1",
    "ta 0x6d",
    "1: ba 1b",
    " nop",
    ".size _start, .-_start",
);
