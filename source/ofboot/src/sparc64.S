.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
    sethi %hi(__stack_top), %g1
    or %g1, %lo(__stack_top), %g1
    sub %g1, 2047 + 176, %sp
    mov %o4, %o0
    call ofboot_main
     nop
1:
    ba 1b
     nop
.size _start, .-_start

.globl enter_sparc64_kernel
.type enter_sparc64_kernel,@function
enter_sparc64_kernel:
    wrpr %g0, 0x14, %pstate
    ! Align the ELF entry down to the base of its 4 MiB mapping.
    set 0x003fffff, %o4
    andn %o0, %o4, %o4
    mov 0x30, %o5
    stxa %o4, [%o5] 0x50
    stxa %o4, [%o5] 0x58
    setx 0xe000000000000075, %g1, %g2
    or %g2, %o4, %g2
    stxa %g2, [%g0] 0x54
    or %g2, 2, %g2
    stxa %g2, [%g0] 0x5c
    membar #Sync
    mov %o0, %g1
    mov %o1, %o0
    mov %o2, %o1
    jmp %g1
     mov %o3, %o2
.size enter_sparc64_kernel, .-enter_sparc64_kernel

.equ SPARC_PSTATE_IE, 2
.equ SPARC_USER_TEXT, 0x20000000
.equ SPARC_USER_DATA, 0x20002000
.equ SPARC_IMAGE_DELTA, 0x3fc00000
.equ SPARC_TRAP_BASE, 0x50000000
.equ SPARC_TRAP_DELTA, 0x10000000
.equ SPARC_IMAGE_PHYS, 0x00400000
.equ SPARC_IMMU, 0x50
.equ SPARC_IMMU_INSERT, 0x54
.equ SPARC_IMMU_DEMAP, 0x57
.equ SPARC_DMMU, 0x58
.equ SPARC_DMMU_INSERT, 0x5c
.equ SPARC_DMMU_DEMAP, 0x5f
.equ SPARC_CONTEXT, 0x08
.equ SPARC_TAG_ACCESS, 0x30
.equ SPARC_DEMAP_NUCLEUS, 0x20
.equ SPARC_TTE_VALID, 0x8000000000000000
.equ SPARC_TTE_LOCKED, 0x40
.equ SPARC_TTE_CACHE, 0x30
.equ SPARC_TTE_WRITE, 2
.equ SPARC_TTE_PRIVILEGED, 4
.equ SPARC_TTE_512K, 0x4000000000000000
.equ SPARC_TT_TIMER, 0x4e
.equ SPARC_TT_ITLB_MISS, 0x64
.equ SPARC_TT_WRITE_PROTECT, 0x6c
.equ SPARC_TT_SYSCALL, 0x16d
.equ SPARC_PROBE_ARGUMENT, 21
.equ SPARC_PROBE_RETURN, 42

.section .text.sparc_platform,"ax",@progbits
.globl sparc64_platform_probe
.type sparc64_platform_probe,@function
sparc64_platform_probe:
    save %sp, -176, %sp
    rdpr %pstate, %l0
    rdpr %pil, %l1
    rdpr %tba, %l2
    rd %tick_cmpr, %l3
    andn %l0, SPARC_PSTATE_IE, %l4
    wrpr %l4, 0, %pstate
    wrpr %g0, 13, %pil

    set sparc_probe_state, %l5
    stx %g0, [%l5 + 8]
    stx %g0, [%l5 + 16]
    rdpr %cwp, %l6
    sllx %l4, 8, %l7
    or %l6, %l7, %l7
    stx %l7, [%l5]

    or %g0, SPARC_TAG_ACCESS, %o0
    set SPARC_TRAP_BASE, %o2
    stxa %o2, [%o0] SPARC_IMMU
    stxa %o2, [%o0] SPARC_DMMU
    ! OpenBIOS may leave the DTLB full. Keep all probe mappings resident until
    ! the explicit page demaps in sparc_probe_finish.
    setx SPARC_TTE_VALID | SPARC_TTE_512K | SPARC_IMAGE_PHYS | SPARC_TTE_CACHE | SPARC_TTE_PRIVILEGED | SPARC_TTE_LOCKED, %o3, %o4
    stxa %o4, [%g0] SPARC_IMMU_INSERT
    or %o4, SPARC_TTE_WRITE, %o4
    stxa %o4, [%g0] SPARC_DMMU_INSERT
    membar #Sync
    set sparc_trap_table + SPARC_TRAP_DELTA, %l6
    wrpr %l6, 0, %tba

    or %g0, SPARC_CONTEXT, %o0
    ldxa [%o0] SPARC_DMMU, %o1
    or %g0, SPARC_TAG_ACCESS, %o0
    set SPARC_USER_TEXT, %o2
    or %o1, %o2, %o2
    stxa %o2, [%o0] SPARC_IMMU
    stxa %o2, [%o0] SPARC_DMMU
    set sparc_probe_user, %o3
    set SPARC_IMAGE_DELTA, %o4
    sub %o3, %o4, %o3
    setx SPARC_TTE_VALID | SPARC_TTE_CACHE | SPARC_TTE_LOCKED, %o5, %o4
    or %o3, %o4, %o3
    stxa %o3, [%g0] SPARC_IMMU_INSERT
    stxa %o3, [%g0] SPARC_DMMU_INSERT

    set SPARC_USER_DATA, %o2
    or %o1, %o2, %o2
    stxa %o2, [%o0] SPARC_DMMU
    set sparc_probe_data, %o3
    set SPARC_IMAGE_DELTA, %o5
    sub %o3, %o5, %o3
    or %o3, %o4, %o3
    or %o3, SPARC_TTE_WRITE, %o3
    stxa %o3, [%g0] SPARC_DMMU_INSERT
    membar #Sync

    rd %tick, %o0
    sllx %o0, 1, %o0
    srlx %o0, 1, %o0
    add %o0, %i0, %o1
    wr %g0, 1, %clear_softint
    wr %o1, 0, %tick_cmpr
    wrpr %l4, SPARC_PSTATE_IE, %pstate
1:
    ldx [%l5 + 8], %o2
    brnz,pn %o2, 2f
     rd %tick, %o2
    sllx %o2, 1, %o2
    srlx %o2, 1, %o2
    sub %o2, %o0, %o2
    sllx %i0, 7, %o3
    cmp %o2, %o3
    blu,pt %xcc, 1b
     nop
    ba sparc_probe_finish
     mov -1, %o0
2:
    wrpr %l4, 0, %pstate
    ldx [%l5 + 16], %o0
    brnz,pn %o0, sparc_probe_finish
     nop
    set SPARC_USER_TEXT, %o1
    wrpr %g0, 1, %tl
    wrpr %o1, 0, %tpc
    add %o1, 4, %o1
    wrpr %o1, 0, %tnpc
    and %l7, 31, %o2
    wrpr %o2, 0, %tstate
    mov SPARC_PROBE_ARGUMENT, %o0
    retry

sparc_probe_finish:
    wrpr %l4, 0, %pstate
    wrpr %l2, 0, %tba
    set SPARC_TRAP_BASE | SPARC_DEMAP_NUCLEUS, %o1
    stxa %g0, [%o1] SPARC_IMMU_DEMAP
    stxa %g0, [%o1] SPARC_DMMU_DEMAP
    set SPARC_USER_TEXT, %o1
    stxa %g0, [%o1] SPARC_IMMU_DEMAP
    stxa %g0, [%o1] SPARC_DMMU_DEMAP
    set SPARC_USER_DATA, %o1
    stxa %g0, [%o1] SPARC_DMMU_DEMAP
    membar #Sync
    wr %g0, 1, %clear_softint
    wr %l3, 0, %tick_cmpr
    wrpr %l1, 0, %pil
    wrpr %l0, 0, %pstate
    ret
     restore %o0, 0, %o0
.size sparc64_platform_probe, .-sparc64_platform_probe

.section .sparc_traps,"ax",@progbits
.macro sparc_vector handler
    sethi %hi(\handler + SPARC_TRAP_DELTA), %g1
    jmp %g1 + %lo(\handler + SPARC_TRAP_DELTA)
     nop
    .skip 20
.endm
sparc_trap_table:
    .rept 512
    sparc_vector sparc_probe_trap
    .endr
    .rept 512
    sparc_vector sparc_probe_nested
    .endr

.section .text.sparc_platform,"ax",@progbits
sparc_probe_trap:
    rdpr %tt, %g1
    cmp %g1, SPARC_TT_TIMER
    be,pn %xcc, sparc_probe_timer
     sethi %hi(sparc_probe_state + SPARC_TRAP_DELTA), %g2
    cmp %g1, SPARC_TT_SYSCALL
    be,pn %xcc, sparc_probe_syscall
     or %g2, %lo(sparc_probe_state + SPARC_TRAP_DELTA), %g2
    cmp %g1, SPARC_TT_WRITE_PROTECT
    be,pn %xcc, sparc_probe_readonly
     nop
    cmp %g1, SPARC_TT_ITLB_MISS
    be,pn %xcc, sparc_probe_noexec
     nop
    ba sparc_probe_unexpected
     nop

sparc_probe_timer:
    setx 0x8000000000000000, %g3, %g4
    wr %g4, 0, %tick_cmpr
    wr %g0, 1, %clear_softint
    or %g2, %lo(sparc_probe_state + SPARC_TRAP_DELTA), %g2
    mov 1, %g3
    stx %g3, [%g2 + 8]
    retry

sparc_probe_syscall:
    cmp %o0, SPARC_PROBE_ARGUMENT
    bne,pn %xcc, sparc_probe_exit
     nop
    sllx %o0, 1, %o0
    done

sparc_probe_readonly:
    or %o2, 1, %o2
    done

sparc_probe_noexec:
    or %o2, 2, %o2
    wrpr %o3, 0, %tpc
    add %o3, 4, %o3
    wrpr %o3, 0, %tnpc
    retry

sparc_probe_unexpected:
    rdpr %tstate, %g3
    andcc %g3, 0x400, %g0
    be,pn %xcc, sparc_probe_exit
     neg %g1, %o0
    stx %o0, [%g2 + 16]
    stx %g1, [%g2 + 8]
    done

sparc_probe_exit:
    ldx [%g2], %g3
    wrpr %g3, 0, %tstate
    set sparc_probe_finish, %g3
    wrpr %g3, 0, %tnpc
    done

sparc_probe_nested:
    ba sparc_probe_nested
     nop

.section .sparc_user_text,"ax",@progbits
sparc_probe_user:
    ta 0x6d
    cmp %o0, SPARC_PROBE_RETURN
    bne,pn %xcc, 3f
     clr %o2
    set SPARC_USER_DATA, %o1
    stx %o0, [%o1]
    ldx [%o1], %o4
    cmp %o0, %o4
    bne,pn %xcc, 3f
     sethi %hi(SPARC_USER_TEXT), %o4
    stx %g0, [%o4]
    set SPARC_USER_TEXT + (4f - sparc_probe_user), %o3
    jmp %o1
     nop
4:
    cmp %o2, 3
    bne,pn %xcc, 3f
     nop
    ta 0x6d
3:
    mov -2, %o0
    ta 0x6d

.section .sparc_user_data,"aw",@progbits
sparc_probe_data:
    .skip 0x2000

.section .bss.sparc_probe,"aw",@nobits
.balign 8
sparc_probe_state:
    .skip 24
