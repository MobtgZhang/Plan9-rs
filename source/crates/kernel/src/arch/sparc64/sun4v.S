! UltraSPARC T1 sun4v uses a hypervisor-owned TLB and a per-CPU fault area.
.equ SUN4V_MMU, 0x21
.equ SUN4V_SCRATCH, 0x20
.equ SUN4V_FAULT_I_ADDR, 0x08
.equ SUN4V_FAULT_D_ADDR, 0x48
.equ SUN4V_REFILL_ARGS, 0x80
.equ SUN4V_FRAME, 0xa0
.equ SUN4V_AREA_SHIFT, 9
.equ SUN4V_MAX_CPUS, 32

.macro sun4v_reset
    wrpr %g0, SPARC_PRIV, %pstate
    wrpr %g0, 0, %tl
    wrpr %g0, 0, %gl
    wrpr %g0, 0, %wstate
    reset_windows 1
.endm

! %o4 is the kernel real address; the CPU id and stack top are globals.
.macro sun4v_setup id, stack
    set _kernel_start, %g1
    sub %o4, %g1, %g5
    sllx \id, SUN4V_AREA_SHIFT, %g2
    set sparc_sun4v_boot_area, %g1
    add %g1, %g2, %g1
    add %g1, %g5, %o0
    stxa %o0, [%g0] SUN4V_SCRATCH
    mov 0x26, %o5
    ta 0x80
    brnz,pn %o0, sparc_sun4v_halt
     nop
    sllx \id, SUN4V_AREA_SHIFT, %g2
    set sparc_sun4v_boot_area + SUN4V_FRAME, %g1
    add %g1, %g2, %g1
    mov 24, %g2
    stxa %g1, [%g2] SUN4V_SCRATCH
    mov 8, %g2
    stxa \id, [%g2] SUN4V_SCRATCH
    stxa %g0, [%g2] SUN4V_MMU
    mov 16, %g2
    stxa %g0, [%g2] SUN4V_SCRATCH
    mov SPARC_USER_CONTEXT, %g1
    stxa %g1, [%g2] SUN4V_MMU
    mov 48, %g2
    stxa \stack, [%g2] SUN4V_SCRATCH
    set sparc_sun4v_vectors, %g1
    wrpr %g1, 0, %tba
    membar #Sync
    wrpr %g0, 13, %pil
    wr %g0, 4, %fprs
.endm

.section .text.entry,"ax",@progbits
.globl sparc_sun4v_entry
.type sparc_sun4v_entry,@function
! The loader maps the 4 MiB kernel image at 0x02000000 in context zero.
! %o0: handoff VA; %o1: stick frequency; %o2/%o3: RAM range.
! %o4: kernel RA; %o5: CPU count.
sparc_sun4v_entry:
    sun4v_reset
    mov %o0, %g3
    mov %o1, %g4
    mov %o5, %g6
    set sparc_sun4v_ram_start, %g1
    stx %o2, [%g1]
    set sparc_sun4v_ram_end, %g1
    stx %o3, [%g1]
    set _sparc_trap_top, %g7
    sun4v_setup %g0, %g7
    set _bootstack_top, %sp
    sub %sp, SPARC_BIAS + 176, %sp
    mov %g3, %o0
    mov %g4, %o1
    call sparc_sun4v_boot
     mov %g6, %o2
.size sparc_sun4v_entry, .-sparc_sun4v_entry

.globl sparc_sun4v_secondary_entry
.type sparc_sun4v_secondary_entry,@function
! The firmware trampoline passes the logical CPU id in %o0 and kernel RA in %o4.
sparc_sun4v_secondary_entry:
    sun4v_reset
    mov %o0, %g3
    cmp %g3, SUN4V_MAX_CPUS
    bgeu,pn %xcc, sparc_sun4v_halt
     sllx %g3, 3, %g2
    set sparc_sun4v_stack_tops, %g1
    add %g1, %g2, %g1
1:
    ldx [%g1], %g4
    brz,pt %g4, 1b
     nop
    membar #LoadLoad | #LoadStore
    sun4v_setup %g3, %g4
    call sparc_sun4v_secondary
     sub %g4, SPARC_BIAS + 176, %sp
.size sparc_sun4v_secondary_entry, .-sparc_sun4v_secondary_entry

sparc_sun4v_halt:
    ba sparc_sun4v_halt
     nop

.section .sparc_sun4v_traps,"ax",@progbits
sparc_sun4v_vectors:
.set slot, 0
.rept 1024
    .if (slot & 511) == 0x64
        vector sparc_sun4v_imiss
    .elseif (slot & 511) == 0x68
        vector sparc_sun4v_dmiss
    .elseif (slot & 511) == 0x24
        vector sparc_cleanwin
    .elseif (slot & 511) == 0x80
        vector sparc_spill
    .elseif (slot & 511) == 0x84
        vector sparc_sun4v_user_spill
    .elseif (slot & 511) == 0xc0
        vector sparc_fill
    .elseif (slot & 511) == 0xc4
        vector sparc_sun4v_user_fill
    .else
        vector sparc_sun4v_trap_entry
    .endif
    .set slot, slot + 1
.endr

.section .text.sparc_trap,"ax",@progbits

! Translate %g2 to a user page in %g4, with its flags in %g7.
.macro user_page fail
    brz,pn %g2, \fail
     sethi %hi(0x01000000), %g1
    cmp %g2, %g1
    blu,pn %xcc, 1f
     srlx %g2, 30, %g3
    cmp %g3, 1
    bne,pn %xcc, \fail
     nop
1:
    mov 16, %g1
    ldxa [%g1] SUN4V_SCRATCH, %g4
    brz,pn %g4, \fail
     nop
    .irp shift,40,31,22,13
        srlx %g2, \shift, %g3
        and %g3, 511, %g3
        sllx %g3, 3, %g3
        add %g4, %g3, %g3
        ldxa [%g3] 0x14, %g7
        btst 1, %g7
        bz,pn %xcc, \fail
         sllx %g7, 12, %g4
        srlx %g4, 25, %g4
        sllx %g4, 13, %g4
    .endr
    btst 4, %g7
    bz,pn %xcc, \fail
     nop
.endm

! A flushw on syscall entry can spill at TL=2. A TLB miss here would
! exceed the guest trap levels, so access the stack through its real pages.
! Validate both pages before touching the window, even for a split frame.
.macro sun4v_window name, write
\name:
    add %sp, SPARC_BIAS, %g2
    btst 7, %g2
    bnz,pn %xcc, 9f
     nop
    user_page 9f
    .if \write
        btst 2, %g7
        bz,pn %xcc, 9f
         nop
    .endif
    sllx %g2, 51, %g3
    srlx %g3, 51, %g3
    add %g4, %g3, %g5
    add %g3, 127, %g1
    srlx %g1, 13, %g1
    brz,pt %g1, 2f
     nop
    srlx %g2, 13, %g2
    sllx %g2, 13, %g2
    sethi %hi(8192), %g1
    add %g2, %g1, %g2
    user_page 9f
    .if \write
        btst 2, %g7
        bz,pn %xcc, 9f
         nop
    .endif
    add %sp, SPARC_BIAS, %g2
    sllx %g2, 51, %g3
    srlx %g3, 51, %g3
    sethi %hi(8192), %g2
    sub %g2, %g3, %g2
    ba 3f
     sub %g4, %g2, %g6
2:
    mov 128, %g2
    mov %g5, %g6
3:
    .set window_offset, 0
    .irp reg,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        cmp %g2, window_offset
        add %g5, window_offset, %g1
        add %g6, window_offset, %g3
        movleu %xcc, %g3, %g1
        .if \write
            stxa %\reg, [%g1] 0x14
        .else
            ldxa [%g1] 0x14, %\reg
        .endif
        .set window_offset, window_offset + 8
    .endr
    .if \write
        membar #StoreStore
        saved
    .else
        restored
    .endif
    retry
9:
    mov %g2, %g4
    ba sparc_sun4v_window_fault
     mov \write, %g3
.endm
sun4v_window sparc_sun4v_user_spill, 1
sun4v_window sparc_sun4v_user_fill, 0

.macro sun4v_refill name, fault, flags, instruction
\name:
    ldxa [%g0] SUN4V_SCRATCH, %g1
    mov \fault, %g2
    ldxa [%g1 + %g2] 0x14, %g2
    add %g1, \fault + 8, %g1
    ldxa [%g1] 0x14, %g5
    srlx %g2, 13, %g2
    sllx %g2, 13, %g2
    cmp %g5, SPARC_USER_CONTEXT
    be,pn %xcc, 1f
     nop
    brnz,pn %g5, sparc_sun4v_trap_entry
     nop
    rdpr %tstate, %g4
    btst 0x400, %g4
    bz,pn %xcc, sparc_sun4v_trap_entry
     set sparc_sun4v_ram_start, %g1
    ldx [%g1], %g4
    cmp %g2, %g4
    blu,pn %xcc, sparc_sun4v_trap_entry
     set sparc_sun4v_ram_end, %g1
    ldx [%g1], %g4
    cmp %g2, %g4
    bgeu,pn %xcc, sparc_sun4v_trap_entry
     nop
    srlx %g2, 22, %g2
    sllx %g2, 22, %g2
    setx 0x80000000000007c3, %g1, %g3
    ba 3f
     or %g2, %g3, %g3
1:
    user_page sparc_sun4v_trap_entry
    .if \instruction
        brlz,pn %g7, sparc_sun4v_trap_entry
         nop
    .endif
    setx 0x8000000000000680, %g1, %g3
    and %g7, 2, %g7
    sllx %g7, 5, %g7
    or %g3, %g4, %g3
    or %g3, %g7, %g3
3:
    ! The hypervisor mapping trap takes its arguments in the interrupted outs.
    ! Save them through real addresses, including on a nested window miss.
    ldxa [%g0] SUN4V_SCRATCH, %g1
    add %g1, SUN4V_REFILL_ARGS, %g1
    stxa %o0, [%g1] 0x14
    add %g1, 8, %g1
    stxa %o1, [%g1] 0x14
    add %g1, 8, %g1
    stxa %o2, [%g1] 0x14
    add %g1, 8, %g1
    stxa %o3, [%g1] 0x14
    mov %g2, %o0
    mov %g5, %o1
    mov %g3, %o2
    mov \flags, %o3
    ta 0x83
    mov %o0, %g2
    ldxa [%g1] 0x14, %o3
    sub %g1, 8, %g1
    ldxa [%g1] 0x14, %o2
    sub %g1, 8, %g1
    ldxa [%g1] 0x14, %o1
    sub %g1, 8, %g1
    ldxa [%g1] 0x14, %o0
    brnz,pn %g2, sparc_sun4v_fatal
     nop
    retry
.endm
sun4v_refill sparc_sun4v_imiss, SUN4V_FAULT_I_ADDR, 2, 1
sun4v_refill sparc_sun4v_dmiss, SUN4V_FAULT_D_ADDR, 1, 0

sparc_sun4v_trap_entry:
    rdpr %tl, %g1
    cmp %g1, 1
    bne,pn %xcc, sparc_sun4v_fatal
     rdpr %tstate, %g2
    btst 0x400, %g2
    bnz,pn %xcc, sparc_sun4v_fatal
     nop
    ldxa [%g0] SUN4V_SCRATCH, %g1
    mov SUN4V_FAULT_D_ADDR, %g2
    ldxa [%g1 + %g2] 0x14, %g4
    mov 24, %g1
    ldxa [%g1] SUN4V_SCRATCH, %g1
    stx %g4, [%g1 + SPARC_FAULT_ADDRESS]
    stx %g0, [%g1 + SPARC_FAULT_STATUS]
    flushw
    ba sparc_sun4v_save_trap
     rdpr %tt, %g3

sparc_sun4v_window_fault:
    cmp %g3, 0
    mov SPARC_WINDOW_READ, %g3
    movne %xcc, SPARC_WINDOW_WRITE, %g3
    mov 24, %g1
    ldxa [%g1] SUN4V_SCRATCH, %g1
    stx %g4, [%g1 + SPARC_FAULT_ADDRESS]
    stx %g0, [%g1 + SPARC_FAULT_STATUS]
    stx %g3, [%g1 + SPARC_TT]
    wrpr %g0, 1, %tl
    wrpr %g0, 1, %gl
    rdpr %tstate, %g2
    btst 0x400, %g2
    bnz,pn %xcc, sparc_sun4v_fatal
     and %g2, 31, %g2
    wrpr %g2, 0, %cwp
    mov 24, %g1
    ldxa [%g1] SUN4V_SCRATCH, %g1
    ldx [%g1 + SPARC_TT], %g3

save_trap sparc_sun4v_save_trap, 1

sparc_sun4v_fatal:
    rdpr %tt, %o0
    rdpr %tpc, %o1
    rdpr %tstate, %o2
    ldxa [%g0] SUN4V_SCRATCH, %g1
    mov SUN4V_FAULT_D_ADDR, %g2
    ldxa [%g1 + %g2] 0x14, %o3
    mov 48, %g1
    ldxa [%g1] SUN4V_SCRATCH, %sp
    sub %sp, SPARC_BIAS + 176, %sp
    wrpr %g0, SPARC_PRIV, %pstate
    wrpr %g0, 0, %wstate
    reset_windows 1
    call sparc_bad_trap
     nop
1:
    ba 1b
     nop

.globl sparc_sun4v_fast
.type sparc_sun4v_fast,@function
sparc_sun4v_fast:
    mov %o0, %g1
    mov %o1, %o0
    mov %o2, %o1
    mov %o3, %o2
    mov %o4, %o3
    mov %o5, %o4
    mov %g1, %o5
    ta 0x80
    retl
     nop
.size sparc_sun4v_fast, .-sparc_sun4v_fast

.globl sparc_sun4v_getchar
.type sparc_sun4v_getchar,@function
sparc_sun4v_getchar:
    mov 0x60, %o5
    ta 0x80
    cmp %o0, 0
    movne %xcc, -1, %o1
    retl
     mov %o1, %o0
.size sparc_sun4v_getchar, .-sparc_sun4v_getchar

.section .bss.sparc,"aw",@nobits
.p2align SUN4V_AREA_SHIFT
sparc_sun4v_boot_area:
    .skip SUN4V_MAX_CPUS << SUN4V_AREA_SHIFT
.p2align 3
sparc_sun4v_ram_start:
    .skip 8
sparc_sun4v_ram_end:
    .skip 8
