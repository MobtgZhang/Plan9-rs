.equ SPARC_BIAS, 2047
.equ SPARC_PRIV, 0x14
.equ SPARC_TPC, 256
.equ SPARC_TNPC, 264
.equ SPARC_TSTATE, 272
.equ SPARC_TT, 280
.equ SPARC_Y, 288
.equ SPARC_FAULT_ADDRESS, 296
.equ SPARC_FAULT_STATUS, 304
.equ SPARC_WINDOW_WRITE, 0x200
.equ SPARC_WINDOW_READ, 0x201
.equ SPARC_KERNEL_CONTEXT, 1
.equ SPARC_USER_CONTEXT, 2
.equ SABRE_REGISTERS, 0x01fe00000000

.macro reset_windows sun4v=0
    .if \sun4v
        mov 7, %g1
    .else
        rdpr %ver, %g1
        and %g1, 31, %g1
    .endif
    wrpr %g1, 0, %cleanwin
    sub %g1, 1, %g1
    wrpr %g1, 0, %cansave
    wrpr %g0, 0, %canrestore
    wrpr %g0, 0, %otherwin
.endm

.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
    wrpr %g0, SPARC_PRIV, %pstate
    wrpr %g0, 0, %tl
    mov %o0, %g3
    mov %o1, %g4
    mov %o2, %g5
    wrpr %g0, 0, %cwp
    wrpr %g0, 0, %wstate
    reset_windows
    set _bootstack_top, %sp
    sub %sp, SPARC_BIAS + 176, %sp
    set sparc_ram_end, %g1
    stx %g5, [%g1]
    set sparc_kernel_vectors, %g1
    wrpr %g1, 0, %tba
    mov 8, %g1
    mov SPARC_KERNEL_CONTEXT, %g2
    stxa %g2, [%g1] 0x58
    mov SPARC_USER_CONTEXT, %g2
    stxa %g2, [%g1 + %g1] 0x58
    membar #Sync
    wrpr %g0, 13, %pil
    wr %g0, 4, %fprs
    mov %g3, %o0
    mov %g4, %o1
    call sparc_boot
     nop
    unimp 0
.size _start, .-_start

.section .sparc_kernel_traps,"ax",@progbits
.macro vector target
    sethi %hi(\target), %g1
    jmp %g1 + %lo(\target)
     nop
    .skip 20
.endm
sparc_kernel_vectors:
.set slot, 0
.rept 1024
    .if (slot & 511) == 0x60
        vector sparc_pci_vector
    .elseif (slot & 511) == 0x64
        vector sparc_imiss
    .elseif (slot & 511) == 0x68
        vector sparc_dmiss
    .elseif (slot & 511) == 0x24
        vector sparc_cleanwin
    .elseif (slot & 511) == 0x80
        vector sparc_spill
    .elseif (slot & 511) == 0x84
        vector sparc_user_spill
    .elseif (slot & 511) == 0xc0
        vector sparc_fill
    .elseif (slot & 511) == 0xc4
        vector sparc_user_fill
    .else
        vector sparc_trap_entry
    .endif
    .set slot, slot + 1
.endr

.section .text.sparc_trap,"ax",@progbits
sparc_pci_vector:
    ldxa [%g0] 0x7f, %g1
    and %g1, 0x3f, %g1
    cmp %g1, 0x30
    bgeu,pn %xcc, sparc_clear_receive
     clr %g5
    set sparc_pci_ack, %g2
    sll %g1, 5, %g3
    add %g2, %g3, %g2
    mov 4, %g4
1:
    ldxa [%g2] 0x14, %g3
    brz,pn %g3, 3f
     btst 1, %g3
    bz,pn %xcc, 2f
     srlx %g3, 1, %g3
    ba 3f
     lda [%g3] 0x1d, %g5
2:
    lduba [%g3] 0x1d, %g5
3:
    subcc %g4, 1, %g4
    bne,pt %xcc, 1b
     add %g2, 8, %g2
    set sparc_pci_ack, %g2
    sll %g1, 5, %g3
    ldxa [%g2 + %g3] 0x14, %g5
    brz,pn %g5, 4f
     sll %g1, 3, %g3
    set sparc_pci_interrupts, %g2
    ldxa [%g2 + %g3] 0x14, %g4
    add %g4, 1, %g4
    stxa %g4, [%g2 + %g3] 0x14
4:
    cmp %g1, 0x20
    bgeu,pn %xcc, 5f
     nop
    brnz,pt %g5, 6f
     srl %g1, 2, %g3
    sll %g3, 3, %g3
    setx SABRE_REGISTERS + 0x0c04, %g4, %g2
    stwa %g0, [%g2 + %g3] 0x15
6:
    sll %g1, 3, %g3
    setx SABRE_REGISTERS + 0x1404, %g4, %g2
    ba sparc_clear_pci_vector
     add %g2, %g3, %g2
5:
    sub %g1, 0x20, %g3
    sll %g3, 3, %g3
    brnz,pt %g5, 7f
     nop
    setx SABRE_REGISTERS + 0x1004, %g4, %g2
    stwa %g0, [%g2 + %g3] 0x15
7:
    setx SABRE_REGISTERS + 0x1804, %g4, %g2
    add %g2, %g3, %g2

sparc_clear_pci_vector:
    membar #Sync
    stxa %g0, [%g0] 0x49
    membar #Sync
    stwa %g0, [%g2] 0x15
    membar #Sync
    brz,pn %g5, sparc_pci_retry
     cmp %g1, 0x20
    bgeu,pn %xcc, sparc_pci_retry
     nop
    ldxa [%g0] 0x49, %g4
    andcc %g4, 0x20, %g0
    bne,pt %xcc, sparc_pci_retry
     srl %g1, 2, %g3
    sll %g3, 3, %g3
    setx SABRE_REGISTERS + 0x0c04, %g4, %g2
    add %g2, %g3, %g2
    lda [%g2] 0x15, %g4
    stwa %g4, [%g2] 0x15
    membar #Sync
sparc_pci_retry:
    retry

sparc_clear_receive:
    stxa %g0, [%g0] 0x49
    membar #Sync
    retry

.macro refill name, tag_asi, insert_asi, instruction
\name:
    mov 0x30, %g1
    ldxa [%g1] \tag_asi, %g2
    set 0x1fff, %g1
    and %g2, %g1, %g5
    srlx %g2, 13, %g3
    sllx %g3, 13, %g2
    cmp %g5, SPARC_USER_CONTEXT
    be,pn %xcc, 1f
     nop
    set sparc_ram_end, %g1
    ldxa [%g1] 0x14, %g4
    cmp %g2, %g4
    bgeu,pn %xcc, sparc_trap_entry
     nop
    rdpr %tstate, %g5
    btst 0x400, %g5
    bz,pn %xcc, sparc_trap_entry
     nop
    srlx %g2, 22, %g3
    sllx %g3, 22, %g3
    setx 0xe000000000000036, %g4, %g5
    ba 3f
     or %g3, %g5, %g3
1:
    srlx %g2, 13, %g3
    brz,pn %g3, sparc_trap_entry
     sethi %hi(0x01000000), %g1
    cmp %g2, %g1
    blu,pn %xcc, 2f
     nop
    srlx %g2, 30, %g3
    cmp %g3, 1
    bne,pn %xcc, sparc_trap_entry
     nop
2:
    set sparc_user_root, %g1
    ldxa [%g1] 0x14, %g4
    brz,pn %g4, sparc_trap_entry
     nop
    .irp shift,40,31,22,13
        srlx %g2, \shift, %g3
        and %g3, 511, %g3
        sllx %g3, 3, %g3
        add %g4, %g3, %g3
        ldxa [%g3] 0x14, %g5
        btst 1, %g5
        bz,pn %xcc, sparc_trap_entry
         sllx %g5, 12, %g4
        srlx %g4, 25, %g4
        sllx %g4, 13, %g4
    .endr
    btst 4, %g5
    bz,pn %xcc, sparc_trap_entry
     nop
    .if \instruction
        brlz,pn %g5, sparc_trap_entry
         nop
    .endif
    setx 0x8000000000000030, %g1, %g3
    and %g5, 2, %g5
    or %g3, %g4, %g3
    or %g3, %g5, %g3
3:
    stxa %g3, [%g0] \insert_asi
    membar #Sync
    retry
.endm
refill sparc_imiss, 0x50, 0x54, 1
refill sparc_dmiss, 0x58, 0x5c, 0

.macro spill name, user, asi=0x10
\name:
    .if \user
        wr %g0, \asi, %asi
    .endif
    .set window_slot, SPARC_BIAS
    .irp reg,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        .if \user
            stxa %\reg, [%sp + window_slot] %asi
        .else
            stx %\reg, [%sp + window_slot]
        .endif
        .set window_slot, window_slot + 8
    .endr
    saved
    retry
.endm
.macro fill name, user, asi=0x10
\name:
    .if \user
        wr %g0, \asi, %asi
    .endif
    .set window_slot, SPARC_BIAS
    .irp reg,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        .if \user
            ldxa [%sp + window_slot] %asi, %\reg
        .else
            ldx [%sp + window_slot], %\reg
        .endif
        .set window_slot, window_slot + 8
    .endr
    restored
    retry
.endm
spill sparc_spill, 0
fill sparc_fill, 0
spill sparc_user_spill, 1
fill sparc_user_fill, 1
sparc_user_windows_end:

sparc_cleanwin:
    rdpr %cleanwin, %g1
    add %g1, 1, %g1
    wrpr %g1, 0, %cleanwin
    .irp reg,l0,l1,l2,l3,l4,l5,l6,l7,o0,o1,o2,o3,o4,o5,o6,o7
        clr %\reg
    .endr
    retry

sparc_trap_entry:
    rdpr %tl, %g1
    cmp %g1, 1
    bne,pn %xcc, sparc_nested_trap
     rdpr %tstate, %g2
    btst 0x400, %g2
    bnz,pn %xcc, sparc_trap_fatal
     nop
    ! Save the MMU fault registers before a window spill or kernel DTLB miss.
    rdpr %tt, %g3
    clr %g4
    clr %g5
    cmp %g3, 0x68
    bne,pn %xcc, 1f
     mov 0x30, %g1
    ldxa [%g1] 0x58, %g4
    srlx %g4, 13, %g4
    ba 3f
     sllx %g4, 13, %g4
1:
    cmp %g3, 0x6c
    be,pn %xcc, 2f
     cmp %g3, 0x30
    be,pn %xcc, 2f
     cmp %g3, 0x32
    bne,pt %xcc, 3f
     nop
2:
    mov 0x20, %g1
    ldxa [%g1] 0x58, %g4
    mov 0x18, %g1
    ldxa [%g1] 0x58, %g5
    stxa %g0, [%g1] 0x58
    membar #Sync
3:
    set sparc_trapped_frame + SPARC_FAULT_ADDRESS, %g1
    stxa %g4, [%g1] 0x14
    add %g1, 8, %g1
    stxa %g5, [%g1] 0x14
    membar #Sync
    flushw
    rdpr %tt, %g3
    ba sparc_save_trap
     nop

sparc_nested_trap:
    rdpr %tpc, %g2
    set sparc_user_spill, %g3
    cmp %g2, %g3
    blu,pn %xcc, sparc_trap_fatal
     set sparc_user_windows_end, %g3
    cmp %g2, %g3
    bgeu,pn %xcc, sparc_trap_fatal
     set sparc_user_fill, %g3
    cmp %g2, %g3
    mov SPARC_WINDOW_WRITE, %g3
    movgeu %xcc, SPARC_WINDOW_READ, %g3
    add %sp, SPARC_BIAS, %g4
    wrpr %g0, 1, %tl
    rdpr %tstate, %g2
    btst 0x400, %g2
    bnz,pn %xcc, sparc_trap_fatal
     and %g2, 31, %g2
    wrpr %g2, 0, %cwp
    set sparc_trapped_frame + SPARC_FAULT_ADDRESS, %g1
    stxa %g4, [%g1] 0x14
    add %g1, 8, %g1
    stxa %g0, [%g1] 0x14
    membar #Sync

.macro save_trap name, sun4v=0
\name:
    .if \sun4v
        mov 24, %g1
        ldxa [%g1] 0x20, %g1
    .else
        set sparc_trapped_frame, %g1
    .endif
    stx %g3, [%g1 + SPARC_TT]
    .set disp, 64
    .irp reg,o0,o1,o2,o3,o4,o5,o6,o7,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        stx %\reg, [%g1 + disp]
        .set disp, disp + 8
    .endr
    rdpr %tpc, %g2
    stx %g2, [%g1 + SPARC_TPC]
    rdpr %tnpc, %g2
    stx %g2, [%g1 + SPARC_TNPC]
    rdpr %tstate, %g2
    stx %g2, [%g1 + SPARC_TSTATE]
    rd %y, %g2
    stx %g2, [%g1 + SPARC_Y]
    mov %g1, %l0
    .if \sun4v
        wrpr %g0, 0, %gl
    .endif
    wrpr %g0, SPARC_PRIV, %pstate
    .set disp, 8
    .irp reg,g1,g2,g3,g4,g5,g6,g7
        stx %\reg, [%l0 + disp]
        .set disp, disp + 8
    .endr
    mov %l0, %g2
    wrpr %g0, 0, %wstate
    wrpr %g0, 0, %cwp
    reset_windows \sun4v
    mov 8, %g1
    .if \sun4v
        stxa %g0, [%g1] 0x21
        mov 48, %g1
        ldxa [%g1] 0x20, %sp
    .else
        mov SPARC_KERNEL_CONTEXT, %g3
        stxa %g3, [%g1] 0x58
        set _sparc_trap_top, %sp
    .endif
    membar #Sync
    wrpr %g0, 0, %tl
    sub %sp, SPARC_BIAS + 176, %sp
    mov %g2, %o0
    call sparc_trap
     nop
    unimp 0
.endm
save_trap sparc_save_trap

sparc_trap_fatal:
    rdpr %tt, %o0
    rdpr %tpc, %o1
    rdpr %tstate, %o2
    mov 0x30, %g1
    ldxa [%g1] 0x58, %o3
    wrpr %g0, SPARC_PRIV, %pstate
    wrpr %g0, 0, %wstate
    reset_windows
    set _sparc_trap_top, %sp
    sub %sp, SPARC_BIAS + 176, %sp
    call sparc_bad_trap
     nop
    unimp 0

.macro return_user name, sun4v=0
.globl \name
.type \name,@function
\name:
    mov %o0, %g2
    wrpr %g0, 0, %cwp
    reset_windows \sun4v
    wrpr %g0, 1, %wstate
    wrpr %g0, 1, %tl
    mov 8, %g1
    mov SPARC_USER_CONTEXT, %g3
    .if \sun4v
        stxa %g3, [%g1] 0x21
    .else
        stxa %g3, [%g1] 0x58
    .endif
    membar #Sync
    ldx [%g2 + SPARC_TPC], %g1
    wrpr %g1, 0, %tpc
    ldx [%g2 + SPARC_TNPC], %g1
    wrpr %g1, 0, %tnpc
    ldx [%g2 + SPARC_TSTATE], %g1
    srlx %g1, 24, %g1
    set 0xffff, %g3
    and %g1, %g3, %g1
    sllx %g1, 24, %g1
    set 0x1200, %g3
    or %g1, %g3, %g1
    wrpr %g1, 0, %tstate
    ldx [%g2 + SPARC_Y], %g1
    wr %g1, 0, %y
    .set disp, 64
    .irp reg,o0,o1,o2,o3,o4,o5,o6,o7,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        ldx [%g2 + disp], %\reg
        .set disp, disp + 8
    .endr
    ldx [%g2 + 8], %g1
    ldx [%g2 + 24], %g3
    ldx [%g2 + 32], %g4
    ldx [%g2 + 40], %g5
    ldx [%g2 + 48], %g6
    ldx [%g2 + 56], %g7
    ldx [%g2 + 16], %g2
    retry
.size \name, .-\name
.endm
return_user sparc_return_user
return_user sparc_sun4v_return_user, 1

.globl sparc_save_context
.type sparc_save_context,@function
sparc_save_context:
    flushw
    stx %sp, [%o0]
    add %o7, 8, %o1
    stx %o1, [%o0 + 8]
    .set disp, 16
    .irp reg,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        stx %\reg, [%o0 + disp]
        .set disp, disp + 8
    .endr
    retl
     clr %o0
.size sparc_save_context, .-sparc_save_context

.globl sparc_goto_context
.type sparc_goto_context,@function
sparc_goto_context:
    mov %o0, %g2
    wrpr %g0, 0, %cwp
    set sparc_sun4v_ram_end, %g1
    ldx [%g1], %g1
    brnz,pn %g1, 1f
     nop
    ba 2f
     nop
1:
    reset_windows 1
    ba 3f
     nop
2:
    reset_windows
3:
    ldx [%g2], %sp
    ldx [%g2 + 8], %g1
    .set disp, 16
    .irp reg,l0,l1,l2,l3,l4,l5,l6,l7,i0,i1,i2,i3,i4,i5,i6,i7
        ldx [%g2 + disp], %\reg
        .set disp, disp + 8
    .endr
    jmp %g1
     mov 1, %o0
.size sparc_goto_context, .-sparc_goto_context

.globl sparc_save_fp
.type sparc_save_fp,@function
sparc_save_fp:
    rd %fprs, %o1
    stx %o1, [%o0 + 264]
    wr %g0, 4, %fprs
    stx %fsr, [%o0 + 256]
    .set disp, 0
    .irp reg,0,2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60,62
        std %f\reg, [%o0 + disp]
        .set disp, disp + 8
    .endr
    retl
     nop
.size sparc_save_fp, .-sparc_save_fp

.globl sparc_restore_fp
.type sparc_restore_fp,@function
sparc_restore_fp:
    wr %g0, 4, %fprs
    ldx [%o0 + 256], %fsr
    .set disp, 0
    .irp reg,0,2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60,62
        ldd [%o0 + disp], %f\reg
        .set disp, disp + 8
    .endr
    ldx [%o0 + 264], %o1
    and %o1, 7, %o1
    retl
     wr %o1, 0, %fprs
.size sparc_restore_fp, .-sparc_restore_fp

.section .bss.sparc,"aw",@nobits
.p2align 3
sparc_ram_end:
    .skip 8
.globl sparc_user_root
sparc_user_root:
    .skip 8
sparc_trapped_frame:
    .skip 312
