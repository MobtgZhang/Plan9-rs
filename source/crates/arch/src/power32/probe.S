.equ USER_TEXT, {user_text}
.equ USER_DATA, {user_data}
.equ USER_GUARD, {user_guard}
.equ USER_TEXT_VSID, {user_text_vsid}
.equ USER_DATA_VSID, {user_data_vsid}
.equ SUPERVISOR_VSID, {supervisor_vsid}
.equ TEST_SYSCALL, {test_syscall}
.equ MSR_EE, 0x8000
.equ MSR_PR, 0x4000
.equ MSR_DR, 0x0010
.equ MSR_IR, 0x0020
.equ SAVE_MSR, 0
.equ SAVE_DEC, 4
.equ SAVE_SDR1, 8
.equ SAVE_SR2, 12
.equ SAVE_SR0, 16
.equ SAVE_VECTORS, 20
.equ SAVE_BATS, 44
.equ FAULT_COUNT, 108
.equ SAVE_SP, 112
.equ SAVE_LR, 116
.equ USER_DATA_PHYS, 120
.equ SAVE_SR3, 124

.section .text.ppc32_platform,"ax",@progbits
.balign 4096

/* All vector branches are absolute and this entire section must be below 32 MiB. */
.macro patch_vector slot, vector, handler
    lwz 5,\vector(0)
    stw 5,SAVE_VECTORS+4*\slot(10)
    lis 5,\handler@h
    ori 5,5,\handler@l
    oris 5,5,0x4800
    ori 5,5,2
    stw 5,\vector(0)
    li 5,\vector
    dcbst 0,5
    sync
    icbi 0,5
.endm

.macro restore_vector slot, vector
    lwz 5,SAVE_VECTORS+4*\slot(10)
    stw 5,\vector(0)
    li 5,\vector
    dcbst 0,5
    sync
    icbi 0,5
.endm

.macro for_each_bat op
    \op 0, 528
    \op 1, 530
    \op 2, 532
    \op 3, 534
    \op 4, 560
    \op 5, 562
    \op 6, 564
    \op 7, 566
    \op 8, 536
    \op 9, 538
    \op 10, 540
    \op 11, 542
    \op 12, 568
    \op 13, 570
    \op 14, 572
    \op 15, 574
.endm

.macro save_bat slot, reg
    mfspr 5,\reg
    stw 5,SAVE_BATS+4*\slot(10)
    mtspr \reg,0
.endm

.macro restore_bat slot, reg
    lwz 5,SAVE_BATS+4*\slot(10)
    mtspr \reg,5
.endm

.macro flush_tlb
    li 5,1024
    mtctr 5
    li 5,0
1:
    tlbie 5
    addi 5,5,4096
    bdnz 1b
    sync
    isync
.endm

.globl ppc32_platform_run
.type ppc32_platform_run,@function
/* r3: DEC interval, r4: physical HPT, r5: physical user data page. */
ppc32_platform_run:
    mr 12,5
    mfspr 5,287
    srwi 5,5,16
    cmplwi 5,0x8003                    /* 7447A */
    bne ppc32_bad_platform
    lis 10,ppc32_probe_state@ha
    addi 10,10,ppc32_probe_state@l
    mfmsr 6
    li 0,0
    li 7,0
    ori 7,7,MSR_EE | MSR_DR
    andc 7,6,7
    lis 8,ppc32_platform_run@ha
    addi 8,8,ppc32_platform_run@l
    lwz 9,0(8)
    lis 5,0x504c
    stw 5,FAULT_COUNT(10)
    sync
    mtmsr 7                          /* Verify the image before clearing IR too. */
    isync
    lwz 11,0(8)
    lwz 7,FAULT_COUNT(10)
    mtmsr 6
    isync
    cmpw 11,9
    bne ppc32_bad_platform
    cmpw 7,5
    bne ppc32_bad_platform

    sync
    mtmsr 0
    isync
    stw 6,SAVE_MSR(10)
    mfspr 5,22
    stw 5,SAVE_DEC(10)
    mfspr 5,25
    stw 5,SAVE_SDR1(10)
    mfsr 5,2
    stw 5,SAVE_SR2(10)
    mfsr 5,3
    stw 5,SAVE_SR3(10)
    mfsr 5,0
    stw 5,SAVE_SR0(10)
    stw 1,SAVE_SP(10)
    mflr 5
    stw 5,SAVE_LR(10)
    stw 12,USER_DATA_PHYS(10)
    stw 0,FAULT_COUNT(10)

    patch_vector 0, 0x300, ppc32_probe_dsi
    patch_vector 1, 0x400, ppc32_probe_isi
    patch_vector 2, 0x500, ppc32_probe_unexpected
    patch_vector 3, 0x700, ppc32_probe_unexpected
    patch_vector 4, 0x900, ppc32_probe_timer
    patch_vector 5, 0xc00, ppc32_probe_syscall
    for_each_bat save_bat
    mtspr 25,4
    lis 5,(0x20000000 | USER_TEXT_VSID)@h  /* Book III-S Kp=1. */
    ori 5,5,USER_TEXT_VSID@l
    mtsr 2,5
    lis 5,(0x30000000 | USER_DATA_VSID)@h  /* Kp=1, N=1. */
    ori 5,5,USER_DATA_VSID@l
    mtsr 3,5
    lis 5,(0x20000000 | SUPERVISOR_VSID)@h
    ori 5,5,SUPERVISOR_VSID@l
    mtsr 0,5
    flush_tlb

    mtspr 22,3
    li 5,0
    ori 5,5,MSR_EE
    mtmsr 5
    isync
    mftb 8
    slwi 9,3,7
1:
    mftb 5
    subf 5,8,5
    cmplw 5,9
    blt 1b
    li 3,-2
    mtmsr 0
    isync
    b ppc32_probe_restore

ppc32_probe_timer:
    lis 5,USER_TEXT@h
    mtspr 26,5
    li 5,MSR_PR | MSR_IR | MSR_DR
    mtspr 27,5
    rfi

ppc32_probe_dsi:
    lis 10,ppc32_probe_state@ha
    addi 10,10,ppc32_probe_state@l
    mfspr 8,26
    mfspr 9,19                       /* DAR */
    mfspr 11,18                      /* DSISR */
    lis 12,USER_TEXT@h
    subf 7,12,8
    cmpwi 7,ppc32_user_write_text-ppc32_probe_user
    bne 1f
    cmpw 9,12
    bne ppc32_probe_unexpected
    andis. 11,11,0x0a00             /* DSISR protection fault and store. */
    lis 12,0x0a00
    cmpw 11,12
    bne ppc32_probe_unexpected
    b 3f
1:
    cmpwi 7,ppc32_user_read_supervisor-ppc32_probe_user
    bne 2f
    lis 12,__image_phys_start@h
    cmpw 9,12
    bne ppc32_probe_unexpected
    andis. 11,11,0x4a00             /* Protection fault on a load, with an HPTE. */
    lis 12,0x0800
    cmpw 11,12
    bne ppc32_probe_unexpected
    b 3f
2:
    cmpwi 7,ppc32_user_read_guard-ppc32_probe_user
    bne ppc32_probe_unexpected
    lis 12,USER_GUARD@h
    ori 12,12,USER_GUARD@l
    cmpw 9,12
    bne ppc32_probe_unexpected
    andis. 11,11,0x4a00             /* Missing HPTE on a load. */
    lis 12,0x4000
    cmpw 11,12
    bne ppc32_probe_unexpected
3:
    lwz 7,FAULT_COUNT(10)
    addi 7,7,1
    stw 7,FAULT_COUNT(10)
    addi 8,8,4
    mtspr 26,8
    rfi

ppc32_probe_isi:
    lis 10,ppc32_probe_state@ha
    addi 10,10,ppc32_probe_state@l
    mfspr 8,26
    lis 12,USER_DATA@h
    cmpw 8,12
    bne ppc32_probe_unexpected
    mfspr 11,27
    andis. 11,11,0x5800              /* SRR1 instruction fault cause bits. */
    lis 12,0x1000                    /* Execute from a non-executable segment. */
    cmpw 11,12
    bne ppc32_probe_unexpected
    lwz 7,FAULT_COUNT(10)
    addi 7,7,1
    stw 7,FAULT_COUNT(10)
    mflr 8                          /* Return to the caller of the test branch. */
    mtspr 26,8
    rfi

ppc32_probe_syscall:
    lis 10,ppc32_probe_state@ha
    addi 10,10,ppc32_probe_state@l
    cmpwi 0,TEST_SYSCALL
    bne 1f
    lis 5,USER_DATA@h
    ori 5,5,USER_DATA@l
    subf 5,5,3
    cmplwi 5,4096-48
    bgt ppc32_probe_unexpected
    andi. 6,5,7
    bne ppc32_probe_unexpected
    lwz 6,USER_DATA_PHYS(10)
    add 6,6,5
    lwz 7,0(6)
    lis 8,0x1234
    ori 8,8,0x5678
    cmpw 7,8
    bne ppc32_probe_unexpected
    lwz 7,4(6)
    lis 8,0x9abc
    ori 8,8,0xdef0
    cmpw 7,8
    bne ppc32_probe_unexpected
    lwz 7,40(6)
    cmpwi 7,0
    bne ppc32_probe_unexpected
    lwz 7,44(6)
    cmpwi 7,0x1234
    bne ppc32_probe_unexpected
    li 3,-1
    lis 4,0xedcb
    ori 4,4,0xa988                  /* -0x12345678 */
    rfi
1:
    cmpwi 0,42
    bne ppc32_probe_unexpected
    lwz 5,FAULT_COUNT(10)
    cmpwi 5,4
    bne ppc32_probe_unexpected
    li 3,0
    b ppc32_probe_restore

ppc32_probe_unexpected:
    li 3,-3
ppc32_probe_restore:
    lis 10,ppc32_probe_state@ha
    addi 10,10,ppc32_probe_state@l
    restore_vector 0, 0x300
    restore_vector 1, 0x400
    restore_vector 2, 0x500
    restore_vector 3, 0x700
    restore_vector 4, 0x900
    restore_vector 5, 0xc00
    for_each_bat restore_bat
    lwz 5,SAVE_SR2(10)
    mtsr 2,5
    lwz 5,SAVE_SR3(10)
    mtsr 3,5
    lwz 5,SAVE_SR0(10)
    mtsr 0,5
    lwz 5,SAVE_SDR1(10)
    mtspr 25,5
    flush_tlb
    lwz 5,SAVE_DEC(10)
    mtspr 22,5
    lwz 1,SAVE_SP(10)
    lwz 5,SAVE_LR(10)
    mtlr 5
    lwz 5,SAVE_MSR(10)
    mtmsr 5
    isync
    blr

ppc32_bad_platform:
    li 3,-1
    blr
.size ppc32_platform_run, .-ppc32_platform_run

.section .text.ppc32_probe_user,"ax",@progbits
.balign 4096
.globl ppc32_probe_user
ppc32_probe_user:
    lis 1,USER_GUARD@ha
    addi 1,1,USER_GUARD@l - 16
    li 0,0
    stw 0,0(1)
    bl {user_call}
    cmpwi 3,0
    bne 1f
    lis 4,USER_DATA@h
    li 5,0x1234
    stw 5,USER_DATA@l(4)
    lwz 6,USER_DATA@l(4)
    cmpw 5,6
    bne 1f
    lis 4,USER_TEXT@h
ppc32_user_write_text:
    stw 5,0(4)
    lis 4,__image_phys_start@h
ppc32_user_read_supervisor:
    lwz 5,0(4)
    lis 4,USER_GUARD@h
ppc32_user_read_guard:
    lwz 5,USER_GUARD@l(4)
    lis 4,USER_DATA@h
    lis 5,0x4e80
    ori 5,5,0x0020                  /* blr */
    stw 5,0(4)
    mtctr 4
    bctrl
    li 0,42
    sc
1:
    li 0,-1
    sc
    b .

.section .bss.ppc32_probe_state,"aw",@nobits
.balign 4
ppc32_probe_state:
    .space SAVE_SR3 + 4
