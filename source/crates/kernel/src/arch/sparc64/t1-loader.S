! OpenBoot trampolines for the OpenSPARC T1 simulator image.
! Both run in firmware's context zero until the kernel installs its trap table.
.macro map_kernel
    wrpr %g0, 0x14, %pstate
    set 0x02000000, %o0
    clr %o1
    setx 0x80000000080007c3, %g1, %o2
    mov 3, %o3
    mov 0x25, %o5
    ta 0x80
    brnz,pn %o0, halt
     set 0x08000000, %o4
.endm

.text
bsp:
    map_kernel
    set 0x08400000, %o0
    set 200000000, %o1
    set 0x04000000, %o2
    set 0x24000000, %o3
    set kernel_entry, %g1
    jmp %g1
     mov cpu_count, %o5

.org 0x80
ap:
    mov %o0, %g4
    map_kernel
    set secondary_entry, %g1
    jmp %g1
     mov %g4, %o0

halt:
    ba halt
     nop
