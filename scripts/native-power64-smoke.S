.abiversion 2
.text
.globl _start

.macro call number, first
    std \first,8(1)
    li 3,\number
    sc
.endm

_start:
    li 31,stage_tos@l
    lwz 4,64(3)
    cmpwi 4,0
    beq fail
    li 31,stage_args@l
    lwz 4,4(1)
    cmpdi 4,2
    bne fail
    ld 4,16(1)
    lwz 4,0(4)
    lis 5,0x6172
    ori 5,5,0x6764
    cmpw 4,5
    bne fail
    addi 1,1,-256

    li 31,stage_notify@l
    li 4,note_handler@l
    call 28,4
    cmpdi 3,0
    bne fail
    li 31,stage_trap@l
    twi 31,0,0
    b fail
after_trap:
    li 31,stage_segfree@l
    li 4,0x2000
    lbz 5,0(4)
    cmpwi 5,0xa9
    bne fail
    li 5,0x5a
    stb 5,0(4)
    li 5,0x1000
    std 5,16(1)
    call 32,4
    cmpdi 3,0
    bne fail
    li 4,0x2000
    lbz 5,0(4)
    cmpwi 5,0xa9
    bne fail

    li 31,stage_seek@l
    li 4,path_data@l
    li 5,0
    stw 5,20(1)
    call 14,4
    cmpdi 3,0
    blt fail
    mr 20,3
    stw 20,20(1)
    li 5,1
    sldi 5,5,32
    ori 5,5,3
    std 5,24(1)
    li 5,0
    stw 5,36(1)
    addi 4,1,96
    call 39,4
    cmpdi 3,0
    bne fail
    ld 4,96(1)
    li 5,1
    sldi 5,5,32
    ori 5,5,3
    cmpd 4,5
    bne fail
    stw 20,20(1)
    li 5,0
    std 5,24(1)
    stw 5,36(1)
    addi 4,1,96
    call 39,4
    cmpdi 3,0
    bne fail
    addi 5,1,96
    std 5,16(1)
    li 5,1
    stw 5,28(1)
    std 5,32(1)
    call 50,20
    cmpdi 3,1
    bne fail
    lbz 4,96(1)
    cmpwi 4,'b'
    bne fail

    li 31,stage_fork@l
    li 4,16
    call 19,4
    cmpdi 3,0
    blt fail
    beq child
    li 5,128
    stw 5,20(1)
    addi 4,1,96
    call 47,4
    cmpdi 3,0
    ble fail
    addi 4,1,95
    lbzx 4,4,3
    cmpwi 4,39
    bne fail
    li 4,0x2000
    lbz 5,0(4)
    cmpwi 5,0xa9
    bne fail

    li 31,stage_rfmem@l
    li 4,48
    call 19,4
    cmpdi 3,0
    blt fail
    beq shared_child
    mr 22,3
    li 4,0x1337
    li 5,71
    std 5,16(1)
    call 34,4
    cmpdi 3,72
    bne fail
    li 4,0x2000
    lbz 5,0(4)
    cmpwi 5,0x6b
    bne fail
    li 4,0x2020
    li 5,1500
    std 5,16(1)
    call 52,4
    cmpdi 3,1
    bne fail
    li 4,0x2020
    lwz 5,0(4)
    cmpwi 5,0
    bne fail
    addi 4,1,96
    call 36,4
    cmpd 3,22
    bne fail
    lbz 4,107(1)
    cmpwi 4,32
    bne fail
    lbz 4,144(1)
    cmpwi 4,0
    bne fail

    li 31,stage_nsec@l
    li 4,0
    call 53,4
    cmpdi 3,0
    ble fail
    li 4,1
    li 5,success@l
    std 5,16(1)
    li 5,success_end-success
    stw 5,28(1)
    call 20,4
    cmpdi 3,success_end-success
    bne fail
    li 31,stage_exec@l
    li 4,path_echo@l
    std 4,96(1)
    li 5,elf_result@l
    std 5,104(1)
    li 5,0
    std 5,112(1)
    addi 5,1,96
    std 5,16(1)
    call 7,4
    b fail

note_handler:
    li 31,stage_note@l
    ld 4,8(1)
    cmpd 3,4
    bne fail
    ld 4,0(3)
    cmpdi 4,0x700
    bne fail
    ld 4,16(1)
    lbz 4,0(4)
    cmpwi 4,'s'
    bne fail
    li 4,after_trap@l
    std 4,16(3)
    li 4,0
    call 29,4
    b fail

child:
    li 4,0x2000
    li 5,0x5a
    stb 5,0(4)
    li 4,0
    call 8,4

shared_child:
    li 4,0x2000
    li 5,0x6b
    stb 5,0(4)
    li 4,0x1337
    li 5,72
    std 5,16(1)
    call 34,4
    cmpdi 3,71
    bne fail
    li 4,50
    call 17,4
    li 4,0x2020
    li 5,1
    std 5,16(1)
    call 38,4
    cmpdi 3,1
    bne fail
    li 4,0
    call 8,4

fail:
    call 8,31
    b fail

path_data:
    .asciz "/tmp/native-data"
path_echo:
    .asciz "/bin/echo"
elf_result:
    .asciz "native-exec-elf-ok"
success:
    .ascii "native-plan9-ok\n"
success_end:
stage_tos:
    .asciz "POWER64 native Tos"
stage_args:
    .asciz "POWER64 native arguments"
stage_notify:
    .asciz "POWER64 native notify"
stage_trap:
    .asciz "POWER64 native trap delivery"
stage_note:
    .asciz "POWER64 native note frame"
stage_segfree:
    .asciz "POWER64 native segfree"
stage_seek:
    .asciz "POWER64 native seek and pread"
stage_fork:
    .asciz "POWER64 native fork and await"
stage_rfmem:
    .asciz "POWER64 native RFMEM and rendezvous"
stage_nsec:
    .asciz "POWER64 native nsec and write"
stage_exec:
    .asciz "POWER64 native exec"
