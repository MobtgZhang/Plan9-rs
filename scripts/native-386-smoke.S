    .text
    .code32

    .macro call9 number
    movl $\number, %eax
    int $0x40
    .endm

    call .Lbase
.Lbase:
    popl %ebx
    movl $'A', %ebp
    cmpl $0x7fffefc8, %eax
    jne fail
    cmpl $0, 48(%eax)
    je fail
    cmpl $2, (%esp)
    jne fail
    movl 8(%esp), %ecx
    cmpl $0x63657865, (%ecx)
    je after_native_exec
    cmpl $0x64677261, (%ecx)
    jne fail
    cmpb $0, 4(%ecx)
    jne fail
    cmpl $0, 12(%esp)
    jne fail

    movl $'B', %ebp
    movl $0x2000, %esi
    cmpb $0xa9, (%esi)
    jne fail
    cmpl $0, 8(%esi)
    jne fail
    subl $64, %esp

    movl $'T', %ebp
    movl $0, 4(%esp)
    call9 53
    cmpl $-1, %eax
    jne fail
    leal 40(%esp), %eax
    movl %eax, 4(%esp)
    call9 53
    testl %eax, %eax
    jne fail
    movl 40(%esp), %eax
    movl 44(%esp), %edx
    subl $0xe267ae00, %eax
    sbbl $0x1b391b79, %edx
    cmpl $69, %edx
    ja fail
    movl $100, 4(%esp)
    call9 17
    testl %eax, %eax
    jne fail
    leal 48(%esp), %eax
    movl %eax, 4(%esp)
    call9 53
    testl %eax, %eax
    jne fail
    movl 48(%esp), %eax
    movl 52(%esp), %edx
    subl 40(%esp), %eax
    sbbl 44(%esp), %edx
    jc fail
    orl %edx, %eax
    jz fail

    movl $'B', %ebp
    movl $0, 4(%esp)
    call9 24
    cmpl $0x3000, %eax
    jne fail
    movl %eax, %edi
    leal 4(%edi), %eax
    movl %eax, 4(%esp)
    call9 24
    testl %eax, %eax
    jne fail
    cmpl $0, (%edi)
    jne fail
    movl $71, (%edi)

    movl $'C', %ebp
    leal note_handler-.Lbase(%ebx), %eax
    movl %eax, 4(%esp)
    call9 28
    testl %eax, %eax
    jne fail
    ud2
    cmpl $111, %eax
    jne fail

    movl $'D', %ebp
    leal data_path-.Lbase(%ebx), %eax
    movl %eax, 4(%esp)
    movl $2, 8(%esp)
    call9 14
    testl %eax, %eax
    js fail
    movl %eax, 4(%esp)
    movl %eax, 32(%esp)
    leal 64(%esi), %eax
    movl %eax, 8(%esp)
    movl $5, 12(%esp)
    call9 23
    testl %eax, %eax
    jne fail
    cmpl $0x706d742f, 64(%esi)
    jne fail
    cmpb $0, 68(%esi)
    jne fail
    movl $'W', %ebp
    leal patch-.Lbase(%ebx), %eax
    movl %eax, 8(%esp)
    movl $2, 12(%esp)
    movl $1, 16(%esp)
    movl $0, 20(%esp)
    call9 51
    cmpl $2, %eax
    jne fail
    movl $'R', %ebp
    leal 16(%esi), %eax
    movl %eax, 8(%esp)
    movl $4, 12(%esp)
    movl $-1, 16(%esp)
    movl $-1, 20(%esp)
    call9 50
    cmpl $4, %eax
    jne fail
    movl $'O', %ebp
    cmpl $0x0a595861, 16(%esi)
    jne fail
    movl $'E', %ebp
    leal 24(%esi), %eax
    movl %eax, 4(%esp)
    movl 32(%esp), %eax
    movl %eax, 8(%esp)
    movl $5, 12(%esp)
    movl $1, 16(%esp)
    movl $0, 20(%esp)
    call9 39
    testl %eax, %eax
    jne fail
    cmpl $5, 24(%esi)
    jne fail
    cmpl $1, 28(%esi)
    jne fail
    movl 32(%esp), %eax
    movl %eax, 4(%esp)
    movl $-1, 8(%esp)
    movl $1, 12(%esp)
    call9 16
    cmpl $4, %eax
    jne fail
    call9 4
    testl %eax, %eax
    jne fail

    movl $'F', %ebp
    leal 32(%esi), %eax
    movl %eax, 4(%esp)
    movl $0x2a, 40(%esi)
    call9 21
    testl %eax, %eax
    jne fail
    cmpl $0x2a, 40(%esi)
    jne fail
    movl 32(%esi), %eax
    cmpl 36(%esi), %eax
    je fail
    movl %eax, 4(%esp)
    leal 64(%esi), %eax
    movl %eax, 8(%esp)
    movl $8, 12(%esp)
    call9 23
    testl %eax, %eax
    jne fail
    cmpl $0x642f7c23, 64(%esi)
    jne fail
    cmpl $0x00617461, 68(%esi)
    jne fail
    call9 4
    movl 36(%esi), %eax
    movl %eax, 4(%esp)
    call9 4

    movl $'S', %ebp
    movl $0, 4(%esp)
    leal shared_name-.Lbase(%ebx), %eax
    movl %eax, 8(%esp)
    movl $0, 12(%esp)
    movl $8192, 16(%esp)
    call9 30
    testl %eax, %eax
    jle fail
    movl %eax, 56(%esp)
    cmpl $0, (%eax)
    jne fail
    movl $41, (%eax)
    movl $64, 4(%esp)
    leal memory_name-.Lbase(%ebx), %eax
    movl %eax, 8(%esp)
    movl $0x81000, 12(%esp)
    movl $4096, 16(%esp)
    call9 30
    cmpl $0x81000, %eax
    jne fail
    movl %eax, 60(%esp)
    movl $42, (%eax)

    movl $'G', %ebp
    movl $20, 4(%esp)
    call9 19
    testl %eax, %eax
    js fail
    jz child
    leal 64(%esi), %eax
    movl %eax, 4(%esp)
    movl $128, 8(%esp)
    call9 47
    testl %eax, %eax
    jle fail
    cmpw $0x2727, 62(%esi,%eax)
    jne fail
    cmpl $71, (%edi)
    jne fail
    movl $'S', %ebp
    movl %edi, 4(%esp)
    movl $4096, 8(%esp)
    call9 32
    testl %eax, %eax
    jne fail
    cmpl $0, (%edi)
    jne fail
    movl 60(%esp), %eax
    cmpl $42, (%eax)
    jne fail
    movl 56(%esp), %eax
    cmpl $0, (%eax)
    jne fail
    cmpl $43, 4096(%eax)
    jne fail
    movl %eax, 4(%esp)
    movl $1, 8(%esp)
    call9 32
    testl %eax, %eax
    jne fail
    movl 56(%esp), %eax
    cmpl $43, 4096(%eax)
    jne fail
    movl %eax, 4(%esp)
    call9 31
    testl %eax, %eax
    jne fail
    call9 31
    cmpl $-1, %eax
    jne fail
    movl $0, 4(%esp)
    leal shared_name-.Lbase(%ebx), %eax
    movl %eax, 8(%esp)
    movl $0x80000, 12(%esp)
    movl $4096, 16(%esp)
    call9 30
    cmpl $0x80000, %eax
    jne fail
    movl $45, (%eax)
    leal self_path-.Lbase(%ebx), %eax
    movl %eax, 4(%esp)
    movl %eax, 32(%esp)
    leal exec_argument-.Lbase(%ebx), %eax
    movl %eax, 36(%esp)
    movl $0, 40(%esp)
    leal 32(%esp), %eax
    movl %eax, 8(%esp)
    call9 7
    jmp fail

after_native_exec:
    subl $64, %esp
    movl $'S', %ebp
    cmpl $45, 0x80000
    jne fail
    movl $0, 4(%esp)
    leal memory_name-.Lbase(%ebx), %eax
    movl %eax, 8(%esp)
    movl $0x81000, 12(%esp)
    movl $4096, 16(%esp)
    call9 30
    cmpl $0x81000, %eax
    jne fail
    cmpl $0, (%eax)
    jne fail
    movl $0x00002db8, (%eax)
    movw $0xc300, 4(%eax)
    movl %eax, %edi
    movl %eax, 4(%esp)
    movl $6, 8(%esp)
    call9 33
    testl %eax, %eax
    jne fail
    call *%edi
    cmpl $45, %eax
    jne fail

    movl $'M', %ebp
    movl $48, 4(%esp)
    call9 19
    testl %eax, %eax
    js fail
    jz shared_child
    movl %eax, %edi
    movl $0x1337, 4(%esp)
    movl $71, 8(%esp)
    call9 34
    cmpl $72, %eax
    jne fail
    cmpl $0x6b, 0x2000
    jne fail
    movl $0x2020, 4(%esp)
    movl $1500, 8(%esp)
    call9 52
    cmpl $1, %eax
    jne fail
    cmpl $0, 0x2020
    jne fail
    movl $0x2040, 4(%esp)
    call9 36
    cmpl %edi, %eax
    jne fail
    cmpb $' ', 0x204b
    jne fail
    cmpb $0, 0x2070
    jne fail

    movl $'L', %ebp
    movl $0, 0x2000
    movl $0x2000, 4(%esp)
    movl $4096, 8(%esp)
    call9 32
    testl %eax, %eax
    jne fail
    cmpl $0xa9, 0x2000
    jne fail
    movl $0x1000, 4(%esp)
    call9 32
    testl %eax, %eax
    jne fail

    movl $1, 4(%esp)
    leal success-.Lbase(%ebx), %eax
    movl %eax, 8(%esp)
    movl $success_len, 12(%esp)
    call9 20
    cmpl $success_len, %eax
    jne fail

    movl $'H', %ebp
    leal echo-.Lbase(%ebx), %eax
    movl %eax, 4(%esp)
    movl %eax, 32(%esp)
    leal back_to_elf-.Lbase(%ebx), %eax
    movl %eax, 36(%esp)
    movl $0, 40(%esp)
    leal 32(%esp), %eax
    movl %eax, 8(%esp)
    call9 7
    jmp fail

shared_child:
    movl $0x6b, 0x2000
    movl $0x1337, 4(%esp)
    movl $72, 8(%esp)
    call9 34
    cmpl $71, %eax
    jne fail
    movl $50, 4(%esp)
    call9 17
    movl $0x2020, 4(%esp)
    movl $1, 8(%esp)
    call9 38
    cmpl $1, %eax
    jne fail
    movl $0, 4(%esp)
    call9 8
    jmp fail

child:
    movl $'S', %ebp
    movl 60(%esp), %eax
    cmpl $42, (%eax)
    jne fail
    movl $44, (%eax)
    movl 56(%esp), %eax
    cmpl $41, (%eax)
    jne fail
    movl $43, 4096(%eax)
    movl %eax, 4(%esp)
    movl $4096, 8(%esp)
    call9 32
    testl %eax, %eax
    jne fail
    cmpl $71, (%edi)
    jne fail
    movl $72, (%edi)
    movl $0, 4(%esp)
    call9 8
    jmp fail

note_handler:
    cmpl $0, (%esp)
    jne fail
    movl 4(%esp), %eax
    cmpl $0, -4(%eax)
    jne fail
    movl 8(%esp), %edx
    cmpl $0x3a737973, (%edx)
    jne fail
    movl $111, 28(%eax)
    addl $2, 56(%eax)
    movl $0, 4(%esp)
    call9 29
    jmp fail

fail:
    subl $24, %esp
    movl $1, 4(%esp)
    leal 16(%esp), %eax
    movl %eax, 8(%esp)
    movl $2, 12(%esp)
    movl %ebp, 16(%esp)
    movb $10, 17(%esp)
    call9 20
    leal failure-.Lbase(%ebx), %eax
    movl %eax, 4(%esp)
    call9 8
    ud2

data_path:
    .asciz "/tmp/native/native-data"
patch:
    .ascii "XY"
echo:
    .asciz "/bin/echo"
back_to_elf:
    .asciz "native-exec-elf-ok"
success:
    .ascii "native-plan9-ok\n"
    .set success_len, . - success
failure:
    .asciz "native-386-failed"
memory_name:
    .asciz "memory"
shared_name:
    .asciz "shared"
self_path:
    .asciz "/tmp/native/native-smoke"
exec_argument:
    .asciz "exec"
