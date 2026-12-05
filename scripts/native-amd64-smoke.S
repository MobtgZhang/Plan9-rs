    .text
    .code64

    .macro call9 number
    movl $\number, %ebp
    syscall
    .endm

    leaq startup_phase(%rip), %rbx
    movabs $0x7fffffffefb8, %r12
    cmpq %r12, %rax
    jne fail
    cmpl $0, 64(%rax)
    je fail
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %r13
    cmpl $0x676e6f6c, (%r13)
    je exit_long
    cmpl $0x70646162, (%r13)
    je exit_invalid
    cmpl $0x63657865, (%r13)
    je after_native_exec
    cmpl $0x73626c74, (%r13)
    je tlb_shootdown
    cmpl $0x64677261, (%r13)
    jne fail
    cmpb $0, 4(%r13)
    jne fail
    cmpq $0, 24(%rsp)
    jne fail

    movl $0x400000, %r14d
    cmpb $0xa9, (%r14)
    jne fail
    cmpq $0, 8(%r14)
    jne fail
    movq $123, 8(%r14)
    subq $64, %rsp

    leaq time_phase(%rip), %rbx
    call9 53
    movabs $0x1b391b79e267ae00, %rcx
    cmpq %rcx, %rax
    jb fail
    movabs $0x1b391bbfbbcc6600, %rcx
    cmpq %rcx, %rax
    jae fail
    movq %rax, 48(%rsp)
    movq $100, 8(%rsp)
    call9 17
    testq %rax, %rax
    jne fail
    call9 53
    testq %rax, %rax
    js fail
    cmpq 48(%rsp), %rax
    jbe fail

    leaq break_phase(%rip), %rbx
    movq $0, 8(%rsp)
    call9 24
    cmpq $0x401000, %rax
    jne fail
    movq %rax, %r13
    leaq 0x1001(%r13), %rax
    movq %rax, 8(%rsp)
    call9 24
    testq %rax, %rax
    jne fail
    cmpq $0, 0x1000(%r13)
    jne fail
    movq $57, 0x1000(%r13)
    movq %r13, 8(%rsp)
    movq $0, 16(%rsp)
    call9 12
    cmpq %r13, %rax
    jne fail
    leaq 0x1000(%r13), %rax
    movq %rax, 16(%rsp)
    call9 12
    testq %rax, %rax
    jne fail
    leaq 0x1001(%r13), %rax
    movq %rax, 8(%rsp)
    call9 24
    testq %rax, %rax
    jne fail
    cmpq $0, 0x1000(%r13)
    jne fail
    movq $71, 0x1000(%r13)
    movq $0x1000001, 8(%rsp)
    call9 24
    cmpq $-1, %rax
    jne fail

    leaq note_phase(%rip), %rbx
    leaq note_handler(%rip), %rax
    movq %rax, 8(%rsp)
    call9 28
    testq %rax, %rax
    jne fail
    movq $0, (%r13)
    movq %rsp, %r12
    ud2
    cmpq $111, %rax
    jne fail
    cmpq %rsp, %r12
    jne fail
    movq $1, (%r13)
    ud2
    cmpq $222, %rax
    jne fail
    cmpq %rsp, %r12
    jne fail
    movq $0, 8(%rsp)
    call9 28
    testq %rax, %rax
    jne fail

    leaq error_phase(%rip), %rbx
    leaq missing(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    cmpq $-1, %rax
    jne fail
    leaq 16(%r14), %rax
    movq %rax, 8(%rsp)
    movq $128, 16(%rsp)
    call9 41
    testq %rax, %rax
    jne fail
    cmpb $0, 16(%r14)
    je fail
    movb $0, 16(%r14)
    movq $9999, 8(%rsp)
    call9 4
    cmpq $-1, %rax
    jne fail
    leaq 16(%r14), %rax
    movq %rax, 8(%rsp)
    movb $0x5a, 80(%r14)
    call9 1
    testq %rax, %rax
    jne fail
    cmpb $'f', 16(%r14)
    jne fail
    cmpb $0x5a, 80(%r14)
    jne fail
    call9 26
    leaq old_wstat_error(%rip), %rdi
    call check_error
    call9 27
    leaq old_fwstat_error(%rip), %rdi
    call check_error

    leaq local_io_phase(%rip), %rbx
    leaq local_file(%rip), %rdi
    call positioned_io
    leaq remote_io_phase(%rip), %rbx
    leaq remote_file(%rip), %rdi
    call positioned_io
    leaq alias_phase(%rip), %rbx
    call alias_stat
    leaq seek_phase(%rip), %rbx
    call seek_errors
    leaq dir_read_phase(%rip), %rbx
    leaq local_directory(%rip), %rdi
    call directory_reads
    leaq remote_directory(%rip), %rdi
    call directory_reads
    leaq wstat_phase(%rip), %rbx
    call malformed_wstat
    leaq alias_phase(%rip), %rbx
    call mount_point_mutations
    leaq pipe_phase(%rip), %rbx
    call pipe_exhaustion
    leaq fd_phase(%rip), %rbx
    call descriptor_device
    leaq open_mode_phase(%rip), %rbx
    call open_modes
    leaq orclose_local_phase(%rip), %rbx
    leaq local_orclose(%rip), %rdi
    call remove_on_close
    leaq orclose_remote_phase(%rip), %rbx
    leaq remote_orclose(%rip), %rdi
    call remove_on_close
    leaq orclose_env_phase(%rip), %rbx
    leaq env_orclose(%rip), %rdi
    call remove_on_close
    call env_group_close
    leaq env_metadata_phase(%rip), %rbx
    call env_metadata

    leaq segment_phase(%rip), %rbx
    movq $0, 8(%rsp)
    leaq shared_name(%rip), %rax
    movq %rax, 16(%rsp)
    movq $0, 24(%rsp)
    movq $8192, 32(%rsp)
    call9 30
    testq %rax, %rax
    jle fail
    movq %rax, %r15
    cmpq $0, (%r15)
    jne fail
    movq $41, (%r15)
    movq $64, 8(%rsp)
    leaq memory_name(%rip), %rax
    movq %rax, 16(%rsp)
    movq $0x801000, 24(%rsp)
    movq $4096, 32(%rsp)
    call9 30
    cmpq $0x801000, %rax
    jne fail
    movq %rax, %r12
    movq $42, (%r12)

    leaq fork_phase(%rip), %rbx
    movq $20, 8(%rsp)
    call9 19
    testq %rax, %rax
    js fail
    jz child
    leaq 16(%r14), %rax
    movq %rax, 8(%rsp)
    movl $128, 16(%rsp)
    movl $-1, 20(%rsp)
    call9 47
    testq %rax, %rax
    jle fail
    cmpw $0x2727, 14(%r14,%rax)
    jne fail
    cmpq $123, 8(%r14)
    jne fail
    cmpq $71, 0x1000(%r13)
    jne fail
    call check_exit_wait
    leaq segment_phase(%rip), %rbx
    leaq 0x1000(%r13), %rax
    movq %rax, 8(%rsp)
    movq $4096, 16(%rsp)
    call9 32
    testq %rax, %rax
    jne fail
    cmpq $0, 0x1000(%r13)
    jne fail
    cmpq $42, (%r12)
    jne fail
    cmpq $0, (%r15)
    jne fail
    cmpq $43, 4096(%r15)
    jne fail
    movq %r15, 8(%rsp)
    movq $1, 16(%rsp)
    call9 32
    testq %rax, %rax
    jne fail
    cmpq $43, 4096(%r15)
    jne fail
    movq %r15, 8(%rsp)
    call9 31
    testq %rax, %rax
    jne fail
    call9 31
    cmpq $-1, %rax
    jne fail
    movq $0, 8(%rsp)
    leaq shared_name(%rip), %rax
    movq %rax, 16(%rsp)
    movq $0x800000, 24(%rsp)
    movq $4096, 32(%rsp)
    call9 30
    cmpq $0x800000, %rax
    jne fail
    movq $45, (%rax)
    leaq self_path(%rip), %rax
    movq %rax, 8(%rsp)
    movq %rax, 32(%rsp)
    leaq exec_argument(%rip), %rax
    movq %rax, 40(%rsp)
    movq $0, 48(%rsp)
    leaq 32(%rsp), %rax
    movq %rax, 16(%rsp)
    call9 7
    jmp fail

exit_long:
    subq $32, %rsp
    leaq long_status(%rip), %rax
    movq %rax, 8(%rsp)
    call9 8
    jmp fail

exit_invalid:
    subq $32, %rsp
    movq $1, 8(%rsp)
    call9 8
    jmp fail

check_exit_wait:
    leaq exit_wait_phase(%rip), %rbx
    subq $40, %rsp
    movq $20, 8(%rsp)
    call9 19
    testq %rax, %rax
    js fail
    jz exit_invalid
    movq %rax, 24(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 8(%rsp)
    call9 36
    cmpq 24(%rsp), %rax
    jne fail
    movl 24(%rsp), %r9d
    leaq 64(%r14), %rsi
    leaq invalid_status(%rip), %rdi
    call check_named_wait
    cmpb $0, (%rsi)
    jne fail

    movq $20, 8(%rsp)
    call9 19
    testq %rax, %rax
    js fail
    jz exit_quoted
    movq %rax, 24(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 8(%rsp)
    movl $224, 16(%rsp)
    call9 47
    testq %rax, %rax
    jle fail
    movl 24(%rsp), %r9d
    call check_quoted_wait
    cmpb $0, (%rsi)
    jne fail

    leaq proc_wait_path(%rip), %rsi
    leaq 16(%r14), %rdi
    movl $22, %ecx
    rep movsb
    movabs $0x7fffffffefb8, %rax
    movl 64(%rax), %eax
    leaq 31(%r14), %rdi
    movl $10, %ecx
    movl $10, %r8d
wait_path_digit:
    xorl %edx, %edx
    divl %r8d
    addb $'0', %dl
    movb %dl, (%rdi)
    decq %rdi
    loop wait_path_digit
    leaq 16(%r14), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 32(%rsp)
    movq $20, 8(%rsp)
    call9 19
    testq %rax, %rax
    js fail
    jz exit_quoted
    movl %eax, %r9d
    leaq 16(%r14), %rdi
    movl $224, %ecx
    movb $0x5a, %al
    rep stosb
    movq 32(%rsp), %rax
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $224, 24(%rsp)
    call9 15
    testq %rax, %rax
    jle fail
    cmpb $0x5a, 16(%r14,%rax)
    jne fail
    call check_quoted_wait
    cmpb $0x5a, (%rsi)
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    addq $40, %rsp
    ret

check_quoted_wait:
    leaq 16(%r14), %rsi
    movl $4, %ecx
wait_field:
    lodsb
    testb %al, %al
    jz fail
    cmpb $' ', %al
    jne wait_field
    loop wait_field
    lodsb
    cmpb $0x27, %al
    jne fail
    leaq quoted_wait_status(%rip), %rdi

check_named_wait:
    movq %rdi, %r8
    leaq wait_name(%rip), %rdi
    movl $13, %ecx
    repe cmpsb
    jne fail
    xorl %edx, %edx
wait_pid_digit:
    lodsb
    cmpb $':', %al
    je wait_pid_end
    subb $'0', %al
    cmpb $9, %al
    ja fail
    movzbl %al, %eax
    imull $10, %edx, %edx
    addl %eax, %edx
    jmp wait_pid_digit
wait_pid_end:
    cmpl %r9d, %edx
    jne fail
    movq %r8, %rdi
wait_status_byte:
    cmpb $0, (%rdi)
    je wait_status_end
    cmpsb
    jne fail
    jmp wait_status_byte
wait_status_end:
    ret

exit_quoted:
    leaq quoted_status(%rip), %rax
    movq %rax, 8(%rsp)
    call9 8
    jmp fail

tlb_shootdown:
    leaq tlb_phase(%rip), %rbx
    subq $96, %rsp
    rdtscp
    testl %ecx, %ecx
    jne fail
    movq $0, 8(%rsp)
    leaq shared_name(%rip), %rax
    movq %rax, 16(%rsp)
    movq $0, 24(%rsp)
    movq $8192, 32(%rsp)
    call9 30
    testq %rax, %rax
    jle fail
    movq %rax, %r15
    movq $0x1234, (%r15)
    movq $0, 4096(%r15)
    movq $48, 8(%rsp)
    call9 19
    testq %rax, %rax
    js fail
    jz tlb_remote
    movq %rax, %r14
    leaq tlb_proc_path(%rip), %rsi
    leaq 48(%rsp), %rdi
    movl $21, %ecx
    rep movsb
    leaq 63(%rsp), %rdi
    movl $10, %ecx
    movl $10, %r8d
tlb_pid_digit:
    xorl %edx, %edx
    divl %r8d
    addb $'0', %dl
    movb %dl, (%rdi)
    decq %rdi
    loop tlb_pid_digit
    leaq 48(%rsp), %rax
    movq %rax, 8(%rsp)
    movq $1, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    leaq tlb_wire(%rip), %rax
    movq %rax, 16(%rsp)
    movq $7, 24(%rsp)
    movq $-1, 32(%rsp)
    call9 51
    cmpq $7, %rax
    jne fail
    call9 4
tlb_wait_remote:
    pause
    cmpq $1, 4096(%r15)
    jne tlb_wait_remote
    movq %r15, 8(%rsp)
    movq $4096, 16(%rsp)
    call9 32
    testq %rax, %rax
    jne fail
    movq $2, 4096(%r15)
    leaq 0x400010, %rax
    movq %rax, 8(%rsp)
    call9 36
    cmpq %r14, %rax
    jne fail
    cmpq $3, 4096(%r15)
    jne fail
    movq $1, 8(%rsp)
    leaq tlb_success(%rip), %rax
    movq %rax, 16(%rsp)
    movq $tlb_success_len, 24(%rsp)
    movq $-1, 32(%rsp)
    call9 51
    cmpq $tlb_success_len, %rax
    jne fail
    jmp tlb_exit
tlb_remote:
    pause
    rdtscp
    cmpl $1, %ecx
    jne tlb_remote
    cmpq $0x1234, (%r15)
    jne fail
    movq $1, 4096(%r15)
tlb_wait_free:
    pause
    cmpq $2, 4096(%r15)
    jne tlb_wait_free
    cmpq $0, (%r15)
    jne fail
    movq $3, 4096(%r15)
tlb_exit:
    movq $0, 8(%rsp)
    call9 8
    jmp fail

tlb_phase:
    .asciz "native AMD64 across-CPU segfree failed\n"
tlb_proc_path:
    .asciz "/proc/0000000000/ctl"
tlb_wire:
    .ascii "wired 1"
tlb_success:
    .ascii "smp-tlb-smoke-ok\n"
    .set tlb_success_len, . - tlb_success

after_native_exec:
    subq $64, %rsp
    leaq segment_phase(%rip), %rbx
    cmpq $45, 0x800000
    jne fail
    movq $0, 8(%rsp)
    leaq memory_name(%rip), %rax
    movq %rax, 16(%rsp)
    movq $0x801000, 24(%rsp)
    movq $4096, 32(%rsp)
    call9 30
    cmpq $0x801000, %rax
    jne fail
    cmpq $0, (%rax)
    jne fail
    movl $0x00002db8, (%rax)
    movw $0xc300, 4(%rax)
    movq %rax, %r12
    movq %rax, 8(%rsp)
    movq $6, 16(%rsp)
    call9 33
    testq %rax, %rax
    jne fail
    call *%r12
    cmpq $45, %rax
    jne fail

    leaq rfmem_phase(%rip), %rbx
    movq $77, 56(%rsp)
    movq $48, 8(%rsp)
    call9 19
    testq %rax, %rax
    js fail
    jz shared_child
    movq %rax, %r15
    movq $0x1337, 8(%rsp)
    movq $71, 16(%rsp)
    call9 34
    cmpq $72, %rax
    jne fail
    cmpq $77, 56(%rsp)
    jne fail
    cmpq $78, 0x400008
    jne fail
    cmpq $79, 0x402000
    jne fail
    movq $0x401000, 8(%rsp)
    call9 24
    cmpq $-1, %rax
    jne fail
    movq $0x1338, 8(%rsp)
    movq $73, 16(%rsp)
    call9 34
    cmpq $74, %rax
    jne fail
    movq $0x400020, 8(%rsp)
    movq $1500, 16(%rsp)
    call9 52
    cmpq $1, %rax
    jne fail
    cmpl $0, 0x400020
    jne fail
    leaq 0x400010, %rax
    movq %rax, 8(%rsp)
    call9 36
    cmpq %r15, %rax
    jne fail
    cmpb $' ', 0x40001b
    jne fail
    cmpb $0, 0x400040
    jne fail
    cmpq $78, 0x400008
    jne fail
    cmpq $79, 0x402000
    jne fail
    movq $0x401000, 8(%rsp)
    call9 24
    testq %rax, %rax
    jne fail

    leaq reload_phase(%rip), %rbx
    movl $0, 0x400000
    movq $0x400000, 8(%rsp)
    movq $4096, 16(%rsp)
    call9 32
    testq %rax, %rax
    jne fail
    cmpl $0xa9, 0x400000
    jne fail
    movq $0x200000, 8(%rsp)
    call9 32
    testq %rax, %rax
    jne fail

    leaq exec_phase(%rip), %rbx
    movq $1, 8(%rsp)
    leaq success(%rip), %rax
    movq %rax, 16(%rsp)
    movq $success_len, 24(%rsp)
    movq $-1, 32(%rsp)
    call9 51
    cmpq $success_len, %rax
    jne fail

    leaq echo(%rip), %rax
    movq %rax, 8(%rsp)
    movq %rax, 32(%rsp)
    leaq back_to_elf(%rip), %rax
    movq %rax, 40(%rsp)
    movq $0, 48(%rsp)
    leaq 32(%rsp), %rax
    movq %rax, 16(%rsp)
    call9 7
    jmp fail

child:
    leaq segment_phase(%rip), %rbx
    cmpq $42, (%r12)
    jne fail
    movq $44, (%r12)
    cmpq $41, (%r15)
    jne fail
    movq $43, 4096(%r15)
    movq %r15, 8(%rsp)
    movq $4096, 16(%rsp)
    call9 32
    testq %rax, %rax
    jne fail
    cmpq $123, 8(%r14)
    jne fail
    movq $456, 8(%r14)
    movq %r13, 8(%rsp)
    call9 24
    testq %rax, %rax
    jne fail
    movq $0, 8(%rsp)
    call9 8
    jmp fail

shared_child:
    cmpq $77, 56(%rsp)
    jne fail
    movq $76, 56(%rsp)
    movq $78, 0x400008
    movq $0x402001, 8(%rsp)
    call9 24
    testq %rax, %rax
    jne fail
    movq $79, 0x402000
    movq $0x1337, 8(%rsp)
    movq $72, 16(%rsp)
    call9 34
    cmpq $71, %rax
    jne fail
    movq $0x1338, 8(%rsp)
    movq $74, 16(%rsp)
    call9 34
    cmpq $73, %rax
    jne fail
    movq $50, 8(%rsp)
    call9 17
    movq $0x400020, 8(%rsp)
    movq $1, 16(%rsp)
    call9 38
    cmpq $1, %rax
    jne fail
    leaq true_command(%rip), %rax
    movq %rax, 8(%rsp)
    movq %rax, 32(%rsp)
    movq $0, 40(%rsp)
    leaq 32(%rsp), %rax
    movq %rax, 16(%rsp)
    call9 7
    jmp fail

note_handler:
    cmpq $0, (%rsp)
    jne fail
    cmpq %rbp, 8(%rsp)
    jne fail
    cmpq $0, -8(%rbp)
    jne fail
    movq 16(%rsp), %rdi
    cmpl $0x3a737973, (%rdi)
    jne fail
    cmpq %r12, 168(%rbp)
    jne fail
    cmpq $0, (%r13)
    jne save_note
    movq $111, (%rbp)
    addq $2, 144(%rbp)
    movq $0, 8(%rsp)
    call9 29
    jmp fail

save_note:
    movq 144(%rbp), %rax
    addq $2, %rax
    movq %rax, 8(%r13)
    leaq restart_note(%rip), %rax
    movq %rax, 144(%rbp)
    movq $2, 8(%rsp)
    call9 29
    jmp fail

restart_note:
    cmpq %rbp, 8(%rsp)
    jne fail
    movq 8(%r13), %rax
    movq %rax, 144(%rbp)
    movq $222, (%rbp)
    movq $3, 8(%rsp)
    call9 29
    jmp fail

positioned_io:
    subq $48, %rsp
    movq %rdi, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movb $0x5a, 132(%r14)
    call9 18
    testq %rax, %rax
    jne fail
    cmpb $'n', 16(%r14)
    jne fail
    cmpq $4, 120(%r14)
    jne fail
    cmpb $0x5a, 132(%r14)
    jne fail
    movq $2, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, %r15
    movq %r15, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    call9 11
    testq %rax, %rax
    jne fail
    cmpb $'n', 16(%r14)
    jne fail
    cmpq $4, 120(%r14)
    jne fail
    leaq patch(%rip), %rax
    movq %rax, 16(%rsp)
    movq $2, 24(%rsp)
    movq $-2, 32(%rsp)
    call9 51
    leaq negative_offset_error(%rip), %rdi
    call check_error
    movq $1, 32(%rsp)
    call9 51
    cmpq $2, %rax
    jne fail
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    movq $-2, 32(%rsp)
    call9 50
    leaq negative_offset_error(%rip), %rdi
    call check_error
    movq $2, 32(%rsp)
    call9 50
    cmpq $1, %rax
    jne fail
    cmpb $'Y', 16(%r14)
    jne fail
    movq $4, 24(%rsp)
    movq $-1, 32(%rsp)
    call9 50
    cmpq $4, %rax
    jne fail
    cmpw $0x5861, 16(%r14)
    jne fail
    cmpw $0x0a59, 18(%r14)
    jne fail
    leaq 136(%r14), %rax
    movq %rax, 8(%rsp)
    movq %r15, 16(%rsp)
    movq $-1, 24(%rsp)
    movq $2, 32(%rsp)
    call9 39
    testq %rax, %rax
    jne fail
    cmpq $3, 136(%r14)
    jne fail
    movq $-5, 24(%rsp)
    call9 39
    leaq negative_offset_error(%rip), %rdi
    call check_error
    cmpq $3, 136(%r14)
    jne fail
    movq %r15, 8(%rsp)
    movq $0x1ffffffff, %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    call9 16
    cmpq $2, %rax
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    addq $48, %rsp
    ret

descriptor_device:
    subq $48, %rsp
    leaq local_file(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    movq $71, 16(%rsp)
    call9 5
    cmpq $71, %rax
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    leaq fd_data(%rip), %rax
    movq %rax, 8(%rsp)
    movq $1, 16(%rsp)
    call9 14
    leaq bad_descriptor_use(%rip), %rdi
    call check_error
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    call9 15
    cmpq $1, %rax
    jne fail
    cmpb $'a', 16(%r14)
    jne fail
    call9 4
    testq %rax, %rax
    jne fail

    leaq fd_control(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0x40, 16(%rsp)
    call9 14
    leaq descriptor_permission(%rip), %rdi
    call check_error
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, %r15
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $128, 24(%rsp)
    movq $0, 32(%rsp)
    call9 50
    cmpq $fd_path_len, %rax
    jle fail
    cmpl $0x72203137, 17(%r14)
    jne fail
    leaq 16-fd_path_len(%r14,%rax), %rsi
    leaq fd_path_line(%rip), %rdi
    movl $fd_path_len, %ecx
    repe cmpsb
    jne fail
    cmpw $0x2031, -fd_path_len-2(%rsi)
    jne fail

    movq $71, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq %r15, 8(%rsp)
    call9 15
    leaq descriptor_closed(%rip), %rdi
    call check_error
    movq $71, 16(%rsp)
    call9 5
    cmpq $71, %rax
    jne fail
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $4, 24(%rsp)
    call9 15
    cmpq $4, %rax
    jne fail
    cmpl $0x20313720, 16(%r14)
    jne fail
    movq $71, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq %r15, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    addq $48, %rsp
    ret

open_modes:
    subq $32, %rsp
    leaq directory(%rip), %rax
    movq %rax, 8(%rsp)
    movq $3, 16(%rsp)
    call9 14
    leaq exec_directory_error(%rip), %rdi
    call check_error
    leaq self_path(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0x1000, 16(%rsp)
    call9 14
    leaq bad_argument_error(%rip), %rdi
    call check_error
    movq $3, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movl $1, 24(%rsp)
    movl $-1, 28(%rsp)
    call9 15
    cmpq $1, %rax
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    addq $32, %rsp
    ret

remove_on_close:
    subq $48, %rsp
    movq %rdi, 32(%rsp)
    movq $0x42, 40(%rsp)
create_with_remove_mode:
    movq 32(%rsp), %rax
    movq %rax, 8(%rsp)
    movq 40(%rsp), %rax
    movq %rax, 16(%rsp)
    movq $0600, 24(%rsp)
    call9 22
    testq %rax, %rax
    js fail
    cmpq $0x42, 40(%rsp)
    je duplicate_remove_channel
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq 32(%rsp), %rax
    movq %rax, 8(%rsp)
    movq $0x40, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
duplicate_remove_channel:
    movq %rax, 8(%rsp)
    movq $-1, 16(%rsp)
    call9 5
    testq %rax, %rax
    js fail
    movq %rax, 24(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq 32(%rsp), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq 24(%rsp), %rax
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq 32(%rsp), %rax
    movq %rax, 8(%rsp)
    call9 14
    cmpq $-1, %rax
    jne fail
    cmpq $2, 40(%rsp)
    je remove_on_close_done
    movq $2, 40(%rsp)
    jmp create_with_remove_mode
remove_on_close_done:
    addq $48, %rsp
    ret

env_group_close:
    subq $32, %rsp
    leaq env_orclose(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0x42, 16(%rsp)
    movq $0600, 24(%rsp)
    call9 22
    testq %rax, %rax
    js fail
    movq %rax, 24(%rsp)
    movq $2, 8(%rsp)
    call9 19
    testq %rax, %rax
    jne fail
    movq 24(%rsp), %rax
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    leaq env_orclose(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    addq $32, %rsp
    ret

env_metadata:
    subq $64, %rsp
    leaq env_config(%rip), %rax
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $128, 24(%rsp)
    call9 42
    testq %rax, %rax
    jle fail
    cmpl $0664, 37(%r14)
    jne fail
    leaq env_dir(%rip), %rax
    movq %rax, 8(%rsp)
    call9 42
    testq %rax, %rax
    jle fail
    movl 25(%r14), %eax
    movl %eax, 56(%rsp)
    leaq env_first(%rip), %rax
    movq %rax, 8(%rsp)
    movq $2, 16(%rsp)
    movq $0666, 24(%rsp)
    call9 22
    testq %rax, %rax
    js fail
    movq %rax, 40(%rsp)
    movq %rax, 8(%rsp)
    leaq patch(%rip), %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    movq $524287, 32(%rsp)
    call9 51
    cmpq $1, %rax
    jne fail
    movq $524288, 32(%rsp)
    call9 51
    leaq env_size_error(%rip), %rdi
    call check_error
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $2, 24(%rsp)
    movq $524286, 32(%rsp)
    call9 50
    cmpq $2, %rax
    jne fail
    cmpw $0x5800, 16(%r14)
    jne fail
    movq $128, 24(%rsp)
    call9 43
    testq %rax, %rax
    jle fail
    cmpl $1, 25(%r14)
    jne fail
    cmpq $524288, 49(%r14)
    jne fail
    leaq env_dir(%rip), %rax
    movq %rax, 8(%rsp)
    call9 42
    testq %rax, %rax
    jle fail
    movl 56(%rsp), %eax
    addl $2, %eax
    cmpl %eax, 25(%r14)
    jne fail
    leaq env_second(%rip), %rax
    movq %rax, 8(%rsp)
    movq $2, 16(%rsp)
    movq $0666, 24(%rsp)
    call9 22
    testq %rax, %rax
    js fail
    movq %rax, 48(%rsp)
    movq %rax, 8(%rsp)
    leaq patch(%rip), %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    movq $524287, 32(%rsp)
    call9 51
    leaq env_quota_error(%rip), %rdi
    call check_error
    leaq env_first(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0x10, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq 40(%rsp), %rax
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movq $128, 24(%rsp)
    call9 43
    testq %rax, %rax
    jle fail
    cmpl $2, 25(%r14)
    jne fail
    cmpq $0, 49(%r14)
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    movq 48(%rsp), %rax
    movq %rax, 8(%rsp)
    leaq patch(%rip), %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    call9 51
    cmpq $1, %rax
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    leaq env_first(%rip), %rax
    movq %rax, 8(%rsp)
    call9 25
    testq %rax, %rax
    jne fail
    leaq env_second(%rip), %rax
    movq %rax, 8(%rsp)
    call9 25
    testq %rax, %rax
    jne fail
    addq $64, %rsp
    ret

check_error:
    cmpq $-1, %rax
    jne fail
    subq $24, %rsp
    leaq 144(%r14), %rsi
    movq %rsi, 8(%rsp)
    movl $64, 16(%rsp)
    movl $-1, 20(%rsp)
    call9 41
    testq %rax, %rax
    jne fail
compare_error:
    movb (%rdi), %al
    cmpb (%rsi), %al
    jne fail
    incq %rdi
    incq %rsi
    testb %al, %al
    jne compare_error
    addq $24, %rsp
    ret

alias_stat:
    subq $32, %rsp
    leaq alias_file(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    leaq 16(%r14), %rax
    movq %rax, 16(%rsp)
    movl $128, 24(%rsp)
    movl $-1, 28(%rsp)
    call9 43
    testq %rax, %rax
    jle fail
    cmpw $12, 57(%r14)
    jne fail
    leaq 59(%r14), %rsi
    leaq alias_name(%rip), %rdi
    movl $12, %ecx
    repe cmpsb
    jne fail
    call9 11
    testq %rax, %rax
    jne fail
    leaq 16(%r14), %rsi
    leaq alias_name(%rip), %rdi
    movl $13, %ecx
    repe cmpsb
    jne fail
    call9 4
    testq %rax, %rax
    jne fail
    addq $32, %rsp
    ret

malformed_wstat:
    subq $32, %rsp
    leaq missing(%rip), %rax
    movq %rax, 8(%rsp)
    leaq rename_stat(%rip), %rax
    movq %rax, 16(%rsp)
    movq $2, 24(%rsp)
    call9 44
    leaq malformed_stat_error(%rip), %rdi
    call check_error
    leaq 384(%r14), %rdi
    leaq rename_stat(%rip), %rsi
    movl $rename_stat_size, %ecx
    rep movsb
    movw $0xffff, 425(%r14)
    leaq 384(%r14), %rax
    movq %rax, 16(%rsp)
    movq $rename_stat_size, 24(%rsp)
    call9 44
    leaq malformed_stat_error(%rip), %rdi
    call check_error
    movq $9999, 8(%rsp)
    call9 45
    leaq malformed_stat_error(%rip), %rdi
    call check_error
    addq $32, %rsp
    ret

mount_point_mutations:
    subq $32, %rsp
    leaq alias_file(%rip), %rax
    movq %rax, 8(%rsp)
    call9 25
    leaq mount_point_error(%rip), %rdi
    call check_error
    leaq rename_stat(%rip), %rax
    movq %rax, 16(%rsp)
    movq $rename_stat_size, 24(%rsp)
    call9 44
    leaq mount_point_error(%rip), %rdi
    call check_error
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, 8(%rsp)
    leaq rename_stat(%rip), %rax
    movq %rax, 16(%rsp)
    call9 45
    leaq mount_point_error(%rip), %rdi
    call check_error
    call9 4
    testq %rax, %rax
    jne fail
    leaq mount_child(%rip), %rax
    movq %rax, 8(%rsp)
    call9 44
    cmpq $rename_stat_size, %rax
    jne fail
    leaq renamed_child(%rip), %rax
    movq %rax, 8(%rsp)
    call9 25
    testq %rax, %rax
    jne fail
    addq $32, %rsp
    ret

pipe_exhaustion:
    pushq %r15
    subq $432, %rsp
    xorl %r15d, %r15d
    movq $1, 8(%rsp)
    movq $-1, 16(%rsp)
pipe_fill:
    call9 5
    testq %rax, %rax
    js pipe_full
    cmpq $100, %r15
    jae fail
    movl %eax, 32(%rsp,%r15,4)
    incq %r15
    jmp pipe_fill
pipe_full:
    testq %r15, %r15
    je fail
    leaq fd_full_error(%rip), %rdi
    call check_error
    movq $-2, 16(%rsp)
    call9 5
    leaq descriptor_closed(%rip), %rdi
    call check_error
    movq $0, 16(%rsp)
    leaq local_file(%rip), %rax
    movq %rax, 8(%rsp)
    call9 14
    leaq fd_full_error(%rip), %rdi
    call check_error
    leaq remote_file(%rip), %rax
    movq %rax, 8(%rsp)
    call9 14
    leaq fd_full_error(%rip), %rdi
    call check_error
    leaq exhausted_create(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0x41, 16(%rsp)
    movq $0666, 24(%rsp)
    call9 22
    leaq fd_full_error(%rip), %rdi
    call check_error
    leaq exhausted_create(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    leaq missing_file_error(%rip), %rdi
    call check_error
    movl 28(%rsp,%r15,4), %eax
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movq $0, 24(%rsp)
    leaq 24(%rsp), %rax
    movq %rax, 8(%rsp)
    call9 21
    leaq fd_full_error(%rip), %rdi
    call check_error
    cmpq $-1, 24(%rsp)
    jne fail
    movq $1, 8(%rsp)
    movq $-1, 16(%rsp)
    call9 5
    cmpl 28(%rsp,%r15,4), %eax
    jne fail
pipe_release:
    decq %r15
    movl 32(%rsp,%r15,4), %eax
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    testq %r15, %r15
    jne pipe_release
    addq $432, %rsp
    popq %r15
    ret

seek_errors:
    subq $40, %rsp
    leaq directory(%rip), %rax
    movq %rax, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, %r15
    leaq 136(%r14), %rax
    movq %rax, 8(%rsp)
    movq %r15, 16(%rsp)
    movq $0, 24(%rsp)
    movq $1, 32(%rsp)
    call9 39
    leaq directory_seek_error(%rip), %rdi
    call check_error
    movq $256, 32(%rsp)
    call9 39
    leaq bad_argument_error(%rip), %rdi
    call check_error
    movq $0, 32(%rsp)
    call9 39
    testq %rax, %rax
    jne fail
    movq %r15, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    leaq 136(%r14), %rax
    movq %rax, 8(%rsp)
    call9 21
    testq %rax, %rax
    jne fail
    movl 136(%r14), %eax
    movq %rax, 16(%rsp)
    call9 39
    leaq stream_seek_error(%rip), %rdi
    call check_error
    movl 136(%r14), %eax
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    movl 140(%r14), %eax
    movq %rax, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    addq $40, %rsp
    ret

directory_reads:
    subq $48, %rsp
    movq %rdi, 8(%rsp)
    movq $0, 16(%rsp)
    call9 14
    testq %rax, %rax
    js fail
    movq %rax, %r15
    movq %r15, 8(%rsp)
    leaq 256(%r14), %rax
    movq %rax, 16(%rsp)
    movq $128, 24(%rsp)
    movq $-1, 32(%rsp)
    call9 50
    testq %rax, %rax
    jle fail
    movq %rax, 40(%rsp)
    leaq 384(%r14), %rax
    movq %rax, 16(%rsp)
    movq $1, 32(%rsp)
    call9 50
    leaq directory_pread_error(%rip), %rdi
    call check_error
    movq 40(%rsp), %rax
    movq %rax, 32(%rsp)
    call9 50
    testq %rax, %rax
    js fail
    movq $0, 32(%rsp)
    call9 50
    cmpq 40(%rsp), %rax
    jne fail
    leaq 256(%r14), %rsi
    leaq 384(%r14), %rdi
    movq %rax, %rcx
    repe cmpsb
    jne fail
    movq %r15, 8(%rsp)
    call9 4
    testq %rax, %rax
    jne fail
    addq $48, %rsp
    ret

fail:
    andq $-16, %rsp
    subq $48, %rsp
    xorl %ecx, %ecx
count_phase:
    cmpb $0, (%rbx,%rcx)
    je report_phase
    incq %rcx
    jmp count_phase
report_phase:
    movq $2, 8(%rsp)
    movq %rbx, 16(%rsp)
    movq %rcx, 24(%rsp)
    call9 20
    leaq failure(%rip), %rax
    movq %rax, 8(%rsp)
    call9 8
    ud2

missing:
    .asciz "/no-such-native-test-file"
local_file:
    .asciz "/tmp/native-local"
remote_file:
    .asciz "/tmp/native/native-data"
local_orclose:
    .asciz "/tmp/native-orclose"
remote_orclose:
    .asciz "/tmp/native/orclose"
env_orclose:
    .asciz "/env/native_orclose"
env_dir:
    .asciz "/env"
env_config:
    .asciz "#ec/cputype"
env_first:
    .asciz "/env/native_first"
env_second:
    .asciz "/env/native_second"
env_size_error:
    .asciz "read or write too large"
env_quota_error:
    .asciz "out of memory"
alias_file:
    .ascii "/tmp/"
alias_name:
    .asciz "native-alias"
mount_point_error:
    .asciz "is a mount point"
mount_child:
    .asciz "/tmp/native-mount-target/inside"
renamed_child:
    .asciz "/tmp/native-mount-source/renamed"
rename_stat:
    .short rename_stat_size - 2
    .fill 39, 1, 0xff
    .short 7
    .ascii "renamed"
    .short 0, 0, 0
    .set rename_stat_size, . - rename_stat
directory:
    .asciz "/tmp/native"
fd_data:
    .asciz "#d/71"
fd_control:
    .asciz "#d/71ctl"
fd_path_line:
    .ascii "/tmp/native-local\n"
    .set fd_path_len, . - fd_path_line
bad_descriptor_use:
    .asciz "inappropriate use of fd"
descriptor_permission:
    .asciz "permission denied"
descriptor_closed:
    .asciz "fd out of range or not open"
fd_full_error:
    .asciz "no free file descriptors"
exhausted_create:
    .asciz "/tmp/native-exhausted-create"
missing_file_error:
    .asciz "file does not exist"
old_wstat_error:
    .asciz "old wstat system call - recompile"
old_fwstat_error:
    .asciz "old fwstat system call - recompile"
negative_offset_error:
    .asciz "negative i/o offset"
directory_seek_error:
    .asciz "file is a directory"
directory_pread_error:
    .asciz "seek in directory"
malformed_stat_error:
    .asciz "malformed stat buffer"
local_directory:
    .asciz "/tmp/native-mount-source"
remote_directory:
    .asciz "/tmp/native"
bad_argument_error:
    .asciz "bad arg in system call"
exec_directory_error:
    .asciz "cannot exec directory"
stream_seek_error:
    .asciz "seek on a stream"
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
    .asciz "native-amd64-failed"
startup_phase:
    .asciz "native AMD64 startup failed\n"
time_phase:
    .asciz "native AMD64 nsec failed\n"
break_phase:
    .asciz "native AMD64 brk or segbrk failed\n"
note_phase:
    .asciz "native AMD64 notify or noted failed\n"
error_phase:
    .asciz "native AMD64 errstr failed\n"
alias_phase:
    .asciz "native AMD64 fstat namespace name failed\n"
seek_phase:
    .asciz "native AMD64 directory or pipe seek failed\n"
dir_read_phase:
    .asciz "native AMD64 directory pread failed\n"
wstat_phase:
    .asciz "native AMD64 malformed wstat validation failed\n"
pipe_phase:
    .asciz "native AMD64 pipe descriptor exhaustion failed\n"
fd_phase:
    .asciz "native AMD64 descriptor device failed\n"
open_mode_phase:
    .asciz "native AMD64 open mode failed\n"
orclose_local_phase:
    .asciz "native AMD64 RAM file remove-on-close failed\n"
orclose_remote_phase:
    .asciz "native AMD64 9P file remove-on-close failed\n"
orclose_env_phase:
    .asciz "native AMD64 environment file remove-on-close failed\n"
env_metadata_phase:
    .asciz "native AMD64 environment metadata or quota failed\n"
local_io_phase:
    .asciz "native AMD64 local positioned I/O failed\n"
remote_io_phase:
    .asciz "native AMD64 9P positioned I/O failed\n"
fork_phase:
    .asciz "native AMD64 rfork or await failed\n"
exit_wait_phase:
    .asciz "native AMD64 exit status or wait formatting failed\n"
wait_name:
    .ascii "native-smoke "
proc_wait_path:
    .asciz "/proc/0000000000/wait"
invalid_status:
    .asciz " invalid exit string"
quoted_status:
    .asciz "isn't empty"
quoted_wait_status:
    .asciz " isn''t empty'"
long_status:
    .fill 160, 1, 'X'
    .byte 0
rfmem_phase:
    .asciz "native AMD64 shared data, bss, or stack isolation failed\n"
exec_phase:
    .asciz "native AMD64 exec failed\n"
segment_phase:
    .asciz "native AMD64 anonymous segment failed\n"
reload_phase:
    .asciz "native AMD64 executable segment reload failed\n"
memory_name:
    .asciz "memory"
true_command:
    .asciz "/bin/true"
shared_name:
    .asciz "shared"
self_path:
    .asciz "/tmp/native/native-smoke"
exec_argument:
    .asciz "exec"
