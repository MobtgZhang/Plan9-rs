//! Stack unwinding and register diagnostics for kernel panics.

#[inline(never)]
#[cfg(target_arch = "mips64")]
pub(crate) fn write(console: &mut impl core::fmt::Write) {
    use plan9_arch::mips64::cpu::read_cp0;

    unsafe extern "C" {
        static _bootstack_bottom: u8;
        static _bootstack_top: u8;
        static _mips_trap_stacks: u8;
        static _text_start: u8;
        static _text_end: u8;
    }
    let epc = read_cp0::<14, 0>();
    let _ = writeln!(console, "CP0 EPC={:#x} Cause={:#x} BadVAddr={:#x}",
        epc, read_cp0::<13, 0>(), read_cp0::<8, 0>());

    let stack: usize;
    unsafe {
        core::arch::asm!("move {stack}, $sp", stack = out(reg) stack, options(nomem, nostack));
    }
    let boot_stack = (&raw const _bootstack_bottom as usize)..(&raw const _bootstack_top as usize);
    let stack_size = super::smp::STACK_SIZE;
    let trap_base = &raw const _mips_trap_stacks as usize;
    let trap_start = trap_base + plan9_arch::mips64::cpu::cpu_id() * stack_size;
    let trap_stack = trap_start..trap_start + stack_size;
    let text = (&raw const _text_start as usize)..(&raw const _text_end as usize);

    let _ = writeln!(console, "Kernel backtrace (return PCs, sp={stack:#x}):");
    let bounds = [boot_stack, trap_stack];
    let Some(bounds) = bounds.iter().find(|range| range.contains(&stack)) else { return };
    if stack & 7 != 0 {
        return;
    }
    let mut depth = 0;
    for address in (stack..bounds.end).step_by(8) {
        let return_pc = unsafe { (address as *const usize).read_volatile() };
        if return_pc & 3 != 0 || !text.contains(&return_pc) || return_pc < text.start + 8 {
            continue;
        }
        let call = unsafe { ((return_pc - 8) as *const u32).read_volatile() };
        let jal = call >> 26 == 3;
        let jalr_ra = call & 0xfc1f_ffff == 0x0000_f809;
        let bal = call & 0xffff_0000 == 0x0411_0000;
        if jal || jalr_ra || bal {
            let _ = writeln!(console, "  #{depth} {return_pc:#018x}");
            depth += 1;
            if depth == 32 {
                break;
            }
        }
    }
}

#[cfg(not(target_arch = "mips64"))]
pub(crate) fn write(console: &mut impl core::fmt::Write) {
    extern "C" {
        static _bootstack_bottom: u8;
        static _bootstack_top: u8;
        static _text_start: u8;
        static _text_end: u8;
        #[cfg(target_arch = "powerpc")]
        static _power32_trap_bottom: u8;
        #[cfg(target_arch = "powerpc")]
        static _power32_trap_top: u8;
        #[cfg(target_arch = "powerpc64")]
        static _power64_trap_bottom: u8;
        #[cfg(target_arch = "powerpc64")]
        static _power64_trap_top: u8;
        #[cfg(target_arch = "sparc64")]
        static _sparc_trap_bottom: u8;
        #[cfg(target_arch = "sparc64")]
        static _sparc_trap_top: u8;
    }
    let boot_stack = (&raw const _bootstack_bottom as usize)..(&raw const _bootstack_top as usize);
    #[cfg(target_arch = "x86_64")]
    let trap_stack = super::smp::ap_stack_range()
        .unwrap_or_else(plan9_arch::hal::gdt::interrupt_stack_range);
    #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
    let trap_stack = super::smp::stack_range(super::current_cpu());
    #[cfg(target_arch = "powerpc")]
    let trap_stack = match super::current_cpu() {
        0 => (&raw const _power32_trap_bottom as usize)..(&raw const _power32_trap_top as usize),
        id => super::smp::stack_range(id),
    };
    #[cfg(target_arch = "powerpc64")]
    let trap_stack = match super::current_cpu() {
        0 => (&raw const _power64_trap_bottom as usize)..(&raw const _power64_trap_top as usize),
        id => super::smp::stack_range(id),
    };
    #[cfg(target_arch = "sparc64")]
    let trap_stack = super::smp::stack_range()
        .unwrap_or((&raw const _sparc_trap_bottom as usize)..(&raw const _sparc_trap_top as usize));
    let text = (&raw const _text_start as usize)..(&raw const _text_end as usize);
    let (mut frame, stack): (usize, usize);
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {frame}, rbp", "mov {stack}, rsp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {frame}, ebp", "mov {stack}, esp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {frame}, x29", "mov {stack}, sp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("mv {frame}, s0", "mv {stack}, sp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("move {frame}, $fp", "move {stack}, $sp", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack));
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        core::arch::asm!("mr {frame}, 1", "mr {stack}, 1", frame = out(reg) frame, stack = out(reg) stack, options(nomem, nostack));
        #[cfg(target_arch = "sparc64")]
        core::arch::asm!("flushw", "add %fp, 2047, {frame}", "add %sp, 2047, {stack}", frame = out(reg) frame, stack = out(reg) stack, options(nostack));
    }
    let _ = writeln!(console, "Kernel backtrace (return PCs, sp={stack:#x}):");
    #[cfg(not(any(target_arch = "x86", target_arch = "aarch64")))]
    let bounds = [boot_stack, trap_stack];
    #[cfg(target_arch = "x86")]
    let bounds = [super::smp::ap_stack_range().unwrap_or(boot_stack)];
    #[cfg(target_arch = "aarch64")]
    let bounds = [super::smp::stack_range().unwrap_or(boot_stack)];
    let Some(bounds) = bounds.iter().find(|range| range.contains(&stack)) else { return };
    for depth in 0..32 {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        let record = frame;
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        let record = frame.saturating_sub(16);
        let link_offset = if cfg!(target_arch = "sparc64") { 15 } else if cfg!(target_arch = "powerpc64") { 2 } else { 1 };
        if record % size_of::<usize>() != 0 || record < stack || record > bounds.end - (link_offset + 1) * size_of::<usize>() {
            break;
        }
        let (parent, return_pc) = unsafe {
            let ptr = record as *const usize;
            #[cfg(target_arch = "sparc64")]
            let ptr = ptr.add(14);
            #[cfg(target_arch = "sparc64")]
            let (parent, link_offset) = (ptr.read_volatile().wrapping_add(2047), 1);
            #[cfg(not(target_arch = "sparc64"))]
            let parent = ptr.read_volatile();
            (parent, ptr.add(link_offset).read_volatile())
        };
        if !text.contains(&return_pc) {
            break;
        }
        let _ = writeln!(console, "  #{depth} {return_pc:#018x}");
        if parent <= frame {
            break;
        }
        frame = parent;
    }
}
