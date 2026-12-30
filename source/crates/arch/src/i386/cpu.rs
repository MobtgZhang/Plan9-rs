//! i386 CPU control (32-bit protected mode).
#![allow(dead_code)]

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

static LAPIC: AtomicUsize = AtomicUsize::new(0);
static CPU_IDS: [AtomicU8; 256] = [const { AtomicU8::new(0) }; 256];

pub fn set_local_apic(address: usize) {
    LAPIC.store(address, Ordering::Release);
}

pub fn set_cpu_id(apic: u8, logical: u8) {
    CPU_IDS[usize::from(apic)].store(logical, Ordering::Release);
}

pub fn cpu_id() -> usize {
    let base = LAPIC.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    let apic = unsafe { ((base + 0x20) as *const u32).read_volatile() } >> 24;
    usize::from(CPU_IDS[apic as usize].load(Ordering::Acquire))
}

#[inline(always)]
pub fn cli() {
    unsafe { core::arch::asm!("cli", options(nostack, preserves_flags)) }
}

#[inline(always)]
pub fn sti() {
    unsafe { core::arch::asm!("sti", options(nostack, preserves_flags)) }
}

#[inline(always)]
pub unsafe fn disable_interrupts() { cli() }
#[inline(always)]
pub unsafe fn enable_interrupts() { sti() }

#[inline(always)]
pub fn interrupts_enabled() -> bool {
    let flags: u32;
    unsafe { core::arch::asm!("pushfd", "pop {flags}", flags = out(reg) flags, options(preserves_flags)) };
    (flags & (1 << 9)) != 0 // EFLAGS.IF
}

#[inline(always)]
pub fn hlt() {
    unsafe { core::arch::asm!("hlt", options(nostack)) }
}

#[inline(never)]
pub fn hlt_loop() -> ! {
    loop { hlt(); }
}

#[inline(always)]
pub fn cr0_read() -> u32 {
    let v: u32;
    unsafe { core::arch::asm!("mov {v}, cr0", v = out(reg) v, options()) };
    v
}

#[inline(always)]
pub unsafe fn cr3_write(pa: u32) {
    core::arch::asm!("mov cr3, {v}", v = in(reg) pa, options());
}

#[inline(always)]
pub fn outb(port: u16, value: u8) {
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nostack, preserves_flags)) };
}

#[inline(always)]
pub fn inb(port: u16) -> u8 {
    let value;
    unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nostack, preserves_flags)) };
    value
}

#[inline(always)]
pub fn outw(port: u16, value: u16) {
    unsafe { core::arch::asm!("out dx, ax", in("dx") port, in("ax") value, options(nostack, preserves_flags)) };
}

#[inline(always)]
pub fn inw(port: u16) -> u16 {
    let value;
    unsafe { core::arch::asm!("in ax, dx", in("dx") port, out("ax") value, options(nostack, preserves_flags)) };
    value
}

#[inline(always)]
pub fn outl(port: u16, value: u32) {
    unsafe { core::arch::asm!("out dx, eax", in("dx") port, in("eax") value, options(nostack, preserves_flags)) };
}

#[inline(always)]
pub fn inl(port: u16) -> u32 {
    let value;
    unsafe { core::arch::asm!("in eax, dx", in("dx") port, out("eax") value, options(nostack, preserves_flags)) };
    value
}

#[inline(always)]
pub fn io_delay() {
    for _ in 0..4 {
        outb(0x80, 0);
    }
}

#[inline(always)]
pub fn wait() {
    unsafe { core::arch::asm!("wait", options(nostack)) };
}

#[inline(always)]
pub fn cr3_read() -> u32 {
    let v: u32;
    unsafe { core::arch::asm!("mov {v}, cr3", v = out(reg) v, options()) };
    v
}
