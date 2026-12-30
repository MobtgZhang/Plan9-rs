//! Protected-mode descriptor tables and 8259 interrupt routing.

use core::arch::{asm, global_asm};
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

use super::cpu::{inb, outb};
use super::regs::Frame;

global_asm!(include_str!("traps.S"));

pub const PIC_BASE: u8 = 0x20;
pub const SYSCALL_VECTOR: u8 = 0x40;
pub const APIC_TIMER_VECTOR: u8 = 0x41;
pub const TLB_VECTOR: u8 = 0x42;
pub const APIC_SPURIOUS_VECTOR: u8 = 0xff;
const KERNEL_CS: u16 = 0x08;
const KERNEL_DS: u16 = 0x10;
const TSS_SEL: u16 = 0x28;
const MASTER: u16 = 0x20;
const SLAVE: u16 = 0xa0;

type TrapHandler = extern "C" fn(&mut Frame);
static HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
const GDT_TEMPLATE: [u64; 6] = [
    0, 0x00cf_9b00_0000_ffff, 0x00cf_9300_0000_ffff, 0x00cf_fb00_0000_ffff,
    0x00cf_f300_0000_ffff, 0,
];
const TSS_TEMPLATE: TaskState = TaskState { link: 0, esp0: 0, ss0: KERNEL_DS as u32, rest: [0; 22], iomap: 104 << 16 };
const MAX_CPUS: usize = plan9_common::sync::MAX_CPUS;
static mut GDTS: [[u64; 6]; MAX_CPUS] = [GDT_TEMPLATE; MAX_CPUS];
static mut TASKS: [TaskState; MAX_CPUS] = [const { TSS_TEMPLATE }; MAX_CPUS];
static mut IDT: [u64; 256] = [0; 256];

extern "C" {
    static i386_vector_table: [u32; 48];
    fn i386_syscall_entry();
    fn i386_apic_timer();
    fn i386_tlb_ipi();
    fn i386_apic_spurious();
    fn i386_reload_segments();
}

#[repr(C)]
struct TaskState {
    link: u32,
    esp0: u32,
    ss0: u32,
    rest: [u32; 22],
    iomap: u32,
}

const _: () = assert!(size_of::<TaskState>() == 104);

#[repr(C, packed)]
struct TablePointer {
    limit: u16,
    base: u32,
}

fn gate(offset: u32, user: bool) -> u64 {
    let attributes = if user { 0xee } else { 0x8e };
    u64::from(offset & 0xffff) | (u64::from(KERNEL_CS) << 16)
        | (attributes << 40) | (u64::from(offset >> 16) << 48)
}

/// Install descriptor tables on the bootstrap CPU with interrupts disabled.
/// `kernel_stack` must be mapped in every address space that can enter ring 3.
pub unsafe fn install(kernel_stack: u32, handler: TrapHandler) {
    HANDLER.store(handler as *mut (), Ordering::Release);
    for (slot, offset) in i386_vector_table.iter().copied().enumerate() {
        IDT[slot] = gate(offset, false);
    }
    IDT[usize::from(SYSCALL_VECTOR)] = gate(i386_syscall_entry as *const () as u32, true);
    IDT[usize::from(APIC_TIMER_VECTOR)] = gate(i386_apic_timer as *const () as u32, false);
    IDT[usize::from(TLB_VECTOR)] = gate(i386_tlb_ipi as *const () as u32, false);
    IDT[usize::from(APIC_SPURIOUS_VECTOR)] = gate(i386_apic_spurious as *const () as u32, false);
    install_cpu(0, kernel_stack);
    remap_pic();
}

/// Install the private GDT and TSS and load the boot CPU's shared IDT.
pub unsafe fn install_cpu(id: usize, kernel_stack: u32) {
    let task = addr_of_mut!(TASKS).cast::<TaskState>().add(id);
    addr_of_mut!((*task).esp0).write(kernel_stack);
    let gdt = addr_of_mut!(GDTS).cast::<[u64; 6]>().add(id);
    let base = u64::from(task as u32);
    (*gdt)[usize::from(TSS_SEL / 8)] = (size_of::<TaskState>() as u64 - 1)
        | ((base & 0xff_ffff) << 16) | (0x89 << 40) | ((base >> 24) << 56);
    let gdtr = TablePointer { limit: (6 * 8 - 1) as u16, base: gdt as u32 };
    asm!("lgdt [{pointer}]", pointer = in(reg) &gdtr, options(readonly, nostack, preserves_flags));
    i386_reload_segments();
    asm!("ltr ax", in("ax") TSS_SEL, options(nostack, preserves_flags));
    let idtr = TablePointer { limit: (256 * 8 - 1) as u16, base: addr_of_mut!(IDT) as u32 };
    asm!("lidt [{pointer}]", pointer = in(reg) &idtr, options(readonly, nostack, preserves_flags));
}

#[no_mangle]
extern "C" fn i386_dispatch_trap(frame: &mut Frame) {
    let handler = HANDLER.load(Ordering::Acquire);
    if !handler.is_null() {
        let handler: TrapHandler = unsafe { core::mem::transmute(handler) };
        handler(frame);
    }
}

unsafe fn remap_pic() {
    let command = |port, value| {
        outb(port, value);
        outb(0x80, 0);
    };
    command(MASTER, 0x11);
    command(SLAVE, 0x11);
    command(MASTER + 1, PIC_BASE);
    command(SLAVE + 1, PIC_BASE + 8);
    command(MASTER + 1, 4);
    command(SLAVE + 1, 2);
    command(MASTER + 1, 1);
    command(SLAVE + 1, 1);
    command(MASTER + 1, 0xff);
    command(SLAVE + 1, 0xff);
}

pub(super) unsafe fn enable_pit() { outb(MASTER + 1, 0xfe); }

pub fn enable_keyboard() {
    unsafe { outb(MASTER + 1, inb(MASTER + 1) & !2) };
}

pub(super) unsafe fn end_pit_interrupt() { outb(MASTER, 0x20); }
