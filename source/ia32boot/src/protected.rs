use core::arch::{asm, global_asm};
use core::fmt::Write;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use plan9_arch::hal;
use plan9_arch::i386::paging;
use plan9_arch::i386::paging::{PageTable, PageTableEntry, PteFlags, PAGESIZE, PT_ENTRIES};
use plan9_arch::i386::regs::{Frame, UserFrame};
use plan9_arch::i386::{cpu, interrupts, mmu, switch_to_user, timer};
use plan9_common::types::{PhysAddr, VirtAddr};

use crate::{__image_end, __image_start, halt, Serial};

global_asm!(include_str!("probe.S"));

const USER_CODE: u32 = 0x4000_0000;
const USER_GUARD: u32 = USER_CODE + PAGESIZE as u32;
const USER_STACK_VIRT: u32 = USER_GUARD + PAGESIZE as u32;
const USER_STACK_TOP: u32 = USER_STACK_VIRT + PAGESIZE as u32;
const ROUND_TRIP_VALUE: u32 = 0x1234_5678;

#[repr(align(4096))]
struct Stack<const BYTES: usize>([u8; BYTES]);

static mut KERNEL_ROOT: PageTable = PageTable::new();
static mut USER_ROOT: PageTable = PageTable::new();
static mut KERNEL_TABLE: PageTable = PageTable::new();
static mut USER_TABLE: PageTable = PageTable::new();
static USER_TABLE_ALLOCATED: AtomicBool = AtomicBool::new(false);
static mut USER_STACK: Stack<PAGESIZE> = Stack([0; PAGESIZE]);
static mut TRAP_STACK: Stack<{ 4 * PAGESIZE }> = Stack([0; 4 * PAGESIZE]);
static mut USER_FRAME: core::mem::MaybeUninit<UserFrame> = core::mem::MaybeUninit::uninit();
static PROBE_STAGE: AtomicU32 = AtomicU32::new(0);

extern "C" {
    static __writable_start: u8;
    static ia32_user_probe: u8;
    static ia32_probe_read: u8;
    static ia32_probe_after_read: u8;
    static ia32_probe_write: u8;
    static ia32_probe_after_write: u8;
    static ia32_probe_guard: u8;
    static ia32_probe_after_guard: u8;
}

fn entry(address: usize, flags: PteFlags) -> PageTableEntry {
    PageTableEntry::new(PhysAddr::new(address as u64), flags)
}

unsafe fn install_paging() -> PhysAddr {
    let start = addr_of!(__image_start) as usize;
    let end = addr_of!(__image_end) as usize;
    let writable = addr_of!(__writable_start) as usize;
    let directory_span = PAGESIZE * PT_ENTRIES;
    assert_eq!(start / directory_span, (end - 1) / directory_span);
    assert_eq!(start % PAGESIZE, 0);

    for address in (start..end).step_by(PAGESIZE) {
        let flags = if address < writable {
            PteFlags::KERNEL_RO
        } else {
            PteFlags::KERNEL_RW
        };
        (*addr_of_mut!(KERNEL_TABLE))
            .set_entry(address / PAGESIZE % PT_ENTRIES, entry(address, flags));
    }
    let root = addr_of_mut!(KERNEL_ROOT);
    (*root).set_entry(
        start / directory_span,
        entry(addr_of!(KERNEL_TABLE) as usize, PteFlags::PAGE_TABLE),
    );
    mmu::enable(root);
    PhysAddr::new(root as u64)
}

fn allocate_probe_table() -> Option<u64> {
    (!USER_TABLE_ALLOCATED.swap(true, Ordering::Relaxed)).then(|| addr_of_mut!(USER_TABLE) as u64)
}

unsafe fn create_user_space(kernel_root: PhysAddr) -> PhysAddr {
    let root = PhysAddr::new(addr_of_mut!(USER_ROOT) as u64);
    let code = VirtAddr::new(u64::from(USER_CODE));
    let guard = VirtAddr::new(u64::from(USER_GUARD));
    let stack = VirtAddr::new(u64::from(USER_STACK_VIRT));
    let code_phys = PhysAddr::new(addr_of!(ia32_user_probe) as u64);
    let stack_phys = PhysAddr::new(addr_of!(USER_STACK.0) as u64);

    hal::copy_kernel_half(root.as_u64(), kernel_root.as_u64());
    hal::register_frame_allocator(allocate_probe_table);
    paging::map_page(root, code, code_phys, PteFlags::USER_RO).unwrap();
    paging::map_page(root, stack, stack_phys, PteFlags::USER_RW).unwrap();
    assert!(paging::walk_page_table_entry(kernel_root, code).is_none());

    mmu::cr3_write(root);
    paging::map_page(root, guard, code_phys, PteFlags::USER_RO).unwrap();
    assert_eq!(
        (USER_GUARD as *const u8).read_volatile(),
        addr_of!(ia32_user_probe).read_volatile()
    );
    paging::unmap_page(root, guard).unwrap();
    assert!(paging::walk_page_table_entry(root, guard).is_none());
    mmu::cr3_write(kernel_root);
    root
}

fn user_address(symbol: *const u8) -> u32 {
    USER_CODE + (symbol as u32 - addr_of!(ia32_user_probe) as u32)
}

extern "C" fn trap(frame: &mut Frame) {
    if frame.vector == u32::from(interrupts::PIC_BASE) {
        timer::interrupt();
        return;
    }

    let stage = PROBE_STAGE.load(Ordering::Relaxed);
    let kernel_address = addr_of!(__image_start) as u32;
    if frame.from_user() {
        match (stage, frame.vector, frame.eax) {
            (0, vector, 1) if vector == u32::from(interrupts::SYSCALL_VECTOR) => {
                frame.eax = ROUND_TRIP_VALUE;
                frame.ebx = kernel_address;
                frame.edx = USER_CODE;
                frame.esi = USER_GUARD;
                PROBE_STAGE.store(1, Ordering::Relaxed);
                return;
            }
            (1, 14, ROUND_TRIP_VALUE)
                if frame.error == 0x5
                    && mmu::cr2_read() == u64::from(kernel_address)
                    && frame.eip == user_address(addr_of!(ia32_probe_read)) =>
            {
                frame.eip = user_address(addr_of!(ia32_probe_after_read));
                PROBE_STAGE.store(2, Ordering::Relaxed);
                return;
            }
            (2, 14, ROUND_TRIP_VALUE)
                if frame.error == 0x7
                    && mmu::cr2_read() == u64::from(USER_CODE)
                    && frame.eip == user_address(addr_of!(ia32_probe_write)) =>
            {
                frame.eip = user_address(addr_of!(ia32_probe_after_write));
                PROBE_STAGE.store(3, Ordering::Relaxed);
                return;
            }
            (3, 14, ROUND_TRIP_VALUE)
                if frame.error == 0x4
                    && mmu::cr2_read() == u64::from(USER_GUARD)
                    && frame.eip == user_address(addr_of!(ia32_probe_guard)) =>
            {
                frame.eip = user_address(addr_of!(ia32_probe_after_guard));
                PROBE_STAGE.store(4, Ordering::Relaxed);
                return;
            }
            (4, vector, 2) if vector == u32::from(interrupts::SYSCALL_VECTOR) => {
                let _ =
                    Serial.write_str("ia32: ring 3 syscall return and page protection passed\n");
                halt();
            }
            _ => {}
        }
    }
    let _ = writeln!(
        Serial,
        "ia32: unexpected trap at stage {stage}: {frame:?}, cr2={:#x}",
        mmu::cr2_read()
    );
    halt()
}

pub unsafe fn run() -> ! {
    let trap_stack_top = addr_of_mut!(TRAP_STACK.0).cast::<u8>().add(4 * PAGESIZE) as u32;
    interrupts::install(trap_stack_top, trap);
    let kernel_root = install_paging();
    assert_eq!(cpu::cr0_read() & 0x8001_0000, 0x8001_0000);
    timer::init_timer();
    while timer::current_tick() < 2 {
        asm!("sti", "hlt", "cli", options(nostack, preserves_flags));
    }
    let _ = Serial.write_str("ia32: paging and PIT interrupts passed\n");

    let root = create_user_space(kernel_root);
    let frame = addr_of_mut!(USER_FRAME) as u64;
    switch_to_user::build_user_frame(
        frame,
        u64::from(USER_CODE),
        u64::from(USER_STACK_TOP),
        root.as_u64(),
    );
    hal::set_switch_frame(frame);
    switch_to_user::switch_to_user_trampoline(root.as_u64(), 0)
}
