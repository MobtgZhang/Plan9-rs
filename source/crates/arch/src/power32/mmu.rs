//! PowerPC 7447A hardware page table (32-bit Book III-S).

use core::arch::asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use plan9_common::types::{PhysAddr, VirtAddr};

use super::{booke, cpu, paging};

const PAGE_SIZE: u32 = 4096;
const GROUPS: u32 = 1024;
const GROUP_ENTRIES: usize = 8;
const VALID: u32 = 1 << 31;
const SECONDARY: u32 = 1 << 6;
const COHERENT: u32 = 1 << 4;
const REFERENCED: u32 = 1 << 8;
const CHANGED: u32 = 1 << 7;
const USER_KEY: u32 = 1 << 29;
const NO_EXECUTE: u32 = 1 << 28;
const VSID_BASE: u32 = 0x400000;
const TEXT_SEGMENT: u32 = 4;

/// Page permissions with the segment keys set to Ks=0, Kp=1.
#[repr(u32)]
#[derive(Clone, Copy)]
pub enum PageAccess {
    Supervisor = 0,
    UserReadWrite = 2,
    UserReadOnly = 3,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Entry {
    high: u32,
    low: u32,
}

impl Entry {
    const EMPTY: Self = Self { high: 0, low: 0 };
}

/// Minimum hash table size and alignment accepted by SDR1.
#[repr(C, align(65536))]
pub struct HashTable {
    entries: [[Entry; GROUP_ENTRIES]; GROUPS as usize],
}

impl HashTable {
    const EMPTY: Self = Self {
        entries: [[Entry::EMPTY; GROUP_ENTRIES]; GROUPS as usize],
    };

    /// Insert a 4 KiB mapping into an inactive HPT. The table must have been
    /// zero-initialized, and the caller must issue `sync` before activating it.
    pub fn insert(
        &mut self,
        vsid: u32,
        virtual_address: u32,
        physical: u32,
        access: PageAccess,
    ) -> bool {
        if vsid >= 1 << 24 || (virtual_address | physical) & (PAGE_SIZE - 1) != 0 {
            return false;
        }
        let mut free = None;
        for (group, high) in entry_keys(vsid, virtual_address) {
            for (slot, entry) in self.entries[group].iter().enumerate() {
                if entry.high == high {
                    return false;
                }
                if free.is_none() && entry.high & VALID == 0 {
                    free = Some((group, slot, high));
                }
            }
        }
        let Some((group, slot, high)) = free else {
            return false;
        };
        let low = entry_low(physical, access);
        self.entries[group][slot] = Entry { high, low };
        true
    }
}

fn entry_keys(vsid: u32, virtual_address: u32) -> [(usize, u32); 2] {
    let page = (virtual_address >> 12) & 0xffff;
    let primary = (vsid ^ page) & (GROUPS - 1);
    let secondary = primary ^ (GROUPS - 1);
    let tag = VALID | (vsid << 7) | (page >> 10);
    [
        (primary as usize, tag),
        (secondary as usize, tag | SECONDARY),
    ]
}

fn entry_low(physical: u32, access: PageAccess) -> u32 {
    physical | COHERENT | REFERENCED | CHANGED | access as u32
}

struct RuntimeTable(UnsafeCell<HashTable>);

// SAFETY: the A1103 has one CPU. Runtime table updates run in real mode
// with external interrupts disabled, so neither hardware nor another task
// can access the entries until the completed update is visible.
unsafe impl Sync for RuntimeTable {}

static TABLE: RuntimeTable = RuntimeTable(UnsafeCell::new(HashTable::EMPTY));
static ROOT: AtomicU32 = AtomicU32::new(0);
static VICTIM: AtomicU32 = AtomicU32::new(0);

/// Start with an empty hardware hash table and disjoint RX and NX segments.
///
/// # Safety
/// The caller must be in supervisor real mode on the A1103's only CPU.
pub unsafe fn init() {
    if booke::active() { return; }
    assert_eq!(cpu::msr() & (cpu::MSR_IR | cpu::MSR_DR | cpu::MSR_EE), 0);
    // SAFETY: real mode is active and the old firmware translation state is
    // no longer needed, so it is safe to replace the BATs, SRs and SDR1.
    unsafe {
        asm!(
            ".irp spr,528,530,532,534,536,538,540,542,560,562,564,566,568,570,572,574",
            "mtspr \\spr,{zero}",
            ".endr",
            zero = in(reg) 0u32,
            options(nostack),
        );
        for segment in 0..16 {
            let ea = segment << 28;
            let register = USER_KEY
                | VSID_BASE
                | segment
                | if segment == TEXT_SEGMENT {
                    0
                } else {
                    NO_EXECUTE
                };
            asm!("mtsrin {register},{ea}", register = in(reg) register, ea = in(reg) ea, options(nostack));
        }
        cpu::write_spr::<25>(TABLE.0.get() as u32);
    }
    flush_tlb();
}

pub fn cr3_read() -> PhysAddr {
    if booke::active() { return booke::root(); }
    PhysAddr::new(u64::from(ROOT.load(Ordering::Relaxed)))
}

pub fn cr3_write(root: PhysAddr) {
    if booke::active() { return booke::switch_root(root); }
    let root = u32::try_from(root.as_u64()).expect("PPC32 software page table above 4 GiB");
    with_table(|table| {
        if ROOT.swap(root, Ordering::Relaxed) != root {
            clear(table);
        }
    });
}

pub use cr3_write as switch_page_table;
pub use cr3_write as switch_page_table_safe;

pub fn cr2_read() -> u64 {
    if booke::active() { return u64::from(unsafe { cpu::read_spr::<61>() }); }
    // SAFETY: this is the data address register, read from supervisor mode.
    u64::from(unsafe { cpu::read_spr::<19>() })
}

fn with_table<T>(update: impl FnOnce(&mut HashTable) -> T) -> T {
    let enabled = cpu::interrupts_enabled();
    cpu::disable_interrupts();
    // SAFETY: supervisor real mode and disabled interrupts ensure exclusive
    // access to the table on the single supported CPU.
    let updated = update(unsafe { &mut *TABLE.0.get() });
    if enabled {
        cpu::enable_interrupts();
    }
    updated
}

pub fn flush_tlb() {
    if booke::active() { return booke::flush_user(); }
    with_table(clear);
}

fn clear(table: &mut HashTable) {
    table.entries.fill([Entry::EMPTY; GROUP_ENTRIES]);
    cpu::sync();
    // SAFETY: the G4 invalidates translations indexed by effective address.
    // Sweep all 1,024 indexes with external interrupts disabled.
    unsafe {
        asm!(
            "li 5,1024",
            "mtctr 5",
            "li 6,0",
            "2:",
            "tlbie 6",
            "addi 6,6,4096",
            "bdnz 2b",
            "sync",
            "isync",
            out("r5") _,
            out("r6") _,
            out("ctr") _,
            options(nostack),
        );
    }
}

pub fn invlpg(virt: VirtAddr) {
    if booke::active() { return booke::flush_user(); }
    let Ok(address) = u32::try_from(virt.as_u64()) else {
        return;
    };
    let vsid = VSID_BASE | (address >> 28);
    with_table(|table| {
        for (group, tag) in entry_keys(vsid, address) {
            if let Some(entry) = table.entries[group]
                .iter_mut()
                .find(|entry| entry.high == tag)
            {
                entry.high = 0;
            }
        }
        cpu::sync();
        // SAFETY: the matching hash entry is invalid and the CPU is privileged.
        unsafe {
            asm!("tlbie {address}", "sync", "isync", address = in(reg) address, options(nostack));
        }
    });
}

/// Refill a translation on a data or instruction storage exception.
pub fn refill(address: u64, write: bool, execute: bool) -> bool {
    if booke::active() { return booke::refill(address, write, execute); }
    let root = cr3_read();
    if root.is_null() || !(paging::USER_VIRT_BASE..=paging::USER_VIRT_END).contains(&address) {
        return false;
    }
    let Some(pte) = paging::walk_page_table_entry(root, VirtAddr::new(address)) else {
        return false;
    };
    let flags = pte.flags();
    let address = address as u32;
    let segment = address >> 28;
    let executable_segment = segment == TEXT_SEGMENT;
    if !flags.is_present()
        || !flags.is_user()
        || (write && !flags.is_writable())
        || (execute && !executable_segment)
        || flags.is_no_exec() == executable_segment
        || (executable_segment && flags.is_writable())
    {
        return false;
    }
    let Ok(physical) = u32::try_from(pte.addr().as_u64()) else {
        return false;
    };
    let access = if flags.is_writable() {
        PageAccess::UserReadWrite
    } else {
        PageAccess::UserReadOnly
    };
    let keys = entry_keys(VSID_BASE | segment, address);
    with_table(|table| {
        if keys
            .iter()
            .any(|&(group, tag)| table.entries[group].iter().any(|entry| entry.high == tag))
        {
            // An existing HPTE already defines the CPU's access and retrying
            // cannot fix this exception.
            return false;
        }
        let low = entry_low(physical, access);
        for (group, tag) in keys {
            if let Some(entry) = table.entries[group]
                .iter_mut()
                .find(|entry| entry.high == 0)
            {
                *entry = Entry { high: tag, low };
                cpu::sync();
                return true;
            }
        }
        let (group, tag) = keys[0];
        let slot = VICTIM.fetch_add(1, Ordering::Relaxed) as usize % GROUP_ENTRIES;
        // The old mapping remains valid in the CPU's TLB until its software
        // PTE is changed and invalidated or the address space is switched.
        table.entries[group][slot] = Entry { high: tag, low };
        cpu::sync();
        true
    })
}

pub struct PageFaultError(u64);

impl PageFaultError {
    pub fn new(raw: u64) -> Self {
        Self(raw)
    }
    pub fn present(&self) -> bool {
        self.0 & 1 != 0
    }
    pub fn write(&self) -> bool {
        self.0 & 2 != 0
    }
    pub fn user(&self) -> bool {
        self.0 & 4 != 0
    }
    pub fn reserved(&self) -> bool {
        false
    }
    pub fn instruction_fetch(&self) -> bool {
        self.0 & 16 != 0
    }
    pub fn protection_key(&self) -> bool {
        false
    }
    pub fn shadow_stack(&self) -> bool {
        false
    }
    pub fn raw(&self) -> u64 {
        self.0
    }
}
