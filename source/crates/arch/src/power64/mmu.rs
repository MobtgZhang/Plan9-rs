use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use plan9_common::sync::Spinlock;
use plan9_common::types::{PhysAddr, VirtAddr};

use super::{cpu, hypercall, paging};

const H_REMOVE: u64 = 4;
const H_ENTER: u64 = 8;
const H_READ: u64 = 12;
const H_AVPN: u64 = 1 << 31;
const VSID_BASE: u64 = 0xa400_0000;
const VSID_CPU_SHIFT: u32 = 20;
const SEGMENT_SHIFT: u32 = 28;
const PAGE_MASK: u64 = !(paging::PAGESIZE as u64 - 1);
const CACHE_SETS: usize = 256;
const CACHE_WAYS: usize = 4;

static ROOTS: [AtomicU64; cpu::MAX_CPUS] = [const { AtomicU64::new(0) }; cpu::MAX_CPUS];
static REMOTE_INVALIDATIONS: AtomicU64 = AtomicU64::new(0);
static GROUP_MASK: AtomicU64 = AtomicU64::new(0);
static CACHES: [Spinlock<[TranslationSet; CACHE_SETS]>; cpu::MAX_CPUS] =
    [const { Spinlock::new([TranslationSet::EMPTY; CACHE_SETS]) }; cpu::MAX_CPUS];

#[derive(Clone, Copy)]
struct TranslationSet {
    entries: [Translation; CACHE_WAYS],
    next: usize,
}

impl TranslationSet {
    const EMPTY: Self = Self { entries: [Translation::EMPTY; CACHE_WAYS], next: 0 };

    fn replacement(&mut self) -> &mut Translation {
        let slot = self.entries.iter().position(|entry| entry.page == u64::MAX).unwrap_or(self.next);
        self.next = (slot + 1) % CACHE_WAYS;
        &mut self.entries[slot]
    }
}

#[derive(Clone, Copy)]
struct Translation {
    page: u64,
    slot: u64,
    avpn: u64,
}

impl Translation {
    const EMPTY: Self = Self { page: u64::MAX, slot: 0, avpn: 0 };

    fn remove(&mut self) {
        if self.page != u64::MAX {
            let (status, _) = hypercall(H_REMOVE, [H_AVPN, self.slot, self.avpn, 0]);
            assert!(matches!(status, 0 | -7), "H_REMOVE failed: {status}");
            *self = Self::EMPTY;
        }
    }
}

pub fn init() {
    let entry_count = (12..=27).map(|shift| 1u64 << shift)
        .find(|&count| hypercall(H_READ, [0, count, 0, 0]).0 != 0)
        .expect("PAPR hash page table size unavailable");
    assert_eq!(hypercall(H_READ, [0, entry_count - 1, 0, 0]).0, 0);
    GROUP_MASK.store(entry_count / 8 - 1, Ordering::Relaxed);
    unsafe { asm!("slbia", "isync", options(nostack)); }
}

pub fn cr3_read() -> PhysAddr { PhysAddr::new(ROOTS[cpu::cpu_id()].load(Ordering::Relaxed)) }

pub fn cr3_write(root: PhysAddr) {
    let current = &ROOTS[cpu::cpu_id()];
    if current.load(Ordering::Relaxed) != root.as_u64() {
        flush_tlb();
        current.store(root.as_u64(), Ordering::Relaxed);
    }
}

pub use cr3_write as switch_page_table;
pub use cr3_write as switch_page_table_safe;

pub fn cr2_read() -> u64 { cpu::read_spr::<19>() }

pub fn flush_tlb() {
    for set in CACHES[cpu::cpu_id()].lock().iter_mut() {
        for entry in &mut set.entries {
            entry.remove();
        }
    }
    unsafe { asm!("slbia", "isync", options(nostack)); }
}

pub fn invlpg(virt: VirtAddr) {
    invalidate_root_page(cr3_read(), virt);
}

/// The scheduler lock keeps the address space installed while its HPTEs
/// are removed. H_REMOVE invalidates cached translations of each HPTE.
pub fn invalidate_root_page(root: PhysAddr, virt: VirtAddr) {
    if root.is_null() {
        return;
    }
    let page = virt.as_u64() & PAGE_MASK;
    let index = cache_index(page);
    for (id, (active, cache)) in ROOTS.iter().zip(&CACHES).enumerate() {
        if active.load(Ordering::Relaxed) == root.as_u64() {
            let mut cache = cache.lock();
            if let Some(entry) = cache[index].entries.iter_mut().find(|entry| entry.page == page) {
                entry.remove();
                if id != cpu::cpu_id() {
                    REMOTE_INVALIDATIONS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

pub fn remote_invalidations() -> u64 { REMOTE_INVALIDATIONS.load(Ordering::Relaxed) }

fn cache_index(page: u64) -> usize {
    ((page >> 12) ^ (page >> 22) ^ (page >> 32)) as usize % CACHE_SETS
}

pub fn refill(address: u64, write: bool, execute: bool, segment_miss: bool) -> bool {
    let root = cr3_read();
    if root.is_null() || !(paging::PAGESIZE as u64..=paging::USER_VIRT_END).contains(&address) {
        return false;
    }
    let Some(pte) = paging::walk_page_table_entry(root, VirtAddr::new(address)) else { return false; };
    let flags = pte.flags();
    if !flags.is_present() || !flags.is_user() || (write && !flags.is_writable()) || (execute && flags.is_no_exec()) {
        return false;
    }

    let segment = address >> SEGMENT_SHIFT;
    let offset = address & ((1 << SEGMENT_SHIFT) - 1);
    let cpu = cpu::cpu_id();
    // The PTEG mask can discard the high CPU bits. Mix the CPU into the low
    // bits too so that the same page on many CPUs does not fill one PTEG pair.
    let cpu_bits = cpu as u64;
    let vsid = (VSID_BASE + (cpu_bits << VSID_CPU_SHIFT)) | (segment ^ (cpu_bits * 0x101));
    if segment_miss {
        let key = (vsid << 12) | 0x400;
        let effective = (segment << SEGMENT_SHIFT) | (1 << 27) | (segment % 31 + 1);
        unsafe { asm!("slbmte {key}, {effective}", "isync", key = in(reg) key,
            effective = in(reg) effective, options(nostack)); }
    }

    let page = address & PAGE_MASK;
    let mut cache = CACHES[cpu].lock();
    let set = &mut cache[cache_index(page)];
    if set.entries.iter().any(|entry| entry.page == page) { return segment_miss; }
    // Keep colliding instruction and data translations installed together so
    // a retried memory instruction can make progress.
    let entry = set.replacement();
    entry.remove();

    let hash = vsid ^ (offset >> 12);
    let mask = GROUP_MASK.load(Ordering::Relaxed);
    let avpn = ((vsid << (SEGMENT_SHIFT - 23)) | (offset >> 23)) << 7;
    let mut physical = pte.addr().as_u64() | 0x190 | if flags.is_writable() { 2 } else { 3 };
    if flags.is_no_exec() { physical |= 4; }
    for (hash, secondary) in [(hash, 0), (!hash, 2)] {
        let group = (hash & mask) * 8;
        let (status, [slot, ..]) = hypercall(H_ENTER, [0, group, avpn | secondary | 1, physical]);
        if status == 0 {
            *entry = Translation { page, slot, avpn };
            return true;
        }
    }
    false
}

pub struct PageFaultError(u64);

impl PageFaultError {
    pub fn new(raw: u64) -> Self { Self(raw) }
    pub fn present(&self) -> bool { self.0 & 1 != 0 }
    pub fn write(&self) -> bool { self.0 & 2 != 0 }
    pub fn user(&self) -> bool { self.0 & 4 != 0 }
    pub fn reserved(&self) -> bool { false }
    pub fn instruction_fetch(&self) -> bool { self.0 & 16 != 0 }
    pub fn protection_key(&self) -> bool { false }
    pub fn shadow_stack(&self) -> bool { false }
    pub fn raw(&self) -> u64 { self.0 }
}
