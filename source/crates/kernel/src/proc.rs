// Process management
//
// Implements the Plan 9 process management subsystem including:
// - Process structure with full resource groups
// - Rendezvous synchronization primitive
// - File descriptor group (Fgrp)
// - Process group (Pgrp) for namespace management

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use alloc::vec;
use crate::plan9_common::sync::Spinlock;
use crate::plan9_common::types::{PhysAddr, VirtAddr};
use crate::user_regs::{UserRegs, Note, Timer};

// ============================================================================
// Constants
// ============================================================================

/// Maximum segments per process
pub const NSEG: usize = 10;

/// Maximum file descriptors per process
pub const NFD: usize = 100;

/// Maximum path length
pub const MAXPATH: usize = 256;

/// Maximum processes in system
pub const NPROC: usize = 256;

/// Number of priority levels (Plan 9 uses 22)
pub const NPRIQ: usize = 22;

/// Normal priority level
pub const PRI_NORMAL: i8 = 10;

/// Kernel process priority
pub const PRI_KPROC: i8 = 13;

/// ============================================================================
// Process State
// ============================================================================

/// Process state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Dead = 0,
    Moribund = 1,
    Ready = 2,
    Running = 3,
    Scheding = 4,
    Wakeme = 5,
    Rendez = 6,
    Wait = 7,
    Broken = 8,
    Stopped = 9,
}

/// ============================================================================
// Segment Type
// ============================================================================

/// Segment type
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum SegType {
    None = 0,
    Text = 1,
    Data = 2,
    Bss = 3,
    Stack = 4,
    Shared = 5,
    Physical = 6,
    Rodata = 7,
}

/// ============================================================================
// Memory Segment
// ============================================================================

/// Memory segment structure for process
#[derive(Debug)]
pub struct ProcSegment {
    /// Segment type (text, data, bss, stack, etc.)
    pub segtype: SegType,
    /// Base virtual address
    pub base: u64,
    /// Top virtual address
    pub top: u64,
    /// File start offset (for text segment)
    pub fstart: u64,
    /// File length (for text segment)
    pub flen: u64,
    /// Memory mapped flag
    pub mmap: bool,
    pub(crate) attachment: Option<crate::usersegment::Attachment>,
    /// Page table for this segment (indices for 4KB pages)
    /// Each entry is the PTE value or 0 if not present
    page_table: Arc<Spinlock<[u64; 512]>>,
    /// Profile data for this segment (if profiling enabled)
    pub profile: Option<ProfileData>,
    /// Reference count for shared segments
    pub refcount: u32,
    /// Segment lock
    lock: Spinlock<()>,
}

impl ProcSegment {
    /// Create a new segment
    pub fn new(segtype: SegType, base: u64, size: usize) -> Self {
        Self::try_new(segtype, base, size).expect("allocate segment metadata")
    }

    pub(crate) fn try_new(segtype: SegType, base: u64, size: usize) -> Result<Self> {
        Ok(Self {
            segtype,
            base,
            top: base + (size as u64),
            fstart: 0,
            flen: 0,
            mmap: false,
            attachment: None,
            page_table: Arc::try_new(Spinlock::new([0; 512])).map_err(|_| Error::Enomem)?,
            profile: None,
            refcount: 1,
            lock: Spinlock::new(()),
        })
    }

    pub(crate) fn fork_shared(&self) -> Option<Self> {
        Some(Self {
            segtype: self.segtype,
            base: self.base,
            top: self.top,
            fstart: self.fstart,
            flen: self.flen,
            mmap: self.mmap,
            attachment: match &self.attachment {
                Some(attachment) => Some(attachment.fork(true)?),
                None => None,
            },
            page_table: Arc::clone(&self.page_table),
            profile: None,
            refcount: self.refcount,
            lock: Spinlock::new(()),
        })
    }

    /// Get segment size in bytes
    pub fn size(&self) -> usize {
        (self.top - self.base) as usize
    }

    /// Get the page table entry for a given page index
    pub fn get_pte(&self, page_idx: usize) -> u64 {
        if page_idx < 512 {
            self.page_table.lock()[page_idx]
        } else {
            0
        }
    }

    /// Set the page table entry for a given page index
    pub fn set_pte(&mut self, page_idx: usize, entry: u64) {
        if page_idx < 512 {
            self.page_table.lock()[page_idx] = entry;
        }
    }

    /// Get the number of pages in this segment
    pub fn page_count(&self) -> usize {
        ((self.top - self.base) / crate::segment::PAGE_SIZE) as usize
    }

    /// Increment reference count
    pub fn incref(&mut self) {
        self.refcount += 1;
    }

    /// Decrement reference count
    pub fn decref(&mut self) -> u32 {
        self.refcount = self.refcount.saturating_sub(1);
        self.refcount
    }

    /// Check if segment is shared
    pub fn is_shared(&self) -> bool {
        self.refcount > 1
    }

    /// Enable profiling on this segment
    pub fn enable_profiling(&mut self) -> core::result::Result<(), alloc::collections::TryReserveError> {
        self.profile = Some(ProfileData::new(self.base, self.top)?);
        Ok(())
    }

    /// Disable profiling on this segment
    pub fn disable_profiling(&mut self) {
        self.profile = None;
    }
}

// ============================================================================
// Process State Helper
// ============================================================================

impl Proc {
    pub(crate) fn reset_rendezvous_group(&mut self) {
        self.rgrp = Arc::new(Spinlock::new(BTreeMap::new()));
    }

    pub(crate) fn cancel_rendezvous(&mut self) -> bool {
        if let Some(tag) = self.waiting_rendezvous.take() {
            self.rgrp.lock().remove(&tag);
            return true;
        }
        false
    }

    /// Update the current state of this process.
    pub fn set_state(&mut self, state: State) {
        self.state = state;
    }
}

// ============================================================================
// Rendezvous Synchronization
// ============================================================================

/// Rendezvous structure for process synchronization
/// This is Plan 9's basic synchronization primitive
/// 
/// In Plan 9, Rendezvous is used for sleep/wakeup patterns:
/// - Multiple processes can wait on a single rendezvous point
/// - wakeup wakes the first waiting process
/// - tsleep/wakeup with timeout is also supported
pub struct Rendez {
    /// Lock protecting the rendezvous structure
    lock: Spinlock<()>,
    /// Pointer to first waiting process (linked list via Proc.qnext).
    /// Stored as `*mut` (rather than `&'static mut Proc`) so the queue
    /// can be mutated without invalidating outstanding `&Proc` borrows.
    head: Option<*mut Proc>,
    /// Tail of waiting list
    tail: Option<*mut Proc>,
}

impl core::fmt::Debug for Rendez {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rendez")
            .field("has_waiters", &self.head.is_some())
            .finish()
    }
}

impl Rendez {
    /// Create a new rendezvous point
    pub fn new() -> Self {
        Self {
            lock: Spinlock::new(()),
            head: None,
            tail: None,
        }
    }

    /// Initialize rendezvous
    pub fn init(&mut self) {
        self.lock = Spinlock::new(());
        self.head = None;
        self.tail = None;
    }

    /// Lock the rendezvous structure
    pub fn lock(&mut self) -> &mut Spinlock<()> {
        &mut self.lock
    }

    /// Check if anyone is waiting
    pub fn has_waiters(&self) -> bool {
        self.head.is_some()
    }

    /// Add a process to the wait queue
    fn enqueue(&mut self, proc: &'static Proc) {
        // Set the process's qnext to None (end of queue). Use raw pointer
        // arithmetic to obtain an exclusive handle without relying on the
        // `&T as *mut u64` UB pattern.
        let p: *mut Proc = core::ptr::addr_of!(*proc).cast_mut();
        unsafe {
            (*p).qnext = None;
        }

        if let Some(tail) = self.tail {
            // Add to end of queue
            unsafe {
                let t = &mut *tail;
                t.qnext = Some(core::ptr::NonNull::new_unchecked(p));
            }
            self.tail = Some(p);
        } else {
            // First process in queue
            self.head = Some(p);
            self.tail = Some(p);
        }
    }

    /// Remove the first process from the wait queue
    fn dequeue(&mut self) -> Option<&'static Proc> {
        let proc = self.head?;
        let proc_ref = unsafe { &*proc };

        self.head = proc_ref.qnext.map(|p| p.as_ptr());
        if self.head.is_none() {
            self.tail = None;
        }

        Some(proc_ref)
    }
}

/// Process pointer to next in queue
/// (Note: qnext is now a public field on Proc)

/// Sleep on a rendezvous point until condition becomes true or note is pending.
///
/// This implements Plan 9's sleep() function:
/// - Checks if the condition is already true (don't sleep)
/// - Sets process state to Wakeme
/// - Adds process to rendezvous wait queue
/// - Calls scheduler to yield CPU
/// - When awakened, checks condition again
///
/// # Arguments
/// * `r` - Rendezvous point to sleep on
/// * `pred` - Function that returns true when we should stop sleeping
///
/// # Returns
/// * `true` if woken up by wakeup
/// * `false` if condition was already true or note was pending
pub fn psleep(r: &mut Rendez, pred: impl Fn() -> bool) -> bool {
    use crate::proc::curproc_mut;

    // Lock the rendezvous point
    let r_ptr: *mut Rendez = core::ptr::addr_of!(*r) as *mut Rendez;

    // Check if condition is already true
    if pred() {
        return false;
    }

    // Get current process
    let cur = match curproc_mut() {
        Some(p) => p,
        None => return false,
    };

    // Check for pending notes
    if cur.notepending() {
        return false;
    }

    // Set process state to Wakeme
    cur.state = State::Wakeme;

    // Add to rendezvous wait queue (using raw pointer to bypass borrow checker)
    unsafe {
        (*r_ptr).enqueue(cur);
    }

    // Note: The original code has more complex handling for:
    // - Lock release/acquire
    // - Statistics (m->cs++)
    // - proctrace
    // For simplicity, we just schedule here

    // Schedule another process
    crate::sched::schedule();

    // When we return, we were woken up
    true
}

/// Wake up the first process waiting on a rendezvous point.
///
/// This implements Plan 9's wakeup() function:
/// - Removes the first process from the wait queue
/// - Sets its state to Ready
/// - Adds it to the scheduler's ready queue
///
/// # Arguments
/// * `r` - Rendezvous point
///
/// # Returns
/// * `true` if a process was woken up
/// * `false` if no process was waiting
pub fn pwakeup(r: &mut Rendez) -> bool {
    // Get raw pointer to bypass borrow checker
    let r_ptr: *mut Rendez = core::ptr::addr_of!(*r) as *mut Rendez;

    // Get the head element and check if empty
    let proc_opt = unsafe {
        (*r_ptr).head
    };

    if proc_opt.is_none() {
        return false;
    }

    // Dequeue and modify head through raw pointer
    let p = unsafe {
        let head_val: *mut Proc = core::ptr::addr_of_mut!(*proc_opt.unwrap());
        (*r_ptr).head = (*head_val).qnext.map(|nn| nn.as_ptr());
        if (*r_ptr).head.is_none() {
            (*r_ptr).tail = None;
        }
        head_val
    };

    // Verify state
    let proc_state_ptr: *const Proc = p;
    if unsafe { (*proc_state_ptr).state } != State::Wakeme {
        // State mismatch - this is a bug
        return false;
    }

    // Set to Ready and add to scheduler. We need a `*mut` handle to mutate
    // the proc; cast through the raw pointer helper to avoid the
    // `&T as *mut u64` lint.
    let p_mut: *mut Proc = p;
    unsafe {
        (*p_mut).state = State::Ready;
    }
    crate::sched::ready(unsafe { &mut *p_mut });

    true
}

/// Sleep with timeout on a rendezvous point.
///
/// This implements Plan 9's tsleep() function:
/// - Sets up a timer for the timeout
/// - Calls psleep() with the condition
/// - Cancels timer if woken up before timeout
///
/// # Arguments
/// * `r` - Rendezvous point to sleep on
/// * `pred` - Function that returns true when we should stop sleeping
/// * `timeout_ms` - Timeout in milliseconds (0 = no timeout)
///
/// # Returns
/// * `true` if woken up by wakeup (not timeout)
/// * `false` if timed out or condition was already true
pub fn ptsleep(r: &mut Rendez, pred: impl Fn() -> bool, timeout_ms: u64) -> bool {
    // Use timer-based sleep when timeout is specified
    // A full implementation would set up a timer that calls pwakeup
    
    if timeout_ms == 0 {
        // No timeout - just sleep
        psleep(r, pred)
    } else {
        // Timer-based sleep
        // Schedule alarm and sleep
        let proc = curproc();
        let _proc_ptr = match proc {
            Some(p) => p,
            None => return false,
        };
        
        // Set up the alarm
        // In a real implementation, this would integrate with timer.rs
        // For now, we use a busy-wait with timeout check
        let start_time = crate::timer::get_ticks();
        let timeout_ticks = timeout_ms / crate::timer::MS_PER_TICK;
        
        loop {
            // Check condition first
            if pred() {
                return true; // Woken up by wakeup
            }
            
            // Check timeout
            let elapsed = crate::timer::get_ticks() - start_time;
            if elapsed >= timeout_ticks {
                return false; // Timed out
            }
            
            // Yield to other processes
            crate::sched::yield_();
        }
    }
}

/// ============================================================================
// Process ID
// ============================================================================

/// Process ID type
pub type Pid = u32;

/// Process identity across PID reuse. The 56-bit value fits in a /proc Qid
/// path with one byte left for the file type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProcId(u64);

impl ProcId {
    pub(crate) fn pid(self) -> Pid {
        self.0 as Pid
    }

    pub(crate) fn next_init_generation(self) -> Option<Self> {
        let next = self.0 + (1 << 32);
        (self.pid() == 1 && next < 1 << 56).then_some(Self(next))
    }

    pub(crate) fn from_qid(path: u64) -> Self {
        Self(path >> 8)
    }

    pub(crate) fn qid_path(self, file: u8) -> u64 {
        (self.0 << 8) | u64::from(file)
    }
}

/// ============================================================================
// Label for Context Switching
// ============================================================================

/// A saved ring-3 register/IRET frame.
///
/// x86_64: the assembly syscall stub copies these fields from the kernel
/// stack after the user registers and the CPU's IRET frame.  `frame_ptr`
/// points at the first saved register (R15); the IRET fields start at
/// +120 bytes.
///
/// aarch64: the vector table saves an 816-byte trap frame — x0..x30 at
/// [8*i], PC at [248], PSTATE at [256], user SP at [264]; the syscall
/// number travels in x8 and the return value in x0.  This struct is
/// byte-for-byte that frame, so `kernel_resume_user` can ERET from it.
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "mips64",
    target_arch = "powerpc64",
    target_arch = "sparc64"
)))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::offset_of!(SavedUserFrame, rip) == 120);

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    /// x0..x30; the syscall return value travels in x[0], the syscall
    /// number in x[8].
    pub x: [u64; 31],
    pub pc: u64,
    pub pstate: u64,
    pub sp: u64,
    pub simd: [u128; 32],
    pub fpsr: u64,
    pub fpcr: u64,
    pub exception: u64,
}

#[cfg(target_arch = "aarch64")]
const _: () = {
    assert!(core::mem::offset_of!(SavedUserFrame, exception) == 800);
    assert!(core::mem::size_of::<SavedUserFrame>() == 816);
};

#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    /// x0..x31; the syscall return value travels in x[10] (a0), the
    /// syscall number in x[17] (a7).  x[2] doubles as the user sp.
    pub x: [u64; 32],
    pub pc: u64,
    pub sstatus: u64,
    pub sp: u64,
    pub ie: u64,
    pub cause: u64,
    pub tval: u64,
}

/// LoongArch64 trap frame: `x[i]` = register $r(i+1), so x[2] = $r3 (the
/// user sp), x[3] = $r4 (a0, syscall return value) and x[10] = $r11 (a7,
/// syscall number).  `pc` is ERA and `prmd` the trapped PRMD — both at
/// the trap-frame offsets `kernel_resume_user` reads (248 / 256).
#[cfg(target_arch = "loongarch64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    /// $r1..$r31 ($r0 is the hard-wired zero register).
    pub x: [u64; 31],
    /// ERA (exception return address).
    pub pc: u64,
    /// PRMD as trapped (PPLV / PIE / PWE).
    pub prmd: u64,
    /// Duplicate of x[2] ($r3) for API parity with the other arches.
    pub sp: u64,
}

#[cfg(target_arch = "mips64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub gpr: [u64; 32],
    pub pc: u64,
    pub status: u64,
    pub hi: u64,
    pub lo: u64,
    pub cause: u64,
    pub badvaddr: u64,
    pub tlbvirt: u64,
}

impl SavedUserFrame {
    #[cfg(target_arch = "riscv64")]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::offset_of!(Self, ie);
    #[cfg(target_arch = "mips64")]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::offset_of!(Self, cause);
    #[cfg(not(any(target_arch = "riscv64", target_arch = "mips64")))]
    pub(crate) const ELF_NOTE_SIZE: usize = core::mem::size_of::<Self>();

    #[cfg(target_arch = "aarch64")]
    pub(crate) const PROC_REGS_SIZE: usize = core::mem::offset_of!(Self, simd);
    #[cfg(not(target_arch = "aarch64"))]
    pub(crate) const PROC_REGS_SIZE: usize = Self::ELF_NOTE_SIZE;
}

#[cfg(target_arch = "mips64")]
const _: () = assert!(core::mem::size_of::<SavedUserFrame>() == 312);

#[cfg(target_arch = "mips64")]
impl SavedUserFrame {
    pub fn entry(&self) -> u64 { self.pc }
    pub fn stack(&self) -> u64 { self.gpr[29] }
    pub fn set_entry(&mut self, value: u64) {
        self.pc = value;
        self.gpr[25] = value;
    }
    pub fn set_arg(&mut self, value: u64) { self.gpr[4] = value; }
    pub fn set_stack(&mut self, value: u64) { self.gpr[29] = value; }
    pub fn set_ret(&mut self, value: u64) { self.gpr[2] = value; }
    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        self.gpr[4] = registers;
        self.gpr[5] = message;
        self.gpr[31] = 0;
    }
    pub fn restore_mode_from(&mut self, original: &Self) { self.status = original.status; }
}

#[cfg(target_arch = "powerpc64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub gpr: [u64; 32],
    pub pc: u64,
    pub status: u64,
    pub link: u64,
    pub ctr: u64,
    pub xer: u64,
    pub cr: u64,
}

#[cfg(target_arch = "powerpc64")]
const _: () = assert!(core::mem::size_of::<SavedUserFrame>() == 304);

#[cfg(target_arch = "powerpc64")]
impl SavedUserFrame {
    pub fn entry(&self) -> u64 { self.pc }
    pub fn stack(&self) -> u64 { self.gpr[1] }
    pub fn cause(&self) -> u64 { self.cr >> 32 }
    pub fn set_cause(&mut self, vector: u64) { self.cr = (vector << 32) | (self.cr & u64::from(u32::MAX)); }
    pub fn set_entry(&mut self, value: u64) {
        self.pc = value;
        self.gpr[12] = value;
    }
    pub fn set_arg(&mut self, value: u64) { self.gpr[3] = value; }
    pub fn set_stack(&mut self, value: u64) { self.gpr[1] = value; }
    pub fn set_ret(&mut self, value: u64) { self.gpr[3] = value; }
    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        self.gpr[3] = registers;
        self.gpr[4] = message;
        self.link = 0;
    }
    pub fn restore_mode_from(&mut self, original: &Self) { self.status = original.status; }
}

#[cfg(target_arch = "sparc64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedUserFrame {
    pub globals: [u64; 8],
    pub out: [u64; 8],
    pub locals: [u64; 8],
    pub ins: [u64; 8],
    pub pc: u64,
    pub npc: u64,
    pub status: u64,
    pub trap: u64,
    pub y: u64,
    pub window_address: u64,
}

#[cfg(target_arch = "sparc64")]
const _: () = assert!(core::mem::size_of::<SavedUserFrame>() == 304);

#[cfg(target_arch = "sparc64")]
impl SavedUserFrame {
    const NATIVE_ABI: u64 = 1 << 63;

    pub fn set_native_abi(&mut self) { self.status |= Self::NATIVE_ABI; }
    pub fn entry(&self) -> u64 { self.pc }
    pub fn stack(&self) -> u64 {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[1] }
        else { self.out[6].wrapping_add(plan9_arch::sparc64::cpu::STACK_BIAS) }
    }
    pub fn set_entry(&mut self, value: u64) {
        self.pc = value;
        self.npc = value.wrapping_add(4);
    }
    pub fn set_arg(&mut self, value: u64) {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[1] = value; }
        else { self.out[0] = value; }
    }
    pub fn set_stack(&mut self, value: u64) {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[1] = value; }
        else { self.out[6] = value.wrapping_sub(plan9_arch::sparc64::cpu::STACK_BIAS); }
    }
    pub fn set_ret(&mut self, value: u64) {
        if self.status & Self::NATIVE_ABI != 0 { self.globals[7] = value as u32 as u64; }
        else { self.out[0] = value; }
    }
    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        self.out[0] = registers;
        self.out[1] = message;
        self.out[7] = 0;
    }
    pub fn restore_mode_from(&mut self, original: &Self) {
        const CCR: u64 = 0xff << 32;
        self.status = (self.status & CCR) | (original.status & !CCR);
    }
}

impl SavedUserFrame {
    pub(crate) fn set_abi_ret(&mut self, _native: bool, value: u64) {
        #[cfg(target_arch = "mips64")]
        if _native {
            self.gpr[1] = value;
            return;
        }
        #[cfg(target_arch = "riscv64")]
        if _native {
            self.x[8] = value;
            return;
        }
        self.set_ret(value);
    }
}

#[cfg(not(any(target_arch = "mips64", target_arch = "powerpc64", target_arch = "sparc64")))]
impl SavedUserFrame {
    /// User resume address (RIP / PC).
    #[inline]
    pub fn entry(&self) -> u64 {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rip }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
        { self.pc }
    }

    /// User stack pointer (RSP / SP).
    #[inline]
    pub fn stack(&self) -> u64 {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rsp }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
        { self.sp }
    }

    /// Set the user resume address.
    #[inline]
    pub fn set_entry(&mut self, v: u64) {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rip = v; }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
        { self.pc = v; }
    }

    pub fn set_arg(&mut self, value: u64) {
        #[cfg(target_arch = "x86_64")]
        { self.rdi = value; }
        #[cfg(target_arch = "aarch64")]
        { self.x[0] = value; }
        #[cfg(target_arch = "riscv64")]
        { self.x[10] = value; }
        #[cfg(target_arch = "loongarch64")]
        { self.x[3] = value; }
        #[cfg(target_arch = "x86")]
        { self.rdi = value & u64::from(u32::MAX); }
    }

    /// Set the user stack pointer.
    #[inline]
    pub fn set_stack(&mut self, v: u64) {
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64")))]
        { self.rsp = v; }
        #[cfg(target_arch = "aarch64")]
        { self.sp = v; }
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        {
            // x[2] doubles as the user sp in the trap-frame layout the
            // resume asm reads (offset 16), so keep both slots in sync.
            self.sp = v;
            self.x[2] = v;
        }
    }

    /// Set the syscall return value (RAX / x0 / a0).
    #[inline]
    pub fn set_ret(&mut self, v: u64) {
        #[cfg(target_arch = "x86")]
        { self.rax = v & u64::from(u32::MAX); self.rdx = v >> 32; }
        #[cfg(target_arch = "x86_64")]
        { self.rax = v; }
        #[cfg(target_arch = "aarch64")]
        { self.x[0] = v; }
        #[cfg(target_arch = "riscv64")]
        { self.x[10] = v; }
        #[cfg(target_arch = "loongarch64")]
        { self.x[3] = v; }
    }

    pub fn set_note_args(&mut self, registers: u64, message: u64) {
        #[cfg(target_arch = "x86_64")]
        { self.rdi = registers; self.rsi = message; }
        #[cfg(target_arch = "aarch64")]
        { self.x[0] = registers; self.x[1] = message; self.x[30] = 0; }
        #[cfg(target_arch = "riscv64")]
        { self.x[10] = registers; self.x[11] = message; self.x[1] = 0; }
        #[cfg(target_arch = "loongarch64")]
        { self.x[3] = registers; self.x[4] = message; self.x[0] = 0; }
    }

    pub fn restore_mode_from(&mut self, original: &Self) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            const USER_FLAGS: u64 = 0xCD5;
            self.cs = original.cs;
            self.ss = original.ss;
            self.rflags = (self.rflags & USER_FLAGS) | (original.rflags & !USER_FLAGS);
        }
        #[cfg(target_arch = "aarch64")]
        {
            const NZCV: u64 = 0xf000_0000;
            self.pstate = (self.pstate & NZCV) | (original.pstate & !NZCV);
            self.fpcr = original.fpcr;
            self.fpsr = original.fpsr;
        }
        #[cfg(target_arch = "riscv64")]
        { self.sstatus = original.sstatus; }
        #[cfg(target_arch = "loongarch64")]
        { self.prmd = original.prmd; }
        self.set_stack(self.stack());
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NoteFrame {
    pub original: SavedUserFrame,
    pub registers: u64,
    pub message: u64,
    pub stack: u64,
    pub note: Note,
}

/// Label for context switching (setjmp/longjmp style)
/// Stores the minimal state needed to restore execution
#[derive(Debug, Clone, Copy, Default)]
pub struct Label {
    #[cfg(target_arch = "powerpc64")]
    pub power64: Option<plan9_arch::power64::context::Context>,
    #[cfg(target_arch = "sparc64")]
    pub sparc64: Option<plan9_arch::sparc64::context::Context>,
    /// Stack pointer
    pub sp: u64,
    /// Program counter
    pub pc: u64,
    /// Callee-saved registers
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    /// AArch64-only callee-saved registers x25-x28 (ignored on x86_64,
    /// where these fields remain 0).
    pub r25: u64,
    pub r26: u64,
    pub r27: u64,
    pub r28: u64,
}

impl Label {
    /// Create a new empty label
    pub const fn new() -> Self {
        Self {
            #[cfg(target_arch = "powerpc64")]
            power64: None,
            #[cfg(target_arch = "sparc64")]
            sparc64: None,
            sp: 0,
            pc: 0,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            r25: 0,
            r26: 0,
            r27: 0,
            r28: 0,
        }
    }

    /// Check if label is set (has valid context)
    pub fn is_set(&self) -> bool {
        self.sp != 0 || self.pc != 0
    }
}

// ============================================================================
// File Descriptor Group (Fgrp)
// ============================================================================

/// File descriptor group - manages open files for a process
#[derive(Clone)]
pub struct Fgrp {
    /// Array of open file channels (index = fd number)
    channels: Arc<Spinlock<[Option<Descriptor>; NFD]>>,
}

struct Descriptor {
    channel: Box<dyn Chan>,
    close_on_exec: bool,
}

impl core::fmt::Debug for Fgrp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let open_count = self.channels.lock().iter().filter(|channel| channel.is_some()).count();
        f.debug_struct("Fgrp")
            .field("open_count", &open_count)
            .finish()
    }
}

impl Fgrp {
    /// Create a new file descriptor group
    pub fn new() -> Self {
        Self {
            channels: alloc::sync::Arc::new(Spinlock::new([const { None }; NFD])),
        }
    }

    /// Allocate a new file descriptor.
    ///
    /// Plan 9's `fdalloc` scans the descriptor table from 0.  The standard
    /// descriptors 0, 1 and 2 are normally already occupied by the console,
    /// so the first `open` after `set_stdio()` naturally returns fd 3.
    /// If one of the standard descriptors is closed, a later open may reuse
    /// that slot, which matches Plan 9 fd allocation semantics.
    pub fn alloc_fd(&self, chan: Box<dyn Chan>) -> i32 {
        self.alloc_fd_with_exec_mode(chan, false)
    }

    pub fn alloc_fd_with_exec_mode(&self, chan: Box<dyn Chan>, close_on_exec: bool) -> i32 {
        let chan = SharedChan::wrap(chan);
        for (i, slot) in self.channels.lock().iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(Descriptor { channel: chan, close_on_exec });
                return i as i32;
            }
        }
        -1
    }

    pub(crate) fn alloc_fd_pair(&self, pair: [Box<dyn Chan>; 2]) -> Option<[i32; 2]> {
        let pair = pair.map(SharedChan::wrap);
        let mut channels = self.channels.lock();
        let mut free = channels.iter().enumerate().filter_map(|(index, entry)| entry.is_none().then_some(index));
        let slots = [free.next()?, free.next()?];
        for (slot, channel) in slots.into_iter().zip(pair) {
            channels[slot] = Some(Descriptor { channel, close_on_exec: false });
        }
        Some(slots.map(|slot| slot as i32))
    }

    /// Get channel by file descriptor
    pub fn get_channel(&self, fd: i32) -> Option<Box<dyn Chan>> {
        self.channels.lock().get(fd as usize)?.as_ref().map(|entry| entry.channel.dup())
    }

    /// Close and free a file descriptor
    pub fn close_fd(&self, fd: i32) -> Option<Box<dyn Chan>> {
        self.channels.lock().get_mut(fd as usize)?.take().map(|entry| entry.channel)
    }

    /// Install a channel at a specific file descriptor.  Returns false for an
    /// out-of-range descriptor.
    pub fn set_fd(&self, fd: i32, chan: Box<dyn Chan>) -> bool {
        if fd < 0 || (fd as usize) >= NFD {
            return false;
        }
        let chan = SharedChan::wrap(chan);
        let old = self.channels.lock()[fd as usize].replace(Descriptor { channel: chan, close_on_exec: false });
        drop(old);
        true
    }

    pub(crate) fn replace_fd(&self, fd: i32, chan: Box<dyn Chan>, close_on_exec: bool) -> Result<i32> {
        let channel = SharedChan::wrap(chan);
        let mut channels = self.channels.lock();
        let descriptor = channels.get_mut(fd as usize).and_then(Option::as_mut).ok_or(Error::Ebadfd)?;
        let old = core::mem::replace(descriptor, Descriptor { channel, close_on_exec });
        drop(channels);
        drop(old);
        Ok(fd)
    }

    /// Initialize the Plan 9 standard descriptors 0 (stdin), 1 (stdout) and
    /// 2 (stderr) from a single console channel.  Each descriptor gets a
    /// duplicate channel so the process owns three independent fd entries,
    /// just as Plan 9's init does after opening `/dev/console`.
    pub fn set_stdio(&self, chan: Box<dyn Chan>) -> bool {
        let chan = SharedChan::wrap(chan);
        for i in 0..3usize {
            self.set_fd(i as i32, chan.dup());
        }
        true
    }

    /// Duplicate a file descriptor into `newfd` or the first free slot.
    pub fn dup(&self, fd: i32, newfd: i32) -> Result<i32> {
        let mut channels = self.channels.lock();
        let source = channels.get(fd as usize).and_then(Option::as_ref).ok_or(Error::Ebadfd)?;
        let slot = match newfd {
            -1 => channels.iter().position(Option::is_none).ok_or(Error::Enofd)?,
            0.. if (newfd as usize) < channels.len() => newfd as usize,
            _ => return Err(Error::Ebadfd),
        };
        let duplicate = Descriptor { channel: source.channel.dup(), close_on_exec: false };
        let old = channels[slot].replace(duplicate);
        drop(channels);
        drop(old);
        Ok(slot as i32)
    }

    /// Close all file descriptors
    pub fn close_all(&self) {
        let old = core::mem::replace(&mut *self.channels.lock(), [const { None }; NFD]);
        drop(old);
    }

    pub fn close_exec(&self) {
        let mut channels = self.channels.lock();
        let closed: [_; NFD] = core::array::from_fn(|index| {
            let slot = &mut channels[index];
            if slot.as_ref().is_some_and(|entry| entry.close_on_exec) {
                slot.take()
            } else {
                None
            }
        });
        drop(channels);
        drop(closed);
    }

    /// Copy the descriptor table while keeping the same open channels.
    pub fn fork(&self) -> Self {
        let channels = self.channels.lock();
        let copy = core::array::from_fn(|index| channels[index].as_ref().map(|entry| Descriptor {
            channel: entry.channel.dup(),
            close_on_exec: entry.close_on_exec,
        }));
        Self {
            channels: alloc::sync::Arc::new(Spinlock::new(copy)),
        }
    }
}

// ============================================================================
// Channel (Open File)
// ============================================================================

/// Channel trait - represents an open file or device
pub trait Chan: Send + Sync {
    /// Read from channel
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
    fn read_interruptible(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.read(buf)
    }
    fn read_at(&mut self, _buf: &mut [u8], _offset: u64) -> Result<usize> {
        Err(Error::Einval)
    }
    /// Write to channel
    fn write(&mut self, buf: &[u8]) -> Result<usize>;
    fn write_at(&mut self, _buf: &[u8], _offset: u64) -> Result<usize> {
        Err(Error::Einval)
    }
    /// Close channel
    fn close(&mut self);
    #[doc(hidden)]
    fn pending_close(&mut self) -> Option<crate::devmnt::PendingClose> {
        None
    }
    #[doc(hidden)]
    fn pending_union_read(&self, _address: u64, _size: usize, _position: Option<u64>) -> Option<crate::vfs::PendingUnionRead> {
        None
    }
    /// Get channel type
    fn dev(&self) -> usize;
    /// Get file offset
    fn offset(&self) -> u64;
    /// Set file offset
    fn set_offset(&mut self, offset: u64);
    /// Seek to a position in the file
    /// 
    /// # Arguments
    /// * `offset` - Offset to seek to
    /// * `whence` - SEEK_SET (0), SEEK_CUR (1), or SEEK_END (2)
    /// 
    /// # Returns
    /// * New position on success, or error
    fn seek(&mut self, offset: i64, whence: u8) -> Result<i64> {
        let pos = match whence {
            0 => offset,      // SEEK_SET: from beginning
            1 => self.offset() as i64 + offset,  // SEEK_CUR: from current
            2 => offset,      // SEEK_END: from end (requires stat for real implementation)
            _ => return Err(Error::Einval),
        };
        if pos < 0 {
            return Err(Error::Einval);
        }
        self.set_offset(pos as u64);
        Ok(pos)
    }
    /// Duplicate channel
    fn dup(&self) -> Box<dyn Chan>;
    /// If this channel wraps a raw device channel (DevChanAdapter), hand
    /// back a copy of it.  Used by the VFS to bridge the two process
    /// "current directory" representations (`Proc.dot` and the namespace
    /// `dot`) so relative paths resolve against the real working directory.
    fn dev_chan(&self) -> Option<crate::dev::Chan> {
        None
    }
    fn io_device_chan(&self) -> Option<crate::dev::Chan> {
        None
    }
    fn access_mode(&self) -> u8 {
        2
    }
    fn is_shared(&self) -> bool {
        false
    }
    fn open_id(&self) -> Option<usize> {
        None
    }
    #[doc(hidden)]
    fn mount_state(&self) -> Option<alloc::sync::Arc<crate::devmnt::MountState>> {
        None
    }
    /// Get file status (Plan 9 stat shape)
    fn stat(&mut self) -> Result<crate::dev::DirEntry> {
        Err(Error::General)
    }
}

#[derive(Clone)]
struct SharedChan(alloc::sync::Arc<SharedChanState>, usize);

struct SharedChanState {
    channel: Spinlock<OwnedChan>,
    mount_state: Spinlock<Option<alloc::sync::Arc<crate::devmnt::MountState>>>,
}

struct OwnedChan(Box<dyn Chan>);

impl Drop for OwnedChan {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl SharedChan {
    fn wrap(chan: Box<dyn Chan>) -> Box<dyn Chan> {
        if chan.is_shared() {
            chan
        } else {
            let dev = chan.dev();
            Box::new(Self(alloc::sync::Arc::new(SharedChanState {
                channel: Spinlock::new(OwnedChan(chan)),
                mount_state: Spinlock::new(None),
            }), dev))
        }
    }
}

impl Chan for SharedChan {
    fn io_device_chan(&self) -> Option<crate::dev::Chan> {
        let mut chan = self.0.channel.lock().0.io_device_chan()?;
        if self.0.mount_state.lock().as_ref().is_some_and(|state| state.is_multiplexed()) {
            chan.flag |= crate::chan::chanflag::CMSG;
        }
        Some(chan)
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.0.channel.lock().0.read(buf)
    }
    fn read_interruptible(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.0.channel.lock().0.read_interruptible(buf)
    }
    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> Result<usize> {
        self.0.channel.lock().0.read_at(buf, offset)
    }
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.0.channel.lock().0.write(buf)
    }
    fn write_at(&mut self, buf: &[u8], offset: u64) -> Result<usize> {
        self.0.channel.lock().0.write_at(buf, offset)
    }
    fn close(&mut self) {}
    fn pending_close(&mut self) -> Option<crate::devmnt::PendingClose> {
        alloc::sync::Arc::get_mut(&mut self.0)?.channel.lock().0.pending_close()
    }
    fn pending_union_read(&self, address: u64, size: usize, position: Option<u64>) -> Option<crate::vfs::PendingUnionRead> {
        self.0.channel.lock().0.pending_union_read(address, size, position)
    }
    fn dev(&self) -> usize {
        self.1
    }
    fn offset(&self) -> u64 {
        self.0.channel.lock().0.offset()
    }
    fn set_offset(&mut self, offset: u64) {
        self.0.channel.lock().0.set_offset(offset);
    }
    fn seek(&mut self, offset: i64, whence: u8) -> Result<i64> {
        self.0.channel.lock().0.seek(offset, whence)
    }
    fn dup(&self) -> Box<dyn Chan> {
        Box::new(self.clone())
    }
    fn dev_chan(&self) -> Option<crate::dev::Chan> {
        self.0.channel.lock().0.dev_chan()
    }
    fn access_mode(&self) -> u8 {
        self.0.channel.lock().0.access_mode()
    }
    fn is_shared(&self) -> bool {
        true
    }
    fn open_id(&self) -> Option<usize> {
        Some(alloc::sync::Arc::as_ptr(&self.0) as usize)
    }
    fn mount_state(&self) -> Option<alloc::sync::Arc<crate::devmnt::MountState>> {
        Some(self.0.mount_state.lock().get_or_insert_with(|| alloc::sync::Arc::new(crate::devmnt::MountState::new())).clone())
    }
    fn stat(&mut self) -> Result<crate::dev::DirEntry> {
        self.0.channel.lock().0.stat()
    }
}

/// Simple result type for channel operations
pub type Result<T> = core::result::Result<T, Error>;

/// Channel error
#[derive(Debug, Clone)]
pub enum Error {
    /// Success
    Ok,
    /// Invalid argument
    Einval,
    /// I/O error
    Eio,
    Enoent,
    Enomem,
    Etoobig,
    Ebadfd,
    Enofd,
    Eagain,
    Eintr,
    Eisdir,
    Edirseek,
    Enegoff,
    Eisstream,
    /// Permission denied
    Eperm,
    Erofs,
    /// General error
    General,
    Remote(crate::dev::RemoteError),
}

impl Error {
    pub const fn new() -> Self {
        Self::General
    }
}

impl From<core::convert::Infallible> for Error {
    fn from(_: core::convert::Infallible) -> Self {
        Self::General
    }
}

// ============================================================================
// Process Group (Pgrp)
// ============================================================================

/// Maximum mount points per process group
const MNTHASH_SIZE: usize = 16;

/// Mount hash entry - for quick lookup of mount points
pub struct MnthashEntry {
    /// Mount ID
    id: u64,
    /// Source path (device or server)
    source: Vec<u8>,
    /// Mount point path
    path: Vec<u8>,
    /// File system type
    fs_type: Vec<u8>,
    /// Mount flags
    flags: u32,
    /// Root channel for this mount
    root: Option<crate::dev::Chan>,
    /// Next entry in chain
    next: Option<Box<MnthashEntry>>,
}

impl core::fmt::Debug for MnthashEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MnthashEntry")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("path", &self.path)
            .field("fs_type", &self.fs_type)
            .field("flags", &self.flags)
            .finish()
    }
}

/// Mount hash table for process namespace
/// Provides O(1) lookup of mount points by path
pub struct Mnthash {
    /// Hash buckets
    buckets: [Option<Box<MnthashEntry>>; MNTHASH_SIZE],
    /// Next mount ID to allocate
    next_id: u64,
}

impl core::fmt::Debug for Mnthash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mnthash")
            .field("next_id", &self.next_id)
            .finish()
    }
}

impl Mnthash {
    /// Create a new mount hash table
    fn new() -> Self {
        Self {
            buckets: [const { None }; MNTHASH_SIZE],
            next_id: 1,
        }
    }

    /// Hash a path to get bucket index
    fn hash_path(path: &[u8]) -> usize {
        let mut hash: usize = 0;
        for &b in path {
            hash = hash.wrapping_mul(33).wrapping_add(b as usize);
        }
        hash % MNTHASH_SIZE
    }

    /// Insert a mount point
    fn insert(&mut self, source: &[u8], path: &[u8], fs_type: &[u8], flags: u32, root: Option<crate::dev::Chan>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;

        let idx = Self::hash_path(path);
        let mut entry = Box::new(MnthashEntry {
            id,
            source: source.to_vec(),
            path: path.to_vec(),
            fs_type: fs_type.to_vec(),
            flags,
            root,
            next: None,
        });

        entry.next = self.buckets[idx].take();
        self.buckets[idx] = Some(entry);

        id
    }

    /// Find a mount point by path
    fn find(&self, path: &[u8]) -> Option<&MnthashEntry> {
        let idx = Self::hash_path(path);
        let mut curr = &self.buckets[idx];

        while let Some(ref entry) = curr {
            if entry.path == path {
                return Some(entry);
            }
            curr = &entry.next;
        }

        None
    }

    /// Remove a mount point by path
    fn remove(&mut self, path: &[u8]) -> Option<Box<MnthashEntry>> {
        let idx = Self::hash_path(path);
        let bucket = &mut self.buckets[idx];

        if let Some(ref mut entry) = bucket {
            if entry.path == path {
                let mut removed = bucket.take();
                if let Some(ref mut r) = removed {
                    *bucket = r.next.take();
                }
                return removed;
            }
        }

        // Search in chain
        let mut curr = bucket;
        while let Some(ref mut entry) = curr {
            let next_is_match = if let Some(ref n) = entry.next {
                n.path == path
            } else {
                false
            };
            if next_is_match {
                let mut removed = entry.next.take();
                if let Some(ref mut r) = removed {
                    entry.next = r.next.take();
                }
                return removed;
            }
            curr = &mut entry.next;
        }

        None
    }

    /// Find the best matching mount point for a path
    /// Returns the mount point with the longest path prefix match
    fn find_best_match(&self, path: &[u8]) -> Option<&MnthashEntry> {
        let mut best_match: Option<&MnthashEntry> = None;
        let mut best_len = 0;

        for bucket in &self.buckets {
            let mut curr: Option<&MnthashEntry> = bucket.as_ref().map(|b| b.as_ref());
            while let Some(ref entry) = curr {
                let entry_path = if entry.path.first() == Some(&b'/') {
                    &entry.path[1..]
                } else {
                    &entry.path
                };

                let path_to_check = if path.first() == Some(&b'/') {
                    &path[1..]
                } else {
                    path
                };

                if path_to_check.starts_with(entry_path) && entry_path.len() > best_len {
                    best_match = Some(*entry);
                    best_len = entry_path.len();
                }
                curr = entry.next.as_deref();
            }
        }

        best_match
    }
}

/// Namespace - represents a process's mount namespace
/// In Plan 9, each process group has its own namespace
#[derive(Debug)]
pub struct Namespace {
    /// Reference count
    pub refcount: u32,
    /// Root channel (root of namespace)
    pub root: Option<crate::dev::Chan>,
    /// Current working directory channel
    pub dot: Option<crate::dev::Chan>,
    /// Mount hash table
    pub mnthash: Mnthash,
    pub(crate) mounts: alloc::sync::Arc<Spinlock<crate::vfs::NamespaceMounts>>,
    pub(crate) noattach: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    /// Lock for namespace operations
    lock: crate::plan9_common::sync::Spinlock<()>,
}

impl Clone for Namespace {
    fn clone(&self) -> Self {
        Self {
            refcount: self.refcount,
            root: self.root.clone(),
            dot: self.dot.clone(),
            mnthash: Mnthash::new(),
            mounts: self.mounts.clone(),
            noattach: self.noattach.clone(),
            lock: crate::plan9_common::sync::Spinlock::new(()),
        }
    }
}

impl Namespace {
    /// Create a new namespace
    pub fn new() -> Self {
        Self {
            refcount: 1,
            root: None,
            dot: None,
            mnthash: Mnthash::new(),
            mounts: alloc::sync::Arc::new(Spinlock::new(alloc::collections::BTreeMap::new())),
            noattach: Default::default(),
            lock: crate::plan9_common::sync::Spinlock::new(()),
        }
    }

    /// Create a child namespace inheriting from parent
    pub fn fork(parent: &Namespace) -> Self {
        Self {
            refcount: 1,
            root: parent.root.as_ref().map(|c| c.dup()),
            dot: parent.dot.as_ref().map(|c| c.dup()),
            mnthash: Mnthash::new(),
            mounts: alloc::sync::Arc::new(Spinlock::new(parent.mounts.lock().clone())),
            noattach: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(
                parent.noattach.load(core::sync::atomic::Ordering::Relaxed),
            )),
            lock: crate::plan9_common::sync::Spinlock::new(()),
        }
    }

    /// Increment reference count
    pub fn incref(&mut self) {
        self.refcount += 1;
    }

    /// Decrement reference count
    pub fn decref(&mut self) -> u32 {
        self.refcount = self.refcount.saturating_sub(1);
        self.refcount
    }

    /// Find mount point for a path
    pub fn find_mount(&self, path: &[u8]) -> Option<&MnthashEntry> {
        self.mnthash.find_best_match(path)
    }

    /// Add a mount point
    pub fn mount(&mut self, source: &[u8], path: &[u8], fs_type: &[u8], flags: u32, root: Option<crate::dev::Chan>) -> u64 {
        self.mnthash.insert(source, path, fs_type, flags, root)
    }

    /// Remove a mount point
    pub fn unmount(&mut self, path: &[u8]) -> Option<Box<MnthashEntry>> {
        self.mnthash.remove(path)
    }

    /// Set the root of the namespace
    pub fn set_root(&mut self, chan: crate::dev::Chan) {
        self.root = Some(chan);
    }

    /// Get the root of the namespace
    pub fn get_root(&self) -> Option<crate::dev::Chan> {
        self.root.as_ref().map(|c| c.dup())
    }

    /// Set the current working directory
    pub fn set_dot(&mut self, chan: crate::dev::Chan) {
        self.dot = Some(chan);
    }

    /// Get the current working directory
    pub fn get_dot(&self) -> Option<crate::dev::Chan> {
        self.dot.as_ref().map(|c| c.dup())
    }

    /// Duplicate for sharing (increments ref count)
    pub fn dup_shared(&self) -> Self {
        Self {
            refcount: self.refcount,
            root: self.root.as_ref().map(|c| c.dup()),
            dot: self.dot.as_ref().map(|c| c.dup()),
            mnthash: Mnthash::new(), // Don't share the hash table
            mounts: self.mounts.clone(),
            noattach: self.noattach.clone(),
            lock: crate::plan9_common::sync::Spinlock::new(()),
        }
    }
}

/// Process group - manages process relationships and namespace
#[derive(Debug, Clone)]
pub struct Pgrp {
    /// Reference count
    pub refcount: u32,
    /// Process group ID
    pub pgrpid: Pid,
    /// Parent process group
    pub parent: Option<Box<Pgrp>>,
    /// Terminal process group (for job control)
    pub tgrp: Option<Pid>,
    /// Mount namespace
    pub ns: Option<Box<Namespace>>,
}

impl Pgrp {
    /// Create a new process group
    pub fn new(pgrpid: Pid) -> Self {
        Self {
            refcount: 1,
            pgrpid,
            parent: None,
            tgrp: None,
            ns: Some(Box::new(Namespace::new())),
        }
    }

    /// Create a child process group inheriting from parent
    pub fn fork(parent: &Pgrp, pgrpid: Pid) -> Self {
        Self {
            refcount: 1,
            pgrpid,
            parent: Some(Box::new(Pgrp {
                refcount: 0,
                pgrpid: parent.pgrpid,
                parent: None,
                tgrp: parent.tgrp,
                ns: None,
            })),
            tgrp: None,
            // Child gets its own namespace (copy-on-write or new)
            ns: parent.ns.as_ref().map(|ns| Box::new(Namespace::fork(ns))),
        }
    }

    /// Increment reference count
    pub fn incref(&mut self) {
        self.refcount += 1;
    }

    /// Decrement reference count
    pub fn decref(&mut self) -> u32 {
        self.refcount = self.refcount.saturating_sub(1);
        self.refcount
    }

    /// Get the namespace
    pub fn namespace(&self) -> Option<&Namespace> {
        self.ns.as_deref()
    }

    /// Get mutable namespace
    pub fn namespace_mut(&mut self) -> Option<&mut Namespace> {
        self.ns.as_deref_mut()
    }

    /// Find mount point for a path in this process group's namespace
    pub fn find_mount(&self, path: &[u8]) -> Option<&MnthashEntry> {
        self.ns.as_ref().and_then(|ns| ns.find_mount(path))
    }

    /// Add a mount point to this process group's namespace
    pub fn mount(&mut self, source: &[u8], path: &[u8], fs_type: &[u8], flags: u32, root: Option<crate::dev::Chan>) -> u64 {
        self.ns.as_mut().map_or(0, |ns| ns.mount(source, path, fs_type, flags, root))
    }

    /// Remove a mount point from this process group's namespace
    pub fn unmount(&mut self, path: &[u8]) -> Option<Box<MnthashEntry>> {
        self.ns.as_mut().and_then(|ns| ns.unmount(path))
    }

    /// Duplicate for sharing (increments ref count)
    pub fn dup_shared(&self) -> Self {
        Self {
            refcount: self.refcount,
            pgrpid: self.pgrpid,
            parent: self.parent.clone(),
            tgrp: self.tgrp,
            ns: self.ns.as_ref().map(|ns| Box::new(ns.dup_shared())),
        }
    }
}

// ============================================================================
// Environment Group (Egrp)
// ============================================================================

/// Environment group - manages environment variables
#[derive(Debug, Clone)]
pub struct Egrp {
    pub(crate) values: alloc::sync::Arc<crate::devenv::EnvGroup>,
}

impl Egrp {
    /// Create a new environment group
    pub fn new() -> Self {
        Self {
            values: alloc::sync::Arc::default(),
        }
    }

    /// Fork environment group
    pub fn fork(parent: &Egrp) -> Self {
        Self {
            values: alloc::sync::Arc::new(crate::devenv::EnvGroup::copy(&parent.values)),
        }
    }

    pub fn dup_shared(&self) -> Self {
        self.clone()
    }
}

// ============================================================================
// Rendezvous Group (Rgrp)
// ============================================================================

pub(crate) type RendezvousGroup = Arc<Spinlock<BTreeMap<usize, (Pid, usize)>>>;

// ============================================================================
// Wait Message
// ============================================================================

/// Wait message - information about child process exit
#[derive(Debug, Clone)]
pub struct Waitmsg {
    /// Process ID of exited child
    pub pid: Pid,
    /// Time in milliseconds spent in user + system mode
    pub time: u32,
    /// Exit status or signal number
    pub status: i32,
    /// Argument string (e.g., "seg: fault")
    pub msg: [u8; 128],
}

impl Waitmsg {
    /// Create a new wait message
    pub fn new(pid: Pid, status: i32, time: u32) -> Self {
        Self {
            pid,
            time,
            status,
            msg: [0; 128],
        }
    }

    /// Get the message as a string slice
    pub fn msg_str(&self) -> &str {
        // Find null terminator
        let len = self.msg.iter().position(|&b| b == 0).unwrap_or(self.msg.len());
        core::str::from_utf8(&self.msg[..len]).unwrap_or("")
    }

    /// Set the message string
    pub fn set_msg(&mut self, msg: &str) {
        let bytes = msg.as_bytes();
        let len = bytes.len().min(127);
        self.msg[..len].copy_from_slice(&bytes[..len]);
        self.msg[len] = 0;
    }

    /// Check if process was killed by signal
    pub fn killed_by_signal(&self) -> bool {
        self.status < 0
    }

    /// Get signal number if killed by signal
    pub fn signal(&self) -> Option<i32> {
        if self.status < 0 {
            Some(-self.status)
        } else {
            None
        }
    }

    /// Get exit status if normal exit
    pub fn exit_status(&self) -> Option<u8> {
        if self.status >= 0 {
            Some(self.status as u8)
        } else {
            None
        }
    }
}

// ============================================================================
// Wait Queue
// ============================================================================

/// Wait queue for parent waiting on child exit
pub struct Waitq {
    /// Next entry in wait queue
    pub next: Option<Box<Waitq>>,
    /// PID of exiting child
    pub pid: Pid,
    /// Exit status
    pub status: i32,
    pub message: Option<alloc::string::String>,
    pub text: [u8; 32],
    /// Time used
    pub time: u64,
    pub system_time: u64,
    pub elapsed: u64,
}

impl core::fmt::Debug for Waitq {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Waitq")
            .field("pid", &self.pid)
            .field("status", &self.status)
            .field("time", &self.time)
            .finish()
    }
}

impl Waitq {
    /// Create a new wait queue entry
    pub fn new(pid: Pid, status: i32, time: u64) -> Self {
        Self {
            next: None,
            pid,
            status,
            message: None,
            text: [0; 32],
            time,
            system_time: 0,
            elapsed: time,
        }
    }
}

// ============================================================================
// Main Process Structure
// ============================================================================

/// Maximum number of error labels per process
pub const NERR: usize = 16;

/// Maximum number of notes (signals) per process
pub const NNOTE: usize = 16;

/// Kernel stack size
pub const KSTACK_SIZE: usize = 8192;

/// Process structure - represents a running program
pub struct Proc {
    /// Process ID
    pub pid: Pid,
    id: ProcId,
    /// Current state
    pub state: State,

    // === Scheduling ===
    /// Current priority
    pub pri: i8,
    /// Base priority
    pub basepri: i8,
    pub fixedpri: bool,
    pub noswap: bool,
    /// CPU time used (for priority calculation)
    /// Stored as fixed point * 1000 (0-1000 range represents 0-100% CPU usage)
    pub cpu: u64,
    /// Last update time (for CPU decay calculation)
    /// Stored as scaled ticks for precision
    pub lastupdate: i64,
    /// Scheduler context (setjmp/longjmp)
    pub sched: Label,
    pub kernel_context: Option<[u64; 2]>,
    /// Was preempted flag
    pub preempted: bool,
    /// Delay scheduling counter (when holding locks)
    pub delaysched: i32,

    // === Memory ===
    /// Kernel stack pointer
    pub kstack: u64,
    /// Kernel stack size
    pub kstack_size: usize,
    /// Memory segments (T, D, B, S).  A Vec keeps the Proc struct small:
    /// the ten option slots themselves are only 8 bytes each, and the
    /// ~4 KiB ProcSegment payload lives on the heap only when a segment
    /// actually exists.  A fixed `[Option<ProcSegment>; NSEG]` would make
    /// every Proc ~42 KiB and force huge stack copies during fork.
    pub seg: Vec<Option<ProcSegment>>,
    /// Page directory physical address
    pub mmupdb: PhysAddr,
    pub thread_group: Pid,
    pub thread_stack: Option<(u64, u64)>,
    /// Thread this process is currently joining.
    pub(crate) waiting_thread: Option<ProcId>,
    /// Thread-group member currently joining this process.
    pub(crate) thread_joiner: Option<ProcId>,

    // === Hierarchy ===
    /// Parent process
    pub(crate) parent: Option<ProcId>,
    /// Number of child processes
    pub nchild: i32,
    /// Number of processes waiting on this process
    pub nwait: i32,
    /// Wait queue for exiting children
    pub waitq: Option<Box<Waitq>>,
    /// Child pid this process is currently blocked waiting for
    pub waiting_child: Option<(Pid, Option<(u64, usize)>)>,
    pub(crate) awaiting_message: Option<crate::syscall::AwaitOutput>,
    pub(crate) reading_proc_wait: Option<(ProcId, u64, usize)>,
    pub(crate) waiting_rendezvous: Option<usize>,
    pub(crate) semaphore_wait: Option<crate::sema::Pending>,
    pub sleep_deadline: Option<u64>,
    pub(crate) mount_io: Option<crate::devmnt::PendingIo>,
    pub(crate) ready_exec: Option<Box<crate::syscall::ExecImage>>,
    pub(crate) pipe_io: Option<crate::devpipe::PendingIo>,

    // === Resources ===
    /// File descriptor group
    pub fgrp: Option<Box<Fgrp>>,
    /// Process group (namespace)
    pub pgrp: Option<Box<Pgrp>>,
    /// Environment group
    pub egrp: Option<Box<Egrp>>,
    pub(crate) rgrp: RendezvousGroup,

    // === Synchronization ===
    /// Sleep/rendezvous point
    pub sleep: Rendez,
    /// Lock count for delayed scheduling
    pub nlocks: i32,

    // === Error Recovery ===
    /// Error recovery labels (setjmp/longjmp stack)
    pub errlab: [Label; NERR],
    /// Current error label depth
    pub nerrlab: i32,
    /// Last error string
    pub errstr: [u8; crate::syscall::ERRMAX],

    // === Signal Handling ===
    /// Pending notes (signals)
    pub note: [Note; NNOTE],
    /// Number of pending notes
    pub nnote: i32,
    /// Signal handler function
    pub notify: Option<u64>,
    pub note_frames: Vec<NoteFrame>,
    pub last_note: Option<Note>,
    pub notified: bool,
    pub(crate) note_group: ProcId,
    pub stopped_from: Option<State>,
    pub stop_on_exec: bool,
    pub stop_requested: bool,
    pub stop_on_return: bool,
    pub stop_on_syscall: bool,
    pub private_memory: bool,
    pub trace_enabled: bool,
    pub(crate) waiting_stop: Option<(ProcId, usize)>,
    /// User register frame (for signal handling)
    pub ureg: Option<Box<UserRegs>>,

    // === Timer ===
    /// Process timer (alarm)
    pub timer: Option<Box<Timer>>,

    // === Process Info ===
    /// User name
    pub user: [u8; 32],
    /// Process name (command)
    pub text: [u8; 32],
    /// Arguments
    pub args: [u8; 256],
    /// Number of arguments
    pub nargs: u8,

    // === Time Statistics ===
    /// Time spent in user mode (ms)
    pub utime: u64,
    /// Time spent in kernel mode (ms)
    pub ktime: u64,
    /// Time spent in child processes
    pub ctime: u64,
    pub child_system_time: u64,
    /// Wall clock time at start
    pub wtime: u64,

    // === System Call ===
    /// Currently in syscall flag
    pub insyscall: bool,
    pub(crate) native_plan9: bool,
    #[cfg(plan9_aout)]
    pub(crate) native_image: Option<Arc<Vec<u8>>>,
    /// Number of syscalls made
    pub nsyscall: u64,

    // === Current Working Directory ===
    /// Current working directory channel
    pub dot: Option<Box<dyn Chan>>,
    /// Canonical textual path of the working directory (empty = "/").
    /// Kept for `pwd`/`getcwd`; `dot` alone cannot render a path.
    pub cwd_path: Vec<u8>,
    pub exec_args: Vec<u8>,
    pub exec_image: Option<crate::dev::Chan>,

    // === Next process in queue ===
    /// Next process in ready/wait queue
    pub next: Option<core::ptr::NonNull<Proc>>,
    /// Next process in rendezvous wait queue (for sleep/wakeup)
    pub qnext: Option<core::ptr::NonNull<Proc>>,

    // === CPU Affinity ===
    /// CPU affinity mask - which CPUs this process can run on
    pub cpu_affinity: CpuMask,
    /// Wired CPU info (permanent CPU binding)
    pub wired: WiredInfo,

    // === EDF Real-Time ===
    /// EDF scheduling info (if real-time process)
    pub edf: Option<EdfInfo>,
    pub(crate) user_edf: Option<crate::useredf::Reservation>,
    #[cfg(not(target_arch = "aarch64"))]
    pub(crate) user_fp: crate::userfp::State,

    // === Alarm ===
    /// Alarm state
    pub alarm: AlarmState,

    // === Wait/Rendezvous for await ===
    /// Wait rendezvous for parent waiting on child exit
    pub waitr: Rendez,

    /// Lock for waitq
    pub waitq_lock: Spinlock<()>,

    // === Exec Context ===
    /// Entry point for exec'd program (set after successful exec)
    pub exec_entry: u64,
    /// Stack pointer for exec'd program
    pub exec_stack: u64,
    /// Argument count for exec'd program
    pub exec_argc: usize,

    // === User-mode context ===
    /// Ring-3 register/IRET frame used to resume this process in user mode.
    /// Populated by the syscall stub on each trap from ring 3.
    pub user_frame: Option<SavedUserFrame>,

    // === Credentials ===
    /// User id (0 = root / hostowner).
    pub uid: u32,
    /// Group id.
    pub gid: u32,
    /// Supplementary groups.
    pub groups: alloc::vec::Vec<u32>,
    /// Login name, used by the shell prompt and `whoami`.
    pub uname: [u8; 32],
}

impl Proc {
    /// Create a new process structure
    pub fn new() -> Self {
        Self::try_new(None).expect("allocate process metadata")
    }

    pub(crate) fn try_boxed(parent: Option<&Self>) -> Result<Box<Self>> {
        let boxed = Box::<Self>::try_new_uninit().map_err(|_| Error::Enomem)?;
        Ok(Box::write(boxed, Self::try_new(parent)?))
    }

    fn try_new(parent: Option<&Self>) -> Result<Self> {
        let mut seg = Vec::new();
        seg.try_reserve_exact(NSEG).map_err(|_| Error::Enomem)?;
        seg.resize_with(NSEG, || None);
        let rgrp = match parent {
            Some(parent) => Arc::clone(&parent.rgrp),
            None => Arc::try_new(Spinlock::new(BTreeMap::new())).map_err(|_| Error::Enomem)?,
        };
        Ok(Self {
            pid: 0,
            id: ProcId::default(),
            state: State::Dead,
            pri: PRI_NORMAL,
            basepri: PRI_NORMAL,
            fixedpri: false,
            noswap: false,
            cpu: 0,
            lastupdate: 0,
            sched: Label::new(),
            kernel_context: None,
            preempted: false,
            delaysched: 0,
            kstack: 0,
            kstack_size: 0,
            seg,
            mmupdb: PhysAddr::new(0),
            thread_group: 0,
            thread_stack: None,
            waiting_thread: None,
            thread_joiner: None,
            parent: None,
            nchild: 0,
            nwait: 0,
            waitq: None,
            waiting_child: None,
            awaiting_message: None,
            reading_proc_wait: None,
            waiting_rendezvous: None,
            semaphore_wait: None,
            sleep_deadline: None,
            mount_io: None,
            ready_exec: None,
            pipe_io: None,
            fgrp: None,
            pgrp: None,
            egrp: None,
            rgrp,
            sleep: Rendez::new(),
            nlocks: 0,
            errlab: [const { Label::new() }; NERR],
            nerrlab: 0,
            errstr: [0; crate::syscall::ERRMAX],
            note: [const { Note::empty() }; NNOTE],
            nnote: 0,
            notify: None,
            note_frames: Vec::new(),
            last_note: None,
            notified: false,
            note_group: ProcId::default(),
            stopped_from: None,
            stop_on_exec: false,
            stop_requested: false,
            stop_on_return: false,
            stop_on_syscall: false,
            private_memory: false,
            trace_enabled: false,
            waiting_stop: None,
            ureg: None,
            timer: None,
            user: [0; 32],
            text: [0; 32],
            args: [0; 256],
            nargs: 0,
            utime: 0,
            ktime: 0,
            ctime: 0,
            child_system_time: 0,
            wtime: 0,
            insyscall: false,
            native_plan9: false,
            #[cfg(plan9_aout)]
            native_image: None,
            nsyscall: 0,
            dot: None,
            cwd_path: Vec::new(),
            exec_args: Vec::new(),
            exec_image: None,
            next: None,
            qnext: None,
            cpu_affinity: CpuMask::all(),
            wired: WiredInfo::new(),
            edf: None,
            user_edf: None,
            #[cfg(not(target_arch = "aarch64"))]
            user_fp: crate::userfp::initial_state(),
            alarm: AlarmState::new(),
            waitr: Rendez::new(),
            waitq_lock: Spinlock::new(()),
            exec_entry: 0,
            exec_stack: 0,
            exec_argc: 0,
            user_frame: None,
            uid: 0,
            gid: 0,
            groups: alloc::vec::Vec::new(),
            // The console starts as the host owner; `login`/`su` replace it
            // once a real user authenticates.
            uname: {
                let mut n = [0u8; 32];
                n[0] = b'r';
                n[1] = b'o';
                n[2] = b'o';
                n[3] = b't';
                n
            },
        })
    }

    /// Check if process is runnable
    pub fn is_runnable(&self) -> bool {
        matches!(self.state, State::Ready | State::Running)
    }

    /// Check if process can be scheduled
    pub fn can_schedule(&self) -> bool {
        // Can't schedule if in certain states
        !matches!(
            self.state,
            State::Dead | State::Moribund | State::Wakeme | 
            State::Rendez | State::Wait | State::Stopped
        )
    }

    /// Initialize process groups (fork from parent)
    ///
    /// Handles the rfork flags to determine what is shared vs copied.
    /// This implements Plan 9's rfork semantics:
    /// - Without FLAGFPROC: runs in same address space (thread)
    /// - With FLAGFPROC: creates new process
    /// - Without FLAGFDG: copies file descriptors (default)
    /// - With FLAGFDG: shares file descriptor group
    /// - Without FLAGFMEM: COW fork (copy-on-write memory)
    /// - With FLAGFMEM: shares memory
    pub fn fork_groups(&mut self, parent: Option<&Proc>, flags: u32) {
        if let Some(p) = parent {
            self.rgrp = Arc::clone(&p.rgrp);
            // Credentials are inherited by every child; `su`/`login` change
            // them explicitly through SYS_SETUID.
            self.uid = p.uid;
            self.gid = p.gid;
            self.groups = p.groups.clone();
            self.uname = p.uname;
            self.stop_on_exec = p.stop_on_exec;
            // Handle file descriptor group based on flags
            if flags & rfork::FLAGFDG == 0 {
                // Copy file descriptors (default behavior in Plan 9)
                if let Some(ref pfgrp) = p.fgrp {
                    self.fgrp = Some(Box::new(pfgrp.fork()));
                }
            } else {
                // Share file descriptor group with parent
                // Use dup to share - this increments ref count
                if let Some(ref fgrp) = p.fgrp {
                    self.fgrp = Some(fgrp.clone());
                }
            }

            // Handle process group (namespace) based on flags
            if flags & rfork::FLAGFNS != 0 {
                // Copy namespace (default)
                if let Some(ref ppgrp) = p.pgrp {
                    self.pgrp = Some(Box::new(Pgrp::fork(ppgrp, self.pid)));
                }
            } else {
                // Share namespace - use dup_shared
                if let Some(ref pgrp) = p.pgrp {
                    self.pgrp = Some(Box::new(pgrp.dup_shared()));
                }
            }

            self.egrp = if flags & rfork::EMPTY_ENV != 0 {
                Some(Box::new(Egrp::new()))
            } else {
                p.egrp.as_deref().map(|group| {
                    Box::new(if flags & rfork::COPY_ENV != 0 {
                        Egrp::fork(group)
                    } else {
                        group.dup_shared()
                    })
                })
            };

            // Handle working directory (always share in Plan 9)
            if let Some(ref dot) = p.dot {
                self.dot = Some(dot.dup());
            }
            self.cwd_path = p.cwd_path.clone();
        } else {
            // Create new groups for init process
            self.fgrp = Some(Box::new(Fgrp::new()));
            self.pgrp = Some(Box::new(Pgrp::new(self.pid)));
            self.egrp = Some(Box::new(Egrp::new()));
        }
    }

    /// Set process name
    pub fn set_text(&mut self, name: &[u8]) {
        let len = name.len().min(31);
        self.text[..len].copy_from_slice(&name[..len]);
        self.text[len] = 0;
    }

    /// Set user name
    pub fn set_user(&mut self, name: &[u8]) {
        let len = name.len().min(31);
        self.user[..len].copy_from_slice(&name[..len]);
        self.user[len] = 0;
    }

    /// Set arguments
    pub fn set_args(&mut self, args: &[&[u8]]) {
        let mut offset = 0;
        for (i, arg) in args.iter().enumerate() {
            if i > 255 {
                break;
            }
            let len = arg.len().min(255 - offset);
            self.args[offset..offset + len].copy_from_slice(&arg[..len]);
            offset += len + 1;
            self.nargs = (i + 1) as u8;
        }
    }

    /// Set the program counter
    pub fn set_pc(&mut self, pc: u64) {
        self.sched.pc = pc;
    }

    /// Set the stack pointer
    pub fn set_sp(&mut self, sp: u64) {
        self.sched.sp = sp;
    }

    /// Allocate kernel stack
    pub fn alloc_kstack(&mut self, size: usize) -> bool {
        // In a real implementation, this would allocate from kernel heap
        // For now, just record the size
        self.kstack_size = size;
        true
    }

    /// Find segment containing an address
    pub fn find_segment(&self, addr: u64) -> Option<&ProcSegment> {
        for opt_seg in &self.seg {
            if let Some(seg) = opt_seg {
                if addr >= seg.base && addr < seg.top {
                    return Some(seg);
                }
            }
        }
        None
    }

    /// Free all segments
    pub fn free_segments(&mut self) {
        for opt_seg in &mut self.seg {
            *opt_seg = None;
        }
    }

    /// Setup segments for exec
    ///
    /// Replaces the process's memory segments with new ones for the exec'd program.
    /// Register a segment's metadata without performing any mapping.
    ///
    /// Used by the boot path and `fork` to populate the `/proc` segment
    /// table for address spaces that were built directly through the
    /// page-table helpers (init) or inherited page by page (fork).
    pub fn set_segment_info(&mut self, idx: usize, segtype: SegType, base: u64, top: u64) {
        self.try_set_segment_info(idx, segtype, base, top).expect("allocate segment metadata");
    }

    pub(crate) fn try_set_segment_info(&mut self, idx: usize, segtype: SegType, base: u64, top: u64) -> Result<()> {
        if idx < NSEG && (top > base || (top == base && segtype == SegType::Bss)) {
            let size = (top - base) as usize;
            self.seg[idx] = Some(ProcSegment::try_new(segtype, base, size)?);
        }
        Ok(())
    }

    pub fn setup_segments(&mut self, entry: u64, text_size: usize, data_size: usize, stack_top: u64) {
        // Free old segments first
        self.free_segments();

        // Calculate segment addresses
        let text_base = crate::segment::USER_BASE;
        let data_base = text_base + (text_size as u64);
        let stack_base = stack_top - (8 * 1024 * 1024); // 8MB stack

        // Create text segment (read-only, executable)
        // Text segment is loaded from the executable file
        let mut text_seg = ProcSegment::new(SegType::Text, text_base, text_size);
        text_seg.fstart = 0;
        text_seg.flen = text_size as u64;
        self.seg[0] = Some(text_seg);

        // Create data segment (read-write, not executable)
        let data_seg = ProcSegment::new(SegType::Data, data_base, data_size);
        self.seg[1] = Some(data_seg);

        // Create BSS segment (uninitialized data, read-write)
        // BSS follows data segment
        let bss_base = data_base + (data_size as u64);
        let bss_size = 0; // BSS would be set from executable header
        if bss_size > 0 {
            let bss_seg = ProcSegment::new(SegType::Bss, bss_base, bss_size);
            self.seg[2] = Some(bss_seg);
        }

        // Create stack segment (read-write, grows down)
        let stack_seg = ProcSegment::new(SegType::Stack, stack_base, 8 * 1024 * 1024);
        self.seg[3] = Some(stack_seg);

        // Set entry point and stack pointer
        self.sched.pc = entry;
        self.sched.sp = stack_top;
    }

    /// Send a signal to this process
    pub fn signal(&mut self, note: Note) {
        if self.nnote < NNOTE as i32 {
            self.note[self.nnote as usize] = note;
            self.nnote += 1;
        }
    }

    /// Check if process has pending signals
    pub fn has_pending_signals(&self) -> bool {
        self.nnote > 0
    }

    /// Check if a note is pending (for sleep/interrupt handling)
    pub fn notepending(&self) -> bool {
        self.nnote > 0
    }

    /// Pop the next pending signal
    pub fn pop_signal(&mut self) -> Option<Note> {
        if self.nnote > 0 {
            self.nnote -= 1;
            let note = self.note[0];
            self.note.copy_within(1..=self.nnote as usize, 0);
            self.note[self.nnote as usize] = Note::default();
            Some(note)
        } else {
            None
        }
    }

    /// Post a note (signal) to this process
    ///
    /// In Plan 9, notes are the equivalent of signals in Unix.
    /// This function posts a note to a process or process group.
    ///
    /// # Arguments
    /// * `flag` - Determines who receives the note:
    ///   - 0: Send to process group (PNPROC)
    ///   - 1: Send to specific process (PNGROUP)
    /// * `msg` - The note message
    ///
    /// # Returns
    /// Returns Ok(()) on success, or an error code
    pub fn postnote(&mut self, flag: u32, msg: &[u8]) -> core::result::Result<(), ()> {
        match flag {
            // PNPROC - send to specific process
            0 => {
                self.add_note(msg)?;
                crate::syscall::interrupt_user_wait(self);
                // Wake up process if it's sleeping
                if self.state == State::Wakeme {
                    // Would wake up via scheduler
                }
                Ok(())
            }
            // PNGROUP - send to process group
            1 => {
                // In a full implementation, this would send to the process group
                // For now, just send to this process
                self.add_note(msg)?;
                Ok(())
            }
            _ => Err(()),
        }
    }

    /// Add a note to the process's note list
    fn add_note(&mut self, msg: &[u8]) -> core::result::Result<(), ()> {
        if self.nnote >= NNOTE as i32 {
            return Err(());
        }

        // Store the note message (truncated to fit)
        let note = Note::new(self.pid, msg, 0);

        self.note[self.nnote as usize] = note;
        self.nnote += 1;

        Ok(())
    }

    /// Set the signal handler
    ///
    /// This sets the function that will be called when a signal is delivered.
    pub fn set_notify(&mut self, handler: Option<u64>) {
        self.notify = handler;
    }

    /// Check if a notify handler is set
    pub fn has_notify(&self) -> bool {
        self.notify.is_some()
    }

    /// Save user register state for signal handling
    ///
    /// When a signal is delivered, the current user registers are saved
    /// so they can be restored after the signal handler returns.
    pub fn save_ureg(&mut self, regs: &UserRegs) {
        self.ureg = Some(Box::new(*regs));
    }

    /// Restore user register state after signal handling
    pub fn restore_ureg(&mut self) -> Option<UserRegs> {
        self.ureg.take().map(|b| *b)
    }

    /// Check if saved user registers exist (for noted)
    pub fn has_ureg(&self) -> bool {
        self.ureg.is_some()
    }

    /// Set up the exec context for returning to user mode after exec
    pub fn set_exec_context(&mut self, entry: u64, sp: u64, argc: usize) {
        self.exec_entry = entry;
        self.exec_stack = sp;
        self.exec_argc = argc;
    }

    /// Check if there's a pending exec context to return to
    pub fn has_exec_context(&self) -> bool {
        self.exec_entry != 0
    }

    /// Get exec entry point
    pub fn get_exec_entry(&self) -> u64 {
        self.exec_entry
    }

    /// Get exec stack pointer
    pub fn get_exec_stack(&self) -> u64 {
        self.exec_stack
    }

    /// Clear exec context
    pub fn clear_exec_context(&mut self) {
        self.exec_entry = 0;
        self.exec_stack = 0;
        self.exec_argc = 0;
    }


    /// Increment delay sched counter
    pub fn delay_sched(&mut self) {
        if self.nlocks > 0 && self.delaysched == 0 {
            self.delaysched = 1;
        }
    }

    /// Wake up from rendezvous sleep
    ///
    /// Called when a partner process arrives at the rendezvous point.
    pub fn wakeup_rendezvous(&mut self) {
        // Set state back to ready
        if self.state == State::Rendez {
            self.state = State::Ready;
        }
    }
}

impl Proc {
    pub(crate) fn id(&self) -> ProcId {
        self.id
    }

    pub(crate) fn parent_pid(&self) -> Pid {
        self.parent.map_or(0, ProcId::pid)
    }

    fn reserves_pid(&self, pid: Pid) -> bool {
        if self.thread_group == pid || self.note_group.pid() == pid {
            return true;
        }
        let mut entry = self.waitq.as_deref();
        while let Some(status) = entry {
            if status.pid == pid {
                return true;
            }
            entry = status.next.as_deref();
        }
        false
    }
}

/// Process registry. On SMP, the user trap and dispatch paths serialize
/// registry operations with the platform's kernel entry lock. Lookups must
/// be repeated using the identity after blocking or releasing that lock.
pub struct ProcTable {
    /// Array of all processes
    processes: [Option<Box<Proc>>; NPROC],
    /// Next PID to allocate
    next_pid: Pid,
    pid_generation: u32,
}

impl Proc {
    pub(crate) fn set_id(&mut self, id: ProcId) {
        self.id = id;
        self.pid = id.pid();
        self.note_group = id;
    }
}

impl ProcTable {
    /// Create a new process table
    pub fn new() -> Self {
        Self {
            processes: [const { None }; NPROC],
            next_pid: 1,
            pid_generation: 0,
        }
    }

    pub(crate) fn assign_id(&mut self, proc: &mut Proc) -> Option<Pid> {
        let id = self.alloc_id()?;
        proc.set_id(id);
        Some(proc.pid)
    }

    /// Allocate a PID and advance the generation each time the numeric
    /// range wraps. Exhaustion fails closed so an old Qid cannot recur.
    fn alloc_id(&mut self) -> Option<ProcId> {
        for _ in 0..NPROC {
            if self.pid_generation == 1 << 24 {
                return None;
            }
            let pid = self.next_pid;
            let id = ProcId((u64::from(self.pid_generation) << 32) | u64::from(pid));
            self.next_pid = if self.next_pid >= i32::MAX as Pid {
                self.pid_generation += 1;
                1
            } else {
                self.next_pid + 1
            };

            // Check if PID is in use
            let index = (pid % NPROC as Pid) as usize;
            // The PID 1 slot has to remain available while init is restarting.
            if (index != 1 || id.0 == 1) && self.processes[index].is_none()
                && !self.iter().any(|proc| proc.reserves_pid(pid))
                && !crate::syscall::thread_tid_reserved(pid)
            {
                return Some(id);
            }

        }
        None
    }

    /// Add a process to the table
    pub fn add(&mut self, proc: Box<Proc>) -> Option<Pid> {
        let pid = proc.pid;
        let index = (pid % NPROC as Pid) as usize;
        if self.processes[index].is_none() {
            self.processes[index] = Some(proc);
            Some(pid)
        } else {
            None
        }
    }

    /// Get a process by PID
    pub fn get(&self, pid: Pid) -> Option<&Box<Proc>> {
        let index = (pid % NPROC as Pid) as usize;
        self.processes[index].as_ref().filter(|proc| proc.pid == pid)
    }

    /// Get a mutable process by PID
    pub fn get_mut(&mut self, pid: Pid) -> Option<&mut Box<Proc>> {
        let index = (pid % NPROC as Pid) as usize;
        self.processes[index].as_mut().filter(|proc| proc.pid == pid)
    }
    
    /// Get a mutable process by PID, returning a reference to the inner Proc
    pub fn get_mut_proc(&mut self, pid: Pid) -> Option<&mut Proc> {
        self.get_mut(pid).map(Box::as_mut)
    }

    pub(crate) fn get_by_id(&self, id: ProcId) -> Option<&Proc> {
        self.get(id.pid()).map(Box::as_ref).filter(|proc| proc.id == id)
    }

    pub(crate) fn get_mut_by_id(&mut self, id: ProcId) -> Option<&mut Proc> {
        self.get_mut_proc(id.pid()).filter(|proc| proc.id == id)
    }

    #[cfg(test)]
    pub(crate) fn restart_pid_range_for_test(&mut self) {
        self.next_pid = i32::MAX as Pid;
        let _ = self.alloc_id();
    }

    /// Remove a process from the table
    pub fn remove(&mut self, pid: Pid) -> Option<Box<Proc>> {
        self.get(pid)?;
        let index = (pid % NPROC as Pid) as usize;
        self.processes[index].take()
    }

    /// Iterate over all processes
    pub fn iter(&self) -> ProcTableIter<'_> {
        ProcTableIter {
            table: self,
            index: 0,
        }
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Proc> {
        self.processes.iter_mut().filter_map(Option::as_deref_mut)
    }
}

/// Iterator over process table
pub struct ProcTableIter<'a> {
    table: &'a ProcTable,
    index: usize,
}

impl<'a> Iterator for ProcTableIter<'a> {
    type Item = &'a Proc;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < NPROC {
            let idx = self.index;
            self.index += 1;
            if let Some(ref proc) = self.table.processes[idx] {
                return Some(proc.as_ref());
            }
        }
        None
    }
}

// ============================================================================
// Current Process Pointer
// ============================================================================

#[cfg(not(any(target_arch = "mips64", target_arch = "x86_64")))]
static CURPROC: core::sync::atomic::AtomicPtr<Proc> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[cfg(target_arch = "mips64")]
static CURPROCS: [core::sync::atomic::AtomicPtr<Proc>; plan9_arch::mips64::MAX_CPUS] =
    [const { core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()) }; plan9_arch::mips64::MAX_CPUS];

#[cfg(target_arch = "x86_64")]
static CURPROCS: [core::sync::atomic::AtomicPtr<Proc>; plan9_common::sync::MAX_CPUS] =
    [const { core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()) }; plan9_common::sync::MAX_CPUS];

fn curproc_slot() -> &'static core::sync::atomic::AtomicPtr<Proc> {
    #[cfg(any(target_arch = "mips64", target_arch = "x86_64"))]
    return &CURPROCS[crate::smp::current_cpu()];
    #[cfg(not(any(target_arch = "mips64", target_arch = "x86_64")))]
    &CURPROC
}

/// Get pointer to current process
pub fn curproc() -> Option<&'static Proc> {
    let ptr = curproc_slot().load(core::sync::atomic::Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &*ptr })
    }
}

/// Get mutable pointer to current process
#[allow(clippy::mut_from_ref)]
pub fn curproc_mut() -> Option<&'static mut Proc> {
    let ptr = curproc_slot().load(core::sync::atomic::Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &mut *ptr })
    }
}

/// Set current process pointer
pub fn set_curproc(proc: &'static mut Proc) {
    curproc_slot().store(proc as *mut Proc, core::sync::atomic::Ordering::Release);
}

/// Clear current process pointer
pub fn clear_curproc() {
    curproc_slot().store(core::ptr::null_mut(), core::sync::atomic::Ordering::Release);
}

pub(crate) fn with_syscall_proc<T>(proc: &mut Proc, run: impl FnOnce(&mut Proc) -> T) -> T {
    use core::sync::atomic::Ordering;

    struct Restore(*mut Proc);
    impl Drop for Restore {
        fn drop(&mut self) {
            curproc_slot().store(self.0, Ordering::Release);
        }
    }

    let previous = Restore(curproc_slot().swap(proc as *mut Proc, Ordering::AcqRel));
    let result = run(proc);
    drop(previous);
    result
}

// ============================================================================
// Copy-On-Write (COW) Page Support
// ============================================================================

/// Page reference count structure for COW
#[derive(Debug)]
pub struct PageRef {
    /// Reference count
    pub refcount: u32,
    /// Lock for atomic operations
    lock: Spinlock<()>,
}

impl PageRef {
    /// Create a new page reference
    pub fn new() -> Self {
        Self {
            refcount: 1,
            lock: Spinlock::new(()),
        }
    }

    /// Increment reference count
    pub fn inc(&mut self) -> u32 {
        let _guard = self.lock.lock();
        self.refcount += 1;
        self.refcount
    }

    /// Decrement reference count
    pub fn dec(&mut self) -> i32 {
        let _guard = self.lock.lock();
        self.refcount = self.refcount.saturating_sub(1);
        self.refcount as i32
    }

    /// Get current reference count
    pub fn count(&self) -> u32 {
        self.refcount
    }

    /// Check if page is shared (refcount > 1)
    pub fn is_shared(&self) -> bool {
        self.refcount > 1
    }
}

impl Default for PageRef {
    fn default() -> Self {
        Self::new()
    }
}

/// Page structure for memory management
#[derive(Debug)]
pub struct Page {
    /// Physical address of the page
    pub phys_addr: PhysAddr,
    /// Virtual address of the page (if mapped)
    pub va: u64,
    /// Reference count
    pub refcount: PageRef,
    /// Reference to image (for cached pages)
    pub image: Option<ImageRef>,
    /// Swap address (if swapped out)
    pub swap_addr: u64,
    /// Page color for NUMA-aware allocation
    pub color: u8,
    /// Page flags
    pub flags: PageFlags,
    /// Modification/reference bits
    pub modref: u8,
}

bitflags::bitflags! {
    /// Page flags
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct PageFlags: u8 {
        const VALID = 1 << 0;
        const SWAPPED = 1 << 1;
        const SHARED = 1 << 2;
        const MODIFIED = 1 << 3;
        const REFERENCED = 1 << 4;
        const CACHED = 1 << 5;
        const DONTFLUSH = 1 << 6;
        const ONFAULT = 1 << 7;
    }
}

impl Page {
    /// Create a new page
    pub fn new(phys_addr: PhysAddr) -> Self {
        Self {
            phys_addr,
            va: 0,
            refcount: PageRef::new(),
            image: None,
            swap_addr: 0,
            color: 0,
            flags: PageFlags::empty(),
            modref: 0,
        }
    }

    /// Allocate a new page
    pub fn alloc() -> Option<Self> {
        crate::vm::alloc_frame().map(|phys| Self::new(phys))
    }

    /// Check if page can be copied (COW)
    pub fn can_cow(&self) -> bool {
        self.refcount.is_shared() || self.image.is_some()
    }

    /// Copy page content to another page (copypage)
    pub fn copypage(&mut self, target: &mut Page) {
        // Map both pages and copy content
        let src_virt = self.phys_to_virt();
        let dst_virt = target.phys_to_virt();

        let page_size = crate::segment::PAGE_SIZE as usize;
        unsafe {
            core::ptr::copy_nonoverlapping(
                src_virt as *const u8,
                dst_virt as *mut u8,
                page_size
            );
        }
    }

    /// Convert physical address to kernel virtual address
    fn phys_to_virt(&self) -> u64 {
        crate::vm::phys_to_virt(self.phys_addr).as_u64()
    }

    /// Increment reference count
    pub fn incref(&mut self) {
        self.refcount.inc();
    }

    /// Decrement reference count
    pub fn decref(&mut self) -> i32 {
        self.refcount.dec()
    }

    /// Check if page is cached
    pub fn is_cached(&self) -> bool {
        self.flags.contains(PageFlags::CACHED)
    }

    /// Check if page has been swapped out
    pub fn is_swapped(&self) -> bool {
        self.flags.contains(PageFlags::SWAPPED)
    }
}

/// Reference to an Image (shared text segments)
#[derive(Debug, Clone, Copy)]
pub struct ImageRef {
    /// Image ID
    pub id: u64,
}

/// Image structure for caching text segments
#[derive(Debug)]
pub struct Image {
    /// Unique image identifier
    pub id: u64,
    /// Reference count
    pub refcount: u32,
    /// Lock
    lock: Spinlock<()>,
    /// Whether this image has text segments
    pub has_text: bool,
    /// Original file path (if from file)
    pub path: [u8; 256],
    /// File offset for text segment
    pub foffset: u64,
    /// Length of text
    pub flen: u64,
    /// Cached pages
    pages: Vec<Page>,
}

impl Image {
    /// Create a new image
    pub fn new(id: u64) -> Self {
        Self {
            id,
            refcount: 1,
            lock: Spinlock::new(()),
            has_text: true,
            path: [0; 256],
            foffset: 0,
            flen: 0,
            pages: Vec::new(),
        }
    }

    /// Increment reference count
    pub fn incref(&mut self) {
        let _guard = self.lock.lock();
        self.refcount += 1;
    }

    /// Decrement reference count
    pub fn decref(&mut self) -> u32 {
        let _guard = self.lock.lock();
        self.refcount = self.refcount.saturating_sub(1);
        self.refcount
    }

    /// Add a page to the cache
    pub fn cache_page(&mut self, page: Page) {
        let _guard = self.lock.lock();
        self.pages.push(page);
    }

    /// Find a cached page by virtual address
    pub fn find_page(&self, va: u64) -> Option<&Page> {
        let _guard = self.lock.lock();
        self.pages.iter().find(|p| p.va == va)
    }
}

// ============================================================================
// Page Color (NUMA-aware allocation)
// ============================================================================

/// Number of page colors (typically number of CPU cache colors)
pub const NPCOLOR: usize = 8;

/// Page color allocator for NUMA-aware memory allocation
/// Pages with different colors map to different cache colors
pub struct PageColor {
    /// Current color for round-robin allocation
    current: u8,
}

impl PageColor {
    /// Create a new page color allocator
    pub fn new() -> Self {
        Self { current: 0 }
    }

    /// Get the page color for a given virtual address
    /// This is based on the low bits of the VA to spread pages
    /// across different CPU cache colors
    pub fn get_color(va: u64) -> u8 {
        // Use bits [12:15] of VA for color (4 bits = 16 colors)
        // This gives good cache distribution for most access patterns
        ((va >> 12) & 0xF) as u8
    }

    /// Allocate a color for a new page (round-robin)
    pub fn alloc(&mut self) -> u8 {
        let color = self.current;
        self.current = (self.current + 1) % NPCOLOR as u8;
        color
    }

    /// Choose the best color for a given address
    pub fn choose_color(&self, va: u64) -> u8 {
        // In NUMA systems, this would also consider the NUMA node
        // For now, just return the VA-based color
        Self::get_color(va)
    }
}

impl Default for PageColor {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Profile Support (segclock)
// ============================================================================

/// Profile data for a segment
#[derive(Debug)]
pub struct ProfileData {
    /// Per-PC histogram buckets
    buckets: Vec<u32>,
    /// Base address of profiled region
    base: u64,
    /// Top address of profiled region
    top: u64,
}

impl ProfileData {
    const RESOLUTION_SHIFT: u8 = 3;

    /// Create new profile data
    fn new(base: u64, top: u64) -> core::result::Result<Self, alloc::collections::TryReserveError> {
        let count = ((top - base) >> Self::RESOLUTION_SHIFT) as usize;
        let mut buckets = Vec::new();
        buckets.try_reserve_exact(count)?;
        buckets.resize(count, 0);
        Ok(Self { buckets, base, top })
    }

    /// Record a tick at the given PC
    pub fn tick(&mut self, pc: u64) {
        let elapsed = tk2ms(1) as u32;
        if let Some(total) = self.buckets.first_mut() {
            *total = total.wrapping_add(elapsed);
        }
        if pc >= self.base && pc < self.top {
            let index = ((pc - self.base) >> Self::RESOLUTION_SHIFT) as usize;
            if let Some(bucket) = self.buckets.get_mut(index) {
                *bucket = bucket.wrapping_add(elapsed);
            }
        }
    }

    pub fn byte_len(&self) -> usize {
        self.buckets.len() * size_of::<u32>()
    }

    pub fn read(&self, output: &mut [u8], offset: u64) -> usize {
        let offset = offset as usize;
        let count = self.byte_len().saturating_sub(offset).min(output.len());
        for (index, byte) in (offset..offset + count).zip(output) {
            *byte = self.buckets[index / 4].to_ne_bytes()[index % 4];
        }
        count
    }
}

/// Convert ticks to milliseconds
pub const fn tk2ms(ticks: u64) -> u64 {
    ticks * 1000 / 100 // Assuming 100 Hz clock
}

/// Segment clock - called periodically to update profiling
pub fn segclock(segment: &mut ProcSegment, pc: u64) {
    if let Some(ref mut profile) = segment.profile {
        profile.tick(pc);
    }
}

// ============================================================================
// Memory Compression (Pageout/Pagepte)
// ============================================================================

/// Pageout statistics
#[derive(Debug, Default)]
pub struct PageoutStats {
    /// Number of pages paged out
    pub pages_out: u64,
    /// Number of pages paged in
    pub pages_in: u64,
    /// Number of pageouts attempted
    pub attempts: u64,
    /// Age sum for page replacement
    pub age_sum: u64,
    /// Number of ages computed
    pub age_count: u64,
    /// Current generation for aging
    pub generation: u32,
}

impl PageoutStats {
    /// Create new statistics
    pub fn new() -> Self {
        Self::default()
    }

    /// Age a page and return its age value
    pub fn age_page(&mut self, page_gen: u32) -> u32 {
        let diff = self.generation.wrapping_sub(page_gen);
        if self.generation < page_gen {
            !diff
        } else {
            diff
        }
    }

    /// Advance the generation clock
    pub fn advance_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
}

/// Swap manager for pageout operations
pub struct SwapManager {
    /// Lock for swap operations
    lock: Spinlock<()>,
    /// Swap space base address
    base: u64,
    /// Swap space size
    size: u64,
    /// Allocation bitmap
    bitmap: Vec<u64>,
    /// Statistics
    stats: PageoutStats,
}

impl SwapManager {
    /// Create a new swap manager
    pub fn new(base: u64, size: u64) -> Self {
        let num_bits = (size / crate::segment::PAGE_SIZE) as usize;
        let bitmap_words = (num_bits + 63) / 64;

        Self {
            lock: Spinlock::new(()),
            base,
            size,
            bitmap: vec![0; bitmap_words],
            stats: PageoutStats::new(),
        }
    }

    /// Allocate swap space for a page
    /// Returns the swap address, or 0 if no space available
    pub fn alloc_swap(&mut self) -> u64 {
        let _guard = self.lock.lock();

        for (word_idx, word) in self.bitmap.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = word.trailing_zeros() as usize;
                *word |= 1 << bit;
                let offset = (word_idx * 64 + bit) * crate::segment::PAGE_SIZE as usize;
                return self.base + offset as u64;
            }
        }
        0 // No space
    }

    /// Free swap space
    pub fn free_swap(&mut self, addr: u64) {
        let _guard = self.lock.lock();

        let offset = (addr - self.base) as usize;
        if offset >= self.size as usize {
            return;
        }

        let bit_idx = offset / crate::segment::PAGE_SIZE as usize;
        let word_idx = bit_idx / 64;
        let bit = bit_idx % 64;

        if word_idx < self.bitmap.len() {
            self.bitmap[word_idx] &= !(1 << bit);
        }
    }

    /// Check if swap space is available
    pub fn has_space(&self) -> bool {
        self.bitmap.iter().any(|w| *w != u64::MAX)
    }

    /// Get statistics reference
    pub fn stats(&self) -> &PageoutStats {
        &self.stats
    }

    /// Get statistics mut reference
    pub fn stats_mut(&mut self) -> &mut PageoutStats {
        &mut self.stats
    }
}

/// PTE flags for page table entries
#[derive(Debug, Clone, Copy)]
pub struct PteFlags {
    /// Present bit
    pub present: bool,
    /// Writable bit
    pub writable: bool,
    /// User accessible
    pub user: bool,
    /// Write-through
    pub write_through: bool,
    /// Cache disabled
    pub cache_disabled: bool,
    /// Accessed
    pub accessed: bool,
    /// Dirty (modified)
    pub dirty: bool,
    /// Page attribute table
    pub pat: bool,
    /// Global page
    pub global: bool,
    /// Copy-on-write
    pub cow: bool,
}

impl PteFlags {
    /// Create from PTE value
    pub fn from_pte(pte: u64) -> Self {
        Self {
            present: pte & 1 != 0,
            writable: pte & 2 != 0,
            user: pte & 4 != 0,
            write_through: pte & 8 != 0,
            cache_disabled: pte & 16 != 0,
            accessed: pte & 32 != 0,
            dirty: pte & 64 != 0,
            pat: pte & 128 != 0,
            global: pte & 256 != 0,
            cow: pte & 512 != 0,
        }
    }

    /// Convert to PTE value
    pub fn to_pte(&self) -> u64 {
        let mut pte = 0u64;
        if self.present { pte |= 1; }
        if self.writable { pte |= 2; }
        if self.user { pte |= 4; }
        if self.write_through { pte |= 8; }
        if self.cache_disabled { pte |= 16; }
        if self.accessed { pte |= 32; }
        if self.dirty { pte |= 64; }
        if self.pat { pte |= 128; }
        if self.global { pte |= 256; }
        if self.cow { pte |= 512; }
        pte
    }

    /// Set the referenced bit
    pub fn with_referenced(mut self) -> Self {
        self.accessed = true;
        self
    }

    /// Set the modified bit
    pub fn with_modified(mut self) -> Self {
        self.dirty = true;
        self
    }
}

/// Maximum number of segments per image
const MAX_IMAGE_SEGS: usize = 16;

/// Image cache for caching text segments
pub struct ImageCache {
    /// Lock
    lock: Spinlock<()>,
    /// Images indexed by ID
    images: Vec<Image>,
    /// Next image ID
    next_id: u64,
}

impl ImageCache {
    /// Create a new image cache
    pub fn new() -> Self {
        Self {
            lock: Spinlock::new(()),
            images: Vec::new(),
            next_id: 1,
        }
    }

    /// Create or get an image
    pub fn get_image(&mut self, path: &[u8], foffset: u64, flen: u64) -> ImageRef {
        let _guard = self.lock.lock();

        // Check if image already exists
        for img in &self.images {
            if img.path.starts_with(path) && img.foffset == foffset && img.flen == flen {
                return ImageRef { id: img.id };
            }
        }

        // Create new image
        let id = self.next_id;
        self.next_id += 1;

        let mut img = Image::new(id);
        let len = path.len().min(255);
        img.path[..len].copy_from_slice(&path[..len]);
        img.foffset = foffset;
        img.flen = flen;

        self.images.push(img);
        ImageRef { id }
    }

    /// Get image by reference
    pub fn get(&self, ref_: ImageRef) -> Option<&Image> {
        self.images.iter().find(|img| img.id == ref_.id)
    }

    /// Get mutable image by reference
    pub fn get_mut(&mut self, ref_: ImageRef) -> Option<&mut Image> {
        self.images.iter_mut().find(|img| img.id == ref_.id)
    }

    /// Put (release) an image reference
    pub fn put(&mut self, ref_: ImageRef) {
        if let Some(img) = self.images.iter_mut().find(|img| img.id == ref_.id) {
            if img.decref() == 0 {
                // Remove empty images
                self.images.retain(|img| img.id != ref_.id);
            }
        }
    }
}

// ============================================================================
// COW Page Duplication (duppage)
// ============================================================================

/// Duplicate a COW page for fork
/// Returns true if page was duplicated (private copy created)
pub fn duppage(page: &mut Page) -> bool {
    // Don't duplicate pages with no image or single reference
    if page.refcount.count() <= 1 && page.image.is_none() {
        return false;
    }

    // Don't duplicate pages from images marked as "no text"
    if page.image.is_none() && page.refcount.count() == 0 {
        return false;
    }

    // Check if we have enough memory
    // In a full implementation, this would check swapalloc.highwater
    if page.refcount.count() <= 1 {
        return false;
    }

    // Decrement reference before potential sleep
    page.decref();

    // Allocate new page
    let new_page = match Page::alloc() {
        Some(p) => p,
        None => {
            // Restore reference and return failure
            page.incref();
            return false;
        }
    };

    // Copy content
    // In real implementation, this handles locks carefully to avoid deadlock
    let mut target = new_page;
    page.copypage(&mut target);

    // Update page to point to new physical frame
    // In real implementation, this updates the PTE

    true
}

/// Handle a page fault for COW pages
/// Returns true if fault was handled (page is now valid)
///
/// When a process tries to write to a COW (Copy-on-Write) page:
/// 1. If the page is only referenced by this process, make it writable
/// 2. If the page is shared, allocate a new page, copy content, and use it
pub fn cow_page_fault(va: u64, seg: &mut ProcSegment, writable: bool) -> bool {
    let page_idx = ((va - seg.base) / crate::segment::PAGE_SIZE) as usize;

    if page_idx >= 512 {
        return false;
    }

    let pte = seg.get_pte(page_idx);
    if pte == 0 {
        return false; // Not our page
    }

    let arch_flags = crate::plan9_arch::hal::paging::PteFlags::new(pte);

    // Check if it's a COW page and we need to write
    if arch_flags.is_cow() && writable && arch_flags.is_present() {
        // Get the physical address of the current page
        let _phys_addr = PhysAddr::new(pte & 0x000_FFFF_FFFF_F000);

        // Try to allocate a new physical frame
        if let Some(new_phys) = crate::vm::alloc_frame() {
            // Copy the content from old page to new page
            // In a real implementation, we would use copy_page()
            // For now, we'll set up the new PTE

            // Create new PTE with writable flag (remove COW flag)
            let new_pte = new_phys.as_u64()
                | crate::plan9_arch::hal::paging::PteFlags::USER_RW.bits();

            // Update the segment's page table
            seg.set_pte(page_idx, new_pte);

            // Invalidate TLB for this page
            crate::plan9_arch::hal::mmu::invlpg(VirtAddr::new(va));

            return true;
        }
    }

    false
}

// ============================================================================
// Pager Thread Support
// ============================================================================

/// Pager request types
#[derive(Debug, Clone, Copy)]
pub enum PagerReq {
    /// Page out request
    PageOut,
    /// Page in request
    PageIn,
    /// Exit pager
    Exit,
}

/// Pager request structure
#[derive(Debug)]
pub struct PagerMessage {
    /// Request type
    pub req: PagerReq,
    /// Page to operate on
    pub page: *mut Page,
    /// Swap address
    pub swap_addr: u64,
    /// Virtual address
    pub va: u64,
}

impl PagerMessage {
    /// Create a new pager message
    pub fn new(req: PagerReq, page: *mut Page, swap_addr: u64, va: u64) -> Self {
        Self {
            req,
            page,
            swap_addr,
            va,
        }
    }
}

// ============================================================================
// CPU Affinity and Wired Processes
// ============================================================================

/// Maximum number of CPUs supported
pub const NCPU: usize = 16;

/// CPU mask type for affinity
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuMask(u64);

impl CpuMask {
    /// Create an empty CPU mask
    pub fn empty() -> Self {
        Self(0)
    }

    /// Create a mask with all CPUs set
    pub fn all() -> Self {
        Self(u64::MAX >> (64 - NCPU.min(64)))
    }

    /// Create a mask with a single CPU
    pub fn single(cpu: usize) -> Self {
        if cpu < NCPU {
            Self(1 << cpu)
        } else {
            Self(0)
        }
    }

    /// Check if a CPU is set in the mask
    pub fn contains(&self, cpu: usize) -> bool {
        if cpu < NCPU {
            (self.0 & (1 << cpu)) != 0
        } else {
            false
        }
    }

    /// Set a CPU in the mask
    pub fn set(&mut self, cpu: usize) {
        if cpu < NCPU {
            self.0 |= 1 << cpu;
        }
    }

    /// Clear a CPU from the mask
    pub fn clear(&mut self, cpu: usize) {
        if cpu < NCPU {
            self.0 &= !(1 << cpu);
        }
    }

    /// Get the raw mask value
    pub fn bits(&self) -> u64 {
        self.0
    }

    /// Count of set CPUs
    pub fn count(&self) -> usize {
        self.0.count_ones() as usize
    }

    /// Get the first set CPU (least significant bit)
    pub fn first(&self) -> Option<usize> {
        if self.0 == 0 {
            None
        } else {
            Some(self.0.trailing_zeros() as usize)
        }
    }
}

/// Wired process information
/// A wired process is permanently bound to specific CPUs
#[derive(Debug, Clone)]
pub struct WiredInfo {
    /// Whether this process is wired
    pub wired: bool,
    /// CPUs this process is wired to
    pub cpu_mask: CpuMask,
}

impl WiredInfo {
    /// Create new wired info (not wired by default)
    pub fn new() -> Self {
        Self {
            wired: false,
            cpu_mask: CpuMask::all(),
        }
    }

    /// Wire process to specific CPU
    pub fn wire_to(&mut self, cpu: usize) {
        self.wired = true;
        self.cpu_mask = CpuMask::single(cpu);
    }

    /// Wire process to multiple CPUs
    pub fn wire_to_mask(&mut self, mask: CpuMask) {
        if mask.bits() != 0 {
            self.wired = true;
            self.cpu_mask = mask;
        }
    }

    /// Unwire process (allow any CPU)
    pub fn unwire(&mut self) {
        self.wired = false;
        self.cpu_mask = CpuMask::all();
    }

    /// Check if process can run on given CPU
    pub fn can_run_on(&self, cpu: usize) -> bool {
        self.cpu_mask.contains(cpu)
    }
}

impl Default for WiredInfo {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// EDF (Earliest Deadline First) Real-Time Scheduling
// ============================================================================

/// EDF scheduling parameters
#[derive(Debug, Clone, Copy)]
pub struct EdfParams {
    /// Period in milliseconds
    pub period: u64,
    /// Computation time in milliseconds
    pub computation: u64,
    /// Relative deadline in milliseconds
    pub deadline: u64,
    /// Extra flags
    pub flags: u32,
}

impl EdfParams {
    /// Create new EDF parameters
    pub fn new(period: u64, computation: u64, deadline: u64) -> Self {
        Self {
            period,
            computation,
            deadline,
            flags: 0,
        }
    }

    /// Check if this is a valid real-time task
    /// Utilization must be <= 1 for feasibility
    pub fn is_schedulable(&self) -> bool {
        if self.period == 0 || self.deadline == 0 {
            return false;
        }
        let utilization = (self.computation as f64) / (self.period as f64);
        utilization <= 1.0
    }

    /// Get utilization factor
    pub fn utilization(&self) -> f64 {
        if self.period == 0 {
            0.0
        } else {
            (self.computation as f64) / (self.period as f64)
        }
    }
}

/// EDF scheduling information for a real-time process
#[derive(Debug)]
pub struct EdfInfo {
    /// EDF parameters
    pub params: EdfParams,
    /// Absolute deadline (in ms from some epoch)
    pub abs_deadline: u64,
    /// Start time of current period (in ms)
    pub period_start: u64,
    /// Remaining computation time in current period
    pub remaining: u64,
    /// Whether EDF scheduling is active
    pub active: bool,
    /// Next release time
    pub next_release: u64,
}

impl EdfInfo {
    /// Create new EDF info from parameters
    pub fn new(params: EdfParams, start_time: u64) -> Option<Self> {
        if !params.is_schedulable() {
            return None;
        }
        Some(Self {
            abs_deadline: start_time + params.deadline,
            period_start: start_time,
            remaining: params.computation,
            active: true,
            next_release: start_time,
            params,
        })
    }

    /// Update EDF info at scheduling time
    pub fn update(&mut self, current_time: u64) {
        // Check if we need to start a new period
        if current_time >= self.next_release {
            self.period_start = current_time;
            self.abs_deadline = current_time + self.params.deadline;
            self.remaining = self.params.computation;
            self.next_release = current_time + self.params.period;
        }
    }

    /// Consume computation time
    pub fn consume(&mut self, time: u64) {
        self.remaining = self.remaining.saturating_sub(time);
    }

    /// Check if task has missed its deadline
    pub fn missed_deadline(&self, current_time: u64) -> bool {
        current_time > self.abs_deadline && self.remaining > 0
    }

    /// Check if deadline is met (opposite of missed_deadline)
    pub fn deadline_met(&self, current_time: u64) -> bool {
        !self.missed_deadline(current_time)
    }

    /// Get time until deadline
    pub fn time_to_deadline(&self, current_time: u64) -> i64 {
        self.abs_deadline as i64 - current_time as i64
    }
}

/// EDF Scheduler for real-time processes
pub struct EdfScheduler {
    /// Lock for EDF operations
    lock: Spinlock<()>,
    /// List of EDF tasks
    tasks: alloc::vec::Vec<EdfTaskEntry>,
    /// Total utilization
    utilization: f64,
}

struct EdfTaskEntry {
    pid: Pid,
    info: EdfInfo,
}

impl EdfScheduler {
    /// Create new EDF scheduler
    pub fn new() -> Self {
        Self {
            lock: Spinlock::new(()),
            tasks: alloc::vec::Vec::new(),
            utilization: 0.0,
        }
    }

    /// Add a real-time task
    pub fn add_task(&mut self, pid: Pid, params: EdfParams, start_time: u64) -> bool {
        let _guard = self.lock.lock();

        if let Some(info) = EdfInfo::new(params, start_time) {
            self.utilization += info.params.utilization();
            self.tasks.push(EdfTaskEntry { pid, info });
            true
        } else {
            false
        }
    }

    /// Remove a real-time task
    pub fn remove_task(&mut self, pid: Pid) {
        let _guard = self.lock.lock();
        self.tasks.retain(|t| t.pid != pid);
        // Recalculate utilization
        self.utilization = self.tasks.iter().map(|t| t.info.params.utilization()).sum();
    }

    /// Get the task with earliest deadline
    pub fn earliest_deadline(&self, _current_time: u64) -> Option<Pid> {
        let _guard = self.lock.lock();
        self.tasks
            .iter()
            .filter(|t| t.info.active && t.info.remaining > 0)
            .min_by_key(|t| t.info.abs_deadline)
            .map(|t| t.pid)
    }

    /// Check if system is overloaded
    pub fn is_overloaded(&self) -> bool {
        self.utilization > 1.0
    }

    /// Get current total utilization
    pub fn total_utilization(&self) -> f64 {
        self.utilization
    }

    /// Update all tasks (call periodically)
    pub fn update_all(&mut self, current_time: u64) {
        let _guard = self.lock.lock();
        for task in &mut self.tasks {
            task.info.update(current_time);
        }
    }
}

impl Default for EdfScheduler {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Alarm System Call
// ============================================================================

/// Alarm request structure
#[derive(Debug, Clone, Copy)]
pub struct AlarmReq {
    /// Time of alarm (ms from now, or absolute time)
    pub time: u64,
    /// Whether this is an absolute time
    pub absolute: bool,
    /// Handler function
    pub handler: Option<unsafe fn(Pid)>,
}

impl AlarmReq {
    /// Create a new alarm request
    pub fn new(time: u64) -> Self {
        Self {
            time,
            absolute: false,
            handler: None,
        }
    }

    /// Create an absolute alarm
    pub fn absolute(time: u64) -> Self {
        Self {
            time,
            absolute: true,
            handler: None,
        }
    }
}

/// Process alarm state
#[derive(Debug)]
pub struct AlarmState {
    /// Current alarm time (absolute ms)
    alarm_time: u64,
    /// Currently pending alarm
    pending: Option<AlarmReq>,
    /// Alarm lock
    lock: Spinlock<()>,
}

impl AlarmState {
    /// Create new alarm state
    pub fn new() -> Self {
        Self {
            alarm_time: 0,
            pending: None,
            lock: Spinlock::new(()),
        }
    }

    /// Set an alarm
    pub fn set(&mut self, req: AlarmReq, current_time: u64) -> u64 {
        let _guard = self.lock.lock();
        let old = self.alarm_time;

        let alarm_time = if req.absolute {
            req.time
        } else {
            current_time.saturating_add(req.time)
        };

        self.alarm_time = alarm_time;
        self.pending = Some(req);

        old
    }

    /// Cancel current alarm
    pub fn cancel(&mut self) -> u64 {
        let _guard = self.lock.lock();
        let old = self.alarm_time;
        self.alarm_time = 0;
        self.pending = None;
        old
    }

    /// Check if alarm has expired
    pub fn expired(&self, current_time: u64) -> bool {
        self.alarm_time > 0 && current_time >= self.alarm_time
    }

    /// Get remaining time until alarm (0 if no alarm)
    pub fn remaining(&self, current_time: u64) -> u64 {
        if self.alarm_time == 0 {
            0
        } else {
            self.alarm_time.saturating_sub(current_time)
        }
    }

    /// Consume the pending alarm (call when alarm fires)
    pub fn consume(&mut self) -> Option<AlarmReq> {
        let _guard = self.lock.lock();
        self.alarm_time = 0;
        self.pending.take()
    }
}

impl Default for AlarmState {
    fn default() -> Self {
        Self::new()
    }
}

/// Alarm handler for processes
pub struct AlarmHandler {
    /// Registered alarms per process
    alarms: alloc::vec::Vec<(Pid, AlarmReq)>,
    /// Lock
    lock: Spinlock<()>,
}

impl AlarmHandler {
    /// Create new alarm handler
    pub fn new() -> Self {
        Self {
            alarms: alloc::vec::Vec::new(),
            lock: Spinlock::new(()),
        }
    }

    /// Register an alarm for a process
    pub fn register(&mut self, pid: Pid, req: AlarmReq, _current_time: u64) -> u64 {
        let _guard = self.lock.lock();

        // Find existing alarm for this process
        if let Some((_, existing)) = self.alarms.iter_mut().find(|(p, _)| *p == pid) {
            let old = existing.time;
            *existing = req;
            old
        } else {
            self.alarms.push((pid, req));
            0
        }
    }

    /// Cancel alarm for a process
    pub fn cancel(&mut self, pid: Pid) -> u64 {
        let _guard = self.lock.lock();

        if let Some(pos) = self.alarms.iter().position(|(p, _)| *p == pid) {
            let old = self.alarms[pos].1.time;
            self.alarms.remove(pos);
            old
        } else {
            0
        }
    }

    /// Get expired alarms
    pub fn check_expired(&mut self, current_time: u64) -> alloc::vec::Vec<Pid> {
        let _guard = self.lock.lock();

        let mut expired = alloc::vec::Vec::new();
        self.alarms.retain(|(pid, req)| {
            let is_expired = if req.absolute {
                current_time >= req.time
            } else {
                // For relative alarms, we'd need to track when they were set
                false
            };
            if is_expired {
                expired.push(*pid);
            }
            !is_expired
        });

        expired
    }
}

impl Default for AlarmHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// Global alarm handler - manages all process alarms
/// 
/// This is called by the timer interrupt handler to deliver
/// alarm signals to processes when their timers expire.
pub struct GlobalAlarmHandler {
    /// Registered alarms per process
    alarms: alloc::vec::Vec<(Pid, u64)>,  // (pid, expire_time)
    /// Lock
    lock: Spinlock<()>,
}

impl GlobalAlarmHandler {
    /// Create new global alarm handler
    pub fn new() -> Self {
        Self {
            alarms: alloc::vec::Vec::new(),
            lock: Spinlock::new(()),
        }
    }
    
    /// Set an alarm for a process
    /// 
    /// # Arguments
    /// * `pid` - Process ID
    /// * `ms` - Milliseconds until alarm fires (0 to cancel)
    /// * `current_ticks` - Current system time in ticks
    /// 
    /// # Returns
    /// * Previous alarm time in ms, or 0 if no previous alarm
    pub fn set_alarm(&mut self, pid: Pid, ms: u64, current_ticks: u64) -> u64 {
        let _guard = self.lock.lock();
        
        // Calculate expiration time in ticks
        let expire = if ms == 0 {
            0
        } else {
            // Convert ms to ticks (assuming 100 ticks per second)
            current_ticks + (ms * 100 / 1000)
        };
        
        // Find and replace existing alarm, or add new one
        if let Some((_, existing)) = self.alarms.iter_mut().find(|(p, _)| *p == pid) {
            let old = *existing;
            *existing = expire;
            // Return old alarm time in ms
            if old > current_ticks {
                (old - current_ticks) * 1000 / 100
            } else {
                0
            }
        } else {
            self.alarms.push((pid, expire));
            0
        }
    }
    
    /// Cancel alarm for a process
    /// 
    /// # Arguments
    /// * `pid` - Process ID
    /// 
    /// # Returns
    /// * Previous alarm time in ms, or 0 if no alarm
    pub fn cancel_alarm(&mut self, pid: Pid) -> u64 {
        let _guard = self.lock.lock();
        
        if let Some(pos) = self.alarms.iter().position(|(p, _)| *p == pid) {
            let old = self.alarms[pos].1;
            self.alarms.remove(pos);
            // Return old alarm time in ms
            old * 1000 / 100
        } else {
            0
        }
    }
    
    /// Check and process expired alarms
    /// 
    /// This should be called periodically by the scheduler or timer interrupt.
    /// 
    /// # Arguments
    /// * `current_ticks` - Current system time in ticks
    /// 
    /// # Returns
    /// * Vector of PIDs whose alarms have expired
    pub fn check_expired(&mut self, current_ticks: u64) -> alloc::vec::Vec<Pid> {
        let _guard = self.lock.lock();
        
        let mut expired = alloc::vec::Vec::new();
        self.alarms.retain(|(pid, expire)| {
            let is_expired = *expire > 0 && current_ticks >= *expire;
            if is_expired {
                expired.push(*pid);
            }
            !is_expired  // Keep if not expired
        });
        
        expired
    }
    
    /// Get the next alarm expiration time
    /// 
    /// # Returns
    /// * Next expiration time in ticks, or 0 if no alarms
    pub fn next_alarm(&self) -> u64 {
        let _guard = self.lock.lock();
        self.alarms.iter()
            .filter(|(_, expire)| *expire > 0)
            .map(|(_, expire)| *expire)
            .min()
            .unwrap_or(0)
    }
}

impl Default for GlobalAlarmHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// Deliver alarm signal to a process
/// 
/// This posts a SIGALRM note to the process when its alarm fires.
/// 
/// # Arguments
/// * `pid` - Process ID to deliver alarm to
fn deliver_alarm(pid: Pid) {
    // Find the process and post a note
    if let Some(p) = curproc() {
        // We can't post to another process directly from here
        // This would need to be called from the scheduler with proper locking
        let _ = pid;
        let _ = p;
    }
}

// ============================================================================
// Enhanced Wait/Await System
// ============================================================================

/// Wait status encoding (Plan 9 style)
#[derive(Debug, Clone, Copy)]
pub struct WaitStatus {
    /// Encoded status value
    value: u32,
}

impl WaitStatus {
    /// Create from raw value
    pub fn from_raw(value: u32) -> Self {
        Self { value }
    }

    /// Create normal exit status
    pub fn exited(code: i32) -> Self {
        Self { value: (code as u32 & 0xFF) << 8 }
    }

    /// Create signaled status
    pub fn signaled(sig: i32, core: bool) -> Self {
        Self { value: ((sig as u32 & 0xFF) << 8) | if core { 0x80 } else { 0 } }
    }

    /// Create stopped status
    pub fn stopped(sig: i32) -> Self {
        Self { value: ((sig as u32 & 0x7F) << 8) | 0x7F }
    }

    /// Check if process exited
    pub fn is_exit(&self) -> bool {
        (self.value >> 8) != 0 && (self.value & 0xFF) == 0
    }

    /// Check if process was signaled
    pub fn is_signaled(&self) -> bool {
        (self.value >> 8) != 0 && (self.value & 0xFF) != 0 && (self.value & 0x7F) != 0x7F
    }

    /// Check if process was stopped
    pub fn is_stopped(&self) -> bool {
        (self.value & 0xFF) == 0x7F
    }

    /// Get exit code
    pub fn exit_code(&self) -> i32 {
        (self.value >> 8) as i32
    }

    /// Get signal number
    pub fn signal(&self) -> i32 {
        ((self.value >> 8) & 0xFF) as i32
    }

    /// Get raw value
    pub fn raw(&self) -> u32 {
        self.value
    }
}

/// Wait result structure
#[derive(Debug)]
pub struct WaitResult {
    /// PID of exited child
    pub pid: Pid,
    /// Exit status
    pub status: WaitStatus,
    /// User time used (ms)
    pub utime: u64,
    /// System time used (ms)
    pub ktime: u64,
}

impl WaitResult {
    /// Create new wait result
    pub fn new(pid: Pid, status: WaitStatus, utime: u64, ktime: u64) -> Self {
        Self { pid, status, utime, ktime }
    }
}

/// Wait channel for parent processes
pub struct WaitChannel {
    /// Lock
    lock: Spinlock<()>,
    /// Waiting flag
    waiting: bool,
    /// Result when process exits
    result: Option<WaitResult>,
}

impl WaitChannel {
    /// Create new wait channel
    pub fn new() -> Self {
        Self {
            lock: Spinlock::new(()),
            waiting: false,
            result: None,
        }
    }

    /// Wait for child to exit
    pub fn wait(&mut self) -> Option<WaitResult> {
        let _guard = self.lock.lock();
        self.waiting = true;

        // In a real implementation, this would sleep until result is set
        // For now, just return what's available
        while self.result.is_none() && self.waiting {
            // Would call scheduler to sleep here
        }

        self.result.take()
    }

    /// Wakeup with result
    pub fn wakeup(&mut self, result: WaitResult) {
        let _guard = self.lock.lock();
        self.result = Some(result);
        self.waiting = false;
    }

    /// Try to get result without waiting
    pub fn try_wait(&mut self) -> Option<WaitResult> {
        let _guard = self.lock.lock();
        self.result.take()
    }
}

impl Default for WaitChannel {
    fn default() -> Self {
        Self::new()
    }
}

/// Wait message structure - format for await() return
#[repr(C)]
pub struct WaitMsg {
    /// PID of exited child
    pub pid: i32,
    /// Time in user mode (2*3 = 6 bytes for Plan 9 compat)
    pub time: [u32; 3],
    /// Exit message string (up to 256 bytes)
    pub msg: [u8; 256],
}

impl WaitMsg {
    /// Create a new wait message
    pub fn new(pid: i32, status: i32, msg: &[u8]) -> Self {
        let mut wmsg = Self {
            pid,
            time: [0; 3],
            msg: [0; 256],
        };
        
        // Encode status in time[0] for compatibility
        wmsg.time[0] = status as u32;
        
        // Copy message (truncate if too long)
        let len = msg.len().min(255);
        wmsg.msg[..len].copy_from_slice(&msg[..len]);
        wmsg.msg[len] = 0; // Null terminate
        
        wmsg
    }
    
    /// Get the message as a string
    pub fn message(&self) -> &[u8] {
        let len = self.msg.iter().position(|&c| c == 0).unwrap_or(256);
        &self.msg[..len]
    }
}

/// Await system call implementation
/// Returns when any child process exits
/// 
/// In Plan 9, await() blocks until any child process exits,
/// then returns a message describing how the child exited.
/// 
/// The wait message format is:
///     "pid status time[3] message\0"
/// 
/// # Returns
/// * `Some(WaitResult)` - Information about the exited child
/// * `None` - No children to wait for
pub fn do_await() -> Option<WaitResult> {
    let cur = curproc_mut()?;
    let cur_ptr: *mut Proc = cur;

    // Try non-blocking wait first - check if any children have already exited
    unsafe {
        let result = (*cur_ptr).waitq.take();
        if let Some(r) = result {
            return Some(WaitResult::new(
                r.pid,
                WaitStatus::exited(r.status),
                r.time,
                0,
            ));
        }
    }

    // Check if we have any children at all
    unsafe {
        if (*cur_ptr).nchild <= 0 {
            return None; // No children to wait for
        }

        // Increment wait count
        (*cur_ptr).nwait += 1;

        // Add to wait queue
        (*cur_ptr).state = State::Wait;

        // Enqueue on rendezvous
        (*cur_ptr).waitr.enqueue(&*cur_ptr);
    }

    // Schedule
    crate::sched::schedule();

    // When we wake up, try to get the result
    unsafe {
        let result = (*cur_ptr).waitq.take();
        (*cur_ptr).nwait -= 1;
        result.map(|r| {
            WaitResult::new(
                r.pid,
                WaitStatus::exited(r.status),
                r.time,
                0,
            )
        })
    }
}

/// Add a child exit result to parent's wait queue
/// Called when a child process exits
/// 
/// # Arguments
/// * `parent_pid` - PID of the parent process
/// * `child_pid` - PID of the exiting child
/// * `status` - Exit status code
/// * `time` - CPU time used by child
pub fn wakeup_parent(parent_pid: Pid, child_pid: Pid, status: i32, time: u64) {
    // Find the parent process
    if let Some(parent_ref) = find_proc(parent_pid) {
        let parent_ptr: *mut Proc = core::ptr::addr_of!(*parent_ref) as *mut Proc;
        let parent = unsafe { &mut *parent_ptr };

        // Decrement child's count
        if parent.nchild > 0 {
            parent.nchild -= 1;
        }

        // Create wait queue entry
        let entry = Box::new(Waitq::new(child_pid, status, time));

        // Add to parent's wait queue
        let _guard = parent.waitq_lock.lock();

        // If parent is waiting, wake them up
        if parent.nwait > 0 && parent.state == State::Wait {
            parent.waitq = Some(entry);
            parent.state = State::Ready;
            // Wake up the parent
            if let Some(r) = parent.waitr.dequeue() {
                let r_ptr: *mut Proc = core::ptr::addr_of!(*r) as *mut Proc;
                let proc = unsafe { &mut *r_ptr };
                proc.state = State::Ready;
                crate::sched::ready(proc);
            }
        } else {
            // Parent not waiting, add to queue for later
            parent.waitq = Some(entry);
        }
    }
}

/// Find a process by PID
///
/// Uses the global process table to find a process by its PID.
///
/// # Arguments
/// * `pid` - Process ID to find
///
/// # Returns
/// * `Option<&'static mut Proc>` - Reference to process if found
pub fn find_proc(pid: Pid) -> Option<&'static mut Proc> {
    // The scheduler owns the single Plan 9 process table; every fork and
    // the initial idle process are registered there.
    crate::sched::scheduler().procs.get_mut_proc(pid)
}

// ============================================================================
// Enhanced RFork/Fork Implementation
// ============================================================================

/// Rfork flags (matching Plan 9)
pub mod rfork {
    /// Create a new process (without this, runs in same process)
    pub const FLAGFPROC: u32 = 0x0001;
    /// Share file descriptor group
    pub const FLAGFDG: u32 = 0x0002;
    /// Share memory (implies share everything)
    pub const FLAGFMEM: u32 = 0x0004;
    /// Share signal state
    pub const FLAGFSIGNA: u32 = 0x0008;
    /// Share file system (namespace)
    pub const FLAGFNS: u32 = 0x0010;
    /// Copy the environment instead of sharing it with the parent.
    pub const COPY_ENV: u32 = 0x0020;
    /// Start with an empty environment.
    pub const EMPTY_ENV: u32 = 0x0800;
    /// Wait for child in rfork (Plan 9 specific)
    pub const FLAGFWAIT: u32 = 0x0040;
    /// Clone on fork (for threads)
    pub const FLAGFTHREAD: u32 = 0x0080;
    /// File descriptor number hint
    pub const FLAGFNEWPGRP: u32 = 0x0100;

    /// Default flags (new process, copy fd, copy memory)
    pub const FLAGDEFAULT: u32 = FLAGFPROC | FLAGFDG;
}

/// Fork result
#[derive(Debug)]
pub struct ForkResult {
    /// Child PID (0 if this is the child)
    pub child_pid: Pid,
    /// Whether this is the child process
    pub is_child: bool,
}

/// Extended fork options
#[derive(Debug, Clone, Copy)]
pub struct ForkOptions {
    /// Rfork flags
    pub flags: u32,
    /// Stack size (0 = default)
    pub stack_size: usize,
    /// Entry point for child (0 = copy parent context)
    pub entry: Option<fn() -> !>,
}

impl ForkOptions {
    /// Create default fork options
    pub fn new() -> Self {
        Self {
            flags: rfork::FLAGDEFAULT,
            stack_size: KSTACK_SIZE,
            entry: None,
        }
    }

    /// Create options with flags
    pub fn with_flags(flags: u32) -> Self {
        let mut opts = Self::new();
        opts.flags = flags;
        opts
    }

    /// Create thread-like fork (share everything)
    pub fn thread() -> Self {
        Self {
            flags: rfork::FLAGFPROC | rfork::FLAGFMEM | rfork::FLAGFDG | rfork::FLAGFSIGNA,
            stack_size: 0,
            entry: None,
        }
    }

    /// Check if should create new process
    pub fn is_new_process(&self) -> bool {
        self.flags & rfork::FLAGFPROC != 0
    }

    /// Check if should share memory
    pub fn is_shared_memory(&self) -> bool {
        self.flags & rfork::FLAGFMEM != 0
    }

    /// Check if should share file descriptors
    pub fn is_shared_fd(&self) -> bool {
        self.flags & rfork::FLAGFDG != 0
    }
}

impl Default for ForkOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Enhanced fork implementation
pub fn do_fork(_parent: &Proc, _options: ForkOptions) -> Option<ForkResult> {
    // This implements the Plan 9 rfork semantics:
    // - Without FLAGFPROC: runs in same address space
    // - With FLAGFPROC: creates new process
    // - Without FLAGFMEM: COW fork (copy-on-write)
    // - With FLAGFMEM: shares memory

    let child_pid = proctable_mut().alloc_id()?.pid();

    // Build ForkResult - in actual implementation this would be returned
    // from the forked child with child_pid = 0
    Some(ForkResult {
        child_pid,
        is_child: false,
    })
}

// ============================================================================
// Global Process Table
// ============================================================================


/// Get the scheduler's global process table.
pub fn proctable() -> &'static ProcTable {
    &crate::sched::scheduler().procs
}

/// Get the scheduler's mutable global process table.
pub fn proctable_mut() -> &'static mut ProcTable {
    &mut crate::sched::scheduler().procs
}
