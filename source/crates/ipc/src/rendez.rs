//! Kernel-scheduled rendezvous and one-waiter sleep/wakeup.

use alloc::sync::Arc;
use core::sync::atomic::AtomicI32;
use spin::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RendezvousError {
    Interrupted,
    Timeout,
    InvalidArg,
    Busy,
    Unsupported,
    System(i64),
}

/// Operations supplied by the user runtime. `None` is an indefinite wait.
/// The semaphore callbacks must use the same kernel semaphore namespace.
#[derive(Clone, Copy)]
pub struct KernelBackend {
    pub rendezvous: fn(usize, usize) -> Result<usize, RendezvousError>,
    pub semaphore_wait: fn(&AtomicI32, Option<u64>) -> Result<(), RendezvousError>,
    pub semaphore_release: fn(&AtomicI32) -> Result<(), RendezvousError>,
    pub sleep: fn(u64) -> Result<(), RendezvousError>,
}

static KERNEL_BACKEND: spin::Once<KernelBackend> = spin::Once::new();

/// Install the process-wide backend before starting IPC operations.
pub fn install_kernel_backend(backend: KernelBackend) {
    KERNEL_BACKEND.call_once(|| backend);
}

pub(crate) fn kernel_backend() -> Result<&'static KernelBackend, RendezvousError> {
    KERNEL_BACKEND.get().ok_or(RendezvousError::Unsupported)
}

/// A rendezvous point with at most one registered sleeper. Wakeups before
/// registration are not buffered; the caller must synchronize its predicate.
pub struct Rendez {
    waiter: Mutex<Option<Arc<AtomicI32>>>,
}

impl Rendez {
    pub const fn new() -> Self {
        Self { waiter: Mutex::new(None) }
    }

    /// Sleep until woken, interrupted by a note, or timed out. A timeout of
    /// zero means no deadline.
    pub fn sleep(&self, timeout_ms: u64) -> Result<(), RendezvousError> {
        let backend = kernel_backend()?;
        let semaphore = Arc::new(AtomicI32::new(0));
        {
            let mut waiter = self.waiter.lock();
            if waiter.is_some() {
                return Err(RendezvousError::Busy);
            }
            *waiter = Some(Arc::clone(&semaphore));
        }
        let result = (backend.semaphore_wait)(&semaphore, (timeout_ms != 0).then_some(timeout_ms));
        let mut waiter = self.waiter.lock();
        if waiter.as_ref().is_some_and(|current| Arc::ptr_eq(current, &semaphore)) {
            *waiter = None;
        }
        result
    }

    /// Wake the registered sleeper, if present. Repeated wakes are no-ops.
    pub fn wake(&self) -> Result<(), RendezvousError> {
        let backend = kernel_backend()?;
        let semaphore = self.waiter.lock().take();
        match semaphore {
            Some(semaphore) => (backend.semaphore_release)(&semaphore),
            None => Ok(()),
        }
    }
}

impl Default for Rendez {
    fn default() -> Self {
        Self::new()
    }
}

/// Exchange a value with another thread or process in the same rendezvous
/// group. The all-ones value is reserved for note interruption by Plan 9.
pub fn exchange(tag: usize, value: usize) -> Result<usize, RendezvousError> {
    if value == usize::MAX {
        return Err(RendezvousError::InvalidArg);
    }
    (kernel_backend()?.rendezvous)(tag, value)
}

pub const INTREDD_MARKER: *mut u8 = usize::MAX as *mut u8;

pub fn _threadrendezvous(tag: *mut u8, value: *mut u8) -> *mut u8 {
    exchange(tag as usize, value as usize).map_or(INTREDD_MARKER, |value| value as *mut u8)
}
