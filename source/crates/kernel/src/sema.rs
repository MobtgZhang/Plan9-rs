use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::plan9_common::sync::Spinlock;
use crate::proc::{Pid, Proc};
use crate::syscall::{Error, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Segment {
    Private(Pid),
    #[cfg(plan9_aout)]
    Attached(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    segment: Segment,
    address: u64,
}

struct Waiter {
    key: Key,
    notified: AtomicBool,
}

static WAITERS: Spinlock<VecDeque<Arc<Waiter>>> = Spinlock::new(VecDeque::new());

pub(crate) struct Pending {
    waiter: Arc<Waiter>,
    deadline: Option<u64>,
}

impl Pending {
    pub(crate) fn start(proc: &Proc, address: u64, wait_ms: Option<u64>) -> Result<Option<Self>> {
        let (key, count) = counter(proc, address)?;
        if try_acquire(count)? {
            return Ok(None);
        }
        if proc.has_pending_signals() {
            return Err(Error::Eintr);
        }
        let deadline = wait_ms.map(|time| plan9_arch::hal::timer::ms_since_boot().saturating_add(time));
        let pending = Self { waiter: Arc::new(Waiter { key, notified: AtomicBool::new(false) }), deadline };
        WAITERS.lock().push_back(Arc::clone(&pending.waiter));
        if try_acquire(count)? {
            return Ok(None);
        }
        Ok(Some(pending))
    }

    pub(crate) fn poll(&self, proc: &Proc, now: u64) -> Option<Result<usize>> {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            return Some(Ok(0));
        }
        if !self.waiter.notified.swap(false, Ordering::AcqRel) {
            return None;
        }
        match acquire(proc, self.waiter.key.address) {
            Ok(0) => None,
            Ok(value) => Some(Ok(value)),
            Err(error) => {
                self.waiter.notified.store(true, Ordering::Release);
                Some(Err(error))
            }
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut waiters = WAITERS.lock();
        waiters.retain(|waiter| !Arc::ptr_eq(waiter, &self.waiter));
        if self.waiter.notified.load(Ordering::Acquire) {
            notify(&waiters, self.waiter.key, 1);
        }
    }
}

fn notify(waiters: &VecDeque<Arc<Waiter>>, key: Key, mut count: i32) {
    for waiter in waiters {
        if count == 0 {
            break;
        }
        if waiter.key == key && !waiter.notified.swap(true, Ordering::AcqRel) {
            count -= 1;
        }
    }
}

fn counter(proc: &Proc, address: u64) -> Result<(Key, &AtomicI32)> {
    const WIDTH: u64 = size_of::<i32>() as u64;
    if !address.is_multiple_of(WIDTH) {
        return Err(Error::Einval);
    }
    let segment = proc.find_segment(address).ok_or(Error::Efault)?;
    if segment.top - address < WIDTH {
        return Err(Error::Efault);
    }
    let owner = Segment::Private(if proc.thread_group == 0 { proc.pid } else { proc.thread_group });
    #[cfg(plan9_aout)]
    let owner = segment.attachment.as_ref().map_or(owner, |backing| Segment::Attached(backing.identity()));
    let pointer = crate::syscall::writable_user_pointer(proc, address, WIDTH as usize)?;
    Ok((Key { segment: owner, address }, unsafe { AtomicI32::from_ptr(pointer.cast()) }))
}

fn try_acquire(count: &AtomicI32) -> Result<bool> {
    match count.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        (value > 0).then(|| value - 1)
    }) {
        Ok(_) => Ok(true),
        Err(0) => Ok(false),
        Err(_) => Err(Error::Einval),
    }
}

pub(crate) fn acquire(proc: &Proc, address: u64) -> Result<usize> {
    let (_, count) = counter(proc, address)?;
    try_acquire(count).map(usize::from)
}

pub(crate) fn release(proc: &Proc, address: u64, delta: i32) -> Result<usize> {
    if delta < 0 {
        return Err(Error::Einval);
    }
    let (key, count) = counter(proc, address)?;
    let previous = count.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
        value.checked_add(delta).filter(|_| value >= 0)
    }).map_err(|_| Error::Einval)?;
    if delta != 0 {
        notify(&WAITERS.lock(), key, delta);
    }
    Ok((previous + delta) as usize)
}
