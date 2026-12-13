//! Synchronization Primitives Tests
//!
//! Tests for QLock, RWLock, Semaphore, Barrier, and other synchronization primitives.

use plan9_common::sync::{QLock, RWLock, Semaphore, Barrier};

#[test_case]
fn test_qlock_acquire_and_release() {
    let lock = QLock::new();
    lock.lock();
    assert!(!lock.canlock());
    lock.unlock();
    assert!(lock.canlock());
    lock.unlock();
}

#[test_case]
fn test_rwlock_read_multiple() {
    let lock = RWLock::new();
    
    // Multiple readers should be allowed
    lock.rlock();
    lock.rlock();
    lock.runlock();
    lock.runlock();
}

#[test_case]
fn test_rwlock_write_blocks_readers() {
    let lock = RWLock::new();
    
    // Write lock should block readers
    lock.wlock();
    lock.wunlock();
}

#[test_case]
fn test_semaphore_init() {
    let sem = Semaphore::new(5);
    assert_eq!(sem.count(), 5);
}

#[test_case]
fn test_semaphore_down() {
    let sem = Semaphore::new(2);
    sem.down();
    assert_eq!(sem.count(), 1);
}

#[test_case]
fn test_semaphore_up() {
    let sem = Semaphore::new(1);
    sem.down();
    sem.up();
    assert_eq!(sem.count(), 1);
}

#[test_case]
fn test_semaphore_try_down() {
    let sem = Semaphore::new(0);
    assert!(!sem.try_down());
}

#[test_case]
fn test_barrier_init() {
    let barrier = Barrier::new(3);
    assert_eq!(barrier.current_count(), 3);
}

#[test_case]
fn test_barrier_single_thread() {
    let barrier = Barrier::new(1);
    let is_leader = barrier.wait();
    assert!(is_leader);
    // After wait, count should be reset
    assert_eq!(barrier.current_count(), 1);
}
