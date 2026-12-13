//! Kernel Integration Tests
//!
//! This module contains integration tests for the kernel's core functionality.

#![cfg(test)]

mod sync_tests;
mod proc_tests;
mod dev_tests;

pub(crate) trait TestCase {
    fn run(&self);
}

impl<F: Fn()> TestCase for F {
    fn run(&self) {
        crate::serial::put_bytes(core::any::type_name::<F>().as_bytes());
        self();
        crate::serial::put_bytes(b" ... ok\n");
    }
}

pub(crate) fn run(tests: &[&dyn TestCase]) {
    assert!(!tests.is_empty());
    use core::fmt::Write;

    struct Serial;
    impl Write for Serial {
        fn write_str(&mut self, value: &str) -> core::fmt::Result {
            crate::serial::put_bytes(value.as_bytes());
            Ok(())
        }
    }

    let _ = writeln!(Serial, "[kernel-test] begin {}", tests.len());
    for test in tests {
        test.run();
    }
    crate::serial::put_bytes(b"[kernel-test] passed\n");
    crate::entry::hlt_loop();
}
