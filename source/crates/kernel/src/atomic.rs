#[cfg(target_has_atomic = "64")]
pub use core::sync::atomic::AtomicU64;

#[cfg(target_arch = "powerpc")]
pub use powerpc::AtomicU64;

#[cfg(target_arch = "powerpc")]
mod powerpc {
    use core::arch::asm;
    use core::cell::UnsafeCell;
    use core::fmt;
    use core::sync::atomic::Ordering;

    /// Kernel counter on the single-core G4, which has 32-bit reservations.
    #[repr(align(8))]
    #[derive(Default)]
    pub struct AtomicU64(UnsafeCell<u64>);

    // The only core can access the value from process context and interrupt
    // context. Every access masks external interrupts and restores the saved MSR.
    unsafe impl Sync for AtomicU64 {}

    impl AtomicU64 {
        pub const fn new(value: u64) -> Self {
            Self(UnsafeCell::new(value))
        }

        pub fn load(&self, _order: Ordering) -> u64 {
            self.with_interrupts_masked(|value| unsafe { value.read() })
        }

        pub fn store(&self, value: u64, _order: Ordering) {
            self.with_interrupts_masked(|slot| unsafe { slot.write(value) });
        }

        pub fn fetch_add(&self, value: u64, _order: Ordering) -> u64 {
            self.with_interrupts_masked(|slot| unsafe {
                let old = slot.read();
                slot.write(old.wrapping_add(value));
                old
            })
        }

        pub fn compare_exchange(
            &self,
            current: u64,
            new: u64,
            _success: Ordering,
            _failure: Ordering,
        ) -> Result<u64, u64> {
            self.with_interrupts_masked(|slot| unsafe {
                let old = slot.read();
                if old == current {
                    slot.write(new);
                    Ok(old)
                } else {
                    Err(old)
                }
            })
        }

        fn with_interrupts_masked<T>(&self, access: impl FnOnce(*mut u64) -> T) -> T {
            let msr: u32;
            unsafe {
                // Clear MSR[EE], bit 16 in the architecture's MSB-first numbering.
                asm!(
                    "mfmsr {msr}",
                    "rlwinm {masked}, {msr}, 0, 17, 15",
                    "sync",
                    "mtmsr {masked}",
                    "isync",
                    msr = out(reg) msr,
                    masked = out(reg) _,
                    options(nostack),
                );
                let result = access(self.0.get());
                asm!("sync", "mtmsr {msr}", "isync", msr = in(reg) msr, options(nostack));
                result
            }
        }
    }

    impl fmt::Debug for AtomicU64 {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Debug::fmt(&self.load(Ordering::Relaxed), f)
        }
    }
}
