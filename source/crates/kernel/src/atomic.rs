#[cfg(target_has_atomic = "64")]
pub use core::sync::atomic::AtomicU64;

#[cfg(target_arch = "powerpc")]
pub use crate::arch::power32::atomic::AtomicU64;
