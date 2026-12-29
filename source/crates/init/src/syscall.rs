//! Plan9-rs ELF system calls used by init and its companion binaries.

pub use plan9_libsys::*;

// Keep the call signature used by the init package.
pub fn exec(path: *const u8, argv: *const *const u8, _argc: usize) -> i64 {
    plan9_libsys::exec(path, argv)
}
