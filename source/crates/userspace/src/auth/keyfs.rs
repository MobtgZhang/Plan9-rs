//! Host launcher for a separately installed Plan 9 key filesystem.

pub fn run_keyfs(args: &[impl AsRef<std::ffi::OsStr>]) -> i32 {
    plan9_userspace::auth::run_plan9_utility("keyfs", args)
}

pub fn main() {
    std::process::exit(run_keyfs(&std::env::args_os().collect::<Vec<_>>()));
}
