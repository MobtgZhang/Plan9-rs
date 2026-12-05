//! Host launcher for the Plan 9 secure storage client.

pub fn run_secstore(args: &[impl AsRef<std::ffi::OsStr>]) -> i32 {
    plan9_userspace::auth::run_plan9_utility("secstore", args)
}

pub fn main() {
    std::process::exit(run_secstore(&std::env::args_os().collect::<Vec<_>>()));
}
