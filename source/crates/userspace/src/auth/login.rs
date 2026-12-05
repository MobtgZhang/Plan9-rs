//! Host launcher for a separately installed Plan 9 login implementation.

pub fn run_login(args: &[impl AsRef<std::ffi::OsStr>]) -> i32 {
    plan9_userspace::auth::run_plan9_utility("login", args)
}

pub fn main() {
    std::process::exit(run_login(&std::env::args_os().collect::<Vec<_>>()));
}
