//! Authentication Module
//!
//! Provides authentication commands for Plan 9.

pub mod factotum;
pub mod auth_proxy;
pub mod login;
pub mod passwd;
pub mod keyfs;
pub mod secstore;
pub mod rsagen;
pub mod convkeys;
pub mod crypto;
pub mod conv;
pub mod rpc;
pub mod challenge;
pub mod newns;
pub mod p9sk1;
pub mod dp9ik;

#[doc(hidden)]
pub fn run_plan9_utility(name: &str, args: &[impl AsRef<std::ffi::OsStr>]) -> i32 {
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;

    let Some(plan9) = env::var_os("PLAN9").filter(|path| !path.is_empty()) else {
        eprintln!("{name}: set PLAN9 to the root of the Plan 9 utility installation");
        return 127;
    };
    let executable = PathBuf::from(plan9).join("bin").join(name);
    let resolved = match std::fs::canonicalize(&executable) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("{name}: {}: {error}", executable.display());
            return 127;
        }
    };
    if env::current_exe().and_then(std::fs::canonicalize).is_ok_and(|own| own == resolved) {
        eprintln!("{name}: {} points to this launcher", resolved.display());
        return 126;
    }
    match Command::new(&resolved).args(args.iter().skip(1)).status() {
        Ok(status) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    return 128 + signal;
                }
            }
            status.code().unwrap_or(1)
        }
        Err(error) => {
            eprintln!("{name}: {}: {error}", resolved.display());
            126
        }
    }
}

pub use auth_proxy::{AuthError, Authenticator, AuthInfo, AuthGetkey, AuthRpc};
pub use newns::{newns, NewnsResult, readnvram, authdial, userpasswd, userpasswd_default,
    NVREADMAX, factotum_rpc, auth_via_factotum};
pub use crypto::passtokey as password_to_key;
pub use p9sk1::{create_ticket, verify_ticket, Ticket, TicketRequest};
