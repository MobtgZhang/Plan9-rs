#![no_std]
#![no_main]

#[path = "tls/session.rs"]
mod session;

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    session::main(
        plan9_security::tls::Role::Client,
        argc as usize,
        argv as *const *const u8,
    )
}
