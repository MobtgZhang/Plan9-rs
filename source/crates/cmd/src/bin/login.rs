#![no_std]
#![no_main]

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    let code = cmd::passwd_cmd::login(argc as usize, argv as *const *const u8);
    cmd::syscall::exit(code)
}
