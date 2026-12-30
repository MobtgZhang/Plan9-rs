//! `hostname` — print or set the system name.
//!
//! Read the system name from the Plan 9 environment.

pub fn main(argc: usize, _argv: *const *const u8) -> i32 {
    if argc > 1 {
        crate::outln("hostname: changing the host name is not supported");
        return 1;
    }
    crate::out_str(system_name(&mut [0; 128]));
    crate::out(b"\n");
    0
}

pub fn system_name(buffer: &mut [u8]) -> &str {
    crate::env::read_value("sysname", buffer).and_then(|count| buffer.get(..count))
        .and_then(|name| crate::env::words(name).next())
        .and_then(|name| core::str::from_utf8(name).ok())
        .unwrap_or("plan9")
}
