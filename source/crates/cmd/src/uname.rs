//! `uname` — print kernel identity (`-s` system name, `-r` release).

/// Architecture of the running kernel; the command is compiled per
/// target, so this resolves at build time.
#[cfg(target_arch = "aarch64")]
pub const KERNEL_ARCH: &str = "aarch64";
#[cfg(target_arch = "riscv64")]
pub const KERNEL_ARCH: &str = "riscv64";
#[cfg(target_arch = "loongarch64")]
pub const KERNEL_ARCH: &str = "loongarch64";
#[cfg(target_arch = "mips64")]
pub const KERNEL_ARCH: &str = "mips64el";
#[cfg(target_arch = "x86")]
pub const KERNEL_ARCH: &str = "x86";
#[cfg(target_arch = "sparc64")]
pub const KERNEL_ARCH: &str = "sparc64";
#[cfg(target_arch = "powerpc64")]
pub const KERNEL_ARCH: &str = "power64";
#[cfg(target_arch = "powerpc")]
pub const KERNEL_ARCH: &str = "ppc32";
#[cfg(target_arch = "x86_64")]
pub const KERNEL_ARCH: &str = "x86_64";

fn reported_arch() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        let mut boot_arch = [0; 4];
        if crate::env::read_path("#ec/bootarch", &mut boot_arch) == Some(3)
            && &boot_arch[..3] == b"x86"
        {
            return "x86";
        }
    }
    KERNEL_ARCH
}

pub fn main(argc: usize, argv: *const *const u8) -> i32 {
    let mut all = argc == 1;
    let mut s = false;
    let mut r = false;
    let mut v = false;
    for i in 1..argc {
        match crate::arg(argc, argv, i) {
            Some("-s") => s = true,
            Some("-r") => r = true,
            Some("-v") => v = true,
            Some("-a") => all = true,
            _ => {}
        }
    }
    if all || (!s && !r && !v) {
        crate::out(b"Plan9 plan9rs 1.0 ");
        crate::out_str(reported_arch());
        crate::out(b"\n");
        return 0;
    }
    let mut wrote = false;
    if s || all {
        crate::out_str("Plan9");
        wrote = true;
    }
    if r || all {
        if wrote {
            crate::out(b" ");
        }
        crate::out_str("1.0");
        wrote = true;
    }
    if v || all {
        if wrote {
            crate::out(b" ");
        }
        crate::out_str("plan9rs-rust");
    }
    crate::out(b"\n");
    0
}
