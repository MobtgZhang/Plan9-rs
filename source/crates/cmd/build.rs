//! Build script for the plan9-cmd binaries: force ET_EXEC (no PIE) so the
//! kernel's exec loader — which maps segments at USER_LOAD_BASE — accepts
//! them (same trick as the plan9-init build script).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg=-no-pie");
    let script = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("mips64") => "user-mips64el.ld",
        Ok("x86") => "user-x86.ld",
        Ok("sparc64" | "powerpc64") => "user-of.ld",
        Ok("powerpc") => "user-ppc32.ld",
        _ => return,
    };
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let script = format!("{manifest}/../../{script}");
    println!("cargo:rustc-link-arg=-T{script}");
    println!("cargo:rerun-if-changed={script}");
}
