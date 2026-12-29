//! Build script for the init binary: force ET_EXEC (no PIE) so GRUB
//! Multiboot2 modules don't refuse to load the file.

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
