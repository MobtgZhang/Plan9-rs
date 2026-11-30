//! Build script for the init binary: force ET_EXEC (no PIE) so GRUB
//! Multiboot2 modules don't refuse to load the file.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg=-no-pie");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("mips64") {
        let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let script = format!("{manifest}/../../user-mips64el.ld");
        println!("cargo:rustc-link-arg=-T{script}");
        println!("cargo:rerun-if-changed={script}");
    }
}
