//! Build script for the plan9-cmd binaries: force ET_EXEC (no PIE) so the
//! kernel's exec loader — which maps segments at USER_LOAD_BASE — accepts
//! them (same trick as the plan9-init build script).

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
