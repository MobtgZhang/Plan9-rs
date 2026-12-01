fn main() {
    let platform = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("powerpc64") => "power64",
        Ok("sparc64") => "sparc64",
        _ => return,
    };
    let script = format!("{}/{platform}.ld", env!("CARGO_MANIFEST_DIR"));
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rustc-link-arg=-T{script}");
}
