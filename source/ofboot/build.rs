fn main() {
    let platform = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("powerpc") => "ppc32",
        Ok("powerpc64") => "power64",
        Ok("sparc64") => "sparc64",
        _ => return,
    };
    println!("cargo:rustc-check-cfg=cfg(plan9_of_kernel)");
    println!("cargo:rerun-if-env-changed=PLAN9_OF_KERNEL");
    if let Some(kernel) = std::env::var_os("PLAN9_OF_KERNEL") {
        println!("cargo:rerun-if-changed={}", kernel.to_string_lossy());
        println!("cargo:rustc-cfg=plan9_of_kernel");
    }
    let script = format!("{}/{platform}.ld", env!("CARGO_MANIFEST_DIR"));
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rustc-link-arg=-T{script}");
}
