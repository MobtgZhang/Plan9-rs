fn main() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/ia32.ld");
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rustc-link-arg=-T{script}");
}
