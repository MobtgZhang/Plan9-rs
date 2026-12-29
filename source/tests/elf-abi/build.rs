fn main() {
    compile_c_probe();
    println!("cargo:rustc-link-arg=-no-pie");
    let script = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("mips64") => "user-mips64el.ld",
        Ok("x86") => "user-x86.ld",
        Ok("sparc64" | "powerpc64") => "user-of.ld",
        _ => return,
    };
    let root = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let script = format!("{root}/../../{script}");
    println!("cargo:rustc-link-arg=-T{script}");
    println!("cargo:rerun-if-changed={script}");
}

fn compile_c_probe() {
    use std::{env, path::PathBuf, process::Command};

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let (target, abi): (&str, &[&str]) = match arch.as_str() {
        "x86" => ("i686-unknown-none-elf", &["-msoft-float", "-mno-sse"]),
        "x86_64" => ("x86_64-unknown-none-elf", &["-mno-red-zone", "-mno-sse"]),
        "aarch64" => ("aarch64-unknown-none-elf", &["-mgeneral-regs-only"]),
        "riscv64" => ("riscv64-unknown-none-elf", &["-march=rv64imac", "-mabi=lp64"]),
        "loongarch64" => ("loongarch64-unknown-none-elf", &["-mabi=lp64d"]),
        "mips64" => ("mips64el-unknown-none-elf", &["-mabi=64", "-march=mips64r2", "-mxgot"]),
        "powerpc64" => ("powerpc64-unknown-none-elf", &["-mabi=elfv2"]),
        "sparc64" => ("sparcv9-unknown-none-elf", &[]),
        _ => panic!("C ELF ABI fixture is unavailable for {arch}"),
    };
    let sdk = PathBuf::from(env::var_os("PLAN9_C_SDK").expect("build the Plan9-rs C SDK first"));
    let linker = env::var_os("PLAN9_SDK_LINKER").expect("set the Plan9-rs SDK linker");
    let object = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("c_probe.o");
    let compiler = env::var_os("PLAN9_CLANG").unwrap_or_else(|| "clang".into());
    let status = Command::new(compiler)
        .arg(format!("--target={target}"))
        .args(abi)
        .args(["-std=c11", "-Os", "-fPIC", "-ffreestanding", "-fno-stack-protector",
               "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&sdk)
        .args(["-c", "c_probe.c", "-o"])
        .arg(&object)
        .status()
        .expect("run Clang for the C ELF ABI fixture");
    assert!(status.success(), "compile C ELF ABI fixture for {target}");
    let shared = sdk.join("libplan9sys.so");
    let status = Command::new(linker)
        .args(["-flavor", "gnu", "-shared", "--no-undefined", "-z", "text", "-o"])
        .arg(object.with_extension("so"))
        .arg(&object)
        .arg(&shared)
        .status()
        .expect("link the C probe against the Plan9-rs shared library");
    assert!(status.success(), "link the C probe against the Plan9-rs shared library for {target}");

    let archive = sdk.join("libplan9sys.a");
    println!("cargo:rustc-link-arg={}", object.display());
    println!("cargo:rustc-link-arg={}", archive.display());
    println!("cargo:rerun-if-env-changed=PLAN9_CLANG");
    println!("cargo:rerun-if-changed=c_probe.c");
    println!("cargo:rerun-if-env-changed=PLAN9_C_SDK");
    println!("cargo:rerun-if-env-changed=PLAN9_SDK_LINKER");
    for path in [sdk.join("plan9_sys.h"), sdk.join("libplan9sys.so.1"), archive] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}
