fn main() {
    compile_c_probe();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let interpreter_base = match arch.as_str() {
        "aarch64" => "0x8010000000",
        "loongarch64" => "0xffff800050000000",
        _ => "0x50000000",
    };
    if arch == "powerpc" {
        for arg in ["-no-pie", "--defsym=user_text_base=0x48000000", "--defsym=user_data_base=0x58000000"] {
            println!("cargo:rustc-link-arg-bin=plan9-interp-smoke={arg}");
        }
    } else {
        for arg in ["-no-pie", "-e", "_start", "-z", "separate-loadable-segments", "-z",
            "max-page-size=8192", "--image-base", interpreter_base] {
            println!("cargo:rustc-link-arg-bin=plan9-interp-smoke={arg}");
        }
    }
    println!("cargo:rustc-link-arg-bin=plan9-elf-smoke=-no-pie");
    let script = match arch.as_str() {
        "mips64" => "user-mips64el.ld",
        "x86" => "user-x86.ld",
        "powerpc" => "user-ppc32.ld",
        "sparc64" | "powerpc64" => "user-of.ld",
        _ => return,
    };
    let root = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let script = format!("{root}/../../{script}");
    println!("cargo:rustc-link-arg-bin=plan9-elf-smoke=-T{script}");
    if arch == "powerpc" {
        println!("cargo:rustc-link-arg-bin=plan9-interp-smoke=-T{script}");
    }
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
        "powerpc" => ("powerpc-unknown-none-elf", &["-mcpu=7450"]),
        "powerpc64" => ("powerpc64-unknown-none-elf", &["-mabi=elfv2"]),
        "sparc64" => ("sparcv9-unknown-none-elf", &[]),
        _ => panic!("C ELF ABI fixture is unavailable for {arch}"),
    };
    let sdk = PathBuf::from(env::var_os("PLAN9_C_SDK").expect("build the Plan9-rs C SDK first"));
    let linker = env::var_os("PLAN9_SDK_LINKER").expect("set the Plan9-rs SDK linker");
    let object = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("c_probe.o");
    let compiler = env::var_os("PLAN9_CLANG").unwrap_or_else(|| "clang".into());
    let mut compile = Command::new(compiler);
    compile
        .arg(format!("--target={target}"))
        .args(abi)
        .args(["-std=c11", "-Os", "-fPIC", "-ffreestanding", "-fno-stack-protector",
               "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&sdk);
    let status = compile
        .args(["-c", "c_probe.c", "-o"])
        .arg(&object)
        .status()
        .expect("run Clang for the C ELF ABI fixture");
    assert!(status.success(), "compile C ELF ABI fixture for {target}");
    let shared = sdk.join("libplan9sys.so");
    let status = Command::new(&linker)
        .args(["-flavor", "gnu", "-shared", "--no-undefined", "-z", "text", "-o"])
        .arg(object.with_extension("so"))
        .arg(&object)
        .arg(&shared)
        .status()
        .expect("link the C probe against the Plan9-rs shared library");
    assert!(status.success(), "link the C probe against the Plan9-rs shared library for {target}");

    compile_interpreter_main(&compile, &linker, target, abi, &object, &sdk, &arch);
    compile_dynamic_main(&compile, &linker, target, abi, &object, &sdk, &arch);
    compile_init_fixture(&compile, &linker, target, abi, &object, &sdk, &arch);

    let archive = sdk.join("libplan9sys.a");
    println!("cargo:rustc-link-arg-bin=plan9-elf-smoke={}", object.display());
    println!("cargo:rustc-link-arg-bin=plan9-elf-smoke={}", archive.display());
    println!("cargo:rerun-if-env-changed=PLAN9_CLANG");
    println!("cargo:rerun-if-changed=c_probe.c");
    println!("cargo:rerun-if-env-changed=PLAN9_C_SDK");
    println!("cargo:rerun-if-env-changed=PLAN9_SDK_LINKER");
    for path in [sdk.join("plan9_sys.h"), sdk.join("libplan9sys.so.1"), archive] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn compile_interpreter_main(
    compiler: &std::process::Command,
    linker: &std::ffi::OsStr,
    target: &str,
    abi: &[&str],
    object: &std::path::Path,
    sdk: &std::path::Path,
    arch: &str,
) {
    use std::process::Command;

    let main = object.with_file_name("interp-main.o");
    let status = Command::new(compiler.get_program())
        .arg(format!("--target={target}")).args(abi)
        .args(["-Os", "-fPIC", "-ffreestanding", "-fno-stack-protector", "-c", "interp_main.c", "-o"])
        .arg(&main)
        .status().expect("compile the ELF interpreter's C program");
    assert!(status.success(), "compile the ELF interpreter's C program for {target}");
    link_pie(linker, arch, &main, "interp_main", "/tmp/mnt9p/ld-plan9-smoke", &[], &[]);
    println!("cargo:rerun-if-changed=interp_main.c");
    std::fs::copy(main.with_extension("elf"), sdk.with_file_name("plan9-interp-main"))
        .expect("install the PT_INTERP test program");
}

fn compile_dynamic_main(
    compiler: &std::process::Command,
    linker: &std::ffi::OsStr,
    target: &str,
    abi: &[&str],
    object: &std::path::Path,
    sdk: &std::path::Path,
    arch: &str,
) {
    let main = object.with_file_name("dynamic-main.o");
    let status = std::process::Command::new(compiler.get_program())
        .arg(format!("--target={target}")).args(abi)
        .args(["-Os", "-fPIC", "-ffreestanding", "-fno-stack-protector", "-I"])
        .arg(sdk).args(["-c", "dynamic_main.c", "-o"]).arg(&main)
        .status().expect("compile the shared-library C probe");
    assert!(status.success(), "compile the shared-library C probe for {target}");
    let shared = sdk.join("libplan9sys.so");
    link_pie(linker, arch, &main, "dynamic_main", "/lib/ld-plan9.so.1", &[], &[&shared]);
    println!("cargo:rerun-if-changed=dynamic_main.c");
    std::fs::copy(main.with_extension("elf"), sdk.with_file_name("plan9-dynamic-main"))
        .expect("install the shared-library C probe");
}

fn compile_init_fixture(
    compiler: &std::process::Command,
    linker: &std::ffi::OsStr,
    target: &str,
    abi: &[&str],
    object: &std::path::Path,
    sdk: &std::path::Path,
    arch: &str,
) {
    let compile = |source: &str, name: &str| {
        println!("cargo:rerun-if-changed={source}");
        let out = object.with_file_name(name);
        let status = std::process::Command::new(compiler.get_program())
            .arg(format!("--target={target}")).args(abi)
            .args(["-Os", "-fPIC", "-ffreestanding", "-fno-stack-protector", "-I"])
            .arg(sdk).args(["-c", source, "-o"]).arg(&out)
            .status().expect("compile ELF constructor fixture");
        assert!(status.success(), "compile {source} for {target}");
        out
    };
    let main = compile("init_main.c", "init-main.o");
    let start = compile("init_start.S", "init-start.o");
    let dependency = compile("init_dep.c", "init-dep.o");
    let soname = "libplan9-init-smoke.so.1";
    let init_lib = sdk.with_file_name(soname);
    let mut shared_linker = if arch == "sparc64" {
        let mut command = std::process::Command::new("sparc64-linux-gnu-ld");
        command.arg("-z").arg("separate-code");
        command
    } else {
        let mut command = std::process::Command::new(linker);
        command.args(["-flavor", "gnu", "-z", "separate-loadable-segments"]);
        if arch == "powerpc" {
            let script = "../../crates/libsys/shared-ppc32.ld";
            println!("cargo:rerun-if-changed={script}");
            command.args(["-T", script]);
        }
        command
    };
    let status = shared_linker
        .args(["-shared", "--hash-style=sysv", "-z", "max-page-size=8192",
            "-z", "common-page-size=8192", "-z", "text", "-z", "now", "-init",
            "dependency_init", "-fini", "dependency_fini", "-soname", soname, "-o"])
        .arg(&init_lib).arg(dependency)
        .status().expect("link the constructor test dependency");
    assert!(status.success(), "link the constructor test dependency for {target}");
    let sdk_lib = sdk.join("libplan9sys.so");
    for (interpreter, program) in [
        ("/lib/ld-plan9-init.so.1", "plan9-init-main"),
        ("/lib/ld-plan9.so.1", "plan9-init-legacy"),
    ] {
        link_pie(linker, arch, &main, "_start", interpreter, &[&start], &[&init_lib, &sdk_lib]);
        std::fs::copy(main.with_extension("elf"), sdk.with_file_name(program))
            .expect("install the ELF constructor fixture");
    }
}

fn link_pie(
    linker: &std::ffi::OsStr,
    arch: &str,
    main: &std::path::Path,
    entry: &str,
    interpreter: &str,
    extra_objects: &[&std::path::Path],
    shared: &[&std::path::Path],
) {
    use std::process::Command;

    // LLD's SPARC backend cannot emit R_SPARC_RELATIVE for a C pointer.
    let mut pie_linker = if arch == "sparc64" {
        let mut command = Command::new("sparc64-linux-gnu-ld");
        command.args(["-z", "separate-code"]);
        command
    } else {
        let mut command = Command::new(linker);
        command.args(["-flavor", "gnu", "-z", "separate-loadable-segments"]);
        if arch == "powerpc" {
            command.args(["-T", "interp-main-ppc32.ld"]);
            println!("cargo:rerun-if-changed=interp-main-ppc32.ld");
        } else if arch == "mips64" && !shared.is_empty() {
            let script = "dynamic-main-mips64el.ld";
            command.args(["-T", script]);
            println!("cargo:rerun-if-changed={script}");
        }
        command
    };
    let hash_style = if !shared.is_empty() && arch != "mips64" {
        // GNU ld can omit undefined symbols from its GNU hash chains.
        // Export an actual definition alongside the versioned imports.
        pie_linker.arg("--export-dynamic-symbol=dynamic_main");
        if entry == "_start" {
            pie_linker.arg("--export-dynamic-symbol=record_init");
        }
        "--hash-style=gnu"
    } else {
        "--hash-style=sysv"
    };
    let status = pie_linker
        .args(["-pie", "-e", entry, "-z", "max-page-size=8192", "-z", "common-page-size=8192",
            "-z", "now", hash_style, "--dynamic-linker", interpreter, "-o"])
        .arg(main.with_extension("elf"))
        .arg(main).args(extra_objects).args(shared)
        .status().expect("link the C program with PT_INTERP");
    assert!(status.success(), "link {entry} with PT_INTERP for {arch}");
}
