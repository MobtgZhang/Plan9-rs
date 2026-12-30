//! Plan 9 Build Tool
//!
//! A Rust-based build orchestration tool that handles:
//! - Kernel and init binary compilation
//! - UEFI boot-loader construction
//!   - x86/x86_64/aarch64: `*-unknown-uefi` targets emit EFI applications
//!   - riscv64/loongarch64/mips64el: `wrap.rs` packages bare-metal ELF as PE32+
//! - Root filesystem generation
//! - EFI System Partition (ESP) creation
//! - ISO image building
//!
//! This tool replaces the Makefile-based build system with a pure Rust solution.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::Command;

mod wrap;

const IP_COMMANDS: &[&str] = &["ping", "ipconfig", "traceroute"];
const OPENRC_ALIASES: &[&str] = &["rc-service", "rc-status", "rc-update", "shutdown", "reboot", "poweroff"];
const NDB_COMMANDS: &[&str] = &["csquery", "dnsquery"];
const OPEN_FIRMWARE_COMMANDS: &[&str] = &[
    "cat", "echo", "grep", "head", "mkdir", "pwd", "seq", "sleep", "test", "touch", "uname", "wc", "whoami",
    "chmod", "chown", "ls", "printf", "rm", "true", "netcat", "snoopy",
    "group", "passwd", "su", "useradd", "usermod", "newns", "login", "rconnect", "rcpu", "aan",
    "mount", "bind", "unmount", "cmp", "cp", "env", "ln", "mv", "ps", "rmdir", "snap",
    "bash", "hostname", "openrc",
];

/// Build command options (applied globally)
#[derive(Parser, Debug)]
struct BuildOpts {
    /// Boot target (i386, i486, i586, and i686 are aliases for x86)
    #[arg(
        short, long, default_value = "x86_64",
        value_parser = ["x86", "x86-native", "x86-compat", "x86-probe", "x86_64", "aarch64", "riscv64", "loongarch64", "mips64el", "sparc64", "power64", "ppc32", "i386", "i486", "i586", "i686"]
    )]
    arch: String,

    /// Build directory (default: <project_root>/build)
    #[arg(short = 'B', long)]
    build_dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Build everything: kernel, bootloader, ESP, rootfs, and ISO
    All(#[allow(dead_code)] BuildOpts),
    /// Build the kernel ELF
    Kernel(#[allow(dead_code)] BuildOpts),
    /// Build the init binary
    Init(#[allow(dead_code)] BuildOpts),
    /// Build the UEFI boot loader (replaces GRUB)
    Bootloader(#[allow(dead_code)] BuildOpts),
    /// Build the SPARC64, POWER64 or PPC32 Open Firmware entry ELF
    Ofboot,
    /// Build the EFI System Partition
    Esp(#[allow(dead_code)] BuildOpts),
    /// Build the root filesystem
    Rootfs(#[allow(dead_code)] BuildOpts),
    /// Build the ISO image
    Iso(#[allow(dead_code)] BuildOpts),
    /// Build a freestanding kernel test ISO for a UEFI target
    KernelTestIso,
    /// Build a freestanding kernel test image for an Open Firmware target
    KernelTestOfboot,
    /// Build the independent ELF system-call test program
    ElfAbiFixture,
    /// Build the C system library and header for the selected Plan9-rs ELF ABI
    CSdk,
    /// Clean build artifacts
    Clean,
    /// Run `cargo check` for every supported architecture. Used by
    /// CI to make sure the kernel keeps cross-compiling cleanly.
    CheckAll,
}

#[derive(Parser, Debug)]
#[command(
    name = "plan9-build",
    about = "Build tool for Plan 9 from Outer Space (Rust Edition)"
)]
struct Args {
    #[command(flatten)]
    opts: BuildOpts,

    #[command(subcommand)]
    command: Commands,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.opts.arch == "ppc32"
        && !matches!(
            args.command,
            Commands::Ofboot | Commands::KernelTestOfboot | Commands::ElfAbiFixture
                | Commands::CSdk | Commands::Clean | Commands::CheckAll
        )
    {
        anyhow::bail!("Use ofboot for the PPC32 Mac mini G4 image or c-sdk for the PowerPC ELF32 C SDK");
    }

    // Find project root (parent of source/)
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let source_dir = manifest_dir.parent().unwrap();
    let project_root = source_dir.parent().unwrap();

    let opts = &args.opts;
    let build_dir = opts.build_dir.clone().unwrap_or_else(|| project_root.join("build").join(&opts.arch));
    let target_dir = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(path) => std::env::current_dir()?.join(path),
        None => source_dir.join("target"),
    };
    let build = Builder::new(project_root, source_dir, &build_dir, target_dir, &opts.arch);

    if matches!(opts.arch.as_str(), "sparc64" | "power64")
        && !matches!(args.command, Commands::Ofboot | Commands::KernelTestOfboot | Commands::ElfAbiFixture | Commands::CSdk | Commands::Clean | Commands::CheckAll)
    {
        anyhow::bail!("{} currently supports the ofboot build command", opts.arch);
    }
    if opts.arch == "x86-probe"
        && !matches!(args.command, Commands::All(_) | Commands::Kernel(_) | Commands::Bootloader(_) | Commands::Esp(_) | Commands::Iso(_) | Commands::Clean | Commands::CheckAll)
    {
        anyhow::bail!("x86-probe builds the protected-mode hardware probe and its boot image");
    }

    match args.command {
        Commands::All(_) => build.build_all(),
        Commands::Kernel(_) => build.build_kernel(),
        Commands::Init(_) => build.build_init(),
        Commands::Bootloader(_) => build.build_bootloader(),
        Commands::Ofboot => build.build_ofboot(false),
        Commands::Esp(_) => build.build_esp(false),
        Commands::Rootfs(_) => build.build_rootfs(),
        Commands::Iso(_) => build.build_iso(false),
        Commands::KernelTestIso => {
            anyhow::ensure!(opts.build_dir.is_some(), "kernel-test-iso requires a separate --build-dir");
            build.build_iso(true)
        }
        Commands::KernelTestOfboot => {
            anyhow::ensure!(opts.build_dir.is_some(), "kernel-test-ofboot requires a separate --build-dir");
            build.build_ofboot(true)
        }
        Commands::ElfAbiFixture => build.build_elf_abi_fixture(),
        Commands::CSdk => build.build_c_sdk(),
        Commands::CheckAll => build.check_all_archs(),
        Commands::Clean => {
            // Clean uses default paths for all architectures
            let build_dir = project_root.join("build");
            let target_dir = source_dir.join("target");
            
            println!("[CLEAN] Removing build directory...");
            if build_dir.exists() {
                std::fs::remove_dir_all(&build_dir)?;
            }
            if target_dir.exists() {
                std::fs::remove_dir_all(&target_dir)?;
            }
            println!("[CLEAN] Done");
            Ok(())
        }
    }
}

/// Main build orchestrator
struct Builder {
    project_root: PathBuf,
    source_dir: PathBuf,
    build_dir: PathBuf,
    target_dir: PathBuf,
    arch: String,
}

impl Builder {
    fn new(
        project_root: &Path,
        source_dir: &Path,
        build_dir: &Path,
        target_dir: PathBuf,
        arch: &str,
    ) -> Self {
        let arch = match arch {
            "x86-native" | "i386" | "i486" | "i586" | "i686" => "x86",
            arch => arch,
        };
        Self {
            project_root: project_root.to_path_buf(),
            source_dir: source_dir.to_path_buf(),
            build_dir: build_dir.to_path_buf(),
            target_dir,
            arch: arch.to_string(),
        }
    }

    fn target_triple(&self) -> &str {
        match self.arch.as_str() {
            "x86" | "x86-compat" | "x86-probe" => "i686-unknown-uefi",
            "x86_64" => "x86_64-unknown-uefi",
            "aarch64" => "aarch64-unknown-uefi",
            "riscv64" => "riscv64gc-unknown-none-elf",
            "loongarch64" => "loongarch64-unknown-none",
            "mips64el" => "mips64el-plan9",
            _ => unreachable!(),
        }
    }

    /// Bare-metal target triple used for the kernel, init and user commands
    /// (they are plain ELF images loaded by uefiboot, not EFI applications).
    fn kernel_triple(&self) -> &str {
        match self.arch.as_str() {
            "x86-compat" | "x86_64" => "x86_64-unknown-none",
            "x86" => "i686-plan9",
            "aarch64" => "aarch64-unknown-none",
            "riscv64" => "riscv64imac-unknown-none-elf",
            "loongarch64" => "loongarch64-unknown-none",
            "mips64el" => "mips64el-plan9",
            _ => unreachable!(),
        }
    }

    /// Is the arch's uefiboot built via an official `*-unknown-uefi` target
    /// (producing a PE EFI application directly)? Other targets use bare-metal
    /// ELF + the ELF→PE packager instead.
    fn is_uefi_target(&self) -> bool {
        matches!(self.arch.as_str(), "x86" | "x86-compat" | "x86-probe" | "x86_64" | "aarch64")
    }

    /// Name of the firmware-loadable EFI application for this arch.
    fn efi_app_name(&self) -> &str {
        match self.arch.as_str() {
            "x86" | "x86-compat" | "x86-probe" => "BOOTIA32.EFI",
            "x86_64" => "BOOTX64.EFI",
            "aarch64" => "BOOTAA64.EFI",
            "riscv64" => "BOOTRISCV64.EFI",
            "loongarch64" => "BOOTLOONGARCH64.EFI",
            "mips64el" => "BOOTMIPS.EFI",
            _ => unreachable!(),
        }
    }

    fn cargo(&self, target: &str, action: &str) -> Command {
        let mut cargo = Command::new("cargo");
        cargo.args([action, "--locked"]).env("CARGO_TARGET_DIR", &self.target_dir);
        if target.ends_with("-plan9") {
            cargo.args(["-Z", "build-std=core,alloc", "-Z", "build-std-features=compiler-builtins-mem"]);
        }
        if target.ends_with("-plan9") {
            cargo.args(["-Z", "json-target-spec", "--target"])
                .arg(self.source_dir.join(format!("{target}.json")));
        } else {
            cargo.args(["--target", target]);
        }
        cargo
    }


    /// Whether this boot target uses the x86_64 kernel and user ABI.
    fn is_x86_64(&self) -> bool {
        matches!(self.arch.as_str(), "x86-compat" | "x86_64")
    }

    /// Architectures with a ported ring-3 user space (init + plan9-cmd
    /// built for the bare-metal kernel triple with a `svc`/`int 0x80`
    /// syscall gate).
    fn has_user_space(&self) -> bool {
        self.is_x86_64()
            || self.arch == "x86"
            || self.arch == "aarch64"
            || self.arch == "riscv64"
            || self.arch == "loongarch64"
            || self.arch == "mips64el"
    }

    /// Build the Plan 9 command binaries (`/bin/*`, `/rc/bin/rc`).
    fn build_cmds(&self) -> Result<()> {
        if !self.has_user_space() {
            println!("[BUILD] Skipping plan9-cmd (user space not ported to this architecture)");
            return Ok(());
        }
        println!("[BUILD] Compiling plan9-cmd commands...");
        let mut cmd = self.cargo(self.kernel_triple(), "build");
        cmd.env("CARGO_PROFILE_RELEASE_STRIP", "debuginfo");
        let status = cmd.current_dir(self.source_dir.join("crates/cmd"))
            .arg("--manifest-path")
            .arg(self.source_dir.join("Cargo.toml"))
            .arg("-p")
            .arg("plan9-cmd")
            .arg("--release")
            .status()
            .context("Failed to build plan9-cmd")?;
        if !status.success() {
            anyhow::bail!("plan9-cmd build failed");
        }
        let status = self.cargo(self.kernel_triple(), "build")
            .current_dir(self.source_dir.join("crates/cmd"))
            .arg("--manifest-path")
            .arg(self.source_dir.join("Cargo.toml"))
            .env("CARGO_PROFILE_RELEASE_STRIP", "debuginfo")
            .args(["-p", "plan9-cmd", "--release", "--features", "tls,exportfs,ramfs,ssh",
                "--bin", "tlsclient", "--bin", "tlssrv", "--bin", "exportfs", "--bin", "ramfs", "--bin", "ssh", "--bin", "sshd", "--bin", "ssh-tools"])
            .status()
            .context("Failed to build SSH, TLS and file service commands")?;
        anyhow::ensure!(status.success(), "SSH, TLS and file service command build failed");
        println!("[BUILD] plan9-cmd commands built");
        Ok(())
    }

    /// Install the command binaries into the root filesystem.
    fn install_cmds(&self) -> Result<Vec<String>> {
        let mut installed = Vec::new();
        if !self.has_user_space() {
            return Ok(installed);
        }
        let bin_dir = self.rootfs_dir().join("bin");
        std::fs::create_dir_all(&bin_dir)?;
        let rc_bin_dir = self.rootfs_dir().join("rc").join("bin");
        std::fs::create_dir_all(&rc_bin_dir)?;

        let release = self
            .target_dir
            .join(self.kernel_triple())
            .join("release");
        for name in [
            "rc", "bash", "openrc", "echo", "pwd", "ls", "cat", "date", "sleep", "wc", "head", "tail",
            "grep", "sort", "uniq", "cp", "mv", "rm", "mkdir", "touch", "ps", "kill",
            "seq", "du", "tee", "tr", "cut", "stat", "time", "test",
            // Identity and permission management.
            "whoami", "hostname", "id", "chmod", "chown", "useradd", "usermod",
            "group", "su", "passwd",
            // Extended coreutils set.
            "clear", "env", "basename", "dirname", "true", "false", "cmp", "diff",
            "nl", "more", "rmdir", "ln", "uptime", "who", "expr", "fortune",
            "units", "dc", "ed", "yes", "tty", "uname", "printf",
            "ping", "netcat", "ipconfig", "snoopy", "traceroute", "bind", "mount", "unmount", "snap", "plumb", "newns",
            "tlssrv", "tlsclient", "rconnect", "rcpu", "aan", "exportfs", "ramfs", "ssh", "sshd",
        ] {
            let src = release.join(name);
            if !src.exists() {
                anyhow::bail!("command binary not found: {}", src.display());
            }
            std::fs::copy(&src, bin_dir.join(name))?;
            installed.push(name.to_string());
        }
        self.install_ssh_commands(&release)?;
        for name in OPENRC_ALIASES {
            std::fs::copy(release.join("openrc"), bin_dir.join(name))?;
            installed.push(name.to_string());
        }
        let ip_bin_dir = bin_dir.join("ip");
        std::fs::create_dir_all(&ip_bin_dir)?;
        for name in IP_COMMANDS {
            std::fs::copy(release.join(name), ip_bin_dir.join(name))?;
            installed.push(format!("ip/{name}"));
        }
        let ndb_bin_dir = bin_dir.join("ndb");
        std::fs::create_dir_all(&ndb_bin_dir)?;
        for name in NDB_COMMANDS {
            std::fs::copy(release.join(name), ndb_bin_dir.join(name))?;
            installed.push(format!("ndb/{name}"));
        }
        let aux_bin_dir = bin_dir.join("aux");
        std::fs::create_dir_all(&aux_bin_dir)?;
        std::fs::copy(release.join("procsmoke"), aux_bin_dir.join("procsmoke"))?;
        installed.push("aux/procsmoke".to_string());
        let auth_bin_dir = bin_dir.join("auth");
        std::fs::create_dir_all(&auth_bin_dir)?;
        for name in ["newns", "login"] {
            std::fs::copy(release.join(name), auth_bin_dir.join(name))?;
            installed.push(format!("auth/{name}"));
        }
        // Plan 9 keeps the shell in /rc/bin.
        std::fs::copy(release.join("rc"), rc_bin_dir.join("rc"))?;
        installed.push("rc@/rc/bin".to_string());
        Ok(installed)
    }

    // =============================================================================
    // UEFI boot-loader construction (replaces GRUB)
    // =============================================================================

    /// Build the UEFI boot loader for this architecture:
    ///   - x86/x86_64/aarch64: `*-unknown-uefi` targets emit EFI directly
    ///   - riscv64/loongarch64: bare-metal ELF -> ELF→PE32+ wrap.rs packager
    fn build_bootloader(&self) -> Result<()> {
        println!("[BUILD] Building UEFI boot loader for {} ...", self.arch);
        self.ensure_dirs()?;

        let reproducible_pe = self.is_uefi_target() && std::env::var_os("SOURCE_DATE_EPOCH").is_some();
        let mut cargo = self.cargo(self.target_triple(), if reproducible_pe { "rustc" } else { "build" });
        cargo.current_dir(&self.source_dir).args(["-p", "plan9-uefiboot", "--release"]);
        if reproducible_pe {
            // COFF debug IDs and timestamps otherwise depend on the link run.
            cargo.args(["--bin", "uefiboot", "--", "-C", "link-arg=/debug:none", "-C", "link-arg=/Brepro"]);
        }
        let status = cargo.status()
            .context("Failed to run Cargo for the UEFI boot loader")?;
        if !status.success() {
            anyhow::bail!("UEFI boot loader build failed for {}", self.arch);
        }

        let uefi_elf = self.uefi_elf_source();
        if !uefi_elf.exists() {
            anyhow::bail!("UEFI boot loader artifact not found at {}", uefi_elf.display());
        }

        let out_efi = self.boot_efi();
        std::fs::create_dir_all(out_efi.parent().unwrap())?;

        if self.is_uefi_target() {
            // Official UEFI target emits PE directly: just copy it.
            std::fs::copy(&uefi_elf, &out_efi)?;
            println!("[BUILD] Bootloader (PE): {}", out_efi.display());
        } else {
            // Bare-metal ELF -> wrap into a PE32+ EFI application.
            wrap::wrap_elf_to_pe(&uefi_elf, &out_efi, self.arch.as_str())?;
        }
        Ok(())
    }

    /// Path to the freshly compiled uefiboot ELF/PE for this arch.
    fn uefi_elf_source(&self) -> PathBuf {
        let base = if self.is_uefi_target() {
            "uefiboot.efi"
        } else {
            "uefiboot"
        };
        self.target_dir
            .join(self.target_triple())
            .join("release")
            .join(base)
    }

    // =============================================================================
    // Directory paths
    // =============================================================================
    /// triple. Useful as a CI gate: it ensures that the kernel /
    /// arch crates keep cross-compiling cleanly even on architectures
    /// we don't yet boot.
    fn check_all_archs(&self) -> Result<()> {
        let triples = [
            "x86_64-unknown-none",
            "i686-plan9",
            "aarch64-unknown-none",
            "riscv64imac-unknown-none-elf",
            "loongarch64-unknown-none",
            "mips64el-plan9",
        ];
        let mut failures: Vec<String> = Vec::new();
        let firmware_triples = ["powerpc-plan9", "powerpc64-plan9", "sparc64-plan9"];
        for triple in triples.into_iter().chain(firmware_triples) {
            let open_firmware = firmware_triples.contains(&triple);
            let mut commands = vec!["-p", "plan9-cmd"];
            let mut init = vec!["-p", "plan9-init"];
            if open_firmware {
                init.extend(["--bin", "plan9_init"]);
                for binary in ["rc", "procsmoke"].into_iter().chain(
                    OPEN_FIRMWARE_COMMANDS.iter().chain(IP_COMMANDS).chain(NDB_COMMANDS).copied(),
                ) {
                    commands.extend(["--bin", binary]);
                }
            }
            for (name, args) in [
                ("kernel", vec!["-p", "plan9-kernel"]),
                ("init", init),
                ("commands", commands),
                ("SSH, TLS and file services", vec!["-p", "plan9-cmd", "--features", "tls,exportfs,ramfs,ssh",
                    "--bin", "tlsclient", "--bin", "tlssrv", "--bin", "exportfs", "--bin", "ramfs", "--bin", "ssh", "--bin", "sshd", "--bin", "ssh-tools"]),
            ] {
                println!("[CHECK] {triple} ({name})");
                let directory = if name == "kernel" && !open_firmware {
                    self.source_dir.join("crates/kernel")
                } else {
                    self.source_dir.clone()
                };
                let status = self.cargo(triple, "check")
                    .current_dir(directory)
                    .args(["--release", "--manifest-path"])
                    .arg(self.source_dir.join("Cargo.toml"))
                    .args(args)
                    .status()
                    .with_context(|| format!("cargo check for {triple} ({name})"))?;
                if !status.success() {
                    failures.push(format!("{triple} ({name})"));
                }
            }
        }
        for (triple, name, package) in [
            ("i686-unknown-uefi", "IA32 boot loader", "plan9-uefiboot"),
            ("powerpc-plan9", "Open Firmware entry", "plan9-ofboot"),
        ] {
            println!("[CHECK] {triple} ({name})");
            let status = self.cargo(triple, "check")
                .current_dir(&self.source_dir)
                .args(["-p", package, "--release"])
                .status()
                .with_context(|| format!("cargo check for {triple} ({name})"))?;
            if !status.success() {
                failures.push(format!("{triple} ({name})"));
            }
        }
        if !failures.is_empty() {
            anyhow::bail!("cargo check failed for: {}", failures.join(", "));
        }
        println!("[CHECK] all targets OK");
        Ok(())
    }

    fn boot_efi_name(&self) -> &str {
        self.efi_app_name()
    }

    // =============================================================================
    // Directory paths
    // =============================================================================

    fn kernel_build_dir(&self) -> PathBuf {
        self.build_dir.join("kernel")
    }

    fn kernel_elf_source(&self) -> PathBuf {
        self.target_dir
            .join(if self.arch == "x86-compat" { "ia32-uefi" } else { "" })
            .join(self.kernel_triple())
            .join("release")
            .join("plan9_kernel")
    }

    fn kernel_elf(&self) -> PathBuf {
        self.kernel_build_dir().join("plan9_kernel.elf")
    }

    fn kernel_boot_elf(&self) -> PathBuf {
        self.rootfs_dir().join("boot").join("9kernel.elf")
    }

    fn init_elf_source(&self) -> PathBuf {
        // Init is built with --target x86_64-unknown-none --release
        self.target_dir
            .join(self.kernel_triple())
            .join("release")
            .join("plan9_init")
    }

    fn init_boot_elf(&self) -> PathBuf {
        self.rootfs_dir().join("boot").join("init")
    }

    fn rootfs_cpio(&self) -> PathBuf {
        self.build_dir.join("rootfs.cpio")
    }

    fn rootfs_dir(&self) -> PathBuf {
        self.build_dir.join("plan9root")
    }

    fn esp_dir(&self) -> PathBuf {
        self.build_dir.join("esp")
    }

    fn boot_efi(&self) -> PathBuf {
        self.esp_dir()
            .join("EFI")
            .join("BOOT")
            .join(self.boot_efi_name())
    }

    fn iso_file(&self) -> PathBuf {
        self.build_dir.join("plan9.iso")
    }

    fn stamp_file(&self, name: &str) -> PathBuf {
        self.build_dir.join(format!(".{}", name))
    }

    // =============================================================================
    // Build steps
    // =============================================================================

    fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(self.kernel_build_dir())?;
        std::fs::create_dir_all(self.rootfs_dir().join("boot"))?;
        std::fs::create_dir_all(self.esp_dir().join("EFI").join("BOOT"))?;
        std::fs::create_dir_all(self.esp_dir().join("EFI").join("PLAN9"))?;
        Ok(())
    }

    fn sync_rootfs(&self) -> Result<()> {
        println!("[BUILD] Creating root filesystem structure...");

        // Delete and recreate rootfs
        if self.rootfs_dir().exists() {
            std::fs::remove_dir_all(&self.rootfs_dir())?;
        }

        // Create standard Plan 9 directory structure
        let plan9_dirs = [
            "bin", "boot", "cfg", "dev", "etc", "home", "proc",
            "tmp", "usr", "adm", "env", "fd", "mnt", "mnt/term", "mnt/cpunote", "n", "net", "rc", "rc/bin", "rc/lib",
            "srv", "lib", "lib/modules", "lib/modules/dev",
            "lib/modules/fs", "lib/modules/ipc", "lib/modules/net",
            "usr/glenda/lib", "usr/root/lib", "run/openrc", "etc/profile.d", "etc/ssh/authorized_keys",
            "etc/runlevels/boot", "etc/runlevels/default",
        ];

        for dir in &plan9_dirs {
            let path = self.rootfs_dir().join(dir);
            std::fs::create_dir_all(&path)?;
        }
        std::fs::create_dir_all(self.rootfs_dir().join("lib").join("fonts"))?;

        copy_root_tree(&self.source_dir.join("rootfs"), &self.rootfs_dir())?;

        // Touch stamp file
        std::fs::write(self.stamp_file("rootfs-stamp"), "")?;

        println!("[BUILD] Rootfs created: {}", self.rootfs_dir().display());
        Ok(())
    }

    fn build_init(&self) -> Result<()> {
        if !self.has_user_space() {
            println!("[BUILD] Skipping plan9-init (user space not ported to this architecture)");
            return Ok(());
        }
        println!("[BUILD] Compiling plan9-init...");
        self.ensure_dirs()?;
        
        // Build init from workspace with bare-metal target and release profile.
        let mut cmd = self.cargo(self.kernel_triple(), "build");
        cmd.env("CARGO_PROFILE_RELEASE_STRIP", "debuginfo")
           .arg("--manifest-path")
           .arg(self.source_dir.join("Cargo.toml"))
           .arg("-p")
           .arg("plan9-init")
           .arg("--release");
        let status = cmd.status().context("Failed to build init")?;
        if !status.success() {
            anyhow::bail!("init build failed");
        }
        
        // Ensure the init binary exists
        if !self.init_elf_source().exists() {
            anyhow::bail!(
                "Init binary not found at {}. Build may have failed.",
                self.init_elf_source().display()
            );
        }
        println!("[BUILD] User-space init binaries built successfully");
        Ok(())
    }

    fn build_kernel(&self) -> Result<()> {
        if self.arch == "x86-probe" {
            self.ensure_dirs()?;
            let kernel = self.kernel_elf();
            self.build_freestanding("i686-unknown-linux-gnu", "plan9-ia32boot", "plan9_ia32boot", &kernel)?;
            println!("[BUILD] Native IA32 kernel entry ELF: {}", kernel.display());
            return Ok(());
        }
        println!("[BUILD] Compiling plan9-kernel...");
        self.ensure_dirs()?;
        
        // The x86_64 boot image carries init; other architectures only
        // build the kernel at this stage.
        if self.has_user_space() {
            self.build_init()?;
        }
        
        // Build kernel with the bare-metal target and release profile.
        let ia32_to_amd64 = self.arch == "x86-compat";
        let mut cmd = self.cargo(self.kernel_triple(), "rustc");
        cmd.current_dir(self.source_dir.join("crates/kernel"))
           .arg("-p")
           .arg("plan9-kernel")
           .args(["--bin", "plan9_kernel"])
           .arg("--manifest-path")
           .arg(self.source_dir.join("Cargo.toml"))
           .arg("--release");
        if std::env::var_os("PLAN9_PANIC_SMOKE").is_some_and(|value| value == "1") {
            cmd.args(["--features", "panic-smoke"]);
        }
        if std::env::var_os("PLAN9_INIT_RECOVERY_HEAP_FAULT").is_some_and(|value| value == "1") {
            cmd.args(["--features", "init-recovery-heap-fault"]);
        }
        if ia32_to_amd64 {
            cmd.arg("--target-dir").arg(self.target_dir.join("ia32-uefi"));
        }
        // Keep function symbols for the host panic-dump reader.
        cmd.args(["--", "-C", "strip=debuginfo"]);
        if ia32_to_amd64 {
            cmd.args(["-C", "link-arg=--defsym=KERNEL_PHYS_BASE=0x04000000"]);
        }
        let status = cmd.status().context("Failed to build kernel")?;
        if !status.success() {
            anyhow::bail!("kernel build failed");
        }
        
        // Copy kernel from crate's target to build directory
        let src_kernel = self.kernel_elf_source();
        
        if !src_kernel.exists() {
            anyhow::bail!("Kernel binary not found at {}. Build may have failed.", src_kernel.display());
        }
        
        std::fs::create_dir_all(&self.kernel_build_dir())?;
        std::fs::copy(&src_kernel, &self.kernel_elf())
            .context("Failed to copy kernel to build directory")?;
        
        println!("[BUILD] Kernel built: {}", self.kernel_elf().display());
        Ok(())
    }

    fn build_test_kernel(&self, triple: &str, open_firmware: bool) -> Result<()> {
        // Compile a freestanding test executable with the production feature
        // graph. cargo test would resolve the workspace's hosted dev features.
        std::fs::create_dir_all(self.kernel_build_dir())?;
        let temporary = tempfile::tempdir_in(self.kernel_build_dir())?;
        let elf = temporary.path().join("kernel-test.elf");
        let mut command = self.cargo(triple, "rustc");
        command.current_dir(self.source_dir.join("crates/kernel"))
            .args(["--release", "--lib", "--crate-type", "bin", "--", "--test",
                   "-Z", "panic-abort-tests"])
            .arg(format!("--emit=link={}", elf.display()));
        if open_firmware {
            command.args(["-C", "strip=debuginfo"]);
        }
        if self.arch == "x86-compat" {
            command.args(["-C", "link-arg=--defsym=KERNEL_PHYS_BASE=0x04000000"]);
        }
        let status = command.status()
            .context("Failed to compile the kernel test executable")?;
        anyhow::ensure!(status.success(), "kernel test build failed");
        std::fs::rename(&elf, self.kernel_elf()).context("Failed to install the kernel test ELF")?;
        Ok(())
    }

    fn user_triple(&self) -> &str {
        match self.arch.as_str() {
            "sparc64" => "sparc64-plan9",
            "power64" => "powerpc64-plan9",
            "ppc32" => "powerpc-plan9",
            _ => self.kernel_triple(),
        }
    }

    fn build_elf_abi_fixture(&self) -> Result<()> {
        let target = self.user_triple();
        let relocation = match self.arch.as_str() {
        "x86" | "sparc64" | "power64" | "ppc32" => "static",
            _ => "pic",
        };
        let fixture = self.source_dir.join("tests/elf-abi");
        let target_dir = self.target_dir.join("elf-abi");
        self.build_c_sdk()?;
        std::fs::create_dir_all(&self.build_dir)?;
        for binary in ["plan9-elf-smoke", "plan9-interp-smoke"] {
            let status = self.cargo(target, "rustc")
                .current_dir(&fixture)
                .env("PLAN9_C_SDK", self.build_dir.join("c-sdk"))
                .env("PLAN9_SDK_LINKER", self.rust_lld()?)
                .arg("--target-dir").arg(&target_dir)
                .args(["--release", "--bin", binary, "--", "-C", "strip=debuginfo", "-C", "linker=rust-lld"])
                .arg("-C").arg(format!("relocation-model={relocation}"))
                .status().with_context(|| format!("Build independent ELF ABI fixture {binary}"))?;
            anyhow::ensure!(status.success(), "ELF ABI fixture {binary} build failed for {target}");
            std::fs::copy(target_dir.join(target).join("release").join(binary), self.build_dir.join(binary))?;
        }
        Ok(())
    }

    fn rust_lld(&self) -> Result<PathBuf> {
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let output = Command::new(rustc).current_dir(&self.source_dir)
            .args(["--print", "target-libdir"]).output()?;
        anyhow::ensure!(output.status.success(), "Could not locate the Rust toolchain linker");
        let libdir = PathBuf::from(std::str::from_utf8(&output.stdout)?.trim());
        Ok(libdir.parent().context("Missing Rust toolchain target directory")?.join("bin/rust-lld"))
    }

    fn build_c_sdk(&self) -> Result<()> {
        let target = self.user_triple();
        let library = self.source_dir.join("crates/libsys");
        let sdk = self.build_dir.join("c-sdk");
        std::fs::create_dir_all(&sdk)?;
        let temporary = tempfile::tempdir_in(&sdk)?;
        let archive = temporary.path().join("libplan9sys.a");
        let shared = temporary.path().join("libplan9sys.so.1");
        let status = self.cargo(target, "rustc")
            .current_dir(&self.source_dir)
            .arg("--target-dir").arg(self.target_dir.join("c-sdk"))
            .args(["-p", "plan9-libsys", "--release", "--lib", "--crate-type", "staticlib",
                   "--features", "c-abi", "--", "--cfg", "plan9_c_archive", "-C", "relocation-model=pic"])
            .arg(format!("--emit=link={}", archive.display()))
            .status().context("Failed to build the C system library archive")?;
        anyhow::ensure!(status.success(), "C system library build failed for {target}");

        let mut linker = Command::new(self.rust_lld()?);
        linker.args(["-flavor", "gnu", "-shared", "--no-undefined", "-z", "text", "--gc-sections",
                   "-soname", "libplan9sys.so.1", "--version-script"])
            .arg(library.join("exports.map"));
        linker.arg(if self.arch == "mips64el" { "--hash-style=sysv" } else { "--hash-style=gnu" });
        if self.arch == "ppc32" {
            linker.arg("-T").arg(library.join("shared-ppc32.ld"));
        }
        let status = linker
            .arg("-o").arg(&shared)
            .arg("--whole-archive").arg(&archive).arg("--no-whole-archive")
            .status().context("Failed to link the C system shared library")?;
        anyhow::ensure!(status.success(), "C system shared library link failed for {target}");
        std::fs::rename(archive, sdk.join("libplan9sys.a"))?;
        std::fs::rename(shared, sdk.join("libplan9sys.so.1"))?;
        std::fs::copy(library.join("include/plan9_sys.h"), sdk.join("plan9_sys.h"))?;
        let link = sdk.join("libplan9sys.so");
        std::os::unix::fs::symlink("libplan9sys.so.1", temporary.path().join("libplan9sys.so"))?;
        std::fs::rename(temporary.path().join("libplan9sys.so"), link)?;
        println!("[BUILD] C system library for {target}: {}", sdk.display());
        Ok(())
    }

    fn install_c_runtime(&self) -> Result<()> {
        self.build_c_sdk()?;
        let lib = self.rootfs_dir().join("lib");
        std::fs::create_dir_all(&lib)?;
        std::fs::copy(self.build_dir.join("c-sdk/libplan9sys.so.1"), lib.join("libplan9sys.so.1"))?;
        Ok(())
    }

    fn build_ofboot(&self, kernel_test: bool) -> Result<()> {
        let triple = match self.arch.as_str() {
            "sparc64" => "sparc64-plan9",
            "power64" => "powerpc64-plan9",
            "ppc32" => "powerpc-plan9",
            arch => anyhow::bail!("Open Firmware entry is unavailable for {arch}"),
        };
        std::fs::create_dir_all(&self.build_dir)?;
        std::fs::create_dir_all(self.kernel_build_dir())?;
        if kernel_test {
            self.build_test_kernel(triple, true)?;
        } else {
            self.build_freestanding(triple, "plan9-kernel", "plan9_kernel", &self.kernel_elf())?;
        }
        let image = self.build_dir.join("plan9-ofboot.elf");
        self.build_freestanding(triple, "plan9-ofboot", "plan9_ofboot", &image)?;
        println!("[BUILD] Open Firmware entry ELF: {}", image.display());
        self.build_of_rootfs_base(triple)?;
        if kernel_test {
            return self.package_rootfs();
        }
        std::fs::copy(self.rootfs_dir().join("rc/bin/rc"), self.rootfs_dir().join("bin/rc"))?;
        let bin_dir = self.rootfs_dir().join("bin");
        for name in OPEN_FIRMWARE_COMMANDS.iter().chain(IP_COMMANDS) {
            self.build_freestanding(triple, "plan9-cmd", name, &bin_dir.join(name))?;
        }
        for alias in OPENRC_ALIASES {
            std::fs::copy(bin_dir.join("openrc"), bin_dir.join(alias))?;
        }
        for (directory, aliases) in [("ip", IP_COMMANDS), ("auth", &["newns", "login"][..])] {
            let alias_dir = bin_dir.join(directory);
            std::fs::create_dir_all(&alias_dir)?;
            for name in aliases {
                std::fs::copy(bin_dir.join(name), alias_dir.join(name))?;
            }
        }
        let ndb_bin_dir = bin_dir.join("ndb");
        std::fs::create_dir_all(&ndb_bin_dir)?;
        for name in NDB_COMMANDS {
            self.build_freestanding(triple, "plan9-cmd", name, &ndb_bin_dir.join(name))?;
        }
        for name in ["tlsclient", "tlssrv", "exportfs", "ramfs", "ssh", "sshd", "ssh-tools"] {
            self.build_freestanding(triple, "plan9-cmd", name, &bin_dir.join(name))?;
        }
        self.install_ssh_commands(&bin_dir)?;
        std::fs::remove_file(bin_dir.join("ssh-tools"))?;
        let output = self.rootfs_dir().join("bin/aux/procsmoke");
        std::fs::create_dir_all(output.parent().unwrap())?;
        self.build_freestanding(triple, "plan9-cmd", "procsmoke", &output)?;
        self.install_c_runtime()?;
        self.package_rootfs()
    }

    fn build_of_rootfs_base(&self, triple: &str) -> Result<()> {
        self.sync_rootfs()?;
        self.build_freestanding(triple, "plan9-init", "plan9_init", &self.init_boot_elf())?;
        self.build_freestanding(triple, "plan9-cmd", "rc", &self.rootfs_dir().join("rc/bin/rc"))
    }

    fn build_freestanding(&self, triple: &str, package: &str, binary: &str, image: &Path) -> Result<()> {
        let target_dir = self.target_dir.join("freestanding");
        let mut command = self.cargo(triple, "rustc");
        command.current_dir(&self.source_dir)
            .args([
                "-p", package, "--bin", binary, "--release", "--target-dir",
            ])
            .arg(&target_dir);
        if package == "plan9-cmd" && matches!(binary, "tlsclient" | "tlssrv") {
            command.args(["--features", "tls"]);
        }
        if package == "plan9-cmd" && matches!(binary, "ssh" | "sshd" | "ssh-tools") {
            command.args(["--features", "ssh"]);
        }
        if package == "plan9-cmd" && matches!(binary, "exportfs" | "ramfs") {
            command.args(["--features", binary]);
        }
        if package == "plan9-kernel" && std::env::var_os("PLAN9_PANIC_SMOKE").is_some_and(|value| value == "1") {
            command.args(["--features", "panic-smoke"]);
        }
        if package == "plan9-kernel" && std::env::var_os("PLAN9_INIT_RECOVERY_HEAP_FAULT").is_some_and(|value| value == "1") {
            command.args(["--features", "init-recovery-heap-fault"]);
        }
        command.args([
                "--", "-C", "linker=rust-lld", "-C", "linker-flavor=ld.lld", "-C",
                "relocation-model=static", "-C", "default-linker-libraries=no", "-C", "link-arg=--no-dynamic-linker", "-C",
                "link-arg=-no-pie",
            ]);
        if matches!(package, "plan9-init" | "plan9-cmd" | "plan9-kernel") {
            command.args(["-C", "strip=debuginfo"]);
        }
        if package == "plan9-ofboot" {
            command.env("PLAN9_OF_KERNEL", self.kernel_elf());
        }
        let status = command.status().with_context(|| format!("Failed to build {package} for {triple}"))?;
        anyhow::ensure!(status.success(), "{package} build failed for {triple}");
        std::fs::copy(target_dir.join(triple).join("release").join(binary), image)
            .with_context(|| format!("Failed to install {}", image.display()))?;
        Ok(())
    }

    fn install_ssh_commands(&self, release: &Path) -> Result<()> {
        let root = self.rootfs_dir();
        for (path, binary) in [
            ("usr/sbin/sshd", "sshd"),
            ("usr/bin/ssh", "ssh"),
            ("usr/bin/scp", "ssh-tools"),
            ("usr/bin/sftp", "ssh-tools"),
            ("usr/bin/ssh-keygen", "ssh-tools"),
            ("usr/bin/ssh-copy-id", "ssh-tools"),
            ("usr/bin/ssh-agent", "ssh-tools"),
            ("usr/bin/ssh-add", "ssh-tools"),
            ("usr/libexec/sftp-server", "ssh-tools"),
        ] {
            let output = root.join(path);
            std::fs::create_dir_all(output.parent().unwrap())?;
            std::fs::copy(release.join(binary), output)?;
        }
        Ok(())
    }

    /// Build the EFI System Partition:
    ///
    ///   EFI/BOOT/BOOT<ARCH>.EFI    (the uefiboot boot loader)
    ///   \boot\9kernel.elf          (kernel image, loaded by uefiboot)
    ///   \boot\init                   (userspace init)
    ///   \boot\rootfs.cpio            (RAM root archive)
    fn build_esp(&self, kernel_test: bool) -> Result<()> {
        println!("[BUILD] Building EFI System Partition for {} ...", self.arch);
        self.ensure_dirs()?;

        let esp_boot = self.esp_dir().join("boot");
        if kernel_test || self.arch == "x86-probe" {
            if kernel_test {
                self.build_test_kernel(self.kernel_triple(), false)?;
            } else {
                self.build_kernel()?;
            }
            self.build_bootloader()?;
            std::fs::create_dir_all(&esp_boot)?;
            std::fs::copy(self.kernel_elf(), esp_boot.join("9kernel.elf"))?;
            return Ok(());
        }

        // Always build rootfs (+ kernel) so a source change lands in the ISO.
        self.build_rootfs()?;

        // Build the UEFI boot loader (replaces GRUB).
        self.build_bootloader()?;

        std::fs::create_dir_all(&esp_boot)?;
        std::fs::copy(&self.kernel_elf(), esp_boot.join("9kernel.elf"))?;
        if self.init_boot_elf().exists() {
            std::fs::copy(&self.init_boot_elf(), esp_boot.join("init"))?;
        } else if let Err(error) = std::fs::remove_file(esp_boot.join("init")) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
        std::fs::copy(&self.rootfs_cpio(), esp_boot.join("rootfs.cpio"))?;

        println!("[BUILD] ESP built: {}", self.esp_dir().display());
        Ok(())
    }

    fn build_rootfs(&self) -> Result<()> {
        println!("[BUILD] Building root filesystem...");
        self.ensure_dirs()?;
        
        // Sync base rootfs
        self.sync_rootfs()?;        
        // Always rebuild the kernel and user programs so a source change is
        // reflected in the boot image and the root archive.
        self.build_kernel()?;

        // Install kernel to boot; init is only present for x86_64.
        std::fs::copy(&self.kernel_elf(), &self.kernel_boot_elf())?;
        if self.has_user_space() {
            self.build_init()?;
            std::fs::copy(&self.init_elf_source(), &self.init_boot_elf())?;
        }

        // Build and install the Plan 9 command binaries into /bin and
        // /rc/bin/rc.
        self.build_cmds()?;
        let installed = self.install_cmds()?;
        println!(
            "[BUILD] Installed {} user commands into /bin (+ /rc/bin/rc)",
            installed.len()
        );

        // Install the built-in Sarasa-Gothic terminal font.
        let font_src = self.project_root.join("source").join("fonts")
            .join("SarasaTermSC-Regular-subset.ttf");
        if font_src.exists() {
            std::fs::create_dir_all(self.rootfs_dir().join("lib").join("fonts"))?;
            std::fs::copy(&font_src, self.rootfs_dir().join("lib").join("fonts")
                .join("SarasaTermSC-Regular.ttf"))?;
        }

        // Make them executable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&self.kernel_boot_elf())?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&self.kernel_boot_elf(), perms)?;
            
            if self.has_user_space() {
                let mut perms = std::fs::metadata(&self.init_boot_elf())?.permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&self.init_boot_elf(), perms)?;
            }

        }

        if self.has_user_space() {
            self.install_c_runtime()?;
        }
        self.package_rootfs()?;
        let cpio = self.rootfs_cpio();

        // The ISO grub.cfg boots the kernel from /plan9root/boot/, so the
        // RAM-root archive must be present inside the ISO tree as well.
        // (Copied after cpio creation so the archive never contains itself.)
        std::fs::create_dir_all(self.rootfs_dir().join("boot"))?;
        std::fs::copy(&cpio, self.rootfs_dir().join("boot").join("rootfs.cpio"))?;
        Ok(())
    }

    fn package_rootfs(&self) -> Result<()> {
        let archive = self.rootfs_cpio();
        let output = std::fs::File::create(&archive)?;
        let status = Command::new("bash")
            .args(["-e", "-o", "pipefail", "-c", r#"
                if [[ -v SOURCE_DATE_EPOCH ]]; then
                    find . -exec touch -h -d "@$SOURCE_DATE_EPOCH" -- {} +
                fi
                find . ! -path './boot/9kernel.elf' -print0 | LC_ALL=C sort -z |
                    cpio --null -o -H newc --reproducible --owner=0:0
            "#])
            .current_dir(self.rootfs_dir())
            .stdout(output)
            .status()
            .context("Failed to create rootfs.cpio")?;
        anyhow::ensure!(status.success(), "cpio failed");
        println!("[BUILD] Rootfs built: {}", self.rootfs_dir().display());
        println!("[BUILD] Rootfs archive: {}", archive.display());
        Ok(())
    }

    fn build_iso(&self, kernel_test: bool) -> Result<()> {
        println!("[BUILD] Building ISO image for {} ...", self.arch);

        let epoch = std::env::var("SOURCE_DATE_EPOCH").ok().map(|value| {
            let epoch: u32 = value.parse().context("SOURCE_DATE_EPOCH must be a Unix timestamp")?;
            anyhow::ensure!(epoch >= 315_532_800, "ISO timestamps must be on or after 1980-01-01 UTC");
            let formatted = Command::new("date").args(["-u", "-d", &format!("@{epoch}"), "+%Y%m%d%H%M%S00"])
                .output().context("Failed to format SOURCE_DATE_EPOCH")?;
            anyhow::ensure!(formatted.status.success(), "date rejected SOURCE_DATE_EPOCH");
            Ok::<_, anyhow::Error>(String::from_utf8(formatted.stdout)?.trim_end().to_owned())
        }).transpose()?;

        // Always rebuild ESP/rootfs so a freshly built kernel and init are
        // reflected in the ISO. All architectures share the same UEFI
        // layout: EFI/BOOT/BOOT<ARCH>.EFI + \boot\*.
        self.build_esp(kernel_test)?;

        // Assemble the ISO tree.
        let tmp_dir = tempfile::tempdir_in(self.build_dir.parent().unwrap())?;

        // Build a FAT16 ESP image holding the boot loader, kernel, init and rootfs.
        // xorriso's -e needs a real FAT El Torito boot image, not a directory.
        let esp_img = tmp_dir.path().join("esp.img");
        let mips = self.arch == "mips64el";
        let esp_boot = self.esp_dir().join("boot");
        let mut boot_files = vec!["9kernel.elf"];
        if !kernel_test && self.arch != "x86-probe" {
            if esp_boot.join("init").exists() {
                boot_files.push("init");
            }
            boot_files.push("rootfs.cpio");
        }
        let mut payload_size = std::fs::metadata(self.boot_efi())?.len();
        for name in &boot_files {
            payload_size += std::fs::metadata(esp_boot.join(name))?.len();
        }
        const MIB: u64 = 1024 * 1024;
        let esp_size = (payload_size.div_ceil(MIB) + 2).max(if mips { 64 } else { 24 }) * MIB;
        std::fs::File::create(&esp_img)?.set_len(esp_size)?;
        let mut mkfs = Command::new("mkfs.vfat");
        if epoch.is_some() {
            mkfs.arg("--invariant");
        }
        let mkfs = mkfs.arg("-F")
            .arg(if mips { "32" } else { "16" })
            .arg("-n")
            .arg("PLAN9ESP")
            .arg(&esp_img)
            .status()
            .context("Failed to run mkfs.vfat")?;
        if !mkfs.success() {
            anyhow::bail!("mkfs.vfat failed");
        }

        // Copy EFI/BOOT/BOOT<ARCH>.EFI and \boot\* into the ESP image.
        let mcopy = |src: &Path, dst: &str| -> Result<()> {
            let st = Command::new("mcopy")
                .env("TZ", "UTC")
                .arg("-i")
                .arg(&esp_img)
                .arg(src)
                .arg(format!("::{}", dst))
                .status()
                .context("Failed to run mcopy")?;
            if !st.success() {
                anyhow::bail!("mcopy {} -> {}", src.display(), dst);
            }
            Ok(())
        };
        let mmd = |path: &str| -> Result<()> {
            let st = Command::new("mmd")
                .env("TZ", "UTC")
                .arg("-i")
                .arg(&esp_img)
                .arg(format!("::{}", path))
                .status()
                .context("Failed to run mmd")?;
            if !st.success() {
                anyhow::bail!("mmd {}", path);
            }
            Ok(())
        };

        mmd("/EFI")?;
        mmd("/EFI/BOOT")?;
        mmd("/boot")?;
        mcopy(&self.boot_efi(), &format!("/EFI/BOOT/{}", self.boot_efi_name()))?;
        for name in &boot_files {
            mcopy(&esp_boot.join(name), &format!("/boot/{name}"))?;
        }
        if mips {
            let disk = self.build_dir.join("esp.img");
            std::fs::copy(&esp_img, &disk)?;
            println!("[BUILD] FAT boot disk: {}", disk.display());
        }

        copy_dir_all(&self.esp_dir().join("EFI"), &tmp_dir.path().join("EFI"))?;
        let iso_boot = tmp_dir.path().join("boot");
        std::fs::create_dir(&iso_boot)?;
        for name in boot_files {
            std::fs::copy(esp_boot.join(name), iso_boot.join(name))?;
        }

        // Volume label matters: OVMF/EDK2 scans every El Torito/ISO9660
        // volume for EFI/BOOT.
        let mut cmd = Command::new("xorriso");
        cmd.arg("-as").arg("mkisofs")
            .env("TZ", "UTC");
        if let Some(date) = epoch {
            cmd.arg(format!("--modification-date={date}")).args(["--set_all_file_dates", &date]);
        }
        cmd
            .arg("-r")
            .arg("-V").arg("PLAN9BOOT")
            .arg("-e").arg("esp.img").arg("-no-emul-boot")
            .arg("-o").arg(&self.iso_file())
            .arg(tmp_dir.path());
        let status = cmd.status().context("Failed to run xorriso")?;
        if !status.success() {
            anyhow::bail!("xorriso failed for {}", self.arch);
        }

        println!("[BUILD] ISO built: {}", self.iso_file().display());
        Ok(())
    }

    fn build_all(&self) -> Result<()> {
        println!("[BUILD] Building all components for {}...", self.arch);
        self.build_iso(false)?;
        println!("[BUILD] All components built successfully!");
        Ok(())
    }
}

/// Recursively copy a directory (kept for possible future use).
#[allow(dead_code)]
fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        
        if ty.is_dir() {
            copy_dir_all(&src_path, &dst_path)?;
        } else {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    
    Ok(())
}

fn copy_root_tree(source: &Path, destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_root_tree(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
