# Plan 9 Rust

A Rust operating system for modern hardware built around Plan 9's per-process namespaces, file services, and distributed computing model. AMD64 and AArch64 are the initial targets for physical hardware bring-up.

## Architecture

Each process uses a namespace group. Processes can share the group or copy it with `rfork`. `bind` rearranges names, and `mount` attaches a 9P file tree to the namespace. User programs access local files, devices, and services through the same file operations. `exportfs` serves a namespace over a local pipe or a network connection. Processes receive asynchronous Notes through the existing `notify`, `noted`, and `/proc` interfaces.

The kernel owns scheduling, address spaces, Note delivery, local IPC, device access, and namespace resolution. The current kernel also contains the RAM boot root, hardware drivers, and network stack. User processes run the `ramfs`, `exportfs`, and `rcpu` services. `ramfs` owns both file data and metadata in user space and communicates with clients using 9P over a local pipe. It exercises the same namespace interface used by remote file services.

All nine architectures share the kernel's scheduling, process groups, namespace, IPC, Note delivery, and 9P implementation. Platform code adapts the firmware handoff, page tables and TLB, traps, calling conventions, timers, and hardware drivers. The Plan9-rs ELF ABI is the application and service development interface. It uses common syscall numbers and semantics with the target's native calling convention. The regression suite retains 9P interoperability and selected 9front binaries. A complete legacy application environment is an optional compatibility project.

The project's ELF loader assigns each mapped page to one loadable segment. Linkers must lay out nonempty `PT_LOAD` segments so their virtual page ranges are disjoint at the target page size. This keeps segment contents and permissions intact when loading an image or changing its mappings.

## Supported Architectures

Plan 9 Rust boots through UEFI into `rc` on x86_64, IA32, AArch64, RISC-V 64, LoongArch64, and little-endian MIPS64 (Loongson 3A4000 on QEMU `loongson3-virt`). `x86` builds the 32-bit kernel and user programs. `x86-native`, `i386`, `i486`, `i586`, and `i686` select the same build. `x86-compat` uses IA32 firmware to start the AMD64 system.

SPARC64 (`sparc64`) and big-endian POWER64 (`power64`) boot the shared Rust kernel through Open Firmware and run `init` and `rc` in QEMU. SPARC64 uses OpenBIOS on `sun4u` and 8 KiB user pages. POWER64 uses SLOF on `pseries` and 4 KiB user pages. The Open Firmware builds use a serial console and a RAM root filesystem.

The PPC32 target (`ppc32`) uses big-endian PowerPC ELF32 for the Mac mini G4 A1103 with 256 MiB through 1 GiB of RAM. Its Open Firmware loader tests the G4 timebase, decrementer, user-mode system calls and 4 KiB hashed page permissions before starting the shared kernel. The kernel loads `init` from the RAM root and starts `rc` on the ESCC serial console. Apple Open Firmware boot media and device support on an A1103 remain unverified. [Rust target specification](source/powerpc-plan9.json) · [Hardware page table](source/crates/arch/src/power32/mmu.rs)

The boot menu uses UEFI Graphics Output Protocol (GOP). After exiting UEFI boot services, the kernel draws directly into the linear framebuffer handed over by the loader; it does not call GOP again. The x86_64, RISC-V, and LoongArch QEMU configurations use VGA devices. AArch64 uses `ramfb` and presents the same graphical console without relying on PC VGA text memory.

## Graphical Console Screenshots

These screenshots show `uname` running in the graphical `rc` console after booting each UEFI ISO in QEMU. The images are cropped to the console output for readability.

<table>
  <tr>
    <td align="center"><strong>x86_64</strong><br><img src="assets/uname-x86_64.png" alt="Graphical rc shell: uname prints Plan9 plan9rs 1.0 x86_64" width="360"></td>
    <td align="center"><strong>AArch64</strong><br><img src="assets/uname-aarch64.png" alt="Graphical rc shell: uname prints Plan9 plan9rs 1.0 aarch64" width="360"></td>
  </tr>
  <tr>
    <td align="center"><strong>RISC-V 64</strong><br><img src="assets/uname-riscv64.png" alt="Graphical rc shell: uname prints Plan9 plan9rs 1.0 riscv64" width="360"></td>
    <td align="center"><strong>LoongArch64</strong><br><img src="assets/uname-loongarch64.png" alt="Graphical rc shell: uname prints Plan9 plan9rs 1.0 loongarch64" width="360"></td>
  </tr>
</table>

## Build and Run

### Prerequisites

- The Rust toolchain in `source/rust-toolchain.toml` and the bare-metal targets `x86_64-unknown-none`, `aarch64-unknown-none`, `riscv64imac-unknown-none-elf`, and `loongarch64-unknown-none`.
- The additional loader targets `i686-unknown-uefi`, `x86_64-unknown-uefi`, `aarch64-unknown-uefi`, and `riscv64gc-unknown-none-elf`. The RISC-V kernel and user programs use the soft-float `riscv64imac` target, and the loader uses `riscv64gc`. LoongArch uses `loongarch64-unknown-none` for both.
- A host C toolchain and the cross compilers `aarch64-linux-gnu-gcc`, `riscv64-linux-gnu-gcc`, and `loongarch64-linux-gnu-gcc` for the corresponding kernel entry assembly.
- IA32, MIPS64EL, SPARC64, POWER64 and PPC32 use the in-tree `source/i686-plan9.json`, `source/mips64el-plan9.json`, `source/sparc64-plan9.json`, `source/powerpc64-plan9.json` and `source/powerpc-plan9.json` targets and the toolchain's `rust-src` component.
- GNU Make and the ISO packaging tools `xorriso`, `mkfs.vfat` (dosfstools), `mcopy` and `mmd` (mtools), and `cpio`.
- The matching `qemu-system-<arch>` binary and OVMF or EDK2 firmware. Override the firmware path with `UEFI_FW_<arch>` when it is not at a default location in `Makefile`. For split firmware images, also set `UEFI_VARS_<arch>`; the RISC-V launcher requires both images.
- Python 3 for the QEMU smoke test.

### Build the ISO

The Rust build tool in `source/build_tool` builds the kernel, init, command binaries, root filesystem, and EFI System Partition. The top-level Makefile selects the architecture and invokes the build tool or QEMU.

```bash
make ARCH=x86_64 iso
make ARCH=x86 iso
make ARCH=aarch64 iso
make ARCH=riscv64 iso
make ARCH=loongarch64 iso
make ARCH=mips64el iso
make check-all
```

Each ISO is written to `build/<arch>/plan9.iso`. The MIPS64EL build also leaves the bootable FAT32 ESP at `build/mips64el/esp.img`. `make check-all` checks the kernel, init, and user commands for the system targets and their available loaders, including the PPC32 kernel and Open Firmware loader.

The cross-check separately checks the kernel, init, ordinary commands, and the TLS and file service commands. Host Venti and plumber services use the server crate's default `std` feature. Freestanding `ramfs` and `exportfs` use its protocol core without `std`.

### Build outputs and host tools

| Runs on | Build or location | Contents |
| --- | --- | --- |
| UEFI guest | `make ARCH=<arch> iso` | Loader, kernel, `init`, root archive and freestanding commands under `/bin` and `/rc/bin`. The image includes `rc`, `ramfs`, `exportfs`, `rcpu`, networking and account commands. [Full install list](source/build_tool/src/main.rs#L301) |
| Open Firmware guest | `make ARCH=power64 ofboot` or `make ARCH=sparc64 ofboot` | Open Firmware ELF and root archive with `init`, `rc`, file services, CPU client and network commands. These ports use the serial console and a smaller command set. [Open Firmware install list](source/build_tool/src/main.rs#L811) |
| PPC32 Open Firmware | `make ARCH=ppc32 ofboot` | `build/ppc32/plan9-ofboot.elf` with the embedded ELF32 kernel and `build/ppc32/rootfs.cpio` with `init`, `rc` and user commands. |
| Build and service host | `source/build_tool` and the root Cargo workspace | Image builder, host command implementations and services including `rust-fossil`, `rust-venti`, `rust-plumber`, `rust-factotum` and `authsrv`. [Host command package](source/crates/userspace/Cargo.toml) · [Service package](source/crates/servers/Cargo.toml) |
| External test host or reference guest | plan9port installation or an upstream 9front image | Reference `rc`, Acid, authentication agents and native executables used by opt-in interoperability tests. |

UEFI boots offer a graphical console and a serial console. Open Firmware boots offer a serial console. The host Rio executable is a window-object demonstration. A guest Rio or Acme session with window input and per-window namespaces remains open. [Host Rio entry](source/crates/rio/src/main.rs)

### Boot in QEMU

```bash
make ARCH=x86_64 run          # Graphical window
make ARCH=x86 run            # Native 32-bit kernel and userspace
make ARCH=x86-compat run     # IA32 firmware starts the AMD64 system
make ARCH=aarch64 run-console # Interactive serial console
make ARCH=riscv64 run-serial  # Serial output in build/riscv64/serial.log
make ARCH=mips64el run-console SMP=4
```

The run targets rebuild and boot the selected image. The console opens native `rc` at `root@plan9:~$`. Run `help` or press Tab at an empty prompt to list commands visible on the current search path. A bare `cd` returns to the account's home directory. `ls` lists the current directory's entries without a `./` prefix.

For `ARCH=x86`, install the loader target with `rustup target add i686-unknown-uefi --toolchain nightly`. Make uses `curl`, `bzip2`, and `sha256sum` to fetch and verify the pinned IA32 OVMF code and variables images distributed with QEMU. Use `UEFI_FW_x86` and `UEFI_VARS_x86` to point to a local split firmware pair. The older `UEFI_FW_i386` and `UEFI_VARS_i386` names also work. The native target runs on `qemu-system-i386 -cpu qemu32`, and `$cputype` is `386`. The `x86-compat` launcher uses `qemu-system-x86_64`, requires long mode, NX, RDTSCP and 1 GiB pages, and sets `$cputype` to `amd64`.

On MIPS64EL, QEMU attaches the ESP as a VirtIO block device and loads `EFI/BOOT/BOOTMIPS.EFI` through the [Loongson community UEFI firmware](https://github.com/loongson-community/firmware-nonfree/tree/main/uefi/loongson3-virt). Make downloads the pinned `bios_loongson3.bin` and verifies its SHA-256 digest. Set `UEFI_FW_mips64el=/path/to/bios_loongson3.bin` to use an existing image. The launcher defaults to four CPUs and multi-threaded TCG. Set `SMP=1` for single-CPU debugging. Use the serial menu keys `1` for Terminal, `2` for verbose Terminal, or `3` for CPU server. Both serial input and the VirtIO keyboard work at the kernel shell.

The MIPS64EL kernel uses four-level software page tables to fill the CPU's TLB. Multiple CPUs run user processes in parallel and share a ticket lock for kernel entry. The hardware configuration documented here is the QEMU `loongson3-virt` machine.

### Shell startup

Run `bash --login` for the Bash-compatible shell, or set an account's login shell with `usermod -s /bin/bash glenda`. Bash login reads `/etc/profile`, then the regular files in `/etc/profile.d` in filename order, followed by the first readable user file among `~/.bash_profile`, `~/.bash_login`, and `~/.profile`. Interactive Bash also reads `~/.bashrc`. These files can use assignments such as `export EDITOR=ed`, `export PATH=/bin:/rc/bin:$HOME/bin`, and `unset EDITOR`. Exports are visible through `/env` and inherited by child commands. The Bash command implements a compatibility subset of shell syntax.

Interactive Bash recalls single-line commands with the Up and Down keys and saves them to `~/.bash_history` on exit. A new history file uses mode `0600`. Set `HISTFILE` in `~/.bashrc` to choose a different path. Unset it or set it to an empty string to disable the history file. `HISTSIZE` and `HISTFILESIZE` both default to 500 entries. This implementation caps history at 4096 entries and 96 KiB of command text. `HISTCONTROL` accepts colon-delimited `ignorespace`, `ignoredups`, `ignoreboth`, and `erasedups`. Use `history [n]` to list entries, `history -c` to clear the in-memory list, and `history -a`, `-r`, or `-w` to append session entries, read, or replace a history file. History survives a reboot when your home directory is on persistent storage.

Startup scripts can use Bash-style `if ...; then ...; elif ...; else ...; fi` with simple `test` and `[ ... ]` expressions.

Native `rc` reads `/rc/lib/login` and `$home/lib/profile` at login. It uses list-valued `$path` for command lookup. The OpenRC hostname service reads `/etc/conf.d/hostname` and supplies the system name through `#ec/sysname`.

### OpenRC services and power

PID 1 runs the `boot` and `default` runlevels before starting the console. The native service manager runs scripts in `/etc/init.d` using `rc`. Each receives `start` or `stop` as its first argument and the corresponding `/etc/conf.d/<name>` path as its second. A script can declare hard dependencies with `# need` and ordering constraints with `# after`. A hard dependency is started automatically. An ordering constraint applies when both services are being started. Runlevel entries under `/etc/runlevels/<level>` name scripts to start.

A service can declare `# check status` and implement a `status` action. Exit status 0 means healthy and 3 requests a restart. PID 1 checks started services about every ten seconds. Failed restarts can be retried at the next check. An explicit `rc-service stop` removes the service from monitoring.

```sh
rc-status
rc-update show
rc-update add sshd default
rc-service sshd start
rc-service sshd status
rc-service sshd restart
rc-service sshd stop
rc-update del sshd default
```

`shutdown -h now` and `poweroff` stop services in reverse start order, flush the active root disk, and request power-off. Use `reboot` or `shutdown -r now` to restart. The final power operation depends on the platform firmware. Service registration, configuration and generated SSH host keys survive reboot when stored on a persistent root disk. The native manager supports these OpenRC commands and uses Plan 9 service scripts. Alpine's shell-based service scripts require porting.

### Trusted randomness

`/dev/random` and `/dev/urandom` are read-only Plan 9 devices backed by the same kernel ChaCha20 CSPRNG. Once seeded, both stream random bytes without waiting for an entropy quota. If no trusted source has supplied a seed, reads fail with `i/o error`. SSH host-key generation, SSH connections and password setup require a seeded generator.

```sh
cat /dev/randomstat
/bin/aux/procsmoke random ready
```

`/dev/randomstat` reports `ready` or `unseeded` and the sources that have supplied a seed. The UEFI boot log names `EFI RNG` or `TPM2` when either is used. Supported sources are:

- UEFI `EFI_RNG_PROTOCOL`, with TPM 2.0 `GetRandom` over UEFI TCG2 as a fallback. On a physical system using this fallback, enable the discrete TPM or firmware TPM in setup and boot in UEFI mode. The firmware must expose TCG2 to the loader.
- CPU instructions on x86 (`RDSEED` or `RDRAND`) and AArch64 (`RNDRRS` or `RNDR`), when advertised by the CPU. The kernel attempts to refresh its seed from CPU or platform instructions after each MiB of output. POWER64 `pseries` can also provide `H_RANDOM`.
- A trusted Open Firmware `/chosen/rng-seed` or a modern PCI VirtIO RNG. `make run`, `make run-console` and `make run-serial` attach a host-backed VirtIO RNG by default on the QEMU launchers. Pass `QEMU_RNG=` to disable it for testing.

Firmware and VirtIO seed collection happens during boot. For an unseeded machine, check the CPU features and firmware setup, then reboot with a supported source. Timing, device identifiers and fixed boot seeds do not qualify as trusted entropy.

### SSH

Run `ipconfig dhcp` in the guest if its interface needs an address. When you connect to a new server from the local console, SSH displays its SHA256 host-key fingerprint before authentication. Compare it with the fingerprint obtained from the server administrator over a trusted channel, then enter `yes` or the full fingerprint. SSH saves the verified key to `~/.ssh/known_hosts` and continues with authentication. Changed and revoked host keys are rejected. For planned server key rotation, verify the replacement with the administrator before updating the entry.

Connect with `ssh user@host`, or run one command with `ssh ssh://user@host:2222 'uname -a'`. The client reads `~/.ssh/config` and `/etc/ssh/ssh_config`, in that order, with command-line options taking precedence. `-F` selects an alternate config file. Supported directives include `Host`, `HostName`, `User`, `Port`, `IdentityFile`, `UserKnownHostsFile`, `BatchMode`, `PasswordAuthentication`, `PubkeyAuthentication` and `StrictHostKeyChecking`. The default `StrictHostKeyChecking ask` prompts only on the local console outside batch mode. Set `StrictHostKeyChecking yes` to require a preinstalled key. To provision a verified key, add `host ssh-ed25519 <key>` to the trust file, using `[host]:port` for a non-default port. The client also reads existing OpenSSH hashed hostnames.

The client tries an unencrypted Ed25519 OpenSSH identity from `~/.ssh/id_ed25519` or the path given by `-i`. If key authentication cannot complete and the server accepts SSH password authentication, the client can prompt on the local console with echo disabled. Use `-o 'BatchMode=yes'` for unattended connections. Redirected input is reserved for the remote command.

Run `sshd -K` in the guest to create or display its public host key, add that key to the client's trusted host list, and start the service with `rc-service sshd start`. `/etc/ssh/sshd_config` accepts a single `ListenAddress`, `Port`, `HostKey`, `PasswordAuthentication`, `PubkeyAuthentication` and `PermitRootLogin no`. A configured `HostKey` points to an unencrypted Ed25519 OpenSSH private key. For the default public-key authentication, install the client's public key in `/etc/ssh/authorized_keys/glenda`. To also accept passwords, run `passwd glenda`, set `PasswordAuthentication yes` in `/etc/ssh/sshd_config`, and run `rc-service sshd restart`. Inbound login uses the authenticated non-root account's home directory and shell.

For local QEMU testing, add a loopback port forward.

```bash
make ARCH=x86_64 run-console \
    QEMU_NET_OPTIONS=,hostfwd=tcp:127.0.0.1:2222-:22
ssh -p 2222 glenda@127.0.0.1
```

SSH supports interactive shell sessions, remote commands, stdin, stderr and exit status. The client uses the Plan 9 console dimensions and defaults to `TERM=xterm-256color` on the framebuffer console. Set `TERM` in the local shell to select a terminfo entry explicitly. On a serial-only system with no `TERM` set, the client uses `vt100` and an 80-by-24 grid.

The framebuffer console renders ANSI 16-color, indexed 256-color and 24-bit RGB text and backgrounds. It supports cursor visibility, alternate-screen restore, scroll regions, DEC line drawing and application cursor keys for full-screen programs such as those using curses. Applications that check `COLORTERM` before emitting RGB can set `COLORTERM=truecolor` in the remote shell.

Incoming interactive sessions use pipes and offer limited terminal control. The image ships `scp`, `sftp`, `ssh-keygen`, `ssh-copy-id`, `ssh-agent` and `ssh-add` under `/usr/bin`, and `sshd` under `/usr/sbin`. The server provides an SFTP v3 subsystem at `/usr/libexec/sftp-server`.

The native client and server use Sunset over Plan 9's `/net`. The Cargo dependency is pinned to `bf8dd1f0691a7ad489532121f7dec6150a1313ef` under the 0BSD license. [Sunset source](https://github.com/mkj/sunset/tree/bf8dd1f0691a7ad489532121f7dec6150a1313ef) · [License](https://github.com/mkj/sunset/blob/bf8dd1f0691a7ad489532121f7dec6150a1313ef/LICENSE)

The client adapts the destination parsing and connection options from the `openssh-rust/openssh` 0.11.6 session builder under MIT or Apache-2.0. The native transport uses Sunset. The upstream Tokio client API and ControlMaster socket are outside the current port. [Source and licenses](source/crates/cmd/src/bin/ssh/openssh/SOURCE.md)

### IA32 boot probe and Open Firmware tests

```bash
make ARCH=x86-probe boot-smoke
make ARCH=sparc64 ofboot-smoke
make ARCH=power64 ofboot-smoke
```

The standalone IA32 probe boots an ELF32 image through `BOOTIA32.EFI` under `qemu-system-i386 -cpu qemu32`. After `ExitBootServices`, it reports conventional RAM below 4 GiB over COM1, enables non-PAE paging, and verifies repeated PIT interrupts. It then creates a separate address space and enters ring 3. The probe verifies a return from `int 0x40`, rejects access to supervisor memory and writes to read-only code, and faults on an unmapped stack guard page. The ISO is `build/x86-probe/plan9.iso`.

The SPARC64 and POWER64 Open Firmware loader aligns the usable RAM ranges, reserves the loader, stack and initial archive, and verifies the big-endian `init` and `rc` ELFs. The smoke test reads the boot-information block from guest physical memory and checks firmware page claim and release, the hardware clock, and the serial console. After handoff it checks `init`, `rc`, `uname`, redirection, a 3,000-line pipeline, user memory permissions, asynchronous notes and timer preemption, debugger writes to child executable pages, and floating-point state across fork and exec. SPARC64 also tests isolation of invalid user register-window spill addresses. `ofboot` builds `build/<arch>/plan9-ofboot.elf` and `build/<arch>/rootfs.cpio` for these two ports with nightly `rust-src` and `rust-lld`. The tests require the corresponding QEMU binary and firmware files.

The PPC32 smoke test uses `qemu-system-ppc`, the `mac99,via=pmu` machine, a 7447A CPU and OpenBIOS. It compares firmware-reported installed RAM with QEMU's configured capacity and records the firmware-available byte count in `build/ppc32/ofboot-<MiB>-serial.log`. The probe restores firmware exception vectors and translations after checking read-only code, non-executable data, a supervisor page and an unmapped guard page from user mode. The test reads the handoff from guest RAM and reaches the `rc` prompt. It exercises file I/O, user address spaces, syscall buffer validation, asynchronous notes, executable text patches and floating-point state across `fork` and `exec`. The emulator presents a PowerMac3,1 device tree. A1103's Apple Open Firmware boot media and device drivers require testing on the physical Mac mini G4.

```bash
make ARCH=ppc32 run-console MEM=256
make ARCH=ppc32 memory-matrix
make ARCH=ppc32 MEM=512 mount-smoke
make ARCH=ppc32 MEM=512 init-recovery-smoke
make ARCH=ppc32 MEM=512 kernel-test
make ARCH=ppc32 MEM=512 rootdisk-smoke
make ARCH=ppc32 MEM=512 panic-smoke
```

On PPC32, `mount-smoke` uses Clang to build the static SDK and `PT_INTERP` fixtures. It checks local 9P over a pipe with user-space `exportfs` and `ramfs`, and verifies registers and stack bytes in a user process crash snapshot. `init-recovery-smoke` also checks recovery from page-frame exhaustion at 256 and 512 MiB.

### Memory capacity tests

The QEMU launch targets default to 512 MiB and require at least 512 MiB on 64-bit ports. The POWER64 and SPARC64 loaders check installed RAM using the Open Firmware memory device. The UEFI loader uses a usable SMBIOS memory-device table or, on MIPS64EL, the validated QEMU `fw_cfg` RAM-size field. When both sources are unavailable, the UEFI memory map must account for at least 512 MiB of volatile RAM. `memory-matrix` boots each 64-bit port and the IA32-to-AMD64 compatibility entry at 512 MiB and at 1, 2, 4 and 8 GiB. It checks discovered RAM, initial free pages and user-space segment operations, with a separate serial log for each size.

```bash
make ARCH=aarch64 memory-matrix
make ARCH=sparc64 memory-matrix
```

The SPARC64 8 GiB test builds a pinned OpenBIOS image with a larger memory-management arena. Building it requires `curl`, `patch`, `gcc-sparc64-linux-gnu`, `fcode-utils` and `xsltproc` on Debian or Ubuntu. The image is cached at `build/firmware/openbios-sparc64.elf`. Use `OF_BIOS_sparc64=/path/to/openbios-sparc64.elf` to select an existing image. [Firmware build script](scripts/build-sparc64-firmware.sh)

`FRAME_PRESSURE=1 memory-smoke` runs on the seven 64-bit ports, native IA32 and the IA32-to-AMD64 compatibility entry at 512 MiB, and on PPC32 at 256 MiB. It fills the page-frame pool through an anonymous segment and checks `fork` and `exec` failure at exhaustion. A 9P test peer also tries to fault in its attach buffer and reports the resulting allocation failure. The test checks that the failed attach preserves the local mountpoint and releases its transport. It then returns 4 MiB of frames to exercise a successful `exportfs` attach, read and unmount. A second run checks that process exit restores the same allocation capacity. The smoke test writes a separate pressure serial log.

```bash
make ARCH=x86_64 MEM=512 FRAME_PRESSURE=1 memory-smoke
make ARCH=aarch64 MEM=512 FRAME_PRESSURE=1 memory-smoke
make ARCH=x86 MEM=512 FRAME_PRESSURE=1 memory-smoke
make ARCH=ppc32 MEM=256 FRAME_PRESSURE=1 memory-smoke
```

`/dev/smpstat` reports `ready_dispatches`, cumulative `ready_wait_ms` and `ready_max_wait_ms` since boot. The wait runs from a user process becoming runnable until the kernel dispatches it, including waits for EDF eligibility. Measurements use the port's millisecond clock. Native IA32, AMD64, AArch64, MIPS64EL, RISC-V64, LoongArch64 and POWER64 also report kernel-lock contention and can run `make ARCH=<arch> MEM=512 SMP=4 STRESS_SECONDS=60 smp-stress`.

RISC-V64 and LoongArch64 support up to 16 CPUs on QEMU `virt`. RISC-V64 starts secondary harts through OpenSBI HSM. LoongArch64 starts them through the EDK2 mailbox and IPI handoff. POWER64 starts secondary CPUs through RTAS on QEMU `pseries`. The stress target checks CPU affinity, remote process control, shared-page invalidation and threads on every secondary CPU. `/dev/smpstat` reports the CPU serving the read, the online CPU count and the port's TLB invalidation statistics. Set `SMP` to select the CPU count on SMP-capable launch targets.

PPC32 starts secondary e500 cores through the Freescale ePAPR spin table. Use `make ARCH=ppc32 MEM=256 SMP=4 smp-stress` on QEMU `ppce500` and `make ARCH=ppc32 MEM=256 SMP=4 booke-swap-smoke` for paging. `mac99` runs on one CPU.

SPARC64 `sun4u` runs on one CPU. The T1 port starts additional sun4v CPUs through OpenBoot. The smoke check needs a sun4v simulator with multi-CPU `niagara` support, its matching firmware directory and the `sparc64-linux-gnu` binutils.

```bash
make ARCH=sparc64 SMP=4 t1-smoke T1_SIMULATOR=/path/to/qemu-system-sparc64 T1_FIRMWARE=/path/to/hwconf
```

### Virtual memory and paging disks

Ordinary `fork` shares resident private pages and copies them on the first write. It still allocates page tables and mapping metadata. SPARC64 copies register-window stack pages at fork and keeps them resident. ELF `brk(0)` returns the current break. Growing the break makes zero-filled anonymous pages available on demand. Shrinking it unmaps discarded whole pages and releases their frames or swap slots.

ELF `segattach` accepts `fd = -1` for anonymous segments. A readable descriptor for a regular file on the RAM root or local disk filesystem maps the file from offset zero. Data and BSS attachments are private and read as zero beyond EOF. Shared attachments share cached pages across aliases. A read-write descriptor enables shared writes on the RAM root and writable FAT32. Writeback covers bytes within the existing file length. Use `segflush` to write pending shared changes explicitly. On the RAM root and FAT32, existing mappings keep a file alive after unlink, including pages that have yet to fault in.

Create a dedicated paging disk and attach it before boot. The kernel reserves the whole disk using its `PLAN9SWAP1` header. The scheduler checks for low free-frame counts at safe points, and the fault handler can reclaim a page and retry a failed allocation. Paging disk I/O is synchronous. The following commands attach a paging disk on AMD64.

```bash
python3 scripts/disk_image.py create swap swap.img 512
make ARCH=x86_64 run-console SMP=4 QEMU_STORAGE='-drive if=none,id=swap,file=swap.img,format=raw -device nvme,drive=swap,serial=plan9-swap'
```

`make ARCH=<arch> swap-smoke` provisions a disposable paging disk and exercises eviction, page-in, slot reuse, COW, ELF heap resizing, file mappings and threads. Use `MEM=256` for the PPC32 Mac mini G4 test.

### Login environment

`init` starts `rc -l`. The Rust shell runs `/rc/lib/login`, which sources `/rc/bin/termrc` for terminal boots and `/rc/bin/cpurc` for CPU boots. CPU startup sources `/rc/bin/cpurc.local` and `/cfg/$sysname/cpurc` when present. The login shell changes to the account's home and sources `$home/lib/profile` if present. Native Plan 9 `rc` starts with `/rc/lib/rcmain` and uses the same login script. The image includes profiles for `/usr/root` and `/usr/glenda`. Use `path=(. /bin)` to set the command search path and `env` or `ls /env` to view the current environment.

To start a local password-authenticated session from the guest console, run `auth/login glenda`. If the account has no password yet, first provision it as the host owner with `passwd glenda`. Enter the password at the prompt, not on the command line. A successful login starts a new shell with the target user's environment and namespace; `exit` returns to the original shell. This command uses the local account database, not a network authentication server. On a disposable image, `make ARCH=x86_64 password-smoke` checks password provisioning, authentication failure, and isolation from the caller's namespace and environment.

Plan 9 environment variables are files in `/env`. `rc` stores lists as NUL-terminated words. A plain `fork` shares the environment group. In `rc`, `rfork e` copies the current group into a private one, and `rfork E` replaces it with an empty group. The machine-wide environment `#ec` is readable by all users and writable by the host owner.

`rfork m` restricts new mounts and direct `#` device attachments in the namespace. The pipe, descriptor, environment, console and process devices remain available. Existing namespace bindings remain accessible, and the restriction is inherited when copying or replacing the namespace.

The `#d` device lists a data entry and a `ctl` entry for each open descriptor. Opening a data entry shares the original channel and file offset. Reading a `ctl` entry reports the current descriptor's access mode, device, Qid, I/O unit, offset and path. For example, `cat '#d/7ctl' <[7]/dev/cons` inspects the descriptor created by the redirection. The read-only `/proc/<pid>/fd` file reports the target process's working directory followed by its open descriptors in the same format. Both UEFI and Open Firmware boot tests exercise these interfaces, including reading a process's own report.

### Private user-space EXT4 volumes

`ramfs` serves a private EXT4 image over 9P. Create a local file with mode `0600` for the volume, then start the supervisor in the namespace that needs the mount.

```rc
rfork n
mkdir /tmp/volume
touch /usr/root/volume.ext4
chmod 600 /usr/root/volume.ext4
ramfs /srv/myvolume /tmp/volume /usr/root/volume.ext4 &
```

The supervisor reserves the service name exclusively and publishes the transport after a successful 9P attach. It then prints the worker PID. One service can own a backing file at a time. Use `-u account` to run the supervisor and worker as a selected account, with that account owning the backing file and able to reach the mountpoint. Repeat `-d /srv/name` for each dependency that the account can open read-write. The dependent starts once all providers are published. If a provider disappears or is replaced, the supervisor withdraws its publication, closes the old session and waits for the dependencies before restarting. Reopen files after a worker restarts.

Use `ramfs -s backing-file` when a separate supervisor supplies the bidirectional 9P transport on standard input and output. Attaches use the service identity. The previous `ramfs mountpoint` and `ramfs -r` commands have been removed.

An empty backing file becomes a 512 KiB EXT4 image. The service reopens images in this profile, with one block group, no journal, up to 64 files and directories below the root, 120 bytes per name, 32 KiB per file, and 48 simultaneous fids. Append-only mode is supported. Remove-on-close and exclusive file mode are unavailable in these volumes. The service can migrate a valid legacy `P9RAMFS1` file in place if its contents and metadata fit. An unreadable or unsupported backing file is left intact.

A 9P mutation is saved to the backing file before the reply. The backing file lives on the local root. Run `rootsync` on a configured root checkpoint disk to preserve the image across a guest reboot. Standard host tools such as `e2fsck -fn` and `debugfs` can inspect a copy of the volume.

`make ARCH=x86_64 MEM=512 SMP=4 init-recovery-smoke` checks PID 1 recovery under page-frame exhaustion and service generation replacement. Set `PLAN9_INIT_RECOVERY_HEAP_FAULT=1` and use a separate `BUILD_DIR` to inject heap allocation failures during PID 1 preparation and on the replacement's first fork. The combined test uses 512 MiB with at least two vCPUs on SMP platforms. Use 256 MiB for single-core PPC32 mac99 and 512 MiB for single-core SPARC64 sun4u. For RISC-V64 and LoongArch64, pass `QEMU_EXTRA_NETWORK='-smp 4'` to configure four vCPUs.

### Standard data disks

Create a new data disk on the host. The default format is EXT4. Use `--format ntfs`, `--format fat32`, `--format ufs1`, or `--format ufs2` to select another format.

```sh
python3 scripts/disk_image.py data data.img 64
```

Attach the whole filesystem image as a block device. In the guest, use `ls /dev/sd` to find its unit number, then read the volume directly or bind it into the namespace.

```rc
rfork n
mkdir /tmp/data
bind '#f/sd0' /tmp/data
ls /tmp/data
```

`#f/sdN` supports read-only access to EXT2/3/4, NTFS, FAT32, and little- or big-endian BSD UFS1/UFS2 on whole-volume disks. It also recognizes XFS. The EXT reader handles sparse files and extent indexes on supported clean volumes. NTFS support is limited to the reader's MFT scan and supported attributes. For the four standard data formats, `make ARCH=<arch> filesystem-smoke` uses images produced by e2fsprogs, ntfs-3g, dosfstools/mtools and BSD makefs. The boot root still uses the CPIO archive and the optional `P9ROOT1` checkpoint disk.

For writable FAT32 storage, create an image with `python3 scripts/disk_image.py data fat32.img 64 --format fat32` on the host. Attach it as a whole-volume disk and bind its writable view as UID 0. Substitute the unit listed by `ls /dev/sd`.

```rc
rfork n
mkdir /tmp/fat
bind -c '#fsd0,rw' /tmp/fat
mkdir /tmp/fat/docs
echo hello > /tmp/fat/docs/message
cat /tmp/fat/docs/message
chmod 555 /tmp/fat/docs/message
unmount /tmp/fat
```

The FAT32 driver supports byte-offset writes, grow and truncate, directory creation and deletion, same-directory rename via `wstat`, and case-insensitive lookup by long name or 8.3 alias. `mv old-path new-path` can move files and directories between directories on the same writable volume. It keeps open handles valid and requires the destination name to be free. A directory cannot be moved inside itself. Each successful mutation flushes the volume. A writable attachment reserves the unit against raw writes for the current boot. When an I/O error interrupts a mutation, the driver attempts to restore the original sectors and flush the restored state. A failed restoration disables further writes. Use `fsck.fat` on the host before returning a dirty volume to writable use.

Existing 8.3 names use OEM code page 437 by default. On the first access to a FAT32 disk, UID 0 can select CP437, CP720, CP737, CP770–CP775, CP848, CP850–CP852, CP855–CP858, CP860–CP869, CP874, CP932, CP936, CP949, CP950, CP1006, CP1046, CP1125, CP1133, CP1161, or CP1162. For example, `bind -c '#fsd0,rw,cp932' /tmp/fat` uses the Shift_JIS mapping. The double-byte options use the encoding_rs Shift_JIS, GBK, EUC-KR and Big5 mappings. Later attachments inherit the disk’s code page for that boot and reject a conflicting explicit choice. The driver preserves the on-disk short-name case flags. New names with non-ASCII characters use UTF-16 long-name entries and an ASCII 8.3 alias.

FAT32 stores the read-only attribute. Plan9-rs projects entries as UID/GID 0 with mode `0755` or `0555`. `chmod 555` sets the attribute and `chmod 755` clears it. Compatible guest executables can run from the volume. Add `,noexec` to either view to disable execution through that attachment, for example `bind '#fsd0,noexec' /tmp/fat`. The driver stages up to 2 MiB of sectors per mutation, including allocation metadata and zero-filled gaps. Use successive writes for larger files.

Set `FAT32_STRESS_SECONDS=60` on `filesystem-smoke` to have four guest processes repeatedly create, move, read and delete files on the same volume before the reboot and consistency checks. AMD64 and AArch64 use `SMP` virtual CPUs for this run.

## QEMU Smoke Tests

```bash
make ARCH=x86_64 kernel-test
make ARCH=aarch64 kernel-test
```

`kernel-test` builds a separate boot image with the pinned Rust toolchain and runs freestanding kernel tests inside QEMU. Missing results, a panic, or a timeout fail the target. CI defines the target for all nine ports and uploads the serial logs from `build/<arch>/kernel-test/serial.log`.

```bash
for arch in x86 x86_64 aarch64 riscv64 loongarch64 mips64el; do
    make ARCH="$arch" boot-smoke || break
done
make ARCH=x86_64 mount-smoke
make ARCH=aarch64 mount-smoke
```

The test uses QEMU Machine Protocol (QMP) to inspect the GOP boot menu and run `uname` and `help` using the kernel's graphical keyboard. It selects the verbose boot entry over serial on MIPS64EL and with the firmware keyboard on the other targets. It checks the architecture string, the complete help listing, argument handling in `echo`, and the restart of `rc` after `exit`.

The serial log is written to `build/<arch>/smoke-serial.log`. The four framebuffer captures are `smoke-menu.ppm`, `smoke-shell.ppm`, `smoke-uname.ppm`, and `smoke-help.ppm` in the same directory. The README images come from the `smoke-uname.ppm` captures.

`boot-smoke` and the SPARC64 and POWER64 `ofboot-smoke` runs exercise ELF threads, CPU affinity, debugger stop during a blocking syscall, retired `/proc` descriptors, Note groups, Channel/ALT, rendezvous, and semaphores. A child uses `rfork(RFNAMEG)` to isolate its namespace, mounts user-space `exportfs` over a pipe, binds it at a second path, and checks file creation, read/write, isolation from the parent, and teardown. [Validation matrix](reports/problems-v2.md#八架构验证)

ELF threads share the process's page-table root, start on separate caller-provided stacks, and publish one consumable exit status to `threadwait`. The `/proc` `private` control applies to every member and is inherited by new threads. ELF segment changes apply to the whole address space. Detaching, freeing or shrinking a live thread stack returns `Ebusy`. While a peer shares the address space, `exec` and changes of credentials return `Ebusy`, and `/proc/<pid>/mem` rejects debugger writes. `rfork(RFMEM)` creates a distinct process with its own page-table root and stack and shares the designated data and segments.

`boot-smoke` also exercises `rc` expansion, functions, here-documents, redirection, pipeline scope, exit strings and executable `#!` scripts. Its process checks cover `/proc/<pid>/ctl` debugger stops, reads of the executable image, writes to stopped processes' private text, floating-point register inheritance and isolation, `hang`, `NSAVE` and `NRSTR`, `alarm`, and note-group delivery after the group leader exits. It checks shared exit records, orphan and `RFNOWAIT` cleanup, descriptor groups, and `ORCLOSE` cleanup of `/srv`. The single-CPU EDF tests cover admission, budget exhaustion, release, deadline ordering, `extra` and `deadlinenotes` at 10 ms resolution.

### PCI xHCI USB devices

The PCI xHCI driver takes firmware ownership, configures DMA command, transfer and event rings, and enumerates devices using root-port protocol capabilities. `cat /dev/usb/ctl` reports status. Run `echo probe > /dev/usb/ctl` to rescan root ports and downstream ports on USB 2.0 and SuperSpeed hubs. High-speed hubs that accept the multi-TT alternate setting use per-port transaction translators for downstream full- and low-speed devices. SuperSpeedPlus hubs use extended port status and BOS sublink attributes to distinguish Gen 2×1, Gen 1×2 and Gen 2×2. Each `/dev/usb/<port>/ctl` identifies the device, `desc` returns its binary descriptors, and `hid` returns 8-byte boot keyboard or 3-byte boot mouse reports.

SCSI transparent Bulk-Only disks expose LUN 0 as `/dev/usb/<port>/data` and further units as `data1`, `data2`, and so on. Read `ctl` for LUN 0 or `ctlN` for LUN N to check capacity, 512–4096-byte logical sector size, and write protection. Raw I/O requires root, writes must be sector-aligned, and each operation transfers at most one 4 KiB DMA page. Write `sync` to the corresponding control file after writing and before unplugging. Use `echo probe > /dev/usb/ctl` to re-enumerate after a transport failure or media change.

USB serial devices expose a root-only binary stream at `/dev/usb/<port>/serial`. The driver supports single-port full-speed FTDI devices with USB ID `0403:6001` and device release `0400` or `0600`, CDC ACM devices with a Union descriptor linking separate control and bulk data interfaces, and single-port full- or high-speed Silicon Labs CP210x devices with IDs `10c4:ea60` and `10c4:ea61`. The initial settings are 9600 baud, 8 data bits, no parity and 1 stop bit. Write `baud 115200` to `serialctl` to change the rate. A read without data returns `Eagain` while an input transfer is pending. Writes larger than 4 KiB can return a short count.

Run `make ARCH=<arch> xhci-smoke` on AMD64, AArch64, RISC-V64, LoongArch64, MIPS64EL, POWER64 or SPARC64 to check two PCI controllers, DMA, ring wraparound, keyboard and mouse reports, directly connected SuperSpeed storage, independent writable and write-protected LUNs, flush, data persistence, FTDI serial duplex transfers and hotplug through two nested full-speed hubs. A root port number is `root_port + 256 * controller_index`. Downstream devices add `route << 32`, where successive four-bit fields from least significant to most significant hold the hub port numbers. A disconnected device's open descriptors cannot access its replacement. The driver polls events. High-speed hub transaction translation and downstream enumeration on 5 Gbps and SuperSpeedPlus hubs still need hardware validation. USB Attached SCSI, xHCI interrupts and other USB classes remain open.

For physical acceptance, boot the AMD64 ISO through UEFI from disposable media without attaching a writable production disk. Record the machine model, firmware revision and PCI IDs alongside the boot log. Verify enumeration and changing `hid` reports for a directly attached keyboard and mouse. Use a separately identified disposable USB disk to verify capacity, readback, flush, and data persistence after unplug and reconnect. Confirm that the old open descriptor cannot read the replacement device. On a supported wired NIC, record link, DHCP and sustained bidirectional transfer on an isolated network and repeat after a cable reconnect. QEMU results do not satisfy these checks.

### Native Plan 9 executables

```bash
make ARCH=x86 native-abi-smoke
make ARCH=x86_64 native-abi-smoke
make ARCH=aarch64 native-abi-smoke
make ARCH=riscv64 native-abi-smoke
make ARCH=mips64el native-abi-smoke
make ARCH=sparc64 native-abi-smoke
make ARCH=power64 native-abi-smoke
```

These tests assemble and link architecture-specific fixtures for native `a.out` loading, invalid image rejection, `argc`/`argv`, `Tos`, and exec back into a project ELF command. The exact syscall coverage varies by fixture. The UEFI tests serve the fixtures over 9P and write to `build/<arch>/native-abi-serial.log`. The Open Firmware tests add the fixtures to a temporary boot archive and write to `build/<arch>/ofboot-serial.log`. Project ELF checks cover rendezvous value exchange, `RFREND`, semaphore counters and timeouts, and note interruption.

The IA32, AMD64, AArch64, SPARC64 and POWER64 fixtures check the legacy 112-byte `_WAIT` result. The AMD64 fixture also checks `_ERRSTR`, legacy stat records, descriptor names through a mounted alias, seek offsets and errors, and the recompile diagnostics from `_WSTAT` and `_FWSTAT`. It tests `#d` descriptor reopening and shared offsets, `#d/<fd>ctl` inspection after descriptor closure and reuse, invalid and overlong `exits` strings, named failure messages through legacy `_WAIT`, `await` and `/proc/<pid>/wait`, and the distinction between 32-bit arguments and 64-bit stack slots. The AArch64 fixture negotiates 9P with `FVERSION`, mounts the resulting session with legacy `_MOUNT`, and exposes a remote file through the shared namespace.

Add `NATIVE_PLAN9_ECHO=/absolute/path/to/echo` to run an unmodified binary for the selected architecture. The IA32, AMD64 and AArch64 `/bin/echo` binaries from the 9front 12180 release images have passed. The RISC-V64, MIPS64EL, SPARC64 and POWER64 results use the assembly fixtures under `scripts/`; they do not establish compatibility with a full upstream userland.

For AMD64, set `NATIVE_PLAN9_UTILITIES=/absolute/path/to/directory` with native `cat`, `ls`, `pwd`, and `rc` executables from the same release. The test exercises 9P file and directory reads, `/proc/1/fd`, the working directory, and native `rc` startup, pipes, redirection, script arguments, standard input, and textual exit status.

The pipe checks exercise full-duplex `pipe()` and `#|`, separate device attachments, duplicate descriptors, buffered reads after peer closure, EOF, reopening mounted endpoints, note interruption, and backpressure with 64 KiB atomic writes. `wstat` and `fwstat` on either endpoint set the flow control limit for both directions. The default is 256 KiB. The `errstr` check covers process-local error strings, UTF-8 truncation, blocking syscall failures, and preservation of the error string after a successful wait for a child with a negative exit status.

`mount-smoke` publishes connected channels through `/srv`, closes the original descriptors, and mounts a 9P2000 test server. TCP and local pipe mounts share asynchronous version negotiation, authentication and attach. They multiplex path walks, fid clones, regular-file I/O, directory reads, metadata, and `chmod` and `chown`. `exec` reads an image or script from the mount and installs the new address space when its process resumes. The TCP test reorders replies, overlaps a union directory read with another request, and checks fid cleanup after `Rflush`. It also interrupts a remote mount target's `Twalk`, then retries the mount and opens a file through it. The pipe test reorders authentication and read replies, runs a script and interpreter from the same mount, and checks that an interrupted `exec` flushes its read before clunking the fid and returning to the old program. See `build/<arch>/mount-serial.log` and `build/<arch>/smoke-serial.log`.

`make ARCH=x86_64 ac97-smoke` tests the Intel ICH AC'97 controller in QEMU, including PCI interrupts, DMA playback and capture, sample verification, and 44.1/48 kHz operation. The current driver uses bounded DMA batches. Physical AC'97 hardware has not been verified.

`make ARCH=<arch> aan-smoke` checks replay, ordered delivery, send-window progress, and a second disconnect during reliable shutdown. It supports AMD64, AArch64, RISC-V64, LoongArch64, MIPS64EL, POWER64, and SPARC64. Add `NATIVE_AAN_ISO=/path/to/9front.amd64.iso` to exercise bidirectional reconnect against a separate native AMD64 9front guest. The reliable shutdown handshake is covered by the default test.

Build the host test agents with `cargo build --locked -p plan9-userspace --bin authsrv --bin rust-factotum`, then run `make ARCH=<arch> tls-smoke` on the same targets. The guest runs `tlsclient`, `tlssrv`, `rconnect`, `rcpu`, and `exportfs`. The test checks dp9ik authentication, wrong-key rejection, remote exit status, export filters, and resuming the same remote process after cutting its AAN transport. The test mounts the host factotum into the guest over 9P.

`make ARCH=<arch> rc-diff RC_REFERENCE=/path/to/plan9port/bin/rc` compares stdout and success/failure for 138 cases against plan9port `rc -Y`. Cases cover subscript and expansion order, word adjacency, control-flow syntax, globbing, quoting, redirection and explicit backquote separators, including empty and Unicode separators.

Noninteractive `rc` executes complete commands as it reads them, preserving multiline constructs and here-documents without buffering the entire script. Script input descriptors use `OCEXEC`. The smoke test checks that successful `exec` closes marked descriptors and preserves their unmarked duplicates, ordinary descriptors, and the parent's separate descriptor table. A failed `exec` leaves marked descriptors open.

### C system library

Run `make ARCH=<arch> c-sdk` to build `plan9_sys.h`, `libplan9sys.a` and the versioned ELF `libplan9sys.so.1` under `build/<arch>/c-sdk/`. The `libplan9sys.so` symlink supports link-time lookup with `-lplan9sys`. The library exports the `PLAN9_SYS_1` symbols for process IDs and basic file I/O. It uses the Plan9-rs system calls and returns negative error codes.

Compile C for the chosen port's ELF calling convention. Link `libplan9sys.a` for a static freestanding executable, or link a PIE against `libplan9sys.so` with `--dynamic-linker /lib/ld-plan9.so.1 --hash-style=gnu -z now`. Use `--hash-style=sysv` on MIPS64EL. Keep the entry point freestanding and use the target's linker flags from the fixture build. Boot images install the shared library as `/lib/libplan9sys.so.1`. `make ARCH=<arch> mount-smoke` runs the static C probe, a PIE with a user-space test interpreter, and a C PIE that calls the installed shared library. Set `PLAN9_CLANG` to select Clang. The SPARC64 PIE fixtures also require GNU `sparc64-linux-gnu-ld`.

Each QEMU CI job packages the tested SDK as `plan9-c-sdk-<arch>.tar.gz`, including the shared-library symlink. The probes and their build script give external programs a starting point for the target calling conventions. [Static C example](source/tests/elf-abi/c_probe.c) · [C PIE with a user-space interpreter](source/tests/elf-abi/interp_main.c) · [Shared-library C PIE](source/tests/elf-abi/dynamic_main.c) · [Target and linker flags](source/tests/elf-abi/build.rs)

### ELF execution contract

All ports use the shared Plan9-rs syscall table and the target's ELF word size and byte order. The user page size is 4 KiB on eight ports and 8 KiB on SPARC64. Keep every populated `PT_LOAD` on pages disjoint from the other segments and keep writable and executable segments separate. The entry point must lie in an executable load segment. [Syscall ABI](source/crates/elf-abi/src/lib.rs) · [Image parser](source/crates/elf-abi/src/image.rs)

For a program with `PT_INTERP`, use a NUL-terminated absolute interpreter path in the guest namespace. Both images need execute permission. Link a PIE from virtual address zero and keep its program header table in a file-backed load segment. The kernel places the PIE at the port's `USER_BASE`. The interpreter window starts 256 MiB above that base on the other eight ports. On PPC32, executable mappings for the main image fit in `0x40000000..0x48000000`, and the interpreter uses `0x48000000..0x50000000`. Non-executable mappings start at `0x50000000` for the main image and `0x58000000` for the interpreter, below the user stack. An `ET_DYN` interpreter receives the start of its executable window as its load bias. An `ET_EXEC` interpreter uses fixed addresses. The native-width initial stack supplies `argc`, `argv`, `envp`, `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE`, and `AT_ENTRY`. Execution begins at the interpreter's entry point. [Address windows](source/crates/kernel/src/userelf.rs) · [Execution and stack setup](source/crates/kernel/src/syscall.rs)

The reserved `PT_INTERP` values `/lib/ld-plan9.so.1` and `/lib/ld-plan9-init.so.1` select the kernel's eager linker. It resolves `DT_NEEDED` under `/lib` in the caller's namespace, checks each library's `DT_SONAME`, and resolves versioned ELF symbols before entering the main program. It accepts up to four shared objects of at most 8 MiB each, subject to the per-process segment limit. The linker accepts SysV and GNU symbol hash tables and applies a port-specific set of data, relative, and GOT relocations. It enforces `PT_GNU_RELRO` on complete pages when it publishes the relocated image. Lazy binding, `dlopen`, dynamic TLS and IFUNC remain outside this ABI subset. For other interpreter paths the user-space interpreter supplies relocation and dependency semantics. [ELF linker](source/crates/elf-abi/src/dynamic.rs) · [Native Plan 9 executables](#native-plan-9-executables)

A program with ELF constructors or destructors uses `/lib/ld-plan9-init.so.1`. Its entry point calls `plan9_run_initializers` before invoking `main` and `plan9_run_finalizers` after `main` returns, passing the original stack pointer to both hooks. `AT_PLAN9_INIT` and `AT_PLAN9_FINI` each publish up to 128 relocated function addresses. The main executable's `DT_PREINIT_ARRAY` runs first. Dependencies initialize before their callers, with `DT_INIT` followed by `DT_INIT_ARRAY` for each object. Finalization visits objects in reverse order, running each `DT_FINI_ARRAY` in reverse before `DT_FINI`. The C probe exercises both hooks and verifies the legacy ABI's error for binaries that require them. [SDK header](source/crates/libsys/include/plan9_sys.h) · [ELF lifecycle probe](source/tests/elf-abi/init_main.c)

### 9P compatibility

All nine ports share a 9P2000 mount client. Its default maximum frame size is 8,216 bytes, including the I/O header allowance. Asynchronous TCP and pipe mounts budget 64 data requests and 256 KiB of queued sends per session and reserve capacity for flush and clunk. The shared limits are 16 transports, 96 requests and 768 KiB per UID, and 64 transports, 384 requests and 3 MiB for the system. [Version negotiation](source/crates/kernel/src/devmnt.rs) · [Session budget](source/crates/kernel/src/devmnt/mux.rs) · [Shared budgets](source/crates/kernel/src/devmnt/budget.rs)

Guest `exportfs` serves 9P2000 after negotiating up to 8,192-byte frames. Its limits are 128 fids and 32 concurrent jobs. Use `mount-smoke` for TCP and pipe version, attach, file I/O, cancellation, and disconnect regression. The separate plan9port and 9front tests exercise external interoperability. [Guest server](source/crates/cmd/src/bin/exportfs.rs) · [Interop commands](#authentication-and-crash-recovery)

### Authentication and Crash Recovery

Put the authsrv key file in a separate server-owned `0700` directory, and give the file mode `0600`. Authsrv holds an exclusive directory lock while running and rejects password updates based on stale credentials.

- Run `make ARCH=<arch> password-smoke` to exercise local password provisioning, login, unprivileged password changes and account database updates. AMD64 and AArch64 select QEMU CPUs with `RDRAND` and `RNDR`, respectively. RISC-V 64, LoongArch64, MIPS64EL and POWER64 use VirtIO RNG. SPARC64 uses the Open Firmware seed by default. Pass `VIRTIO_PASSWORD_FLAG=--virtio-rng` to test SPARC64 with a PCI VirtIO RNG.
- `make ARCH=<arch> native-9p-smoke PLAN9PORT=/path/to/plan9port` uses plan9port factotum, Fossil and Venti on UEFI guests and on POWER64 and SPARC64 Open Firmware guests. It checks mount authentication, `auth/newns` namespace isolation, directory listing and independent reads through two live fids on the same file. A relay holds a read response until a second read completes and verifies that Fossil acknowledges the guest's `Tflush`. The guest retries on the same fid and offset. It saves a `Broken` process snapshot to Fossil, creates a read-only filesystem snapshot, syncs, makes further changes, and kills Fossil. After restart it checks the synced data, compares both copies of the crash snapshot byte for byte, and checks new writes. It then restores the archive to a new image from a restarted, read-only Venti server and verifies the process snapshot. The default configuration uses p9sk1 tickets for a shared client and server identity.
- Build Rust factotum and authsrv with `cargo build --locked -p plan9-userspace --bin rust-factotum --bin authsrv`. Set `RUST_FACTOTUM=target/debug/rust-factotum` for the guest mount client, `RUST_FACTOTUM_SERVER=target/debug/rust-factotum` for Fossil, or both to use Rust for both roles. Each agent exposes a private Unix socket serving the 9P `/rpc` file and negotiates `p9any` with `dp9ik` and `p9sk1`. `scripts/native-password-smoke.py` exercises the dp9ik and legacy password change paths, APOP and CRAM-MD5 authentication against the persisted POP secret, and a Fossil mount authenticated by native 9front factotum over dp9ik.
- Add `--auth-domain=branch.example=192.0.2.10:567` when starting `rust-factotum` to associate an additional domain with its own authsrv. Then use the private 9P `ctl` file to add `dp9ik` or `p9sk1` keys with `dom=branch.example`. The startup key file loads into the primary domain. `p9any` negotiates among the loaded domains for the selected identity, and an explicit `dom=...` restricts the exchange. Each authsrv keeps its own domain and key database.
- Rust factotum also supports `pass`, APOP, CHAP and CRAM-MD5, and the legacy client-only `httpdigest` exchange (MD5 without qop). Password keys are scoped by protocol and matching user, domain, server, service and realm attributes. HTTP digest requires an explicit realm, and APOP and CRAM client keys require an explicit server. The CHAP client accepts a one-byte identifier followed by the eight-byte challenge and returns the raw MD5 digest. The CHAP server accepts the identifier and digest after the username and verifies the proof against the stored POP secret through authsrv. Use these legacy protocols for interoperability. Run `python3 scripts/native-password-smoke.py target/debug/authsrv target/debug/passwd build/auth-challenge.log --mail-factotum target/debug/rust-factotum` to test both AuthPAK and p9sk1 ticket transport. Native `keyfs`, `secstore`, the remaining factotum protocols and freestanding network login remain open.
- Factotum also implements the legacy `p9cr` and `vnc` client and server exchanges. The `p9cr` client selects a p9sk1 key and sends the eight-character hexadecimal response to the decimal challenge. The `vnc` client uses a `key proto=vnc role=client !password=...` entry and exchanges sixteen binary bytes in each direction. Start either server exchange with `role=server user=...` and a host key for the authentication domain. Authsrv verifies p9cr against the account's DES key and VNC against its stored Inferno/POP secret. The password smoke command above exercises both protocols with p9sk1 and AuthPAK host credentials.
- The client-side `wpapsk` RPC accepts the request used by 9front `aux/wpa`. Add `key proto=wpapsk role=client essid=NETWORK !password=PASSPHRASE` through the private `ctl` file. The password can be an 8–63 byte passphrase or a 64-digit hexadecimal PSK. The RPC selects the key by ESSID and derives the 64-byte pairwise transient key from the two MAC addresses and nonces. A `key proto=pass service=wpa essid=NETWORK user=USER !password=PASSWORD` entry scopes a password to that network.
- Build the single-session host POP3 server with `cargo build --locked -p plan9-userspace --bin rust-pop3`. Run `target/debug/rust-pop3 MAIL_ROOT AUTH_KEY_FILE HOSTNAME` on an already connected stream wired to standard input and output. Each mailbox is a private `MAIL_ROOT/USER` directory of `.eml` files with stable filenames used as UIDLs. Use private owner-only directories and files and coordinate other mailbox writers with the same exclusive lock. APOP uses the authsrv POP secret. The server implements CAPA, STAT, LIST, UIDL, RETR, TOP, DELE, RSET, NOOP and QUIT. Disconnect before QUIT discards deletion marks.
- Pass `--stls CERT_PEM KEY_PEM` before the mailbox arguments to enable TLS 1.2 and 1.3 upgrades. The private key must be an owner-only file. USER/PASS and SASL PLAIN use the stored dp9ik password-derived key and become available after TLS negotiation. For a private local stream or a stream already protected by an authenticated encrypted transport, use `--trusted-transport` to enable these mechanisms. The service uses an external listener and the `.eml` mailbox backend. Run `python3 scripts/pop3-smoke.py target/debug/rust-pop3` and optionally add `--native-iso /path/to/9front.amd64.iso --native-log build/pop3-native.log` to test native Upas retrieval.
- Build the Rust archive server with `cargo build --locked -p plan9-servers --bin rust-venti`. Add `RUST_VENTI=target/debug/rust-venti` to `native-9p-smoke` to run the Venti archive and read-only restore against Rust Venti. It speaks Venti `02` and `04`, supports Whack, and reads and writes native version 4 and 5 arena partitions and `P9RSVT01` stores. Format a native partition with `rust-venti format PATH NAME_PREFIX BLOCK_BYTES ARENA_BYTES COUNT` or pass `-4` after `format` for a version 4 arena. Start the server with `rust-venti [-r] ADDRESS ARENA [INDEX ...]`. Without index files, it keeps the arena index in memory. With index files, it uses native version 1 or 2 sections for on-disk lookups. Writable startup repairs buckets from the arena, while read-only startup reports inconsistencies. For offline maintenance, `rust-venti index-build ARENA INDEX NAME SIZE_IN_BYTES` creates a version 2 section and `rust-venti index-check ARENA INDEX [INDEX ...]` verifies sections against the arena. The smoke test checks online appends, replay, read-only restart, and interoperability with plan9port.
- Build the Fossil image tool with `cargo build --locked -p plan9-fs --features std --bin rust-fossil`. Use `rust-fossil IMAGE format SIZE_IN_BYTES` to create a new image, `rust-fossil IMAGE ls /` to inspect it, and `rust-fossil IMAGE cat /active/PATH` to read a file. Run `rust-fossil IMAGE --venti ADDRESS archive` on a stopped Fossil image or a consistent offline copy. It archives the filesystem root to Venti and prints a `vac:` score after sync. Use `rust-fossil IMAGE --venti ADDRESS restore SIZE_IN_BYTES SCORE` to recreate a Fossil partition with a Venti-backed root. Include `--venti ADDRESS` when inspecting a restored image. Set `RUST_FOSSIL=target/debug/rust-fossil` in `native-9p-smoke` to verify Rust and plan9port archive restoration in both directions. The running 9P Fossil server in this workflow is plan9port.
- To serve a stopped Fossil image or a consistent offline copy over read-only 9P, run `target/debug/rust-fossil IMAGE serve 127.0.0.1:5640`. For a Venti-backed image, use `target/debug/rust-fossil IMAGE --venti 127.0.0.1:17034 serve 127.0.0.1:5640`. Use port `0` to let the OS select a port; the server prints its bound address. On the same host, run `9p -n -a 'tcp!127.0.0.1!5640' ls /` with plan9port's `9p`. The default attach shows the active tree; add `-A main` before `ls` to see the image root. The listener is loopback-only and applies anonymous permissions to all clients. Do not expose it through a network forward or point it at a live writable Fossil partition.
- For a stopped, local Fossil image, `rust-fossil IMAGE edit` applies a batch of operations as one offline transaction. The editor supports version 9 directory records, copy-on-write snapshots, multi-level data blocks, and reachability-based block reclamation. Partial overwrites and truncation copy affected data and pointer blocks. Unchanged subtrees are shared, and holes created by sparse extension read back as zeros. The same block editor handles online writes.

  ```sh
  target/debug/rust-fossil disk.fossil edit mkdir /active/docs put /active/docs/note ./note snapshot first
  target/debug/rust-fossil disk.fossil cat /snapshot/first/docs/note
  target/debug/rust-fossil disk.fossil edit remove /active/docs/note drop-snapshot first reclaim
  ```

  Editing stages the image in a private directory beside the original. On Linux it tries a reflink first. Without reflink it copies data extents and preserves holes on filesystems that report them. The remaining fallback copies the full image. It syncs the staged image and publishes it by atomic rename and directory sync. A process crash before rename leaves the previous image intact. The next write transaction takes the directory lock and discards the unpublished image in the private `.rust-fossil-stage-v1` directory. Allow enough disk space for the fallback copy. A directory-sync error after rename means durability is uncertain. Use a regular local image file with one link and no other writer.
- To serve a regular local image with online writes and snapshots, put it in a trusted private directory and pre-create a writable subdirectory of `/active` if necessary. Use a new endpoint directory and run the client commands in a separate terminal:

  ```sh
  target/debug/rust-fossil disk.fossil serve-write /path/to/new-private-endpoint
  9p -n -a 'unix!/path/to/new-private-endpoint/9p' ls /
  target/debug/rust-fossil ctl /path/to/new-private-endpoint snapshot first
  9p -n -a 'unix!/path/to/new-private-endpoint/9p' -A main ls /snapshot
  target/debug/rust-fossil ctl /path/to/new-private-endpoint drop-snapshot first
  target/debug/rust-fossil ctl /path/to/new-private-endpoint reclaim
  ```

  The `0700` directory contains owner-only `9p` and `ctl` sockets. All local peers receive owner permissions without 9P authentication. The service supports create, write, holes, truncation, remove, and atomic `Twstat` updates to name, permission bits, modification time and length. Open fids retain their QID across renames, even when another connection renames an ancestor. Online snapshot creation, deletion and space reclamation share the same transaction lock as 9P writes. Snapshots are read-only. Mutations use the same staged image publication as offline edits. After a crash, remove an abandoned endpoint directory only after confirming the server has stopped. Run `python3 scripts/fossil-edit-smoke.py target/debug/rust-fossil /path/to/plan9port build/fossil-edit.log` to check Rust- and native-formatted images, including online snapshots and native readback after killing the Rust server. The test rejects all `flchk` errors and requires zero lost blocks. Use a checker build that retains its error map until directory checking finishes. Older plan9port `fossil/check.c` versions release the map too early and can report spurious errors.
- To require 9P authentication for writes, run `target/debug/rust-fossil IMAGE serve-write-auth 127.0.0.1:5640 FACTOTUM_SOCKET WRITER`. Point `FACTOTUM_SOCKET` at a private `rust-factotum --server` endpoint configured with an authsrv and a server key. The listener is loopback-only. It grants owner access to the one authenticated `WRITER` identity and binds each authentication fid to its connection and attach name. A native 9front client with the writer's factotum key can attach with `mount -ck 'user=WRITER' CONNECTION /n/fossil`, where `CONNECTION` is a bidirectional file descriptor such as a connection posted under `/srv`. The authenticated listener provides the same image transactions as the local service. Use `--fossil-write target/debug/rust-fossil target/debug/rust-factotum` with `native-password-smoke.py` to exercise the endpoint.
- For multiple authenticated users, run `target/debug/rust-fossil IMAGE serve-write-auth 127.0.0.1:5640 FACTOTUM_SOCKET --users FILE`. Use the Fossil users format `id:name:leader:member1,member2`, with one row per user or group. The service loads the file at startup. Use existing on-disk IDs when granting access to an existing image. For example, `adm:alice:alice:bob` maps the formatter's `adm` to the login `alice` and puts `bob` in its group. Add a row such as `bob:bob::` for `bob`. A `write` entry restricts mutations to its members. A `noworld` entry restricts its members' use of other permission bits except for directory traversal. Files created through 9P inherit their parent's group and record the authenticated file owner and last modifier. To provision a group-writable directory on a freshly formatted image, attach as the mapped `adm` user, create the directory, then run `chmod 775` on it. The directory's group governs who can create and remove entries there.
- Set `PLAN9_TICKET_PORT` to exercise an independent ticket server. Use `authsrv server 127.0.0.1:PORT KEYFILE` with a private key file containing a p9sk1 key for each of `root` and `fossilhost`. `authsrv key` derives each key from a password read on standard input. On a disposable Bell Labs Plan 9 VM, the equivalent setup uses `auth/keyfs -p`, `auth/changeuser -p` and `aux/listen1 -t tcp!*!567 /bin/auth/authsrv -d` with a loopback-only port forward. Provide the two distinct test passwords through `PLAN9_TEST_CLIENT_PASSWORD` and `PLAN9_TEST_SERVER_PASSWORD`. The test first requires the offline mount to fail, then verifies that the independent server returns tickets for the expected identities and reads back a file through the authenticated mount.
- Add `PLAN9_TICKET_ROLES=1` to `make ARCH=<arch> PLAN9PORT=/path/to/plan9port PLAN9_TICKET_PORT=<port> native-9p-smoke` to check three guest identities against plan9port Fossil with permissions enforced. Add `glenda` and `backup` to the private authsrv key file and provide their disposable passwords through `PLAN9_TEST_GLENDA_PASSWORD` and `PLAN9_TEST_BACKUP_PASSWORD`. Glenda can read the public fixture and cannot read the private or group fixtures, write to the public fixture, or create files. Backup can read and update the group fixture. Each identity mounts its own factotum in a separate guest namespace.
- To run the same role test against Rust Fossil, build `authsrv` and `rust-factotum` with `cargo build --locked -p plan9-userspace --bin authsrv --bin rust-factotum` and build `rust-fossil` as above. Append each account's `authsrv key dp9ik` output as the third field of its private key-file row. Add `PLAN9_TICKET_PROTOCOL=dp9ik RUST_FOSSIL=target/debug/rust-fossil RUST_FACTOTUM=target/debug/rust-factotum RUST_FACTOTUM_SERVER=target/debug/rust-factotum` to the role test. The harness stops the Rust Fossil server and reads the group update directly from the image. The role tests require guest networking.
- `make ARCH=<arch> panic-smoke` checks trap diagnostics, halt, CPU-server reboot, physical-memory ELF dumps, dump preservation and backtrace symbolization on all ten QEMU boot entries. Use `ADDR2LINE=sparc64-linux-gnu-addr2line` for SPARC64 if the host tool does not support its kernel ELF. PPC32 uses the VIA PMU for reboot and writes a big-endian ELF32 core to Mac I/O ATA. The test directory retains the matching kernel ELF and `panic-images.sha256`. `boot-smoke` induces a real user-mode page fault and checks the retained process, note, register state and `ctl kill` cleanup.
- `make ARCH=<arch> init-recovery-smoke` terminates PID 1 twice and checks retired handles, login handoff, and environment isolation. It also restarts PID 1 under real page-frame exhaustion at 512 MiB, or 256 MiB on PPC32, and checks RAMFS dependency recovery.
- Run `cargo test --locked -p plan9-security` (also with `--features std`) for the independent library and documentation tests. The randomized 2048-bit safe-prime test is opt-in: `cargo test --release --locked -p plan9-security generates_2048_bit_safe_prime -- --ignored`. RSA private exponentiation uses fixed-width Montgomery arithmetic, randomized blinding and public-result verification; use `decrypt_fixed_width` and `sign_fixed_width`, not the legacy length-dependent encodings. These are raw primitives without OAEP/PSS. Named-curve ECDSA and ECDH use RustCrypto for P-256, P-384, P-521 and secp256k1. Legacy arbitrary-precision point arithmetic and key-generation/import paths are not covered by a constant-time guarantee. A separate side-channel audit is still required before production use.
- `snap -o /tmp/crash.snap <pid>` captures a `Broken` or debugger-stopped process. The Plan 9 container holds status, segments, registers, the executable and readable process memory. Keep the target stopped until capture completes. Named output requires a new path and uses mode `0600`. Omit `-o` to write to stdout. The `/proc` register layouts are architecture-specific. `kregs` exposes diagnostic PC and SP.

#### Inspect an x86_64 Process Snapshot

Copy the guest snapshot to the host and run the converter with two new output paths.

```sh
python3 scripts/snap_to_acid.py crash.snap crash.text crash.core
PLAN9=/path/to/plan9port PATH=/path/to/plan9port/bin:$PATH acid crash.core crash.text
```

The converter supplies the executable and an AMD64 ELF core with general-purpose registers and captured memory. Use `*PC` and `*SP` for guest addresses and `fnbound(*PC - 0x40000000)` for the function bounds in the original ELF. `make ARCH=x86_64 acid-smoke PLAN9PORT=/path/to/plan9port` transfers a real guest crash and runs the unmodified plan9port debugger against it. This workflow supports offline x86_64 process snapshots.

For offline inspection with native 9front AMD64 `acid`, also generate the module and copy `crash.core` and `crash.acid` to 9front.

```sh
python3 scripts/snap_to_acid.py --native-module crash.acid crash.snap crash.text crash.core
acid -m amd64 -l crash.acid crash.core
```

The module exposes the captured `p9pc`, `p9sp` and other general-purpose registers, plus `p9read64(addr)` for captured process memory. Native inspection uses numeric addresses. The plan9port workflow also resolves function bounds. Add `NATIVE_ACID_ISO=/path/to/9front.iso` to `acid-smoke` to verify native inspection in a second VM with the same crash snapshot. This option requires `xorriso` and `mtools` and was verified with the uncompressed 9front 11952 AMD64 ISO. The test uses a temporary copy of the ISO.

#### Local Root and Panic Disks

Use separate disk images for root checkpoints and panic dumps. QEMU uses NVMe on the six UEFI ports and POWER64 `pseries`. SPARC64 `sun4u` uses Sabre ATA and PPC32 `mac99` uses Mac I/O ATA, both with 512-byte sectors. The AMD64 example reserves 128 MiB for root checkpoints and 1 GiB for dumps from the default 512 MiB guest.

```sh
python3 scripts/disk_image.py create root root.img 128
python3 scripts/disk_image.py create dump dump.img 1024
make ARCH=x86_64 run-console QEMU_STORAGE='-drive if=none,id=p9root,file=root.img,format=raw -device nvme,drive=p9root,serial=plan9-root -drive if=none,id=p9dump,file=dump.img,format=raw -device nvme,drive=p9dump,serial=plan9-dump'
```

For PPC32, attach the images as Mac I/O ATA disks with `make ARCH=ppc32 run-console QEMU_STORAGE='-drive if=ide,index=0,file=root.img,format=raw -drive if=ide,index=1,file=dump.img,format=raw'`.

The root runs in RAM. To make its current contents durable, write `rootsync` to the root disk's `/dev/sd/sdN/ctl` as root. Success means the device has confirmed persistence of both the payload and its checkpoint header. Each checkpoint is limited to the space in one slot, up to 64 MiB. Size the disk for two copies of the serialized root and three 4 KiB headers. This kernel can read existing checkpoints. Older kernels can only recover payloads up to their 32 MiB limit. Boot selects the newest valid generation and can fall back to the previous checkpoint. When no checkpoint can be recovered, the system loads the boot archive. In that case `rootsync` can initialize a single marked disk whose slot headers and first payload blocks are all zero. Multiple marked disks, damaged checkpoints without a valid fallback, or unreadable slot headers can disable `rootsync` to preserve the disks for recovery. `make ARCH=<arch> rootdisk-smoke` checks checkpoint persistence after forced QEMU termination, corrupt-checkpoint fallback and ambiguous-disk rejection. It exercises 512-byte and 4 KiB NVMe devices and the 512-byte Sabre and Mac I/O ATA backends. `make ARCH=x86_64 ahci-smoke` exercises three temporary SATA disks on two virtual AHCI controllers, checking independently persisted writes, non-aligned byte access, and partition boundaries. These tests use disposable QEMU disk images.

The kernel arms a blank dump disk at boot when capacity suffices. A kernel panic saves firmware-described RAM as physical-address ELF load segments before halt or reboot. A `Plan9rs` ELF note records the panic diagnostic and backtrace. Use `python3 scripts/disk_image.py extract dump.img panic.core` on the host after stopping QEMU. A completed dump is preserved across reboots. Use a fresh dump image for the next capture. The core includes guest memory contents and should be handled as sensitive data.

To read the panic note and resolve its backtrace, keep the exact kernel ELF from the captured boot and run:

```sh
python3 scripts/disk_image.py diagnose dump.img --kernel build/x86_64/kernel/plan9_kernel.elf
```

The tool uses GNU `addr2line`. Set `ADDR2LINE` to a cross-toolchain executable if needed. Omit `--kernel` to display the original note alone. For a `panic-smoke` image, the matching kernel and image hashes are in that test's build directory.

### Plumber

Build the service with `cargo build --locked -p plan9-servers --bin rust-plumber`. Run `make ARCH=x86_64 plumb-smoke RUST_PLUMBER=target/debug/rust-plumber` to send native messages from the guest and test streamed reads, flush and rule updates over 9P.

`rust-plumber SOCKET RULES` processes `include` at startup. The 9P `rules` file accepts streamed definitions, port declarations and nested includes that resolve within the configured rules directory. `rust-plumber --allow-launch SOCKET RULES` enables `plumb start` and `plumb client` using the host account that runs the service and makes the 9P `rules` file read-only. A `plumb client` message waits for the first subscriber to its port.

## Networking

`etherigbe.rs` drives Intel 82540EM, 82544GC and 82545EM models and follows upstream Plan 9's `sys/src/9/pc/etherigbe.c`. AMD64, AArch64, RISC-V 64, LoongArch64, MIPS64EL and QEMU POWER64 `pseries` also support PCIe 82574L (`8086:10d3`, QEMU `e1000e`). `ethervirtio.rs` drives the modern PCI VirtIO Ethernet transport on those targets and SPARC64. The POWER64 smoke test checks DHCP and ICMP independently for both adapters using the RTAS PCI configuration interface and the pSeries TCE DMA window. The kernel exposes Ethernet queues through `#l` and `/net/etherN`. Its `#I` device follows upstream `sys/src/9/ip/devip.c`. Intel I219-LM, CNVi Wi-Fi and physical hardware validation remain open.

Each bound Ethernet interface supports DHCPv4, static addresses and IPv6 SLAAC. `/net/ipifc` configures interfaces, `/net/iproute` manages longest-prefix routing and `/net/arp` lists IPv4 and IPv6 neighbors and accepts manual IPv4 entries. `iprouting 1` on an interface's `ctl` enables IPv4 and IPv6 forwarding between Ethernet interfaces. Forwarding defaults to off.

Open `/net/{tcp,udp,icmp,icmpv6,gre,rudp,ipmux,esp}/clone` to create a conversation, then use its numbered directory's `ctl`, `data`, `local`, `remote`, `status` and `err` files. TCP and UDP listeners can accept new conversations through `listen`. UDP supports the 52-byte `headers` mode. `/net/dns` resolves A and AAAA records. `/net/cs` translates dial strings using numeric addresses, DNS and local `/net/ndb` entries.

```text
ip/ipconfig
ip/ipconfig routes
ip/ipconfig dhcp
ip/ipconfig add 10.0.2.15/24 10.0.2.2
ip/ping -n 2 127.0.0.1
ip/ping -6 -n 1 ::1
ip/ping -n 1 10.0.2.2
netcat -m message 10.0.2.2 9000
netcat -u -m message 10.0.2.2 9000
netcat -u -l -H -n 2 '*' 8124
netcat -l -m reply 10.0.2.15 8123
ndb/dnsquery localhost
ndb/csquery tcp!127.0.0.1!http
snoopy -n 3 -t 0x0800 ether0
ip/traceroute -a 1 -t 10 10.0.2.2
```

`ping` and `ipconfig` are also available under their short names. `ping` accepts `-c` as an alias for `-n`. `netcat -u -l -H` echoes UDP datagrams to their senders through a single `headers` conversation and copies their payloads to stdout. `netcat -g` uses IPv4 GRE and `netcat -r` uses IPv4 RUDP with stop-and-wait retransmission. `snoopy -f 'proto=fd;data[0]=ca'` consumes matching IPv4 packets through `ipmux`. `netcat -I packet-file` sends one complete IPv4 or IPv6 packet through `ipmux` without a receive filter. Ethernet unicast output preserves the caller's IP header and recomputes the IPv4 header checksum. Socket I/O uses a bounded wait.

ESP supports manually configured unidirectional associations for IPv4 and IPv6. Connect to `address!*` for an inbound association and read `local` to obtain its SPI. Connect to `address!spi` with the peer's decimal SPI for outbound traffic. Configure `esp aes_128_cbc <32 hex digits>` and `ah aes_xcbc_mac_96 <32 hex digits>` with independently generated keys. Outbound associations also require `ivseed <32 hex digits>` with a fresh secret random value per association. Rotate the association keys when recreating a session. `netcat -E config address spi` reads these settings from a file with one control command per line and sends stdin. `netcat -E config -n 2 address '*'` receives two payloads and prints the local SPI to stderr.

Run `make ARCH=<arch> net-smoke QEMU_NIC=e1000e` for the 82574L or use `QEMU_NIC=virtio-net-pci,disable-legacy=on` for modern-only VirtIO PCI. Use `QEMU_NIC=e1000` for the SPARC64 Intel test. The SPARC64 and POWER64 targets boot through Open Firmware and enable the platform IOMMU interface for VirtIO. For MIPS64EL, use `QEMU_NIC=e1000e,romfile=` or the default `virtio-net-pci,romfile=`. The latter exposes a transitional device whose modern transport is used by the guest kernel. Forcing modern-only VirtIO on the tested `loongson3-virt` firmware and QEMU combination triggers an emulator serial assertion during UEFI boot. The tests exercise 9P mounts and cancellation, DHCP, ICMPv4/v6, TCP/UDP data and listeners, UDP headers with two peers, DNS/CS, GRE, RUDP retransmission, IPv4 and IPv6 ESP interoperability with OpenSSL, ARP, `ipmux` filtering and raw output, Ethernet capture, dual-stack forwarding and traceroute. They use Python 3 and OpenSSL and write `build/<arch>/net-serial.log`.

`net-smoke` prints p50, p95 and p99 ICMP round-trip times from 100 probes to the QEMU user-network gateway. It also reports throughput for a 2 MiB TCP transfer from the host to `netcat | wc -c` in the guest and checks the received byte count.

Run `make ARCH=<arch> NET_RECOVERY=1 net-smoke` to exercise QEMU link loss and recovery during a slow TCP transfer. The test also cancels an independent UDP wait with a Note and verifies that socket capacity is reclaimed.

On PPC32, `make ARCH=ppc32 MEM=256 net-smoke` uses an E1000 on the UniNorth root PCI bus of QEMU `mac99`. OpenBIOS hands the PCI register range and memory window to the kernel. The same setup supports `NET_RECOVERY=1` and `native-9p-smoke`. Network hardware on the Mac mini G4 A1103 remains unverified.

Packet filters, RUDP and GRE currently support IPv4. IPv6 uses automatic Neighbor Discovery. Physical NICs, additional `ipifc` media, IKE, additional ESP transforms and the full Plan 9 NDB/DNS service suite are outside the tested implementation.

## Architecture and Boot Layout

`plan9_arch::hal` selects an implementation at compile time. It provides architecture-neutral entry points for boot and paging setup, address-space switching, CPU and interrupt operations, timers, the early serial console, and context switching. x86_64 also uses the GDT, IDT, port I/O, and AP startup interfaces. Kernel entry assembly and target-specific linker scripts live under `source/crates/kernel`.

| Architecture | Kernel physical base | Boot and memory layout |
| --- | --- | --- |
| IA32 | `0x0400_0000` | IA32 UEFI loads ELF32. The kernel uses non-PAE page tables and a PIT timer. |
| x86_64 | `0x0400_0000` | The loader passes Multiboot2 information; the kernel establishes PML4 paging. |
| AArch64 | `0x4020_0000` | TTBR0/TTBR1 translation, with device mappings for low MMIO addresses. |
| RISC-V 64 | `0x8100_0000` | The kernel starts in supervisor mode and uses Sv39 paging. |
| LoongArch64 | `0x0020_0000` | Direct-mapped windows cover early kernel and device access; page tables support user processes. |
| MIPS64EL | `0x0020_0000` | Kernel segment mapping and software-managed user TLB. |
| SPARC64 | `0x0100_0000` | OpenBIOS starts the `sun4u` loader, which hands over to the kernel and its 8 KiB user pages. |
| POWER64 | `0x0100_0000` | SLOF starts the `pseries` loader, which hands over to the big-endian ELFv2 kernel and its hashed MMU. |

On x86_64, early boot installs the IDT and PIC with interrupts masked. The kernel enables timer and keyboard interrupts after scheduler and device initialization.

## Project Layout

```text
assets/                README screenshots
scripts/               Build launchers and QEMU smoke tests
source/
  build_tool/          Build, root filesystem, and image orchestration
  uefiboot/            UEFI loader, GOP menu, and kernel handoff
  ia32boot/            Native IA32 protected-mode entry
  ofboot/              SPARC64 and POWER64 Open Firmware entries
  crates/
    arch/              Architecture-specific operations and the HAL
    common/            Shared types, errors, and synchronization primitives
    kernel/            Boot entry, processes, scheduler, memory, and system calls
    init/              User-space bootstrap and rc supervision
    cmd/               Standalone bare-metal command binaries and runtime
    drivers/           PCI, storage, network, and display drivers
    fs/                Filesystems and device filesystem support
    ipc/               Interprocess communication
    net/               Network stack and protocols
    servers/           User-space services, including rio support
build/                 Local build products and QEMU output
```

## Development Status

All nine system builds reach user-space `init` and `rc` in QEMU. `init` starts `/rc/bin/rc` and respawns it when it exits. The shell supports command lists, pipelines, and input and output redirection. Commands are installed under `/bin`, with `rc` also available at `/rc/bin/rc`.

All nine targets run the project's ELF ABI. IA32, AMD64, AArch64, SPARC64 and POWER64 also accept native Plan 9 `a.out` binaries and translate a subset of their syscalls. SPARC64 uses the 32-bit user ABI described by the Plan 9 SPARC64 toolchain sources. POWER64 uses the big-endian 64-bit ABI. Native `RFMEM` shares writable segments across separate address spaces, and each process retains its own stack. On IA32, native images and their heap must fit below `0x000a_0000`. On AArch64, the native image and heap occupy the virtual window below `0x0800_0000`. Native stacks currently use the project's mapped stack size.

RISC-V64 also loads the 9legacy `jc`/`jl` `Y_MAGIC` format. It uses `x8` for the syscall number and return value and accepts native images and heaps below `0x0010_0000`. MIPS64EL also loads 9legacy 64-bit `N_MAGIC` images below `0x0100_0000`. Use a `.mips64` suffix when executing one: the historical little-endian 32-bit MIPS format uses the same magic but is not supported. ELF detection takes precedence over the suffix. The native fixtures exercise syscall argument widths, time and seek returns, `brk`, notify/`noted`, child waits and exec into ELF, separately from the project's ELF ABI.

LoongArch64 remains ELF-only. No native LoongArch64 ABI has been identified in the reference trees. The UEFI boot tests cover rendezvous groups, semaphore wakeups, segment attachment, fork, `RFMEM` and close-on-exec. The LoongArch64 test also checks non-executable segment faults on QEMU 11 or newer. Older QEMU releases can loop while delivering the page-not-executable exception.

Native IA32, AMD64, AArch64, MIPS64EL, RISC-V64, LoongArch64, POWER64, Freescale PPC32 and SPARC64 sun4v schedule user processes on secondary CPUs and invalidate changed user mappings on other CPUs before reusing frames. AArch64 supports up to eight virtual CPUs on QEMU `virt` with GICv2. PPC32 on `mac99` and SPARC64 on `sun4u` run ELF threads on a single CPU.

The AMD64 native fixture also checks descriptor exhaustion, including local and 9P opens, atomic pipe allocation and cleanup of a failed remove-on-close create. Native `wstat` and `fwstat` reject malformed stat records before resolving the path or descriptor. Native `remove`, `wstat` and `fwstat` protect mount points from deletion and renaming while allowing those operations on ordinary children of mounted directories.

On QEMU `sun4u`, SPARC64 exposes Sabre PCI configuration through `#$/pci` and CMD646 ATA PIO disks through `#S`. The loader passes supported Open Firmware `interrupt-map` entries that point directly to the Sabre interrupt controller to the kernel. For routes not described by those entries, the kernel uses the Sabre/Simba wiring and PCI pin swizzling across downstream bridges. The E1000 and modern PCI VirtIO network drivers use non-identity DMA addresses backed by the Sabre IOMMU's 8 KiB page table. VirtIO requires `VIRTIO_F_ACCESS_PLATFORM`. Both drivers report the routed INO and interrupt count in `/net/etherN/ifstats` when available. The interrupt handler acknowledges the device; packet processing still polls the queues, including when no route is available.

The SPARC64 Open Firmware smoke tests check interrupts on both ATA channels, 28-bit and 48-bit LBA I/O across three drives, and persistence of writes in the host disk images. They check DHCP, ICMP, and advancing INTx counters with the emulated Intel 82540EM, 82544GC, 82545EM and modern VirtIO adapters. The 82540EM uses a direct firmware route; the other adapters exercise bridge swizzling. The PCI layer can program one device-side MSI or MSI-X vector when a host route is already installed. MSI-X validates the table and pending-bit array against the BARs and leaves the other vectors masked. These PCI helpers have mock-register tests; SPARC64 still cannot allocate or deliver MSI/MSI-X. Firmware routing and DMA on other SPARC64 host bridges, further PCI devices, full 9front syscall and device compatibility, and physical hardware validation remain open.

Native `open` and `create` validate Plan 9 mode bits. The AMD64 fixture checks `OEXEC`, rejects executable directory opens, and verifies that `ORCLOSE` removes RAM filesystem entries, environment variables, and mounted 9P files at the final close of the shared channel. An open environment descriptor retains its original environment group across `rfork`. Native `pipe` reserves both descriptor slots together and returns two `-1` values when the allocation fails. Native `dup` distinguishes a full descriptor group from an invalid descriptor. Native `pread` and `pwrite` report `negative i/o offset` for signed offsets below `-1`, and `-1` uses the channel's current offset.

For a non-union directory, native `pread` accepts the current directory offset, rewinds at offset zero, and rejects other offsets with `seek in directory`. The AMD64 native fixture checks this on RAM filesystem and mounted 9P directories.

The `#e` environment device reports current Qid versions in `stat` and `fstat`, supports sparse writes up to 512 KiB per value, and limits each ordinary environment group to a 1 MiB budget for values, names, and entry metadata. The AMD64 native smoke test checks that `#ec` reports mode `0664`, holes read as zeros, oversized writes and quota failures report distinct errors, and truncation makes the freed space available again.

## License

See [LICENSE](LICENSE) for the license text included in this repository.
