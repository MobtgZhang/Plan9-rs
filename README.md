# Plan 9 Rust

A reimplementation of the Plan 9 operating system in Rust.

## Supported Architectures

Plan 9 Rust boots through UEFI into `rc` on x86_64, IA32, AArch64, RISC-V 64, LoongArch64, and little-endian MIPS64 (Loongson 3A4000 on QEMU `loongson3-virt`). `x86` builds the 32-bit kernel and user programs. `x86-native`, `i386`, `i486`, `i586`, and `i686` select the same build. `x86-compat` uses IA32 firmware to start the AMD64 system.

SPARC64 (`sparc64`) and big-endian POWER64 (`power64`) boot the shared Rust kernel through Open Firmware and run `init` and `rc` in QEMU. SPARC64 uses OpenBIOS on `sun4u` and 8 KiB user pages. POWER64 uses SLOF on `pseries` and 4 KiB user pages. The Open Firmware builds use a serial console and a RAM root filesystem.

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
- IA32 and MIPS64EL use the in-tree `source/i686-plan9.json` and `source/mips64el-plan9.json` targets and the toolchain's `rust-src` component.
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

Each ISO is written to `build/<arch>/plan9.iso`. The MIPS64EL build also leaves the bootable FAT32 ESP at `build/mips64el/esp.img`. `make check-all` checks the kernel, init, and user commands for all eight system targets, plus the IA32 UEFI loader. `ofboot-smoke` builds and runs the corresponding Open Firmware loader.

### Boot in QEMU

```bash
make ARCH=x86_64 run          # Graphical window
make ARCH=x86 run            # Native 32-bit kernel and userspace
make ARCH=x86-compat run     # IA32 firmware starts the AMD64 system
make ARCH=aarch64 run-console # Interactive serial console
make ARCH=riscv64 run-serial  # Serial output in build/riscv64/serial.log
make ARCH=mips64el run-console SMP=4
```

The run targets rebuild and boot the selected image. At the `root@plan9:/usr/root>` prompt, run `help` to list the shell built-ins and available commands.

For `ARCH=x86`, install the loader target with `rustup target add i686-unknown-uefi --toolchain nightly`. Make uses `curl`, `bzip2`, and `sha256sum` to fetch and verify the pinned IA32 OVMF code and variables images distributed with QEMU. Use `UEFI_FW_x86` and `UEFI_VARS_x86` to point to a local split firmware pair. The older `UEFI_FW_i386` and `UEFI_VARS_i386` names also work. The native target runs on `qemu-system-i386 -cpu qemu32`, and `$cputype` is `386`. The `x86-compat` launcher uses `qemu-system-x86_64`, requires long mode, NX, RDTSCP and 1 GiB pages, and sets `$cputype` to `amd64`.

On MIPS64EL, QEMU attaches the ESP as a VirtIO block device and loads `EFI/BOOT/BOOTMIPS.EFI` through the [Loongson community UEFI firmware](https://github.com/loongson-community/firmware-nonfree/tree/main/uefi/loongson3-virt). Make downloads the pinned `bios_loongson3.bin` and verifies its SHA-256 digest. Set `UEFI_FW_mips64el=/path/to/bios_loongson3.bin` to use an existing image. The launcher defaults to four CPUs and multi-threaded TCG. Set `SMP=1` for single-CPU debugging. Use the serial menu keys `1` for Terminal, `2` for verbose Terminal, or `3` for CPU server. Both serial input and the VirtIO keyboard work at the kernel shell.

The MIPS64EL kernel uses four-level software page tables to fill the CPU's TLB. Multiple CPUs run user processes in parallel and share a ticket lock for kernel entry. The hardware configuration documented here is the QEMU `loongson3-virt` machine.

### IA32 boot probe and Open Firmware tests

```bash
make ARCH=x86-probe boot-smoke
make ARCH=sparc64 ofboot-smoke
make ARCH=power64 ofboot-smoke
```

The standalone IA32 probe boots an ELF32 image through `BOOTIA32.EFI` under `qemu-system-i386 -cpu qemu32`. After `ExitBootServices`, it reports conventional RAM below 4 GiB over COM1, enables non-PAE paging, and verifies repeated PIT interrupts. It then creates a separate address space and enters ring 3. The probe verifies a return from `int 0x40`, rejects access to supervisor memory and writes to read-only code, and faults on an unmapped stack guard page. The ISO is `build/x86-probe/plan9.iso`.

The Rust Open Firmware loader aligns the usable RAM ranges, reserves the loader, stack and initial archive, and verifies the big-endian `init` and `rc` ELFs. The smoke test reads the boot-information block from guest physical memory and checks firmware page claim and release, the hardware clock, and the serial console. After handoff it checks `init`, `rc`, `uname`, redirection, a 3,000-line pipeline, user memory permissions, asynchronous notes and timer preemption, debugger writes to child executable pages, and floating-point state across fork and exec. SPARC64 also tests isolation of invalid user register-window spill addresses. `make ARCH=<arch> ofboot` builds `build/<arch>/plan9-ofboot.elf` and `build/<arch>/rootfs.cpio` with nightly `rust-src` and `rust-lld`. The tests require the corresponding QEMU binary and firmware files.

### Login environment

`init` starts `rc -l`. The Rust shell runs `/rc/lib/login`, which sources `/rc/bin/termrc` for terminal boots and `/rc/bin/cpurc` for CPU boots. CPU startup sources `/rc/bin/cpurc.local` and `/cfg/$sysname/cpurc` when present. The login shell changes to the account's home and sources `$home/lib/profile` if present. Native Plan 9 `rc` starts with `/rc/lib/rcmain` and uses the same login script. The image includes profiles for `/usr/root` and `/usr/glenda`. Use `path=(. /bin)` to set the command search path and `env` or `ls /env` to view the current environment.

Plan 9 environment variables are files in `/env`. `rc` stores lists as NUL-terminated words. A plain `fork` shares the environment group. In `rc`, `rfork e` copies the current group into a private one, and `rfork E` replaces it with an empty group. The machine-wide environment `#ec` is readable by all users and writable by the host owner.

`rfork m` restricts new mounts and direct `#` device attachments in the namespace. The pipe, descriptor, environment, console and process devices remain available. Existing namespace bindings remain accessible, and the restriction is inherited when copying or replacing the namespace.

The `#d` device lists a data entry and a `ctl` entry for each open descriptor. Opening a data entry shares the original channel and file offset. Reading a `ctl` entry reports the current descriptor's access mode, device, Qid, I/O unit, offset and path. For example, `cat '#d/7ctl' <[7]/dev/cons` inspects the descriptor created by the redirection. The read-only `/proc/<pid>/fd` file reports the target process's working directory followed by its open descriptors in the same format. Both UEFI and Open Firmware boot tests exercise these interfaces, including reading a process's own report.

## QEMU Smoke Tests

```bash
for arch in x86 x86_64 aarch64 riscv64 loongarch64 mips64el; do
    make ARCH="$arch" boot-smoke mount-smoke || break
done
```

The test uses QEMU Machine Protocol (QMP) to inspect the GOP boot menu and run `uname` and `help` using the kernel's graphical keyboard. It selects the verbose boot entry over serial on MIPS64EL and with the firmware keyboard on the other targets. It checks the architecture string, the complete help listing, argument handling in `echo`, and the restart of `rc` after `exit`.

The serial log is written to `build/<arch>/smoke-serial.log`. The four framebuffer captures are `smoke-menu.ppm`, `smoke-shell.ppm`, `smoke-uname.ppm`, and `smoke-help.ppm` in the same directory. The README images come from the `smoke-uname.ppm` captures.

`boot-smoke` also exercises `rc` expansion, functions, here-documents, redirection, pipeline scope, exit strings and executable `#!` scripts. Its process checks cover `/proc/<pid>/ctl` debugger stops, reads of the executable image, writes to stopped processes' private text, floating-point register inheritance and isolation, `hang`, `NSAVE` and `NRSTR`, `alarm`, and note-group delivery after the group leader exits. It checks shared exit records, orphan and `RFNOWAIT` cleanup, descriptor groups, and `ORCLOSE` cleanup of `/srv`. The single-CPU EDF tests cover admission, budget exhaustion, release, deadline ordering, `extra` and `deadlinenotes` at 10 ms resolution.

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

`make ARCH=<arch> rc-diff RC_REFERENCE=/path/to/plan9port/bin/rc` compares stdout and success/failure for 138 cases against plan9port `rc -Y`. Cases cover subscript and expansion order, word adjacency, control-flow syntax, globbing, quoting, redirection and explicit backquote separators, including empty and Unicode separators.

Noninteractive `rc` executes complete commands as it reads them, preserving multiline constructs and here-documents without buffering the entire script. Script input descriptors use `OCEXEC`. The smoke test checks that successful `exec` closes marked descriptors and preserves their unmarked duplicates, ordinary descriptors, and the parent's separate descriptor table. A failed `exec` leaves marked descriptors open.

### Authentication and Crash Recovery

- `make ARCH=x86_64 password-smoke` and `make ARCH=aarch64 password-smoke` exercise local password provisioning, verification, user password changes and account database updates. The targets select QEMU CPUs with `RDRAND` and `RNDR`, respectively.
- `make ARCH=<arch> native-9p-smoke PLAN9PORT=/path/to/plan9port` uses plan9port factotum, Fossil and Venti. It authenticates a mount from `auth/newns`, verifies that the parent namespace cannot see the mount, and reads the file back through a separate authenticated mount. It saves a `Broken` process snapshot to Fossil, creates a read-only filesystem snapshot, syncs, makes further changes, and kills Fossil. After restart it checks the synced data, compares both copies of the crash snapshot byte for byte, and checks new writes. It then deletes the Fossil image, restores the archive to a new image from a restarted, read-only Venti server, and verifies the restored process snapshot. The default configuration uses p9sk1 tickets for a shared client and server identity.
- Build Rust factotum and authsrv with `cargo build --locked -p plan9-userspace --bin rust-factotum --bin authsrv`. Set `RUST_FACTOTUM=target/debug/rust-factotum` for the guest mount client, `RUST_FACTOTUM_SERVER=target/debug/rust-factotum` for Fossil, or both to use Rust for both roles. Each agent exposes a private Unix socket serving the 9P `/rpc` file and negotiates `p9any` with `dp9ik` and `p9sk1`. `scripts/native-password-smoke.py` exercises the dp9ik and legacy password change paths, APOP and CRAM-MD5 authentication against the persisted POP secret, and a Fossil mount authenticated by native 9front factotum over dp9ik.
- Build the Rust archive server with `cargo build --locked -p plan9-servers --bin rust-venti`. Add `RUST_VENTI=target/debug/rust-venti` to `native-9p-smoke` to run the Venti archive and read-only restore against Rust Venti. It speaks Venti `02` and `04`, supports Whack, and reads and writes native version 4 and 5 arena partitions and `P9RSVT01` stores. Format a native partition with `rust-venti format PATH NAME_PREFIX BLOCK_BYTES ARENA_BYTES COUNT` or pass `-4` after `format` for a version 4 arena. Start the server with `rust-venti [-r] ADDRESS ARENA [INDEX ...]`. Without index files, it keeps the arena index in memory. With index files, it uses native version 1 or 2 sections for on-disk lookups. Writable startup repairs buckets from the arena, while read-only startup reports inconsistencies. For offline maintenance, `rust-venti index-build ARENA INDEX NAME SIZE_IN_BYTES` creates a version 2 section and `rust-venti index-check ARENA INDEX [INDEX ...]` verifies sections against the arena. The smoke test checks online appends, replay, read-only restart, and interoperability with plan9port.
- Build the Fossil image tool with `cargo build --locked -p plan9-fs --features std --bin rust-fossil`. Use `rust-fossil IMAGE format SIZE_IN_BYTES` to create a new image, `rust-fossil IMAGE ls /` to inspect it, and `rust-fossil IMAGE cat /active/PATH` to read a file. Run `rust-fossil IMAGE --venti ADDRESS archive` on a stopped Fossil image or a consistent offline copy. It archives the filesystem root to Venti and prints a `vac:` score after sync. Use `rust-fossil IMAGE --venti ADDRESS restore SIZE_IN_BYTES SCORE` to recreate a Fossil partition with a Venti-backed root. Include `--venti ADDRESS` when inspecting a restored image. Set `RUST_FOSSIL=target/debug/rust-fossil` in `native-9p-smoke` to verify Rust and plan9port archive restoration in both directions. The running 9P Fossil server in this workflow is plan9port.
- Set `PLAN9_TICKET_PORT` to exercise an independent ticket server. Use `authsrv server 127.0.0.1:PORT KEYFILE` with a private key file containing a p9sk1 key for each of `root` and `fossilhost`. `authsrv key` derives each key from a password read on standard input. On a disposable Bell Labs Plan 9 VM, the equivalent setup uses `auth/keyfs -p`, `auth/changeuser -p` and `aux/listen1 -t tcp!*!567 /bin/auth/authsrv -d` with a loopback-only port forward. Provide the two distinct test passwords through `PLAN9_TEST_CLIENT_PASSWORD` and `PLAN9_TEST_SERVER_PASSWORD`. The test first requires the offline mount to fail, then verifies that the independent server returns tickets for the expected identities and reads back a file through the authenticated mount.
- `make ARCH=<arch> panic-smoke` checks the trap diagnostic, backtrace, halt, CPU-server reboot and the physical memory ELF written to an attached dump disk. `boot-smoke` induces a real user-mode page fault and checks the retained process, note, register state and `ctl kill` cleanup.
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

Use separate NVMe images for root checkpoints and panic dumps. The example reserves 64 MiB for root checkpoints and 1 GiB for dumps from the default 512 MiB QEMU guest.

```sh
python3 scripts/disk_image.py create root root.img 64
python3 scripts/disk_image.py create dump dump.img 1024
make ARCH=x86_64 run-console QEMU_STORAGE='-drive if=none,id=p9root,file=root.img,format=raw -device nvme,drive=p9root,serial=plan9-root -drive if=none,id=p9dump,file=dump.img,format=raw -device nvme,drive=p9dump,serial=plan9-dump'
```

The root runs in RAM. To make its current contents durable, write `rootsync` to the root disk's `/dev/sd/sdN/ctl` as root. The kernel flushes the new checkpoint to NVMe and boots from the newest valid generation, with fallback to the previous checkpoint or boot archive. `make ARCH=<arch> rootdisk-smoke` checks recovery after forced QEMU termination and fallback after deliberate checkpoint corruption. This test exercises the virtual NVMe device and host-backed image.

The kernel arms a blank dump disk at boot when capacity suffices. A kernel panic saves firmware-described RAM as physical-address ELF load segments before halt or reboot. A `Plan9rs` ELF note records the panic diagnostic and backtrace. Use `python3 scripts/disk_image.py extract dump.img panic.core` on the host after stopping QEMU. A completed dump is preserved across reboots. Use a fresh dump image for the next capture. The core includes guest memory contents and should be handled as sensitive data.

### Plumber

Build the service with `cargo build --locked -p plan9-servers --bin rust-plumber`. Run `make ARCH=x86_64 plumb-smoke RUST_PLUMBER=target/debug/rust-plumber` to send native messages from the guest and test streamed reads, flush and rule updates over 9P.

`rust-plumber SOCKET RULES` processes `include` at startup. The 9P `rules` file accepts streamed definitions, port declarations and nested includes that resolve within the configured rules directory. `rust-plumber --allow-launch SOCKET RULES` enables `plumb start` and `plumb client` using the host account that runs the service and makes the 9P `rules` file read-only. A `plumb client` message waits for the first subscriber to its port.

## Networking

The x86_64, AArch64, RISC-V 64 and LoongArch64 QEMU targets share two PCI drivers under `source/crates/drivers/src/network/`. `etherigbe.rs` drives Intel 82540EM, 82544GC and 82545EM models and follows the device split of upstream Plan 9's `sys/src/9/pc/etherigbe.c`. `ethervirtio.rs` drives modern PCI VirtIO Ethernet. The kernel exposes Ethernet queues through `#l` and `/net/etherN`. Its `#I` device follows the conversation model in upstream `sys/src/9/ip/devip.c`.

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

Run `make ARCH=<arch> net-smoke` for the E1000 configuration or add `QEMU_NIC=virtio-net-pci,disable-legacy=on` for VirtIO. The tests exercise DHCP, ICMPv4/v6, TCP/UDP data and listeners, UDP headers with two peers, DNS/CS, GRE, RUDP retransmission, IPv4 and IPv6 ESP interoperability with OpenSSL, ARP, `ipmux` filtering and raw output, Ethernet capture, dual-stack forwarding and traceroute. `net-smoke` uses Python 3 and OpenSSL. The serial log is written to `build/<arch>/net-serial.log`.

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

All eight system builds reach user-space `init` and `rc` in QEMU. `init` starts `/rc/bin/rc` and respawns it when it exits. The shell supports command lists, pipelines, and input and output redirection. Commands are installed under `/bin`, with `rc` also available at `/rc/bin/rc`.

All eight targets run the project's ELF ABI. IA32, AMD64, AArch64, SPARC64 and POWER64 also accept native Plan 9 `a.out` binaries and translate a subset of their syscalls. SPARC64 uses the 32-bit user ABI described by the Plan 9 SPARC64 toolchain sources. POWER64 uses the big-endian 64-bit ABI. Native `RFMEM` shares writable segments across separate address spaces, and each process retains its own stack. On IA32, native images and their heap must fit below `0x000a_0000`. On AArch64, the native image and heap occupy the virtual window below `0x0800_0000`. Native stacks currently use the project's mapped stack size.

RISC-V64 also loads the 9legacy `jc`/`jl` `Y_MAGIC` format. It uses `x8` for the syscall number and return value and accepts native images and heaps below `0x0010_0000`. MIPS64EL also loads 9legacy 64-bit `N_MAGIC` images below `0x0100_0000`. Use a `.mips64` suffix when executing one: the historical little-endian 32-bit MIPS format uses the same magic but is not supported. ELF detection takes precedence over the suffix. The native fixtures exercise syscall argument widths, time and seek returns, `brk`, notify/`noted`, child waits and exec into ELF, separately from the project's ELF ABI.

LoongArch64 remains ELF-only. No native LoongArch64 ABI has been identified in the reference trees. The UEFI boot tests cover rendezvous groups, semaphore wakeups, segment attachment, fork, `RFMEM` and close-on-exec. The LoongArch64 test also checks non-executable segment faults on QEMU 11 or newer. Older QEMU releases can loop while delivering the page-not-executable exception.

AMD64 schedules user processes on application processors. AMD64 and MIPS64EL invalidate changed user mappings on other CPUs before reusing frames. The AMD64 boot and native ABI tests default to four virtual CPUs and check CPU affinity, per-CPU user execution, and TLB invalidation. The native ABI test also covers a native child running on another CPU. Set `SMP=1` for a single-CPU run.

The AMD64 native fixture also checks descriptor exhaustion, including local and 9P opens, atomic pipe allocation and cleanup of a failed remove-on-close create. Native `wstat` and `fwstat` reject malformed stat records before resolving the path or descriptor. Native `remove`, `wstat` and `fwstat` protect mount points from deletion and renaming while allowing those operations on ordinary children of mounted directories.

On QEMU `sun4u`, SPARC64 exposes Sabre PCI configuration through `#$/pci` and CMD646 ATA PIO disks through `#S`. The loader passes supported Open Firmware `interrupt-map` entries that point directly to the Sabre interrupt controller to the kernel. For routes not described by those entries, the kernel uses the Sabre/Simba wiring and PCI pin swizzling across downstream bridges. The E1000 and modern PCI VirtIO network drivers use non-identity DMA addresses backed by the Sabre IOMMU's 8 KiB page table. VirtIO requires `VIRTIO_F_ACCESS_PLATFORM`. Both drivers report the routed INO and interrupt count in `/net/etherN/ifstats` when available. The interrupt handler acknowledges the device; packet processing still polls the queues, including when no route is available.

The SPARC64 Open Firmware smoke tests check interrupts on both ATA channels, 28-bit and 48-bit LBA I/O across three drives, and persistence of writes in the host disk images. They check DHCP, ICMP, and advancing INTx counters with the emulated Intel 82540EM, 82544GC, 82545EM and modern VirtIO adapters. The 82540EM uses a direct firmware route; the other adapters exercise bridge swizzling. The PCI layer can program one device-side MSI or MSI-X vector when a host route is already installed. MSI-X validates the table and pending-bit array against the BARs and leaves the other vectors masked. These PCI helpers have mock-register tests; SPARC64 still cannot allocate or deliver MSI/MSI-X. Firmware routing and DMA on other SPARC64 host bridges, further PCI devices, full 9front syscall and device compatibility, and physical hardware validation remain open.

Native `open` and `create` validate Plan 9 mode bits. The AMD64 fixture checks `OEXEC`, rejects executable directory opens, and verifies that `ORCLOSE` removes RAM filesystem entries, environment variables, and mounted 9P files at the final close of the shared channel. An open environment descriptor retains its original environment group across `rfork`. Native `pipe` reserves both descriptor slots together and returns two `-1` values when the allocation fails. Native `dup` distinguishes a full descriptor group from an invalid descriptor. Native `pread` and `pwrite` report `negative i/o offset` for signed offsets below `-1`, and `-1` uses the channel's current offset.

For a non-union directory, native `pread` accepts the current directory offset, rewinds at offset zero, and rejects other offsets with `seek in directory`. The AMD64 native fixture checks this on RAM filesystem and mounted 9P directories.

The `#e` environment device reports current Qid versions in `stat` and `fstat`, supports sparse writes up to 512 KiB per value, and limits each ordinary environment group to a 1 MiB budget for values, names, and entry metadata. The AMD64 native smoke test checks that `#ec` reports mode `0664`, holes read as zeros, oversized writes and quota failures report distinct errors, and truncation makes the freed space available again.

## License

See [LICENSE](LICENSE) for the license text included in this repository.
