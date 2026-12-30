#!/usr/bin/env python3
"""Boot and smoke-test Plan9-rs with the OpenSPARC T1 simulator."""

import argparse
import os
from pathlib import Path
import re
import runpy
import selectors
import shutil
import struct
import subprocess
import sys


KERNEL_VA = 0x02000000
KERNEL_RA = 0x08000000
HANDOFF_RA = 0x08400000
ROOTFS_RA = 0x08800000
FREE_START = 0x0A000000
FREE_END = 0x22000000
FIRMWARE_PROMPT = re.compile(rb"(?:\{[0-9]+\} )?ok ")
LOADER = Path(__file__).resolve().parents[1] / "source/crates/kernel/src/arch/sparc64/t1-loader.S"


def load_image(kernel, output):
    elf = kernel.read_bytes()
    if elf[:7] != b"\x7fELF\x02\x02\x01":
        raise ValueError("expected a big-endian ELF64 kernel")
    phoff, = struct.unpack_from(">Q", elf, 32)
    stride, count = struct.unpack_from(">HH", elf, 54)
    image = bytearray(HANDOFF_RA - KERNEL_RA)
    for index in range(count):
        kind, _, offset, va, _, size, memsize, _ = struct.unpack_from(">IIQQQQQQ", elf, phoff + index * stride)
        if kind != 1:
            continue
        start = va - KERNEL_VA
        if not 0 <= start <= start + size <= start + memsize <= len(image) or offset + size > len(elf):
            raise ValueError("load segment is outside the 4 MiB kernel image")
        image[start:start + size] = elf[offset:offset + size]
    output.write_bytes(image)


def init_range(archive):
    entry = 0
    while archive[entry:entry + 6] in (b"070701", b"070702"):
        size = int(archive[entry + 54:entry + 62], 16)
        namesize = int(archive[entry + 94:entry + 102], 16)
        name = archive[entry + 110:entry + 110 + namesize - 1]
        start = (entry + 110 + namesize + 3) & ~3
        if name in (b"boot/init", b"./boot/init") and start + size <= len(archive):
            return ROOTFS_RA + start, ROOTFS_RA + start + size
        if name == b"TRAILER!!!":
            break
        entry = (start + size + 3) & ~3
    raise ValueError("boot/init was not found in rootfs.cpio")


def write_handoff(rootfs, output):
    def tag(kind, data):
        raw = struct.pack(">II", kind, 8 + len(data)) + data
        return raw + bytes(-len(raw) % 8)

    def module(start, end, name):
        return tag(3, struct.pack(">II", start, end) + name + b"\0")

    archive = rootfs.read_bytes()
    if ROOTFS_RA + len(archive) > FREE_START:
        raise ValueError("rootfs overlaps the guest's free memory")
    init_start, init_end = init_range(archive)
    memory = struct.pack(">IIQQII", 24, 0, FREE_START, FREE_END - FREE_START, 7, 0)
    body = (tag(2, b"OpenSPARC T1\0") + tag(6, memory) + tag(0x504C0003, os.urandom(32))
            + module(init_start, init_end, b"boot/init")
            + module(ROOTFS_RA, ROOTFS_RA + len(archive), b"rootfs.cpio") + tag(0, b""))
    output.write_bytes(struct.pack(">II", 8 + len(body), 0) + body)


def assemble_loader(kernel, output_dir, cpus):
    prefix = "sparc64-linux-gnu-"
    symbols = {}
    for line in subprocess.check_output([prefix + "nm", kernel], text=True).splitlines():
        words = line.split()
        if len(words) == 3:
            symbols[words[2]] = words[0]
    obj = output_dir / "loader.o"
    binary = output_dir / "loader.bin"
    subprocess.run([
        prefix + "as", "-Av9v",
        "--defsym", "kernel_entry=0x" + symbols["sparc_sun4v_entry"],
        "--defsym", "secondary_entry=0x" + symbols["sparc_sun4v_secondary_entry"],
        "--defsym", f"cpu_count={cpus}", "-o", obj, LOADER,
    ], check=True)
    subprocess.run([prefix + "objcopy", "-O", "binary", obj, binary], check=True)
    return binary.read_bytes()


def start_kernel(shell, code, cpus):
    def command(line):
        shell.send(line.encode())
        result = shell.read_until(FIRMWARE_PROMPT, 10, line)
        if b"?" in result:
            raise RuntimeError(result.decode(errors="replace"))
        return result

    shell.read_until(FIRMWARE_PROMPT, 90, "OpenBoot prompt")
    command("hex")
    command("2000 alloc-mem value plan9-loader")
    for offset in range(0, len(code), 4):
        word = int.from_bytes(code[offset:offset + 4], "big")
        command(f"{word:x} plan9-loader {offset:x} + l!")
    for cpu in range(1, cpus):
        result = command(f"{cpu:x} plan9-loader 80 + {cpu:x} xcall-start-cpu .")
        if not re.search(rb"\n0\s", result):
            raise RuntimeError(f"OpenBoot could not start CPU {cpu}: {result!r}")
    shell.send(b"plan9-loader call")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("simulator")
    parser.add_argument("firmware", type=lambda path: Path(path).resolve())
    parser.add_argument("build_dir", type=lambda path: Path(path).resolve())
    parser.add_argument("--cpus", type=int, choices=range(1, 9), default=4)
    args = parser.parse_args()
    simulator = shutil.which(args.simulator)
    if simulator is None:
        parser.error(f"simulator is not executable: {args.simulator}")
    if not (args.firmware / "openboot.bin").is_file():
        parser.error(f"OpenBoot firmware is missing from {args.firmware}")
    smoke = runpy.run_path(str(Path(__file__).with_name("boot-smoke.py")))
    kernel = args.build_dir / "kernel/plan9_kernel.elf"
    rootfs = args.build_dir / "rootfs.cpio"
    output = args.build_dir / "t1"
    output.mkdir(exist_ok=True)
    kernel_image = output / "kernel.bin"
    handoff = output / "handoff.bin"
    load_image(kernel, kernel_image)
    write_handoff(rootfs, handoff)
    code = assemble_loader(kernel, output, args.cpus)
    command = [
        Path(simulator).resolve(), "-M", "niagara", "-L", args.firmware, "-m", "512",
        "-smp", str(args.cpus), "-display", "none", "-monitor", "none",
        "-serial", f"file:{output / 'hypervisor.log'}", "-serial", "stdio",
    ]
    for path, address in ((kernel_image, KERNEL_RA), (handoff, HANDOFF_RA), (rootfs, ROOTFS_RA)):
        command += ["-device", f"loader,file={path},addr={address:#x},force-raw=on"]
    with (output / "serial.log").open("wb", buffering=0) as log, (output / "qemu.log").open("wb") as errors:
        with selectors.DefaultSelector() as selector, subprocess.Popen(
            command, cwd=args.firmware, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
        ) as process:
            try:
                shell = smoke["SerialShell"](process, selector, log)
                start_kernel(shell, code, args.cpus)
                shell.read_prompt(90)
                before = smoke["scheduler_stats"](shell)
                if before.get(b"online") != args.cpus:
                    raise RuntimeError(f"unexpected online CPU count: {before!r}")
                smoke["check_virtual_memory"](shell)
                expect = smoke["expect_line"]
                expect(shell, b"/bin/aux/procsmoke threads", b"thread-smoke-ok")
                if args.cpus > 1:
                    expect(shell, f"/bin/aux/procsmoke smp {args.cpus}".encode(), b"smp-smoke-ok", 60)
                    expect(shell, b"/bin/aux/procsmoke smp-control", b"smp-control-ok", 60)
                    for cpu in range(1, args.cpus):
                        expect(shell, f"/bin/aux/procsmoke segments-smp {cpu}".encode(), b"segments-smp-smoke-ok", 60)
                        expect(shell, f"/bin/aux/procsmoke threads-smp {cpu}".encode(), b"threads-smp-ok", 60)
                    after = smoke["scheduler_stats"](shell)
                    for key in (b"tlb_remote_acks", b"text_remote_acks"):
                        if after.get(key, 0) <= before.get(key, 0):
                            raise RuntimeError(f"{key.decode()} did not increase during SMP checks")
                print(f"SPARC64 T1 smoke passed on {args.cpus} CPUs")
            finally:
                process.terminate()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
