#!/usr/bin/env python3
"""Create Plan9-rs storage images and inspect or extract panic dumps."""

import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory


PAGE = 4096
MAGIC = {"root": b"P9ROOT1\0", "dump": b"P9DUMP1\0", "swap": b"PLAN9SWAP1"}
MACHINES = {"x86": 3, "x86_64": 62, "aarch64": 183, "riscv64": 243, "loongarch64": 258, "mips64el": 8,
            "ppc32": 20, "power64": 21, "sparc64": 43}


def create_image(path, kind, size):
    if size < (64 << 20) or size % PAGE:
        raise ValueError("image must be at least 64 MiB and page aligned")
    with path.open("xb") as image:
        image.truncate(size)
        image.write(MAGIC[kind])


def create_data_image(path, kind, size):
    if size < (64 << 20) or size % PAGE:
        raise ValueError("image must be at least 64 MiB and page aligned")
    formatters = {
        "ext4": ["mkfs.ext4", "-q", "-F"],
        "ntfs": ["mkfs.ntfs", "-F", "-Q"],
        "fat32": ["mkfs.fat", "-F", "32"],
    }
    with path.open("xb") as image:
        try:
            image.truncate(size)
            if kind in ("ufs1", "ufs2"):
                with TemporaryDirectory() as source:
                    makefs = os.environ.get("PLAN9_MAKEFS", "makefs")
                    subprocess.run([makefs, "-t", "ffs", "-o", "version=" + kind[-1],
                                    "-B", "le", "-s", str(size), path, source], check=True)
            else:
                subprocess.run([*formatters[kind], path], check=True)
        except (OSError, subprocess.CalledProcessError):
            path.unlink()
            raise


def dump_info(image):
    image.seek(0)
    if image.read(8) != MAGIC["dump"]:
        raise ValueError("not a Plan9-rs dump disk")
    image.seek(PAGE)
    header = image.read(PAGE)
    if len(header) != PAGE or header[:4] != b"\x7fELF" or header[4] not in (1, 2) or header[5] not in (1, 2) or header[6] != 1:
        raise ValueError("no completed core on dump disk")
    endian = "<" if header[5] == 1 else ">"
    kind, machine, version = struct.unpack_from(endian + "HHI", header, 16)
    if (endian == ">") != (machine in (MACHINES["ppc32"], MACHINES["power64"], MACHINES["sparc64"])):
        raise ValueError("core byte order does not match the machine")
    elf32 = header[4] == 1
    expected_header = 52 if elf32 else 64
    program = struct.Struct(endian + ("8I" if elf32 else "II6Q"))
    phoff = struct.unpack_from(endian + ("I" if elf32 else "Q"), header, 28 if elf32 else 32)[0]
    header_size, entry_size, count = struct.unpack_from(endian + "HHH", header, expected_header - 12)
    if kind != 4 or machine not in MACHINES.values() or elf32 != (machine in (MACHINES["x86"], MACHINES["ppc32"])) or version != 1 \
            or phoff != expected_header or header_size != expected_header or entry_size != program.size \
            or not 0 < count <= (PAGE - phoff) // entry_size:
        raise ValueError("invalid ELF core header")
    end = PAGE
    physical_end = 0
    segments = []
    diagnostic = None
    for index in range(count):
        entry = program.unpack_from(header, phoff + index * entry_size)
        if elf32:
            kind, offset, vaddr, paddr, filesz, memsz, _, align = entry
        else:
            kind, _, offset, vaddr, paddr, filesz, memsz, align = entry
        if kind == 4:
            if diagnostic is not None or offset < phoff + count * entry_size or offset % 4 \
                    or not 20 <= filesz <= PAGE - offset or align != 4:
                raise ValueError("invalid panic diagnostic segment")
            namesz, descsz, note_type = struct.unpack_from(endian + "III", header, offset)
            if namesz != 8 or note_type != 1 or header[offset + 12:offset + 20] != b"Plan9rs\0" \
                    or (20 + descsz + 3) & ~3 != filesz:
                raise ValueError("invalid Plan9-rs panic note")
            diagnostic = header[offset + 20:offset + 20 + descsz]
            continue
        if kind != 1 or offset != end or filesz == 0 or filesz % PAGE or align != PAGE \
                or paddr < physical_end or paddr % PAGE or vaddr != paddr or filesz != memsz:
            raise ValueError("invalid physical memory segment")
        physical_end = paddr + filesz
        end += filesz
        segments.append((paddr, filesz, offset))
    if not segments or PAGE + end > image.seek(0, 2):
        raise ValueError("truncated panic core")
    return machine, end, segments, diagnostic


def extract_dump(source, output):
    with source.open("rb") as disk:
        _, remaining, _, _ = dump_info(disk)
        disk.seek(PAGE)
        with output.open("xb") as core:
            while remaining:
                chunk = disk.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("truncated panic core")
                if chunk.count(0) == len(chunk):
                    core.seek(len(chunk), 1)
                else:
                    core.write(chunk)
                remaining -= len(chunk)
            core.truncate(core.tell())


def symbolize_backtrace(diagnostic, machine, kernel):
    with kernel.open("rb") as image:
        header = image.read(20)
    if len(header) != 20 or header[:4] != b"\x7fELF" or header[5] not in (1, 2):
        raise ValueError("invalid kernel ELF")
    endian = "<" if header[5] == 1 else ">"
    if struct.unpack_from(endian + "HH", header, 16) != (2, machine):
        raise ValueError("kernel ELF does not match the dump machine")

    frames = re.findall(rb"^  #\d+ 0x([0-9a-f]+)$", diagnostic, re.MULTILINE)
    if not frames:
        raise ValueError("panic note contains no backtrace frames")
    # SPARC records the call PC. MIPS links past the delay slot. Other
    # ports record the next instruction, so look up the preceding byte.
    adjustment = {MACHINES["sparc64"]: 0, MACHINES["mips64el"]: 8}.get(machine, 1)
    addresses = [hex(max(0, int(frame, 16) - adjustment)) for frame in frames]
    resolver = os.environ.get("ADDR2LINE", "addr2line")
    result = subprocess.run([resolver, "-a", "-f", "-C", "-p", "-i", "-e", kernel, *addresses],
                            check=True, stdout=subprocess.PIPE, text=True, errors="replace")
    locations = [line for line in result.stdout.splitlines() if line.startswith("0x")]
    has_symbol = any(line.partition(": ")[2].split(" ", 1)[0] not in ("", "??") for line in locations)
    if len(locations) != len(addresses) or not has_symbol:
        raise ValueError("no backtrace symbols found in the supplied kernel ELF")
    return result.stdout


def diagnose_dump(source, kernel):
    with source.open("rb") as disk:
        machine, _, _, diagnostic = dump_info(disk)
    if not diagnostic:
        raise ValueError("panic note is missing")
    symbols = symbolize_backtrace(diagnostic, machine, kernel) if kernel else None
    print(diagnostic.decode("utf-8", errors="replace").rstrip())
    if symbols:
        print(symbols, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    init = sub.add_parser("create")
    init.add_argument("kind", choices=MAGIC)
    init.add_argument("image", type=Path)
    init.add_argument("size_mib", type=int)
    data = sub.add_parser("data", help="format a new data disk (default: EXT4)")
    data.add_argument("image", type=Path)
    data.add_argument("size_mib", type=int)
    data.add_argument("--format", choices=("ext4", "ntfs", "fat32", "ufs1", "ufs2"), default="ext4")
    extract = sub.add_parser("extract")
    extract.add_argument("image", type=Path)
    extract.add_argument("core", type=Path)
    diagnose = sub.add_parser("diagnose", help="show the panic note and optionally resolve its backtrace")
    diagnose.add_argument("image", type=Path)
    diagnose.add_argument("--kernel", type=Path, help="kernel ELF with symbols from the captured boot")
    args = parser.parse_args()
    try:
        if args.operation == "create":
            create_image(args.image, args.kind, args.size_mib << 20)
        elif args.operation == "data":
            create_data_image(args.image, args.format, args.size_mib << 20)
        elif args.operation == "extract":
            extract_dump(args.image, args.core)
        else:
            diagnose_dump(args.image, args.kernel)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
