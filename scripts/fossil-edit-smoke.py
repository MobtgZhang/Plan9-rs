#!/usr/bin/env python3
"""Check Rust Fossil edits with plan9port flchk, Fossil and 9p."""

import argparse
import importlib.util
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import tempfile


def console_helper():
    spec = importlib.util.spec_from_file_location("boot_smoke", Path(__file__).with_name("boot-smoke.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.fossil_console


def checked(argv, env, log):
    output = subprocess.check_output(argv, env=env, stderr=subprocess.STDOUT, timeout=45)
    log.write(output)
    return output


def check_labels(image, bins, env, log):
    output = checked([bins / "fossil/flchk", "-f", image], env, log)
    for line in output.splitlines():
        assert not line.startswith((b"error:", b"# ")), line
        assert b"could not" not in line, line
    assert re.search(rb"lost=0\(", output), output


def check_image(binary, image, bins, env, log, directory):
    older = directory / "original"
    newer = directory / "replacement"
    original = bytes(range(252)) * 16_000
    replacement = b"replacement\n"
    older.write_bytes(original)
    newer.write_bytes(replacement)
    checked([binary, image, "edit", "mkdir", "/active/test", "put", "/active/test/data", older,
             "snapshot", "kept", "put", "/active/test/data", newer], env, log)
    check_labels(image, bins, env, log)

    with console_helper()(bins, env, image, None, log, open_flags="-ArPV") as (port, _, _):
        client = [bins / "9p", "-n", "-a", f"tcp!127.0.0.1!{port}", "-A", "main"]
        paths = [("/active/test/data", replacement), ("/snapshot/kept/test/data", original)]
        for path, expected in paths:
            actual = subprocess.check_output([*client, "read", path], env=env, stderr=log, timeout=30)
            assert actual == expected, (path, len(actual), len(expected))
        log.write(b"plan9port 9P read back active data and the original snapshot\n")

    checked([binary, image, "edit", "drop-snapshot", "kept", "reclaim"], env, log)
    check_labels(image, bins, env, log)
    assert checked([binary, image, "cat", "/active/test/data"], env, log) == replacement


def rename_and_truncate(address, parents, name, length):
    def string(value):
        return struct.pack("<H", len(value)) + value

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect(address)
        with sock.makefile("rb") as reply:
            def call(kind, tag, body):
                sock.sendall(struct.pack("<IBH", 7 + len(body), kind, tag) + body)
                size, received, actual_tag = struct.unpack("<IBH", reply.read(7))
                body = reply.read(size - 7)
                assert (received, actual_tag) == (kind + 1, tag), (received, actual_tag, body)
                return body

            call(100, 0xffff, struct.pack("<I", 8192) + string(b"9P2000"))
            call(104, 1, struct.pack("<II", 1, 0xffffffff) + string(b"adm") + string(b""))
            walked = call(110, 2, struct.pack("<IIH", 1, 2, len(parents)) + b"".join(map(string, parents)))
            assert int.from_bytes(walked[:2], "little") == len(parents), walked
            fields = struct.pack("<HI13sIIIQ", 0xffff, 0xffffffff, b"\xff" * 13,
                                 0o640, 0xffffffff, 27, length) + string(name) + b"\0" * 6
            stat = string(fields)
            call(126, 3, struct.pack("<I", 2) + string(stat))


def check_online(binary, image, bins, env, log, directory):
    endpoint = directory / "online"
    payload = bytes(range(252)) * 72
    with subprocess.Popen(
        [binary, image, "serve-write", endpoint], env=env,
        stdout=subprocess.PIPE, stderr=log,
    ) as server:
        try:
            assert select.select([server.stdout], [], [], 10)[0], "writable listener did not start"
            address = server.stdout.readline().strip().decode()
            assert address == str(endpoint / "9p"), address
            assert endpoint.stat().st_mode & 0o777 == 0o700
            assert (endpoint / "9p").stat().st_mode & 0o777 == 0o600
            assert (endpoint / "ctl").stat().st_mode & 0o777 == 0o600
            client = [bins / "9p", "-n", "-a", f"unix!{address}"]
            checked([*client, "create", "/test/online-data"], env, log)
            subprocess.run([*client, "write", "/test/online-data"], input=payload,
                           env=env, timeout=30, stdout=log, stderr=log, check=True)
            assert subprocess.check_output([*client, "read", "/test/online-data"],
                                           env=env, stderr=log, timeout=30) == payload
            checked([binary, "ctl", endpoint, "snapshot", "drop-me"], env, log)
            checked([binary, "ctl", endpoint, "snapshot", "online"], env, log)
            checked([binary, "ctl", endpoint, "drop-snapshot", "drop-me"], env, log)
            checked([binary, "ctl", endpoint, "reclaim"], env, log)
            subprocess.run([*client, "write", "/test/online-data"], input=b"new-and-truncated",
                           env=env, timeout=30, stdout=log, stderr=log, check=True)
            rename_and_truncate(address, (b"test", b"online-data"), b"online-renamed", 3)
            assert subprocess.check_output([*client, "read", "/test/online-renamed"],
                                           env=env, stderr=log, timeout=30) == b"new"
            assert subprocess.check_output([*client, "-A", "main", "read", "/snapshot/online/test/online-data"],
                                           env=env, stderr=log, timeout=30) == payload
        finally:
            server.kill()
            server.wait(timeout=5)
    (endpoint / "9p").unlink(missing_ok=True)
    (endpoint / "ctl").unlink(missing_ok=True)
    endpoint.rmdir()
    check_labels(image, bins, env, log)
    with console_helper()(bins, env, image, None, log, open_flags="-ArPV") as (port, _, _):
        client = [bins / "9p", "-n", "-a", f"tcp!127.0.0.1!{port}", "-A", "main"]
        assert subprocess.check_output([*client, "read", "/active/test/online-renamed"],
                                       env=env, stderr=log, timeout=30) == b"new"
        assert subprocess.check_output([*client, "read", "/snapshot/online/test/online-data"],
                                       env=env, stderr=log, timeout=30) == payload
        assert b"drop-me" not in checked([*client, "ls", "/snapshot"], env, log)
    log.write(b"native Fossil read the renamed active file and original snapshot after SIGKILL\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("plan9port", type=Path)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    plan9 = args.plan9port.resolve()
    bins = plan9 / "bin"
    env = dict(os.environ, PLAN9=str(plan9), PATH=f"{bins}:{os.environ['PATH']}")
    with tempfile.TemporaryDirectory(prefix="fossil-edit-") as root, args.log.open("wb") as log:
        directory = Path(root)
        rust_image = directory / "rust.image"
        native_image = directory / "native.image"
        checked([args.binary.resolve(), rust_image, "format", "8388608"], env, log)
        with native_image.open("xb") as image:
            image.truncate(8 * 1024 * 1024)
        checked([bins / "fossil/flfmt", "-y", native_image], env, log)
        for image in [rust_image, native_image]:
            check_image(args.binary.resolve(), image, bins, env, log, directory)
            check_online(args.binary.resolve(), image, bins, env, log, directory)
    print("Offline edits and online writes passed on Rust-formatted and plan9port-formatted images")


if __name__ == "__main__":
    main()
