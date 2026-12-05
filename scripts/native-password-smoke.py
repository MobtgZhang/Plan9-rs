#!/usr/bin/env python3
"""Exercise dp9ik and legacy password changes with optional native 9front authentication."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import hmac
import importlib.util
import os
from pathlib import Path
from queue import Queue
import re
import selectors
import shutil
import socket
import subprocess
import tempfile
import threading


DOMAIN = "interop.test"
USER = "glenda"
INITIAL = b"InitialTest2026!"
HOST_UPDATED = b"HostChanged2026!"
NATIVE_UPDATED = b"NativeChanged2026!"
LEGACY_UPDATED = b"LegacyChanged2026!"
RESTART_UPDATED = b"RestartChanged2026!"
FOSSIL_PASSWORD = "FossilTest2026!"
POP_SECRET = b"host-pop-secret"


def mail_digest(protocol, challenge, secret):
    if protocol == "apop":
        return hashlib.md5(challenge + secret).hexdigest().encode()
    return hmac.digest(secret, challenge, "md5").hex().encode()


def host_mail(address, secret):
    for protocol, kind in (("apop", 7), ("cram", 12)):
        request = bytes([kind]) + bytes(28) + DOMAIN.encode().ljust(48, b"\0")
        account = USER.encode().ljust(28, b"\0")
        host, port = address.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=10) as stream, stream.makefile("rb") as reply:
            stream.sendall(request + bytes(8) + account + bytes(28))
            assert reply.read(1) == b"\x09"
            challenge = reply.read(int(reply.read(5)))
            assert re.fullmatch(rb"<[0-9a-f]{32}@interop\.test>", challenge)
            for candidate, status in ((b"wrong secret", b"\x05"), (secret, b"\x04")):
                stream.sendall(request + b"testchal" + account + account + mail_digest(protocol, challenge, candidate))
                assert reply.read(1) == status
                size = 65 - 1 if status == b"\x05" else 72 + 13
                assert len(reply.read(size)) == size


@contextlib.contextmanager
def auth_server(binary, key_file, log):
    with subprocess.Popen([binary, "server", "127.0.0.1:0", key_file, DOMAIN],
                          stdout=subprocess.PIPE, stderr=log) as server:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(server.stdout, selectors.EVENT_READ)
                if not selector.select(10):
                    raise TimeoutError("authsrv listening address not received")
                address = server.stdout.readline().strip().decode()
                if not re.fullmatch(r"127\.0\.0\.1:\d+", address):
                    raise RuntimeError("authsrv failed to start")
            yield address
        finally:
            server.terminate()
            server.wait(timeout=10)


def host_change(binary, address, old, new, success=True, *, legacy=False, secret=None):
    flags = (["-1"] if legacy else []) + (["-s"] if secret is not None else [])
    prompts = [old, new] + ([secret] if secret is not None else [])
    result = subprocess.run([binary, *flags, address, USER, DOMAIN], input=b"\n".join(prompts) + b"\n",
                            capture_output=True, timeout=15)
    if (result.returncode == 0) != success:
        raise RuntimeError(f"unexpected passwd result: {result.stderr.decode().strip()}")
    return result.stderr


def boot_smoke():
    spec = importlib.util.spec_from_file_location("boot_smoke", Path(__file__).with_name("boot-smoke.py"))
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    return smoke


def network_profile(port):
    return f"""ip/ipconfig -g 10.0.2.2 ether /net/ether0 10.0.2.15 255.255.255.0
ramfs -m /tmp
echo 'authdom={DOMAIN} auth=tcp!10.0.2.2!{port}' >/tmp/interop.ndb
ndb/cs -f /tmp/interop.ndb
"""


@contextlib.contextmanager
def native_console(smoke, source, directory, profile, log):
    iso = directory / "native.iso"
    replacements = {
        "/cfg/plan9.ini": b"cdboot=yes\nconsole=0\nvgasize=text\nbootfile=/amd64/9pc64\n",
        "/usr/glenda/lib/profile": profile.encode(),
    }
    command = ["xorriso", "-indev", str(source)]
    for name in replacements:
        command += ["-find", name, "-exec", "report_lba", "--"]
    layout = subprocess.run(command, capture_output=True, text=True, timeout=30, check=True).stdout
    shutil.copyfile(source, iso)
    with iso.open("r+b") as image:
        for name, contents in replacements.items():
            extents = re.findall(rf"^File data lba:\s*0\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'{re.escape(name)}'$",
                                 layout, re.MULTILINE)
            if len(extents) != 1:
                raise RuntimeError(f"unexpected ISO layout for {name}")
            block, blocks, size = map(int, extents[0])
            if len(contents) > size or size > blocks * 2048 or block * 2048 + size > source.stat().st_size:
                raise RuntimeError(f"cannot replace {name} in native ISO")
            image.seek(block * 2048)
            image.write(contents.ljust(size, b"\n"))

    qemu = ["qemu-system-x86_64", "-cpu", "max", "-m", "512", "-boot", "d", "-cdrom", iso,
            "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "user,model=e1000"]
    with selectors.DefaultSelector() as selector, subprocess.Popen(
        qemu, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as process:
        def wait(pattern, description, timeout=60):
            return serial.read_until(re.compile(pattern), timeout, description)

        serial = smoke.SerialShell(process, selector, log)
        try:
            wait(rb"bootargs is [^\r\n]+\] ", "9front boot prompt", 90)
            serial.send(b"")
            wait(rb"user\[glenda\]: ", "9front login prompt")
            serial.send(b"")
            yield serial, wait
        finally:
            process.kill()
            process.wait(timeout=10)
            iso.unlink()


def native_change(source, directory, address, log, old, new, *, legacy=False, change_secret=False):
    option = "-1 " if legacy else ""
    profile = network_profile(address.rsplit(":", 1)[1]) + f"""
if(/bin/passwd {option}{USER}@{DOMAIN}) echo NATIVE-PASSWD-OK
if not echo NATIVE-PASSWD-FAILED
"""
    with native_console(boot_smoke(), source, directory, profile, log) as (serial, wait):
        wait(rb"Password:\s*", "old password prompt")
        serial.send(old)
        wait(rb"change Plan 9 Password\? \[y/n\]:\s*", "password change prompt")
        serial.send(b"y")
        wait(rb"Password:\s*", "new password prompt")
        serial.send(new)
        wait(rb"Confirm password:\s*", "confirmation prompt")
        serial.send(new)
        wait(rb"change Inferno/POP secret\? \[y/n\]:\s*", "secret change prompt")
        serial.send(b"y" if change_secret else b"n")
        if change_secret:
            wait(rb"make it the same as your plan 9 password\? \[y/n\]:\s*", "secret value prompt")
            serial.send(b"y")
        wait(rb"NATIVE-PASSWD-OK\r?\n", "native password change")


def native_mail(source, directory, address, password, secret, log):
    profile = network_profile(address.rsplit(":", 1)[1]) + f"""
auth/factotum -np
echo 'key proto=dp9ik dom={DOMAIN} user={USER} !password={password}' >/mnt/factotum/ctl
fn rpc {{echo -n $"* >[1=3]; dd -bs 4096 -count 1 -quiet 1 <[0=3]}}
for(p in apop cram) {{
{{
~ `{{rpc start 'proto='^$p 'role=server' 'dom={DOMAIN}'}} ok || exit start
echo $p `{{rpc read}}
d=`{{read}}
~ `{{rpc write {USER}}} ok || exit user
~ `{{rpc write $d}} ok || exit digest
r=`{{rpc read}}
~ $"r 'done haveai' || exit done
echo MAIL-OK $p
}} <>[3]/mnt/factotum/rpc
}}
"""
    with native_console(boot_smoke(), source, directory, profile, log) as (serial, wait):
        for protocol in ("apop", "cram"):
            wait(protocol.encode() + rb" ok ", protocol + " challenge prefix")
            challenge = wait(rb"\r?\n", protocol + " challenge")
            assert re.fullmatch(rb"<[0-9a-f]{32}@interop\.test>", challenge)
            serial.send(mail_digest(protocol, challenge, secret))
            wait(rb"MAIL-OK " + protocol.encode() + rb"\r?\n", protocol + " authentication")


def native_mount(source, directory, address, password, plan9, factotum, log):
    smoke = boot_smoke()
    namespace = directory.resolve() / "fs-agent"
    namespace.mkdir(mode=0o700)
    binaries = plan9.resolve() / "bin"
    environment = dict(os.environ, PLAN9=str(binaries.parent), NAMESPACE=str(namespace),
                       PATH=f"{binaries}{os.pathsep}{os.defpath}")
    disk = directory / "fossil.disk"
    with disk.open("wb") as image:
        image.truncate(64 * 1024 * 1024)
    subprocess.run([binaries / "fossil/flfmt", "-y", disk], env=environment,
                   stdout=log, stderr=log, timeout=20, check=True)
    enabled, finished, observed = threading.Event(), threading.Event(), Queue()
    enabled.set()
    with socket.socket() as relay, ThreadPoolExecutor(max_workers=1) as workers:
        port = smoke.listen_local(relay)
        server_port = int(address.rsplit(":", 1)[1])
        tickets = workers.submit(smoke.ticket_relay, relay, server_port, "dp9ik", enabled, finished, observed,
                                 log, identities=(b"fossilhost", USER.encode(), USER.encode()))
        try:
            with smoke.rust_factotum(factotum, namespace, DOMAIN, FOSSIL_PASSWORD, log,
                                     user="fossilhost", server=True, protocol="dp9ik"), \
                    smoke.fossil_console(binaries, environment, disk, None, log) as (fossil_port, console, _):
                console(b"fsys main create /active/proof glenda glenda d775")
                profile = network_profile(port) + f"""
auth/factotum -np
echo 'key proto=dp9ik dom={DOMAIN} user={USER} !password={password}' >/mnt/factotum/ctl
mkdir /tmp/fossil
srv tcp!10.0.2.2!{fossil_port} fossil-noauth
if(mount -n /srv/fossil-noauth /tmp/fossil) exit 'missing authentication'
srv tcp!10.0.2.2!{fossil_port} fossil
mount -ck 'user={USER}' /srv/fossil /tmp/fossil || exit 'mount failed'
echo native-dp9ik >/tmp/fossil/proof/data || exit 'write failed'
if(~ `{{cat /tmp/fossil/proof/data}} native-dp9ik) echo NATIVE-FACTOTUM-OK
"""
                with native_console(smoke, source, directory, profile, log) as (_, wait):
                    wait(rb"NATIVE-FACTOTUM-OK\r?\n", "native factotum authenticated mount")
        finally:
            finished.set()
            tickets.result(timeout=10)
    if observed.qsize() != 1 or observed.get_nowait() != "native-ticket":
        raise RuntimeError("expected one native factotum dp9ik ticket exchange")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("authsrv", type=Path)
    parser.add_argument("passwd", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("--native-iso", type=Path)
    parser.add_argument("--plan9port", type=Path)
    parser.add_argument("--rust-factotum", type=Path)
    args = parser.parse_args()
    if (args.plan9port or args.rust_factotum) and not (args.native_iso and args.plan9port and args.rust_factotum):
        parser.error("the native mount requires --native-iso, --plan9port and --rust-factotum")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.log.parent, prefix="auth-smoke-") as scratch, \
            args.log.open("wb", buffering=0) as log:
        directory = Path(scratch)
        key_file = directory / "keys"
        keys = [subprocess.run(command, input=INITIAL + b"\n", capture_output=True,
                               timeout=10, check=True).stdout.strip()
                for command in ([args.authsrv, "key"], [args.authsrv, "key", "dp9ik"])]
        other = b"unchanged 0123456789abcd\n"
        with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            output.write(USER.encode() + b" " + b" ".join(keys) + b"\n" + other)
            if args.rust_factotum:
                fossil_key = subprocess.run([args.authsrv, "key", "dp9ik"], input=FOSSIL_PASSWORD.encode() + b"\n",
                                            capture_output=True, timeout=10, check=True).stdout.strip()
                output.write(b"fossilhost " + fossil_key + b"\n")
        with auth_server(args.authsrv, key_file, log) as address:
            assert b"authentication failed" in host_change(args.passwd, address, b"wrong", HOST_UPDATED, False)
            assert b"at least 8 bytes" in host_change(args.passwd, address, INITIAL, b"short", False)
            host_change(args.passwd, address, INITIAL, HOST_UPDATED)
            host_change(args.passwd, address, INITIAL, RESTART_UPDATED, False)
            host_change(args.passwd, address, INITIAL, RESTART_UPDATED, False, legacy=True)
            host_change(args.passwd, address, HOST_UPDATED, b"", legacy=True, secret=POP_SECRET)
            assert b"secret=" + POP_SECRET.ljust(32, b"\0").hex().encode() in key_file.read_bytes()
            if args.native_iso:
                native_change(args.native_iso, directory, address, log, HOST_UPDATED, NATIVE_UPDATED)
                host_change(args.passwd, address, HOST_UPDATED, RESTART_UPDATED, False)
                native_change(args.native_iso, directory, address, log, NATIVE_UPDATED, LEGACY_UPDATED,
                              legacy=True, change_secret=True)
        final_secret = LEGACY_UPDATED if args.native_iso else POP_SECRET
        with auth_server(args.authsrv, key_file, log) as address:
            host_change(args.passwd, address, LEGACY_UPDATED if args.native_iso else HOST_UPDATED, RESTART_UPDATED)
            host_mail(address, final_secret)
            if args.native_iso:
                native_mail(args.native_iso, directory, address, RESTART_UPDATED.decode(), final_secret, log)
            if args.rust_factotum:
                native_mount(args.native_iso, directory, address, RESTART_UPDATED.decode(), args.plan9port,
                             args.rust_factotum, log)
        assert b"secret=" + final_secret.ljust(32, b"\0").hex().encode() in key_file.read_bytes()
        assert other in key_file.read_bytes()
        assert key_file.stat().st_mode & 0o777 == 0o600
        assert not list(directory.glob(".authsrv-*"))
    print("dp9ik and legacy password changes and Inferno/POP secret updates survived authsrv restart"
          + (" and passed on native 9front" if args.native_iso else ""))
    print("APOP and CRAM-MD5 accepted the persisted POP secret"
          + (" through native 9front factotum and legacy authsrv requests" if args.native_iso else ""))
    if args.rust_factotum:
        print("native 9front factotum mounted Fossil using Rust dp9ik authentication")


if __name__ == "__main__":
    main()
