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
import select
import selectors
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time


DOMAIN = "interop.test"
USER = "glenda"
INITIAL = b"InitialTest2026!"
HOST_UPDATED = b"HostChanged2026!"
NATIVE_UPDATED = b"NativeChanged2026!"
LEGACY_UPDATED = b"LegacyChanged2026!"
RESTART_UPDATED = b"RestartChanged2026!"
FOSSIL_PASSWORD = "FossilTest2026!"
FOSSIL_ACCOUNTS = {b"backup": b"BackupTest2026!", b"reader": b"ReaderTest2026!"}
POP_SECRET = b"host-pop-secret"


def mail_digest(protocol, challenge, secret):
    if protocol == "apop":
        return hashlib.md5(challenge + secret).hexdigest().encode()
    return hmac.digest(secret, challenge, "md5").hex().encode()


def chap_proof(challenge, secret):
    identifier = b"\xa7"
    return identifier + hashlib.md5(identifier + secret + challenge).digest()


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


def counted(data):
    return struct.pack("<H", len(data)) + data


@contextlib.contextmanager
def factotum_file(endpoint, filename):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(10)
        stream.connect(str(endpoint))
        with stream.makefile("rb") as replies:
            def rpc(kind, payload):
                tag = 0xffff if kind == 100 else kind
                stream.sendall(struct.pack("<IBH", 7 + len(payload), kind, tag) + payload)
                length, reply, reply_tag = struct.unpack("<IBH", replies.read(7))
                if not 7 <= length <= 8192 or (reply, reply_tag) != (kind + 1, tag):
                    raise RuntimeError(f"unexpected factotum 9P reply: {reply}/{reply_tag}")
                return replies.read(length - 7)

            def write(data):
                assert rpc(118, struct.pack("<IQI", 2, 0, len(data)) + data) == struct.pack("<I", len(data))

            def command(verb):
                write(verb)
                reply = rpc(116, struct.pack("<IQI", 2, 0, 4096))
                assert struct.unpack_from("<I", reply)[0] == len(reply) - 4
                return reply[4:]

            rpc(100, struct.pack("<I", 8192) + counted(b"9P2000"))
            rpc(104, struct.pack("<II", 1, 0xffffffff) + counted(USER.encode()) + counted(b""))
            rpc(110, struct.pack("<IIH", 1, 2, 1) + counted(filename))
            rpc(112, struct.pack("<IB", 2, 2 if filename == b"rpc" else 1))
            yield command if filename == b"rpc" else write


def factotum_mail(binary, directory, address, key_file, secret, log):
    def authenticate(endpoint, protocol):
        with factotum_file(endpoint, b"rpc") as command:
            start = f"start proto={protocol} role=server dom={DOMAIN} user={USER}".encode()
            assert command(start) == b"ok"
            assert command(b"authinfo").startswith(b"error ")
            greeting = command(b"read")
            if protocol == "chap":
                assert greeting.startswith(b"ok ") and len(greeting) == 11
            else:
                assert re.fullmatch(rb"ok <[0-9a-f]{32}@interop\.test>", greeting)
            challenge = greeting[3:]
            assert command(b"write wrong-user").startswith(b"error ")
            for candidate, expected in ((b"wrong secret", b"error "), (secret, b"ok")):
                assert command(b"write " + USER.encode()) == b"ok"
                assert command(b"write malformed").startswith(b"error ")
                proof = (chap_proof(challenge, candidate) if protocol == "chap"
                         else mail_digest(protocol, challenge, candidate))
                assert command(b"write " + proof).startswith(expected)
            assert command(b"read") == b"done haveai"
            assert command(b"authinfo") == b"ok " + counted(USER.encode()) * 2 + bytes(4)
            return challenge

    def network_authenticate(endpoint, client, protocol, valid):
        with (factotum_file(endpoint, b"rpc") as server_rpc,
              factotum_file(client, b"rpc") as client_rpc):
            assert server_rpc(f"start proto={protocol} role=server dom={DOMAIN}".encode()).startswith(b"error ")
            assert server_rpc(f"start proto={protocol} role=server dom={DOMAIN} user={USER}".encode()) == b"ok"
            assert server_rpc(b"authinfo").startswith(b"error ")
            assert client_rpc(f"start proto={protocol} role=client".encode()) == b"ok"
            greeting = server_rpc(b"read")
            assert greeting.startswith(b"ok "), greeting
            challenge = greeting[3:]
            if protocol == "p9cr":
                assert re.fullmatch(rb"[0-9]{1,5}", challenge)
            else:
                assert len(challenge) == 16
            assert client_rpc(b"write " + challenge) == b"ok"
            reply = client_rpc(b"read")
            assert reply.startswith(b"ok "), reply
            assert server_rpc(b"write short").startswith(b"error ")
            proof = reply[3:]
            if not valid:
                proof = (b"1" if proof[:1] == b"0" else b"0") + proof[1:]
            status = server_rpc(b"write " + proof)
            if valid:
                assert status == b"ok", status
                assert server_rpc(b"read") == b"done haveai"
                assert server_rpc(b"authinfo") == b"ok " + counted(USER.encode()) * 2 + bytes(4)
            else:
                assert status.startswith(b"error "), status
                assert server_rpc(b"authinfo").startswith(b"error ")

    line = next(line for line in key_file.read_bytes().splitlines() if line.startswith(USER.encode() + b" "))
    for network_protocol, width in (("p9sk1", 14), ("dp9ik", 32)):
        keys = directory / f"factotum-{network_protocol}.keys"
        key = next(field for field in line.split()[1:] if len(field) == width)
        with os.fdopen(os.open(keys, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            output.write(USER.encode() + b" " + key + b"\n")
        endpoint = directory / f"factotum-{network_protocol}.sock"
        client = directory / f"factotum-client-{network_protocol}.sock"
        with (subprocess.Popen([binary, "--server", endpoint, DOMAIN, USER, keys, address],
                               stdout=log, stderr=log) as process,
              subprocess.Popen([binary, client, DOMAIN, USER, key_file],
                               stdout=log, stderr=log) as client_process):
            try:
                deadline = time.monotonic() + 5
                while not endpoint.is_socket() or not client.is_socket():
                    if (process.poll() is not None or client_process.poll() is not None
                            or time.monotonic() >= deadline):
                        raise RuntimeError("mail factotum did not publish its socket")
                    time.sleep(0.05)
                assert authenticate(endpoint, "apop") != authenticate(endpoint, "cram")
                challenge = authenticate(endpoint, "chap")
                assert challenge != authenticate(endpoint, "chap")
                with factotum_file(client, b"ctl") as write:
                    write(b"key proto=vnc role=client !password=" + secret)
                for protocol in ("p9cr", "vnc"):
                    for valid in (False, True, True):
                        network_authenticate(endpoint, client, protocol, valid)
            finally:
                process.terminate()
                client_process.terminate()
                process.wait(timeout=10)
                client_process.wait(timeout=10)

    endpoint = directory / "factotum-chap-client.sock"
    with subprocess.Popen([binary, endpoint, DOMAIN, USER, keys, address],
                          stdout=log, stderr=log) as process:
        try:
            deadline = time.monotonic() + 5
            while not endpoint.is_socket():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("CHAP factotum client did not publish its socket")
                time.sleep(0.05)
            with factotum_file(endpoint, b"ctl") as write:
                write(b"key proto=chap role=client user=" + USER.encode() + b" !password=" + secret)
            with factotum_file(endpoint, b"rpc") as command:
                assert command(b"start proto=chap role=client") == b"ok"
                assert command(b"write short").startswith(b"error ")
                assert command(b"write \xa7" + challenge) == b"ok"
                assert command(b"read") == b"ok " + chap_proof(challenge, secret)[1:]
                assert command(b"read") == b"done"
                assert command(b"authinfo").startswith(b"error ")
        finally:
            process.terminate()
            process.wait(timeout=10)


@contextlib.contextmanager
def auth_server(binary, key_file, log, domain=DOMAIN):
    with subprocess.Popen([binary, "server", "127.0.0.1:0", key_file, domain],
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


def factotum_domains(authsrv, binary, directory, log):
    def relay(sender, receiver, expected=None):
        reply = sender(b"read")
        assert reply.startswith(b"ok "), reply
        if expected is not None:
            assert reply[3:] == expected, reply
        assert receiver(b"write " + reply[3:]) == b"ok"

    branch = "branch.interop.test"
    client_user, server_user = USER.encode(), b"fileserver"
    with contextlib.ExitStack() as resources:
        addresses, keys = {}, {}
        for domain, material in ((DOMAIN, b"0123456789abcd"), (branch, b"db" * 16)):
            store = directory / domain
            store.mkdir(mode=0o700)
            database = store / "keys"
            keys[domain] = (material, (b"35" if domain == DOMAIN else b"a6") * (len(material) // 2))
            data = b"".join(user + b" " + key + b"\n" for user, key in zip((client_user, server_user), keys[domain]))
            database.write_bytes(data)
            database.chmod(0o600)
            addresses[domain] = resources.enter_context(auth_server(authsrv, database, log, domain))
        commands = []
        for index, (role, user) in enumerate((("client", client_user), ("server", server_user))):
            keyfile = directory / f"domain-{role}.keys"
            keyfile.write_bytes(user + b" " + keys[DOMAIN][index] + b"\n")
            keyfile.chmod(0o600)
            endpoint = directory / f"domain-{role}.sock"
            flags = ["--server"] if role == "server" else []
            process = resources.enter_context(subprocess.Popen(
                [binary, *flags, endpoint, DOMAIN, user, keyfile, addresses[DOMAIN],
                 f"--auth-domain={branch}={addresses[branch]}"], stdout=log, stderr=log))
            resources.callback(process.wait, timeout=10)
            resources.callback(process.terminate)
            deadline = time.monotonic() + 5
            while not endpoint.is_socket():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{role} factotum did not publish its socket")
                time.sleep(0.05)
            with factotum_file(endpoint, b"ctl") as write:
                write(f"key proto=dp9ik dom={branch} user=".encode() + user + b" !hex=" + keys[branch][index])
            commands.append(resources.enter_context(factotum_file(endpoint, b"rpc")))

        client, server = commands
        for domain, protocol in ((branch, "dp9ik"), (DOMAIN, "p9sk1")):
            scope = f" dom={domain}" if domain == DOMAIN else ""
            assert client(f"start proto=p9any role=client{scope}".encode()) == b"ok"
            assert server(b"start proto=p9any role=server") == b"ok"
            relay(server, client, f"v.2 dp9ik@{branch} p9sk1@{DOMAIN}\0".encode())
            relay(client, server, f"{protocol} {domain}\0".encode())
            relay(server, client, b"OK\0")
            relay(client, server)
            relay(server, client)
            if protocol == "dp9ik":
                relay(client, server)
            relay(client, server)
            relay(server, client)
            assert client(b"read") == server(b"read") == b"done haveai"
            info = client(b"authinfo")
            assert info == server(b"authinfo")
            assert info.startswith(b"ok " + counted(client_user) * 2 + bytes(2))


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


def native_chap(source, directory, address, password, secret, log):
    profile = network_profile(address.rsplit(":", 1)[1]) + f"""
auth/factotum -np
echo 'key proto=dp9ik dom={DOMAIN} user={USER} !password={password}' >/mnt/factotum/ctl
{{
fn w {{echo -n $"* >[1=3]}}
fn r {{dd -bs 4096 -count 1 -quiet 1 <[0=3]}}
w start 'proto=chap' 'role=server' 'dom={DOMAIN}'
~ `{{r}} ok || exit start
w read
r | xd -1x
d=`{{read}}
w write {USER}
~ `{{r}} ok || exit user
{{echo -n 'write '; ascii -8ct $d | dd -bs 17 -count 1 -quiet 1}} >/tmp/p
cat /tmp/p >[1=3]
~ `{{r}} ok || exit proof
w read
x=`{{r}}
~ $"x 'done haveai' || exit done
echo CHAP-OK
}} <>[3]/mnt/factotum/rpc
"""
    with native_console(boot_smoke(), source, directory, profile, log) as (serial, wait):
        wait(rb"(?m)^0+ +6f 6b 20 ", "CHAP challenge prefix")
        dump = wait(rb"\r?\n", "CHAP challenge bytes")
        wire = b"ok " + bytes.fromhex(dump.decode())
        assert wire.startswith(b"ok ") and len(wire) == 11, dump
        serial.send(b" ".join(f"{byte:02x}".encode() for byte in chap_proof(wire[3:], secret)))
        wait(rb"CHAP-OK\r?\n", "native CHAP authentication")


def native_network_challenges(source, directory, address, password, secret, log, factotum, key_file):
    profile = network_profile(address.rsplit(":", 1)[1]) + f"""
auth/factotum -np
echo 'key proto=dp9ik dom={DOMAIN} user={USER} !password={password}' >/mnt/factotum/ctl
for(p in p9cr vnc) {{
{{
fn w {{echo -n $"* >[1=3]}}
fn r {{dd -bs 4096 -count 1 -quiet 1 <[0=3]}}
w start 'proto='^$p 'role=server' 'dom={DOMAIN}' 'user={USER}'
~ `{{r}} ok || exit
echo NET-C $p
w read
r|xd -1x
echo NET-R
d=`{{read}}
n=16
if(~ $p p9cr) n=8
{{echo -n 'write ';ascii -8ct $d|dd -bs $n -count 1 -quiet 1}} >/tmp/p
cat /tmp/p >[1=3]
~ `{{r}} ok || exit
w read
r;echo
}} <>[3]/mnt/factotum/rpc
}}
"""
    endpoint = directory / "native-network-factotum.sock"
    with subprocess.Popen([factotum, endpoint, DOMAIN, USER, key_file], stdout=log, stderr=log) as client:
        try:
            deadline = time.monotonic() + 5
            while not endpoint.is_socket():
                if client.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("native challenge client did not publish its socket")
                time.sleep(0.05)
            with factotum_file(endpoint, b"ctl") as write:
                write(b"key proto=vnc role=client !password=" + secret)
            with native_console(boot_smoke(), source, directory, profile, log) as (serial, wait):
                for protocol in (b"p9cr", b"vnc"):
                    wait(rb"(?m)^NET-C " + protocol + rb"\r?\n", "network challenge prefix")
                    dump = wait(rb"(?m)^NET-R\r?\n", "network challenge bytes")
                    rows = re.findall(rb"(?m)^[0-9a-f]+ +((?:[0-9a-f]{2} *)+)\r?$", dump)
                    wire = bytes.fromhex(b" ".join(rows).decode())
                    assert wire.startswith(b"ok "), dump
                    with factotum_file(endpoint, b"rpc") as command:
                        assert command(b"start proto=" + protocol + b" role=client") == b"ok"
                        assert command(b"write " + wire[3:]) == b"ok"
                        proof = command(b"read")
                    assert proof.startswith(b"ok "), proof
                    serial.send(b" ".join(f"{byte:02x}".encode() for byte in proof[3:]))
                    wait(rb"(?m)^done haveai\r?\n", "native network authentication")
        finally:
            client.terminate()
            client.wait(timeout=10)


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


def fossil_write(binary, factotum, directory, address, key_file, protocol, password, native_iso, log):
    def start(resources, arguments, ready=None):
        process = resources.enter_context(subprocess.Popen(
            arguments, stdout=subprocess.PIPE if ready is None else log, stderr=log))
        resources.callback(process.wait, timeout=10)
        resources.callback(process.terminate)
        if ready is None:
            if not select.select([process.stdout], [], [], 10)[0]:
                raise RuntimeError("Fossil did not publish its address")
            return process, int(process.stdout.readline().strip().rsplit(b":", 1)[1])
        deadline = time.monotonic() + 5
        while not ready.is_socket():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("factotum did not publish its socket")
            time.sleep(0.05)

    @contextlib.contextmanager
    def fossil_client(port):
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn, conn.makefile("rb") as replies:
            def call(kind, body, expected=None):
                tag = 0xffff if kind == 100 else kind
                conn.sendall(struct.pack("<IBH", 7 + len(body), kind, tag) + body)
                size, reply, received_tag = struct.unpack("<IBH", replies.read(7))
                assert 7 <= size <= 8192 and received_tag == tag
                payload = replies.read(size - 7)
                assert reply == (kind + 1 if expected is None else expected), (reply, payload)
                return payload

            call(100, struct.pack("<I", 8192) + counted(b"9P2000"))
            yield call

    def attach(user, aname, afid=7, fid=1):
        return struct.pack("<II", fid, afid) + counted(user) + counted(aname)

    def put(call, fid, data):
        payload = struct.pack("<IQI", fid, 0, len(data)) + data
        assert call(118, payload) == struct.pack("<I", len(data))

    def get(call, fid, count):
        payload = call(116, struct.pack("<IQI", fid, 0, count))
        assert int.from_bytes(payload[:4], "little") == len(payload) - 4
        return payload[4:]

    def complete_auth(call, client):
        assert client(b"start proto=p9any role=client") == b"ok"

        def from_server(expected=None):
            data = get(call, 7, 2) + get(call, 7, 4096)
            if expected is not None:
                assert data == expected, data
            assert client(b"write " + data) == b"ok"

        def from_client(expected=None):
            response = client(b"read")
            assert response.startswith(b"ok "), response
            data = response[3:]
            if expected is not None:
                assert data == expected, data
            put(call, 7, data[:1])
            put(call, 7, data[1:])

        offer = f"{protocol}@{DOMAIN}"
        if protocol == "dp9ik":
            offer += f" p9sk1@{DOMAIN}"
        from_server(f"v.2 {offer}\0".encode())
        from_client(f"{protocol} {DOMAIN}\0".encode())
        from_server(b"OK\0")
        from_client()
        from_server()
        if protocol == "dp9ik":
            from_client()
        from_client()
        from_server()
        assert client(b"read") == b"done haveai"

    @contextlib.contextmanager
    def logged_in(port, identity):
        with fossil_client(port) as call, factotum_file(clients[identity], b"rpc") as client:
            assert call(102, struct.pack("<I", 7) + counted(identity) + counted(b""))[0] == 8
            complete_auth(call, client)
            call(104, attach(identity, b""))
            call(120, struct.pack("<I", 7))
            yield call

    def walk(call, fid, name):
        return call(110, struct.pack("<IIH", 1, fid, 1) + counted(name))

    def check_roles(port, after_restart):
        with fossil_client(port) as old_connection:
            old_connection(104, attach(b"backup", b""), 107)
        with logged_in(port, b"reader") as reader:
            walk(reader, 2, b"written")
            reader(112, struct.pack("<IB", 2, 0))
            assert get(reader, 2, 64) == b"authenticated Fossil write"
            walk(reader, 3, b"shared")
            reader(112, struct.pack("<IB", 3, 0), 107)
            reader(114, struct.pack("<I", 1) + counted(b"denied") + struct.pack("<IB", 0o644, 2), 107)
        with logged_in(port, b"backup") as backup:
            walk(backup, 2, b"shared")
            backup(112, struct.pack("<IB", 2, 2))
            data = b"service access" if after_restart else b"shared content"
            assert get(backup, 2, 64) == data
            if not after_restart:
                put(backup, 2, b"service access")

    image_directory = directory / f"fossil-images-{protocol}"
    image_directory.mkdir(mode=0o700)
    image = image_directory / "rust-auth.image"
    subprocess.run([binary, image, "format", str(4 << 20)], stdout=log, stderr=log, timeout=15, check=True)
    namespace = directory / f"fossil-auth-{protocol}"
    namespace.mkdir(mode=0o700)
    user = USER.encode()
    with contextlib.ExitStack() as resources:
        clients = {}
        accounts = [user, *FOSSIL_ACCOUNTS] if protocol == "dp9ik" else [user]
        for identity in (b"fossilhost", *accounts):
            role = identity.decode()
            keys = namespace / f"{role}.keys"
            row = next(line for line in key_file.read_bytes().splitlines() if line.startswith(identity + b" "))
            with os.fdopen(os.open(keys, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
                fields = row.split()
                output.write(b" ".join(fields[:3] if protocol == "dp9ik" else fields[:2]) + b"\n")
            endpoint = namespace / f"{role}.sock"
            flags = ["--server"] if identity == b"fossilhost" else []
            start(resources, [factotum, *flags, endpoint, DOMAIN, identity, keys, address], endpoint)
            clients[identity] = endpoint

        policy = [USER]
        if protocol == "dp9ik":
            users = namespace / "users"
            users.write_text(f"adm:{USER}::backup\nbackup:backup::\nreader:reader::\n"
                             f"other:unchanged::\nwrite:write::{USER},backup\n", encoding="ascii")
            policy = ["--users", users]
        command = [binary, image, "serve-write-auth", "127.0.0.1:0", clients[b"fossilhost"], *policy]
        server, port = start(resources, command)
        auth_body = struct.pack("<I", 7) + counted(user) + counted(b"")
        with fossil_client(port) as unauthenticated:
            unauthenticated(104, attach(user, b"", afid=0xffffffff), 107)
            unauthenticated(102, struct.pack("<I", 7) + counted(b"intruder") + counted(b""), 107)
        with fossil_client(port) as mounted, factotum_file(clients[user], b"rpc") as client:
            assert mounted(102, auth_body)[0] == 8
            mounted(100, struct.pack("<I", 8192) + counted(b"9P2000"))
            mounted(104, attach(user, b""), 107)
            mounted(116, struct.pack("<IQI", 7, 0, 4096), 107)
            assert mounted(102, auth_body)[0] == 8
            mounted(104, attach(user, b""), 107)
            mounted(104, attach(user, b"main"), 107)
            complete_auth(mounted, client)
            with fossil_client(port) as unbound:
                unbound(104, attach(user, b""), 107)
            mounted(104, attach(user, b"main"), 107)
            if protocol == "dp9ik":
                mounted(104, attach(b"unchanged", b""), 107)
            mounted(104, attach(user, b""))
            mounted(118, struct.pack("<IQI", 7, 0, 1) + b"x", 107)
            mounted(120, struct.pack("<I", 7))
            mounted(104, attach(user, b"", fid=3), 107)
            mounted(114, struct.pack("<I", 1) + counted(b"written") + struct.pack("<IB", 0o644, 2))
            put(mounted, 1, b"authenticated Fossil write")
            assert get(mounted, 1, 64) == b"authenticated Fossil write"
        if protocol == "dp9ik":
            with logged_in(port, user) as owner:
                owner(114, struct.pack("<I", 1) + counted(b"shared") + struct.pack("<IB", 0o660, 2))
                put(owner, 1, b"shared content")
                # Tcreate masks inherited permissions. Set the group mode on the open fid.
                stat = (b"\xff" * 19 + struct.pack("<I", 0o660) + b"\xff" * 16
                        + counted(b"") + counted(b"") + counted(user) + counted(b""))
                owner(126, struct.pack("<IHH", 1, len(stat) + 2, len(stat)) + stat)
            check_roles(port, after_restart=False)
            server.terminate()
            server.wait(timeout=10)
            _, port = start(resources, command)
            check_roles(port, after_restart=True)
            log.write(b"Fossil ordinary-user and shared-group service-account accesses passed before and after restart\n")
        if native_iso:
            profile = network_profile(address.rsplit(":", 1)[1]) + f"""
auth/factotum -np
echo 'key proto={protocol} dom={DOMAIN} user={USER} !password={password}' >/mnt/factotum/ctl
mkdir /tmp/fossil
srv tcp!10.0.2.2!{port} fossil
mount -ck 'user={USER}' /srv/fossil /tmp/fossil || exit 'mount failed'
echo native-{protocol} >/tmp/fossil/native || exit 'create failed'
if(~ `{{cat /tmp/fossil/native}} native-{protocol}) echo NATIVE-FOSSIL-WRITE-OK
"""
            with native_console(boot_smoke(), native_iso, directory, profile, log) as (_, wait):
                wait(rb"(?m)^NATIVE-FOSSIL-WRITE-OK\r?$", "native 9front write to Rust Fossil")
    expected_files = {"written": b"authenticated Fossil write"}
    if native_iso:
        expected_files["native"] = f"native-{protocol}\n".encode()
    for name, expected in expected_files.items():
        observed = subprocess.check_output([binary, image, "cat", "/active/" + name], timeout=15, stderr=log)
        assert observed == expected, (name, observed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("authsrv", type=Path)
    parser.add_argument("passwd", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("--native-iso", type=Path)
    parser.add_argument("--plan9port", type=Path)
    parser.add_argument("--rust-factotum", type=Path)
    parser.add_argument("--mail-factotum", type=Path)
    parser.add_argument("--domain-factotum", type=Path)
    parser.add_argument("--fossil-write", nargs=2, type=Path, metavar=("FOSSIL", "FACTOTUM"))
    args = parser.parse_args()
    if (args.plan9port or args.rust_factotum) and not (args.native_iso and args.plan9port and args.rust_factotum):
        parser.error("the native mount requires --native-iso, --plan9port and --rust-factotum")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="auth-smoke-") as scratch, \
            args.log.open("wb", buffering=0) as log:
        directory = Path(scratch)
        key_file = directory / "keys"
        keys = [subprocess.run(command, input=INITIAL + b"\n", capture_output=True,
                               timeout=10, check=True).stdout.strip()
                for command in ([args.authsrv, "key"], [args.authsrv, "key", "dp9ik"])]
        other = b"unchanged 0123456789abcd\n"
        with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            output.write(USER.encode() + b" " + b" ".join(keys) + b"\n" + other)
            if args.rust_factotum or args.fossil_write:
                fossil_keys = [subprocess.run([args.authsrv, "key", *arguments],
                                              input=FOSSIL_PASSWORD.encode() + b"\n", capture_output=True,
                                              timeout=10, check=True).stdout.strip()
                               for arguments in ((), ("dp9ik",))]
                output.write(b"fossilhost " + b" ".join(fossil_keys) + b"\n")
            if args.fossil_write:
                for identity, password in FOSSIL_ACCOUNTS.items():
                    keys = [subprocess.run([args.authsrv, "key", *options], input=password + b"\n",
                                           capture_output=True, timeout=10, check=True).stdout.strip()
                            for options in ((), ("dp9ik",))]
                    output.write(identity + b" " + b" ".join(keys) + b"\n")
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
            if args.mail_factotum:
                factotum_mail(args.mail_factotum, directory, address, key_file, final_secret, log)
            if args.native_iso:
                native_mail(args.native_iso, directory, address, RESTART_UPDATED.decode(), final_secret, log)
                native_chap(args.native_iso, directory, address, RESTART_UPDATED.decode(), final_secret, log)
                if args.mail_factotum:
                    native_network_challenges(args.native_iso, directory, address, RESTART_UPDATED.decode(),
                                              final_secret, log, args.mail_factotum, key_file)
            if args.rust_factotum:
                native_mount(args.native_iso, directory, address, RESTART_UPDATED.decode(), args.plan9port,
                             args.rust_factotum, log)
            if args.fossil_write:
                for protocol in ("dp9ik", "p9sk1"):
                    fossil_write(*args.fossil_write, directory, address, key_file, protocol,
                                 RESTART_UPDATED.decode(), args.native_iso, log)
        assert b"secret=" + final_secret.ljust(32, b"\0").hex().encode() in key_file.read_bytes()
        assert other in key_file.read_bytes()
        assert key_file.stat().st_mode & 0o777 == 0o600
        assert not list(directory.glob(".authsrv-*"))
        if args.domain_factotum:
            factotum_domains(args.authsrv, args.domain_factotum, directory, log)
    print("dp9ik and legacy password changes and Inferno/POP secret updates survived authsrv restart"
          + (" and passed on native 9front" if args.native_iso else ""))
    print("APOP and CRAM-MD5 accepted the persisted POP secret"
          + (" through native 9front factotum and legacy authsrv requests" if args.native_iso else ""))
    if args.rust_factotum:
        print("native 9front factotum mounted Fossil using Rust dp9ik authentication")
    if args.mail_factotum:
        print("Rust factotum verified APOP, CHAP, CRAM, p9cr and VNC proofs through AuthPAK and p9sk1 tickets")
    if args.native_iso:
        print("Native 9front factotum verified a binary CHAP proof through Rust authsrv")
        if args.mail_factotum:
            print("Native 9front factotum verified p9cr and VNC proofs through Rust authsrv")
    if args.domain_factotum:
        print("Rust factotum negotiated dp9ik and p9sk1 through two independent authentication domains")
    if args.fossil_write:
        print("Rust Fossil authenticated writable 9P with dp9ik and p9sk1 and retained data after restart"
              + (", including writes from native 9front" if args.native_iso else ""))


if __name__ == "__main__":
    main()
