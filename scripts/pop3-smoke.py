#!/usr/bin/env python3
"""Exercise rust-pop3 with Python's POP3 client over a private socket pair."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import poplib
import re
import secrets
import socket
import ssl
import subprocess
import tempfile


class Client(poplib.POP3):
    def _create_socket(self, timeout):
        self.sock.settimeout(timeout)
        return self.sock

    def __init__(self, transport):
        self.sock = transport
        super().__init__("local", timeout=10)


@contextlib.contextmanager
def session(binary, root, keyfile, *, trusted=False, stls=None):
    local, remote = socket.socketpair()
    with local, remote:
        options = ["--trusted-transport"] if trusted else []
        if stls:
            options = ["--stls", *stls]
        with subprocess.Popen([binary, *options, root, keyfile, "localhost"], stdin=remote, stdout=remote) as process:
            remote.close()
            client = Client(local)
            try:
                yield client
            finally:
                client.close()
                local.close()
                if process.wait(timeout=10) != 0:
                    raise RuntimeError("POP3 subprocess failed")


def reject(operation):
    try:
        operation()
    except poplib.error_proto as error:
        assert error.args[0].startswith(b"-ERR"), error
    else:
        raise AssertionError("POP3 server unexpectedly accepted the command")


def private_file(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        output.write(data)


def fixtures(directory):
    secret = secrets.token_hex(12)
    keyfile = directory / "keys"
    padded = secret.encode().ljust(32, b"\x00")
    aes = hashlib.pbkdf2_hmac("sha1", b"a private password", b"Plan 9 key derivation", 9001, 16)
    private_file(keyfile, f"alice 0123456789abcd {aes.hex()} secret={padded.hex()}\n".encode())
    root = directory / "mail"
    root.mkdir(mode=0o700)
    inbox = root / "alice"
    inbox.mkdir(mode=0o700)
    return root, keyfile, inbox, secret


def check(binary, directory):
    root, keyfile, inbox, secret = fixtures(directory)
    first = inbox / "01.eml"
    second = inbox / "02.eml"
    message_lines = [b"Subject: first", b"", b".dot", b".", b"last"]
    octets = sum(len(line) + 2 for line in message_lines)
    private_file(first, b"Subject: first\r\n\n.dot\n.\r\nlast")
    private_file(second, b"Subject: second\n\nbody\n")

    with session(binary, root, keyfile) as client:
        first_challenge = client.getwelcome()
        assert client.capa() == {"TOP": [], "UIDL": []}
        reject(lambda: client.user("alice"))
        reject(lambda: client._shortcmd("AUTH PLAIN"))
        reject(client.stat)
        reject(lambda: client.apop("../alice", secret))
        reject(lambda: client.apop("alice", "incorrect"))
        client.apop("alice", secret)
        assert client.noop() == b"+OK"
        assert client.stat() == (2, octets + len(b"Subject: second\r\n\r\nbody\r\n"))
        assert client.list(1) == f"+OK 1 {octets}".encode()
        assert client.list()[1][0] == f"1 {octets}".encode()
        assert client.uidl()[1] == [b"1 01.eml", b"2 02.eml"]
        assert client.retr(1)[1:] == (message_lines, octets)
        assert client.top(1, 0)[1] == message_lines[:2]
        assert client.top(1, 2)[1] == message_lines[:4]
        reject(lambda: client.top(1, -1))
        reject(lambda: client.retr(0))
        client.dele(1)
        reject(lambda: client.dele(1))
        reject(lambda: client.retr(1))
        assert client.uidl()[1] == [b"2 02.eml"]
        client.rset()
        assert client.uidl()[1] == [b"1 01.eml", b"2 02.eml"]
        with session(binary, root, keyfile) as concurrent:
            assert concurrent.getwelcome() != first_challenge
            reject(lambda: concurrent.apop("alice", secret))
            concurrent.quit()
        client.dele(1)

    assert first.is_file() and second.is_file()
    with session(binary, root, keyfile) as client:
        client.apop("alice", secret)
        assert client.uidl(1) == b"+OK 1 01.eml"
        client.dele(1)
        client.quit()

    assert not first.exists() and second.is_file()
    with session(binary, root, keyfile) as client:
        client.apop("alice", secret)
        assert client.uidl()[1] == [b"1 02.eml"]
        reject(lambda: client._shortcmd("X" * 511))

    with session(binary, root, keyfile, trusted=True) as client:
        assert "USER" in client.capa()
        reject(lambda: client.pass_("a private password"))
        assert client.user("missing") == client.user("alice")
        reject(lambda: client.pass_(secret))
        client.user("missing")
        reject(lambda: client.pass_("a private password"))
        client.user("alice")
        client.pass_("a private password")
        assert "USER" not in client.capa()
        assert client.stat() == (1, len(b"Subject: second\r\n\r\nbody\r\n"))
        client.quit()

    plain = base64.b64encode(b"\x00alice\x00a private password").decode()
    impersonation = base64.b64encode(b"bob\x00alice\x00a private password").decode()
    with session(binary, root, keyfile, trusted=True) as client:
        assert client.capa()["SASL"] == ["PLAIN"]
        reject(lambda: client._shortcmd(f"AUTH PLAIN {impersonation}"))
        reject(lambda: client._shortcmd("AUTH PLAIN ===="))
        client._putcmd("AUTH PLAIN")
        assert client._getline()[0] == b"+ "
        reject(lambda: client._shortcmd("*"))
        reject(client.stat)
        client._shortcmd(f"AUTH plain {plain}")
        assert "SASL" not in client.capa()
        reject(lambda: client._shortcmd(f"AUTH PLAIN {plain}"))
        assert client.stat()[0] == 1
        client.quit()

    with session(binary, root, keyfile, trusted=True) as client:
        client._putcmd("AUTH PLAIN")
        assert client._getline()[0] == b"+ "
        client._shortcmd(plain)
        assert client.stat()[0] == 1
        client.quit()


def check_native(binary, directory, iso, log):
    spec = importlib.util.spec_from_file_location(
        "native_password_smoke", Path(__file__).with_name("native-password-smoke.py"))
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)
    root, keyfile, inbox, secret = fixtures(directory)
    private_file(inbox / "interop.eml", b"From: glenda@example.org\nTo: alice@example.org\n"
                 b"Date: Sat, 5 Dec 2026 00:00:00 +0000\nMessage-ID: <interop@test.local>\n"
                 b"Subject: Interop\n\nNative POP3 message\n")

    def serve(listener):
        peer, _ = listener.accept()
        with peer:
            subprocess.run([binary, root, keyfile, "test.local"], stdin=peer, stdout=peer,
                           check=True, timeout=30)

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(90)
        address = f"tcp!10.0.2.2!{listener.getsockname()[1]}"
        worker = workers.submit(serve, listener)
        profile = f"""ip/ipconfig -g 10.0.2.2 ether /net/ether0 10.0.2.15 255.255.255.0
ramfs -m /mail/box/glenda
auth/factotum -np
echo 'key proto=apop user=alice server={address} !password={secret}' >/mnt/factotum/ctl
upas/fs -Dnp -f /apopnotls/{address}/alice
cat /mail/fs/mbox/1/body
echo NATIVE-POP-DONE
"""
        with native.native_console(native.boot_smoke(), iso, directory, profile, log) as (_, wait):
            result = wait(rb"(?m)^NATIVE-POP-DONE\r?\n", "9front Upas POP3 download", 90)
            if b"Native POP3 message" not in result:
                raise RuntimeError(f"9front Upas did not retrieve the message: {result!r}")
            worker.result(timeout=30)
    print("POP3: native 9front Upas authenticated with APOP and retrieved mail")


def check_stls(binary, directory):
    root, keyfile, inbox, secret = fixtures(directory)
    message = inbox / "01.eml"
    private_file(message, b"Subject: encrypted session\n\nbody\n")
    certificate, key = directory / "certificate.pem", directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-days", "1", "-nodes", "-subj", "/CN=local", "-addext", "subjectAltName=DNS:local",
         "-out", certificate, "-keyout", key],
        check=True, capture_output=True,
    )
    key.chmod(0o600)
    stls = (certificate, key)
    context = ssl.create_default_context(cafile=str(certificate))
    with session(binary, root, keyfile, stls=stls) as client:
        assert client.capa() == {"TOP": [], "UIDL": [], "STLS": []}
        reject(lambda: client.user("alice"))
        reject(lambda: client._shortcmd("AUTH PLAIN"))
        reject(lambda: client._shortcmd("STLS extra"))
        client.stls(context)
        assert client.capa() == {"TOP": [], "UIDL": [], "USER": [], "SASL": ["PLAIN"]}
        reject(lambda: client._shortcmd("STLS"))
        reject(lambda: client.pass_("a private password"))
        plain = base64.b64encode(b"\x00alice\x00a private password").decode()
        client._shortcmd(f"AUTH PLAIN {plain}")
        assert client.retr(1)[1] == [b"Subject: encrypted session", b"", b"body"]
        client.dele(1)
    assert message.is_file()

    with session(binary, root, keyfile, stls=stls) as client:
        client.apop("alice", secret)
        assert "STLS" not in client.capa()
        reject(lambda: client._shortcmd("STLS"))
        client.quit()

    with session(binary, root, keyfile, stls=stls) as client:
        for _ in range(4):
            reject(lambda: client.apop("alice", "incorrect"))
        client.stls(context)
        client.user("alice")
        reject(lambda: client.pass_("incorrect"))
        try:
            client.stat()
        except (OSError, poplib.error_proto):
            pass
        else:
            raise AssertionError("STLS reset the authentication attempt limit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--native-iso", type=Path)
    parser.add_argument("--native-log", type=Path)
    args = parser.parse_args()
    if bool(args.native_iso) != bool(args.native_log):
        parser.error("--native-iso and --native-log must be used together")
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="plan9-pop3-") as directory:
        check(binary, Path(directory))
    with tempfile.TemporaryDirectory(prefix="plan9-pop3-stls-") as directory:
        check_stls(binary, Path(directory))
    print("POP3: APOP, USER/PASS, SASL PLAIN, STLS, locking, retrieval, reset, disconnect and QUIT update passed")
    if args.native_iso:
        with tempfile.TemporaryDirectory(prefix="plan9-pop3-native-") as directory, args.native_log.open("wb", buffering=0) as log:
            check_native(binary, Path(directory), args.native_iso.resolve(strict=True), log)


if __name__ == "__main__":
    main()
