#!/usr/bin/env python3
"""Verify the GOP menu, kernel display and interactive shell in QEMU."""

import argparse
from contextlib import ExitStack, contextmanager
from getpass import getuser
from hashlib import file_digest, sha1, sha256
from http.client import HTTPConnection
import itertools
import json
import os
from pathlib import Path
import pty
from queue import Empty, Queue
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tty
from concurrent.futures import ThreadPoolExecutor

from disk_image import MACHINES, PAGE, create_image, dump_info, symbolize_backtrace
from snap_to_acid import convert_snapshot

PROMPT = re.compile(rb"(?:root|glenda|backup)@plan9:[^\r\n]*[>$] ")
COMMANDS = set((b"bash cat cd echo ls openrc poweroff rc rc-service rc-status rc-update reboot shutdown "
                b"scp sftp ssh ssh-add ssh-agent ssh-copy-id ssh-keygen sshd").split())
HELP_FOOTER = b"redirection: < > >>    pipelines: cmd | cmd    lists: cmd ; cmd"
MENU_MARKER = b"bootloader: GOP menu"
SABRE_ATA_SECTORS = (((512, 0x35), (1 << 37, 0xc4)), ((512, 0x91),), ((512, 0x58),))
FRAMEBUFFER_MARKER = b"bootloader: GOP linear framebuffer found"
INTERACTIVE_SELECTION = b"bootloader: selected Boot Plan 9 (verbose)"
UDP_HEADERS_READY = re.compile(rb"netcat: UDP headers ready\r?\n")
TICKET_REQUEST_SIZE = 141
PAK_PAIR_SIZE = 112
TICKET_PAIR_SIZE = {"p9sk1": 144, "dp9ik": 248}
NATIVE_UTILITIES = ("cat", "ls", "pwd", "rc")


class SerialShell:
    def __init__(self, process, selector, log):
        self.process = process
        self.selector = selector
        self.log = log
        self.pending = b""
        selector.register(process.stdout, selectors.EVENT_READ)

    def read_prompt(self, timeout):
        return self.read_until(PROMPT, timeout, "serial shell prompt")

    def read_until(self, pattern, timeout, description, include_match=False):
        deadline = time.monotonic() + timeout
        while True:
            match = pattern.search(self.pending)
            if match:
                output = self.pending[:match.end() if include_match else match.start()]
                self.pending = self.pending[match.end():]
                return output.replace(b"\r\n", b"\n")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self.selector.select(remaining):
                raise TimeoutError(f"{description} not received")
            chunk = os.read(self.process.stdout.fileno(), 8192)
            if not chunk:
                raise RuntimeError(f"QEMU exited before {description}")
            self.log.write(chunk)
            self.pending += chunk

    def send(self, command):
        self.process.stdin.write(command + b"\r")
        self.process.stdin.flush()

    def command(self, command, timeout=25):
        self.send(command)
        try:
            return self.read_prompt(timeout)
        except TimeoutError as error:
            raise TimeoutError(f"{error} after {command!r}") from error


class Qmp:
    def __init__(self, sock):
        self.socket = sock
        self.stream = sock.makefile("rb")
        self.deleted_devices = set()
        greeting = self.receive()
        while "event" in greeting:
            greeting = self.receive()
        if "QMP" not in greeting:
            raise RuntimeError(f"invalid QMP greeting: {greeting}")
        self.call("qmp_capabilities")

    def receive(self):
        line = self.stream.readline()
        if not line:
            raise RuntimeError("QEMU closed QMP")
        message = json.loads(line)
        if message.get("event") == "DEVICE_DELETED":
            device = message["data"].get("device")
            if device is not None:
                self.deleted_devices.add(device)
        return message

    def wait_device_deleted(self, device):
        while device not in self.deleted_devices:
            self.receive()
        self.deleted_devices.remove(device)

    def call(self, operation, **arguments):
        request = {"execute": operation, "arguments": arguments}
        self.socket.sendall(json.dumps(request).encode() + b"\n")
        while True:
            reply = self.receive()
            if "error" in reply:
                raise RuntimeError(f"QMP {operation}: {reply['error']}")
            if "return" in reply:
                return reply["return"]

    def key(self, key):
        self.call("send-key", keys=[{"type": "qcode", "data": key}], **{"hold-time": 45})
        time.sleep(0.09)

    def capture(self, path, matches, description, timeout):
        deadline = time.monotonic() + timeout
        while True:
            self.call("screendump", filename=str(path))
            raw = path.read_bytes()
            magic, dimensions, maximum, pixels = raw.split(b"\n", 3)
            if magic != b"P6" or maximum != b"255":
                raise RuntimeError(f"unexpected QEMU screendump format: {path}")
            width, height = map(int, dimensions.split())
            if len(pixels) == width * height * 3 and matches(pixels):
                return pixels
            if time.monotonic() >= deadline:
                raise TimeoutError(f"expected {description} on the display; see {path}")
            time.sleep(0.08)


def connect_qmp(sock, path, process):
    deadline = time.monotonic() + 5
    sock.settimeout(5)
    while True:
        try:
            sock.connect(str(path))
            return
        except (FileNotFoundError, ConnectionRefusedError):
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("QEMU did not open its QMP socket") from None
            time.sleep(0.02)


def check_help(output):
    header = b"builtins: . builtin cd eval exec exit flag help rfork shift wait whatis\n\ncommands:\n"
    _, found_header, listing = output.partition(header)
    commands, found_footer, _ = listing.partition(HELP_FOOTER)
    names = commands.split()
    if (not found_header or not found_footer or names != sorted(set(names))
            or not (COMMANDS - {b"cd"}).issubset(names) or b"\0" in output):
        raise RuntimeError(f"unexpected help output: {output!r}")


def kernel_arch(boot_arch):
    return "x86_64" if boot_arch == "x86-compat" else boot_arch


def uname_arch(boot_arch):
    return "x86" if boot_arch == "x86-compat" else boot_arch


def check_boot(arch, shell, qmp, output_dir):
    shell.read_until(re.compile(MENU_MARKER), 90, "UEFI GOP menu")
    qmp.capture(output_dir / "smoke-menu.ppm",
                lambda pixels: pixels.startswith(bytes((6, 13, 43)))
                and pixels.count(bytes((42, 74, 168))) > 1000
                and pixels.endswith(bytes((5, 9, 30))), "GOP boot menu", 3)
    if arch == "mips64el":
        shell.send(b"2")
    else:
        qmp.key("down")
        qmp.key("ret")

    boot = shell.read_prompt(45)
    if INTERACTIVE_SELECTION not in boot:
        raise RuntimeError("UEFI menu did not accept the verbose boot selection")
    if FRAMEBUFFER_MARKER not in boot or b"[console] cols=" not in boot:
        raise RuntimeError("kernel did not initialize the graphical console from the firmware framebuffer")

    def shows_console(pixels):
        return pixels.count(b"\x00\x00\x00") > len(pixels) // 6 and pixels.count(b"\xcc\xcc\xcc") > 100

    before = qmp.capture(output_dir / "smoke-shell.ppm", shows_console, "kernel console", 5)
    for key in ("u", "n", "a", "m", "e", "ret"):
        qmp.key(key)
    identity = f"Plan9 plan9rs 1.0 {uname_arch(arch)}".encode()
    if identity not in shell.read_prompt(25).splitlines():
        raise RuntimeError("uname did not identify the requested architecture")
    uname = qmp.capture(output_dir / "smoke-uname.ppm",
                        lambda pixels: shows_console(pixels) and pixels != before,
                        "kernel uname output", 5)

    for key in ("h", "e", "l", "p", "ret"):
        qmp.key(key)
    check_help(shell.read_prompt(25))
    qmp.capture(output_dir / "smoke-help.ppm",
                lambda pixels: shows_console(pixels) and pixels != uname, "kernel help output", 5)

    check_keyboard_history(shell, qmp)
    shell.command(b"/bin/aux/procsmoke console-colors")
    colors = ((205, 0, 0), (0, 205, 205), (92, 92, 255),
              (0, 95, 255), (18, 52, 86), (17, 34, 51))
    qmp.capture(output_dir / "smoke-colors.ppm",
                lambda pixels: all(pixels.count(bytes(rgb)) > 12 for rgb in colors)
                and bytes((118, 185, 92)) * 48 in pixels,
                "ANSI terminal colors and a continuous DEC graphics border", 5)
    if b"plan9-smoke bookkeeper" not in shell.command(b"echo plan9-smoke bookkeeper").splitlines():
        raise RuntimeError("echo did not preserve spaces and repeated characters")
    check_system_files(shell, kernel_arch(arch))
    check_shell_startup(shell)
    check_service_startup(shell)
    check_descriptor_device(shell)
    expect_line(shell, b"/bin/aux/procsmoke clock", b"clock-smoke-ok")
    check_plan9_process_services(shell)
    expect_line(shell, b"/bin/aux/procsmoke segments", b"segments-smoke-ok")
    if arch == "loongarch64":
        version = qmp.call("query-version")["qemu"]
        if version["major"] >= 11:
            expect_line(shell, b"/bin/aux/procsmoke segment-nx", b"segment-nx-smoke-ok")
        else:
            print("loongarch64: skipped NX execution check because QEMU before 11 loops while delivering PNX")
    check_rc_and_processes(shell)
    if kernel_arch(arch) in ("x86", "x86_64"):
        check_x86_smp(shell, qmp, boot)
    if arch == "mips64el":
        cpus = len(qmp.call("query-cpus-fast"))
        expect_line(shell, f"/bin/aux/procsmoke smp {cpus}".encode(), b"smp-smoke-ok")
        if cpus > 1:
            expect_line(shell, b"/bin/aux/procsmoke segments-smp", b"segments-smp-smoke-ok")


def check_plan9_process_services(shell):
    expect_line(shell, b"/bin/aux/procsmoke affinity", b"affinity-smoke-ok")
    expect_line(shell, b"/bin/aux/procsmoke threads", b"thread-smoke-ok")
    check_virtual_memory(shell)
    expect_line(shell, b"/bin/aux/procsmoke retired-proc-files", b"retired-proc-files-ok")
    expect_line(shell, b"/bin/aux/procsmoke note-groups", b"note-groups-ok")
    expect_line(shell, b"/bin/aux/procsmoke ipc-runtime", b"ipc-runtime-smoke-ok")
    expect_line(shell, b"/bin/aux/procsmoke rendezvous", b"rendezvous-smoke-ok")
    expect_line(shell, b"/bin/aux/procsmoke semaphore", b"semaphore-smoke-ok")
    expect_line(shell, b"/bin/aux/procsmoke private-exportfs-mount", b"private-exportfs-mount-ok", 30)
    check_local_service_permissions(shell)
    check_ext4_service(shell)


def check_virtual_memory(shell):
    for name in (b"elf-break", b"fork-cow", b"file-segments"):
        expect_line(shell, b"/bin/aux/procsmoke " + name, name + b"-ok")


SWAP_ARCHES = ("x86", "x86_64", "x86-compat", "aarch64", "riscv64", "loongarch64", "mips64el",
               "power64", "ppc32", "sparc64")


def swap_drive(arch, path, epapr=False):
    create_image(path, "swap", 512 << 20)
    image = f"id=plan9swap,file={path},format=raw,cache=unsafe"
    if arch == "sparc64" or (arch == "ppc32" and not epapr):
        return ["-drive", f"if=ide,index=0,{image}"]
    if arch == "x86":
        return ["-device", "ich9-ahci,id=swapahci", "-drive", f"if=none,{image}",
                "-device", "ide-hd,bus=swapahci.0,drive=plan9swap"]
    return ["-drive", f"if=none,{image}", "-device", "nvme,drive=plan9swap,serial=plan9-swap"]


def check_swap_pressure(shell, qmp):
    boot = shell.read_prompt(90)
    if b"[swap] paging disk online" not in boot:
        raise RuntimeError("kernel did not attach the dedicated swap disk")

    def io_bytes():
        for block in qmp.call("query-blockstats"):
            if block.get("device") == "plan9swap":
                stats = block["stats"]
                return stats["rd_bytes"], stats["wr_bytes"]
        raise RuntimeError("QMP did not report the swap disk")

    memory_mib = qmp.call("query-memory-size-summary")["base-memory"] >> 20
    previous = io_bytes()
    for _ in range(2):
        expect_line(shell, f"/bin/aux/procsmoke swap-pressure {memory_mib}".encode(),
                    b"swap-pressure-ok", 300)
        current = io_bytes()
        if any(after <= before for before, after in zip(previous, current)):
            raise RuntimeError("swap pressure did not both read and write the paging disk")
        previous = current
    check_virtual_memory(shell)
    expect_line(shell, b"/bin/aux/procsmoke threads", b"thread-smoke-ok")


def check_ext4_service(shell):
    expect_line(shell, b"/bin/aux/procsmoke ramfs-mount", b"ramfs-mount-ok", 30)
    expect_line(shell, b"! ramfs /tmp && echo backing-required", b"backing-required")
    expect_line(shell, b"touch /tmp/ramfs-supervised.ext4 && chmod 600 /tmp/ramfs-supervised.ext4 "
                       b"&& /bin/aux/procsmoke ramfs-persistent /tmp/ramfs-supervised.ext4",
                b"ramfs-persistent-ok", 45)
    expect_line(shell, b"rm /tmp/ramfs-supervised.ext4 && echo image-removed", b"image-removed")



def check_local_service_permissions(shell):
    expect_line(shell, b"echo service-data > /tmp/srv-permissions && "
                b"{ echo 7 > /srv/permissions-smoke } <[7]/tmp/srv-permissions && "
                b"chmod 600 /srv/permissions-smoke && test -e '#s/permissions-smoke' && echo published", b"published")
    expect_line(shell, b"{ echo 7 > /srv/permissions-rw } <>[7]/tmp/srv-permissions && "
                b"chmod 644 /srv/permissions-rw && echo published-rw", b"published-rw")
    shell.command(b"{ su glenda } <[7]/tmp/srv-permissions", 30)
    expect_line(shell, b"whoami", b"glenda")
    expect_line(shell, b"! cat /srv/permissions-smoke && echo private-service", b"private-service")
    expect_line(shell, b"! cat '#s/permissions-smoke' && echo private-device", b"private-device")
    expect_line(shell, b"! chmod 644 /srv/permissions-smoke && echo mode-protected", b"mode-protected")
    expect_line(shell, b"! rm /srv/permissions-smoke && echo removal-protected", b"removal-protected")
    expect_line(shell, b"! cat /srv/permissions-rw && echo rw-protected", b"rw-protected")
    expect_line(shell, b"cat <[0=7]", b"service-data")
    shell.command(b"exit")
    expect_line(shell, b"whoami", b"root")
    expect_line(shell, b"cat /srv/permissions-smoke", b"service-data")
    expect_line(shell, b"cat /srv/permissions-rw", b"service-data")
    expect_line(shell, b"rm /srv/permissions-smoke /srv/permissions-rw /tmp/srv-permissions && echo service-cleanup",
                b"service-cleanup")


def check_init_recovery(shell, arch, qmp, boot=None):
    memory_mib = qmp.call("query-memory-size-summary")["base-memory"] >> 20
    heap_fault = os.environ.get("PLAN9_INIT_RECOVERY_HEAP_FAULT") == "1"
    pressure_memory = 256 if arch == "ppc32" else 512
    if heap_fault:
        cpus = len(qmp.call("query-cpus-fast"))
        if memory_mib != pressure_memory:
            raise RuntimeError(f"PID 1 combined heap/frame fault smoke requires {pressure_memory} MiB")
        if arch not in ("ppc32", "sparc64") and cpus < 2:
            raise RuntimeError("PID 1 combined heap/frame fault smoke requires an SMP guest on this platform")
        if kernel_arch(arch) in ("x86", "x86_64"):
            check_x86_smp(shell, qmp, boot)
        online = scheduler_stats(shell).get(b"online")
        if online != cpus:
            raise RuntimeError(f"{arch}: QMP configured {cpus} CPUs, kernel reports {online} online")
    expect_line(shell, b"echo $pid > /tmp/plan9-login-pid && echo login-recorded", b"login-recorded")
    service = (
        b"# check status\n"
        b"if(~ $1 status) {\n"
        b"    if(! test -f /tmp/recovery-service-live) exit 3\n"
        b"    echo checked > /tmp/recovery-service-checked\n"
        b"    exit $status\n"
        b"}\n"
        b"if(~ $1 start) {\n"
        b"    if(test -f /tmp/recovery-service-blocked) {\n"
        b"        echo failed >> /tmp/recovery-service-failures\n"
        b"        exit 7\n"
        b"    }\n"
        b"    cat > /tmp/recovery-service-input && "
        b"echo running >> /tmp/recovery-service-starts && "
        b"echo healthy > /tmp/recovery-service-live\n"
        b"    exit $status\n"
        b"}\n"
        b"if(~ $1 stop) { rm /tmp/recovery-service-live; exit $status }\n"
        b"exit 'unknown action'"
    )
    for index, line in enumerate(service.splitlines()):
        redirect = b" >> " if index else b" > "
        shell.command(b"echo '" + line + b"'" + redirect + b"/etc/init.d/recovery-smoke")
    expect_line(shell, b"rc-update add recovery-smoke default && echo recovery-service-registered",
                b"recovery-service-registered")
    for attempt in range(2):
        output = shell.command(b"{ echo restart-init > /proc/1/note && sleep 2 && "
                               b"cat /proc/1/status; echo; echo retired-begin; cat <[0=7]; echo retired-end } "
                               b"<[7]/proc/1/status", 30)
        if b"[init] PID 1 recovered from boot image" not in output or not re.search(rb"(?m)^init +", output):
            raise RuntimeError(f"PID 1 did not recover: {output!r}")
        if b"\nretired-begin\nretired-end\n" not in output:
            raise RuntimeError(f"old PID 1 status descriptor returned data: {output!r}")
        if heap_fault and b"[init] injected recovery fork heap failure" not in output:
            raise RuntimeError(f"published PID 1 did not encounter the first-fork heap fault: {output!r}")
        expect_line(shell, b"~ $pid `{cat /tmp/plan9-login-pid} && echo same-login", b"same-login")
        for _ in range(10):
            output = shell.command(b"if(test -f /run/openrc/recovery-smoke "
                                   b"&& test -f /tmp/recovery-service-live "
                                   b"&& ! test -e /srv/openrc.lock) "
                                   b"cat /tmp/recovery-service-live; if not sleep 1")
            if b"healthy" in output.partition(b"\n")[2].splitlines():
                break
        else:
            raise RuntimeError(f"PID 1 did not reconcile the recovery service: {output!r}")
        output = shell.command(b"cat /tmp/recovery-service-starts; cat /tmp/recovery-service-input")
        if output.partition(b"\n")[2].splitlines() != [b"running"] * (attempt + 1):
            raise RuntimeError(f"unexpected service launches or inherited console input: {output!r}")
        if attempt == 0:
            expect_line(shell, b"rm /tmp/recovery-service-live && echo recovery-service-stale",
                        b"recovery-service-stale")
    if memory_mib == 512 or (arch == "ppc32" and memory_mib == pressure_memory):
        command = f"/bin/aux/procsmoke init-recovery-pressure {memory_mib}".encode()
        output = shell.command(command, timeout=120).partition(b"\n")[2]
        failures = output.count(b"[init] PID 1 recovery lacks pages; retrying")
        if (b"init-recovery-pressure-ok" not in output or failures < 2
                or b"[init] PID 1 recovered from boot image" not in output):
            raise RuntimeError(f"PID 1 did not retry recovery while frames were unavailable: {output!r}")
        if heap_fault:
            heap_failure = b"[init] PID 1 recovery cannot prepare process and console; retrying\n"
            before_heap, found, after_heap = output.partition(heap_failure)
            if not found or b"recovery lacks pages" in before_heap or after_heap.count(b"recovery lacks pages") < 2:
                raise RuntimeError(f"PID 1 recovery did not encounter heap and frame faults in order: {output!r}")
        expect_line(shell, b"~ $pid `{cat /tmp/plan9-login-pid} && echo same-login", b"same-login")
        for _ in range(10):
            output = shell.command(b"if(test -f /tmp/recovery-service-checked "
                                   b"&& ! test -e /srv/openrc.lock) "
                                   b"cat /tmp/recovery-service-checked; if not sleep 1")
            if b"checked" in output.partition(b"\n")[2].splitlines():
                break
        else:
            raise RuntimeError(f"OpenRC did not complete the service health check: {output!r}")
        output = shell.command(b"cat /tmp/recovery-service-starts").partition(b"\n")[2]
        if output.splitlines() != [b"running", b"running"]:
            raise RuntimeError(f"PID 1 restarted a healthy service: {output!r}")
    expect_line(shell, b"touch /tmp/recovery-service-blocked && rm /tmp/recovery-service-live "
                b"&& echo recovery-service-crashed", b"recovery-service-crashed")
    wait_for_service(shell, b"/tmp/recovery-service-failures", b"failed")
    expect_line(shell, b"rm /tmp/recovery-service-blocked && echo recovery-service-unblocked",
                b"recovery-service-unblocked")
    wait_for_service(shell, b"/tmp/recovery-service-live", b"healthy")
    output = shell.command(b"cat /tmp/recovery-service-starts").partition(b"\n")[2]
    if output.splitlines() != [b"running"] * 3:
        raise RuntimeError(f"unexpected service launches during runtime recovery: {output!r}")
    expect_line(shell, b"rc-service recovery-smoke stop && rc-update del recovery-smoke default "
                b"&& rm /etc/init.d/recovery-smoke && echo recovery-service-stopped", b"recovery-service-stopped")
    shell.send(b"exit")
    shell.read_prompt(30)
    expect_line(shell, b"! ~ $pid `{cat /tmp/plan9-login-pid} && echo new-login", b"new-login")
    target = kernel_arch(arch)
    cputype = {"x86_64": "amd64", "x86": "386", "aarch64": "arm64"}.get(target, target).encode()
    expect_line(shell, b"echo $cputype $objtype $service", cputype + b" " + cputype + b" terminal")
    expect_line(shell, b"cat '#ec/cputype'", cputype)
    output = shell.command(b"RECOVERY_ENV=parent; echo 'rfork e; echo $RECOVERY_ENV; RECOVERY_ENV=child; "
                           b"echo $RECOVERY_ENV' > /tmp/plan9-env-copy; rc /tmp/plan9-env-copy")
    if output.partition(b"\n")[2].splitlines() != [b"parent", b"child"]:
        raise RuntimeError(f"copied environment after PID 1 recovery: {output!r}")
    expect_line(shell, b"echo $RECOVERY_ENV", b"parent")
    expect_line(shell, b"rm /tmp/plan9-login-pid /tmp/plan9-env-copy && echo recovery-ok", b"recovery-ok")
    expect_line(shell, b"/bin/aux/procsmoke ramfs-dependencies", b"ramfs-dependencies-ok", 60)


def check_x86_smp(shell, qmp, boot):
    cpus = len(qmp.call("query-cpus-fast"))
    if cpus > 1:
        if f"AP(s) started, online={cpus:08x}".encode() not in boot:
            raise RuntimeError(f"x86 boot did not bring all {cpus} CPUs online")
        if b"TLB shootdown acknowledged by all online APs" not in boot:
            raise RuntimeError("x86 APs did not acknowledge the startup TLB shootdown")
        expect_line(shell, f"/bin/aux/procsmoke smp {cpus}".encode(), b"smp-smoke-ok")
        expect_line(shell, b"/bin/aux/procsmoke segments-smp", b"segments-smp-smoke-ok")
    return cpus


def scheduler_stats(shell):
    output = shell.command(b"cat /dev/smpstat")
    fields = dict(re.findall(rb"(?m)^(lock_\w+|clock_hz|ready_\w+|tlb_ipi_acks|cpu|online|tlb_remote_acks|text_remote_acks) +(\d+)\r?$", output))
    return {name: int(value) for name, value in fields.items()}


def check_ready_wait(arch, before, after):
    names = (b"ready_dispatches", b"ready_wait_ms", b"ready_max_wait_ms")
    if any(name not in snapshot for snapshot in (before, after) for name in names):
        raise RuntimeError(f"missing scheduler ready counters: {before!r}, {after!r}")
    initial_dispatches, initial_wait, initial_max = (before[name] for name in names)
    dispatches, wait, longest = (after[name] for name in names)
    if dispatches <= initial_dispatches or wait < initial_wait or not initial_max <= longest <= wait:
        raise RuntimeError(f"invalid scheduler ready counters: {before!r}, {after!r}")
    print(f"{arch}: {dispatches - initial_dispatches} ready dispatches, "
          f"{wait - initial_wait}ms cumulative ready wait, {longest}ms maximum since boot", flush=True)


def check_smp_stress(shell, qmp, arch, seconds):
    lock_names = (b"lock_waits", b"lock_wait_ticks", b"lock_max_wait_ticks", b"clock_hz")

    def kernel_lock_stats(snapshot):
        if any(name not in snapshot for name in lock_names):
            raise RuntimeError(f"missing SMP lock counters: {snapshot!r}")
        return tuple(snapshot[name] for name in lock_names)

    boot = shell.read_prompt(90)
    cpus = check_x86_smp(shell, qmp, boot) if arch in ("x86", "x86_64") else len(qmp.call("query-cpus-fast"))
    max_cpus = {"aarch64": 8, "ppc32": 32, "power64": 32, "x86": 256, "x86_64": 256}.get(arch, 16)
    if not 2 <= cpus <= max_cpus:
        raise RuntimeError(f"SMP stress requires 2 to {max_cpus} CPUs, got {cpus}")
    if arch == "aarch64":
        for cpu in range(1, cpus):
            if f"[smp] aarch64 cpu {cpu:08x} online".encode() not in boot:
                raise RuntimeError(f"AArch64 boot did not bring CPU {cpu} online")
        expect_line(shell, b"/bin/aux/procsmoke smp-control", b"smp-control-ok", 60)
    if arch == "mips64el":
        for cpu in range(1, cpus):
            if f"[smp] mips cpu {cpu:08x} online".encode() not in boot:
                raise RuntimeError(f"MIPS64EL boot did not bring CPU {cpu} online")
    if arch == "x86":
        expect_line(shell, b"/bin/aux/procsmoke smp-control", b"smp-control-ok", 60)
    check_remote_tlb = arch in ("riscv64", "loongarch64", "ppc32", "power64")
    if check_remote_tlb:
        for cpu in range(1, cpus):
            if f"[smp] cpu {cpu:08x} online".encode() not in boot:
                raise RuntimeError(f"{arch}: boot did not bring CPU {cpu} online")
        expect_line(shell, b"/bin/aux/procsmoke smp-control", b"smp-control-ok", 60)
    if arch == "ppc32":
        if b"[ePAPR] Freescale e500mc" not in boot:
            raise RuntimeError("PPC32 SMP requires the Freescale ePAPR kernel entry")
        check_virtual_memory(shell)
    before = scheduler_stats(shell)
    if before.get(b"online") != cpus:
        raise RuntimeError(f"{arch}: QMP found {cpus} CPUs but the kernel reported {before!r}")
    initial_waits, initial_ticks, initial_max, clock_hz = kernel_lock_stats(before)
    started = time.monotonic()
    rounds = 0
    # A time budget alone can end before each secondary CPU has run the
    # shared-page and thread checks on an oversubscribed host.
    minimum_rounds = cpus - 1
    while rounds < minimum_rounds or time.monotonic() - started < seconds:
        target = 1 + rounds % (cpus - 1)
        expect_line(shell, f"/bin/aux/procsmoke smp {cpus}".encode(), b"smp-smoke-ok", 60)
        expect_line(shell, f"/bin/aux/procsmoke segments-smp {target}".encode(), b"segments-smp-smoke-ok", 60)
        expect_line(shell, f"/bin/aux/procsmoke threads-smp {target}".encode(), b"threads-smp-ok", 60)
        rounds += 1
        if rounds % 100 == 0:
            print(f"{arch}: {rounds} SMP stress rounds completed", flush=True)
    print(f"{arch}: {rounds} SMP stress rounds on {cpus} CPUs in {time.monotonic() - started:.1f}s", flush=True)
    print(f"{arch}: shared-segment and thread checks covered CPUs 1-{cpus - 1}", flush=True)
    after = scheduler_stats(shell)
    text_acks = after.get(b"text_remote_acks", 0) - before.get(b"text_remote_acks", 0)
    if text_acks < rounds * (cpus - 1):
        raise RuntimeError(f"{arch}: missing remote instruction synchronization: {before!r}, {after!r}")
    print(f"{arch}: {text_acks} remote instruction synchronization acknowledgements", flush=True)
    waits, ticks, max_ticks, final_clock_hz = kernel_lock_stats(after)
    if (not clock_hz or clock_hz != final_clock_hz or waits < initial_waits
            or ticks < initial_ticks or max_ticks < initial_max or max_ticks > ticks):
        raise RuntimeError(f"invalid SMP lock counters: {waits=}, {ticks=}, {max_ticks=}, {final_clock_hz=}")
    waited = waits - initial_waits
    print(f"{arch}: {waited} contended kernel lock acquisitions during stress, "
          f"{(ticks - initial_ticks) / clock_hz:.3f}s cumulative wait, "
          f"{1000 * max_ticks / clock_hz:.3f}ms maximum since boot", flush=True)
    check_ready_wait(arch, before, after)
    if check_remote_tlb:
        acks = after.get(b"tlb_remote_acks", 0) - before.get(b"tlb_remote_acks", 0)
        if acks <= 0 or after.get(b"online") != cpus:
            raise RuntimeError(f"{arch}: missing remote invalidation or online CPU: {before!r}, {after!r}")
        interrupt_acks = ""
        if arch == "loongarch64":
            if b"tlb_ipi_acks" not in before or b"tlb_ipi_acks" not in after:
                raise RuntimeError(f"{arch}: missing interrupt acknowledgement counter")
            ipi_acks = after[b"tlb_ipi_acks"] - before[b"tlb_ipi_acks"]
            if not 0 <= ipi_acks <= acks:
                raise RuntimeError(f"{arch}: invalid TLB interrupt acknowledgement count: {ipi_acks}/{acks}")
            interrupt_acks = f" ({ipi_acks} in interrupt context)"
        print(f"{arch}: {acks} remote TLB invalidation acknowledgements{interrupt_acks}", flush=True)
    if arch == "mips64el":
        acks = after.get(b"tlb_ipi_acks", 0) - before.get(b"tlb_ipi_acks", 0)
        if acks <= 0:
            raise RuntimeError("MIPS64EL did not acknowledge a TLB shootdown through its interrupt handler")
        print(f"{arch}: {acks} TLB shootdowns acknowledged by the IPI handler", flush=True)


def check_kernel_tests(shell):
    output = shell.read_until(re.compile(rb"(?m)^\[kernel-test\] passed\r?\n|PANIC:[^\n]*\n"),
                              90, "kernel test result", include_match=True)
    output = output.replace(b"\r", b"")
    if not output.endswith(b"[kernel-test] passed\n"):
        raise RuntimeError(output.splitlines()[-1].decode(errors="replace"))
    start = re.search(rb"(?m)^\[kernel-test\] begin ([1-9][0-9]*)$", output)
    if not start:
        raise RuntimeError("missing kernel test count")
    results = output[start.end():].splitlines()[1:-1]
    count = int(start[1])
    if len(results) != count or len(set(results)) != count or any(
            not re.fullmatch(rb"plan9_kernel::[\w:]+ \.\.\. ok", result) for result in results):
        raise RuntimeError(f"expected {count} completed kernel tests, got {len(results)} result lines")
    print(f"{count} kernel test cases passed")


def select_boot(shell, qmp, arch, open_firmware=False, cpu_service=False):
    if open_firmware:
        if arch == "ppc32":
            return
        shell.read_until(re.compile(rb"direct console ready\r*\n"), 90, "Open Firmware console")
        shell.process.stdin.write(b"Z")
        shell.process.stdin.flush()
        return
    shell.read_until(re.compile(MENU_MARKER), 90, "UEFI GOP menu")
    if arch == "mips64el":
        shell.send(b"3" if cpu_service else b"1")
    else:
        if cpu_service:
            qmp.key("down")
            qmp.key("down")
        qmp.key("ret")


def check_panic(shell, qmp, arch, cpu_service, dump_image=None, open_firmware=False):
    select_boot(shell, qmp, arch, open_firmware, cpu_service)
    message = {
        "x86": rb"IA32 kernel trap 6 at 0x[0-9a-f]+, error 0x0, cr2 0x[0-9a-f]+",
        "x86_64": rb"x86 kernel exception: vector=6 error=0x0 rip=0x[0-9a-f]+ cr2=0x[0-9a-f]+",
        "aarch64": rb"aarch64 kernel exception: ESR=0x(?:0|2000000) FAR=0x[0-9a-f]+ ELR=0x[0-9a-f]+",
        "riscv64": rb"RISC-V trap: scause=0x2 sepc=0x[0-9a-f]+ stval=0x[0-9a-f]+",
        "loongarch64": rb"LoongArch kernel fault: ecode=13 ESTAT=0x[0-9a-f]+ ERA=0x[0-9a-f]+ BADV=0x[0-9a-f]+",
        "mips64el": rb"MIPS kernel trap: cause=0x[0-9a-f]+ pc=0x[0-9a-f]+ address=0x[0-9a-f]+",
        "ppc32": rb"PPC32 kernel exception 0x700: pc=0x[0-9a-f]+, msr=0x[0-9a-f]+, dar=0x[0-9a-f]+, dsisr=0x[0-9a-f]+",
        "power64": rb"POWER64 kernel exception 0x700: pc=0x[0-9a-f]+, msr=0x[0-9a-f]+, dar=0x[0-9a-f]+, dsisr=0x[0-9a-f]+",
        "sparc64": rb"SPARC64 kernel exception 0x10 pc=0x[0-9a-f]+ tstate=0x[0-9a-f]+ data=0x[0-9a-f]+",
    }[kernel_arch(arch)]
    shell.read_until(re.compile(rb"PANIC: [^\n]*\n\s*" + message), 45, "illegal kernel instruction panic")
    if arch == "mips64el":
        shell.read_until(re.compile(rb"CP0 EPC=0x[0-9a-f]+ Cause=0x[0-9a-f]+ BadVAddr=0x[0-9a-f]+"),
                         5, "MIPS exception registers")
    shell.read_until(re.compile(rb"Kernel backtrace .*\n\s*#0 0x[0-9a-f]+"), 5, "kernel backtrace")
    if dump_image:
        # Sun4u writes the full RAM image through emulated IDE PIO.
        timeout = 600 if arch == "sparc64" else 180
        outcome = shell.read_until(
            re.compile(rb"Saved kernel memory dump\.|Kernel memory dump failed\.|System halted\."),
            timeout, "saved panic dump", include_match=True,
        )
        if not outcome.endswith(b"Saved kernel memory dump."):
            raise RuntimeError("kernel halted or reported an error before saving the memory dump")
    restart = rb"direct console ready" if open_firmware else MENU_MARKER
    if arch == "ppc32":
        restart = rb"Plan 9 Rust Open Firmware entry \(ppc32\)"
    if cpu_service:
        shell.read_until(re.compile(rb"CPU server: attempting reboot"), 5, "panic reboot decision")
        shell.read_until(re.compile(restart), 90, "boot console after reset")
    else:
        shell.read_until(re.compile(rb"System halted\."), 5, "panic halt decision")
        try:
            shell.read_until(re.compile(restart), 2, "unexpected terminal reset")
        except TimeoutError:
            pass
        else:
            raise RuntimeError("terminal mode restarted after announcing a halt")

    if dump_image:
        with dump_image.open("rb") as disk:
            original = file_digest(disk, "sha256").digest()
        qmp.call("system_reset")
        select_boot(shell, qmp, arch, open_firmware)
        shell.read_until(re.compile(rb"\[crashdump\] preserving existing dump"), 45, "dump preservation")
        shell.read_until(re.compile(rb"System halted\."), 45, "second panic halt")
        with dump_image.open("rb") as disk:
            if file_digest(disk, "sha256").digest() != original:
                raise RuntimeError("panic modified an existing dump disk")


def check_of_dump_code(disk, segments, diagnostic, kernel_path, arch):
    # The Open Firmware kernels map their text at its physical address.
    # Compare memory around the fault with the exact ELF used for the boot.
    match = re.search(rb"kernel exception [^\n]*?\bpc=0x([0-9a-f]+)", diagnostic)
    if match is None:
        raise RuntimeError("Open Firmware panic note is missing the faulting PC")
    pc = int(match[1], 16)
    start = pc & -32
    length = 32
    elf32 = arch == "ppc32"
    with kernel_path.open("rb") as kernel:
        header = kernel.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF" + bytes((1 if elf32 else 2, 2, 1)) \
                or struct.unpack_from(">H", header, 18)[0] != MACHINES[arch]:
            raise RuntimeError("invalid Open Firmware kernel ELF")
        table = struct.unpack_from(">I" if elf32 else ">Q", header, 28 if elf32 else 32)[0]
        stride, count = struct.unpack_from(">HH", header, 42 if elf32 else 54)
        if stride != (32 if elf32 else 56):
            raise RuntimeError("invalid Open Firmware kernel program header size")
        kernel.seek(table)
        for _ in range(count):
            entry = kernel.read(stride)
            if elf32:
                kind, offset, va, pa, size, _, flags, _ = struct.unpack(">8I", entry)
            else:
                kind, flags, offset, va, pa, size, _, _ = struct.unpack(">II6Q", entry)
            if kind == 1 and flags & 1 and va <= start and start + length <= va + size:
                kernel.seek(offset + start - va)
                expected = kernel.read(length)
                physical = pa + start - va
                break
        else:
            raise RuntimeError("panic PC is outside Open Firmware kernel text")
    if len(expected) != length or not any(expected):
        raise RuntimeError("invalid Open Firmware kernel text sample")
    for base, size, offset in segments:
        if base <= physical and physical + length <= base + size:
            disk.seek(PAGE + offset + physical - base)
            if disk.read(length) == expected:
                return
            break
    raise RuntimeError("physical memory dump does not match the kernel at the faulting PC")


RC_DIFF_CASES = {
    "comments and blank lines": "# comment\n\necho visible # trailing comment\n",
    "literal quotes": "echo 'a b' 'isn''t' '$x' '[a-z]*' ''",
    "utf8 literals": "echo '网络' 'é'",
    "adjacent quoted words": "echo un'quoted'^suffix",
    "concat broadcasting": "echo pre^(one two)^post; echo (a b)^(x y)",
    "concat length error": "echo (a b)^(x y z)",
    "list slices": "x=(a b c d); echo $x(2 3-4); echo $x(2-)",
    "subscript boundaries": "x=(a b c d); echo before $x(0 4 3-2 8 2-99) after",
    "empty and undefined values": "empty=(); echo $#empty $#missing; echo before $missing after",
    "indirect variable": "name=value; value=(red blue); echo $$name",
    "join variable": "value=(red blue); echo $\"value",
    "command-local assignment": "x=outer; x=inner rc -c 'echo $x'; echo $x",
    "assignment preserves status": "~ a b; x=ready; echo $x $status",
    "function parameters": "fn greet { echo $#* $1 $2 }; greet a b; greet c",
    "implicit for after shift": "fn args { shift; for (item) echo $item }; args one two three",
    "function aliases": "fn one two { echo $#* $* }; one a; two b c; fn one two",
    "remove function": "fn demo { echo yes }; demo; fn demo",
    "function definition and removal preserve status": "~ a b; fn demo { true }; echo $status; ~ a b; fn demo; echo $status",
    "if and if not": "if(~ a a) echo then\nif not echo impossible\nif(~ a b) echo impossible\nif not echo else\n",
    "for list": "for(x in a b c) echo $x",
    "while loop": "x=(a b c); while(! ~ $#x 0) { echo $x(1); x=$x(2-) }",
    "while final condition status": "while (~ yes no) echo wrong; echo 'status='^$status",
    "while condition runs in shell": "x=(a b); while (x=$x(2-); ! ~ $#x 0) echo $x; echo 'count='^$#x",
    "for variable restoration": "x=outer; for (x in a b) echo $x; echo $x",
    "empty list concatenation": "x=(); echo first $x^suffix last",
    "function scope restoration": "x=outer; fn change { x=$1 }; @ change inner; echo $x",
    "switch and patterns": "switch(blues) { case red; echo no; case bl* green; echo yes; case *; echo no }",
    "unmatched switch preserves status": "~ a b; switch (x) { case y; echo wrong }; echo $status",
    "pattern classes": "~ abc [ab]b? && echo matched; ~ abc [~a]* || echo not-matched",
    "conditional lists": "~ a a && echo yes; ~ a b && echo no; ~ a b || echo fallback; ! ~ a b",
    "errexit inside negation": "rc -e -c '! ~ a b; echo unreachable'",
    "negation can be tested with errexit": "rc -e -c '! ~ a b || echo fallback; echo continued'",
    "negation result does not trigger errexit": "rc -e -c '! ~ a a; echo continued'",
    "group scope": "x=a; { x=b; echo $x }; @ { x=c; echo $x }; echo $x",
    "pipeline": "echo 'pipe data' | cat",
    "multiline pipeline": "echo pipe |\ncat &&\necho after\n",
    "pipeline status": "echo pipe | rc -c 'exit failed'",
    "alternate pipe descriptors": "echo alternate >[1=2] |[2] cat",
    "command substitution": "ifs=:; x=`{echo 'one:two'}; echo $#x $x(1)",
    "empty ifs in command substitution": "ifs=(); x=`{echo 'one two'}; echo $#x $x",
    "nested substitution": "echo `{@ { echo `{echo nested} }}",
    "argument expansion order": "echo `{echo left >> trace; echo a} `{echo right >> trace; echo b}; cat trace; rm trace",
    "list expansion order": "echo (`{echo first >> trace; echo a} `{echo second >> trace; echo b}); cat trace; rm trace",
    "concatenation expansion order": "echo `{echo left >> trace; echo a}^`{echo right >> trace; echo b}; cat trace; rm trace",
    "match expansion order": "~ `{echo subject >> trace; echo a} `{echo pattern >> trace; echo a}; cat trace; rm trace",
    "process substitution": "cat <{echo process-substitution}",
    "process substitution quoting": "cat <{'echo' 'space and ''quotes'''}",
    "files and append redirection": "echo first >out; echo second >>out; cat <out; rm out",
    "redirection alone preserves status": "~ a b; >out; echo $status; cat out; rm out",
    "background launch preserves status": "~ a b; { true } & echo $status; wait; true",
    "fd duplication": "echo redirected >[1=2]",
    "here document": "x=expanded\ncat <<EOF\n$x\nEOF\n",
    "quoted here document": "x=expanded\ncat <<'EOF'\n$x\nEOF\n",
    "here document at pipeline boundary": "cat <<EOF | cat\npiped\nEOF\n",
    "multiple here documents": "cat <<ONE <<TWO\nfirst\nONE\nsecond\n\nTWO\n",
    "here document variable boundaries": "x=(one two)\ncat <<EOF\n$x! $x^suffix $$x $?\nEOF\n",
    "sigexit stays local": "rc -c 'fn sigexit { echo exit-trap }; exit'; rc -c 'exit ''custom status''' || echo failed",
    "failure after output": "echo before-failure; exit failure",
    "exit success": "exit ''",
    "exit failure": "exit 'error with spaces'",
    "syntax error": "echo unexpected )",
    "quoted variable name": "'with space'=present; echo $'with space'",
    "subscript expansion order": "x=(one two); echo $x(`{echo first >> trace; echo 1} `{echo second >> trace; echo 2}); cat trace; rm trace",
    "dynamic variable name followed by a separate list": "x=(one two); echo $`{echo name >> trace; echo x}(`{echo index >> trace; echo 2}); cat trace; rm trace",
    "subscript numeric prefixes": "x=(one two three); echo begin $x(2x 1-2x x2 2--1) end",
    "count and join with subscripts": 'x=(one two three); echo $#x(2) $"x(1 3)',
    "empty substitution with no separators": "ifs=(); echo before `{true} after; echo $#ifs",
    "substitution keeps selected separators": "ifs=:; echo `{echo ':one::two:'}",
    "nested lists": "echo (() ((one)) (two (three four)) ())",
    "white space subject matching": "~ (a b) 'a b' && echo match",
    "empty switch": "switch(x) {}; echo unexpected",
    "switch rejects newline before opening brace": "switch x\n{ case x; echo unexpected }",
    "switch accepts separators before the first case": "switch x { ; case x; echo matched }",
    "switch rejects a lone case with no commands": "switch x { case x; } && echo unexpected",
    "switch accepts a final case with no commands": "switch x { case y; echo unexpected; case x } && echo matched",
    "case without patterns": "switch(()) { case; echo unexpected; case ''; echo matched }",
    "case fallthrough is disabled": "switch(x) { case x; echo match; case *; echo unexpected }",
    "character class edge cases": "~ ']' []] && echo bracket; ~ - [-a] && echo leading; ~ b [z-a] && echo descending; ~ a [a-] && echo trailing; true",
    "quoted and unquoted wildcard": "~ 'a*bc' 'a*'^b* && echo matched; ~ 'axb' 'a*'^b* || echo literal",
    "glob sorts names and includes hidden files": "mkdir names; >names/z; >names/a; >names/.hidden; echo names/* names/.*; rm names/z names/a names/.hidden; rm names",
    "unmatched glob preserves spelling": "echo /tmp/rc-differential/nonexistent*/item",
    "explicit line continuation": "echo first\\\nsecond",
    "empty for preserves status": "~ a b; for(x in) echo unexpected; echo $status",
    "multiple scoped assignments": "x=outer; x=inner y=$x rc -c 'echo $x $y'; echo $x $#y",
    "assignment pipeline scope": "x=outer; x=inner echo $x | cat; echo $x",
    "three-stage pipeline and failure status": "echo input | cat | cat; rc -c 'exit left' | true | rc -c 'exit right' || echo failed",
    "tested pipeline with errexit": "rc -e -c 'rc -c ''exit failed'' | true || echo caught; echo continued'",
    "dangling if not": "echo before; if not echo unexpected; echo after",
    "if not cannot follow a grouped if": "{ if(~ a b) echo no }; if not echo unexpected",
    "if not cannot repeat": "if(~ a b) echo no; if not echo unused; if not echo unexpected",
    "if not follows blank lines": "if(~ a b) echo no\n\n# comment\nif not echo yes",
    "explicit empty if body": "if(~ a a) ; if not echo unexpected; echo after",
    "write-side process substitution": "echo `{echo input > >{cat}}",
    "literal followed by unspaced parentheses": "echo plain(one two)",
    "quoted literal followed by unspaced parentheses": "echo 'plain'(one two)",
    "adjacent parenthesized lists stay separate": "echo (a b)(c d)",
    "parenthesized list requires explicit concatenation": "echo (a b)tail; echo (a b)^tail",
    "command substitution requires explicit suffix concatenation": "echo `{echo word}suffix; echo `{echo word}^suffix",
    "subscript requires explicit suffix concatenation": "x=(one two); echo $x(1)suffix; echo $x(1)^suffix",
    "process substitution starts a new word after a literal": "fn fields { echo $#* }; fields x<{true}",
    "recursive functions restore positional parameters": "fn visit { echo start $1; if(! ~ $#* 1) visit $*(2-); echo end $1 }; visit a b c",
    "functions declared together and removed": "fn alpha beta { echo body $* }; alpha one; beta two; fn alpha beta; !! alpha >[2]/dev/null",
    "nested assignment and function scope": "value=outside; fn show { echo $value $* }; value=inside show one two; show three",
    "empty command group in boolean list": "true; {} && echo empty; ! {} || echo negated",
    "switch subject with several words": "switch(a b) { case 'a b'; echo joined; case a b; echo separate; case *; echo wildcard }",
    "for loop consumes its original word list": "items=(a b c); for (item in $items) { echo $item; items=z }; echo $items",
    "while condition controls exit": "x=(a b c); while(! ~ $#x 0) { echo $x(1); x=$x(2-) }; echo done",
    "nested if not binds in a command group": "if(~ a a) { if(~ b c) echo unexpected; if not echo inner }; if not echo unexpected",
    "subscript ranges and repeated indices": "x=(a b c d); echo $x(-2 4- 3 3 7 4-2)",
    "subscript and concatenation in a quoted list": "x=(red green blue); echo pre^$x(3 1)^post; echo $\"x(2-)",
    "keyword and metacharacter adjacency": "echo 'if'^not 'case'^')' 'a''b' a^'|'",
    "quoted wildcard after explicit concatenation": "~ 'prefix*tail' pre^fix^'*'^t* && echo matched",
    "glob matches across several directories": "mkdir first second; >first/z; >second/a; echo */[az]; rm first/z second/a; rm first second",
    "comments on continued syntax": "echo one # ignore this\necho two |\ncat # ignore this too\n",
    "literal blank lines inside a quoted word": "echo 'first\n\nthird'",
    "here document preserves a literal tab": "cat <<'END'\n\tindented\nEND\n",
    "here document redirected into a command group": "{ cat; echo after } <<EOF\nhello\nEOF\n",
    "here document inside a multiline group": "{ cat <<EOF\n echo after\n}\nhello\nEOF\n",
    "here document before a pipeline continuation": "cat <<EOF |\ncat\nhello\nEOF\n",
    "here document inside an if condition": "if(cat <<EOF)\necho yes\nhello\nEOF\n",
    "here document inside a command substitution": "echo `{cat <<EOF\n}\nhello\nEOF\n",
    "here documents share a complete command boundary": "{ cat <<ONE\ncat <<TWO\n}\nfirst\nONE\nsecond\nTWO\n",
    "descriptor swap survives a pipeline": "{ echo out; echo err >[1=2] } >[3=1] >[1=2] >[2=3] | cat",
    "pipeline combines with conditional and group": "{ echo first; echo second } | cat | cat && echo after",
    "background process and wait with redirection": "{ echo earlier } >bg & wait; cat bg; rm bg",
    "substitution uses a multi-character ifs list": "ifs=(: ,); x=`{echo 'one:two,three'}; echo $#x; echo $x(2)",
    "explicit backquote separator overrides ifs": "ifs=,; x=`: {printf '%s' 'one:two,three'}; echo $#x $x",
    "explicit Unicode separator in UTF-8 output": "sep='界'; x=`$sep {printf '%s' 'one界two界界three'}; echo $#x $x",
    "explicit empty separator retains whitespace": "x=`'' {printf '%s' 'a b'}; echo $#x; printf '[%s]\\n' $x",
    "empty backquote output produces an empty list": "x=`: {true}; echo $#x",
    "literal metacharacter as a separator": "x=`'^' {printf '%s' 'a^b'}; echo $#x $x",
    "two process substitutions are independent": "cat <{echo first} <{echo second}",
    "direct command execution uses expanded argv": "args=(echo hello world); $args",
    "empty function body preserves status": "fn nothing {}; true; nothing && echo preserved",
    "unclosed function definition is a syntax error": "fn unfinished { echo unexpected",
    "unclosed subscript is a syntax error": "x=(a b); echo $x(1",
    "dangling pipeline is a syntax error": "echo unexpected |",
    "non-numeric descriptor is a syntax error": "echo unexpected >[abc=1]",
}


def rc_quote(value):
    return b"'" + value.replace(b"'", b"''") + b"'"


def write_rc_line(line, mode, path):
    chunks = line.split(b"\t")
    template = b"\\t".join([b"%s"] * len(chunks)) + b"\\n"
    arguments = b" ".join(rc_quote(chunk) for chunk in chunks)
    return b"printf " + rc_quote(template) + b" " + arguments + b" " + mode + path


def run_rc_reference(reference, script, directory, environment, name, timeout=10):
    with subprocess.Popen([reference, "-Y", script], cwd=directory, env=environment, start_new_session=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise RuntimeError(f"reference rc timed out in {name!r}") from error
        return process.returncode, stdout, stderr


def check_rc_reference(shell, reference):
    reference = Path(reference).resolve(strict=True)
    environment = dict(os.environ, PLAN9=str(reference.parent.parent), LC_ALL="C",
                       PATH=f"{reference.parent}{os.pathsep}{os.defpath}")
    failures = []
    script_path = b"/tmp/rc-differential/test.rc"
    shell.command(b"mkdir /tmp/rc-differential")
    with tempfile.TemporaryDirectory(prefix="plan9-rc-differential-") as directory:
        script = Path(directory) / "test.rc"
        for name, source in RC_DIFF_CASES.items():
            script.write_text(source.rstrip("\n") + "\n", encoding="utf-8")
            exit_code, stdout, stderr = run_rc_reference(reference, script, directory, environment, name)
            lines = script.read_bytes().splitlines()
            for index, line in enumerate(lines[:-1]):
                mode = b">" if index == 0 else b">>"
                shell.command(write_rc_line(line, mode, script_path))
            mode = b">>" if len(lines) > 1 else b">"
            wrapped = (write_rc_line(lines[-1], mode, script_path) + b" && "
                       b"@ { cd /tmp/rc-differential && rc test.rc >[2]/dev/null } "
                       b"&& echo __RC_DIFF_OK__ || echo __RC_DIFF_FAILED__")
            guest = shell.command(wrapped).partition(b"\n")[2].splitlines()
            status = guest.pop() if guest else b""
            expected_status = b"__RC_DIFF_OK__" if exit_code == 0 else b"__RC_DIFF_FAILED__"
            if status != expected_status or stdout.splitlines() != guest:
                failures.append(f"{name}: reference={stdout!r} ({exit_code}), guest={guest!r} ({status!r}); "
                                f"reference stderr={stderr!r}")
    if failures:
        raise RuntimeError("rc differential failures:\n" + "\n".join(failures))
    print(f"Compared {len(RC_DIFF_CASES)} cases with {reference} -Y")


def check_rc_and_processes(shell):
    def expect(command, expected):
        output = shell.command(command).partition(b"\n")[2].splitlines()
        if expected not in output:
            raise RuntimeError(f"{command!r}: expected {expected!r}, got {output!r}")
        return output

    expect(b"false && echo wrong || echo conditional", b"conditional")
    expect(b"fn greet { echo $1 }; greet hello", b"hello")
    expect(b"fn echo { builtin echo shadow }; echo; builtin echo original; fn echo", b"original")
    expect(b"rc -c 'greet inherited'", b"inherited")
    expect(b"fn greet; rc -c 'whatis greet' || echo function-removed", b"function-removed")
    expect(b"values=(one two three); var=values; echo $$var; echo $#values; echo $values(2-3)", b"two three")
    expect(b"item=outside; for (item in inside) echo $item; echo after-$item", b"after-outside")
    expect(b"mkdir /tmp/rc-glob-assign; touch /tmp/rc-glob-assign/one /tmp/rc-glob-assign/two; "
           b"files=/tmp/rc-glob-assign/*; echo count-$#files", b"count-2")
    expect(b"echo $values(0 3 2- 99 wrong)", b"three two three")
    expect(b"echo $(values)(0 3 2- 99 wrong)", b"one two three 0 3 2- 99 wrong")
    expect(b"~ (one two) 'one two' && ! ~ (one two) one && echo match-list", b"match-list")
    expect(b"switch (one two) { case 'one two'; echo switch-list }", b"switch-list")
    expect("~ '甲' ? && ~ '乙' [甲乙] && ~ 'b' [c-a] && echo rune-match".encode(), b"rune-match")
    expect(b"env*name=expanded; echo $env*name", b"expanded")
    expect(b"rc -c 'false; while () { echo empty-while; exit }'", b"empty-while")
    expect(b"flag x -; flag x || echo flag-off", b"flag-off")
    expect(b"rc -e -c 'false || echo tested; ! true; echo survived'", b"survived")
    output = expect(b"rc -e -c 'false; echo wrong' || echo errexit", b"errexit")
    if output != [b"errexit"]:
        raise RuntimeError(f"unexpected errexit output: {output!r}")
    for failure in (b"~ miss match", b"@ false"):
        output = expect(b"rc -e -c '" + failure + b"; echo wrong' || echo errexit", b"errexit")
        if output != [b"errexit"]:
            raise RuntimeError(f"unexpected errexit output for {failure!r}: {output!r}")
    expect(b"value=outer; value=inner echo pipe | { cat; echo $value }; echo $value", b"inner")
    expect(b"value=prefix >/tmp/rc-assigned if (true) echo $value; cat /tmp/rc-assigned", b"prefix")
    expect(b"echo 'echo stdin-script' | rc -I", b"stdin-script")
    output = expect(b"printf 'if (false)\\n echo wrong\\nif not\\n echo continued\\n"
                    b"echo piped |\\n cat\\n' | rc -I", b"continued")
    if output != [b"continued", b"piped"]:
        raise RuntimeError(f"unexpected multiline rc output: {output!r}")
    output = expect(b"printf 'echo early-exit\\nexit\\n}\\n' | rc -I", b"early-exit")
    if output != [b"early-exit"]:
        raise RuntimeError(f"rc parsed past exit: {output!r}")
    expect(b"printf 'echo no-final-newline' | rc -I", b"no-final-newline")
    expect(b"echo '#!/bin/rc -I' > /tmp/rc-exec; echo 'echo executed $0 $*' >> /tmp/rc-exec; "
           b"chmod 755 /tmp/rc-exec && /tmp/rc-exec one two", b"executed /tmp/rc-exec one two")
    expect(b" >/tmp/rc-prefix if (true) echo prefix; cat /tmp/rc-prefix", b"prefix")
    expect(b"echo `{echo command-substitution}", b"command-substitution")
    expect(b"rc -c 'fn sigexit { echo exit-trap }; exit'", b"exit-trap")
    expect(b"rc -c 'exit ''custom status'''; echo $status", b"custom status")
    expect(b"rc -c 'exit left' | rc -c 'exit right'; echo $status", b"left|right")
    output = expect(b"pipeline_local=before; { pipeline_local=left; echo data } | { cat; echo $pipeline_local; pipeline_local=right }; echo $pipeline_local", b"right")
    if output != [b"data", b"before", b"right"]:
        raise RuntimeError(f"unexpected pipeline scope: {output!r}")
    expect(b"{ exit background-status } & wait $apid; echo $status", b"background-status")
    expect(b"cat <{echo pipe-file}", b"pipe-file")
    expect(b"cat < {echo spaced-pipe-file}", b"spaced-pipe-file")
    expect(b"echo output-file | tee >{cat > /tmp/pipe-file}; "
           b"for (try in `{seq 1 10}) { if (test -f /tmp/pipe-file) cat /tmp/pipe-file }", b"output-file")
    expect(b"seq 1 3000 | wc -l", b"3000")
    expect(b"echo redirected > /tmp/rc-redir; echo restored; cat /tmp/rc-redir", b"redirected")
    shell.command(b"echo 'cat <<EOF; echo tail' > /tmp/rc-here")
    shell.command(b"echo here-document >> /tmp/rc-here; echo EOF >> /tmp/rc-here")
    expect(b"rc /tmp/rc-here", b"here-document")
    shell.command("echo '变量*名=(here text); cat <<EOF; cat <<''RAW''' > /tmp/rc-here".encode())
    shell.command("echo '$变量*名^! $$ $1^arg $!' >> /tmp/rc-here; echo EOF >> /tmp/rc-here; "
                  "echo '$变量*名^! $$ $1^arg $!' >> /tmp/rc-here; echo RAW >> /tmp/rc-here".encode())
    output = expect(b"rc /tmp/rc-here first", b"here text! $ firstarg !")
    if output != [b"here text! $ firstarg !", "$变量*名^! $$ $1^arg $!".encode()]:
        raise RuntimeError(f"unexpected here-document expansion: {output!r}")
    expect(b"{ echo background } & wait", b"background")
    expect(b"{ while (! test -f /tmp/ctl-done) true; true } & p=$apid; "
           b"echo stop > /proc/$p/ctl && echo waitstop > /proc/$p/ctl && echo startsyscall > /proc/$p/ctl && "
           b"echo startstop > /proc/$p/ctl && "
           b"echo start > /proc/$p/ctl && touch /tmp/ctl-done && wait $p && echo ctl-ok", b"ctl-ok")
    shell.command(b"{ while (! test -f /tmp/private-done) true; true } & p=$apid; echo stop > /proc/$p/ctl")
    expect(b"echo 'close 0' > /proc/$p/ctl && echo close-ok", b"close-ok")
    expect(b"echo closefiles > /proc/$p/ctl && echo closefiles-ok", b"closefiles-ok")
    output = expect(b"echo start > /proc/$p/ctl && echo private > /proc/$p/ctl && "
                    b"{ cat /proc/$p/mem || echo private-mem-ok }; "
                    b"echo stop > /proc/$p/ctl || echo private-ctl-ok; "
                    b"touch /tmp/private-done && wait $p && echo private-exit-ok", b"private-exit-ok")
    if not {b"private-mem-ok", b"private-ctl-ok"}.issubset(output):
        raise RuntimeError(f"private process allowed a new open: {output!r}")
    expect(b"{ sleep 1 } & p=$apid; echo waitstop > /proc/$p/ctl || echo waitstop-exit; wait $p", b"waitstop-exit")
    expect(b"/bin/aux/procsmoke", b"proc-smoke-ok")
    expect(b"/bin/aux/procsmoke errstr", b"errstr-smoke-ok")
    expect(b"/bin/aux/procsmoke pipe", b"pipe-smoke-ok")
    check_pipe_mount(shell)
    shell.command(b"fn sigint { echo interrupt-note }; fn sigterm { echo term-note }")
    shell.command(b"{ while (! test -f /tmp/note-done) true; true } & p=$apid; echo stop > /proc/$p/ctl")
    output = expect(b"echo interrupt > /proc/$p/note && echo term > /proc/$p/notepg && "
                    b"echo start > /proc/$p/ctl && touch /tmp/note-done && wait $p && echo notes-ok", b"notes-ok")
    if output != [b"interrupt-note", b"term-note", b"notes-ok"]:
        raise RuntimeError(f"note delivery or resume failed: {output!r}")
    shell.command(b"fn sigint sigterm")
    output = expect(b"for (i in `{seq 1 270}) { true || echo failed-$i }; echo reaped", b"reaped")
    if output != [b"reaped"]:
        raise RuntimeError(f"child execution or reclamation failed: {output!r}")
    expect(b"mkdir /tmp/union /tmp/first /tmp/last; echo base > /tmp/union/item; "
           b"echo first > /tmp/first/item; echo last > /tmp/last/item; "
           b"bind -a /tmp/last /tmp/union && bind -bc /tmp/first /tmp/union && "
           b"cat /tmp/union/item && echo created > /tmp/union/new && cat /tmp/first/new", b"created")
    expect(b"cat /tmp/union/item", b"first")
    expect(b"@ { rfork N && cat /tmp/union/item }; cat /tmp/union/item", b"base")
    expect(b"unmount /tmp/first /tmp/union && cat /tmp/union/item", b"base")
    expect(b"mkdir /tmp/ns-base /tmp/ns-alias /tmp/ns-provider; mkdir /tmp/ns-base/sub; "
           b"echo provider > /tmp/ns-provider/marker; bind /tmp/ns-base /tmp/ns-alias && "
           b"bind /tmp/ns-provider /tmp/ns-base/sub && cat /tmp/ns-alias/sub/marker", b"provider")
    expect(b"mkdir /tmp/ns-copy; echo member > /tmp/last/marker; "
           b"bind /tmp/union /tmp/ns-copy && cat /tmp/ns-copy/marker", b"member")
    expect(b"mkdir /tmp/ns-dst; bind /tmp/ns-provider /tmp/ns-dst; "
           b"{ echo forbidden > /tmp/ns-dst/new } || echo create-denied; "
           b"! test -e /tmp/ns-provider/new && echo no-file-created", b"no-file-created")
    expect(b"cat /tmp/ns-provider/marker/ || echo trailing-slash-rejected", b"trailing-slash-rejected")
    expect(b"cat /tmp/ns-provider/marker/. || echo trailing-dot-rejected", b"trailing-dot-rejected")
    shell.command(b"mkdir /tmp/rc-search; mkdir /tmp/rc-search/nested; "
                  b"echo 'echo source $0 $1' > /tmp/rc-search/include")
    expect(b"@ { cdpath=/tmp/rc-search; cd nested && pwd }", b"/tmp/rc-search/nested")
    expect(b"@ { path=(/bin /tmp/rc-search); . include arg }", b"source include arg")
    expect(b"rc -c '. /tmp/rc-search/include arg; echo caller $0'", b"caller rc")
    expect(b"@ { . -i /tmp/rc-search/include arg }", b"% source /tmp/rc-search/include arg")


def check_system_files(shell, arch):
    def lines(command):
        return shell.command(command).partition(b"\n")[2].splitlines()

    def expect(command, expected):
        output = lines(command)
        if expected not in output:
            raise RuntimeError(f"{command!r}: expected {expected!r}, got {output!r}")
        return output

    expect(b"pwd", b"/usr/root")
    for device in (b"console", b"cons", b"null", b"zero", b"sd", b"pipe"):
        expect(b"ls /dev", b"/dev/" + device)
    expect(b"cd /dev; ls -l cons", b"-666 0 cons")
    expect(b"ls -l null", b"-666 0 null")
    expect(b"cd /proc/1; ls", b"status")
    status = shell.command(b"cat status").partition(b"\n")[2].splitlines()
    if not any(len(line) == 176 and line[:27].strip() == b"init" and line[28:55].strip() == b"root"
               for line in status):
        raise RuntimeError(f"unexpected Plan 9 init status: {status!r}")
    expect(b"cd ..; pwd", b"/proc")
    pids = lines(b"ls")
    if b"1" not in pids or not any(line.isdigit() and int(line) > 1 for line in pids):
        raise RuntimeError(f"/proc did not list init and other processes: {pids!r}")
    processes = lines(b"ps")
    if not any(line.endswith(b" init") for line in processes) or not any(line.endswith(b" rc") for line in processes):
        raise RuntimeError(f"ps did not identify init and rc: {processes!r}")
    if any(b" Dead " in line for line in processes):
        raise RuntimeError(f"ps listed exited commands: {processes!r}")
    expect(b"cd ..; pwd", b"/")

    expect(b"cat $home/lib/profile", b"path=(. /bin /usr/bin /usr/sbin)")
    etc = lines(b"ls /etc")
    for entry in (b"/etc/profile", b"/etc/profile.d", b"/etc/init.d", b"/etc/runlevels"):
        if entry not in etc:
            raise RuntimeError(f"missing configuration path {entry!r}")
    expect(b"rc-status", b"hostname [started]")
    expect(b"cd /tmp; cd; pwd", b"/usr/root")
    initial_env = lines(b"env")
    expected_env = {b"path=. /bin /usr/bin /usr/sbin", b"user=root", b"home=/usr/root",
                    b"service=terminal", b"sysname=plan9"}
    if not expected_env.issubset(initial_env):
        raise RuntimeError(f"unexpected login environment: {initial_env!r}")
    expect(b"wc -c /env/path", b"26 /env/path")
    cputype = {"x86_64": "amd64", "x86": "386", "aarch64": "arm64"}.get(arch, arch).encode()
    expect(b"echo $cputype $objtype", cputype + b" " + cputype)
    if cputype not in lines(b"cat '#ec/cputype'"):
        raise RuntimeError("#ec did not report the kernel architecture")
    lines(b"echo shared-config > '#ec/smoke'")
    if b"/env/smoke" in lines(b"ls /env"):
        raise RuntimeError("#ec leaked into the per-process environment")
    expect(b"sample=('two words' three); printf '<%s><%s>\\n' $sample", b"<two words><three>")
    expect(b"SMOKE_ENV='parent value'; echo $SMOKE_ENV", b"parent value")
    expect(b"echo shared > /env/SMOKE_ENV; cat /env/SMOKE_ENV", b"shared")
    lines(b"echo 'rfork e; echo $SMOKE_ENV; SMOKE_ENV=private; echo $SMOKE_ENV' > /tmp/env-test")
    output = [line for line in lines(b"rc /tmp/env-test") if line]
    if output != [b"shared", b"private"]:
        raise RuntimeError(f"copied environment test failed: {output!r}")
    expect(b"cat /env/SMOKE_ENV", b"shared")
    lines(b"echo 'rfork E; /bin/ls /env' > /tmp/env-test")
    if lines(b"rc /tmp/env-test"):
        raise RuntimeError("rfork E did not start with an empty /env")

    lines(b"cp /bin/echo /tmp/profile-echo; cp $home/lib/profile /tmp/profile.backup")
    lines(b"echo 'path=(/tmp /bin); service=custom; profile-echo profile-ran' > $home/lib/profile")
    output = lines(b"exit")
    if b"[init] rc exited with status 0" not in output or b"profile-ran" not in output:
        raise RuntimeError(f"restart did not run the account profile: {output!r}")
    expect(b"echo $service", b"custom")
    expect(b"profile-echo path-search", b"path-search")
    if b"SMOKE_ENV=shared" in lines(b"env"):
        raise RuntimeError("the previous login environment survived the shell restart")
    lines(b"cp /tmp/profile.backup $home/lib/profile")
    expect(b"exit", b"[init] rc exited with status 0")
    expect(b"echo $service", b"terminal")
    expect(b"echo $path", b". /bin /usr/bin /usr/sbin")
    lines(b"mv /rc/bin/rc /tmp/login-rc")
    expect(b"exit", b"[init] login shell exec failed; starting rescue shell")
    expect(b"/bin/echo rescue-console-ok", b"rescue-console-ok")
    expect(b"/bin/mv /tmp/login-rc /rc/bin/rc && /bin/chmod 755 /rc/bin/rc && /bin/echo login-restored",
           b"login-restored")
    expect(b"exit", b"[init] rc exited with status 0")
    expect(b"echo $service", b"terminal")
    lines(b"su glenda")
    expect(b"echo $user $home", b"glenda /usr/glenda")
    expect(b"echo $cputype $objtype", cputype + b" " + cputype)
    expect(b"pwd", b"/usr/glenda")
    output = expect(b"/bin/aux/procsmoke network-budget", b"network-budget-ok")
    if b"network-socket-budget-ok" not in output:
        raise RuntimeError(f"UID socket buffer budget did not run: {output!r}")
    expect(b"cat '#ec/smoke'", b"shared-config")
    expect(b"echo forbidden > '#ec/smoke'", b"rc: can't open > file")
    lines(b"echo 'login=glenda' > $home/lib/profile")
    expect(b". $home/lib/profile; echo $login", b"glenda")
    lines(b"exit")
    expect(b"echo $user $home", b"root /usr/root")
    expect(b"/bin/aux/procsmoke network-budget", b"network-budget-ok")
    check_help(shell.command(b"help"))


def check_shell_startup(shell):
    shell.send(b"\t")
    commands = set(shell.read_prompt(25).split())
    shell.read_prompt(25)
    if not COMMANDS <= commands:
        raise RuntimeError(f"empty-line Tab missed commands: {sorted(COMMANDS - commands)!r}")

    shell.command(b"cp /etc/profile /tmp/profile.bak; echo 'export SMOKE_PROFILE=system' >> /etc/profile")
    fragments = [
        (b"/etc/profile.d/90-smoke", b'SMOKE_PROFILE="$SMOKE_PROFILE:90"'),
        (b"/etc/profile.d/10-smoke", b'SMOKE_PROFILE="$SMOKE_PROFILE:10"'),
        (b"$home/.bash_profile", b'SMOKE_PROFILE="$SMOKE_PROFILE:login"'),
        (b"$home/.profile", b"SMOKE_PROFILE=wrong"),
        (b"$home/.bashrc", b'if [ -f "$HOME/.missing" ]; then\nSMOKE_PROFILE=wrong\n'
         b'elif [ -d "$HOME" ] && [ "$USER" = root ]; then\nSMOKE_PROFILE="$SMOKE_PROFILE:interactive"\n'
         b'else\nSMOKE_PROFILE=wrong\nfi'),
    ]
    for path, content in fragments:
        lines = content.splitlines()
        shell.command(b"printf '" + rb"%s\n" * len(lines) + b"' "
                      + b" ".join(b"'" + line + b"'" for line in lines) + b" > " + path)
    shell.command(b"bash --login")
    expect_line(shell, b"env | grep SMOKE_PROFILE", b"SMOKE_PROFILE=system:10:90:login:interactive")
    expect_line(shell, b"cd /tmp; cd; pwd", b"/usr/root")
    expect_line(shell, b"echo ~", b"/usr/root")
    shell.command(b"exit")
    expect_line(shell, b"""bash -lc 'echo "$SMOKE_PROFILE"'""", b"system:10:90:login")
    shell.command(b"cp /tmp/profile.bak /etc/profile; rm /tmp/profile.bak "
                  + b" ".join(path for path, _ in fragments))
    check_bash_history(shell)


def check_service_startup(shell):
    for name, dependencies in [(b"smoke-main", b"# need smoke-a smoke-z"),
                               (b"smoke-a", b"# after smoke-z"),
                               (b"smoke-z", b"# after absent")]:
        shell.command(rb"printf '%s\n%s\n' '" + dependencies + b"' 'echo $1 " + name
                      + b"' > /etc/init.d/" + name)
    shell.command(rb"printf '%s\n' 'exit 7' > /etc/init.d/smoke-fail")
    shell.command(rb"printf '%s\n%s\n' '# need smoke-fail' 'echo unexpected-start' > /etc/init.d/smoke-dependent")
    failed = shell.command(b"rc-service smoke-dependent start || echo failed-as-expected")
    for message in (b"smoke-fail start exited with status 7", b"smoke-dependent: required service smoke-fail failed",
                    b"failed-as-expected"):
        if message not in failed:
            raise RuntimeError(f"missing OpenRC start failure {message!r}: {failed!r}")
    status = shell.command(b"rc-status").splitlines()
    if not {b"smoke-fail [stopped]", b"smoke-dependent [stopped]"}.issubset(status):
        raise RuntimeError(f"OpenRC reported a failed service as started: {status!r}")
    shell.command(b"rm /etc/init.d/smoke-fail /etc/init.d/smoke-dependent")
    expect_line(shell, b"rc-update add smoke-main default; rc-update show", b"smoke-main default")
    started = shell.command(b"openrc default").partition(b"\n")[2].splitlines()
    if started != [b"start smoke-z", b"start smoke-a", b"start smoke-main"]:
        raise RuntimeError(f"unexpected OpenRC start order: {started!r}")
    expect_line(shell, b"rc-service smoke-z stop", b"rc-service: smoke-main still depends on smoke-z")
    stopped = shell.command(b"openrc shutdown").partition(b"\n")[2].splitlines()
    if stopped != [b"stop smoke-main", b"stop smoke-a", b"stop smoke-z"]:
        raise RuntimeError(f"unexpected OpenRC stop order: {stopped!r}")
    shell.command(b"rc-update del smoke-main default; rm /etc/init.d/smoke-main "
                  b"/etc/init.d/smoke-a /etc/init.d/smoke-z; openrc boot")
    expect_line(shell, b"rc-status", b"hostname [started]")


def check_keyboard_history(shell, qmp):
    expect_line(shell, b"echo history-keyboard-first", b"history-keyboard-first")
    expect_line(shell, b"echo history-keyboard-last", b"history-keyboard-last")
    for key in ("up", "up", "down", "ret"):
        qmp.key(key)
    if b"history-keyboard-last" not in shell.read_prompt(25).splitlines():
        raise RuntimeError("QEMU arrow keys did not recall the last rc command")

    shell.process.stdin.write(b"echo history-keyboard-draft")
    shell.process.stdin.flush()
    shell.read_until(re.compile(b"echo history-keyboard-draft"), 25, "echoed rc draft")
    for key in ("up", "down", "ret"):
        qmp.key(key)
    if b"history-keyboard-draft" not in shell.read_prompt(25).splitlines():
        raise RuntimeError("Down did not restore the rc draft")


def check_bash_history(shell):
    def eof():
        shell.process.stdin.write(b"\x04")
        shell.process.stdin.flush()
        shell.read_prompt(25)

    shell.command(b"rm -f $home/.bash_history")
    shell.command(b"bash")
    expect_line(shell, b"echo history-first", b"history-first")
    eof()
    expect_line(shell, b"cat $home/.bash_history", b"echo history-first")
    mode = shell.command(b"ls -l $home/.bash_history").partition(b"\n")[2]
    if not mode.startswith(b"-600 "):
        raise RuntimeError(f"unexpected history permissions: {mode!r}")
    shell.command(b"bash")
    for byte in (b"\x1b", b"O", b"A"):
        shell.process.stdin.write(byte)
        shell.process.stdin.flush()
        time.sleep(0.15)
    expect_line(shell, b"", b"history-first")
    for byte in (b"\x1b", b"[", b"1;5", b"A"):
        shell.process.stdin.write(byte)
        shell.process.stdin.flush()
        time.sleep(0.15)
    expect_line(shell, b"", b"history-first")
    shell.command(b"history -c")
    expect_line(shell, b"echo history-outer", b"history-outer")
    shell.command(b"bash")
    expect_line(shell, b"echo history-inner", b"history-inner")
    eof()
    eof()
    output = shell.command(b"cat $home/.bash_history").partition(b"\n")[2].splitlines()
    if output[-3:] != [b"echo history-inner", b"echo history-outer", b"bash"]:
        raise RuntimeError(f"overlapping Bash sessions lost history: {output!r}")
    shell.command(b"bash")
    shell.command(b"echo history-exit")
    shell.command(b"exit")
    output = shell.command(b"cat $home/.bash_history").partition(b"\n")[2].splitlines()
    if output[-2:] != [b"echo history-exit", b"exit"]:
        raise RuntimeError(f"Bash exit did not save history: {output!r}")
    shell.command(b"""bash -c 'echo history-noninteractive'""")
    if shell.command(b"cat $home/.bash_history").partition(b"\n")[2].splitlines() != output:
        raise RuntimeError("non-interactive Bash changed its history file")

    shell.command(b"echo 'HISTFILE=$HOME/.smoke_history; HISTSIZE=4; HISTFILESIZE=3; HISTCONTROL=ignoreboth:erasedups' > $home/.bashrc")
    shell.command(b"bash")
    for marker in [b"A", b"B", b"A", b"A"]:
        expect_line(shell, b"echo history-" + marker, b"history-" + marker)
    expect_line(shell, b" echo history-private", b"history-private")
    listed = shell.command(b" history 2").partition(b"\n")[2].splitlines()
    if [entry.strip().split(b"  ", 1)[-1] for entry in listed] != [b"echo history-B", b"echo history-A"]:
        raise RuntimeError(f"history did not honor HISTCONTROL: {listed!r}")
    shell.command(b"echo history-C")
    shell.command(b"history -a")
    expect_line(shell, b"cat $HISTFILE | grep history-A", b"echo history-A")
    eof()
    output = shell.command(b"cat $home/.smoke_history").partition(b"\n")[2].splitlines()
    if output != [b"echo history-C", b"history -a", b"cat $HISTFILE | grep history-A"]:
        raise RuntimeError(f"history did not honor HISTFILESIZE: {output!r}")
    shell.command(b"bash")
    shell.command(b"history -c")
    shell.command(b" history -r")
    listed = shell.command(b" history 1").partition(b"\n")[2]
    if b"  cat $HISTFILE | grep history-A\n" not in listed:
        raise RuntimeError(f"history -r did not read the configured file: {listed!r}")
    shell.command(b"history -c")
    shell.command(b" history -w /tmp/bash-history-empty")
    eof()
    expect_line(shell, b"wc -l < /tmp/bash-history-empty", b"0")
    shell.command(b"bash -ie")
    shell.command(b"false")
    expect_line(shell, b"echo $status", b"1")
    expect_line(shell, b"tail -n 1 $home/.smoke_history", b"false")
    expect_line(shell, b"! test -e $home/.smoke_history.lock && echo history-lock-released", b"history-lock-released")
    shell.command(b"echo 'HISTFILE=$HOME/.smoke_history; HISTSIZE=4096; HISTFILESIZE=4096' > $home/.bashrc")
    shell.command(b"echo 'echo history-capacity-ok' > $home/.smoke_history; "
                  b"for (i in 1 2 3 4 5 6 7 8 9 10 11 12) { "
                  b"cat $home/.smoke_history $home/.smoke_history > /tmp/history-double; "
                  b"cat /tmp/history-double > $home/.smoke_history }; rm /tmp/history-double")
    shell.command(b"bash")
    expect_line(shell, b"\x1b[A", b"history-capacity-ok")
    eof()
    expect_line(shell, b"wc -l < $home/.smoke_history", b"4096")
    shell.command(b"rm $home/.bashrc $home/.bash_history $home/.smoke_history /tmp/bash-history-empty")


def serve_9p(listener, factotum=False, disconnect=False, executables=None, version_offer=None, elf_fixture=None,
             interp_fixtures=None):
    def string(value):
        return struct.pack("<H", len(value)) + value

    directories = (b"", b"listing", b"dir-one", b"dir-two", b"list-one", b"list-two", b"list-cancel", b"mount-target")
    qid_paths = {}
    next_qid_path = itertools.count(1)

    def qid(name):
        kind = 0x80 if name in directories else 0x08 if name == b"@auth" else 0
        if name not in qid_paths:
            qid_paths[name] = next(next_qid_path)
        return struct.pack("<BIQ", kind, 0, qid_paths[name])

    def stat(name, content):
        mode = modes.get(name, 0o666)
        if name in directories:
            mode |= 0x80000000
        fields = (struct.pack("<HI", 0, 0) + qid(name)
                  + struct.pack("<IIIQ", mode, 0, 0, len(content))
                  + b"".join(map(string, (name, *owners.get(name, (b"alice", b"staff")), b"editor"))))
        return string(fields)

    owners = {}
    files = {b"rpc": bytearray()} if factotum else {
        b"remote": bytearray(b"hello-9p\n"), b"flush": bytearray(b"after-flush\n"),
        b"cache-test": bytearray(b"a"), b"error-one": b"", b"error-two": b"",
        b"flush-race": bytearray(b"completed\n"), b"listing": bytearray(),
        b"dir-one": b"1", b"dir-two": b"2",
        b"parallel-one": b"1", b"parallel-two": b"2", b"cancel-one": b"1", b"cancel-two": b"2",
        b"shared-offset": b"12", b"killed": b"", b"kill-ready": b"r", b"kill-done": b"d",
        b"metadata-one": b"1", b"metadata-two": b"22", b"stat-cancel": b"cancel",
        b"path-one": b"1", b"path-two": b"22", b"path-cancel": b"cancel",
        b"clunk-hold": b"", b"clunk-ready": b"c", b"clunk-read": b"r",
        b"open-one": b"1", b"open-two": b"2", b"open-cancel": b"o",
        b"walk-cancel": b"w", b"mount-target": b"", b"union-arm": b"a", b"union-release": b"r",
        b"open-kill": b"", b"open-kill-ready": b"r", b"open-kill-done": b"d",
        b"clone-cancel": b"c", b"remove-cancel": b"", b"remove-kill": b"",
        b"remove-kill-ready": b"r",
        b"list-one": b"one", b"list-two": b"two", b"list-cancel": b"first",
        b"export-walk": b"w", b"export-stat": b"s", b"export-wstat": b"m", b"export-remove": b"r",
        b"rename-original": b"data", b"rename-ready": b"y", b"rename-release": b"r",
        b"rename-commit": b"y", b"rename-unblock": b"r",
    }
    if disconnect:
        files = {b"drop-one": b"", b"drop-two": b""}
    modes = {}
    if executables:
        files = executables.copy()
        modes.update(dict.fromkeys(executables, 0o755))
    if elf_fixture is not None:
        files[b"libsys"] = elf_fixture
        modes[b"libsys"] = 0o755
    if interp_fixtures:
        files.update(interp_fixtures)
        modes.update(dict.fromkeys(interp_fixtures, 0o755))
    full_mount = not (factotum or disconnect or executables is not None)
    fids = {}
    requests = []
    auth_success = set()
    rpc_requests = iter((
        (b"start proto=p9any role=client user=root", b"ok"),
        (b"read", b"phase"),
        (b"write ", b"toosmall 9"),
        (b"write challenge", b"ok"),
        (b"read", b"ok response"),
        (b"read", b"done"),
        (b"authinfo", b"ok " + b"".join(map(string, (b"root", b"test", b"", b"secret")))),
    ))
    rpc_reply = b""
    cache_reads = 0
    export_stat_seen = False
    rename_walk_armed = False
    rename_walk = None
    rename_test_done = False
    rename_commit = None
    read_errors = {}
    canceled = None
    flushed = set()
    held = {}
    reversed_requests = False
    reversed_directories = False
    reversed_lists = False
    writes = {}
    reversed_writes = False
    metadata = {b"metadata": {}, b"path": {}}
    reversed_metadata = set()
    opened = set()
    remove_on_clunk = set()
    open_pair = {}
    reversed_opens = False
    walk_pair = {}
    reversed_walks = False
    canceled_fid = None
    union_armed = False
    union_read = None
    union_release = None
    union_overlapped = False
    open_flush_tag = None
    open_kill_released = False
    clunk_tag = None
    completed_clunks = 0
    shared_offset = 0
    with listener.accept()[0] as connection:
        connection.settimeout(90 if factotum else 25)
        with connection.makefile("rb") as reader:
            while header := reader.read(7):
                size, kind, tag = struct.unpack("<IBH", header)
                body = reader.read(size - 7)
                requests.append(kind)
                reply = kind + 1
                payload = b""
                if kind == 100:
                    if requests.count(100) != 1 or tag != 0xffff:
                        raise RuntimeError("renegotiated version with live fids")
                    if version_offer is None:
                        payload = body
                    elif body == struct.pack("<I", 2048) + string(version_offer):
                        payload = struct.pack("<I", 1024) + string(b"9P2000")
                    else:
                        raise RuntimeError(f"unexpected fversion offer {body!r}")
                elif kind == 102 and full_mount:
                    fid = struct.unpack_from("<I", body)[0]
                    if body[4:] != string(b"root") + string(b"test-tree"):
                        raise RuntimeError(f"invalid auth request {body!r}")
                    fids[fid] = b"@auth"
                    payload = qid(b"@auth")
                elif kind == 104:
                    fid, auth = struct.unpack_from("<II", body)
                    if auth not in (auth_success if full_mount else {0xFFFFFFFF}):
                        raise RuntimeError(f"invalid 9P attach auth fid {auth}")
                    aname = b"test-tree" if full_mount else b""
                    if body[8:] != string(b"root") + string(aname):
                        raise RuntimeError(f"invalid attach request {body!r}")
                    fids[fid] = b""
                    payload = qid(b"")
                elif kind == 108:
                    if canceled is None or body != struct.pack("<H", canceled[0]):
                        raise RuntimeError(f"unexpected 9P flush {body!r}")
                    flushed.add(canceled[1])
                    if canceled[2]:
                        connection.sendall(canceled[2])
                    if canceled[1] == b"cancel-one":
                        other = held.pop(b"cancel-two", None)
                        if other is None or other == canceled[0]:
                            raise RuntimeError("Tflush did not isolate two outstanding requests")
                        connection.sendall(struct.pack("<IBHIc", 12, 117, other, 1, b"2"))
                    if canceled[1] == b"open-kill":
                        open_flush_tag = tag
                        canceled = None
                        continue
                    canceled = None
                elif kind == 110:
                    fid, newfid, count = struct.unpack_from("<IIH", body)
                    name = body[12:] if count else fids[fid]
                    if count and not fids[fid] and name == b"walk-remote-miss":
                        reply, payload = 107, string(b"file does not exist")
                    elif count and (fids[fid] or name not in files):
                        payload = b"\x00\x00"
                    else:
                        fids[newfid] = name
                        payload = struct.pack("<H", count) + (qid(name) if count else b"")
                        if count and name in (b"open-one", b"open-two"):
                            walk_pair[name] = (tag, payload)
                            if len(walk_pair) == 2:
                                for pending_tag, data in reversed(walk_pair.values()):
                                    connection.sendall(struct.pack("<IBH", len(data) + 7, 111, pending_tag) + data)
                                walk_pair.clear()
                                reversed_walks = True
                            continue
                        if count and name in (b"walk-cancel", b"mount-target", b"export-walk") and name not in flushed:
                            canceled_fid = newfid
                            canceled = (tag, name, b"")
                            continue
                        if not count and name == b"clone-cancel" and name not in flushed:
                            canceled_fid = newfid
                            canceled = (tag, name, b"")
                            continue
                elif kind == 112:
                    fid = struct.unpack_from("<I", body)[0]
                    name = fids[fid]
                    if name in (b"open-cancel", b"open-kill") and name not in flushed:
                        canceled = (tag, name, b"")
                        if name == b"open-kill" and (ready := held.pop(b"open-kill-ready", None)) is not None:
                            connection.sendall(struct.pack("<IBHIc", 12, 117, ready, 1, b"r"))
                        continue
                    opened.add(fid)
                    if body[4] & 0x40:
                        remove_on_clunk.add(fid)
                    if body[4] & 0x10:
                        if not name:
                            raise RuntimeError("client tried to truncate the mount root")
                        files[name].clear()
                    payload = qid(name) + struct.pack("<I", 64 if name == b"chunked" else 0)
                    if name in (b"open-one", b"open-two"):
                        if name in open_pair or tag in (entry[0] for entry in open_pair.values()):
                            raise RuntimeError("invalid overlapping open requests")
                        open_pair[name] = (tag, payload)
                        if len(open_pair) == 2:
                            for pending_tag, data in reversed(open_pair.values()):
                                connection.sendall(struct.pack("<IBH", len(data) + 7, 113, pending_tag) + data)
                            open_pair.clear()
                            reversed_opens = True
                        continue
                elif kind == 114:
                    fid, length = struct.unpack_from("<IH", body)
                    name = body[6:6 + length]
                    if name in (b"create-cancel", b"export-create") and name not in flushed:
                        canceled = (tag, name, b"")
                        continue
                    files[name] = bytearray()
                    fids[fid] = name
                    if body[10 + length] & 0x40:
                        remove_on_clunk.add(fid)
                    payload = qid(name) + struct.pack("<I", 64 if name == b"chunked" else 0)
                elif kind in (116, 118):
                    fid, offset, count = struct.unpack_from("<IQI", body)
                    name = fids[fid]
                    if name == b"chunked" and count > 64:
                        raise RuntimeError(f"request exceeds iounit: {count}")
                    if kind == 116:
                        if name == b"cache-test":
                            cache_reads += 1
                        if name in (b"error-one", b"error-two"):
                            read_errors[name] = tag
                            if len(read_errors) == 2:
                                for failed, request_tag in reversed(read_errors.items()):
                                    detail = b"first" if failed == b"error-one" else b"second"
                                    error = string(detail + b" remote read error")
                                    connection.sendall(struct.pack("<IBH", 7 + len(error), 107, request_tag) + error)
                                read_errors.clear()
                            continue
                        if name == b"union-arm":
                            union_armed = True
                        if union_armed and name in (b"", b"union-release"):
                            if not name:
                                data = b"".join(stat(key, value) for key, value in files.items())[offset:offset + count]
                                union_read = (tag, data)
                            else:
                                union_release = tag
                            if union_read is not None and union_release is not None:
                                pending_tag, data = union_read
                                connection.sendall(struct.pack("<IBHIc", 12, 117, union_release, 1, b"r"))
                                connection.sendall(struct.pack("<IBHI", len(data) + 11, 117, pending_tag, len(data)) + data)
                                union_read = union_release = None
                                union_armed = False
                                union_overlapped = True
                            continue
                        if name in (b"list-one", b"list-two") and offset == 0:
                            if name in held or tag in held.values():
                                raise RuntimeError("invalid overlapping LIST reads")
                            held[name] = tag
                            if len(held) == 2:
                                for directory, pending_tag in reversed(held.items()):
                                    data = stat(files[directory], b"")
                                    connection.sendall(struct.pack("<IBHI", 11 + len(data), 117, pending_tag, len(data)) + data)
                                held.clear()
                                reversed_lists = True
                            continue
                        if name in (b"dir-one", b"dir-two"):
                            if offset != 0 or name in held or tag in held.values():
                                raise RuntimeError("invalid overlapping directory reads")
                            held[name] = tag
                            if len(held) == 2:
                                for directory, pending_tag in reversed(held.items()):
                                    data = stat(files[directory], b"")
                                    connection.sendall(struct.pack("<IBHI", 11 + len(data), 117, pending_tag, len(data)) + data)
                                held.clear()
                                reversed_directories = True
                            continue
                        if name.startswith((b"parallel-", b"drop-")):
                            if name in held or tag in held.values():
                                raise RuntimeError("duplicate in-flight 9P request")
                            held[name] = tag
                            if len(held) == 2:
                                if disconnect:
                                    return
                                for file_name, pending_tag in reversed(held.items()):
                                    connection.sendall(struct.pack("<IBHIc", 12, 117, pending_tag, 1, files[file_name]))
                                held.clear()
                                reversed_requests = True
                            continue
                        if name == b"cancel-one":
                            canceled = (tag, name, b"")
                            continue
                        if name == b"cancel-two":
                            held[name] = tag
                            continue
                        if name == b"killed":
                            canceled = (tag, name, b"")
                            if (ready := held.pop(b"kill-ready", None)) is not None:
                                connection.sendall(struct.pack("<IBHIc", 12, 117, ready, 1, b"r"))
                            continue
                        if name == b"kill-ready" and (canceled is None or canceled[1] != b"killed"):
                            held[name] = tag
                            continue
                        if name == b"kill-done" and b"killed" not in flushed:
                            raise RuntimeError("killing a blocked process did not flush its 9P request")
                        if name == b"remove-kill-ready" and (canceled is None or canceled[1] != b"remove-kill"):
                            held[name] = tag
                            continue
                        if name == b"open-kill-ready" and (canceled is None or canceled[1] != b"open-kill"):
                            held[name] = tag
                            continue
                        if name == b"open-kill-done":
                            if open_flush_tag is None:
                                raise RuntimeError("killing a blocked opener did not flush its Topen")
                            connection.sendall(struct.pack("<IBHIc", 12, 117, tag, 1, b"d"))
                            connection.sendall(struct.pack("<IBH", 7, 109, open_flush_tag))
                            open_flush_tag = None
                            open_kill_released = True
                            continue
                        if name == b"clunk-ready" and clunk_tag is None:
                            held[name] = tag
                            continue
                        if name == b"clunk-read":
                            if clunk_tag is None:
                                raise RuntimeError("read did not overlap a pending clunk")
                            connection.sendall(struct.pack("<IBHIc", 12, 117, tag, 1, b"r"))
                            connection.sendall(struct.pack("<IBH", 7, 121, clunk_tag))
                            clunk_tag = None
                            completed_clunks += 1
                            continue
                        if name == b"rename-ready" and rename_walk is None:
                            held[name] = tag
                            continue
                        if name == b"rename-release":
                            if rename_walk is None or b"rename-finished" not in files:
                                raise RuntimeError("rename did not overtake the pending walk")
                            pending_tag, data = rename_walk
                            connection.sendall(struct.pack("<IBH", 7 + len(data), 125, pending_tag) + data)
                            rename_walk = None
                            rename_test_done = True
                        if name == b"rename-commit" and rename_commit is None:
                            held[name] = tag
                            continue
                        if name == b"rename-unblock":
                            if rename_commit is None or b"rename-pendingx" not in files:
                                raise RuntimeError("queued rename ran before the first rename completed")
                            connection.sendall(struct.pack("<IBH", 7, 127, rename_commit))
                            rename_commit = None
                        if name == b"shared-offset":
                            if offset != shared_offset or count != 1:
                                raise RuntimeError(f"invalid shared fid read: offset={offset}, count={count}")
                            if offset == 0:
                                time.sleep(0.25)
                            shared_offset += offset < len(files[name])
                        if name in (b"flush", b"flush-race") and name not in flushed:
                            partial = b""
                            if name == b"flush-race":
                                data = files[name]
                                complete = struct.pack("<IBHI", 11 + len(data), 117, tag, len(data)) + data
                                connection.sendall(complete[:3])
                                partial = complete[3:]
                            canceled = (tag, name, partial)
                            continue
                        if name in (b"listing", b"list-one", b"list-two", b"list-cancel"):
                            first = stat(files[name] or b"first", b"")
                            if offset == 0:
                                data = first
                            elif offset == len(first) and name in (b"listing", b"list-cancel") and name not in flushed:
                                canceled = (tag, name, b"")
                                continue
                            elif offset == len(first):
                                data = stat(b"second", b"")
                            elif offset == len(first) + len(stat(b"second", b"")):
                                data = b""
                            else:
                                raise RuntimeError(f"unexpected directory offset {offset}")
                        elif name == b"rpc":
                            data, rpc_reply = rpc_reply, b""
                        else:
                            data = (b"challenge" if name == b"@auth" else files[name] if name else
                                    b"".join(stat(key, value) for key, value in files.items()))
                            data = data[offset:offset + count]
                        payload = struct.pack("<I", len(data)) + data
                    else:
                        if name == b"rpc":
                            expected, rpc_reply = next(rpc_requests, (None, None))
                            if body[16:] != expected:
                                raise RuntimeError(f"expected factotum RPC {expected!r}, got {body[16:]!r}")
                        elif name == b"@auth":
                            if offset != 9 or body[16:] != b"response":
                                raise RuntimeError(f"invalid auth reply {body!r}")
                            auth_success.add(fid)
                        elif name in (b"write-one", b"write-two"):
                            expected = b"1" if name == b"write-one" else b"22"
                            if name in writes or tag in (entry[0] for entry in writes.values()) or (
                                    offset, count, body[16:]) != (0, len(expected), expected):
                                raise RuntimeError(f"invalid concurrent write to {name!r}")
                            files[name][:] = expected
                            writes[name] = (tag, count)
                            if len(writes) == 2:
                                for pending_tag, written in reversed(writes.values()):
                                    connection.sendall(struct.pack("<IBHI", 11, 119, pending_tag, written))
                                writes.clear()
                                reversed_writes = True
                            continue
                        else:
                            files[name][offset:offset + count] = body[16:]
                        payload = struct.pack("<I", count)
                elif kind in (120, 122):
                    fid = struct.unpack_from("<I", body)[0]
                    name = fids[fid]
                    if kind == 122 and name in (b"remove-cancel", b"export-remove") and name not in flushed:
                        canceled_fid = fid
                        canceled = (tag, name, b"")
                        continue
                    if kind == 122 and name == b"remove-kill":
                        del fids[fid]
                        error = string(b"permission denied")
                        canceled = (tag, name, struct.pack("<IBH", 7 + len(error), 107, tag) + error)
                        if (ready := held.pop(b"remove-kill-ready", None)) is not None:
                            connection.sendall(struct.pack("<IBHIc", 12, 117, ready, 1, b"r"))
                        continue
                    name = fids.pop(fid)
                    if fid == canceled_fid:
                        if name not in flushed:
                            raise RuntimeError("clunked a walk's destination before Rflush")
                        canceled_fid = None
                    was_opened = fid in opened
                    opened.discard(fid)
                    if name == b"open-kill" and not open_kill_released:
                        raise RuntimeError("clunked a killed opener's fid before Rflush")
                    remove_at_close = fid in remove_on_clunk
                    remove_on_clunk.discard(fid)
                    if kind == 122:
                        del files[name]
                        qid_paths.pop(name, None)
                    elif remove_at_close:
                        files.pop(name, None)
                        qid_paths.pop(name, None)
                    elif name == b"clunk-hold" and was_opened:
                        if clunk_tag is not None:
                            raise RuntimeError("duplicate clunk while an Rclunk is withheld")
                        clunk_tag = tag
                        if (ready := held.pop(b"clunk-ready", None)) is not None:
                            connection.sendall(struct.pack("<IBHIc", 12, 117, ready, 1, b"c"))
                        continue
                elif kind == 124:
                    name = fids[struct.unpack_from("<I", body)[0]]
                    obstructed = name in (b"stat-cancel", b"path-cancel") or name == b"export-stat" and export_stat_seen
                    if name == b"export-stat":
                        export_stat_seen = True
                    if obstructed and name not in flushed:
                        canceled = (tag, name, b"")
                        continue
                    payload = string(stat(name, files.get(name, b"")))
                    if name == b"rename-original":
                        if rename_walk_armed:
                            rename_walk = (tag, payload)
                            if (ready := held.pop(b"rename-ready", None)) is not None:
                                connection.sendall(struct.pack("<IBHIc", 12, 117, ready, 1, b"y"))
                            continue
                        rename_walk_armed = True
                elif kind == 126:
                    name = fids[struct.unpack_from("<I", body)[0]]
                    if name == b"export-wstat" and name not in flushed:
                        canceled = (tag, name, b"")
                        continue
                    mode, _, _, length = struct.unpack_from("<IIIQ", body, 27)
                    if mode != 0xFFFFFFFF:
                        modes[name] = mode
                    if length != 0xFFFFFFFFFFFFFFFF:
                        del files[name][length:]
                    offset = 47
                    fields = []
                    for _ in range(4):
                        count, = struct.unpack_from("<H", body, offset)
                        offset += 2
                        fields.append(body[offset:offset + count])
                        offset += count
                    renamed, owner, group, _ = fields
                    if owner or group:
                        old_owner, old_group = owners.get(name, (b"alice", b"staff"))
                        owners[name] = (owner or old_owner, group or old_group)
                    if renamed and renamed != name:
                        if renamed in files:
                            raise RuntimeError(f"rename target already exists: {renamed!r}")
                        files[renamed] = files.pop(name)
                        qid_paths[renamed] = qid_paths.pop(name)
                        for attributes in (owners, modes):
                            if name in attributes:
                                attributes[renamed] = attributes.pop(name)
                        for fid, current in fids.items():
                            if current == name:
                                fids[fid] = renamed
                        if renamed == b"rename-pendingx":
                            rename_commit = tag
                            if (ready := held.pop(b"rename-commit", None)) is not None:
                                connection.sendall(struct.pack("<IBHIc", 12, 117, ready, 1, b"y"))
                            continue
                        if renamed == b"rename-discardx":
                            raise RuntimeError("a flushed queued rename reached the file server")
                else:
                    raise RuntimeError(f"unexpected 9P request {kind}")
                if kind in (124, 126):
                    prefix, _, suffix = name.partition(b"-")
                    expected = b"one" if kind == 124 else b"two"
                if kind in (124, 126) and prefix in metadata and suffix == expected and prefix not in reversed_metadata:
                    pair = metadata[prefix]
                    if kind in pair or tag in (entry[0] for entry in pair.values()):
                        raise RuntimeError("invalid overlapping metadata requests")
                    pair[kind] = (tag, reply, payload)
                    if len(pair) == 2:
                        for pending_tag, pending_reply, data in reversed(pair.values()):
                            connection.sendall(struct.pack("<IBH", len(data) + 7, pending_reply, pending_tag) + data)
                        pair.clear()
                        reversed_metadata.add(prefix)
                    continue
                connection.sendall(struct.pack("<IBH", len(payload) + 7, reply, tag) + payload)
    required = {100, 104, 110, 112, 116, 120}
    if factotum or (executables is not None and version_offer is None):
        required.add(118)
    if full_mount:
        required.update({102, 108, 114, 118, 122, 124, 126})
    if (disconnect or fids or not required.issubset(requests) or full_mount
            and (not reversed_requests or not reversed_directories or not reversed_lists or held or not reversed_writes or writes
                 or cache_reads != 2 or read_errors
                 or not reversed_opens or open_pair or open_flush_tag is not None
                 or not reversed_walks or walk_pair or canceled_fid is not None or not union_overlapped
                 or reversed_metadata != metadata.keys() or any(metadata.values()) or completed_clunks != 4
                 or shared_offset != 2 or not rename_test_done or rename_walk is not None
                 or rename_commit is not None or b"rename-complete" not in files
                 or modes.get(b"metadata-two") != 0o640 or modes.get(b"path-two") != 0o620
                 or modes.get(b"new") != 0o600 or owners.get(b"new") != (b"glenda", b"users")
                 or flushed != {b"flush", b"flush-race", b"listing", b"cancel-one", b"killed", b"stat-cancel",
                                b"path-cancel", b"list-cancel", b"open-cancel", b"open-kill", b"walk-cancel",
                                b"clone-cancel", b"create-cancel", b"remove-cancel", b"remove-kill", b"mount-target",
                                b"export-walk", b"export-stat", b"export-wstat", b"export-remove", b"export-create"})):
        raise RuntimeError(f"incomplete 9P exchange, live fids {fids}, requests {requests}")


def check_pipe_mount(shell):
    command = b"mkdir /tmp/pipe9p && /bin/aux/procsmoke pipe-mount"
    output = shell.command(command, 45).partition(b"\n")[2].splitlines()
    for expected in (b"pipe-mount-ok", b"pipe-exec-ok /tmp/pipe9p/script", b"pipe-exec-cancel-ok"):
        if expected not in output:
            raise RuntimeError(f"{command!r}: expected {expected!r}, got {output!r}")


def check_elf_interpreter(shell):
    expect_line(shell, b"/tmp/mnt9p/interp-main elf-auxv", b"elf-interpreter-smoke-ok")
    expect_line(shell, b"cp /tmp/mnt9p/interp-main /tmp/interp-no-loader && chmod 755 /tmp/interp-no-loader "
                b"&& @ { rfork n; unmount /tmp/mnt9p && { "
                b"/tmp/interp-no-loader elf-auxv || echo elf-missing-interpreter-rejected } }",
                b"elf-missing-interpreter-rejected")


def check_elf_dynamic(shell, program):
    output = shell.command(program).partition(b"\n")[2].splitlines()
    if b"elf-dynamic-smoke-ok" not in output:
        raise RuntimeError(f"{program!r}: dynamic ELF ABI probe failed: {output!r}")
    if b"elf-relro-copyout-ok" not in output:
        raise RuntimeError(f"{program!r}: missing RELRO copyout rejection: {output!r}")
    probe = b"echo store > /tmp/elf-relro-store; " + program + b"; echo $status; rm /tmp/elf-relro-store"
    output = shell.command(probe).partition(b"\n")[2]
    name = re.escape(program.rsplit(b"/", 1)[-1])
    fault = re.search(rb"(?m)^" + name + rb" ([1-9][0-9]*): sys: trap: fault write ", output)
    if (b"elf-relro-store-attempt" not in output.splitlines()
            or b"elf-relro-store-succeeded" in output.splitlines() or fault is None):
        raise RuntimeError(f"{program!r}: expected a fault on a direct RELRO store: {output!r}")
    # A Broken process keeps /proc/<pid>/text and its executable fid live.
    proc = b"/proc/" + fault[1]
    expect_line(shell, b"echo kill > " + proc + b"/ctl && ! test -e " + proc
                + b" && echo elf-relro-process-reaped", b"elf-relro-process-reaped")
    expect_line(shell, b"mkdir /tmp/elf-lib && @ { rfork n; bind /tmp/elf-lib /lib && { "
                + program + b" || echo elf-missing-library-rejected } }", b"elf-missing-library-rejected")
    expect_line(shell, b"echo invalid > /tmp/elf-lib/libplan9sys.so.1; "
                b"@ { rfork n; bind /tmp/elf-lib /lib && { "
                + program + b" || echo elf-invalid-library-rejected } }", b"elf-invalid-library-rejected")
    expect_line(shell, program, b"elf-dynamic-smoke-ok")


ELF_INIT_FIXTURES = (b"plan9-init-main", b"plan9-init-legacy", b"libplan9-init-smoke.so.1")


def check_elf_initializers(shell, directory):
    program, legacy, library = (directory + b"/" + name for name in ELF_INIT_FIXTURES)
    # Place the test dependency alongside the system SDK, in a private namespace.
    output = shell.command(b"mkdir /tmp/elf-init-lib && cp " + library
                           + b" /tmp/elf-init-lib/" + ELF_INIT_FIXTURES[2]
                           + b" && @ { rfork n; bind -b /tmp/elf-init-lib /lib && " + program + b" init-fixture }")
    if output.partition(b"\n")[2].splitlines() != [b"elf-constructors-ok", b"elf-finalizers-ok"]:
        raise RuntimeError(f"ELF lifecycle failed: {output!r}")
    expect_line(shell, b"@ { rfork n; bind -b /tmp/elf-init-lib /lib && "
                b"/bin/aux/procsmoke bad-exec " + legacy + b" }", b"invalid-entry-rejected")


def expect_line(shell, command, expected, timeout=25):
    output = shell.command(command, timeout).partition(b"\n")[2]
    if expected not in output.splitlines():
        raise RuntimeError(f"{command!r}: expected {expected!r}, got {output!r}")


def wait_for_service(shell, path, expected):
    for _ in range(40):
        output = shell.command(b"if(test -f " + path + b" && ! test -e /srv/openrc.lock) "
                               b"cat " + path + b"; if not sleep 1")
        if expected in output.partition(b"\n")[2].splitlines():
            return
    raise RuntimeError(f"service did not publish {expected!r} in {path!r}: {output!r}")


def check_network_waits_and_limits(shell):
    expect_line(shell, b"/bin/aux/procsmoke network-pending", b"network-pending-ok")
    shell.command(b"su glenda")
    expect_line(shell, b"echo $user", b"glenda")
    output = shell.command(b"/bin/aux/procsmoke network-budget").partition(b"\n")[2].splitlines()
    markers = {b"network-socket-budget-ok", b"network-packet-budget-ok", b"network-budget-ok"}
    if not markers.issubset(output):
        raise RuntimeError(f"network budget checks incomplete: {output!r}")
    shell.command(b"exit")
    expect_line(shell, b"echo $user", b"root")


def check_descriptor_device(shell):
    listing = shell.command(b"echo '#d/'^*").partition(b"\n")[2].split()
    if not {b"#d/0", b"#d/0ctl"}.issubset(listing):
        raise RuntimeError(f"descriptor directory is missing paired entries: {listing!r}")
    output = shell.command(b"echo descriptor > /tmp/fd-smoke; cat '#d/7ctl' <[7]/tmp/fd-smoke").partition(b"\n")[2]
    pattern = rb"^  7 r  . +\d+ \([0-9a-f]{16} \d+ [0-9a-f]{2}\) +0 +0 /tmp/fd-smoke$"
    if not re.search(pattern, output, re.M):
        raise RuntimeError(f"invalid descriptor control record: {output!r}")
    expect_line(shell, b"/bin/aux/procsmoke proc-descriptors", b"proc-descriptors-smoke-ok")


def publish_tcp(shell, port, service):
    path = b"/srv/" + service
    expect_line(shell, b"{ id=`{cat <[0=8]}; echo 'connect 10.0.2.2!" + str(port).encode()
                + b"' >[1=8] && { echo 9 > " + path + b" } <>[9]/net/tcp/$id/data } "
                b"<>[8]/net/tcp/clone; ls /srv", path)


def listen_local(listener):
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(25)
    return listener.getsockname()[1]


def check_acid_registers(output, pc, sp):
    match = re.search(rb"P9REG[ \t]+(0x[0-9a-f]+)[ \t]+(0x[0-9a-f]+)[ \t]+(0x[0-9a-f]+)", output, re.IGNORECASE)
    if not match or tuple(int(value, 16) for value in match.groups()) != (pc, sp, 0x37C11FC3B5E2A069):
        raise RuntimeError(f"acid could not recover the guest PC, SP and crash-stack marker: {output!r}")


def prepare_native_iso(source, destination, profile):
    replacements = {
        "/cfg/plan9.ini": b"cdboot=yes\nconsole=0\nvgasize=text\nbootfile=/amd64/9pc64\n",
        "/usr/glenda/lib/profile": profile,
    }
    args = ["xorriso", "-indev", str(source)]
    for name in replacements:
        args += ["-find", name, "-exec", "report_lba", "--"]
    result = subprocess.run(args, capture_output=True, timeout=20, text=True)
    if result.returncode:
        raise RuntimeError(f"cannot read 9front ISO layout: {result.stderr.strip()}")
    layout = result.stdout
    image_size = source.stat().st_size
    shutil.copyfile(source, destination)
    with destination.open("r+b") as image:
        for name, contents in replacements.items():
            pattern = rf"^File data lba:\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'{re.escape(name)}'$"
            extents = re.findall(pattern, layout, re.MULTILINE)
            if len(extents) != 1:
                raise ValueError(f"expected one ISO extent for {name} in {source}")
            extent, block, blocks, size = map(int, extents[0])
            if extent != 0 or len(contents) > size or size > blocks * 2048 or block * 2048 + size > image_size:
                raise ValueError(f"cannot replace {name} in {source}")
            image.seek(block * 2048)
            image.write(contents.ljust(size, b"\n"))


def check_native_acid(source, core, module, pc, sp, marker_address, log_path):
    directory = core.parent
    iso = directory / "9front.iso"
    disk = directory / "payload.img"
    commands = directory / "acid.in"
    prepare_native_iso(source, iso,
                       b"dossrv -r -f /dev/sdC0/data\n"
                       b"mount /srv/dos /n/dos\n"
                       b"acid -m amd64 -l /n/dos/crash.acid /n/dos/crash.core </n/dos/acid.in\n"
                       b"echo P9NATIVE-END\n")
    commands.write_text(f'print("P9REG ", p9pc, " ", p9sp, " ", p9read64({marker_address:#x}), "\\n");\n')
    with disk.open("xb") as payload:
        payload.truncate(8 << 20)
    subprocess.run(["mformat", "-i", disk, "::"], check=True, timeout=20)
    subprocess.run(["mcopy", "-i", disk, core, "::crash.core"], check=True, timeout=20)
    subprocess.run(["mcopy", "-i", disk, module, commands, "::"], check=True, timeout=20)
    qemu = ["qemu-system-x86_64", "-cpu", "max", "-m", "512", "-boot", "d", "-cdrom", str(iso),
            "-drive", f"file={disk},format=raw,snapshot=on", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-nic", "none"]
    try:
        with log_path.open("wb", buffering=0) as log, selectors.DefaultSelector() as selector, \
                subprocess.Popen(qemu, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT) as process:
            try:
                serial = SerialShell(process, selector, log)
                serial.read_until(re.compile(rb"bootargs is [^\r\n]+\] "), 90, "9front boot prompt")
                serial.send(b"")
                serial.read_until(re.compile(rb"user\[glenda\]: "), 60, "9front login prompt")
                serial.send(b"")
                output = serial.read_until(re.compile(rb"P9NATIVE-END\r?\n"), 90, "9front acid result")
                check_acid_registers(output, pc, sp)
            finally:
                process.kill()
    except (OSError, RuntimeError) as error:
        raise RuntimeError(f"9front acid failed: {error}; see {log_path}") from error


def check_acid(shell, acid, native_iso, native_log):
    acid = Path(acid).resolve(strict=True)
    result = shell.command(b"/bin/aux/procsmoke crash-snapshot", 90)
    match = re.search(rb"^crash registers (\d+) (\d+) (\d+)$", result, re.MULTILINE)
    if not match or b"crash snapshot verified" not in result.splitlines():
        raise RuntimeError(f"guest did not capture a crashed process: {result!r}")
    pc, sp, marker_address = map(int, match.groups())

    def receive_snapshot(listener, snapshot):
        with listener.accept()[0] as connection, snapshot.open("xb") as output:
            connection.settimeout(20)
            size = 0
            while chunk := connection.recv(65536):
                size += len(chunk)
                if size > 16 << 20:
                    raise RuntimeError("unexpectedly large crash snapshot")
                output.write(chunk)

    with tempfile.TemporaryDirectory(prefix="plan9-acid-") as directory:
        snapshot, text, core = (Path(directory) / name for name in ("crash.snap", "text", "core"))
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
            port = str(listen_local(listener)).encode()
            receiving = workers.submit(receive_snapshot, listener, snapshot)
            expect_line(shell, b"{ id=`{cat <[0=8]}; echo 'connect 10.0.2.2!" + port + b"' >[1=8] && "
                        b"cat /tmp/procsmoke.snap >/net/tcp/$id/data } <>[8]/net/tcp/clone && echo snapshot-sent",
                        b"snapshot-sent", 60)
            receiving.result(timeout=25)
        module = Path(directory) / "crash.acid" if native_iso else None
        convert_snapshot(snapshot, text, core, module)
        command = (f'print("P9REG ", fmt(*PC, \'Y\'), " ", fmt(*SP, \'Y\'), " ", *fmt({marker_address:#x}, \'Y\'), "\\n");\n'
                   'print("P9FN ", fnbound(*PC - 0x40000000), "\\n");\n')
        environment = dict(os.environ, PLAN9=str(acid.parent.parent), PATH=f"{acid.parent}{os.pathsep}{os.defpath}")
        result = subprocess.run([acid, core, text], input=command.encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=environment, timeout=20)
        if result.returncode:
            raise RuntimeError(f"plan9port acid exited with {result.returncode}: {result.stdout!r}")
        check_acid_registers(result.stdout, pc, sp)
        bounds = re.search(rb"P9FN \{(0x[0-9a-f]+), (0x[0-9a-f]+)\}", result.stdout, re.IGNORECASE)
        if not bounds:
            raise RuntimeError(f"acid could not resolve the guest crash function: {result.stdout!r}")
        start, end = (int(value, 16) + 0x40000000 for value in bounds.groups())
        if not start <= pc < end or end - start > 64:
            raise RuntimeError(f"acid resolved incorrect crash function bounds: {result.stdout!r}")
        if native_iso:
            check_native_acid(native_iso, core, module, pc, sp, marker_address, native_log)
            print("x86_64: 9front acid reads crash registers and stack memory")


def check_native_utilities(shell):
    expect_line(shell, b"/tmp/native/cat /tmp/native/native-data", b"aXY")
    expect_line(shell, b"/tmp/native/ls /tmp/native", b"/tmp/native/rc")
    expect_line(shell, b"/tmp/native/ls /proc/1", b"/proc/1/fd")
    descriptors = shell.command(b"/tmp/native/cat /proc/1/fd").partition(b"\n")[2].splitlines()
    if not descriptors or not descriptors[0].startswith(b"/") or not any(
            record.startswith(b"  0 r") for record in descriptors[1:]):
        raise RuntimeError(f"unexpected native proc descriptor output: {descriptors!r}")
    expect_line(shell, b"/tmp/native/pwd", b"/usr/root")
    rc = b"@ { rfork e; exec /tmp/native/rc -I -c "
    expect_line(shell, rc + b"'echo native-pipe | /tmp/native/cat > /tmp/native/rc-output' </dev/null } "
                b"&& cat /tmp/native/rc-output", b"native-pipe")
    expect_line(shell, rc + b"'exit native-failure' </dev/null } || echo $status", b"native-failure")
    expect_line(shell, b"echo 'echo native-script $1' > /tmp/native-script; "
                b"@ { rfork e; /tmp/native/rc -I /tmp/native-script argument </dev/null }", b"native-script argument")
    expect_line(shell, b"echo 'echo native-stdin' | @ { rfork e; /tmp/native/rc -I }", b"native-stdin")
    command = (b"@ { rfork e; cd /; exec /tmp/native/rc -I -l -c "
               b"'/tmp/native/pwd; echo $service $sysname' </dev/null }")
    output = shell.command(command).partition(b"\n")[2].splitlines()
    if output != [b"/usr/root", b"terminal plan9"]:
        raise RuntimeError(f"unexpected native rc login output: {output!r}")
    shell.command(b"rm /tmp/native-script")
    print("AMD64: the upstream 9front cat, ls, pwd and rc executables passed")


def check_native_abi(shell, arch, upstream_echo=None, upstream_utilities=None, cpus=1):
    target = kernel_arch(arch)
    builds = {
        "x86": ("386", ["as", "--32"], ["ld", "-m", "elf_i386"], "objcopy"),
        "x86_64": ("amd64", ["as", "--64"], ["ld", "-m", "elf_x86_64"], "objcopy"),
        "aarch64": ("arm64", ["aarch64-linux-gnu-as"], ["aarch64-linux-gnu-ld"], "aarch64-linux-gnu-objcopy"),
        "riscv64": ("riscv64", ["riscv64-linux-gnu-as", "-march=rv64imac", "-mabi=lp64"],
                    ["riscv64-linux-gnu-ld", "--no-relax"], "riscv64-linux-gnu-objcopy"),
        "mips64el": ("mips64el", ["mips64el-linux-gnuabi64-as", "-march=mips64r2", "-mabi=64", "-G0"],
                     ["mips64el-linux-gnuabi64-ld"], "mips64el-linux-gnuabi64-objcopy"),
    }
    name, assembler, linker, objcopy = builds[target]
    with tempfile.TemporaryDirectory(prefix="plan9-aout-") as directory:
        fixture = Path(__file__).with_name(f"native-{name}-smoke.S")
        obj = Path(directory) / "native.o"
        linked = Path(directory) / "native.elf"
        text_path = Path(directory) / "native.text"
        subprocess.run([*assembler, "-o", obj, fixture], check=True, timeout=15)
        link_address = "0x4020" if target == "mips64el" else "0"
        subprocess.run([*linker, f"-Ttext={link_address}", f"--entry={link_address}", "-o", linked, obj],
                       check=True, timeout=15)
        subprocess.run([objcopy, "-O", "binary", "-j", ".text", linked, text_path], check=True, timeout=15)
        text = text_path.read_bytes()
    if target in ("x86", "riscv64", "mips64el"):
        magic, base = {"x86": (0x01eb, 0x1000), "riscv64": (0x0e17, 0x1000),
                       "mips64el": (0x0797, 0x4000)}[target]
        header = struct.pack(">8I", magic, len(text), 1, 255, 0, base + 32, 0, 0)
        malformed = header[:20] + struct.pack(">I", base) + header[24:]
    else:
        magic, base = (0x8a97, 0x200000) if target == "x86_64" else (0x8c47, 0x10000)
        header = struct.pack(">8IQ", magic, len(text), 1, 255, 0, 0, 0, 0, base + 40)
        malformed = header[:32] + struct.pack(">Q", base)
    executable = header + text + b"\xa9"
    bad_entry = malformed + executable[len(header):]
    suffix = b".mips64" if target == "mips64el" else b""
    files = {b"native-smoke" + suffix: executable, b"bad-entry" + suffix: bad_entry,
             b"native-data": bytearray(b"abc\n")}
    if target == "mips64el":
        files[b"untagged"] = executable
        files[b"bad-alignment.mips64"] = executable[:20] + struct.pack(">I", 0x4021) + executable[24:]
    if target == "riscv64":
        files[b"bad-magic"] = struct.pack(">I", 0x8e17) + executable[4:]
        files[b"bad-size"] = executable[:12] + struct.pack(">I", 0xffffffff) + executable[16:]
        files[b"bad-alignment"] = executable[:20] + struct.pack(">I", 0x1021) + executable[24:]
    if upstream_echo is not None:
        files[b"upstream-echo" + suffix] = upstream_echo.read_bytes()
    if upstream_utilities is not None:
        files.update({name.encode(): (upstream_utilities / name).read_bytes()
                      for name in NATIVE_UTILITIES})
    with ExitStack() as context:
        workers = context.enter_context(ThreadPoolExecutor(max_workers=2))
        listener = context.enter_context(socket.socket())
        publish_tcp(shell, listen_local(listener), b"smokeaout")
        peer = workers.submit(serve_9p, listener, executables=files)
        version_peer = None
        try:
            expect_line(shell, b"mkdir /tmp/native; mount -cn smokeaout /tmp/native && echo mounted", b"mounted")
            expect_line(shell, b"echo abc > /tmp/native-local && echo prepared", b"prepared")
            if target == "x86_64":
                expect_line(shell, b"touch /tmp/native-alias && bind /tmp/native/native-data /tmp/native-alias "
                            b"&& echo alias-ready", b"alias-ready")
                expect_line(shell, b"mkdir /tmp/native-mount-source /tmp/native-mount-target "
                            b"&& touch /tmp/native-mount-source/inside "
                            b"&& bind /tmp/native-mount-source /tmp/native-mount-target "
                            b"&& echo mount-ready", b"mount-ready")
            expect_line(shell, b"/bin/aux/procsmoke bad-exec /tmp/native/bad-entry" + suffix,
                        b"invalid-entry-rejected")
            if target == "mips64el":
                for name in (b"untagged", b"bad-alignment.mips64"):
                    expect_line(shell, b"/bin/aux/procsmoke bad-exec /tmp/native/" + name,
                                b"invalid-entry-rejected")
            if target == "riscv64":
                for name in (b"bad-magic", b"bad-size", b"bad-alignment"):
                    expect_line(shell, b"/bin/aux/procsmoke bad-exec /tmp/native/" + name,
                                b"invalid-entry-rejected")
            expect_line(shell, b"/bin/aux/procsmoke rendezvous", b"rendezvous-smoke-ok")
            expect_line(shell, b"/bin/aux/procsmoke semaphore", b"semaphore-smoke-ok")
            command = b"/tmp/native/native-smoke" + suffix + b" argd"
            if target == "aarch64":
                expect_line(shell, b"mkdir /tmp/version && echo prepared", b"prepared")
                version_listener = context.enter_context(socket.socket())
                publish_tcp(shell, listen_local(version_listener), b"smokeversion")
                version_peer = workers.submit(serve_9p, version_listener,
                                              executables={b"remote": b"version-ok\n"}, version_offer=b"9P2000.t")
                command += b" <>[7]/srv/smokeversion"
            output = shell.command(command).partition(b"\n")[2].splitlines()
            if output != [b"native-plan9-ok", b"native-exec-elf-ok"]:
                raise RuntimeError(f"unexpected native Plan 9 executable output: {output!r}")
            if target in ("riscv64", "mips64el"):
                expect_line(shell, b"cat /tmp/native/native-data", b"Abc")
            if target == "x86_64":
                if cpus > 1:
                    expect_line(shell, b"/bin/aux/procsmoke tlb", b"smp-tlb-smoke-ok")
                expect_line(shell, b"! test -e /env/native_orclose && echo env-clunk-ok", b"env-clunk-ok")
                expect_line(shell, b"/tmp/native/native-smoke badp || echo $status", b"invalid exit string")
                expect_line(shell, b"/tmp/native/native-smoke long || echo $status", b"X" * 127)
            if version_peer is not None:
                expect_line(shell, b"cat /tmp/version/remote", b"version-ok")
            if upstream_echo is not None:
                upstream = b"9legacy" if target in ("riscv64", "mips64el") else b"9front"
                command = b"/tmp/native/upstream-echo" + suffix + b" " + upstream + b" echo online && echo upstream-exit-ok"
                output = shell.command(command).partition(b"\n")[2].splitlines()
                if output != [upstream + b" echo online", b"upstream-exit-ok"]:
                    raise RuntimeError(f"unexpected upstream echo output: {output!r}")
                print(f"{arch}: the upstream {upstream.decode()} echo executable passed")
            if upstream_utilities is not None:
                check_native_utilities(shell)
        finally:
            if target == "x86_64":
                shell.command(b"unmount /tmp/native-alias; rm /tmp/native-alias")
                shell.command(b"unmount /tmp/native-mount-target; rm -rf /tmp/native-mount-source /tmp/native-mount-target")
            shell.command(b"unmount /tmp/native; rm /srv/smokeaout /tmp/native-local")
            if version_peer is not None:
                shell.command(b"unmount /tmp/version; rm /srv/smokeversion")
        peer.result(timeout=10)
        if version_peer is not None:
            version_peer.result(timeout=10)


def check_9p_mount(shell, elf_fixture=None, interp_fixtures=None):
    def expect(command, expected, timeout=25):
        expect_line(shell, command, expected, timeout)

    check_pipe_mount(shell)
    check_network_waits_and_limits(shell)
    expect(b"/bin/aux/procsmoke exportfs-pipe-io", b"exportfs-pipe-io-ok")
    expect(b"mkdir /tmp/ns-source /tmp/ns-target /tmp/ns-parent; "
           b"echo ns-binds > /tmp/ns-source/proof; bind /tmp/ns-source /tmp/ns-parent; "
           b"printf '%s\\n' 'bind ''/tmp/ns-source'' /tmp/ns-target' 'cd /tmp/ns-target' > /tmp/ns-include; "
           b"printf '%s\\n' '. /tmp/ns-include' > /tmp/ns-rules; "
           b"newns -n /tmp/ns-rules cat /tmp/ns-target/proof", b"ns-binds")
    expect(b"newns -n /tmp/ns-rules rc -c 'pwd; test -e /tmp/ns-parent/proof || echo inherited-bind-cleared'",
           b"inherited-bind-cleared")
    expect(b"newns -ad -n /tmp/ns-rules cat /tmp/ns-parent/proof", b"ns-binds")
    expect(b"test -e /tmp/ns-target/proof || echo parent-namespace-unchanged", b"parent-namespace-unchanged")
    expect(b"auth/newns rc -c 'test -e /env/home && pwd'", b"/usr/root")
    expect(b"printf '%s\\n' 'cd $home' > /tmp/ns-rules; newns -n /tmp/ns-rules pwd", b"/usr/root")
    expect(b"printf '%s\\n' '. /tmp/ns-rules' > /tmp/ns-rules; "
           b"newns -n /tmp/ns-rules true || echo recursive-namespace-rejected", b"recursive-namespace-rejected")

    with socket.socket() as listener, socket.socket() as agent, ThreadPoolExecutor(max_workers=2) as workers:
        publish_tcp(shell, listen_local(agent), b"smokefactotum")
        factotum = workers.submit(serve_9p, agent, True)
        expect(b"mkdir /mnt/factotum; @ { cd /srv && mount -n ./smokefactotum /mnt/factotum } && echo factotum-mounted",
               b"factotum-mounted")
        expect(b"@ { rfork nm; test -e /net/iproute && test -e '#c/cons' && ! test -e '#I/iproute' "
               b"&& @ { rfork n; ! test -e '#I/iproute' } && echo device-mask-ok }", b"device-mask-ok")
        expect(b"mkdir /tmp/nomnt-device; @ { rfork n; bind '#I' /tmp/nomnt-device && rfork m "
               b"&& unmount '#I' /tmp/nomnt-device && echo device-unmount-ok }; rm /tmp/nomnt-device",
               b"device-unmount-ok")
        expect(b"test -e '#I/iproute' && echo parent-device-ok", b"parent-device-ok")
        expect(b"mkdir /tmp/mnt-factotum; @ { rfork nm && { mount -n smokefactotum /tmp/mnt-factotum || echo mount-blocked } }",
               b"mount-blocked")
        expect(b"mount -n smokefactotum /tmp/mnt-factotum && unmount /tmp/mnt-factotum && cat /mnt/factotum/rpc && echo session-reused",
               b"session-reused")
        publish_tcp(shell, listen_local(listener), b"smoke9p")
        expect(b"chmod 600 /srv/smoke9p && ls -l /srv/smoke9p", b"-600 0 /srv/smoke9p")
        peer = workers.submit(serve_9p, listener, elf_fixture=elf_fixture, interp_fixtures=interp_fixtures)
        expect(b"mkdir /tmp/mnt9p; mount -cCk 'user=root' smoke9p /tmp/mnt9p test-tree && ls /tmp/mnt9p", b"/tmp/mnt9p/remote")
        if elf_fixture is not None:
            expect(b"mkdir /tmp/libsys-source /tmp/libsys-target && /tmp/mnt9p/libsys",
                   b"libsys-elf-smoke-ok")
        if interp_fixtures and b"interp-main" in interp_fixtures:
            check_elf_interpreter(shell)
        if interp_fixtures and b"elf-dynamic" in interp_fixtures:
            check_elf_dynamic(shell, b"/tmp/mnt9p/elf-dynamic")
        if interp_fixtures and ELF_INIT_FIXTURES[0] in interp_fixtures:
            check_elf_initializers(shell, b"/tmp/mnt9p")
        expect(b"/bin/aux/procsmoke mount-cache", b"mount-cache-ok")
        expect(b"/bin/aux/procsmoke full-fd-open", b"full-fd-open-ok", 60)
        expect(b"/bin/aux/procsmoke mount-errors", b"mount-errors-ok")
        expect(b"mkdir /tmp/fallback9p; echo fallback > /tmp/fallback9p/walk-remote-miss; "
               b"bind -a /tmp/fallback9p /tmp/mnt9p && cat /tmp/mnt9p/walk-remote-miss", b"fallback")
        expect(b"unmount /tmp/fallback9p /tmp/mnt9p && echo fallback-unmounted", b"fallback-unmounted")
        expect(b"cat /tmp/mnt9p/remote", b"hello-9p")
        expect(b"@ { cd /tmp/mnt9p && cat remote }", b"hello-9p")
        expect(b"touch /tmp/remotebind; bind /tmp/mnt9p/remote /tmp/remotebind && cat /tmp/remotebind", b"hello-9p")
        expect(b"unmount /tmp/remotebind && echo remote-bind-removed", b"remote-bind-removed")
        expect(b"echo /tmp/mnt9p/remot*", b"/tmp/mnt9p/remote")
        expect(b"/bin/aux/procsmoke mount-io", b"mount-io-ok")
        expect(b"touch /tmp/clone-cancel; /bin/aux/procsmoke mount-mutations", b"mount-mutations-ok")
        expect(b"/bin/aux/procsmoke exportfs-mount", b"exportfs-mount-ok")
        expect(b"/bin/aux/procsmoke mount-parallel", b"mount-parallel-ok")
        expect(b"mkdir /tmp/local9p; touch /tmp/local9p/local; bind -b /tmp/local9p /tmp/mnt9p && "
               b"/bin/aux/procsmoke mount-union", b"mount-union-ok")
        expect(b"unmount /tmp/local9p /tmp/mnt9p && echo union-unmounted", b"union-unmounted")
        expect(b"echo from-client > /tmp/mnt9p/new; cat /tmp/mnt9p/new", b"from-client")
        expect(b"echo shorter > /tmp/mnt9p/new; cat /tmp/mnt9p/new", b"shorter")
        expect(b"chmod 600 /tmp/mnt9p/new && chown glenda:users /tmp/mnt9p/new && rm /tmp/mnt9p/new && echo remote-wstat-remove", b"remote-wstat-remove")
        expect(b"{ unmount /srv/smoke9p /tmp/mnt9p; cat } < /tmp/mnt9p/remote", b"hello-9p")
        expect(b"rm /srv/smoke9p && echo service-removed", b"service-removed")
        check_9p_eof(shell, peer, "smoke9p")
        expect(b"unmount /mnt/factotum && rm /srv/smokefactotum && echo factotum-removed", b"factotum-removed")
        check_9p_eof(shell, factotum, "smokefactotum")
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
        port = listen_local(listener)
        peer = workers.submit(serve_9p, listener, disconnect=True)
        publish_tcp(shell, port, b"drop9p")
        expect(b"mkdir /tmp/drop9p; mount -n drop9p /tmp/drop9p && /bin/aux/procsmoke mount-disconnect",
               b"mount-disconnect-ok")
        expect(b"unmount /tmp/drop9p && rm /srv/drop9p && echo drop-cleanup", b"drop-cleanup")
        check_9p_eof(shell, peer, "drop9p")
    expect(b"/bin/aux/procsmoke pipe-mux-budget", b"pipe-mux-budget-ok")


def check_9p_eof(shell, peer, service):
    try:
        peer.result(timeout=12)
    except TimeoutError as error:
        connections = shell.command(b"for (c in /net/tcp/[0-9]*) { echo $c; cat $c/remote $c/status }", 5)
        raise RuntimeError(f"{service}: 9P transport did not close after detach: {connections!r}") from error


def relay_factotum(listener, endpoint, log, service=b"factotum"):
    with listener.accept()[0] as guest, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as host, \
            selectors.DefaultSelector() as selector:
        host.connect(str(endpoint))
        pending = {guest: bytearray(), host: bytearray()}
        for source, target in ((guest, host), (host, guest)):
            source.settimeout(5)
            selector.register(source, selectors.EVENT_READ, target)
        while selector.get_map():
            events = selector.select(90)
            if not events:
                    raise RuntimeError(f"{service.decode()} relay timed out")
            for key, _ in events:
                data = key.fileobj.recv(8192)
                if data:
                    key.data.sendall(data)
                    frames = pending[key.fileobj]
                    frames.extend(data)
                    while len(frames) >= 7:
                        size, kind, tag = struct.unpack_from("<IBH", frames)
                        if not 7 <= size <= 1024 * 1024:
                            raise RuntimeError(f"invalid frame on {service.decode()} relay")
                        if size > len(frames):
                            break
                        log.write(service + f" 9P type={kind} tag={tag} size={size}\n".encode())
                        if kind == 107:
                            log.write(service + b" 9P error: " + frames[9:size] + b"\n")
                        elif service == b"factotum" and kind == 117 and frames[11:size].startswith(b"error "):
                            log.write(b"factotum RPC error: " + frames[17:size] + b"\n")
                        del frames[:size]
                else:
                    selector.unregister(key.fileobj)
                    key.data.shutdown(socket.SHUT_WR)


def format_venti(binaries, environment, directory, log, arena_v4=False):
    arena = directory / "venti.arena"
    index = directory / "venti.index"
    config = directory / "venti.conf"
    for path, size in ((arena, 64), (index, 16)):
        with path.open("wb") as image:
            image.truncate(size * 1024 * 1024)
    config.write_text(f"index smoke\narenas {arena}\nisect {index}\n")
    for command in (("fmtarenas", *(["-4"] if arena_v4 else []), "-a", "16m", "smoke", arena),
                    ("fmtisect", *(["-1"] if arena_v4 else []), "smoke", index), ("fmtindex", config)):
        subprocess.run([binaries / "venti" / command[0], *command[1:]], env=environment,
                       stdout=log, stderr=log, timeout=20, check=True)
    return config


@contextmanager
def rust_venti_server(binary, arena, log, readonly=False, indexes=()):
    argv = [binary, *(["-r"] if readonly else []), "127.0.0.1:0", arena, *indexes]
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=log) as server:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(server.stdout, selectors.EVENT_READ)
                if not selector.select(15):
                    raise RuntimeError("Rust Venti did not announce its address")
            address = server.stdout.readline().strip()
            match = re.fullmatch(rb"127\.0\.0\.1:([0-9]+)", address)
            if match is None:
                raise RuntimeError(f"Rust Venti returned an invalid address: {address!r}")
            yield f"tcp!127.0.0.1!{match[1].decode()}", None
        finally:
            server.kill()
            server.wait(timeout=5)


@contextmanager
def venti_server(binaries, environment, config, log, readonly=False):
    with socket.socket() as reserve, socket.socket() as http_reserve:
        reserve.bind(("127.0.0.1", 0))
        http_reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
        http_port = http_reserve.getsockname()[1]
    address = f"tcp!127.0.0.1!{port}"
    argv = [binaries / "venti/venti", "-s", "-a", address, "-c", config]
    if readonly:
        argv.append("-r")
    else:
        argv.extend(("-h", f"tcp!127.0.0.1!{http_port}"))
    with subprocess.Popen(argv,
                          env=dict(environment, NOLIBTHREADDAEMONIZE="1"),
                          stdout=log, stderr=log, start_new_session=True) as server:
        try:
            deadline = time.monotonic() + 15
            while True:
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Venti did not start listening")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.05)
            yield address, http_port
        finally:
            try:
                os.killpg(server.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            server.wait(timeout=5)


def sync_venti(binaries, environment, address, http_port, log):
    subprocess.run([binaries / "venti/sync", "-h", address], env=environment,
                   stdout=log, stderr=log, timeout=20, check=True)
    if http_port is None:
        return
    requests = (("/set?name=l0quantum&value=0", b"l0quantum = 0"),
                ("/flushicache", b"flushed icache"), ("/flushdcache", b"flushed dcache"))
    for endpoint, expected in requests:
        http = HTTPConnection("127.0.0.1", http_port, timeout=20)
        try:
            http.request("GET", endpoint, headers={"Connection": "close"})
            response = http.getresponse()
            result = response.read()
            if response.status != 200 or expected not in result:
                raise RuntimeError(f"Venti {endpoint} failed: {response.status} {result!r}")
        finally:
            http.close()


def check_venti_arena_migration(binaries, environment, directory, rust_venti, log):
    blocks = ((b"Plan 9 Venti arena migration\n" * 320)[:8192],
              b"".join(sha256(index.to_bytes(2, "big")).digest() for index in range(256)))
    scores = [sha1(block).hexdigest() for block in blocks]

    def read_block(address, block, score):
        result = subprocess.run([binaries / "venti/read", "-h", address, "-t", "0", score],
                                stdout=subprocess.PIPE, stderr=log, env=environment, timeout=20, check=True)
        if result.stdout != block:
            raise RuntimeError(f"Venti returned different data for {score}")

    def write_block(address, block, score):
        result = subprocess.run([binaries / "venti/write", "-h", address], input=block,
                                stdout=subprocess.PIPE, stderr=log, env=environment, timeout=20, check=True)
        if result.stdout.strip() != score.encode():
            raise RuntimeError(f"Venti returned the wrong score: {result.stdout!r}")

    def check_arena(arena):
        with rust_venti_server(rust_venti, arena, log, readonly=True) as (address, _):
            for block, score in zip(blocks, scores):
                read_block(address, block, score)

    def clear_index_bucket(path, score, total_buckets=None):
        with path.open("r+b") as image:
            image.seek(256 * 1024 + 136)
            block_bytes, block_base, _, start, stop = struct.unpack(">5I", image.read(20))
            buckets = total_buckets or stop
            divisor = ((1 << 32) + buckets - 1) // buckets
            bucket = int(score[:8], 16) // divisor
            if not start <= bucket < stop:
                raise RuntimeError("test score is outside the chosen Venti index section")
            image.seek(block_base + (bucket - start) * block_bytes)
            image.write(b"\0\0")

    appended = b"Rust Venti native arena append\n" * 113
    appended_score = sha1(appended).hexdigest()

    for version in (4, 5):
        legacy = directory / f"legacy-venti-v{version}"
        legacy.mkdir()
        config = format_venti(binaries, environment, legacy, log, arena_v4=(version == 4))
        with venti_server(binaries, environment, config, log) as (address, http_port):
            for block, score in zip(blocks, scores):
                write_block(address, block, score)
            sync_venti(binaries, environment, address, http_port, log)
        partition = legacy / "venti.arena"
        check_arena(partition)
        subprocess.run([rust_venti, "index-check", partition, legacy / "venti.index"],
                       stdout=log, stderr=log, timeout=20, check=True)

        standalone = legacy / "standalone.arena"
        with partition.open("rb") as source, standalone.open("wb") as target:
            source.seek(256 * 1024)
            _, _, block_size, _ = struct.unpack(">4I", source.read(16))
            source.seek(((256 * 1024 + 512 + block_size - 1) // block_size) * block_size)
            source.readline()
            _, first, end = source.readline().split()
            start = int(first)
            source.seek(start)
            target.write(source.read(int(end) - start))
        check_arena(standalone)
        trailer = int(end) - start - block_size
        with standalone.open("rb") as image:
            image.seek(trailer)
            previous = image.read(block_size)
        with rust_venti_server(rust_venti, standalone, log) as (address, _):
            write_block(address, appended, appended_score)
            write_block(address, appended, appended_score)
        used_offset = 88 if version == 4 else 92
        old_used = struct.unpack_from(">Q", previous, used_offset + (26 if previous[used_offset + 17] else 0))[0]
        with standalone.open("rb") as image:
            image.seek(block_size + old_used)
            header = image.read(38)
        stored, original = struct.unpack_from(">HH", header, 5)
        if header[29] != 2 or not 0 < stored < original == len(appended):
            raise RuntimeError("Rust Venti did not write a Whack-compressed native clump")
        with standalone.open("r+b") as image:
            image.seek(trailer)
            image.write(previous)
            image.flush()
            os.fsync(image.fileno())
        with rust_venti_server(rust_venti, standalone, log) as (address, _):
            read_block(address, appended, appended_score)
        with rust_venti_server(rust_venti, standalone, log, readonly=True) as (address, _):
            read_block(address, appended, appended_score)

        with rust_venti_server(rust_venti, partition, log) as (address, _):
            write_block(address, appended, appended_score)
        with venti_server(binaries, environment, config, log) as (address, http_port):
            read_block(address, appended, appended_score)
            sync_venti(binaries, environment, address, http_port, log)
        with venti_server(binaries, environment, config, log, readonly=True) as (address, _):
            read_block(address, appended, appended_score)
            for block, score in zip(blocks, scores):
                read_block(address, block, score)
        log.write(f"Rust Venti v{version} Whack append, interrupted publication recovery, and plan9port index replay passed\n".encode())

        formatted = directory / f"rust-venti-v{version}"
        formatted.mkdir()
        new_arena = formatted / "venti.arena"
        new_index = formatted / "venti.index"
        new_config = formatted / "venti.conf"
        command = [rust_venti, "format", *(["-4"] if version == 4 else []),
                   new_arena, "rust", "8192", str(1024 * 1024), "2"]
        subprocess.run(command, stdout=log, stderr=log, timeout=20, check=True)
        with rust_venti_server(rust_venti, new_arena, log) as (address, _):
            write_block(address, blocks[0], scores[0])
        if subprocess.run(command, stdout=log, stderr=log, timeout=20).returncode == 0:
            raise RuntimeError("Rust arena formatter replaced an existing partition")
        build_index = [rust_venti, "index-build", new_arena, new_index, "rust", str(16 * 1024 * 1024)]
        check_index = [rust_venti, "index-check", new_arena, new_index]
        subprocess.run(build_index, stdout=log, stderr=log, timeout=20, check=True)
        subprocess.run(check_index, stdout=log, stderr=log, timeout=20, check=True)
        if subprocess.run(build_index, stdout=log, stderr=log, timeout=20).returncode == 0:
            raise RuntimeError("Rust index builder replaced an existing partition")
        new_config.write_text(f"index rust\narenas {new_arena}\nisect {new_index}\n")
        with venti_server(binaries, environment, new_config, log) as (address, http_port):
            read_block(address, blocks[0], scores[0])
            write_block(address, blocks[1], scores[1])
            sync_venti(binaries, environment, address, http_port, log)
        check_arena(new_arena)
        subprocess.run(check_index, stdout=log, stderr=log, timeout=20, check=True)
        clear_index_bucket(new_index, scores[0])
        if subprocess.run(check_index, stdout=log, stderr=log, timeout=20).returncode == 0:
            raise RuntimeError("Rust index checker accepted an index with a missing entry")
        with rust_venti_server(rust_venti, new_arena, log, indexes=(new_index,)) as (address, _):
            read_block(address, blocks[0], scores[0])
            read_block(address, blocks[1], scores[1])
            write_block(address, appended, appended_score)
        subprocess.run(check_index, stdout=log, stderr=log, timeout=20, check=True)
        with rust_venti_server(rust_venti, new_arena, log, readonly=True, indexes=(new_index,)) as (address, _):
            read_block(address, appended, appended_score)
        with venti_server(binaries, environment, new_config, log, readonly=True) as (address, _):
            read_block(address, appended, appended_score)
        log.write(f"Rust Venti v{version} online index append, replay and plan9port read passed\n".encode())

    multi = directory / "rust-venti-index-sections"
    multi.mkdir()
    arena = multi / "venti.arena"
    config = multi / "venti.conf"
    indexes = [multi / f"venti.index-{section}" for section in range(2)]
    subprocess.run([rust_venti, "format", arena, "sectest", "8192", str(1024 * 1024), "2"],
                   stdout=log, stderr=log, timeout=20, check=True)
    config.write_text(f"index sectest\narenas {arena}\n" + "".join(f"isect {path}\n" for path in indexes))
    for section, path in enumerate(indexes):
        with path.open("wb") as image:
            image.truncate(4 * 1024 * 1024)
        options = ["-1"] if section == 0 else []
        subprocess.run([binaries / "venti/fmtisect", *options, f"sect{section}", path],
                       stdout=log, stderr=log, env=environment, timeout=20, check=True)
    subprocess.run([binaries / "venti/fmtindex", config],
                   stdout=log, stderr=log, env=environment, timeout=20, check=True)
    fixtures = {}
    for index in range(32):
        block = f"native Venti index sections {index}".encode()
        score = sha1(block).hexdigest()
        fixtures.setdefault(int(score[0], 16) // 8, (block, score))
    if len(fixtures) != 2:
        raise RuntimeError("failed to generate scores for both Venti index sections")
    with rust_venti_server(rust_venti, arena, log, indexes=indexes[::-1]) as (address, _):
        for block, score in fixtures.values():
            write_block(address, block, score)
            write_block(address, block, score)
    subprocess.run([rust_venti, "index-check", arena, *indexes], stdout=log, stderr=log, timeout=20, check=True)
    with rust_venti_server(rust_venti, arena, log, readonly=True, indexes=indexes) as (address, _):
        for block, score in fixtures.values():
            read_block(address, block, score)
    with venti_server(binaries, environment, config, log, readonly=True) as (address, _):
        for block, score in fixtures.values():
            read_block(address, block, score)
    log.write(b"Rust Venti online write and reopen passed with plan9port version 1 and 2 index sections\n")

    destination = directory / "migrated.arena"
    with rust_venti_server(rust_venti, destination, log) as (address, _):
        subprocess.run([binaries / "venti/wrarena", "-h", address, partition],
                       stdout=log, stderr=log, env=environment, timeout=30, check=True)
    check_arena(destination)
    log.write(b"native Venti arena migration preserved the blocks and scores after a read-only restart\n")


@contextmanager
def fossil_console(binaries, environment, disk, venti_address, log, *, open_flags="-P"):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    master, slave = pty.openpty()
    tty.setraw(slave)
    commands = [f"fsys main config {disk}"]
    if venti_address:
        commands.append(f"fsys main venti {venti_address}")
    # Give the recovery fixture an explicit retention period. The pinned
    # Fossil's default lifetime can expire a fresh snapshot at its first sweep.
    commands.extend((f"fsys main open {open_flags} -c 1000", "fsys main snaptime -t 1440",
                     "uname root :root", f"listen tcp!127.0.0.1!{port}"))
    argv = ["setsid", "--ctty", binaries / "fossil/fossil", "-t"]
    for command in commands:
        argv.extend(("-c", command))
    try:
        with subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                              env=dict(environment, NOLIBTHREADDAEMONIZE="1")) as server, \
                selectors.DefaultSelector() as selector:
            try:
                selector.register(master, selectors.EVENT_READ)
                pending = b""

                def wait_output(pattern, timeout=20):
                    nonlocal pending
                    deadline = time.monotonic() + timeout
                    while not (match := re.search(pattern, pending)):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise RuntimeError(f"Fossil console timed out: {pending!r}")
                        chunk = os.read(master, 8192)
                        if not chunk:
                            raise RuntimeError("Fossil console closed unexpectedly")
                        log.write(chunk)
                        pending += chunk
                    output, pending = pending[:match.start()], pending[match.end():]
                    return output, match

                def console(command=None, expected=rb""):
                    if command is not None:
                        os.write(master, command + b"\n")
                    output, _ = wait_output(rb"prompt: ")
                    if command is not None:
                        _, echoed, result = output.replace(b"\r", b"").partition(command + b"\n")
                        match = re.fullmatch(expected, result.strip())
                        if not echoed or match is None:
                            raise RuntimeError(f"Fossil console rejected {command!r}: {output!r}")
                        return match

                console()
                yield port, console, wait_output
            finally:
                server.kill()
                server.wait(timeout=5)
                while selector.select(0):
                    chunk = os.read(master, 8192)
                    if not chunk:
                        break
                    log.write(chunk)
    finally:
        os.close(master)
        os.close(slave)


def fossil_read(program, image, path, log, address=None, command="cat"):
    venti = ["--venti", address] if address else []
    return subprocess.check_output([program, image, *venti, command, path], stderr=log, timeout=30)


def gate_fossil_reads(listener, port, log):
    # Hold the first pair of read replies to make overlap and cancellation
    # observable on the wire. All requests, including Tflush, reach Fossil.
    with listener.accept()[0] as guest, socket.create_connection(("127.0.0.1", port), timeout=10) as fossil, \
            selectors.DefaultSelector() as selector:
        guest.settimeout(10)
        selector.register(guest, selectors.EVENT_READ, (fossil, bytearray()))
        selector.register(fossil, selectors.EVENT_READ, (guest, bytearray()))
        reads = {}
        replies = {}
        attached = False
        flush = None
        flushed = False
        retried = False
        while events := selector.select(30):
            for key, _ in events:
                outgoing, buffered = key.data
                data = key.fileobj.recv(65536)
                if not data:
                    if not (flushed and retried):
                        raise RuntimeError("Fossil relay closed before the flush and retry completed")
                    return
                buffered.extend(data)
                while len(buffered) >= 7:
                    size, kind, tag = struct.unpack_from("<IBH", buffered)
                    if not 7 <= size <= 1 << 20:
                        raise RuntimeError(f"invalid Fossil relay frame size {size}")
                    if len(buffered) < size:
                        break
                    frame = bytes(buffered[:size])
                    del buffered[:size]
                    if not attached:
                        attached = key.fileobj is fossil and kind == 105
                        outgoing.sendall(frame)
                        continue
                    if key.fileobj is guest:
                        if kind == 116:
                            fid, offset, count = struct.unpack_from("<IQI", frame, 7)
                            if not flushed:
                                if offset not in (0, 1) or count != 1 or offset in reads:
                                    raise RuntimeError("unexpected concurrent Fossil read")
                                reads[offset] = (tag, fid)
                            elif (offset, count, fid) == (0, 1, reads[0][1]):
                                retried = True
                        elif kind == 108:
                            old_tag, = struct.unpack_from("<H", frame, 7)
                            if old_tag != reads[0][0] or reads[0][1] == reads[1][1] or len(replies) != 2:
                                raise RuntimeError("Fossil flush did not target the withheld read on its own fid")
                            flush = tag
                    elif kind == 117 and not flushed:
                        replies[tag] = frame
                        if len(replies) == 2:
                            outgoing.sendall(replies[reads[1][0]])
                            log.write(b"Fossil relay observed two concurrent reads on distinct fids\n")
                        continue
                    elif kind == 109 and tag == flush:
                        flushed = True
                        log.write(b"Fossil acknowledged Tflush for the withheld read\n")
                    outgoing.sendall(frame)
        raise RuntimeError("timed out relaying concurrent Fossil reads")


def check_fossil_concurrent_reads(shell, port, log):
    service = b"fossil-io"
    expect_line(shell, b"printf AB > /tmp/fossil/concurrent && mkdir /tmp/fossil-io && echo fossil-io-ready",
                b"fossil-io-ready")
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
        publish_tcp(shell, listen_local(listener), service)
        relay = workers.submit(gate_fossil_reads, listener, port, log)
        try:
            expect_line(shell, b"mount -k 'user=root' fossil-io /tmp/fossil-io && "
                        b"/bin/aux/procsmoke external-mount-reads", b"external-9p-flush-ok", timeout=40)
        finally:
            shell.command(b"unmount /tmp/fossil-io; rm /srv/fossil-io; rmdir /tmp/fossil-io")
        relay.result(timeout=35)


def check_fossil_recovery(shell, binaries, environment, disk, venti_address, log, rust_fossil):
    with fossil_console(binaries, environment, disk, venti_address, log) as (port, console, _):
        publish_tcp(shell, port, b"fossil")
        expect_line(shell, b"mount -n fossil /tmp/fossil || echo auth-required", b"auth-required")
        namespace_command = (b"printf '%s\\n' 'mount -c /srv/fossil /tmp/fossil' > /tmp/fossil.ns; "
                             b"auth/newns -d -n /tmp/fossil.ns rc -c "
                             b"'echo namespaced > /tmp/fossil/ns && cat /tmp/fossil/ns'")
        output = shell.command(namespace_command).partition(b"\n")[2]
        if b"namespaced" not in output.splitlines() or re.search(rb"^newns: .*failed", output, re.M):
            raise RuntimeError(f"authenticated namespace mount failed: {output!r}")
        expect_line(shell, b"test -e /tmp/fossil/ns || echo mount-isolated", b"mount-isolated")
        expect_line(shell, b"mount -ck 'user=root' fossil /tmp/fossil && "
                    b"echo before > /tmp/fossil/version && cat /tmp/fossil/version", b"before")
        expect_line(shell, b"cat /tmp/fossil/ns", b"namespaced")
        expect_line(shell, b"/bin/aux/procsmoke crash-snapshot && cp /tmp/procsmoke.snap /tmp/fossil/crash.snap && "
                    b"chmod 600 /tmp/fossil/crash.snap && "
                    b"cmp /tmp/procsmoke.snap /tmp/fossil/crash.snap && echo crash-snapshot-copied",
                    b"crash-snapshot-copied", timeout=90)
        expect_line(shell, b"ls /tmp/fossil", b"/tmp/fossil/crash.snap")
        expect_line(shell, b"cmp /tmp/fossil/crash.snap /tmp/fossil/crash.snap && echo independent-fids",
                    b"independent-fids", timeout=90)
        check_fossil_concurrent_reads(shell, port, log)
        if rust_fossil:
            expect_line(shell, b"cp /tmp/procsmoke.snap /tmp/fossil/public.snap && "
                        b"chmod 644 /tmp/fossil/public.snap && echo fossil-public-copy", b"fossil-public-copy")
        console(b"fsys main sync", rb"main sync: wrote [0-9]+ blocks")
        console(b"fsys main snap -s /active -d /snapshot/smoke")
        expect_line(shell, b"mount -k 'user=root' fossil /tmp/snapshot main/snapshot && "
                    b"~ `{cat /tmp/snapshot/smoke/version} before && "
                    b"cmp /tmp/procsmoke.snap /tmp/snapshot/smoke/crash.snap && "
                    b"unmount /tmp/snapshot && echo crash-snapshot-created", b"crash-snapshot-created", timeout=90)
        expect_line(shell, b"echo after > /tmp/fossil/version && cat /tmp/fossil/version", b"after")
        console(b"fsys main sync", rb"main sync: wrote [0-9]+ blocks")
        expect_line(shell, b"mkdir /tmp/fossil/in-flight && echo pending > /tmp/fossil/in-flight/draft && "
                    b"mv /tmp/fossil/in-flight/draft /tmp/fossil/in-flight/renamed && "
                    b"cat /tmp/fossil/in-flight/renamed", b"pending")
    expect_line(shell, b"cat /tmp/fossil/version || echo server-lost", b"server-lost")
    expect_line(shell, b"unmount /tmp/fossil && rm /srv/fossil && echo disconnected", b"disconnected")
    with fossil_console(binaries, environment, disk, venti_address, log) as (port, console, wait_output):
        publish_tcp(shell, port, b"fossil")
        expect_line(shell, b"mount -ck 'user=root' fossil /tmp/fossil && cat /tmp/fossil/version", b"after")
        expect_line(shell, b"mount -k 'user=root' fossil /tmp/snapshot main/snapshot && "
                    b"cat /tmp/snapshot/smoke/version", b"before")
        expect_line(shell, b"cmp /tmp/procsmoke.snap /tmp/fossil/crash.snap && "
                    b"cmp /tmp/procsmoke.snap /tmp/snapshot/smoke/crash.snap && echo crash-snapshot-reopened",
                    b"crash-snapshot-reopened", timeout=90)
        expect_line(shell, b"echo forbidden > /tmp/snapshot/smoke/version || echo snapshot-read-only",
                    b"snapshot-read-only")
        expect_line(shell, b"echo writable > /tmp/fossil/recovered && cat /tmp/fossil/recovered", b"writable")
        expect_line(shell, b"unmount /tmp/snapshot && unmount /tmp/fossil && rm /srv/fossil && "
                    b"echo filesystem-cleanup", b"filesystem-cleanup")
        snapshot = rust_score = None
        if rust_fossil:
            console(b"fsys main sync", rb"main sync: wrote [0-9]+ blocks")
            copy = disk.with_suffix(".synced")
            console(b"fsys main halt")
            try:
                shutil.copyfile(disk, copy)
            finally:
                console(b"fsys main unhalt")
            try:
                if b"active/" not in fossil_read(rust_fossil, copy, "/", log, command="ls").splitlines():
                    raise RuntimeError("Rust Fossil could not list the native image root")
                if (fossil_read(rust_fossil, copy, "/active/version", log) != b"after\n" or
                        fossil_read(rust_fossil, copy, "/snapshot/smoke/version", log) != b"before\n"):
                    raise RuntimeError("Rust Fossil could not distinguish the active tree from its snapshot")
                snapshot = fossil_read(rust_fossil, copy, "/active/crash.snap", log)
                if len(snapshot) <= 8192 or snapshot != fossil_read(rust_fossil, copy, "/snapshot/smoke/crash.snap", log):
                    raise RuntimeError("Rust Fossil did not recover the native multi-block snapshot")
                log.write(b"Rust Fossil read native active and snapshot trees from disk\n")
                check_rust_fossil_9p(shell, binaries, environment, rust_fossil, copy, venti_address, snapshot, log)
                output = subprocess.check_output(
                    [rust_fossil, copy, "--venti", venti_address, "archive"], stderr=log, timeout=60)
            finally:
                copy.unlink()
            match = re.fullmatch(rb"vac:([0-9a-f]{40})\n", output)
            if not match:
                raise RuntimeError(f"Rust Fossil did not publish a valid VAC score: {output!r}")
            rust_score = match[1].decode()
            log.write(b"Rust Fossil published " + output)
        score_pattern = rb"archive vac:([0-9a-f]{40})"
        archive = console(b"fsys main snap -a", rb"(?:" + score_pattern + rb")?")
        if archive[1] is None:
            _, archive = wait_output(score_pattern + rb"\r?\n", timeout=60)
        return archive[1].decode(), snapshot, rust_score


def check_venti_restore(shell, binaries, environment, restored, venti_address, score, log, rust_fossil):
    if rust_fossil:
        subprocess.run([rust_fossil, restored, "--venti", venti_address, "restore", str(64 * 1024 * 1024), score],
                       stdout=log, stderr=log, timeout=25, check=True)
    else:
        with restored.open("xb") as image:
            image.truncate(64 * 1024 * 1024)
        subprocess.run([binaries / "fossil/flfmt", "-y", "-h", venti_address, "-v", score, restored],
                       env=environment, stdout=log, stderr=log, timeout=25, check=True)
    with fossil_console(binaries, environment, restored, venti_address, log) as (port, _, _):
        publish_tcp(shell, port, b"fossil")
        expect_line(shell, b"mount -k 'user=root' fossil /tmp/fossil && echo venti-restored", b"venti-restored")
        expect_line(shell, b"cat /tmp/fossil/version", b"after")
        expect_line(shell, b"cat /tmp/fossil/recovered", b"writable")
        expect_line(shell, b"cmp /tmp/procsmoke.snap /tmp/fossil/crash.snap && echo crash-snapshot-restored",
                    b"crash-snapshot-restored", timeout=90)
        expect_line(shell, b"unmount /tmp/fossil && rm /srv/fossil /tmp/procsmoke.snap && echo archive-cleanup",
                    b"archive-cleanup")


def check_rust_fossil_9p(shell, binaries, environment, program, image, address, snapshot, log, cold=False):
    with subprocess.Popen([program, image, "--venti", address, "serve", "127.0.0.1:0"],
                          stdout=subprocess.PIPE, stderr=log) as server:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(server.stdout, selectors.EVENT_READ)
                if not ready.select(10):
                    raise RuntimeError("Rust Fossil did not publish its 9P address")
            endpoint = re.fullmatch(rb"127\.0\.0\.1:([0-9]+)\n", server.stdout.readline())
            if not endpoint:
                raise RuntimeError("invalid Rust Fossil 9P address")
            port = int(endpoint[1])
            log.write(f"Rust Fossil serving {image.name} on TCP port {port}\n".encode())
            command = [binaries / "9p", "-n", "-a", f"tcp!127.0.0.1!{port}"]
            if not cold:
                command.extend(["-A", "main/snapshot/smoke"])
            if subprocess.check_output([*command, "read", "public.snap"], env=environment,
                                       stderr=log, timeout=25) != snapshot:
                raise RuntimeError("plan9port received incorrect multi-block data from Rust Fossil")
            private = subprocess.run([*command, "read", "crash.snap"], env=environment,
                                     stdout=subprocess.PIPE, stderr=log, timeout=10, check=False)
            if private.returncode == 0 or private.stdout:
                raise RuntimeError("Rust Fossil exposed a private file to an anonymous client")

            publish_tcp(shell, port, b"rustfossil")
            try:
                if cold:
                    mount = b"mount -n rustfossil /tmp/fossil"
                    expect_line(shell, mount + b" && cat /tmp/fossil/version", b"after")
                    expect_line(shell, b"cmp /tmp/procsmoke.snap /tmp/fossil/public.snap && echo rust-fossil-venti",
                                b"rust-fossil-venti")
                else:
                    mount = b"mount -n rustfossil /tmp/fossil main/snapshot/smoke"
                    expect_line(shell, mount + b" && cat /tmp/fossil/version", b"before")
                    expect_line(shell, b"ls /tmp/fossil && cmp /tmp/procsmoke.snap /tmp/fossil/public.snap && "
                                b"echo rust-fossil-snapshot", b"rust-fossil-snapshot")
                expect_line(shell, b"echo forbidden >/tmp/fossil/version || echo rust-fossil-read-only",
                            b"rust-fossil-read-only")
                expect_line(shell, b"test -e /tmp/fossil/crash.snap && cat /tmp/fossil/crash.snap >/dev/null || "
                            b"echo rust-fossil-private", b"rust-fossil-private")
            finally:
                shell.command(b"unmount /tmp/fossil; rm /srv/rustfossil")
        finally:
            server.terminate()
            server.wait(timeout=5)


@contextmanager
def native_factotum(binaries, environment, address, key, log):
    endpoint = Path(environment["NAMESPACE"]) / "factotum"
    with subprocess.Popen([binaries / "factotum", "-n", "-s", "factotum", "-a", address],
                          env=environment, stdout=log, stderr=log, start_new_session=True) as agent:
        try:
            deadline = time.monotonic() + 10
            while not endpoint.is_socket():
                if agent.poll() not in (None, 0) or time.monotonic() >= deadline:
                    raise RuntimeError("plan9port factotum did not publish its socket")
                time.sleep(0.05)
            subprocess.run([binaries / "9p", "write", "factotum/ctl"], env=environment,
                           input=(key + "\n").encode(), stdout=log, stderr=log, timeout=10, check=True)
            yield endpoint
        finally:
            children = subprocess.run(["ps", "-s", str(agent.pid), "-o", "pid="],
                                      capture_output=True, timeout=5, check=False)
            for pid in map(int, children.stdout.split()):
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            agent.wait(timeout=5)


@contextmanager
def mount_factotum(shell, endpoint, log, service=b"nativefactotum", mountpoint=b"/mnt/factotum"):
    with socket.socket() as relay, ThreadPoolExecutor(max_workers=1) as worker:
        port = listen_local(relay)
        future = worker.submit(relay_factotum, relay, endpoint, log)
        try:
            publish_tcp(shell, port, service)
            expect_line(shell, b"mkdir " + mountpoint + b"; mount -n " + service + b" " + mountpoint
                        + b" && echo agent-ready", b"agent-ready")
            yield
        finally:
            shell.command(b"unmount " + mountpoint + b"; rm /srv/" + service)
        future.result(timeout=10)


@contextmanager
def rust_factotum(binary, directory, domain, password, log, *, user="root", server=False,
                  ticket_server=None, protocol="p9sk1"):
    endpoint = directory / ("factotum" if server else "rust-factotum")
    keys = directory / "rust-factotum.keys"
    derive = [binary.with_name("authsrv"), "key"]
    if protocol == "dp9ik":
        derive.append(protocol)
    encoded = subprocess.run(derive, input=(password + "\n").encode(),
                             capture_output=True, check=True, timeout=5).stdout
    with os.fdopen(os.open(keys, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        output.write(user.encode() + b" " + encoded)
    command = [binary]
    if server:
        command.append("--server")
    command.extend((endpoint, domain, user, keys))
    if ticket_server is not None:
        command.append(f"127.0.0.1:{ticket_server}")
    with subprocess.Popen(command, stdout=log, stderr=log) as agent:
        try:
            deadline = time.monotonic() + 5
            while not endpoint.is_socket():
                if agent.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Rust factotum did not publish its socket")
                time.sleep(0.05)
            yield endpoint
        finally:
            agent.kill()
            agent.wait(timeout=5)


def receive_aan_frame(connection):
    def exact(length):
        output = bytearray()
        while len(output) < length:
            chunk = connection.recv(length - len(output))
            if not chunk:
                raise RuntimeError("AAN closed in the middle of a frame")
            output.extend(chunk)
        return output

    length, sequence, ack = struct.unpack("<III", exact(12))
    if length > 8192:
        raise RuntimeError(f"invalid AAN payload length {length}")
    return sequence, ack, exact(length)


def send_aan_frame(connection, sequence, ack, data):
    connection.sendall(struct.pack("<III", len(data), sequence, ack) + data)


def check_aan_reconnect(shell):
    def expect_frame(connection, expected):
        while True:
            frame = receive_aan_frame(connection)
            if frame == expected:
                return
            if frame[0] != 0xFFFFFFFF or frame[2] or frame[1] > expected[1]:
                raise RuntimeError(f"AAN: expected {expected!r}, got {frame!r}")

    def peer(listener):
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(15)
            expect_frame(connection, (0, 0, b"R"))
            send_aan_frame(connection, 0, 0, b"aan-initial\n")
            expect_frame(connection, (0xFFFFFFFF, 1, b""))
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(15)
            expect_frame(connection, (0, 1, b"R"))
            send_aan_frame(connection, 0, 1, b"aan-initial\n")
            send_aan_frame(connection, 1, 1, b"aan-after-reconnect\n")
            expect_frame(connection, (0xFFFFFFFF, 2, b""))
            send_aan_frame(connection, 2, 1, b"")

    def one_way_peer(listener):
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(5)
            for start in range(0, 24, 10):
                sequences = range(start, min(start + 10, 24))
                for sequence in sequences:
                    send_aan_frame(connection, sequence, 0, f"aan-window-{sequence}\n".encode())
                for sequence in sequences:
                    expect_frame(connection, (0xFFFFFFFF, sequence + 1, b""))
            send_aan_frame(connection, 24, 0, b"")

    def closing_peer(listener):
        with listener.accept()[0] as connection:
            connection.settimeout(8)
            expect_frame(connection, (0, 0, b"C"))
            expect_frame(connection, (1, 0, b""))
            send_aan_frame(connection, 0, 1, b"aan-final-inbound\n")
            expect_frame(connection, (0xFFFFFFFF, 1, b""))
        with listener.accept()[0] as connection:
            connection.settimeout(8)
            expect_frame(connection, (1, 1, b""))
            send_aan_frame(connection, 1, 1, b"")
            expect_frame(connection, (0xFFFFFFFF, 2, b""))
        with listener.accept()[0] as connection:
            connection.settimeout(8)
            expect_frame(connection, (1, 2, b""))
            send_aan_frame(connection, 1, 2, b"")
            expect_frame(connection, (0xFFFFFFFF, 2, b""))

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as worker:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(20)
        future = worker.submit(peer, listener)
        command = (b"{ printf R; sleep 12 } | aan -c -m 10 tcp!10.0.2.2!"
                   + str(listener.getsockname()[1]).encode())
        output = shell.command(command, timeout=36)
        future.result(timeout=20)
        if output.partition(b"\n")[2].splitlines() != [b"aan-initial", b"aan-after-reconnect"]:
            raise RuntimeError(f"AAN lost or duplicated stream data after reconnect: {output!r}")

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as worker:
        port = listen_local(listener)
        future = worker.submit(one_way_peer, listener)
        command = (b"sleep 5 | aan -c -m 3 tcp!10.0.2.2!" + str(port).encode()
                   + b" >/tmp/aan-window.out; cat /tmp/aan-window.out")
        output = shell.command(command, timeout=25).partition(b"\n")[2]
        future.result(timeout=10)
        if output.splitlines() != [f"aan-window-{sequence}".encode() for sequence in range(24)]:
            raise RuntimeError(f"AAN lost one-way stream data: {output!r}")

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as worker:
        port = listen_local(listener)
        listener.settimeout(12)
        result = worker.submit(closing_peer, listener)
        command = (b"printf C | aan -c -r -m 8 tcp!10.0.2.2!"
                   + str(port).encode() + b" | cat; echo aan-close-pipeline-finished")
        output = shell.command(command, timeout=45).partition(b"\n")[2]
        result.result(timeout=12)
        if output.splitlines() != [b"aan-final-inbound", b"aan-close-pipeline-finished"]:
            raise RuntimeError(f"AAN lost or duplicated data during reliable close: {output!r}")


def check_native_aan(shell, source, log_path):
    def relay(rust_listener, native_listener):
        with rust_listener.accept()[0] as rust, native_listener.accept()[0] as native:
            for origin, target, expected in ((rust, native, b"rust-before\n"),
                                             (native, rust, b"native-before\n")):
                origin.settimeout(10)
                line = bytearray()
                next_sequence = 0
                while len(line) < len(expected):
                    sequence, ack, data = receive_aan_frame(origin)
                    if sequence == 0xFFFFFFFF:
                        continue
                    if sequence != next_sequence or not data:
                        raise RuntimeError(f"unexpected initial AAN frame: {sequence} {data!r}")
                    send_aan_frame(target, sequence, ack, data)
                    next_sequence += 1
                    line.extend(data)
                if line != expected:
                    raise RuntimeError(f"unexpected initial AAN data: {line!r}")

        with rust_listener.accept()[0] as rust, native_listener.accept()[0] as native, \
                selectors.DefaultSelector() as selector:
            for origin, target in ((rust, native), (native, rust)):
                origin.settimeout(15)
                selector.register(origin, selectors.EVENT_READ, target)
            deadline = time.monotonic() + 45
            while selector.get_map():
                ready = selector.select(max(0, deadline - time.monotonic()))
                if not ready:
                    raise TimeoutError("native AAN did not finish after reconnect")
                for key, _ in ready:
                    origin, target = key.fileobj, key.data
                    data = origin.recv(8192)
                    if data:
                        try:
                            target.sendall(data)
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                    else:
                        selector.unregister(origin)
                        try:
                            target.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

    def command(identity, port):
        return (b"{ echo " + identity + b"-before; sleep 12; echo " + identity
                + b"-after; sleep 8 } | aan -c -m 20 tcp!10.0.2.2!" + str(port).encode())

    with tempfile.TemporaryDirectory(prefix="native-aan-") as temp, ExitStack() as stack:
        iso = Path(temp) / "9front.iso"
        prepare_native_iso(source.resolve(strict=True), iso,
                           b"ip/ipconfig -g 10.0.2.2 ether /net/ether0 10.0.2.15 255.255.255.0\n"
                           b"echo AAN-NATIVE-READY\n")
        log = stack.enter_context(log_path.open("wb", buffering=0))
        selector = stack.enter_context(selectors.DefaultSelector())
        qemu = ["qemu-system-x86_64", "-cpu", "max", "-m", "512", "-boot", "d", "-cdrom", iso,
                "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "user,model=e1000"]
        process = stack.enter_context(subprocess.Popen(qemu, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                        stderr=subprocess.STDOUT))
        stack.callback(process.kill)
        native = SerialShell(process, selector, log)
        native.read_until(re.compile(rb"bootargs is [^\r\n]+\] "), 90, "9front boot prompt")
        native.send(b"")
        native.read_until(re.compile(rb"user\[glenda\]: "), 60, "9front login prompt")
        native.send(b"")
        native.read_until(re.compile(rb"(?m)^AAN-NATIVE-READY\r?\n"), 60, "9front network setup")
        rust_listener = stack.enter_context(socket.socket())
        native_listener = stack.enter_context(socket.socket())
        rust_port, native_port = listen_local(rust_listener), listen_local(native_listener)
        worker = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        result = worker.submit(relay, rust_listener, native_listener)
        check_exit = b" && echo AAN-EXIT-OK || echo AAN-EXIT-FAILED $status"
        native.send(command(b"native", native_port) + check_exit + b"; echo AAN-NATIVE-DONE")
        output = shell.command(command(b"rust", rust_port) + check_exit, timeout=60)
        native_output = native.read_until(re.compile(rb"(?m)^AAN-NATIVE-DONE\r?\n"),
                                          30, "native AAN completion")
        result.result(timeout=10)
        for received, peer in ((output, b"native"), (native_output, b"rust")):
            received_lines = received.splitlines()
            if b"AAN-EXIT-OK" not in received_lines:
                raise RuntimeError(f"AAN command receiving {peer!r} failed: {received!r}")
            lines = [line for line in received_lines if line.startswith(peer + b"-")]
            if lines != [peer + b"-before", peer + b"-after"]:
                raise RuntimeError(f"native AAN lost or duplicated {peer!r} stream data: {received!r}")


def usb_disk_seed(offset):
    return (offset * 13 + (offset >> 9) * 17) & 0xff


def prepare_xhci(directory, arch):
    writable = directory / "usb-rw.img"
    protected = directory / "usb-ro.img"
    initial = bytes(usb_disk_seed(index) for index in range(2 << 20))
    writable.write_bytes(initial)
    protected.write_bytes(bytes(byte ^ 0x69 for byte in initial))
    devices = ["-machine", "i8042=off"] if arch == "x86_64" else []
    pci_bus = ",bus=pciB,addr=2" if arch == "sparc64" else ""
    second_pci_bus = ",bus=pciB,addr=3" if arch == "sparc64" else ""
    devices += ["-device", "qemu-xhci,id=smokexhci" + pci_bus,
               "-device", "qemu-xhci,id=smokexhci2" + second_pci_bus,
               "-device", "usb-kbd,bus=smokexhci.0,port=1,id=smokekbd",
               "-device", "usb-mouse,bus=smokexhci2.0,port=1,id=smokemouse",
               "-blockdev", f"driver=raw,node-name=usbrw,file.driver=file,file.filename={writable}",
               "-blockdev", f"driver=raw,node-name=usbro,read-only=on,file.driver=file,file.filename={protected}"]
    return devices, writable, protected, initial


def check_usb_images(writable, protected, initial):
    expected = bytearray(initial)
    for sector in range(8, 144):
        expected[sector * 512:(sector + 1) * 512] = bytes([sector ^ 0xa5]) * 512
    expected[200 * 512:208 * 512] = bytes(usb_disk_seed(index) ^ 0x5a for index in range(4096))
    if writable.read_bytes() != expected or protected.read_bytes() != bytes(byte ^ 0x69 for byte in initial):
        raise RuntimeError("USB BOT writes did not persist exactly within the requested sectors")


def check_xhci(shell, qmp):
    boot = shell.read_prompt(90)
    if boot.count(b"[xhci] command ring online") != 2:
        raise RuntimeError("two xHCI controllers did not complete their first DMA commands")
    expect_line(shell, b"cat /dev/usb/ctl", b"xhci online devices 2")
    qmp.call("device_add", driver="usb-bot", bus="smokexhci.0", port="3", id="smokedisk")
    qmp.call("device_add", driver="scsi-hd", bus="smokedisk.0", lun=0, drive="usbrw")
    qmp.call("device_add", driver="scsi-hd", bus="smokedisk.0", lun=1, drive="usbro",
             logical_block_size=4096, physical_block_size=4096)
    qmp.call("qom-set", path="/machine/peripheral/smokedisk", property="attached", value=True)
    expect_line(shell, b"echo probe > /dev/usb/ctl && cat /dev/usb/ctl", b"xhci online devices 3")
    found = shell.command(b"for (p in /dev/usb/[0-9]*) cat $p/ctl")
    match = re.search(rb"(?m)^port (\d+) speed [1-3] [\da-f]{4}:[\da-f]{4} boot-keyboard$", found)
    if not match:
        raise RuntimeError(f"USB boot keyboard not enumerated: {found!r}")
    mouse = re.search(rb"(?m)^port (\d+) speed [1-3] [\da-f]{4}:[\da-f]{4} boot-mouse$", found)
    if not mouse:
        raise RuntimeError(f"USB boot mouse not enumerated: {found!r}")
    keyboard_controller, keyboard_port = divmod(int(match[1]), 256)
    mouse_controller, mouse_port = divmod(int(mouse[1]), 256)
    if keyboard_controller == mouse_controller or keyboard_port != mouse_port:
        raise RuntimeError(f"xHCI controllers did not expose distinct names for the same port: {found!r}")
    writable = re.search(rb"(?m)^port (\d+) speed 4 [\da-f]{4}:[\da-f]{4} mass-storage block 512 bytes 2097152 rw$", found)
    if not writable:
        raise RuntimeError(f"SuperSpeed USB BOT LUN 0 did not report the expected geometry: {found!r}")
    disk = b"/dev/usb/" + writable[1]
    expect_line(shell, b"cat " + disk + b"/ctl1", b"lun 1 block 4096 bytes 2097152 ro")
    command = b"/bin/aux/procsmoke usb-disk "
    expect_line(shell, command + disk + b"/data rw", b"usb-disk-rw-ok", timeout=60)
    expect_line(shell, b"echo sync > " + disk + b"/ctl && echo usb-disk-sync-ok", b"usb-disk-sync-ok")
    expect_line(shell, command + disk + b"/data1 ro", b"usb-disk-ro-ok")
    shell.send(command + disk + b"/data unplug " + disk + b"/data1")
    shell.read_until(re.compile(rb"(?m)^usb-disk-unplug-ready\r?\n"), 10, "open USB disk before unplug")
    qmp.call("device_del", id="smokedisk")
    if b"usb-disk-unplug-ok" not in shell.read_prompt(15).splitlines():
        raise RuntimeError("an already open USB disk fd survived disconnect")
    expect_line(shell, b"echo probe > /dev/usb/ctl && cat /dev/usb/ctl", b"xhci online devices 2")
    qmp.wait_device_deleted("smokedisk")
    qmp.call("device_add", driver="usb-storage", bus="smokexhci.0", port="3", id="smokewrite2", drive="usbrw")
    expect_line(shell, b"echo probe > /dev/usb/ctl && cat /dev/usb/ctl", b"xhci online devices 3")
    expect_line(shell, command + disk + b"/data reconnected", b"usb-disk-reconnect-ok")
    expect_line(shell, command + disk + b"/data1 missing", b"usb-lun-removed-ok")
    shell.send(b"/bin/aux/procsmoke usb-mouse /dev/usb/" + mouse[1] + b"/hid")
    ready = re.compile(rb"(?m)^usb-mouse-ready\r?\n")
    shell.read_until(ready, 10, "queue USB mouse press")
    deadline = time.monotonic() + 5
    while not any(device["current"] and device["name"] == "QEMU HID Mouse"
                  for device in qmp.call("query-mice")):
        if time.monotonic() >= deadline:
            raise RuntimeError("QEMU did not activate the USB mouse")
        time.sleep(0.01)
    qmp.call("input-send-event", events=[
        {"type": "btn", "data": {"down": True, "button": "left"}},
        {"type": "rel", "data": {"axis": "x", "value": 13}},
        {"type": "rel", "data": {"axis": "y", "value": -7}},
    ])
    shell.read_until(ready, 10, "queue USB mouse release")
    qmp.call("input-send-event", events=[{"type": "btn", "data": {"down": False, "button": "left"}}])
    result = shell.read_prompt(15)
    if b"usb-mouse-ok" not in result.splitlines():
        raise RuntimeError(f"xHCI mouse boot report validation failed: {result!r}")
    port = b"/dev/usb/" + match[1]
    command = b"/bin/aux/procsmoke usb-keyboard " + port + b"/hid"
    for reconnect in (False, True):
        if reconnect:
            qmp.call("device_del", id="smokekbd")
            expect_line(shell, b"echo probe > /dev/usb/ctl && cat /dev/usb/ctl", b"xhci online devices 2")
            qmp.wait_device_deleted("smokekbd")
            qmp.call("device_add", driver="usb-kbd", bus="smokexhci.0", port="1", id="smokekbd2")
            expect_line(shell, b"echo probe > /dev/usb/ctl && cat /dev/usb/ctl", b"xhci online devices 3")
        rounds = 1 if reconnect else 136
        shell.send(command + f" {rounds}".encode())
        for _ in range(rounds):
            shell.read_until(re.compile(rb"(?m)^usb-keyboard-ready\r?\n"), 10, "queue USB HID read")
            qmp.call("send-key", keys=[{"type": "qcode", "data": "a"}], **{"hold-time": 20})
        result = shell.read_prompt(15)
        if b"usb-keyboard-ok" not in result.splitlines():
            raise RuntimeError(f"xHCI boot report validation failed: {result!r}")
    check_xhci_hubs(shell, qmp)


def check_xhci_serial(shell, qmp, peer, workers):
    def exchange():
        peer.settimeout(20)
        received = 0
        while received < 136 * 113:
            data = peer.recv(4096)
            if not data:
                raise RuntimeError("QEMU USB serial peer closed before the transfer finished")
            for offset, byte in enumerate(data, received):
                round_number, index = divmod(offset, 113)
                if byte != (round_number + index * 13) & 0xff:
                    raise RuntimeError(f"wrong outgoing USB serial byte at {offset}")
            peer.sendall(bytes(byte ^ 0xa5 for byte in data))
            received += len(data)
        if received != 136 * 113:
            raise RuntimeError("QEMU USB serial peer received extra data")

    qmp.call("device_add", driver="usb-serial", bus="smokexhci2.0", port="2",
             id="smokeserial", chardev="smokeserial")
    expect_line(shell, b"echo probe > /dev/usb/ctl && echo usb-serial-probed", b"usb-serial-probed")
    found = shell.command(b"for (p in /dev/usb/[0-9]*) cat $p/ctl")
    serial = re.search(rb"(?m)^port (\d+) speed 1 0403:6001 ftdi-serial$", found)
    if not serial:
        raise RuntimeError(f"FTDI USB serial device not enumerated: {found!r}")
    path = b"/dev/usb/" + serial[1]
    expect_line(shell, b"echo baud 115200 > " + path + b"/serialctl && echo usb-baud-ok", b"usb-baud-ok")
    transfer = workers.submit(exchange)
    shell.send(b"/bin/aux/procsmoke usb-serial " + path + b"/serial")
    shell.read_until(re.compile(rb"(?m)^usb-serial-unplug-ready\r?\n"), 40, "test USB serial duplex transfer")
    transfer.result(timeout=5)
    qmp.call("device_del", id="smokeserial")
    result = shell.read_prompt(15)
    if b"usb-serial-ok" not in result.splitlines():
        raise RuntimeError(f"USB serial detach did not invalidate the open channel: {result!r}")
    qmp.wait_device_deleted("smokeserial")


def check_xhci_hubs(shell, qmp):
    def probe(count):
        expect_line(shell, b"echo probe > /dev/usb/ctl && cat /dev/usb/ctl",
                    f"xhci online devices {count}".encode(), timeout=30)

    qmp.call("device_del", id="smokewrite2")
    qmp.wait_device_deleted("smokewrite2")
    for port, identity in (("2", "smokehub"), ("2.1", "smokenested")):
        qmp.call("device_add", driver="usb-hub", bus="smokexhci.0", port=port, id=identity)
    probe(4)
    found = shell.command(b"for (p in /dev/usb/[0-9]*) cat $p/ctl")
    hubs = sorted(int(match) for match in re.findall(rb"(?m)^port (\d+) speed 1 [\da-f]{4}:[\da-f]{4} usb2-hub$", found))
    if len(hubs) != 2 or hubs[1] - hubs[0] != 1 << 32:
        raise RuntimeError(f"USB hub route did not expose the nested topology: {found!r}")
    sibling = f"/dev/usb/{hubs[0] + (2 << 32)}/hid".encode()
    disk = f"/dev/usb/{hubs[1] + (1 << 36)}/data".encode()
    command = b"/bin/aux/procsmoke usb-disk " + disk
    qmp.call("device_add", driver="usb-mouse", bus="smokexhci.0", port="2.2", id="smokesibling")
    for removed, remaining in (("smokenesteddisk", 5), ("smokenested", 4)):
        qmp.call("device_add", driver="usb-storage", bus="smokexhci.0", port="2.1.1",
                 id="smokenesteddisk", drive="usbrw")
        probe(6)
        expect_line(shell, command + b" reconnected", b"usb-disk-reconnect-ok")
        shell.send(command + b" unplug")
        shell.read_until(re.compile(rb"(?m)^usb-disk-unplug-ready\r?\n"), 10, "open nested USB disk")
        qmp.call("device_del", id=removed)
        if b"usb-disk-unplug-ok" not in shell.read_prompt(15).splitlines():
            raise RuntimeError("an open USB disk fd survived downstream detach")
        qmp.wait_device_deleted(removed)
        probe(remaining)
        expect_line(shell, command + b" missing", b"usb-lun-removed-ok")
        expect_line(shell, b"test -f " + sibling + b" && echo usb-sibling-ok", b"usb-sibling-ok")
    qmp.call("device_del", id="smokehub")
    qmp.wait_device_deleted("smokehub")
    probe(2)


def prepare_ac97(directory):
    capture = directory / "capture.raw"
    capture.write_bytes(b"\x34\x12\xcd\xab" * (1 << 22))
    playback = directory / "playback.raw"
    config = directory / "alsa.conf"
    config.write_text(
        'pcm.null { type null }\n'
        f'pcm.capture {{ type file slave.pcm "null" file "/dev/null" infile "{capture}" format "raw" }}\n'
        f'pcm.playback {{ type file slave.pcm "null" file "{playback}" format "raw" }}\n')
    devices = ["-audiodev", "alsa,id=ac97,in.dev=capture,out.dev=playback,in.fixed-settings=off,out.fixed-settings=off",
               "-device", "AC97,audiodev=ac97"]
    return devices, dict(os.environ, ALSA_CONFIG_PATH=str(config)), playback


def check_ac97(shell, qmp):
    boot = shell.read_prompt(90)
    if b"[ac97] Intel ICH PCM DMA enabled" not in boot:
        raise RuntimeError("Intel AC97 driver did not attach")
    expect_line(shell, b"cat /dev/audioctl", b"rate 48000 channels 2 format S16LE")
    expect_line(shell, b"echo rate 44100 > /dev/audioctl && cat /dev/audioctl",
                b"rate 44100 channels 2 format S16LE")
    expect_line(shell, b"echo rate 48000 > /dev/audioctl && echo volume 100 100 > /dev/volume && cat /dev/volume",
                b"volume 100 master 100")
    shell.send(b"/bin/aux/procsmoke ac97-playback & /bin/aux/procsmoke ac97-capture; wait; echo AC97-DONE")
    result = shell.read_until(re.compile(rb"(?m)^AC97-DONE\r?\n"), 30, "full-duplex AC97 DMA")
    lines = result.splitlines()
    if b"ac97-playback-ok" not in lines or b"ac97-capture-ok" not in lines:
        shell.read_prompt(5)
        counters = shell.command(b"cat /dev/audioctl")
        pic = qmp.call("human-monitor-command", **{"command-line": "info pic"})
        raise RuntimeError(f"AC97 transfer failed: {result!r}; {counters!r}\n{pic}")
    shell.read_prompt(5)
    result = shell.command(b"cat /dev/audioctl")
    counters = re.search(rb"(?m)^playback_irq (\d+) capture_irq (\d+)$", result)
    if not counters or min(map(int, counters.groups())) < 3:
        raise RuntimeError(f"missing DMA completion interrupts: {result!r}")


def check_ac97_playback(path):
    waveform = (struct.pack("<hh", 8192, -8192) * 32 + struct.pack("<hh", -8192, 8192) * 32)
    if not path.is_file() or waveform * 8 not in path.read_bytes():
        raise RuntimeError("host did not receive the expected AC97 PCM waveform")


def check_rcpu_reconnect(shell, port):
    probe = (b"for(c in /net/tcp/[0-9]*) { "
             b"echo tcp $c `{cat $c/status} `{cat $c/local} `{cat $c/remote} }")

    def connections():
        output = shell.command(probe).partition(b"\n")[2]
        rows = re.findall(rb"(?m)^tcp (/net/tcp/[0-9]+) (\w+) \S+!(\d+) \S+!(\d+)$", output)
        listeners = {local for _, state, local, _ in rows if state == b"Listen"}
        return {(local, remote): path for path, state, local, remote in rows if state == b"Established"
                and local in listeners and local != port}

    baseline = connections()
    shell.command(b"rm -f /tmp/rcpu-reconnect.out /tmp/rcpu-reconnect.status /tmp/rcpu-reconnect.gate")
    shell.command(b"{ rcpu -p -t 12 -u glenda -h 'tcp!127.0.0.1!" + port + b"' </tmp/rcpu-stdin "
                  b"-c 'echo before $pid; while(! test -e /tmp/rcpu-reconnect.gate) sleep 1; "
                  b"echo after $pid; cat; exit reconnect-remote-status' "
                  b">/tmp/rcpu-reconnect.out >[2=1]; echo $status >/tmp/rcpu-reconnect.status } &")
    deadline = time.monotonic() + 15
    while True:
        output = shell.command(b"cat /tmp/rcpu-reconnect.out").partition(b"\n")[2]
        before = re.fullmatch(rb"before ([0-9]+)\n", output)
        added = {pair: path for pair, path in connections().items() if pair not in baseline}
        if before and len(added) == 1:
            (original, conversation), = added.items()
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"persistent rcpu did not start: {output!r}; connections: {added!r}")
        time.sleep(0.2)
    expect_line(shell, b"echo -n hangup >" + conversation + b"/ctl && echo transport-cut", b"transport-cut")
    deadline = time.monotonic() + 14
    while not any(local == original[0] and remote != original[1] for local, remote in connections()):
        if time.monotonic() >= deadline:
            raise RuntimeError("persistent rcpu did not open a new AAN TCP conversation")
        time.sleep(0.2)
    shell.command(b"touch /tmp/rcpu-reconnect.gate")
    deadline = time.monotonic() + 20
    while True:
        output = shell.command(b"if(test -e /tmp/rcpu-reconnect.status) "
                               b"cat /tmp/rcpu-reconnect.out /tmp/rcpu-reconnect.status").partition(b"\n")[2]
        if output:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("persistent rcpu did not complete after reconnection")
        time.sleep(0.2)
    expected = [b"before " + before[1], b"after " + before[1], b"cpu-stdin", b"reconnect-remote-status"]
    if output.splitlines() != expected:
        raise RuntimeError(f"persistent rcpu lost command state after reconnection: {output!r}")


def check_tls_service(shell, binary, log):
    wait_for_dhcp(shell)
    expect_line(shell, b"/bin/aux/procsmoke exportfs", b"exportfs-flush-ok")
    check_aan_reconnect(shell)
    with tempfile.TemporaryDirectory(prefix="tls-service-") as temp, ExitStack() as stack:
        directory = Path(temp)
        for role in ("client", "server", "wrong"):
            (directory / role).mkdir(mode=0o700)
        for role, service, mountpoint in (
                ("client", b"tlsclientagent", b"/mnt/factotum"),
                ("server", b"tlsserveragent", b"/mnt/tlsserver"),
                ("wrong", b"tlswrongagent", b"/mnt/tlswrong")):
            agent = stack.enter_context(rust_factotum(
                binary, directory / role, "tls.smoke", "wrong key" if role == "wrong" else "session key",
                log, user="glenda", server=role == "server", protocol="dp9ik"))
            stack.enter_context(mount_factotum(shell, agent, log, service, mountpoint))

        def listen(port, command):
            shell.command(b"@ { rfork n; bind /mnt/tlsserver /mnt/factotum && "
                          b"tlssrv -a -l 'tcp!*!" + port + b"' " + command
                          + b" >[2]/tmp/tls-smoke-" + port + b" } &")
            shell.command(b"sleep 1")

        listen(b"17019", b"/bin/rc -c 'whoami; cat; echo last-record'")
        output = shell.command(b"echo client-data | tlsclient -a 'tcp!127.0.0.1!17019'")
        lines = output.partition(b"\n")[2].splitlines()
        if lines != [b"glenda", b"client-data", b"last-record"]:
            diagnostic = shell.command(b"cat /tmp/tls-smoke-17019; ps")
            raise RuntimeError(f"TLS authenticated stream failed: {output!r}; server: {diagnostic!r}")
        expect_line(shell, b"echo remote-service-data >/tmp/tls-service-data && "
                    b"{ echo 7 >/srv/tls-public; echo 7 >/srv/tls-private } <[7]/tmp/tls-service-data && "
                    b"chmod 644 /srv/tls-public && chmod 600 /srv/tls-private && echo remote-services-ready",
                    b"remote-services-ready")
        permissions_script = b"/tmp/rcpu-service-permissions"
        for index, line in enumerate((
                b"whoami",
                b"cat /srv/tls-public || exit public-service",
                b"test -e /srv/tls-private || exit missing-service",
                b"if(cat /srv/tls-private >/dev/null >[2=1]) exit private-service",
                b"if(chmod 644 /srv/tls-private >/dev/null >[2=1]) exit service-mode",
                b"if(rm /srv/tls-private >/dev/null >[2=1]) exit service-owner",
                b"echo remote-service-permissions-ok")):
            shell.command(b"echo '" + line + b"' " + (b">>" if index else b">") + permissions_script)
        listen(b"17030", b"-r")
        output = shell.command(b"rcpu -u glenda -h 'tcp!127.0.0.1!17030' </dev/null "
                               b"-c '. " + permissions_script + b"' || echo $status")
        if output.partition(b"\n")[2].splitlines() != [
                b"glenda", b"remote-service-data", b"remote-service-permissions-ok"]:
            raise RuntimeError(f"remote CPU session service permissions failed: {output!r}")
        expect_line(shell, b"rm /srv/tls-public /srv/tls-private /tmp/tls-service-data " + permissions_script +
                    b" && echo remote-services-removed",
                    b"remote-services-removed")
        listen(b"17020", b"-r")
        expect_line(shell, b"printf '14\\necho script-ok' | tlsclient -a 'tcp!127.0.0.1!17020'",
                    b"script-ok")
        listen(b"17021", b"/bin/echo should-not-run")
        output = shell.command(b"@ { rfork n; bind /mnt/tlswrong /mnt/factotum && "
                               b"tlsclient -a 'tcp!127.0.0.1!17021' </dev/null } || echo bad-key-rejected")
        lines = output.partition(b"\n")[2].splitlines()
        if b"bad-key-rejected" not in lines or b"should-not-run" in lines:
            raise RuntimeError(f"TLS bad-key check failed: {output!r}")
        listen(b"17022", b"/bin/echo server-first")
        expect_line(shell, b"{ sleep 3 } | tlsclient -a 'tcp!127.0.0.1!17022'", b"server-first")
        listen(b"17023", b"/bin/cat")
        output = shell.command(b"tlsclient -a 'tcp!127.0.0.1!17023' /bin/rc -c "
                               b"'exit local-command-failed' || echo $status")
        if b"local-command-failed" not in output.partition(b"\n")[2].splitlines():
            raise RuntimeError(f"TLS local command status was lost: {output!r}")
        listen(b"17024", b"-r")
        output = shell.command(b"echo 'echo rconnect-script; cat' >/tmp/rconnect-script; "
                               b"rconnect -u glenda 'tcp!127.0.0.1!17024' /tmp/rconnect-script "
                               b"rc -c 'head -n 1 >[1=2]; echo rconnect-data; head -n 1 >[1=2]'")
        if output.partition(b"\n")[2].splitlines() != [b"rconnect-script", b"rconnect-data"]:
            raise RuntimeError(f"rconnect script/stream exchange failed: {output!r}")
        listen(b"17025", b"-r")
        shell.command(b"echo cpu-stdin >/tmp/rcpu-stdin")
        output = shell.command(b"rcpu -u glenda -h 'tcp!127.0.0.1!17025' </tmp/rcpu-stdin "
                               b"-c 'echo cpu-stdout; echo cpu-stderr >[1=2]; cat; exit remote-failure' "
                               b"|| echo $status")
        lines = output.partition(b"\n")[2].splitlines()
        if lines != [b"cpu-stdout", b"cpu-stderr", b"cpu-stdin", b"remote-failure"]:
            diagnostic = shell.command(b"cat /tmp/tls-smoke-17025; ps")
            raise RuntimeError(f"rcpu streams or remote exit status failed: {output!r}; server: {diagnostic!r}")
        listen(b"17026", b"-r")
        shell.command(b"echo '- ^tmp/rcpu-private$' >/tmp/rcpu-pattern; "
                      b"echo visible >/tmp/rcpu-public; echo hidden >/tmp/rcpu-private")
        script = b"/tmp/rcpu-pattern-check"
        for index, line in enumerate((
                b"cat /mnt/term/tmp/rcpu-public || exit visible-file",
                b"ls /mnt/term/tmp >/tmp/rcpu-list || exit directory-read",
                b"grep rcpu-public /tmp/rcpu-list >/dev/null || exit visible-listing",
                b"if(grep rcpu-private /tmp/rcpu-list >/dev/null) exit hidden-listing",
                b"if(cat /mnt/term/tmp/rcpu-private >/dev/null >[2]/dev/null) exit hidden-file",
                b"echo pattern-ok")):
            shell.command(b"echo '" + line + b"' " + (b">>" if index else b">") + script)
        output = shell.command(b"rcpu -u glenda -h 'tcp!127.0.0.1!17026' -P /tmp/rcpu-pattern "
                               b"-c '. /tmp/rcpu-pattern-check' "
                               b"|| echo $status")
        if output.partition(b"\n")[2].splitlines() != [b"visible", b"pattern-ok"]:
            raise RuntimeError(f"rcpu export pattern failed: {output!r}")
        listen(b"17027", b"-r")
        output = shell.command(b"rconnect -p -t 5 -u glenda 'tcp!127.0.0.1!17027' /tmp/rconnect-script "
                               b"rc -c 'head -n 1 >[1=2]; echo aan-rconnect-data; head -n 1 >[1=2]' "
                               b"|| echo $status")
        if output.partition(b"\n")[2].splitlines() != [b"rconnect-script", b"aan-rconnect-data"]:
            diagnostic = shell.command(b"cat /tmp/tls-smoke-17027; ps")
            raise RuntimeError(f"persistent rconnect exchange failed: {output!r}; server: {diagnostic!r}")
        listen(b"17028", b"-r")
        output = shell.command(b"rcpu -p -t 5 -u glenda -h 'tcp!127.0.0.1!17028' </tmp/rcpu-stdin "
                               b"-c 'echo aan-cpu-stdout; cat; exit aan-remote-failure' || echo $status")
        if output.partition(b"\n")[2].splitlines() != [b"aan-cpu-stdout", b"cpu-stdin", b"aan-remote-failure"]:
            diagnostic = shell.command(b"cat /tmp/tls-smoke-17028; ps")
            raise RuntimeError(f"persistent rcpu exchange failed: {output!r}; server: {diagnostic!r}")
        listen(b"17029", b"-r")
        check_rcpu_reconnect(shell, b"17029")


def check_plumber(shell, plan9, rust_plumber, log):
    with tempfile.TemporaryDirectory(prefix="plan9-plumb-") as temp:
        directory = Path(temp)
        endpoint = directory / "plumb"
        rules_directory = directory / "rules"
        rules_directory.mkdir()
        rules = rules_directory / "plumbing"
        rules.write_text("plumb to inbox\n\ntype is text\nplumb to edit\n")
        if rust_plumber:
            includes = rules_directory / "includes"
            includes.mkdir()
            (includes / "hot.rules").write_text("include port.rules\n")
            (includes / "port.rules").write_text("port=runtime\nplumb to $port\n")
            (directory / "outside.rules").write_text("plumb to outside\n")
            command = [rust_plumber.resolve(strict=True), endpoint, rules]
            environment = None
        else:
            plan9 = Path(plan9).resolve(strict=True)
            binaries = plan9 / "bin"
            environment = dict(os.environ, PLAN9=str(plan9), NAMESPACE=temp,
                               PATH=f"{binaries}{os.pathsep}{os.defpath}")
            environment.pop("NOLIBTHREADDAEMONIZE", None)
            command = [binaries / "plumber", "-f", "-p", rules]
        with subprocess.Popen(command, env=environment,
                              stdout=log, stderr=log, start_new_session=True) as plumber:
            try:
                deadline = time.monotonic() + 10
                while not endpoint.is_socket():
                    if plumber.poll() not in (None, 0) or time.monotonic() >= deadline:
                        raise RuntimeError("plumber did not publish its socket")
                    time.sleep(0.05)
                check_plumber_ports(shell, endpoint, log, bool(rust_plumber))
            finally:
                children = subprocess.run(["ps", "-s", str(plumber.pid), "-o", "pid="],
                                          capture_output=True, timeout=5, check=False)
                for pid in map(int, children.stdout.split()):
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                plumber.wait(timeout=5)


def check_plumber_ports(shell, endpoint, log, rust_plumber):
    with socket.socket() as relay, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client, \
            ThreadPoolExecutor(max_workers=1) as worker:
        port = listen_local(relay)
        client.settimeout(10)
        client.connect(str(endpoint))
        tags = itertools.count(1)
        with client.makefile("rb") as replies:
            def request(kind, body, version=False):
                tag = 0xffff if version else next(tags)
                client.sendall(struct.pack("<IBH", len(body) + 7, kind, tag) + body)
                return tag

            def reply_to(kind, tag):
                size, reply, reply_tag = struct.unpack("<IBH", replies.read(7))
                if not 7 <= size <= 8192:
                    raise RuntimeError(f"invalid plumber reply size {size}")
                payload = replies.read(size - 7)
                if (reply, reply_tag) != (kind, tag):
                    raise RuntimeError(f"expected plumber reply {kind}/{tag}, got {reply}/{reply_tag}: {payload!r}")
                return payload

            def rpc(kind, body, version=False):
                return reply_to(kind + 1, request(kind, body, version))

            def string(data):
                return struct.pack("<H", len(data)) + data

            def receive():
                wire = rpc(116, struct.pack("<IQI", 2, 0, 4096))
                if len(wire) < 4 or struct.unpack_from("<I", wire)[0] != len(wire) - 4:
                    raise RuntimeError(f"invalid plumber read reply: {wire!r}")
                return wire[4:].split(b"\n", 6)

            rpc(100, struct.pack("<I", 8192) + string(b"9P2000"), version=True)
            rpc(104, struct.pack("<II", 1, 0xffffffff) + string(getuser().encode()) + string(b""))
            rpc(110, struct.pack("<IIH", 1, 2, 1) + string(b"edit"))
            rpc(112, struct.pack("<IB", 2, 0))
            future = worker.submit(relay_factotum, relay, endpoint, log, b"plumb")
            try:
                publish_tcp(shell, port, b"nativeplumb")
                expect_line(shell, b"mkdir /mnt/plumb; mount -n nativeplumb /mnt/plumb && echo plumb-ready", b"plumb-ready")
                expect_line(shell, b"plumb -a 'label=''plan 9''' -d edit signal && echo plumb-sent", b"plumb-sent")
                src, dst, _wdir, kind, attrs, size, data = receive()
                if (src, dst, kind, attrs, size, data) != (b"plumb", b"edit", b"text", b"label='plan 9'", b"6", b"signal"):
                    raise RuntimeError("plumb changed a message field in transit")
                expect_line(shell, b"echo second | plumb -i && echo plumb-input-sent", b"plumb-input-sent")
                *_, attrs, size, data = receive()
                if (attrs, size, data) != (b"action=showdata", b"7", b"second\n"):
                    raise RuntimeError("plumb changed standard input in transit")
                if rust_plumber:
                    rpc(110, struct.pack("<IIH", 1, 5, 1) + string(b"rules"))
                    rpc(112, struct.pack("<IB", 5, 1))
                    for chunk in (b"plumb to add", b"ed\n\nplumb to tail"):
                        rpc(118, struct.pack("<IQI", 5, 0, len(chunk)) + chunk)
                    rpc(110, struct.pack("<IIH", 1, 6, 1) + string(b"added"))
                    rpc(120, struct.pack("<I", 5))
                    rpc(110, struct.pack("<IIH", 1, 7, 1) + string(b"tail"))
                    rpc(110, struct.pack("<IIH", 1, 5, 1) + string(b"rules"))
                    rpc(112, struct.pack("<IB", 5, 1))
                    for chunk in (b"include includes/", b"hot.rules\n\n"):
                        rpc(118, struct.pack("<IQI", 5, 0, len(chunk)) + chunk)
                    rpc(110, struct.pack("<IIH", 1, 10, 1) + string(b"runtime"))
                    rpc(120, struct.pack("<I", 10))
                    escaped = b"include ../outside.rules\n\n"
                    reply_to(107, request(118, struct.pack("<IQI", 5, 0, len(escaped)) + escaped))
                    rpc(120, struct.pack("<I", 5))
                    reply_to(107, request(110, struct.pack("<IIH", 1, 10, 1) + string(b"outside")))
                    rpc(110, struct.pack("<IIH", 1, 5, 1) + string(b"rules"))
                    rpc(112, struct.pack("<IB", 5, 1))
                    rules = b"plumb to valid\n\ninvalid rule\n\nplumb to skipped\n\n"
                    reply_to(107, request(118, struct.pack("<IQI", 5, 0, len(rules)) + rules))
                    rpc(120, struct.pack("<I", 5))
                    rpc(110, struct.pack("<IIH", 1, 8, 1) + string(b"valid"))
                    reply_to(107, request(110, struct.pack("<IIH", 1, 9, 1) + string(b"skipped")))
                    rpc(110, struct.pack("<IIH", 1, 3, 1) + string(b"edit"))
                    rpc(112, struct.pack("<IB", 3, 0))
                    rpc(110, struct.pack("<IIH", 1, 4, 1) + string(b"send"))
                    rpc(112, struct.pack("<IB", 4, 1))
                    cancelled = request(116, struct.pack("<IQI", 2, 0, 4096))
                    held = request(116, struct.pack("<IQI", 3, 0, 12))
                    rpc(108, struct.pack("<H", cancelled))
                    message = b"smoke\nedit\n/\ntext\n\n5\nsplit"
                    rpc(118, struct.pack("<IQI", 4, 0, 8) + message[:8])
                    remaining = message[8:]
                    write = request(118, struct.pack("<IQI", 4, 8, len(remaining)) + remaining)
                    first = reply_to(117, held)[4:]
                    reply_to(119, write)
                    second = rpc(116, struct.pack("<IQI", 3, len(first), 4096))[4:]
                    if len(first) != 12 or first + second != message:
                        raise RuntimeError("plumber did not stream a split message to a pending reader")
                    if rpc(116, struct.pack("<IQI", 2, 0, 4096))[4:] != message:
                        raise RuntimeError("flushing a read changed that reader's message queue")
                    blocked = request(116, struct.pack("<IQI", 3, 0, 4096))
                    close = request(120, struct.pack("<I", 3))
                    reply_to(107, blocked)
                    reply_to(121, close)
                    version = rpc(100, struct.pack("<I", 256) + string(b"9P2000"), version=True)
                    if version != struct.pack("<I", 256) + string(b"9P2000"):
                        raise RuntimeError("plumber did not renegotiate msize")
                    reply_to(107, request(124, struct.pack("<I", 1)))
                    rpc(104, struct.pack("<II", 1, 0xffffffff) + string(b"glenda") + string(b""))
                    rpc(110, struct.pack("<IIH", 1, 2, 1) + string(b"inbox"))
                    rpc(120, struct.pack("<I", 2))
                    rpc(112, struct.pack("<IB", 1, 0))
                    records = rpc(116, struct.pack("<IQI", 1, 0, 8192))[4:]
                    offset = 0
                    while offset < len(records):
                        offset += 2 + struct.unpack_from("<H", records, offset)[0]
                    if not 0 < offset == len(records) <= 232:
                        raise RuntimeError("plumber directory reply split a stat record")
                else:
                    rpc(120, struct.pack("<I", 2))
                rpc(120, struct.pack("<I", 1))
            finally:
                shell.command(b"unmount /mnt/plumb; rm /srv/nativeplumb")
            future.result(timeout=10)


def ticket_relay(listener, server_port, protocol, enabled, finished, observed, log,
                 *, identities=(b"fossilhost", b"root", b"root"), additional_identities=()):
    dp9ik = protocol == "dp9ik"

    def receive(stream, size):
        data = stream.read(size)
        if len(data) != size:
            raise RuntimeError(f"incomplete {protocol} ticket exchange")
        return data

    def respond(client, stream, size):
        status = receive(stream, 1)
        if status != b"\x04":
            raise RuntimeError(f"authsrv rejected {protocol} request: {status!r}")
        client.sendall(status + receive(stream, size))

    listener.settimeout(0.25)
    while not finished.is_set():
        try:
            client, _ = listener.accept()
        except TimeoutError:
            continue
        with client, client.makefile("rb") as caller:
            client.settimeout(5)
            request = receive(caller, TICKET_REQUEST_SIZE)
            if request[0] != (19 if dp9ik else 1):
                raise RuntimeError(f"expected a {protocol} ticket request")
            identity = tuple(field.rstrip(b"\0") for field in (request[1:29], request[85:113], request[113:141]))
            if identity != identities and identity not in additional_identities:
                raise RuntimeError(f"unexpected {protocol} ticket identities: {identity!r}")
            publics = receive(caller, PAK_PAIR_SIZE) if dp9ik else b""
            if not enabled.is_set():
                observed.put("offline")
                continue
            with socket.create_connection(("127.0.0.1", server_port), timeout=5) as server, server.makefile("rb") as issuer:
                server.sendall(request + publics)
                if dp9ik:
                    respond(client, issuer, PAK_PAIR_SIZE)
                    followup = receive(caller, TICKET_REQUEST_SIZE)
                    if followup != b"\x01" + request[1:]:
                        raise RuntimeError("dp9ik ticket request changed after AuthPAK")
                    server.sendall(followup)
                respond(client, issuer, TICKET_PAIR_SIZE[protocol])
            auth_id, host_id, user = (value.decode() for value in identity)
            log.write(f"{protocol} authsrv: AuthOK for authid={auth_id} hostid={host_id} uid={user}\n".encode())
            observed.put("native-ticket")


def check_fossil_ticket_roles(shell, port, mount_target, client_agent, roles, log):
    expect_line(shell, b"useradd backup && echo backup-account-created", b"backup-account-created")
    for user, password in roles.items():
        account = user.encode()
        shell.command(b"@ { rfork n; su " + account + b" }")
        try:
            expect_line(shell, b"whoami", account)
            with client_agent(user, password) as endpoint, mount_factotum(shell, endpoint, log):
                publish_tcp(shell, port, b"fossil")
                expect_line(shell, b"mount -ck 'user=" + account + b"' fossil" + mount_target + b" && "
                            b"cat /tmp/fossil/proof", b"ticket-authenticated")
                expect_line(shell, b"cat /tmp/fossil/private || echo fossil-private-denied",
                            b"fossil-private-denied")
                if user == "glenda":
                    expect_line(shell, b"cat /tmp/fossil/shared || echo fossil-group-denied",
                                b"fossil-group-denied")
                    expect_line(shell, b"echo forbidden > /tmp/fossil/proof || echo fossil-write-denied",
                                b"fossil-write-denied")
                    expect_line(shell, b"echo forbidden > /tmp/fossil/denied || echo fossil-create-denied",
                                b"fossil-create-denied")
                else:
                    expect_line(shell, b"cat /tmp/fossil/shared", b"shared-before")
                    expect_line(shell, b"echo shared-after > /tmp/fossil/shared && cat /tmp/fossil/shared",
                                b"shared-after")
                expect_line(shell, b"unmount /tmp/fossil && rm /srv/fossil && echo role-unmounted", b"role-unmounted")
        finally:
            shell.command(b"exit")
        expect_line(shell, b"whoami", b"root")
        expect_line(shell, b"! test -e /tmp/fossil/proof && echo role-namespace-isolated",
                    b"role-namespace-isolated")


@contextmanager
def rust_fossil_ticket_server(program, disk, agent, directory, log):
    users = directory / "users"
    users.write_text("adm:root:root:backup\nglenda:glenda::\nbackup:backup::\n", encoding="ascii")
    with subprocess.Popen([program, disk, "serve-write-auth", "127.0.0.1:0", agent, "--users", users],
                          stdout=subprocess.PIPE, stderr=log) as server:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(server.stdout, selectors.EVENT_READ)
                if not ready.select(10):
                    raise RuntimeError("Rust Fossil did not publish its 9P address")
            endpoint = re.fullmatch(rb"127\.0\.0\.1:([0-9]+)\n", server.stdout.readline())
            if not endpoint:
                raise RuntimeError("invalid Rust Fossil 9P address")
            yield int(endpoint[1])
        finally:
            server.terminate()
            server.wait(timeout=5)


def check_native_tickets(shell, binaries, environment, directory, disk, ticket_port, rust_agent, rust_server, log,
                         protocol, ticket_roles, rust_fossil):
    client_password = os.environ.get("PLAN9_TEST_CLIENT_PASSWORD", "")
    server_password = os.environ.get("PLAN9_TEST_SERVER_PASSWORD", "")
    roles = {user: os.environ.get(f"PLAN9_TEST_{user.upper()}_PASSWORD", "")
             for user in ("glenda", "backup")} if ticket_roles else {}
    passwords = (client_password, server_password, *roles.values())
    if (not all(re.fullmatch(r"[!-~]{8,27}", password) for password in passwords)
            or len(set(passwords)) != len(passwords)):
        names = "CLIENT, SERVER, GLENDA and BACKUP" if roles else "CLIENT and SERVER"
        raise RuntimeError(f"set distinct disposable PLAN9_TEST_<ROLE>_PASSWORD values for {names} "
                           "(8 to 27 printable nonspace ASCII characters)")
    server_namespace = directory / "fs-agent"
    server_namespace.mkdir(mode=0o700)
    server_environment = dict(environment, NAMESPACE=str(server_namespace))
    enabled = threading.Event()
    finished = threading.Event()
    observed = Queue()
    with socket.socket() as relay, ThreadPoolExecutor(max_workers=1) as worker:
        relay_port = listen_local(relay)
        address = f"tcp!127.0.0.1!{relay_port}"
        additional = tuple((b"fossilhost", user.encode(), user.encode()) for user in roles)
        future = worker.submit(ticket_relay, relay, ticket_port, protocol, enabled, finished, observed, log,
                               additional_identities=additional)
        try:
            key = f"key proto=p9sk1 dom={address}"
            server_password_quoted = server_password.replace("'", "''")
            server_key = f"{key} role=server user=fossilhost !password='{server_password_quoted}'"

            def client_agent(user, password):
                namespace = directory / user
                namespace.mkdir(mode=0o700)
                if rust_agent:
                    return rust_factotum(rust_agent, namespace, address, password, log, user=user,
                                         ticket_server=relay_port, protocol=protocol)
                quoted = password.replace("'", "''")
                role = " role=speakfor" if user != "root" else ""
                client_key = f"{key}{role} user={user} !password='{quoted}'"
                return native_factotum(binaries, dict(environment, NAMESPACE=str(namespace)), address, client_key, log)

            server_agent = (rust_factotum(rust_server, server_namespace, address, server_password, log,
                                          user="fossilhost", server=True, protocol=protocol)
                            if rust_server else native_factotum(binaries, server_environment, address, server_key, log))
            with server_agent as server_endpoint, ExitStack() as resources:
                mount_target = b" /tmp/fossil"
                if rust_fossil:
                    port = resources.enter_context(rust_fossil_ticket_server(rust_fossil, disk, server_endpoint,
                                                                            server_namespace, log))
                else:
                    port, console, _ = resources.enter_context(fossil_console(binaries, server_environment, disk,
                                                                               None, log, open_flags="" if roles else "-P"))
                    if roles:
                        console(b"uname backup :backup")
                        console(b"uname root +backup")
                        console(b"fsys main create /roles root root d755")
                        mount_target += b" main/roles"
                shell.command(b"mkdir /tmp/fossil")
                with client_agent("root", client_password) as endpoint, mount_factotum(shell, endpoint, log):
                    publish_tcp(shell, port, b"fossil")
                    try:
                        expect_line(shell, b"mount -k 'user=root' fossil" + mount_target + b" || echo auth-offline",
                                    b"auth-offline")
                        enabled.set()
                        expect_line(shell, b"mount -ck 'user=root' fossil" + mount_target + b" && "
                                    b"echo ticket-authenticated > /tmp/fossil/proof && cat /tmp/fossil/proof",
                                    b"ticket-authenticated")
                        if roles:
                            expect_line(shell, b"echo private > /tmp/fossil/private && chmod 600 /tmp/fossil/private "
                                        b"&& cat /tmp/fossil/private", b"private")
                            expect_line(shell, b"echo shared-before > /tmp/fossil/shared && chmod 660 /tmp/fossil/shared "
                                        b"&& chown root:root /tmp/fossil/shared && cat /tmp/fossil/shared",
                                        b"shared-before")
                    finally:
                        shell.command(b"unmount /tmp/fossil; rm /srv/fossil")
                if roles:
                    check_fossil_ticket_roles(shell, port, mount_target, client_agent, roles, log)
        finally:
            finished.set()
            future.result(timeout=10)
    expected = ["offline"] + ["native-ticket"] * (1 + len(roles))
    if [observed.get_nowait() for _ in range(observed.qsize())] != expected:
        raise RuntimeError("did not observe the offline request and all native ticket exchanges")
    if rust_fossil and subprocess.check_output([rust_fossil, disk, "cat", "/active/shared"],
                                              stderr=log, timeout=15) != b"shared-after\n":
        raise RuntimeError("Rust Fossil did not persist the authenticated group write")


def check_native_9p(shell, plan9, log, ticket_port, rust_venti, rust_agent, rust_server, protocol,
                    rust_fossil, ticket_roles):
    plan9 = Path(plan9).resolve(strict=True)
    binaries = plan9 / "bin"
    with tempfile.TemporaryDirectory(prefix="plan9-native9p-") as directory, socket.socket() as offline:
        directory = Path(directory)
        offline.bind(("127.0.0.1", 0))
        offline_address = f"tcp!127.0.0.1!{offline.getsockname()[1]}"
        environment = dict(os.environ, PLAN9=str(plan9), NAMESPACE=str(directory),
                           PATH=f"{binaries}{os.pathsep}{os.defpath}")
        environment.pop("NOLIBTHREADDAEMONIZE", None)
        disk = directory / "fossil.disk"
        if rust_fossil:
            subprocess.run([rust_fossil, disk, "format", str(64 * 1024 * 1024)],
                           stdout=log, stderr=log, timeout=20, check=True)
        else:
            with disk.open("wb") as image:
                image.truncate(64 * 1024 * 1024)
            subprocess.run([binaries / "fossil/flfmt", "-y", disk], env=environment,
                           stdout=log, stderr=log, timeout=20, check=True)
        if ticket_port is not None:
            check_native_tickets(shell, binaries, environment, directory, disk, ticket_port, rust_agent, rust_server,
                                 log, protocol, ticket_roles, rust_fossil)
            return
        if rust_venti:
            check_venti_arena_migration(binaries, environment, directory, rust_venti, log)
            arena = directory / "venti.arena"

            def launch_venti(readonly=False):
                return rust_venti_server(rust_venti, arena, log, readonly=readonly)
        else:
            venti_config = format_venti(binaries, environment, directory, log)

            def launch_venti(readonly=False):
                return venti_server(binaries, environment, venti_config, log, readonly=readonly)

        password = "disposable-smoke-key"
        key = f"key proto=p9sk1 dom={offline_address} user=root !password={password}"
        server_environment = environment
        if rust_server:
            server_namespace = directory / "fs-agent"
            server_namespace.mkdir(mode=0o700)
            server_environment = dict(environment, NAMESPACE=str(server_namespace))
        with ExitStack() as agents:
            if rust_agent:
                endpoint = agents.enter_context(rust_factotum(rust_agent, directory, offline_address, password, log))
            if not rust_agent or not rust_server:
                native_endpoint = agents.enter_context(native_factotum(binaries, environment, offline_address, key, log))
                if not rust_agent:
                    endpoint = native_endpoint
            if rust_server:
                agents.enter_context(rust_factotum(rust_server, server_namespace, offline_address, password, log, server=True))
            agents.enter_context(mount_factotum(shell, endpoint, log))
            shell.command(b"mkdir /tmp/fossil /tmp/snapshot")
            with launch_venti() as (venti_address, http_port):
                if rust_fossil:
                    check = subprocess.check_output(
                        [binaries / "fossil/flchk", "-v", "-h", venti_address, disk],
                        env=environment, stderr=subprocess.STDOUT, timeout=20)
                    log.write(check)
                    errors = re.sub(rb"(?m)^error: previously reported error in block [0-9a-f]+ is in $", b"", check)
                    if (b"lost=0(" not in check or b"error:" in errors or
                            not {b"/active/", b"/archive/", b"/snapshot/"}.issubset(check.splitlines())):
                        raise RuntimeError(f"plan9port rejected the Rust-formatted Fossil image: {check!r}")
                score, snapshot, rust_score = check_fossil_recovery(
                    shell, binaries, server_environment, disk, venti_address, log, rust_fossil)
                sync_venti(binaries, environment, venti_address, http_port, log)
            disk.unlink()
            with launch_venti(readonly=True) as (venti_address, _):
                restored = directory / "restored.disk"
                if rust_fossil:
                    native_restore = directory / "native-to-rust.disk"
                    subprocess.run([rust_fossil, native_restore, "--venti", venti_address, "restore",
                                    str(64 * 1024 * 1024), score], stdout=log, stderr=log, timeout=25, check=True)
                    if fossil_read(rust_fossil, native_restore, "/active/crash.snap", log, venti_address) != snapshot:
                        raise RuntimeError("Rust Fossil did not recover the plan9port archive")
                    check_rust_fossil_9p(shell, binaries, environment, rust_fossil, native_restore,
                                         venti_address, snapshot, log, cold=True)
                    check_venti_restore(shell, binaries, server_environment, restored, venti_address, rust_score, log, None)
                    if fossil_read(rust_fossil, restored, "/active/crash.snap", log, venti_address) != snapshot:
                        raise RuntimeError("Rust Fossil could not verify the archive restored by plan9port")
                    log.write(b"Rust and plan9port restored each other's VAC archives from read-only Venti\n")
                else:
                    check_venti_restore(shell, binaries, server_environment, restored, venti_address, score, log, None)


def wait_for_dhcp(shell, command=b"ip/ipconfig"):
    deadline = time.monotonic() + 12
    while b"10.0.2.15/24" not in shell.command(command):
        if time.monotonic() >= deadline:
            raise RuntimeError("DHCP did not configure 10.0.2.15/24")
        time.sleep(0.1)
    if b"10.0.2.2" not in shell.command(b"ipconfig routes"):
        raise RuntimeError("DHCP did not install the IPv4 default route")


def check_sabre_ethernet(shell):
    wait_for_dhcp(shell, b"ipconfig")
    deadline = time.monotonic() + 12
    leases = (b"10.0.3.15/24", b"10.0.4.15/24", b"10.0.5.15/24")
    while True:
        config = shell.command(b"ipconfig")
        missing = [lease.decode() for lease in leases if lease not in config]
        if not missing:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Sabre NICs did not obtain DHCP leases: {', '.join(missing)}")
        time.sleep(0.1)

    def irq_count(interface, driver, ino):
        stats = shell.command(b"cat /net/ether" + interface + b"/ifstats")
        match = re.search(rb"^ino: " + ino + rb"\r*\ninterrupts: ([0-9]+)\r*$", stats, re.M)
        if match is None or b"driver: " + driver not in stats or (driver == b"e1000" and b"link: true" not in stats):
            raise RuntimeError(f"missing {driver.decode()} interrupt route for ether{interface.decode()}: {stats!r}")
        return int(match[1])

    for interface, mac, ino, peer in (
        (b"0", b"525400123456", b"10", b"10.0.2.2"),
        (b"1", b"525400123457", b"16", b"10.0.3.2"),
        (b"3", b"525400123459", b"14", b"10.0.5.2"),
    ):
        expect_line(shell, b"cat /net/ether" + interface + b"/addr", mac)
        before = irq_count(interface, b"e1000", ino)
        output = shell.command(b"ping -n 2 " + peer)
        if b"reply from " + peer not in output or b"2 sent, 2 received" not in output:
            raise RuntimeError(f"Sabre E1000 TX/RX failed for ether{interface.decode()}: {output!r}")
        if irq_count(interface, b"e1000", ino) <= before:
            raise RuntimeError(f"no E1000 interrupts delivered on Sabre INO {ino.decode()}")

    expect_line(shell, b"cat /net/ether2/addr", b"525400123458")
    before = irq_count(b"2", b"virtio-net", b"17")
    output = shell.command(b"ping -n 2 10.0.4.2")
    if b"reply from 10.0.4.2" not in output or b"2 sent, 2 received" not in output:
        raise RuntimeError(f"Sabre VirtIO TX/RX over DVMA failed: {output!r}")
    if irq_count(b"2", b"virtio-net", b"17") <= before:
        raise RuntimeError("no VirtIO interrupts delivered on Sabre INO 17")


def check_pseries_ethernet(shell):
    wait_for_dhcp(shell, b"ipconfig")
    deadline = time.monotonic() + 12
    while b"10.0.3.15/24" not in shell.command(b"ipconfig"):
        if time.monotonic() >= deadline:
            raise RuntimeError("pSeries VirtIO NIC did not obtain a second DHCP lease")
        time.sleep(0.1)
    for interface, driver, mac, peer in (
        (b"0", b"driver: e1000e", b"525400123456", b"10.0.2.2"),
        (b"1", b"driver: virtio-net", b"525400123457", b"10.0.3.2"),
    ):
        prefix = b"cat /net/ether" + interface
        expect_line(shell, prefix + b"/addr", mac)
        expect_line(shell, prefix + b"/ifstats", driver)
        output = shell.command(b"ping -n 2 " + peer)
        if b"reply from " + peer not in output or b"2 sent, 2 received" not in output:
            raise RuntimeError(f"{driver.decode()} TX/RX failed on pSeries: {output!r}")


def measure_network(shell):
    latency = shell.command(b"ip/ping -n 100 -i 10 10.0.2.2", 45)
    samples = sorted(map(int, re.findall(rb"icmp_seq=\d+ time=(\d+) ms", latency)))
    if len(samples) != 100:
        raise RuntimeError(f"ICMP baseline received {len(samples)} of 100 replies")
    print(f"IPv4 ICMP RTT on QEMU user networking (100 samples): "
          f"p50 {samples[49]} ms, p95 {samples[94]} ms, p99 {samples[98]} ms", flush=True)

    payload = b"p" * (2 << 20)

    def send_payload(listener):
        with listener.accept()[0] as peer, peer.makefile("rb") as stream:
            peer.settimeout(25)
            if stream.read(len(b"baseline")) != b"baseline":
                raise RuntimeError("TCP baseline did not receive the guest request")
            start = time.monotonic()
            peer.sendall(payload)
            peer.shutdown(socket.SHUT_WR)
            return start

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(25)
        transfer = workers.submit(send_payload, listener)
        port = str(listener.getsockname()[1]).encode()
        result = shell.command(b"netcat -m baseline 10.0.2.2 " + port + b" | wc -c", 45)
        end = time.monotonic()
        if not re.search(rb"(?m)^ *" + str(len(payload)).encode() + rb" *\r?$", result):
            raise RuntimeError(f"TCP baseline byte count mismatch: {result!r}")
        elapsed = end - transfer.result()
    print(f"TCP host-to-guest receive (2 MiB, netcat | wc -c): {2 / elapsed:.2f} MiB/s", flush=True)


def check_network_recovery(shell, qmp):
    def usage():
        output = shell.command(b"cat /net/ipifc/stats")
        counters = re.findall(rb"(?m)^(?:Conversations|SocketBufferBytes): (\d+)$", output)
        if len(counters) != 2:
            raise RuntimeError(f"missing TCP resource counters: {output!r}")
        return tuple(map(int, counters))

    def wait_for(check, description):
        deadline = time.monotonic() + 10
        while not check():
            if time.monotonic() >= deadline:
                raise TimeoutError(description)
            time.sleep(0.1)

    wait_for_dhcp(shell)
    initial = usage()
    ping = b"ping -n 1 10.0.2.2"
    with socket.socket() as listener:
        port = str(listen_local(listener)).encode()
        shell.command(b"netcat -m hold 10.0.2.2 " + port + b" > /tmp/held-tcp &")
        with listener.accept()[0] as peer, peer.makefile("rb") as stream:
            peer.settimeout(10)
            if stream.read(4) != b"hold":
                raise RuntimeError("slow TCP peer did not receive the guest request")
            active = usage()
            if active[0] != initial[0] + 1 or active[1] <= initial[1]:
                raise RuntimeError(f"TCP socket reservation missing: {initial!r} to {active!r}")
            qmp.call("set_link", name="net0", up=False)
            start = time.monotonic()
            try:
                output = shell.command(ping)
                if b"1 sent, 0 received" not in output:
                    raise RuntimeError(f"QEMU link-down still delivered traffic: {output!r}")
                expect_line(shell, b"/bin/aux/procsmoke network-pending", b"network-pending-ok")
                expect_line(shell, b"wc -c </tmp/held-tcp", b"0")
                print(f"QEMU link-down and independent loopback Note after {time.monotonic() - start:.2f} s")
            finally:
                qmp.call("set_link", name="net0", up=True)
            wait_for(lambda: b"1 sent, 1 received" in shell.command(ping),
                     "ICMP did not recover after QEMU link-up")
            peer.sendall(b"slow-peer-resumed\n")
            peer.shutdown(socket.SHUT_WR)
            wait_for(lambda: b"slow-peer-resumed" in shell.command(b"cat /tmp/held-tcp").splitlines(),
                     "existing TCP flow did not resume")
    wait_for(lambda: usage() == initial, "TCP resource usage did not return to the initial level")
    shell.command(b"rm /tmp/held-tcp")


def check_network(shell, qmp):
    wait_for_dhcp(shell)
    expect_line(shell, b"/bin/aux/procsmoke network-connect-cancel", b"network-connect-cancel-ok")
    check_9p_mount(shell)
    for command, expected in (
        (b"cat /net/ether0/addr", b"525400123456"),
        (b"ls /net", b"esp"),
        (b"ndb/dnsquery localhost", b"localhost ip 127.0.0.1"),
        (b"ndb/csquery tcp!127.0.0.1!http", b"/net/tcp/clone 127.0.0.1!80"),
        (b"echo 'sys=net-local ip=127.0.0.1' > /net/ndb; ping -n 1 net-local", b"reply from 127.0.0.1"),
        (b"echo 'tcp=plan9-test port=8123' > /net/ndb; ndb/csquery tcp!127.0.0.1!plan9-test", b"/net/tcp/clone 127.0.0.1!8123"),
        (b"ip/traceroute -6 -a 1 -t 1 ::1", b"  1  ::1 "),
    ):
        output = shell.command(command).partition(b"\n")[2]
        if expected not in output:
            raise RuntimeError(f"{command!r} failed: {output!r}")
    for address in (b"127.0.0.1", b"::1", b"10.0.2.2", b"fec0::2"):
        family = b"-6 " if b":" in address else b""
        output = shell.command(b"ip/ping " + family + b"-n 1 " + address)
        if b"reply from " + address not in output or b"1 sent, 1 received" not in output:
            raise RuntimeError(f"ping {address.decode()} failed: {output!r}")
    output = shell.command(b"ping -q -i 20 -c 2 127.0.0.1")
    if b"2 sent, 2 received" not in output or b"reply from" in output:
        raise RuntimeError(f"repeated ping failed: {output!r}")
    measure_network(shell)

    def echo(server, stream):
        if stream:
            with server.accept()[0] as client:
                client.settimeout(10)
                with client.makefile("rb") as reader:
                    client.sendall(b"echo:" + reader.read(len(b"plan9-net")))
        else:
            message, peer = server.recvfrom(128)
            server.sendto(b"echo:" + message, peer)

    for stream in (True, False):
        protocol = "TCP" if stream else "UDP"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(10)
            if stream:
                server.listen(1)
            option = b"" if stream else b"-u "
            port = str(server.getsockname()[1]).encode()
            with ThreadPoolExecutor(max_workers=1) as workers:
                reply = workers.submit(echo, server, stream)
                output = shell.command(b"netcat " + option + b"-m plan9-net 10.0.2.2 " + port)
                if b"echo:plan9-net" not in output:
                    raise RuntimeError(f"{protocol} echo failed: {output!r}")
                reply.result()

    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    result = qmp.call("human-monitor-command", **{
        "command-line": f"hostfwd_add net0 tcp:127.0.0.1:{port}-:8123",
    })
    if result.strip():
        raise RuntimeError(result.strip())
    shell.send(b"netcat -l -m accepted '*' 8123")
    deadline = time.monotonic() + 4
    data = b""
    while not data and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                client.sendall(b"incoming")
                with client.makefile("rb") as reader:
                    data = reader.read(len(b"accepted"))
        except (ConnectionError, TimeoutError):
            time.sleep(0.05)
    output = shell.read_prompt(25)
    if data != b"accepted" or b"incoming" not in output:
        raise RuntimeError(f"TCP listen failed: {data!r}, guest output: {output!r}")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    result = qmp.call("human-monitor-command", **{
        "command-line": f"hostfwd_add net0 udp:127.0.0.1:{port}-:8124",
    })
    if result.strip():
        raise RuntimeError(result.strip())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
        for client, message in ((first, b"udp-first"), (second, b"udp-second")):
            shell.send(b"netcat -u -l -m datagram '*' 8124")
            client.settimeout(0.15)
            deadline = time.monotonic() + 4
            data = b""
            while time.monotonic() < deadline:
                client.sendto(message, ("127.0.0.1", port))
                try:
                    data, _ = client.recvfrom(128)
                    break
                except TimeoutError:
                    pass
            output = shell.read_prompt(25).partition(b"\n")[2]
            if data != b"datagram" or output.strip() != message:
                raise RuntimeError(f"UDP listen or port reuse failed: {data!r}, {output!r}")
        shell.send(b"netcat -u -l -H -n 2 '*' 8124")
        shell.read_until(UDP_HEADERS_READY, 10, "UDP headers listener")
        datagrams = ((first, b"header-first"), (second, b"header-second"))
        for client, message in datagrams:
            client.settimeout(5)
            client.sendto(message, ("127.0.0.1", port))
        for client, message in datagrams:
            reply, _ = client.recvfrom(128)
            if reply != message:
                raise RuntimeError(f"UDP headers reply for {message!r}: {reply!r}")
        output = shell.read_prompt(25)
        if output not in (b"header-firstheader-second", b"header-secondheader-first"):
            raise RuntimeError(f"UDP headers listener output: {output!r}")

    shell.send(b"snoopy -n 1 -t 0x0800 ether0")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        output = send_until_serial(
            lambda: client.sendto(b"capture", ("127.0.0.1", port)), shell.read_prompt)
    if b"IPv4 0x0800" not in output or b"proto=17" not in output:
        raise RuntimeError(f"snoopy failed: {output!r}")
    output = shell.command(b"ping -c 1 10.0.2.222")
    if b"1 sent, 0 received" not in output or b"ping: no replies" not in output:
        raise RuntimeError(f"ping timeout failed: {output!r}")
    return port


def send_until_serial(send, read):
    # The guest may take time to open the capture device under host load.
    deadline = time.monotonic() + 25
    while True:
        send()
        try:
            return read(min(0.2, max(0, deadline - time.monotonic())))
        except TimeoutError:
            if time.monotonic() >= deadline:
                raise


def checksum(packet):
    if len(packet) % 2:
        packet += b"\0"
    total = sum(word for word, in struct.iter_unpack("!H", packet))
    while total > 0xffff:
        total = (total >> 16) + (total & 0xffff)
    return total ^ 0xffff


def ipv4_packet(source, destination, protocol, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64,
                         protocol, 0, source, destination)
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def ipv6_packet(source, destination, protocol, payload, hop_limit=64):
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), protocol, hop_limit,
                       source, destination) + payload


def icmpv6_packet(source, destination, payload, hop_limit):
    pseudo = source + destination + struct.pack("!I3xB", len(payload), 58)
    digest = struct.pack("!H", checksum(pseudo + payload))
    return ipv6_packet(source, destination, 58, payload[:2] + digest + payload[4:], hop_limit)


def rudp_packet(source, destination, source_port, destination_port, sequence, generation, ack, ack_generation, data):
    body = struct.pack("!HHHHIIII", source_port, destination_port, 24 + len(data), 0,
                       sequence, generation, ack, ack_generation) + data
    digest = checksum(source + destination + struct.pack("!BBH", 0, 254, len(body)) + body)
    return ipv4_packet(source, destination, 254, body[:6] + struct.pack("!H", digest or 0xffff) + body[8:])


ESP_CIPHER_KEY = bytes(range(16))
ESP_AUTH_KEY = bytes(range(16, 32))
WIRE_MAC = bytes.fromhex("5254009a0001")
GUEST_MAC = bytes.fromhex("5254009a0002")
WIRE_V6 = "2001:db8:18::1"
GUEST_V6 = "2001:db8:18::2"


def aes(mode, key, data, iv=None, decrypt=False):
    command = ["openssl", "enc", f"-aes-128-{mode}", "-K", key.hex(), "-nopad"]
    if iv is not None:
        command += ["-iv", iv.hex()]
    if decrypt:
        command += ["-d"]
    result = subprocess.run(command, input=data, capture_output=True, timeout=5)
    if result.returncode:
        raise RuntimeError(f"OpenSSL AES failed: {result.stderr!r}")
    return result.stdout


def esp_tag(packet):
    derived = aes("ecb", ESP_AUTH_KEY, bytes([1]) * 16 + bytes([2]) * 16 + bytes([3]) * 16)
    working, complete, partial = derived[:16], derived[16:32], derived[32:]
    remainder = len(packet) % 16
    if remainder:
        packet += b"\x80" + bytes(15 - remainder)
    mask = partial if remainder else complete
    last = bytes(left ^ right for left, right in zip(packet[-16:], mask))
    return aes("cbc", working, packet[:-16] + last, bytes(16))[-16:-4]


def esp_packet(spi, sequence, data):
    padding = (-len(data) - 2) % 16
    plaintext = data + bytes(range(1, padding + 1)) + bytes([padding, 0])
    iv = os.urandom(16)
    packet = struct.pack("!II", spi, sequence) + iv + aes("cbc", ESP_CIPHER_KEY, plaintext, iv)
    return packet + esp_tag(packet)


def send_frame(link, lock, frame):
    with lock:
        link.sendall(struct.pack("!I", len(frame)) + frame)


def wire_peer(link, lock, esp_packets, raw_packets):
    mac = WIRE_MAC
    gateway = socket.inet_aton("198.18.0.1")
    target = socket.inet_aton("198.19.0.9")
    target_v6 = socket.inet_pton(socket.AF_INET6, WIRE_V6)
    reliable = set()
    with link.makefile("rb") as reader:
        while prefix := reader.read(4):
            if len(prefix) != 4:
                return
            length, = struct.unpack("!I", prefix)
            if length > 1518:
                raise RuntimeError(f"invalid QEMU frame length {length}")
            frame = reader.read(length)
            response = b""
            if len(frame) >= 42 and frame[12:14] == b"\x08\x06" and frame[20:22] == b"\0\1" and frame[38:42] == gateway:
                response = frame[6:12] + mac + b"\x08\x06" + frame[14:20] + b"\0\2" + mac + gateway + frame[22:32]
            if len(frame) >= 34 and frame[:6] == mac and frame[12:15] == b"\x08\x00\x45":
                packet = frame[14:14 + int.from_bytes(frame[16:18], "big")]
                source, destination = packet[12:16], packet[16:20]
                if packet[9] == 1 and len(packet) >= 28 and packet[20:22] == b"\x08\0":
                    if destination == target and packet[8] == 1:
                        sender = gateway
                        payload = b"\x0b\0\0\0\0\0\0\0" + packet[:28]
                    else:
                        sender = destination
                        payload = b"\0\0\0\0" + packet[24:]
                    payload = payload[:2] + struct.pack("!H", checksum(payload)) + payload[4:]
                    response = frame[6:12] + mac + b"\x08\x00" + ipv4_packet(sender, source, 1, payload)
                elif packet[9] == 17 and destination == gateway and packet[22:24] == b"\0\x35":
                    query = packet[28:]
                    question = query[12:]
                    record = question[-4:-2]
                    if question[:-4] == b"\x04wire\x07example\0" and record in (b"\0\1", b"\0\x1c"):
                        address = target if record == b"\0\1" else socket.inet_pton(socket.AF_INET6, "2001:db8::9")
                        body = query[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + question
                        body += b"\xc0\x0c" + record + struct.pack("!HIH", 1, 30, len(address)) + address
                        payload = b"\0\x35" + packet[20:22] + struct.pack("!HH", 8 + len(body), 0) + body
                        response = frame[6:12] + mac + b"\x08\x00" + ipv4_packet(gateway, source, 17, payload)
                elif packet[9] == 47 and packet[20:24] == b"\0\0\x08\x00" and destination == target:
                    payload = packet[20:24] + b"gre:" + packet[24:]
                    response = frame[6:12] + mac + b"\x08\x00" + ipv4_packet(target, source, 47, payload)
                elif packet[9] == 50 and destination == target:
                    esp_packets.put((4, packet[20:]))
                elif packet[9] == 253 and destination == target:
                    raw_packets.put(packet)
                elif packet[9] == 254 and destination == target and len(packet) >= 44:
                    sport, dport, length, _, seq, gen, _, _ = struct.unpack("!HHHHIIII", packet[20:44])
                    if length == len(packet) - 20 and dport == 8124 and seq == 1 and packet[44:] == b"plan9":
                        if checksum(source + destination + struct.pack("!BBH", 0, 254, length) + packet[20:]):
                            raise RuntimeError("RUDP request had an invalid checksum")
                        key = sport, gen
                        if key in reliable:
                            response = frame[6:12] + mac + b"\x08\x00" + rudp_packet(
                                target, source, dport, sport, 1, 123, seq, gen, b"rudp:retried")
                        reliable.add(key)
            if len(frame) >= 54 and frame[12:14] == b"\x86\xdd":
                source, destination = frame[22:38], frame[38:54]
                protocol = frame[20]
                payload = frame[54:54 + int.from_bytes(frame[18:20], "big")]
                if protocol == 58 and payload[:1] == b"\x87" and payload[8:24] == target_v6:
                    advertise = b"\x88\0\0\0\x60\0\0\0" + target_v6 + b"\x02\x01" + mac
                    response = frame[6:12] + mac + b"\x86\xdd" + icmpv6_packet(target_v6, source, advertise, 255)
                elif frame[:6] == mac and destination == target_v6:
                    if protocol == 58 and payload[:1] == b"\x80":
                        reply = b"\x81\0\0\0" + payload[4:]
                        response = frame[6:12] + mac + b"\x86\xdd" + icmpv6_packet(target_v6, source, reply, 64)
                    elif protocol == 50:
                        esp_packets.put((6, payload))
                    elif protocol == 253:
                        raw_packets.put(frame[14:54 + len(payload)])
                    elif protocol == 58 and payload[:2] == b"\x03\0":
                        raw_packets.put(frame[14:54 + len(payload)])
            if response:
                send_frame(link, lock, response)


def check_wire_network(shell, peer, lock, esp_packets, raw_packets, udp_port):
    for command, expected in (
        (b"cat /net/ether1/addr", b"5254009a0002"),
        (b"echo unbind > /net/ipifc/2/ctl; cat /net/ipifc/clone", b"2"),
        (b"echo bind ether /net/ether1 > /net/ipifc/2/ctl; cat /net/ipifc/2/status", b"mtu 1500 bound"),
        (b"echo static 198.18.0.2/24 > /net/ipifc/2/ctl; ipconfig", b"198.18.0.2/24"),
        (b"echo add 198.19.0.0/24 198.18.0.1 > /net/iproute; ipconfig routes", b"198.19.0.0/24 198.18.0.1 ether1"),
        (b"echo 'dns=198.18.0.1' > /net/ndb; ndb/dnsquery wire.example", b"wire.example ip 198.19.0.9"),
        (b"ndb/dnsquery wire.example ipv6", b"wire.example ipv6 2001:db8::9"),
        (b"ping -n 1 wire.example", b"reply from 198.19.0.9"),
        (b"ip/traceroute -a 1 -t 2 198.19.0.9", b"  1  198.18.0.1 "),
        (b"netcat -g -m plan9 198.19.0.9 2048", b"gre:plan9"),
        (b"netcat -r -m plan9 198.19.0.9 8124", b"rudp:retried"),
        (b"cat /net/arp", b"ether OK 198.18.0.1 5254009a0001"),
        (b"echo add ether 198.18.0.1 52:54:00:9a:00:11 > /net/arp; ping -n 1 198.18.0.1", b"1 sent, 0 received"),
        (b"echo add ether 198.18.0.1 5254009a0001 > /net/arp; ping -n 1 198.18.0.1", b"reply from 198.18.0.1"),
        (b"echo del 198.18.0.1 > /net/arp; ping -n 1 198.18.0.1", b"reply from 198.18.0.1"),
    ):
        output = shell.command(command).partition(b"\n")[2]
        if expected not in output or (b"traceroute" in command and b"  2  198.19.0.9 " not in output):
            raise RuntimeError(f"{command!r} failed: {output!r}")
    check_esp(shell, peer, lock, esp_packets)
    check_ipmux_output(shell, raw_packets, udp_port)
    if b"198.19.0.0/24" in shell.command(b"echo remove 198.19.0.0/24 > /net/iproute; ipconfig routes").partition(b"\n")[2]:
        raise RuntimeError("route removal left 198.19.0.0/24 installed")
    if b"ether OK" in shell.command(b"echo flush > /net/arp; cat /net/arp").partition(b"\n")[2]:
        raise RuntimeError("ARP flush left entries installed")

    def packet(destination, payload):
        return bytes.fromhex("5254009a00025254009a00010800") + ipv4_packet(
            socket.inet_aton("198.18.0.1"), socket.inet_aton(destination), 253, payload)

    shell.send(b"snoopy -n 1 -f 'proto=fd;data[0:1]=a000|ca00&ff00;iph[0]=45;ifc=198.18.0.2'")
    filtered = packet("198.18.0.2", b"\xca\xfe")
    output = send_until_serial(lambda: send_frame(peer, lock, filtered), shell.read_prompt)
    if b"ipmux 198.18.0.2 198.18.0.1 > 198.18.0.2 proto=253 ttl=64 22 bytes" not in output:
        raise RuntimeError(f"ipmux filter failed: {output!r}")

    shell.send(b"snoopy -n 1 -f 'proto=fd' -f 'proto=fd;data[0]=ca'")
    # snoopy opens both filters before reading the broader conversation.
    # Wait for its first sample before injecting a packet that matches both.
    packet_line = re.compile(rb"(?m)^ipmux 198\.18\.0\.2 198\.18\.0\.1 > 198\.18\.0\.2 "
                             rb"proto=253 ttl=64 23 bytes\r?\n")
    broad = packet("198.18.0.2", b"any")
    send_until_serial(lambda: send_frame(peer, lock, broad),
                      lambda timeout: shell.read_until(packet_line, timeout, "first ipmux conversation"))
    output = send_until_serial(lambda: send_frame(peer, lock, filtered), shell.read_prompt)
    if re.findall(rb"proto=253 ttl=64 (\d+) bytes", output) != [b"22"]:
        raise RuntimeError(f"overlapping ipmux filters chose the wrong conversation: {output!r}")

    output = shell.command(b"echo iprouting 1 > /net/ipifc/2/ctl; cat /net/ipifc/stats")
    if b"Forwarding: 1" not in output:
        raise RuntimeError(f"IPv4 forwarding could not be enabled: {output!r}")
    frame = packet("10.0.2.2", b"forward")
    shell.send(b"snoopy -n 1 -t 0x0800 ether0")
    output = send_until_serial(lambda: send_frame(peer, lock, frame), shell.read_prompt)
    if b"198.18.0.1 > 10.0.2.2 proto=253 ttl=63" not in output:
        raise RuntimeError(f"IPv4 forwarding failed: {output!r}")
    check_transit_queue(shell, peer, lock, packet("10.0.2.199", b"unresolved next hop"))
    check_ipv6_forwarding(shell, peer, lock, raw_packets)


def check_transit_queue(shell, peer, lock, frame):
    def stats():
        output = shell.command(b"cat /net/ipifc/stats").partition(b"\n")[2]
        values = dict(re.findall(rb"(?m)^(Transit\w+): (\d+)\r?$", output))
        if len(values) != 5:
            raise RuntimeError(f"missing transit queue counters: {output!r}")
        return {key: int(value) for key, value in values.items()}

    before = stats()
    for _ in range(96):
        send_frame(peer, lock, frame)
        time.sleep(0.015)
    limits = stats()
    if (limits[b"TransitRefused"] <= before[b"TransitRefused"]
            or not 0 < limits[b"TransitPackets"] <= 32
            or not 0 < limits[b"TransitBytes"] <= limits[b"TransitByteLimit"]
            or limits[b"TransitByteLimit"] != 48000):
        raise RuntimeError(f"transit queue did not apply its budget: {limits!r}")

    deadline = time.monotonic() + 8
    while True:
        current = stats()
        if current[b"TransitPackets"] == current[b"TransitBytes"] == 0:
            if current[b"TransitExpired"] <= before[b"TransitExpired"]:
                raise RuntimeError(f"transit queue drained without expiration: {current!r}")
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"transit queue did not release expired packets: {current!r}")
        time.sleep(0.1)


def forwarded_count(shell):
    output = shell.command(b"cat /net/ipifc/stats").partition(b"\n")[2]
    match = re.search(rb"ForwDatagrams: (\d+)\n", output)
    if not match:
        raise RuntimeError(f"missing forwarding counter: {output!r}")
    return int(match[1])


def check_ipv6_forwarding(shell, peer, lock, raw_packets):
    source = socket.inet_pton(socket.AF_INET6, WIRE_V6)
    target = socket.inet_pton(socket.AF_INET6, "fec0::2")
    ethernet = GUEST_MAC + WIRE_MAC + b"\x86\xdd"
    packet = ipv6_packet(source, target, 253, b"ipv6 forward")
    before = forwarded_count(shell)
    send_frame(peer, lock, ethernet + packet)
    deadline = time.monotonic() + 5
    while forwarded_count(shell) == before:
        if time.monotonic() >= deadline:
            raise RuntimeError("IPv6 forwarding failed to resolve the next hop")
        time.sleep(0.1)

    shell.send(b"snoopy -n 1 -t 0x86dd ether0")
    output = send_until_serial(lambda: send_frame(peer, lock, ethernet + packet), shell.read_prompt)
    if f"{WIRE_V6} > fec0::2 proto=253 hop=63".encode() not in output:
        raise RuntimeError(f"IPv6 forwarding hop limit failed: {output!r}")

    expired = ipv6_packet(source, target, 253, b"expired", hop_limit=1)
    send_frame(peer, lock, ethernet + expired)
    try:
        reply = raw_packets.get(timeout=5)
    except Empty as error:
        raise RuntimeError("IPv6 forwarding did not return Time Exceeded") from error
    pseudo = reply[8:40] + struct.pack("!I3xB", len(reply) - 40, 58)
    if reply[24:40] != source or reply[40:42] != b"\x03\0" or reply[48:] != expired or checksum(pseudo + reply[40:]):
        raise RuntimeError(f"invalid ICMPv6 Time Exceeded: {reply.hex()}")

    output = shell.command(b"echo iprouting 0 > /net/ipifc/2/ctl; cat /net/ipifc/stats")
    if b"Forwarding: 0" not in output:
        raise RuntimeError(f"forwarding could not be disabled: {output!r}")
    before = forwarded_count(shell)
    send_frame(peer, lock, ethernet + packet)
    time.sleep(0.3)
    if forwarded_count(shell) != before:
        raise RuntimeError("IPv6 forwarding continued after iprouting 0")


def check_ipmux_output(shell, raw_packets, udp_port):
    packets = (
        ipv4_packet(socket.inet_aton("198.18.0.2"), socket.inet_aton("198.19.0.9"), 253, b"ipmux4"),
        ipv6_packet(socket.inet_pton(socket.AF_INET6, GUEST_V6),
                    socket.inet_pton(socket.AF_INET6, WIRE_V6), 253, b"ipmux6"),
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        for packet in packets:
            shell.send(b"netcat -u -l -H '*' 8124 > /tmp/ipmux-packet")
            shell.read_until(UDP_HEADERS_READY, 10, "UDP packet upload listener")
            client.sendto(packet, ("127.0.0.1", udp_port))
            if client.recvfrom(1500)[0] != packet:
                raise RuntimeError("UDP packet upload echo mismatch")
            shell.read_prompt(25)
            output = shell.command(b"netcat -I /tmp/ipmux-packet")
            try:
                sent = raw_packets.get(timeout=5)
            except Empty as error:
                raise RuntimeError(f"no ipmux packet sent: {output!r}") from error
            if sent != packet:
                raise RuntimeError(f"ipmux packet mismatch: {sent.hex()} != {packet.hex()}")
    shell.command(b"rm /tmp/ipmux-packet")


def check_esp(shell, peer, lock, esp_packets):
    check_esp_family(shell, peer, lock, esp_packets, 4, "198.19.0.9", "198.18.0.2")
    command = f"echo add {GUEST_V6}/64 > /net/ipifc/2/ctl; ping -6 -n 1 {WIRE_V6}"
    output = shell.command(command.encode()).partition(b"\n")[2]
    if f"reply from {WIRE_V6}".encode() not in output:
        raise RuntimeError(f"ESP IPv6 peer did not answer Neighbor Discovery or ping: {output!r}")
    check_esp_family(shell, peer, lock, esp_packets, 6, WIRE_V6, GUEST_V6)


def check_esp_family(shell, peer, lock, esp_packets, family, target, guest):
    keys = f"'esp aes_128_cbc {ESP_CIPHER_KEY.hex()}' 'ah aes_xcbc_mac_96 {ESP_AUTH_KEY.hex()}'"
    settings = f"printf '%s\\n%s\\n%s\\n' {keys} 'ivseed {os.urandom(16).hex()}' > /tmp/espkeys"
    output = shell.command(settings.encode()).partition(b"\n")[2]
    if output.strip():
        raise RuntimeError(f"ESP key setup failed: {output!r}")
    command = f"netcat -E /tmp/espkeys -m esp:out {target} 270544960"
    output = shell.command(command.encode()).partition(b"\n")[2]
    if output.strip():
        raise RuntimeError(f"ESP send failed: {output!r}")
    try:
        version, packet = esp_packets.get(timeout=5)
    except Empty as error:
        raise RuntimeError("ESP packet not seen on the wire") from error
    if version != family or packet[:8] != struct.pack("!II", 270544960, 1) or packet[-12:] != esp_tag(packet[:-12]):
        raise RuntimeError("ESP outbound SPI, sequence or authentication tag is invalid")
    if aes("cbc", ESP_CIPHER_KEY, packet[24:-12], packet[8:24], decrypt=True) != b"esp:out\x01\x02\x03\x04\x05\x06\x07\x07\x00":
        raise RuntimeError("ESP ciphertext did not decrypt to the guest payload")

    shell.command(f"printf '%s\\n%s\\n' {keys} > /tmp/espkeys".encode())
    shell.send(f"netcat -E /tmp/espkeys -n 2 {target} '*'".encode())
    shell.read_until(re.compile(re.escape(f"ESP listening on {guest}!".encode())), 10, "ESP receive association")
    spi = int(shell.read_until(re.compile(rb"\n"), 5, "ESP receive SPI").strip())
    first = esp_packet(spi, 1, b"esp:first\n")
    invalid = esp_packet(spi, 2, b"esp:invalid\n")
    second = esp_packet(spi, 2, b"esp:second\n")
    wrong_spi = esp_packet(spi + 1, 1, b"esp:wrong-spi\n")
    for payload in (wrong_spi, invalid[:-1] + bytes([invalid[-1] ^ 1]), first, first, second):
        if family == 4:
            packet = b"\x08\x00" + ipv4_packet(socket.inet_aton(target), socket.inet_aton(guest), 50, payload)
        else:
            packet = b"\x86\xdd" + ipv6_packet(socket.inet_pton(socket.AF_INET6, target),
                                                socket.inet_pton(socket.AF_INET6, guest), 50, payload)
        send_frame(peer, lock, GUEST_MAC + WIRE_MAC + packet)
    output = shell.read_prompt(15)
    if output.splitlines() != [b"esp:first", b"esp:second"]:
        raise RuntimeError(f"ESP receive, integrity or replay filtering failed: {output!r}")
    shell.command(b"rm /tmp/espkeys")


def check_ahci_storage(qemu, log, directory):
    command = qemu + ["-device", "ich9-ahci,id=sata0", "-device", "ich9-ahci,id=sata1"]
    images = []
    for index, bus in enumerate(("sata0.0", "sata0.1", "sata1.0")):
        image = Path(directory) / f"sata{index}.img"
        with image.open("wb") as disk:
            disk.truncate(16 * 1024 * 1024)
        images.append(image)
        command += ["-drive", f"if=none,id=disk{index},file={image},format=raw,cache=directsync",
                    "-device", f"ide-hd,bus={bus},drive=disk{index},serial=plan9-sata-{index}"]
    with selectors.DefaultSelector() as selector, subprocess.Popen(command, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        try:
            shell = SerialShell(process, selector, log)
            shell.read_prompt(90)
            units = sorted(set(re.findall(rb"/dev/sd/sd\d+", shell.command(b"ls /dev/sd"))))
            if len(units) != len(images):
                raise RuntimeError(f"expected three SATA disks, found {units!r}")
            for index, unit in enumerate(units):
                start = str(16000 + 32 * index).encode()
                end = str(16016 + 32 * index).encode()
                expect_line(shell, b"echo part sdtest " + start + b" " + end + b" > " + unit + b"/ctl && echo partition-ok",
                            b"partition-ok")
                expect_line(shell, b"/bin/aux/procsmoke sd-io " + unit + b"/raw " + unit + b"/sdtest " + start,
                            b"sd-io-stress-ok", 120)
        finally:
            process.kill()
            process.wait()
    for image in images:
        with image.open("rb") as disk:
            guards = []
            for index in range(len(images)):
                disk.seek((15999 + 32 * index) * 512)
                guards.append(disk.read(512) == bytes([0x9d]) * 512)
            if sum(guards) != 1:
                raise RuntimeError(f"SATA disk {image.name} did not preserve independent writes: {guards!r}")


def checkpoint_drive(arch, image, unit=0, logical_block_size=512):
    if arch in ("ppc32", "sparc64"):
        return ["-drive", f"if=ide,index={unit},file={image},format=raw,cache=writeback"]
    name = f"p9checkpoint{unit}"
    return ["-drive", f"if=none,id={name},file={image},format=raw,cache=writeback",
            "-device", f"nvme,drive={name},serial=plan9-root-{unit},"
                       f"logical_block_size={logical_block_size},physical_block_size={logical_block_size}"]


FAT32_CODE_PAGE_NAMES = {
    # Use bytes that differ from CP437, including the CP858 euro slot.
    **dict.fromkeys(("cp720", "cp737", "cp775", "cp852", "cp855", "cp857", "cp860",
                     "cp861", "cp863", "cp864", "cp865", "cp866", "cp869"), b"N\x9dRD.DOC"),
    "cp858": b"C\xd5ST.DOC",
    "cp862": b"H\x80LE.DOC",
    "cp874": b"T\xa1ST.DOC",
    "cp932": b"\x95\x97.DOC",
    "cp936": b"\xd6\xd0\xce\xc4.DOC",
    "cp949": b"\xc7\xd1\xb1\xdb.DOC",
    "cp950": b"\xc1\x63\xc5\xe9.DOC",
}

# These OEM mappings are not all supplied by Python's codecs.
FAT32_EXTRA_CODE_PAGE_NAMES = {
    "cp848": (b"R\xf2ST.DOC", "RҐST.DOC"),
    "cp851": (b"N\x9dRD.DOC", "NέRD.DOC"),
    "cp1006": (b"T\xa1ST.DOC", "T۰ST.DOC"),
    "cp1046": (b"N\x9dRD.DOC", "NﻸRD.DOC"),
    "cp770": (b"N\x9dRD.DOC", "N„RD.DOC"),
    "cp771": (b"R\xf2ST.DOC", "RĖST.DOC"),
    "cp772": (b"C\xd5ST.DOC", "CšST.DOC"),
    "cp773": (b"N\x9dRD.DOC", "NØRD.DOC"),
    "cp774": (b"C\xd5ST.DOC", "CšST.DOC"),
    "cp856": (b"H\x80LE.DOC", "HאLE.DOC"),
    "cp867": (b"B\xadTA.DOC", "B€TA.DOC"),
    "cp868": (b"N\x9dRD.DOC", "NﺟRD.DOC"),
    "cp1125": (b"R\xf2ST.DOC", "RҐST.DOC"),
    "cp1133": (b"T\xa1ST.DOC", "TກST.DOC"),
    "cp1161": (b"E\xfdST.DOC", "E¬ST.DOC"),
    "cp1162": (b"H\x80LE.DOC", "H€LE.DOC"),
}


def seed_fat32_oem_names(image, source):
    names = {
        b"RESUME  TEX": b"R\x90SUM\x90  T\x90X",
        b"NORD    DOC": b"N\x9dRD    DOC",
        b"CUST    DOC": b"C\xd5ST    DOC",
        b"HALE    DOC": b"H\x80LE    DOC",
        b"TAST    DOC": b"T\xa1ST    DOC",
        b"REST    DOC": b"R\xf2ST    DOC",
        b"BETA    DOC": b"B\xadTA    DOC",
        b"EAST    DOC": b"E\xfdST    DOC",
        b"JP      DOC": b"\x95\x97      DOC",
        b"CN      DOC": b"\xd6\xd0\xce\xc4    DOC",
        b"KR      DOC": b"\xc7\xd1\xb1\xdb    DOC",
        b"TW      DOC": b"\xc1\x63\xc5\xe9    DOC",
    }
    for name in names:
        path = name[:8].strip().decode("ascii") + "." + name[8:].decode("ascii")
        subprocess.run(["mcopy", "-i", image, source, "::/" + path], check=True)
    # Write OEM short names directly so the fixture is independent of the host locale.
    with image.open("r+b") as disk:
        bpb = disk.read(512)
        sector_size, cluster_sectors, reserved, fats = struct.unpack_from("<HBHB", bpb, 11)
        fat_sectors, root = struct.unpack_from("<I4xI", bpb, 36)
        root_offset = (reserved + fats * fat_sectors + (root - 2) * cluster_sectors) * sector_size
        disk.seek(root_offset)
        entries = disk.read(cluster_sectors * sector_size)
        for offset in range(0, len(entries), 32):
            replacement = names.pop(entries[offset:offset + 11], None)
            if replacement is not None:
                disk.seek(root_offset + offset)
                disk.write(replacement)
        if names:
            raise RuntimeError(f"FAT32: short-name fixtures missing from root directory: {names!r}")


def seed_ext4_recovery(image, source, checksum_version, block_size):
    mkfs = ["mkfs.ext4", "-q", "-F", "-b", str(block_size), "-d", source]
    if checksum_version == 1:
        # debugfs chooses the legacy journal checksum on volumes without metadata_csum.
        mkfs += ["-O", "^metadata_csum_seed,^metadata_csum,^orphan_file"]
    subprocess.run([*mkfs, image], check=True)
    with image.open("rb") as disk:
        disk.seek(1024 + 92)
        feature_compat, = struct.unpack("<I", disk.read(4))
    with tempfile.TemporaryDirectory(dir=image.parent) as scratch:
        scratch = Path(scratch)
        (scratch / "before").write_bytes(b"ext4-before\n")
        committed = b"ext4-replay\n".ljust(block_size, b"\0")
        (scratch / "committed").write_bytes(committed * 2)
        (scratch / "uncommitted").write_bytes(b"ext4-abort!\n".ljust(block_size, b"\0"))
        debugfs = ["debugfs", "-w", image.resolve()]
        blocks = {}
        for name in ("visible", "revoked"):
            path = f"/{name}"
            subprocess.run([*debugfs, "-R", f"write before {path}"], cwd=scratch, check=True)
            block = subprocess.check_output(["debugfs", "-R", f"bmap {path} 0", image], text=True)
            blocks[name] = int(block)
            if blocks[name] <= 0:
                raise RuntimeError(f"EXT4: no data block allocated for {path}")
        if checksum_version == 1:
            # debugfs includes revoke blocks in its v1 CRC, unlike Linux's recovery
            # path. Use two committed descriptors to exercise the CRC reset.
            (scratch / "before-block").write_bytes(b"ext4-before\n".ljust(block_size, b"\0"))
            start = (f"journal_open -c\n"
                     f"journal_write -b {blocks['visible']} before-block\n"
                     f"journal_write -b {blocks['visible']} committed\n")
        else:
            journal_open = f"journal_open -c -v {checksum_version}" if checksum_version else "journal_open"
            start = (f"{journal_open}\n"
                     f"journal_write -b {blocks['visible']},{blocks['revoked']} committed\n"
                     f"journal_write -r {blocks['revoked']}\n")
        commands = (
            start +
            f"journal_write -c -b {blocks['visible']} uncommitted\n"
            "journal_close\n"
        )
        if feature_compat & 0x1000:  # EXT4_FEATURE_COMPAT_ORPHAN_FILE
            commands += "feature orphan_present\n"
        (scratch / "journal.commands").write_text(commands, encoding="ascii")
        subprocess.run([*debugfs, "-f", "journal.commands"], cwd=scratch, check=True)


def check_filesystem_images(arch, qemu, log, directory, fat32_stress_seconds=None):
    directory = Path(directory)
    source = directory / "source"
    nested = source / "nested"
    nested.mkdir(parents=True)
    (nested / "message").write_text("filesystem-image-ok\n", encoding="ascii")
    # Separate written blocks force an EXT4 extent index. The last marker also
    # lies beyond the direct UFS block pointers with makefs's default geometry.
    with (nested / "distributed").open("wb") as file:
        for index in range(8):
            file.seek(index * 16 * 1024)
            file.write(b"\n")
        file.seek(256 * 1024)
        file.write(b"\ndistributed-read-ok\n")
    makefs = os.environ.get("PLAN9_MAKEFS", "makefs")
    journals = {"ext4-journal-v3": (3, 4096), "ext4-journal-v2": (2, 1024),
                "ext4-journal-v1": (1, 4096),
                "ext4-journal-plain": (None, 4096)}
    formats = ("ext4", *journals, "fat32", "ntfs", "ufs1-le", "ufs1-be", "ufs2-le", "ufs2-be")
    for kind in formats:
        image = directory / (kind + ".img")
        if kind.startswith("ufs"):
            version, endian = kind.removeprefix("ufs").split("-")
            subprocess.run([makefs, "-t", "ffs", "-o", "version=" + version,
                            "-B", endian, "-s", "8m", image, source], check=True)
        else:
            with image.open("xb") as disk:
                disk.truncate(64 * 1024 * 1024)
            if kind == "ext4":
                subprocess.run(["mkfs.ext4", "-q", "-F", "-d", source, image], check=True)
                # A signature in EXT4's reserved boot area must not be mistaken for FAT.
                with image.open("r+b") as disk:
                    disk.seek(510)
                    disk.write(bytes((0x55, 0xAA)))
            elif kind in journals:
                seed_ext4_recovery(image, source, *journals[kind])
            elif kind == "fat32":
                subprocess.run(["mkfs.fat", "-F", "32", image], check=True)
                subprocess.run(["mmd", "-i", image, "::/nested"], check=True)
                subprocess.run(["mcopy", "-i", image, nested / "message", "::/nested/"], check=True)
                seed_fat32_oem_names(image, nested / "message")
            else:
                subprocess.run(["mkfs.ntfs", "-F", "-Q", image], check=True)
                # ntfscp cannot create directories. Use a distinct file at the root.
                subprocess.run(["ntfscp", image, nested / "message", "/message"], check=True)
                subprocess.run(["ntfscp", image, nested / "distributed", "/distributed"], check=True)
        command = qemu + checkpoint_drive(arch, image)
        with selectors.DefaultSelector() as selector, subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT) as process:
            try:
                shell = SerialShell(process, selector, log)
                shell.read_prompt(90)
                # UEFI may probe FAT and change its dirty bit before the kernel starts.
                with image.open("rb") as disk:
                    before = file_digest(disk, "sha256").digest()
                units = sorted(set(re.findall(rb"/dev/sd/sd(\d+)", shell.command(b"ls /dev/sd"))))
                if len(units) != 1:
                    raise RuntimeError(f"{kind}: expected one data disk, found {units!r}")
                device = b"'#f/sd" + units[0] + b"'"
                expect_line(shell, b"mkdir /tmp/fs-image && bind " + device + b" /tmp/fs-image && echo bound", b"bound")
                path = b"/tmp/fs-image/message" if kind == "ntfs" else b"/tmp/fs-image/nested/message"
                expect_line(shell, b"cat " + path, b"filesystem-image-ok")
                if kind in journals:
                    expect_line(shell, b"cat /tmp/fs-image/visible", b"ext4-replay")
                    expect_line(shell, b"cat /tmp/fs-image/revoked", b"ext4-before")
                if kind == "fat32":
                    expect_line(shell, "cat /tmp/fs-image/résumé.téx".encode(), b"filesystem-image-ok")
                if kind in ("ext4", "ntfs") or kind.startswith("ufs"):
                    distributed = b"/tmp/fs-image/distributed" if kind == "ntfs" else b"/tmp/fs-image/nested/distributed"
                    expect_line(shell, b"/bin/aux/procsmoke fs-image-tail " + distributed,
                                b"distributed-read-ok")
                expect_line(shell, b"! echo unsafe > " + path + b" && echo read-only", b"read-only")
                expect_line(shell, b"unmount /tmp/fs-image && rmdir /tmp/fs-image && echo detached", b"detached")
                if kind == "ext4":
                    check_ext4_service(shell)
            finally:
                process.kill()
                process.wait()
        with image.open("rb") as disk:
            if file_digest(disk, "sha256").digest() != before:
                raise RuntimeError(f"{kind}: disk changed after a read-only mount")
        print(f"{arch}: {kind} lookup, data read and read-only image passed", flush=True)
        if kind == "fat32":
            check_fat32_writes(arch, qemu, log, image, fat32_stress_seconds)
            check_fat32_code_pages(arch, qemu, log, image)


def check_fat32_code_pages(arch, qemu, log, image):
    command = qemu + checkpoint_drive(arch, image)
    # Each boot gets a fresh mount cache, which fixes the code page per disk.
    names = {
        code_page: (oem_name, oem_name.decode(code_page))
        for code_page, oem_name in FAT32_CODE_PAGE_NAMES.items()
    }
    for code_page, (oem_name, decoded) in (names | FAT32_EXTRA_CODE_PAGE_NAMES).items():
        with selectors.DefaultSelector() as selector, subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT) as process:
            try:
                shell = SerialShell(process, selector, log)
                shell.read_prompt(90)
                units = sorted(set(re.findall(rb"/dev/sd/sd(\d+)", shell.command(b"ls /dev/sd"))))
                if len(units) != 1:
                    raise RuntimeError(f"FAT32: expected one data disk, found {units!r}")
                device = b"'#fsd" + units[0] + b"," + code_page.encode() + b"'"
                expect_line(shell, b"mkdir /tmp/fs-image && bind " + device +
                            b" /tmp/fs-image && echo bound", b"bound")
                short_name = decoded.encode()
                expect_line(shell, b"cat '/tmp/fs-image/" + short_name + b"'", b"filesystem-image-ok")
                wrong_name = oem_name.decode("cp437").encode()
                expect_line(shell, b"! test -e '/tmp/fs-image/" + wrong_name + b"' && echo wrong-page-hidden",
                            b"wrong-page-hidden")
                expect_line(shell, b"unmount /tmp/fs-image && echo detached", b"detached")
            finally:
                process.kill()
                process.wait()
        print(f"{arch}: FAT32 {code_page.upper()} short-name lookup passed", flush=True)


def check_fat32_stress(shell, arch, seconds):
    expect_line(shell, b"mkdir /tmp/fs-image/from /tmp/fs-image/to && echo started", b"started")
    expect_line(shell, b"fn fatwork { for(j in 1 2 3 4 5) { "
                b"echo $j > /tmp/fs-image/from/w$1 || exit create; "
                b"mv /tmp/fs-image/from/w$1 /tmp/fs-image/to/w$1 || exit move; "
                b"x=`{cat /tmp/fs-image/to/w$1}; ~ $x $j || exit verify; "
                b"rm /tmp/fs-image/to/w$1 || exit remove }; echo ok }; echo defined", b"defined")
    start = time.monotonic()
    rounds = 0
    while time.monotonic() - start < seconds:
        expect_line(shell, b"fatwork 0 & w0=$apid; fatwork 1 & w1=$apid; "
                    b"fatwork 2 & w2=$apid; fatwork 3 & w3=$apid; "
                    b"wait $w0 && wait $w1 && wait $w2 && wait $w3 && echo round-done", b"round-done", 90)
        rounds += 1
    expect_line(shell, b"ls /tmp/fs-image/from | wc -l", b"0")
    expect_line(shell, b"ls /tmp/fs-image/to | wc -l", b"0")
    expect_line(shell, b"rmdir /tmp/fs-image/from /tmp/fs-image/to && echo cleaned", b"cleaned")
    print(f"{arch}: four FAT32 workers completed {rounds * 20} create/move/read/remove cycles "
          f"in {time.monotonic() - start:.1f} seconds", flush=True)


def check_fat32_writes(arch, qemu, log, image, stress_seconds=None):
    command = qemu + checkpoint_drive(arch, image)
    original = b"'/tmp/fs-image/nested/directory with a long name'"
    moved = b"'/tmp/fs-image/moved long directory'"
    name = b"'/tmp/fs-image/moved long directory/Renamed file.bin'"
    for reboot in (False, True):
        with selectors.DefaultSelector() as selector, subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT) as process:
            try:
                shell = SerialShell(process, selector, log)
                shell.read_prompt(90)
                units = sorted(set(re.findall(rb"/dev/sd/sd(\d+)", shell.command(b"ls /dev/sd"))))
                if len(units) != 1:
                    raise RuntimeError(f"FAT32: expected one writable disk, found {units!r}")
                sd = b"sd" + units[0]
                expect_line(shell, b"mkdir /tmp/fs-image && bind -c '#f" + sd + b",rw,cp850' /tmp/fs-image && echo bound", b"bound")
                expect_line(shell, "cat /tmp/fs-image/nørd.doc".encode(), b"filesystem-image-ok")
                expect_line(shell, b"! bind '#f" + sd + b",cp437' /tmp/fs-image && echo code-page-conflict",
                            b"code-page-conflict")
                if not reboot:
                    expect_line(shell, b"/bin/aux/procsmoke fat32-write /dev/sd/" + sd + b"/raw", b"fat32-write-ok", 90)
                    expect_line(shell, b"/bin/aux/procsmoke file-segments /tmp/fs-image/segmap.bin",
                                b"file-segments-ok", 90)
                    expect_line(shell, b"rm /tmp/fs-image/nested/scratch/out && "
                                b"rmdir /tmp/fs-image/nested/scratch && echo removed", b"removed")
                    expect_line(shell, b"for(i in 1 2 3 4 5 6 7 8 9 10 11 12) { "
                                b"echo $i > /tmp/fs-image/nested/'long entry number '^$i }; "
                                b"cat /tmp/fs-image/nested/'long entry number 12'", b"12", 90)
                    expect_line(shell, b"cp /bin/echo /tmp/fs-image/echo.elf && echo elf-copied", b"elf-copied", 90)
                    expect_line(shell, b"echo moved-file-ok > /tmp/fs-image/nested/source; "
                                b"! mv /tmp/fs-image/nested/source /tmp/fs-image/nested/message && "
                                b"cat /tmp/fs-image/nested/source && cat /tmp/fs-image/nested/message",
                                b"moved-file-ok")
                    expect_line(shell, b"cat /tmp/fs-image/nested/message", b"filesystem-image-ok")
                    expect_line(shell, b"! mv " + original + b" " + original + b"/cycle && echo cycle-rejected",
                                b"cycle-rejected")
                    expect_line(shell, b"mv /tmp/fs-image/nested/source /tmp/fs-image/'moved file' && "
                                b"mv " + original + b" " + moved + b" && echo moved", b"moved")
                expect_line(shell, b"! test -e " + original + b" && "
                            b"! test -e /tmp/fs-image/nested/source && echo source-removed", b"source-removed")
                expect_line(shell, b"cat /tmp/fs-image/'moved file'", b"moved-file-ok")
                expect_line(shell, b"cat " + name, b"fat32-guest-write-ok")
                expect_line(shell, b"! echo unsafe > " + name + b" && echo read-only", b"read-only")
                expect_line(shell, b"/tmp/fs-image/echo.elf fat32-exec-ok", b"fat32-exec-ok")
                expect_line(shell, b"cat /tmp/fs-image/nested/'long entry number 12'", b"12")
                expect_line(shell, b"ls /tmp/fs-image/nested", b"/tmp/fs-image/nested/long entry number 12")
                expect_line(shell, b"ls " + moved, name[1:-1])
                if not reboot and stress_seconds is not None:
                    check_fat32_stress(shell, arch, stress_seconds)
                expect_line(shell, b"unmount /tmp/fs-image && echo detached", b"detached")
                expect_line(shell, b"bind -c '#f" + sd + b",noexec' /tmp/fs-image && "
                            b"! /tmp/fs-image/echo.elf forbidden && echo execution-denied", b"execution-denied")
                expect_line(shell, b"! mv /tmp/fs-image/'moved file' /tmp/fs-image/nested/denied && "
                            b"cat /tmp/fs-image/'moved file'", b"moved-file-ok")
                expect_line(shell, "cat /tmp/fs-image/nørd.doc".encode(), b"filesystem-image-ok")
                expect_line(shell, b"cat " + name, b"fat32-guest-write-ok")
            finally:
                process.kill()
                process.wait()
        subprocess.run(["fsck.fat", "-n", image], check=True)

    contents = subprocess.check_output(["mtype", "-i", image,
        "::/moved long directory/Renamed file.bin"])
    if contents != b"fat32-guest-write-ok\n":
        raise RuntimeError(f"FAT32: host could not read the guest's data: {contents!r}")
    moved_contents = subprocess.check_output(["mtype", "-i", image, "::/moved file"])
    if moved_contents != b"moved-file-ok\n":
        raise RuntimeError(f"FAT32: host could not read the moved file: {moved_contents!r}")
    mapped_contents = subprocess.check_output(["mtype", "-i", image, "::/segmap.bin"])
    if mapped_contents != b"\0" * (8192 if arch == "sparc64" else PAGE) + b"y":
        raise RuntimeError("FAT32: shared file mapping did not write back the final byte on detach")
    print(f"{arch}: FAT32 reads, writes, cross-directory moves, CP850, permissions, ELF execution and reboot passed", flush=True)


def with_ssh_forward(qemu):
    qemu = qemu.copy()
    for index, option in enumerate(qemu[:-1]):
        if option == "-netdev" and qemu[index + 1].startswith("user,"):
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            qemu[index + 1] += f",hostfwd=tcp:127.0.0.1:{port}-:22"
            return qemu, port
    raise RuntimeError("the SSHD root workload requires a QEMU user-mode network")


@contextmanager
def root_workload_ssh_session(shell, directory, port):
    identity = Path(directory) / "workload-client"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity], check=True)
    public_key = identity.with_suffix(".pub").read_bytes().split()
    key_file = b"/etc/ssh/authorized_keys/glenda"
    expect_line(shell, b"mkdir -p /etc/ssh/authorized_keys && chmod 755 /etc/ssh/authorized_keys && "
                b"echo " + b" ".join(public_key[:2]) + b" > " + key_file +
                b" && chmod 600 " + key_file + b" && echo ssh-client-key-installed",
                b"ssh-client-key-installed")
    output = shell.command(b"/usr/sbin/sshd -K")
    host_key = re.search(rb"(?m)^ssh-ed25519 [A-Za-z0-9+/=]+$", output)
    if host_key is None:
        raise RuntimeError(f"could not read the guest SSH host key: {output!r}")
    known_hosts = Path(directory) / "workload-known-hosts"
    known_hosts.write_bytes(f"[127.0.0.1]:{port} ".encode() + host_key[0] + b"\n")
    expect_line(shell, b"rc-service sshd start && rc-service sshd status", b"sshd is started", 45)
    ssh = ["ssh", "-F", "/dev/null", "-T", "-p", str(port), "-i", identity,
           "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15",
           "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
           "glenda@127.0.0.1", "/bin/cat"]

    def check_new_connection(message):
        reply = subprocess.run(ssh, input=message, capture_output=True, timeout=30)
        if reply.returncode != 0 or reply.stdout != message:
            raise RuntimeError(f"replacement SSH listener failed to echo {message!r}: "
                               f"status {reply.returncode}, {reply.stdout!r}, {reply.stderr!r}")

    with subprocess.Popen(ssh, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client, \
            selectors.DefaultSelector() as selector:
        try:
            selector.register(client.stdout, selectors.EVENT_READ)

            def exchange(message):
                client.stdin.write(message)
                client.stdin.flush()
                deadline = time.monotonic() + 30
                reply = b""
                while len(reply) < len(message):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError(f"SSH echo timed out for {message!r}, received {reply!r}")
                    chunk = os.read(client.stdout.fileno(), len(message) - len(reply))
                    if not chunk:
                        raise RuntimeError(f"SSH echo connection closed after receiving {reply!r}")
                    reply += chunk
                if reply != message:
                    raise RuntimeError(f"wrong SSH echo for {message!r}: {reply!r}")

            exchange(b"ssh-session-before-pid1-recovery\n")
            yield exchange, check_new_connection
            client.stdin.close()
            if client.wait(timeout=15):
                raise RuntimeError(f"SSH echo command exited with status {client.returncode}")
        finally:
            if client.poll() is None:
                client.kill()
                client.wait(timeout=5)
    expect_line(shell, b"rm " + key_file + b" && echo ssh-client-key-removed", b"ssh-client-key-removed")


def check_repeated_init_pressure(shell, memory_mib, round_number):
    command = f"/bin/aux/procsmoke init-recovery-pressure {memory_mib}".encode()
    recovered = b"[init] PID 1 recovered from boot image"
    deferred = b"[init] PID 1 recovery lacks pages; retrying"
    for trial in range(1, 4):
        output = shell.command(command, 120).partition(b"\n")[2]
        if b"init-recovery-pressure-ok" in output and recovered in output and output.count(deferred) >= 2:
            return
        if b"init-recovery-pressure-recovered-early" not in output or recovered not in output:
            break
        print(f"root workload: round {round_number}, trial {trial}, "
              f"PID 1 recovered before pressure release ({output.count(deferred)} deferrals)", flush=True)
    raise RuntimeError(f"root workload failed to exercise PID 1 pressure on round {round_number}: {output!r}")


def check_rootdisk_workload(shell, ctl, memory_mib, rounds, seconds, ssh_checks=None):
    if ssh_checks:
        ssh_echo, check_new_connection = ssh_checks
        expect_line(shell, b"rc-service sshd status", b"sshd is started", 45)
    start = time.monotonic()
    round_number = 0
    while round_number < rounds or time.monotonic() - start < seconds:
        round_number += 1
        if ssh_checks:
            expect_line(shell, b"cp /run/sshd.pid /tmp/root-workload-sshd.pid && echo sshd-pid-recorded",
                        b"sshd-pid-recorded")
        expect_line(shell, b"/bin/aux/procsmoke pipe-mux-budget", b"pipe-mux-budget-ok", 60)
        check_repeated_init_pressure(shell, memory_mib, round_number)
        if ssh_checks:
            ssh_echo(f"ssh-session-after-pid1-recovery-{round_number}\n".encode())
            expect_line(shell, b"/usr/sbin/sshd --status && "
                        b"~ `{cat /run/sshd.pid} `{cat /tmp/root-workload-sshd.pid} && echo sshd-kept",
                        b"sshd-kept")
            expect_line(shell, b"echo kill > /proc/^`{cat /tmp/root-workload-sshd.pid}^/ctl && echo sshd-killed",
                        b"sshd-killed")
            for _ in range(25):
                output = shell.command(b"if(/usr/sbin/sshd --status && "
                                       b"! ~ `{cat /run/sshd.pid} `{cat /tmp/root-workload-sshd.pid}) "
                                       b"echo sshd-restarted; if not sleep 1")
                if b"sshd-restarted" in output.partition(b"\n")[2].splitlines():
                    break
            else:
                raise RuntimeError(f"OpenRC did not restart sshd on round {round_number}: {output!r}")
            ssh_echo(f"ssh-session-after-listener-restart-{round_number}\n".encode())
            check_new_connection(f"ssh-new-session-after-listener-restart-{round_number}\n".encode())
        expect_line(shell, b"/bin/aux/procsmoke ramfs-dependencies", b"ramfs-dependencies-ok", 60)
        marker = f"root-workload-{round_number}".encode()
        expect_line(shell, b"echo " + marker + b" > /usr/root/workload && echo rootsync > " + ctl +
                    b" && cat /usr/root/workload", marker, 90)
        if seconds and (round_number == 1 or round_number % 10 == 0):
            print(f"root workload: {round_number} rounds in {time.monotonic() - start:.1f}s", flush=True)
    if ssh_checks:
        expect_line(shell, b"rc-service sshd stop && ! /usr/sbin/sshd --status && echo sshd-stopped",
                    b"sshd-stopped", 45)
    print(f"root workload: completed {round_number} rounds in {time.monotonic() - start:.1f}s", flush=True)
    return marker, round_number


def check_rootdisk(arch, qemu, log, directory, workload_rounds=0, workload_seconds=0):
    block = 4096
    size = 128 * 1024 * 1024
    image = Path(directory) / "root.img"
    create_image(image, "root", size)
    command = qemu + checkpoint_drive(arch, image)
    latest_header = (1 + (size // block - 1) // 2) * block
    original_header = None
    workload_marker = None
    with_workload = workload_rounds > 0 or workload_seconds > 0
    memory_mib = int(qemu[qemu.index("-m") + 1]) if with_workload else None
    with_ssh = with_workload and os.environ.get("PLAN9_ROOTDISK_WORKLOAD_SSHD") == "1"
    if with_ssh:
        workload_command, ssh_port = with_ssh_forward(command)

    def check_rescue(shell, boot):
        if b"[rootdisk] read-only rescue root" not in boot:
            raise RuntimeError("read-only rescue root did not start")
        expect_line(shell, b"test -e /rc/lib/rcmain && echo boot-root", b"boot-root")
        expect_line(shell, b"! echo unsafe > /tmp/rescue-test && echo create-rejected", b"create-rejected")
        expect_line(shell, b"! echo unsafe > /rc/lib/rcmain && echo truncate-rejected", b"truncate-rejected")
        expect_line(shell, b"! rm /rc/lib/rcmain && echo remove-rejected", b"remove-rejected")
        expect_line(shell, b"! chmod 777 /rc/lib/rcmain && echo chmod-rejected", b"chmod-rejected")
        expect_line(shell, b"test -e /rc/lib/rcmain && ! test -e /tmp/rescue-test && echo intact", b"intact")

    for phase in ("write", "restart", "torn header", "torn payload", "both slots invalid", "both headers erased"):
        unrecoverable = phase in ("both slots invalid", "both headers erased")
        if phase == "torn header":
            with image.open("r+b") as disk:
                disk.seek(latest_header)
                original_header = disk.read(block)
                disk.seek(latest_header + 24)
                disk.write(bytes(16))
        elif phase == "torn payload":
            with image.open("r+b") as disk:
                disk.seek(latest_header)
                disk.write(original_header)
                original = disk.read(1)
                disk.seek(-1, os.SEEK_CUR)
                disk.write(bytes([original[0] ^ 0xff]))
        elif phase == "both slots invalid":
            with image.open("r+b") as disk:
                disk.seek(block)
                disk.write(bytes(block))
        elif phase == "both headers erased":
            with image.open("r+b") as disk:
                disk.seek(latest_header)
                disk.write(bytes(block))
        if unrecoverable:
            with image.open("rb") as disk:
                damaged_image = file_digest(disk, "sha256").digest()
        phase_command = workload_command if with_ssh and phase == "write" else command
        with selectors.DefaultSelector() as selector, subprocess.Popen(phase_command, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            try:
                shell = SerialShell(process, selector, log)
                boot = shell.read_prompt(90)
                if phase == "write":
                    units = [unit for unit in re.findall(rb"/dev/sd/sd\d+", shell.command(b"ls /dev/sd"))]
                    if len(units) != 1:
                        raise RuntimeError(f"expected one local checkpoint device, found {units!r}")
                    ctl = units[0] + b"/ctl"
                    start_sector = size // 512 - 32
                    part_range = f"{start_sector} {start_sector + 16}".encode()
                    expect_line(shell, b"echo part sdtest " + part_range + b" > " + ctl + b" && echo partition-ok",
                                b"partition-ok")
                    expect_line(shell, b"/bin/aux/procsmoke sd-io " + units[0] + b"/raw " + units[0] +
                                f"/sdtest {start_sector}".encode(),
                                b"sd-io-stress-ok", 120)
                    expect_line(shell, b"touch /usr/root/service.vol && chmod 600 /usr/root/service.vol && "
                                b"/bin/aux/procsmoke ramfs-persistent /usr/root/service.vol",
                                b"ramfs-persistent-ok", 45)
                    if with_workload:
                        with ExitStack() as workload:
                            ssh_checks = workload.enter_context(root_workload_ssh_session(
                                shell, directory, ssh_port)) if with_ssh else None
                            workload_marker, completed = check_rootdisk_workload(
                                shell, ctl, memory_mib, workload_rounds, workload_seconds, ssh_checks)
                        # Keep the two subsequent checkpoints in their usual slots.
                        if completed % 2:
                            expect_line(shell, b"echo rootsync > " + ctl + b" && echo synced", b"synced", 90)
                    expect_line(shell, b"cd /usr/root && echo previous > durable && chmod 600 durable && "
                                b"ln -s durable durable-link && echo prepared", b"prepared")
                    expect_line(shell, b"echo rootsync > " + ctl + b" && echo synced", b"synced", 90)
                    expect_line(shell, b"rm /usr/root/durable-link && cat /usr/root/durable", b"previous")
                    expect_line(shell, b"echo current > /usr/root/durable && ln -s ./durable /usr/root/durable-link "
                                b"&& echo rootsync > " + ctl + b" && echo synced",
                                b"synced", 90)
                    expect_line(shell, b"echo unsynced > /usr/root/durable && echo volatile > /usr/root/volatile && echo dirty", b"dirty")
                elif unrecoverable:
                    expect_line(shell, b"! test -e /usr/root/durable && echo archive", b"archive")
                    check_rescue(shell, boot)
                    units = re.findall(rb"/dev/sd/sd\d+", shell.command(b"ls /dev/sd"))
                    if len(units) != 1:
                        raise RuntimeError(f"expected one local checkpoint device, found {units!r}")
                    expect_line(shell, b"! echo rootsync > " + units[0] + b"/ctl && echo sync-rejected",
                                b"sync-rejected")
                    expect_line(shell, b"! echo unsafe > " + units[0] + b"/raw && echo raw-write-rejected",
                                b"raw-write-rejected")
                    if b"[rootdisk] no valid checkpoint; rootsync disabled" not in boot:
                        raise RuntimeError("invalid root checkpoints did not report that rootsync was disabled")
                else:
                    current = phase == "restart"
                    if current:
                        expect_line(shell, b"/bin/aux/procsmoke ramfs-persistent /usr/root/service.vol recovered",
                                    b"ramfs-persistent-ok", 45)
                        if workload_marker is not None:
                            expect_line(shell, b"cat /usr/root/workload", workload_marker)
                    expect_line(shell, b"cat /usr/root/durable", b"current" if current else b"previous")
                    expect_line(shell, b"ls -l /usr/root/durable", b"-600 " + (b"8" if current else b"9") + b" /usr/root/durable")
                    expect_line(shell, b"cat /usr/root/durable-link", b"current" if current else b"previous")
                    expect_line(shell, b"/bin/aux/procsmoke readlink /usr/root/durable-link " +
                                (b"./durable" if current else b"durable"), b"readlink-smoke-ok")
                    expect_line(shell, b"! test -e /usr/root/volatile && echo recovered", b"recovered")
            finally:
                process.kill()
                process.wait()
        if unrecoverable:
            with image.open("rb") as disk:
                if file_digest(disk, "sha256").digest() != damaged_image:
                    raise RuntimeError("root disk changed after checkpoint recovery failed")

    second = Path(directory) / "second-root.img"
    create_image(second, "root", size)
    images = (image, second)

    def digest(path):
        with path.open("rb") as disk:
            return file_digest(disk, "sha256").digest()

    before = [digest(path) for path in images]
    ambiguous = command + checkpoint_drive(arch, second, unit=1)
    with selectors.DefaultSelector() as selector, subprocess.Popen(ambiguous, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        try:
            shell = SerialShell(process, selector, log)
            boot = shell.read_prompt(90)
            if b"[rootdisk] multiple marked disks; rootsync disabled" not in boot:
                raise RuntimeError("two marked disks did not report an ambiguous root")
            check_rescue(shell, boot)
            units = sorted(set(re.findall(rb"/dev/sd/sd\d+", shell.command(b"ls /dev/sd"))))
            if len(units) != 2:
                raise RuntimeError(f"expected two local checkpoint devices, found {units!r}")
            for unit in units:
                expect_line(shell, b"! echo rootsync > " + unit + b"/ctl && echo sync-rejected", b"sync-rejected")
                expect_line(shell, b"! echo unsafe > " + unit + b"/raw && echo raw-write-rejected", b"raw-write-rejected")
        finally:
            process.kill()
            process.wait()
    if [digest(path) for path in images] != before:
        raise RuntimeError("a marked disk changed despite ambiguous root selection")

    if arch in ("ppc32", "sparc64"):
        return
    image = Path(directory) / "nvme4k.img"
    create_image(image, "root", size)
    command = qemu + checkpoint_drive(arch, image, logical_block_size=4096)
    for restart in (False, True):
        with selectors.DefaultSelector() as selector, subprocess.Popen(command, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            try:
                shell = SerialShell(process, selector, log)
                boot = shell.read_prompt(90)
                if restart:
                    if b"[rootdisk] recovered checkpoint" not in boot:
                        raise RuntimeError("4K NVMe root did not recover its checkpoint")
                    expect_line(shell, b"cat /usr/root/durable4k", b"checkpoint-4k")
                    continue
                units = sorted(set(re.findall(rb"/dev/sd/sd\d+", shell.command(b"ls /dev/sd"))))
                if len(units) != 1:
                    raise RuntimeError(f"expected one 4K NVMe device, found {units!r}")
                unit = units[0]
                start_sector = size // block - 4
                part_range = f"{start_sector} {start_sector + 2}".encode()
                expect_line(shell, b"echo part sdtest " + part_range + b" > " + unit + b"/ctl && echo partition-ok",
                            b"partition-ok")
                expect_line(shell, b"/bin/aux/procsmoke sd-io " + unit + b"/raw " + unit +
                            f"/sdtest {start_sector} {block}".encode(),
                            b"sd-io-stress-ok", 120)
                expect_line(shell, b"echo checkpoint-4k > /usr/root/durable4k && echo rootsync > " + unit +
                            b"/ctl && echo synced-4k", b"synced-4k", 90)
            finally:
                process.kill()
                process.wait()


def check_firmware_boot_info(qmp, path, address, length, ranges, rootfs, machine, seed,
                             loaded_kernel=None, uninorth_registers=None):
    qmp.call("pmemsave", val=address, size=length, filename=str(path))
    block = path.read_bytes()
    path.unlink()
    if len(block) != length or struct.unpack_from(">II", block) != (length, 0):
        raise RuntimeError("invalid Open Firmware boot info header")
    offset = 8
    tags = []
    while offset + 8 <= length:
        kind, size = struct.unpack_from(">II", block, offset)
        if size < 8 or offset + size > length:
            raise RuntimeError("invalid Open Firmware boot info tag size")
        tags.append((kind, block[offset + 8:offset + size]))
        offset += (size + 7) & -8
    expected = [6, 3, 3, 4, 2]
    if machine == 43:
        expected.append(0x504c0002)
    kinds = [kind for kind, _ in tags]
    has_seed = seed is not None or 0x504c0003 in kinds
    if has_seed:
        expected.append(0x504c0003)
    if machine == 21:
        expected.extend((0x504c0004, 0x504c0005))
        if 0x504c0006 in kinds:
            expected.append(0x504c0006)
        if 0x504c0008 in kinds:
            expected.append(0x504c0008)
    if machine == 20 and uninorth_registers is not None:
        expected.append(0x504c0007)
    if 1 in kinds:
        expected.append(1)
        command_line = tags[kinds.index(1)][1]
        if not 2 <= len(command_line) <= 256 or command_line.count(0) != 1 or command_line[-1] != 0:
            raise RuntimeError("invalid Open Firmware command line")
    if offset != length or kinds != expected + [0]:
        raise RuntimeError(f"invalid Open Firmware boot info tag sequence: {[hex(kind) for kind in kinds]}")
    if machine == 21:
        pci = tags[kinds.index(0x504c0004)][1]
        token = tags[kinds.index(0x504c0005)][1]
        if len(token) != 4 or not struct.unpack(">I", token)[0]:
            raise RuntimeError("invalid pSeries reboot token")
        if 0x504c0006 in kinds:
            poweroff = tags[kinds.index(0x504c0006)][1]
            if len(poweroff) != 4 or not struct.unpack(">I", poweroff)[0]:
                raise RuntimeError("invalid pSeries power-off token")
        if 0x504c0008 in kinds:
            topology = tags[kinds.index(0x504c0008)][1]
            if len(topology) < 16 or len(topology) % 4:
                raise RuntimeError("invalid pSeries CPU topology size")
            start, query, *servers = struct.unpack(f">{len(topology) // 4}I", topology)
            if not start or not query or len(set(servers)) != len(servers):
                raise RuntimeError("invalid pSeries CPU topology")
        if len(pci) != 88:
            raise RuntimeError("invalid pSeries PCI handoff size")
        buid, tokens, _, dma_base, dma_size, *ranges_pci = struct.unpack(">11Q", pci)
        if not buid or not tokens >> 32 or not tokens & 0xffffffff or not dma_size or (dma_base | dma_size) & 4095:
            raise RuntimeError("invalid pSeries PCI configuration or DMA window")
        if not any(ranges_pci[index] and ranges_pci[index + 1] for index in (1, 4)):
            raise RuntimeError("missing pSeries PCI memory window")
    if machine == 20 and uninorth_registers is not None:
        pci = tags[kinds.index(0x504c0007)][1]
        if len(pci) != 16:
            raise RuntimeError("invalid UniNorth PCI handoff size")
        registers, bus, host, span = struct.unpack(">4I", pci)
        if (registers != uninorth_registers or registers < 0x40000000 or registers % 4096
                or registers + 0xc01000 >= 1 << 32 or not bus or host < 0x40000000 or not span
                or max(bus, host) + span >= 1 << 32):
            raise RuntimeError("invalid UniNorth PCI registers or memory window")
    memory, init, archive, meminfo, loader = (data for _, data in tags[:5])
    end_tag = tags[-1][1]
    if machine == 43:
        routes = tags[5][1]
        if len(routes) % 12 or not 12 <= len(routes) <= 64 * 12:
            raise RuntimeError("invalid Sabre INTx route table size")
        if (0x00fff807, 0x00020001, 0x10) not in struct.iter_unpack(">III", routes):
            raise RuntimeError("missing firmware INTx route for direct E1000")
    regions = [(start, end, 7) for start, end in ranges]
    if loaded_kernel is not None:
        regions.append((*loaded_kernel, 1))
    expected_memory = b"".join(struct.pack(">IIQQII", 24, 0, start, end - start, kind, 0)
                               for start, end, kind in sorted(regions))
    if memory != expected_memory or meminfo != struct.pack(">II", 0, sum(end - start for start, end in ranges) // 1024):
        raise RuntimeError("Open Firmware boot info memory map differs from reserved memory listing")
    if (archive != struct.pack(">II", *rootfs) + b"rootfs.cpio\0"
            or loader != b"Plan 9 Rust Open Firmware\0" or end_tag):
        raise RuntimeError("invalid Open Firmware rootfs or loader boot info tags")
    init_start, init_end = struct.unpack_from(">II", init)
    if init[8:] != b"boot/init\0" or not rootfs[0] <= init_start < init_end <= rootfs[1]:
        raise RuntimeError("Open Firmware boot info init module is outside the initial rootfs")
    qmp.call("pmemsave", val=init_start, size=20, filename=str(path))
    header = path.read_bytes()
    elf_class = 1 if machine == 20 else 2
    if len(header) != 20 or header[:7] != bytes((0x7f, ord("E"), ord("L"), ord("F"), elf_class, 2, 1)) or struct.unpack_from(">HH", header, 16) != (2, machine):
        raise RuntimeError("Open Firmware init module does not point to the expected ELF image")
    if not has_seed:
        return None
    seed_index = kinds.index(0x504c0003)
    firmware_seed = tags[seed_index][1]
    if len(firmware_seed) != 32 or not any(firmware_seed):
        raise RuntimeError("invalid Open Firmware RNG seed")
    if seed is not None and firmware_seed != seed:
        raise RuntimeError("Open Firmware RNG handoff differs from injected seed")
    seed_address = address + 16 + sum((len(data) + 15) & -8 for _, data in tags[:seed_index])
    return seed_address, len(firmware_seed)


def firmware_seed_command(seed):
    words = [f"h# {word:08x} encode-int" for word, in struct.iter_unpack(">I", seed)]
    encoded = " ".join(words[:1] + [word + " encode+" for word in words[1:]]) + " "
    return ["-prom-env", f'boot-command=dev /chosen {encoded}" rng-seed" property device-end boot']


def prepare_native_of_image(arch, scratch, qemu, upstream_echo=None):
    assembler, entry, base = {
        "power64": ("powerpc64-linux-gnu", 0x1028, 0x1000),
        "sparc64": ("sparc64-linux-gnu", 0x2020, 0x2000),
    }[arch]
    fixture = Path(__file__).with_name(f"native-{arch}-smoke.S")
    obj, linked, text_path = (scratch / name for name in ("native.o", "native.elf", "native.text"))
    subprocess.run([assembler + "-as", "-o", obj, fixture], check=True, timeout=15)
    subprocess.run([assembler + "-ld", f"-Ttext={entry:#x}", "--entry=_start", "-o", linked, obj], check=True, timeout=15)
    subprocess.run([assembler + "-objcopy", "-O", "binary", "-j", ".text", linked, text_path], check=True, timeout=15)
    text = text_path.read_bytes()
    def image(start):
        if arch == "sparc64":
            header = struct.pack(">8I", 0x09cb, len(text), 1, 255, 0, start, 0, 0)
        else:
            header = struct.pack(">8IQ", 0x8b63, len(text), 1, 255, 0, 0, 0, 0, start)
        return header + text + b"\xa9"

    fixtures = {"native-smoke": image(entry), "bad-entry": image(base)}
    if upstream_echo:
        fixtures["plan9-echo"] = upstream_echo.read_bytes()
    for name, image in fixtures.items():
        path = scratch / name
        path.write_bytes(image)
        path.chmod(0o755)
    return append_of_rootfs(scratch, qemu, fixtures)


def append_of_rootfs(scratch, qemu, files):
    rootfs = scratch / "smoke-rootfs.cpio"
    index = qemu.index("-initrd") + 1
    shutil.copyfile(qemu[index], rootfs)
    subprocess.run(["cpio", "--quiet", "-A", "-o", "-H", "newc", "-F", rootfs], cwd=scratch,
                   input="\n".join(files) + "\n", text=True, check=True, timeout=15)
    return qemu[:index] + [str(rootfs)] + qemu[index + 1:]


def check_open_firmware(arch, shell, qmp, scratch, native_abi=False, upstream_echo=False, seed=None):
    platform = arch.encode("ascii")
    entry = rb"Plan 9 Rust Open Firmware entry \(" + platform + rb"\)\r*\n"
    shell.read_until(re.compile(entry), 45, "Rust Open Firmware entry")
    summary = rb"open-firmware " + platform + rb": ([1-9][0-9]*) bytes available\r*\n"
    output = shell.read_until(re.compile(summary), 10, "Open Firmware memory summary")
    ranges = [tuple(int(value, 16) for value in pair)
              for pair in re.findall(rb"^  (0x[0-9a-f]+)\.\.(0x[0-9a-f]+)$", output, re.M)]
    image_start = 0x00400000
    ordered = sorted(ranges)
    if (not ranges or any(start >= end or start <= image_start < end for start, end in ranges)
            or any(left[1] > right[0] for left, right in zip(ordered, ordered[1:]))):
        raise RuntimeError(f"invalid Open Firmware memory ranges: {ranges}")
    output = shell.read_until(re.compile(rb", [1-9][0-9]* entries\r*\n"), 10, "Open Firmware initial root file system")
    module = re.search(rb"open-firmware " + platform + rb": rootfs\.cpio (0x[0-9a-f]+)\.\.(0x[0-9a-f]+)$", output)
    if not module:
        raise RuntimeError(f"missing Open Firmware root file system range: {output!r}")
    module_start, module_end = (int(address, 16) for address in module.groups())
    page = 8192 if arch == "sparc64" else 4096
    reserved_start = module_start & -page
    reserved_end = (module_end + page - 1) & -page
    if module_start >= module_end or any(start < reserved_end and reserved_start < end for start, end in ranges):
        raise RuntimeError(f"Open Firmware root file system overlaps available memory: {module.group()!r}")
    programs = rb"open-firmware " + platform + rb": validated boot/init at 0x[0-9a-f]+ and rc/bin/rc at 0x[0-9a-f]+\r*\n"
    shell.read_until(re.compile(programs), 5, "Open Firmware initial user program ELF images")
    output = shell.read_until(re.compile(rb" bytes\r*\n"), 5, "Open Firmware kernel boot info")
    handoff = re.search(rb"boot info at physical (0x[0-9a-f]+), ([1-9][0-9]*)$", output)
    if not handoff:
        raise RuntimeError(f"missing Open Firmware boot info location: {output!r}")
    address, length = handoff.groups()
    address, length = int(address, 16), int(length)
    if address % 8 or length % 8 or address < image_start or address + length > module_start:
        raise RuntimeError("Open Firmware boot info is outside the loader reservation")
    size = str(page).encode("ascii")
    claimed = rb"open-firmware " + platform + rb": claimed, tested and released " + size
    shell.read_until(re.compile(claimed + rb" bytes at 0x[1-9a-f][0-9a-f]*\r*\n"), 10,
                     "Open Firmware claim, memory access and release")
    clock = rb"open-firmware " + platform + rb": hardware clock advanced \([1-9][0-9]* Hz\)\r*\n"
    shell.read_until(re.compile(clock), 10, "Open Firmware CPU clock discovery and hardware counter")
    direct = rb"open-firmware " + platform + rb": direct console "
    shell.read_until(re.compile(direct + rb"ready\r*\n"), 5, "direct console output")
    seed_range = check_firmware_boot_info(qmp, scratch / "boot-info.bin", address, length, ranges,
                                         (module_start, module_end), 43 if arch == "sparc64" else 21, seed)
    shell.process.stdin.write(b"Z")
    shell.process.stdin.flush()
    shell.read_until(re.compile(direct + rb"received 5a\r*\n"), 5, "direct console input")
    if arch == "sparc64":
        shell.read_until(re.compile(rb"timer interrupt, user syscall and 8 KiB page permissions passed\r*\n"),
                         5, "SPARC64 timer interrupt, user syscall, read-only text and non-executable data")
    boot = shell.read_prompt(30)
    if b"[kstart] switching to user mode" not in boot:
        raise RuntimeError(f"{arch} did not enter the shared kernel and start init")
    if seed_range is not None:
        seed_address, seed_length = seed_range
        seed_dump = scratch / "rng-consumed.bin"
        qmp.call("pmemsave", val=seed_address, size=seed_length, filename=str(seed_dump))
        cleared = seed_dump.read_bytes() == bytes(seed_length)
        seed_dump.unlink()
        if b"[kernel] firmware RNG initialized" not in boot or not cleared:
            raise RuntimeError("Open Firmware RNG seed was not consumed and cleared by the kernel")
    if arch == "sparc64":
        devices = re.findall(rb"\[pci\] bus=([0-9a-f]+).*?vendor=([0-9a-f]+) device=([0-9a-f]+)", boot)
        if (b"00000000", b"0000108e", b"0000a000") not in devices or not any(
                bus != b"00000000" and vendor == b"00001095" and device == b"00000646"
                for bus, vendor, device in devices):
            raise RuntimeError(f"missing sun4u Sabre host bridge or IDE device behind Simba: {devices!r}")
        if b"[pci] Sabre firmware INTx INO 00000010" not in boot:
            raise RuntimeError("Sabre did not use the firmware INTx route for direct E1000")
        for channel in (b"0", b"1"):
            if not re.search(rb"\[sd\] Sabre ATA interrupt on channel " + channel + rb"\r*\n", boot):
                raise RuntimeError(f"missing Sabre ATA interrupt on channel {channel.decode()}")
        expect_line(shell, b"/bin/aux/procsmoke pci", b"pci-smoke-ok")
        ide = next((match for match in re.finditer(
            rb"\[pci\] bus=([0-9a-f]+) dev=([0-9a-f]+) func=([0-9a-f]+) vendor=00001095 device=00000646", boot)), None)
        if ide is None:
            raise RuntimeError("missing CMD646 PCI address")
        ide_path = b"'#$'/pci/" + b".".join(str(int(value, 16)).encode() for value in ide.groups())
        listing = shell.command(b"cat " + ide_path + b"ctl")
        if not re.search(rb"01\.01\.[0-9a-f]{2} 1095/0646\s+[0-9]+(?: \d+:[0-9a-f]+ [1-9]\d*)+\r*\n", listing):
            raise RuntimeError(f"missing CMD646 PCI BAR resources: {listing!r}")
        expect_line(shell, b"/bin/aux/procsmoke ata", b"ata-smoke-ok")
        check_sabre_ethernet(shell)
    else:
        for vendor, device in ((b"8086", b"10d3"), (b"1af4", b"1041")):
            match = re.search(rb"\[pci\] bus=([0-9a-f]+) dev=([0-9a-f]+) func=([0-9a-f]+) vendor=0000"
                              + vendor + b" device=0000" + device, boot)
            if match is None:
                raise RuntimeError(f"missing pSeries PCI Ethernet device {vendor!r}/{device!r}")
            address = b".".join(str(int(value, 16)).encode() for value in match.groups())
            expect_line(shell, b"/bin/aux/procsmoke pci " + address + b" 02.00.00", b"pci-smoke-ok")
        check_pseries_ethernet(shell)
    expect_line(shell, b"/bin/uname", b"Plan9 plan9rs 1.0 " + platform)
    expect_line(shell, b"echo $cputype $objtype", platform + b" " + platform)
    expect_line(shell, b"echo open-firmware > /tmp/ofboot; cat /tmp/ofboot", b"open-firmware")
    expect_line(shell, b"seq 1 3000 | wc -l", b"3000")
    check_system_files(shell, arch)
    check_service_startup(shell)
    expect_line(shell, b"/bin/aux/procsmoke clock", b"clock-smoke-ok")
    check_plan9_process_services(shell)
    expect_line(shell, b"/bin/aux/procsmoke descriptor-exec", b"descriptor-exec-smoke-ok")
    expect_line(shell, b"/bin/aux/procsmoke segments", b"segments-smoke-ok")
    check_descriptor_device(shell)
    expect_line(shell, b"/bin/aux/procsmoke " + platform, platform + b" process checks passed", timeout=45)
    if native_abi:
        expect_line(shell, b"/bin/aux/procsmoke bad-exec /bad-entry", b"invalid-entry-rejected")
        shell.command(b"echo abc > /tmp/native-data")
        output = shell.command(b"/native-smoke argd || echo $status").partition(b"\n")[2].splitlines()
        if output != [b"native-plan9-ok", b"native-exec-elf-ok"]:
            raise RuntimeError(f"unexpected {arch} native Plan 9 output: {output!r}")
        if upstream_echo:
            expect_line(shell, b"/plan9-echo upstream-plan9-echo-ok", b"upstream-plan9-echo-ok")


def check_ia32_entry(shell):
    entry = rb"Plan 9 Rust IA32 protected-mode entry \(long mode available: false\)\r*\n"
    shell.read_until(re.compile(entry), 45, "32-bit protected-mode kernel entry")
    output = shell.read_until(re.compile(rb" conventional bytes below 4 GiB\r*\n"), 5,
                              "IA32 UEFI memory handoff")
    count = re.search(rb"ia32: ([1-9][0-9]*)$", output)
    if count is None or int(count.group(1)) < 16 << 20:
        raise RuntimeError("IA32 UEFI memory handoff has less than 16 MiB of conventional RAM")
    shell.read_until(re.compile(rb"ia32: paging and PIT interrupts passed\r*\n"), 5,
                     "IA32 paging and repeated clock interrupts")
    shell.read_until(re.compile(rb"ia32: ring 3 syscall return and page protection passed\r*\n"), 5,
                     "IA32 ring 3 syscall return and page faults")


def check_guest_memory(arch, shell, configured):
    boot = shell.read_prompt(90)
    if b"[kstart] switching to user mode" not in boot:
        raise RuntimeError("kernel did not start init")
    discovered_match = re.search(rb"\[kernel\] discovered usable memory bytes=([0-9a-f]+)", boot)
    if discovered_match is None:
        raise RuntimeError("kernel did not report discovered usable memory")
    discovered = int(discovered_match[1], 16)
    # Account for firmware, boot modules and device reservations while
    # catching address-width and mapping truncation.
    overhead = 128 << 20
    if not max(0, configured - overhead) <= discovered <= configured:
        raise RuntimeError(f"kernel discovered {discovered} bytes for {configured} configured bytes")
    match = re.search(rb"\[kernel\] frame pool count=[0-9a-f]+ free pages=([0-9a-f]+)", boot)
    if match is None or not (pages := int(match[1], 16)):
        raise RuntimeError("kernel has no free frame pool")
    free = pages * (8192 if arch == "sparc64" else 4096)
    if not max(0, discovered - overhead) <= free <= discovered:
        raise RuntimeError(f"kernel registered {free} free bytes from {discovered} discovered bytes")
    expect_line(shell, b"/bin/uname", b"Plan9 plan9rs 1.0 " + uname_arch(arch).encode())
    if arch == "x86-compat":
        expect_line(shell, b"echo $cputype", b"amd64")
    expect_line(shell, b"/bin/aux/procsmoke segments", b"segments-smoke-ok")
    print(f"{arch}: configured {configured >> 20} MiB, discovered {discovered >> 20} MiB, "
          f"initial free frames {free >> 20} MiB")


def check_frame_pressure(arch, shell, memory_mib):
    allocated = []
    command = f"/bin/aux/procsmoke frame-pressure {memory_mib}".encode()
    for _ in range(2):
        # Per-page TLB synchronization takes longer under multi-vCPU TCG.
        output = shell.command(command, 480)
        if not re.search(rb"(?m)^frame-pressure-mount-failure-ok$", output):
            raise RuntimeError(f"frame pressure workload did not recover a failed attach: {output!r}")
        match = re.search(rb"(?m)^frame-pressure-pages ([1-9][0-9]*)$", output)
        if not match:
            raise RuntimeError(f"frame pressure workload did not reach cleanup: {output!r}")
        allocated.append(int(match[1]))
    if allocated[0] != allocated[1]:
        raise RuntimeError(f"pressure process exit did not reproduce the free frame capacity: {allocated}")
    expect_line(shell, b"echo frame-pressure-recovered", b"frame-pressure-recovered")
    print(f"{arch}: committed {allocated[0]} pages in each run, with fork and exec refusal, "
          "failed 9P attach at exhaustion, successful attach and read with a 4 MiB frame reserve, and recovery on exit")


def check_ppc32_entry(shell, qmp, memory_mib, scratch, kernel_test):
    configured = qmp.call("query-memory-size-summary")["base-memory"]
    expected = memory_mib << 20
    if configured != expected:
        raise RuntimeError(f"QEMU configured {configured} bytes instead of {memory_mib} MiB")
    shell.read_until(re.compile(rb"Plan 9 Rust Open Firmware entry \(ppc32\)\r*\n"),
                     45, "PPC32 Open Firmware entry")
    output = shell.read_until(re.compile(rb"open-firmware ppc32: probe (?:passed|failed)\r*\n"),
                              10, "PPC32 firmware probe result", include_match=True)
    if b"open-firmware ppc32: probe passed" not in output:
        raise RuntimeError("PPC32 firmware probe failed")
    installed = re.search(rb"open-firmware ppc32: ([0-9]+) bytes installed", output)
    available = re.search(rb"open-firmware ppc32: ([0-9]+) bytes firmware-available", output)
    if installed is None or int(installed[1]) != expected:
        raise RuntimeError(f"Open Firmware did not report {expected} bytes of installed memory")
    if available is None or not 0 < int(available[1]) <= expected:
        raise RuntimeError("Open Firmware did not report a valid amount of available memory")
    if b"open-firmware ppc32: timer interrupt, user syscall, 4 KiB page permissions and non-executable data passed" not in output:
        raise RuntimeError("PPC32 CPU and MMU checks did not pass")
    module = re.search(rb"^open-firmware ppc32: rootfs\.cpio (0x[0-9a-f]+)\.\.(0x[0-9a-f]+), [1-9][0-9]* entries$", output, re.M)
    handoff = re.search(rb"^open-firmware ppc32: boot info at physical (0x[0-9a-f]+), ([1-9][0-9]*) bytes$", output, re.M)
    if module is None or handoff is None or b"validated boot/init at" not in output:
        raise RuntimeError("PPC32 did not prepare the initial RAM root handoff")
    rootfs = tuple(int(value, 16) for value in module.groups())
    kernel = re.search(rb"^open-firmware ppc32: loaded kernel (0x[0-9a-f]+)\.\.(0x[0-9a-f]+)$", output, re.M)
    if kernel is None:
        raise RuntimeError("PPC32 did not report the claimed kernel range")
    kernel_start, kernel_end = (int(value, 16) for value in kernel.groups())
    address, length = int(handoff[1], 16), int(handoff[2])
    ranges = [tuple(int(value, 16) for value in pair)
              for pair in re.findall(rb"^  (0x[0-9a-f]+)\.\.(0x[0-9a-f]+)$", output, re.M)]
    if address % 8 or length % 8 or not 16 <= length <= 64 * 1024 or not (
            0x01000000 <= address < address + length <= rootfs[0] < rootfs[1] <= configured):
        raise RuntimeError("invalid PPC32 handoff or RAM root range")
    reserved_end = (rootfs[1] + 4095) & -4096
    if not reserved_end <= kernel_start < kernel_end <= configured or (kernel_start | kernel_end) % 4096:
        raise RuntimeError("invalid PPC32 loaded kernel range")
    if not ranges or any(
            start >= end or start % 4096 or end % 4096 or end > configured
            or (start < address + length and 0x01000000 < end)
            or (start < reserved_end and (rootfs[0] & -4096) < end)
            or (start < kernel_end and kernel_start < end)
            for start, end in ranges) or any(left[1] > right[0] for left, right in zip(ranges, ranges[1:])):
        raise RuntimeError("PPC32 usable RAM overlaps the loader, archive, kernel or another range")
    pci = re.search(rb"^open-firmware ppc32: UniNorth PCI at (0x[0-9a-f]+)$", output, re.M)
    check_firmware_boot_info(qmp, scratch / "boot-info.bin", address, length, ranges, rootfs, 20, None,
                             (kernel_start, kernel_end), int(pci[1], 16) if pci else None)
    print(f"ppc32: {configured >> 20} MiB installed, {int(available[1])} bytes firmware-available")
    if kernel_test:
        check_kernel_tests(shell)
        return
    check_guest_memory("ppc32", shell, configured)
    expect_line(shell, b"echo $cputype $objtype", b"ppc32 ppc32")
    expect_line(shell, b"cat '#ec/cputype'", b"ppc32")
    scheduler_before = scheduler_stats(shell)
    expect_line(shell, b"/bin/aux/procsmoke clock", b"clock-smoke-ok")
    check_virtual_memory(shell)
    expect_line(shell, b"/bin/aux/procsmoke threads", b"thread-smoke-ok")
    expect_line(shell, b"/bin/aux/procsmoke ppc32", b"ppc32 process checks passed", timeout=45)
    expect_line(shell, b"echo ppc32-ram-root > /tmp/ofboot; cat /tmp/ofboot", b"ppc32-ram-root")
    expect_line(shell, b"seq 1 300 | wc -l", b"300")
    check_service_startup(shell)
    check_ready_wait("ppc32", scheduler_before, scheduler_stats(shell))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--network", action="store_true")
    parser.add_argument("--network-recovery", action="store_true")
    parser.add_argument("--open-firmware", action="store_true")
    parser.add_argument("--firmware-seed", action="store_true")
    parser.add_argument("--mount", action="store_true")
    parser.add_argument("--elf-abi-fixture", type=Path)
    parser.add_argument("--elf-dynamic-fixture", type=Path)
    parser.add_argument("--elf-init-fixtures", type=Path, nargs=3)
    parser.add_argument("--elf-interpreter-fixture", type=Path, nargs=2, metavar=("PROGRAM", "INTERPRETER"))
    parser.add_argument("--native-abi", action="store_true")
    parser.add_argument("--native-plan9-echo", type=Path)
    parser.add_argument("--native-plan9-utilities", type=Path)
    parser.add_argument("--kernel-test", action="store_true")
    parser.add_argument("--init-recovery", action="store_true")
    parser.add_argument("--memory-mib", type=int)
    parser.add_argument("--frame-pressure", action="store_true")
    parser.add_argument("--panic", action="store_true")
    parser.add_argument("--dump-kernel", type=Path, help="matching kernel ELF for dump verification and symbolization")
    parser.add_argument("--dump", action="store_true")
    parser.add_argument("--cpu-service", action="store_true")
    parser.add_argument("--tls-service", type=Path)
    parser.add_argument("--aan", action="store_true")
    parser.add_argument("--ac97", action="store_true")
    parser.add_argument("--xhci", action="store_true")
    parser.add_argument("--native-aan-iso", type=Path)
    parser.add_argument("--passwords", action="store_true")
    parser.add_argument("--virtio-rng", action="store_true")
    parser.add_argument("--plumber")
    parser.add_argument("--rust-plumber", type=Path)
    parser.add_argument("--rc-reference")
    parser.add_argument("--acid")
    parser.add_argument("--native-acid-iso", type=Path)
    parser.add_argument("--rootdisk", action="store_true")
    root_workload = parser.add_mutually_exclusive_group()
    root_workload.add_argument("--rootdisk-workload-rounds", type=int)
    root_workload.add_argument("--rootdisk-workload-seconds", type=int)
    parser.add_argument("--filesystem-images", action="store_true")
    parser.add_argument("--fat32-stress-seconds", type=int)
    parser.add_argument("--ahci-storage", action="store_true")
    parser.add_argument("--swap-pressure", action="store_true")
    parser.add_argument("--epapr", action="store_true")
    parser.add_argument("--smp-stress-seconds", type=int)
    parser.add_argument("--plan9port")
    parser.add_argument("--rust-fossil")
    parser.add_argument("--ticket-port", type=int)
    parser.add_argument("--ticket-protocol", choices=TICKET_PAIR_SIZE, default="p9sk1")
    parser.add_argument("--ticket-roles", action="store_true")
    parser.add_argument("--rust-venti", type=Path)
    parser.add_argument("--rust-factotum", type=Path)
    parser.add_argument("--rust-factotum-server", type=Path)
    parser.add_argument("arch")
    parser.add_argument("log")
    parser.add_argument("qemu", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.elf_abi_fixture and (not args.mount or not args.elf_abi_fixture.is_file()):
        parser.error("--elf-abi-fixture requires --mount and a local ELF test program")
    if args.elf_dynamic_fixture and (not args.mount or not args.elf_dynamic_fixture.is_file()):
        parser.error("--elf-dynamic-fixture requires --mount and a local ELF test program")
    if args.elf_init_fixtures and (not args.mount or not all(path.is_file() for path in args.elf_init_fixtures)):
        parser.error("--elf-init-fixtures requires --mount, two ELF programs, and their dependency")
    if args.elf_interpreter_fixture and (not args.mount or not all(path.is_file() for path in args.elf_interpreter_fixture)):
        parser.error("--elf-interpreter-fixture requires --mount and two local ELF test programs")
    if args.arch in ("x86-native", "i386", "i486", "i586", "i686"):
        args.arch = "x86"
    if args.network_recovery and (args.network or args.memory_mib is not None
                                  or args.arch not in ("x86", "x86_64", "x86-compat", "aarch64", "riscv64",
                                                       "loongarch64", "mips64el", "power64", "sparc64", "ppc32")):
        parser.error("--network-recovery requires a supported network guest and runs separately")
    if args.memory_mib is not None:
        if args.memory_mib <= 0:
            parser.error("--memory-mib must be a positive integer")
        if args.arch not in ("x86", "x86-probe", "ppc32") and args.memory_mib < 512:
            parser.error("64-bit guests require at least 512 MiB of RAM")
    if args.epapr:
        if (args.arch != "ppc32" or args.open_firmware or not (args.smp_stress_seconds or args.swap_pressure)
                or args.memory_mib is None or not 256 <= args.memory_mib <= 1024):
            parser.error("--epapr requires ppc32, --smp-stress-seconds or --swap-pressure, and --memory-mib between 256 and 1024")
    elif args.arch == "ppc32":
        external_network = args.network or args.network_recovery or args.plan9port
        if not args.open_firmware or (args.memory_mib is None and not external_network) or (
                args.memory_mib is not None and not 256 <= args.memory_mib <= 1024):
            parser.error("ppc32 requires --open-firmware and --memory-mib between 256 and 1024 for platform tests")
    if args.frame_pressure:
        pressure_memory = 256 if args.arch == "ppc32" else 512
        if args.arch == "x86-probe" or args.memory_mib != pressure_memory:
            parser.error("--frame-pressure requires a system guest at 512 MiB or ppc32 at 256 MiB")
    if args.fat32_stress_seconds is not None and (not args.filesystem_images or args.fat32_stress_seconds < 1):
        parser.error("--fat32-stress-seconds requires --filesystem-images and a positive duration")
    if args.open_firmware and args.arch not in ("sparc64", "power64", "ppc32"):
        parser.error("--open-firmware requires sparc64, power64 or ppc32")
    if args.firmware_seed and not (args.open_firmware and args.arch == "sparc64"):
        parser.error("--firmware-seed requires SPARC64 OpenBIOS")
    service_test = args.aan or args.tls_service
    open_firmware_platform = args.open_firmware and not (
        args.kernel_test or args.init_recovery or args.panic or args.dump or args.rootdisk
        or args.mount or args.network or args.network_recovery or args.plan9port or args.filesystem_images
        or args.memory_mib is not None or service_test or args.smp_stress_seconds is not None or args.swap_pressure)
    if args.open_firmware and args.dump and args.cpu_service:
        parser.error("Open Firmware panic reboot requires --panic")
    for option, value in (("--rootdisk-workload-rounds", args.rootdisk_workload_rounds),
                          ("--rootdisk-workload-seconds", args.rootdisk_workload_seconds)):
        if value is not None and (not args.rootdisk or value < 1):
            parser.error(f"{option} requires --rootdisk and a positive integer")
    open_firmware_baseline = open_firmware_platform and not (args.passwords or args.xhci)
    if args.smp_stress_seconds is not None and (
            (args.arch not in ("x86", "x86_64", "aarch64", "mips64el", "riscv64", "loongarch64", "power64")
             and not args.epapr)
            or args.smp_stress_seconds < 1):
        parser.error("--smp-stress-seconds requires an SMP guest and a positive duration")
    if args.swap_pressure and args.arch not in SWAP_ARCHES:
        parser.error("--swap-pressure requires a system guest")
    if args.acid and kernel_arch(args.arch) != "x86_64":
        parser.error("--acid requires the x86_64 guest")
    if args.virtio_rng and (not (args.passwords or args.tls_service) or args.firmware_seed or args.arch not in (
            "x86_64", "aarch64", "riscv64", "loongarch64", "mips64el", "sparc64", "power64")):
        parser.error("--virtio-rng requires a supported password or TLS guest without an injected firmware seed")
    if (args.passwords and args.arch not in ("x86_64", "aarch64", "power64")
            and not (args.firmware_seed or args.virtio_rng)):
        parser.error("--passwords requires a guest with a secure RNG")
    if args.native_abi and kernel_arch(args.arch) not in ("x86", "x86_64", "aarch64", "riscv64", "mips64el", "power64", "sparc64"):
        parser.error("--native-abi requires an IA32, AMD64, AArch64, RISC-V64, MIPS64EL, POWER64 or SPARC64 guest")
    if args.native_abi and args.arch in ("power64", "sparc64") and not args.open_firmware:
        parser.error("POWER64 and SPARC64 native ABI tests require --open-firmware")
    if args.native_plan9_echo and (not args.native_abi or not args.native_plan9_echo.is_file()):
        parser.error("--native-plan9-echo requires --native-abi and a local echo executable")
    if args.native_plan9_utilities and (not args.native_abi or args.arch != "x86_64" or not all(
            (args.native_plan9_utilities / name).is_file() for name in NATIVE_UTILITIES)):
        parser.error("--native-plan9-utilities requires the AMD64 native ABI test and a directory containing cat, ls, pwd and rc")
    if args.native_acid_iso and not args.acid:
        parser.error("--native-acid-iso requires --acid")
    if args.native_aan_iso and not args.aan:
        parser.error("--native-aan-iso requires --aan and an AMD64 9front ISO")
    if service_test and args.arch not in ("x86_64", "aarch64", "riscv64", "loongarch64", "mips64el", "sparc64", "power64"):
        parser.error("AAN and TLS tests require a supported network smoke-test guest")
    if service_test and args.arch in ("sparc64", "power64") and not args.open_firmware:
        parser.error("SPARC64 and POWER64 service tests require --open-firmware")
    if args.ac97 and args.arch != "x86_64":
        parser.error("--ac97 requires the AMD64 guest")
    if args.xhci and args.arch not in ("x86_64", "aarch64", "riscv64", "loongarch64", "mips64el", "sparc64", "power64"):
        parser.error("--xhci requires an AMD64, AArch64, RISC-V64, LoongArch64, MIPS64EL, SPARC64 or POWER64 guest")
    if args.xhci and args.arch in ("sparc64", "power64") and not args.open_firmware:
        parser.error("SPARC64 and POWER64 xHCI tests require --open-firmware")
    if args.ticket_port is not None and (not args.plan9port or not 1 <= args.ticket_port <= 65535):
        parser.error("--ticket-port requires --plan9port and a valid loopback port")
    if args.ticket_roles:
        native_roles = args.ticket_protocol == "p9sk1" and not (args.rust_factotum or args.rust_factotum_server)
        rust_roles = args.ticket_protocol == "dp9ik" and args.rust_factotum and args.rust_factotum_server
        if args.ticket_port is None or not (rust_roles if args.rust_fossil else native_roles):
            parser.error("--ticket-roles requires --ticket-port and plan9port p9sk1 factotum "
                         "or --rust-fossil with dp9ik and both Rust factotum roles")
    if args.rust_fossil and (not args.plan9port or not os.access(args.rust_fossil, os.X_OK)
                            or (args.ticket_port is not None and not args.ticket_roles)):
        parser.error("--rust-fossil requires an executable and --plan9port; add --ticket-roles with --ticket-port")
    if args.ticket_protocol == "dp9ik" and not (args.ticket_port and args.rust_factotum and args.rust_factotum_server):
        parser.error("dp9ik smoke requires --ticket-port and both Rust factotum roles")
    if args.rust_venti is not None:
        if not args.plan9port or args.ticket_port is not None or not os.access(args.rust_venti, os.X_OK):
            parser.error("--rust-venti requires an executable and --plan9port without --ticket-port")
        args.rust_venti = args.rust_venti.resolve()
    for option in ("rust_factotum", "rust_factotum_server"):
        if (binary := getattr(args, option)) is not None:
            binary = binary.resolve()
            if not args.plan9port or not all(os.access(path, os.X_OK) for path in (
                    binary, binary.with_name("authsrv"))):
                parser.error(f"--{option.replace('_', '-')} requires --plan9port and the Rust factotum and authsrv executables")
            setattr(args, option, binary)
    qemu = args.qemu[1:] if args.qemu[:1] == ["--"] else args.qemu
    if not qemu:
        parser.error("expected a QEMU command after --")
    if args.native_abi:
        qemu += ["-rtc", "base=2032-02-29T01:02:03,clock=vm"]
    args.firmware_seed = os.urandom(32) if args.firmware_seed else None
    if args.firmware_seed is not None:
        qemu += firmware_seed_command(args.firmware_seed)
    if args.virtio_rng:
        options = ",disable-legacy=on" if args.arch != "mips64el" else ""
        if args.arch == "sparc64":
            options += ",iommu_platform=on,bus=pciB,addr=2"
        if args.arch == "power64":
            options += ",iommu_platform=on"
        qemu += ["-object", "rng-random,id=p9rng,filename=/dev/urandom",
                 "-device", "virtio-rng-pci,rng=p9rng,max-bytes=8,period=25" + options]

    try:
        Path(args.log).parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="plan9-qmp-") as tmp, \
                open(args.log, "wb", buffering=0) as log, selectors.DefaultSelector() as selector, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock, \
                ThreadPoolExecutor(max_workers=1) as workers:
            if args.rootdisk:
                check_rootdisk(args.arch, qemu, log, tmp,
                               args.rootdisk_workload_rounds or 0, args.rootdisk_workload_seconds or 0)
            elif args.filesystem_images:
                check_filesystem_images(args.arch, qemu, log, tmp, args.fat32_stress_seconds)
            elif args.ahci_storage:
                check_ahci_storage(qemu, log, tmp)
            else:
                qmp_path = Path(tmp) / "qmp"
                if args.open_firmware and args.native_abi:
                    qemu = prepare_native_of_image(args.arch, Path(tmp), qemu, args.native_plan9_echo)
                if args.arch == "ppc32" and (args.elf_abi_fixture or args.elf_interpreter_fixture
                                            or args.elf_dynamic_fixture or args.elf_init_fixtures):
                    files = []
                    if args.elf_abi_fixture:
                        files.append("elf-abi-smoke")
                        fixture = qmp_path.parent / files[-1]
                        shutil.copyfile(args.elf_abi_fixture, fixture)
                        fixture.chmod(0o755)
                    if args.elf_dynamic_fixture:
                        files.append("elf-dynamic-smoke")
                        fixture = qmp_path.parent / files[-1]
                        shutil.copyfile(args.elf_dynamic_fixture, fixture)
                        fixture.chmod(0o755)
                    if args.elf_interpreter_fixture:
                        qmp_path.with_name("elf-interpreter").mkdir()
                        files.append("elf-interpreter")
                        for source, name in zip(args.elf_interpreter_fixture, ("interp-main", "ld-plan9-smoke")):
                            files.append(f"elf-interpreter/{name}")
                            fixture = qmp_path.parent / files[-1]
                            shutil.copyfile(source, fixture)
                            fixture.chmod(0o755)
                    if args.elf_init_fixtures:
                        for source, name in zip(args.elf_init_fixtures, ELF_INIT_FIXTURES):
                            files.append(name.decode())
                            fixture = qmp_path.parent / files[-1]
                            shutil.copyfile(source, fixture)
                            fixture.chmod(0o755)
                    qemu = append_of_rootfs(qmp_path.parent, qemu, files)
                if open_firmware_platform and args.arch == "sparc64":
                    qemu += [
                        "-netdev", "user,id=sabre0", "-device",
                        "e1000,netdev=sabre0,bus=pciB,addr=0,mac=52:54:00:12:34:56",
                        "-device", "pci-bridge,bus=pciB,addr=1,id=sabre-exp,chassis_nr=1",
                        "-netdev", "user,id=sabre1,net=10.0.3.0/24", "-device",
                        "e1000-82545em,netdev=sabre1,bus=sabre-exp,addr=2,mac=52:54:00:12:34:57",
                        "-netdev", "user,id=sabre2,net=10.0.4.0/24", "-device",
                        "virtio-net-pci,disable-legacy=on,iommu_platform=on,netdev=sabre2,bus=sabre-exp,addr=3,mac=52:54:00:12:34:58",
                        "-netdev", "user,id=sabre3,net=10.0.5.0/24", "-device",
                        "e1000-82544gc,netdev=sabre3,bus=sabre-exp,addr=4,mac=52:54:00:12:34:59",
                    ]
                ata_images = []
                if open_firmware_baseline and args.arch == "sparc64":
                    for unit, sectors in enumerate(SABRE_ATA_SECTORS):
                        image = Path(tmp) / f"ata{unit}.img"
                        with image.open("xb") as disk:
                            for offset, seed in sectors:
                                disk.seek(offset)
                                disk.write(bytes((seed + index) & 0xff for index in range(512)))
                        ata_images.append(image)
                        qemu += ["-drive", f"if=ide,index={unit},file={image},format=raw"]
                dump_image = Path(tmp) / "dump.img" if args.dump else None
                if dump_image:
                    create_image(dump_image, "dump", 2 * int(qemu[qemu.index("-m") + 1]) << 20)
                    if args.arch in ("ppc32", "sparc64"):
                        qemu += checkpoint_drive(args.arch, dump_image)
                    else:
                        qemu += ["-drive", f"if=none,id=p9dump,file={dump_image},format=raw,cache=writeback",
                                 "-device", "nvme,drive=p9dump,serial=plan9-dump"]
                environment = None
                if args.xhci:
                    devices, writable, protected, initial = prepare_xhci(Path(tmp), args.arch)
                    qemu += devices
                if args.ac97:
                    devices, environment, playback = prepare_ac97(Path(tmp))
                    qemu += devices
                if args.swap_pressure:
                    qemu += swap_drive(args.arch, Path(tmp) / "swap.img", epapr=args.epapr)
                peer, guest = socket.socketpair()
                with peer, guest:
                    run_qemu(args, qemu, qmp_path, peer, guest, workers, log, selector, sock, environment,
                             dump_image)
                if args.xhci:
                    check_usb_images(writable, protected, initial)
                if args.ac97:
                    check_ac97_playback(playback)
                if ata_images:
                    for image, sectors in zip(ata_images, SABRE_ATA_SECTORS):
                        with image.open("rb") as disk:
                            for offset, seed in sectors:
                                disk.seek(offset)
                                if disk.read(512) != bytes(((seed + index) & 0xff) ^ 0xa5 for index in range(512)):
                                    raise RuntimeError(f"ATA sector at {offset} in {image.name} did not persist")
                if args.dump:
                    with dump_image.open("rb") as disk:
                        machine, _, segments, diagnostic = dump_info(disk)
                        if machine != MACHINES[kernel_arch(args.arch)] or sum(length for _, length, _ in segments) < 64 << 20:
                            raise RuntimeError("incomplete physical memory map in panic dump")
                        if not diagnostic or not diagnostic.startswith(b"PANIC: ") \
                                or not re.search(rb"Kernel backtrace \(return PCs, sp=0x[0-9a-f]+\)", diagnostic):
                            raise RuntimeError("panic diagnostic missing from ELF note")
                        if args.open_firmware:
                            kernel_path = args.dump_kernel or Path(args.log).parent / "kernel/plan9_kernel.elf"
                            check_of_dump_code(disk, segments, diagnostic, kernel_path, args.arch)
                        else:
                            marker = b"Plan9RustUEFI\0"
                            found = False
                            for _, length, offset in segments:
                                disk.seek(PAGE + offset)
                                tail = b""
                                while length and not found:
                                    chunk = disk.read(min(length, 1024 * 1024))
                                    found = marker in tail + chunk
                                    tail = chunk[-len(marker):]
                                    length -= len(chunk)
                            if not found:
                                raise RuntimeError("expected RAM marker missing from physical memory dump")
                        if args.dump_kernel:
                            print(symbolize_backtrace(diagnostic, machine, args.dump_kernel), end="", flush=True)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"{args.arch}: {error}; see {args.log}", file=sys.stderr)
        return 1
    checks = (("local 9P over pipe and user crash snapshot"
               + (", static ELF32 C ABI" if args.elf_abi_fixture else "")
               + (", and ELF32 interpreter execution" if args.elf_interpreter_fixture else ""))
              if args.arch == "ppc32" and args.mount else
              "swap pressure, data restoration and slot reuse" if args.swap_pressure else
              "Freescale ePAPR boot, virtual memory and SMP stress" if args.epapr else
              "PID 1 recovery, survival of the existing login, and shell respawn" if args.init_recovery else
              "freestanding kernel tests" if args.kernel_test else
              "panic diagnostics, physical memory dump and dump preservation" if args.dump else
              "formatted panic, kernel backtrace and reboot" if args.panic and args.cpu_service else
              "formatted panic, kernel backtrace and halt" if args.panic else
              "block I/O stress, local root sync, abrupt shutdown recovery and corrupt checkpoint fallback" if args.rootdisk else
              "page-frame exhaustion, fork/exec refusal, 9P and exit recovery" if args.frame_pressure else
              "IA32 UEFI handoff, paging, PIT, ring 3 syscall return and page protection" if args.arch == "x86-probe" else
              "local password provisioning, verification and unprivileged change" if args.passwords else
              "two xHCI controllers, DMA, boot HID, multi-LUN USB disk I/O, FTDI duplex serial and nested hub hotplug" if args.xhci else
              "Open Firmware boot, project ELF and native Plan 9 a.out" if args.open_firmware and args.native_abi else
              "QEMU link restoration, slow TCP flow and socket reclamation" if args.network_recovery else
              "9P mounts and cancellation, DHCP, IPv4/IPv6 ICMP, TCP/UDP echo and listeners, UDP headers, DNS/CS, GRE, RUDP, ESP, ARP, ipmux, capture, dual-stack forwarding and traceroute" if args.network else
              "authenticated Fossil mount and permissions for three guest identities" if args.ticket_roles else
              "EXT4, NTFS, FAT32 and UFS image interoperability" if args.filesystem_images else
              "authsrv tickets with distinct client and server keys" if args.ticket_port else
              f"Fossil crash recovery and {'Rust Venti' if args.rust_venti else 'Venti'} archive restore" if args.plan9port else
              "Open Firmware handoff, page protection, shared kernel memory, init, rc, clock, segments, user process checks and shell I/O" if args.arch == "ppc32" else
              "Open Firmware handoff, shared kernel, init, rc, shell I/O and process regression" if open_firmware_baseline else
              "9P mount, authentication, fid lifetime, reply multiplexing, cancellation and disconnect" if args.mount else
              "native a.out loading, system calls, notes, fork and exec" if args.native_abi else
              f"{args.memory_mib} MiB QEMU memory, frame-pool initialization and guest shell" if args.memory_mib is not None else
              "rc differential tests" if args.rc_reference else
              "plan9port acid reads crash registers, stack memory and function bounds" if args.acid else
              "AHCI block I/O stress across three disks and two controllers" if args.ahci_storage else
              "CPU boot and site startup" if args.cpu_service else
              "AAN bidirectional reconnect with native 9front" if args.native_aan_iso else
              "AAN bidirectional replay, send-window progress and repeated disconnect during close" if args.aan else
              "Intel AC97 DMA, IRQ, playback and capture" if args.ac97 else
              "dp9ik TLS authentication, bidirectional transfer, script framing and shutdown" if args.tls_service else
              "native plumb messages through the Rust 9P plumber" if args.rust_plumber else
              "native plumb messages through the plan9port 9P plumber" if args.plumber else
              "sustained SMP execution and shared-segment TLB shootdowns" if args.smp_stress_seconds else
              "boot and shell, device/process listings, pipes, rc login profiles and environment groups")
    if args.firmware_seed is not None and (open_firmware_baseline or args.passwords):
        checks += ", Open Firmware RNG handoff and seed clearing"
    if open_firmware_baseline and args.arch == "sparc64":
        checks += ", Sabre ATA persistence, and E1000 and VirtIO INTx, DVMA, DHCP and ICMP"
    if open_firmware_baseline and args.arch == "power64":
        checks += ", pSeries PCI configuration, IOMMU DMA, E1000 and VirtIO DHCP and ICMP"
    if args.plan9port:
        client = "Rust" if args.rust_factotum else "plan9port"
        server = "Rust" if args.rust_factotum_server else "plan9port"
        checks += f" with {client} factotum client and {server} factotum server"
    print(f"{args.arch}: {checks} passed")
    return 0


def run_qemu(args, qemu, qmp_path, peer, guest, workers, log, selector, sock, environment, dump_image):
    network = []
    usb_serial = []
    fds = ()
    if args.xhci:
        fds += (guest.fileno(),)
        usb_serial = ["-chardev", f"socket,id=smokeserial,fd={guest.fileno()}"]
    if args.network:
        nic = next((part.removesuffix(",netdev=net0") for flag, part in zip(qemu, qemu[1:])
                    if flag == "-device" and part.endswith(",netdev=net0")), None)
        if nic is None:
            raise ValueError("network smoke requires a QEMU NIC with netdev=net0")
        nic = ",".join(option for option in nic.split(",") if not option.startswith("mac="))
        fds = (guest.fileno(),)
        network = ["-netdev", f"socket,id=wire,fd={guest.fileno()}",
                   "-device", f"{nic},netdev=wire,mac=52:54:00:9a:00:02"]
    with subprocess.Popen(qemu + network + usb_serial + ["-qmp", f"unix:{qmp_path},server=on,wait=off"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, pass_fds=fds, env=environment) as process:
        guest.close()
        lock = threading.Lock()
        esp_packets = Queue()
        raw_packets = Queue()
        wire = workers.submit(wire_peer, peer, lock, esp_packets, raw_packets) if args.network else None
        try:
            shell = SerialShell(process, selector, log)
            connect_qmp(sock, qmp_path, process)
            qmp = Qmp(sock)
            with qmp.stream:
                if args.epapr and not args.swap_pressure:
                    check_smp_stress(shell, qmp, args.arch, args.smp_stress_seconds)
                elif args.swap_pressure:
                    if not args.epapr:
                        select_boot(shell, qmp, args.arch, args.open_firmware)
                    check_swap_pressure(shell, qmp)
                elif args.arch == "ppc32" and (args.panic or args.dump):
                    check_panic(shell, qmp, args.arch, args.cpu_service, dump_image, open_firmware=True)
                elif args.arch == "ppc32" and not (args.network or args.network_recovery or args.plan9port):
                    check_ppc32_entry(shell, qmp, args.memory_mib, qmp_path.parent, args.kernel_test)
                    if args.frame_pressure:
                        check_frame_pressure(args.arch, shell, args.memory_mib)
                    if args.mount:
                        check_network_waits_and_limits(shell)
                        if args.elf_abi_fixture:
                            expect_line(shell, b"mkdir /tmp/libsys-source /tmp/libsys-target && /elf-abi-smoke",
                                        b"libsys-elf-smoke-ok")
                        if args.elf_interpreter_fixture:
                            expect_line(shell, b"mkdir /tmp/mnt9p && bind /elf-interpreter /tmp/mnt9p && echo elf-bound",
                                        b"elf-bound")
                            check_elf_interpreter(shell)
                        if args.elf_dynamic_fixture:
                            check_elf_dynamic(shell, b"/elf-dynamic-smoke")
                        if args.elf_init_fixtures:
                            check_elf_initializers(shell, b"")
                        check_pipe_mount(shell)
                        expect_line(shell, b"/bin/aux/procsmoke exportfs-pipe-io", b"exportfs-pipe-io-ok")
                        for check in (b"private-exportfs-mount", b"ramfs-mount", b"pipe-mux-budget"):
                            expect_line(shell, b"/bin/aux/procsmoke " + check, check + b"-ok", timeout=45)
                        expect_line(shell, b"/bin/aux/procsmoke crash-snapshot && rm /tmp/procsmoke.snap",
                                    b"crash snapshot verified", timeout=45)
                    if args.init_recovery:
                        check_init_recovery(shell, args.arch, qmp)
                elif args.memory_mib is not None:
                    configured = qmp.call("query-memory-size-summary")["base-memory"]
                    if configured != args.memory_mib << 20:
                        raise RuntimeError(f"QEMU configured {configured} bytes instead of {args.memory_mib} MiB")
                    select_boot(shell, qmp, args.arch, args.open_firmware)
                    check_guest_memory(args.arch, shell, configured)
                    if args.frame_pressure:
                        check_frame_pressure(args.arch, shell, args.memory_mib)
                elif args.kernel_test:
                    select_boot(shell, qmp, args.arch, args.open_firmware)
                    check_kernel_tests(shell)
                elif args.init_recovery:
                    select_boot(shell, qmp, args.arch, args.open_firmware)
                    boot = shell.read_prompt(90)
                    check_init_recovery(shell, args.arch, qmp, boot)
                elif args.network:
                    boot = shell.read_prompt(90)
                    if args.firmware_seed is not None and b"[kernel] firmware RNG initialized" not in boot:
                        raise RuntimeError("kernel did not initialize the Open Firmware RNG seed")
                    udp_port = check_network(shell, qmp)
                    check_wire_network(shell, peer, lock, esp_packets, raw_packets, udp_port)
                elif args.network_recovery:
                    shell.read_prompt(90)
                    check_network_recovery(shell, qmp)
                elif args.smp_stress_seconds:
                    select_boot(shell, qmp, args.arch, args.open_firmware)
                    check_smp_stress(shell, qmp, args.arch, args.smp_stress_seconds)
                elif args.open_firmware and not (args.panic or args.dump or args.mount or args.passwords
                                                 or args.xhci or args.aan or args.tls_service or args.plan9port):
                    check_open_firmware(args.arch, shell, qmp, qmp_path.parent, args.native_abi,
                                        args.native_plan9_echo is not None, args.firmware_seed)
                elif args.arch == "x86-probe":
                    check_ia32_entry(shell)
                elif args.mount:
                    shell.read_prompt(90)
                    wait_for_dhcp(shell)
                    static_fixture = args.elf_abi_fixture.read_bytes() if args.elf_abi_fixture else None
                    interpreter_fixtures = None
                    if args.elf_interpreter_fixture:
                        program, interpreter = args.elf_interpreter_fixture
                        interpreter_fixtures = {b"interp-main": program.read_bytes(),
                                                b"ld-plan9-smoke": interpreter.read_bytes()}
                    if args.elf_dynamic_fixture:
                        if interpreter_fixtures is None:
                            interpreter_fixtures = {}
                        interpreter_fixtures[b"elf-dynamic"] = args.elf_dynamic_fixture.read_bytes()
                    if args.elf_init_fixtures:
                        if interpreter_fixtures is None:
                            interpreter_fixtures = {}
                        interpreter_fixtures.update(
                            (name, path.read_bytes()) for name, path in zip(ELF_INIT_FIXTURES, args.elf_init_fixtures))
                    check_9p_mount(shell, static_fixture, interpreter_fixtures)
                elif args.native_abi:
                    boot = shell.read_prompt(90)
                    cpus = check_x86_smp(shell, qmp, boot) if kernel_arch(args.arch) in ("x86", "x86_64") else 1
                    expect_line(shell, b"/bin/aux/procsmoke segments", b"segments-smoke-ok")
                    wait_for_dhcp(shell)
                    check_native_abi(shell, args.arch, args.native_plan9_echo, args.native_plan9_utilities, cpus)
                    expect_line(shell, b"/bin/aux/procsmoke clock", b"clock-smoke-ok")
                elif args.panic or args.dump:
                    check_panic(shell, qmp, args.arch, args.cpu_service, dump_image, args.open_firmware)
                elif args.xhci:
                    check_xhci(shell, qmp)
                    check_xhci_serial(shell, qmp, peer, workers)
                elif args.ac97:
                    check_ac97(shell, qmp)
                elif args.aan:
                    shell.read_prompt(90)
                    wait_for_dhcp(shell)
                    if args.native_aan_iso:
                        check_native_aan(shell, args.native_aan_iso,
                                         Path(args.log).with_name("native-aan-9front-serial.log"))
                    else:
                        check_aan_reconnect(shell)
                elif args.tls_service:
                    boot = shell.read_prompt(90)
                    if args.virtio_rng and b"[kernel] virtio RNG initialized" not in boot:
                        raise RuntimeError("the guest did not seed its CSPRNG from the PCI VirtIO RNG")
                    if args.firmware_seed is not None and b"[kernel] firmware RNG initialized" not in boot:
                        raise RuntimeError("kernel did not initialize the Open Firmware RNG seed")
                    with open(Path(args.log).with_name("tls-service-host.log"), "wb", buffering=0) as host_log:
                        check_tls_service(shell, args.tls_service.resolve(strict=True), host_log)
                elif args.cpu_service:
                    shell.read_until(re.compile(MENU_MARKER), 90, "UEFI boot menu")
                    if args.arch == "mips64el":
                        shell.send(b"3")
                    else:
                        qmp.key("down")
                        qmp.key("down")
                        qmp.key("ret")
                    shell.read_prompt(45)
                    expect_line(shell, b"echo $service $sysname", b"cpu plan9")
                    shell.command(b"echo 'cpurcsmoke=site' > /rc/bin/cpurc.local")
                    expect_line(shell, b"rc -l -c 'echo $cpurcsmoke'", b"site")
                elif args.passwords:
                    boot = shell.read_prompt(90)
                    if args.virtio_rng and b"[kernel] virtio RNG initialized" not in boot:
                        raise RuntimeError("the guest did not seed its CSPRNG from the PCI VirtIO RNG")
                    if args.firmware_seed is not None and b"[kernel] firmware RNG initialized" not in boot:
                        raise RuntimeError("SPARC64 did not initialize its RNG from Open Firmware")
                    expect_line(shell, b"/bin/aux/procsmoke random ready", b"random-smoke-ok", timeout=45)
                    expect_line(shell, b"passwd glenda < /dev/null", b"passwd: invalid or incomplete password input")
                    expect_line(shell, b"useradd -M authbefore", b"useradd: created authbefore")
                    for user in (b"glenda", b"authbefore"):
                        shell.send(b"passwd " + user)
                        shell.read_until(re.compile(b"New password: "), 15, "new password prompt")
                        shell.send(b"demo-old")
                        shell.read_until(re.compile(b"Retype new password: "), 15, "password confirmation prompt")
                        shell.send(b"demo-old")
                        if b"passwd: password updated" not in shell.read_prompt(60):
                            raise RuntimeError(f"could not set the local password for {user!r}")
                    expect_line(shell, b"usermod -l root authbefore || echo duplicate-rejected", b"duplicate-rejected")
                    expect_line(shell, b"useradd -M -u 4294967296 overflow || echo invalid-uid", b"invalid-uid")
                    expect_line(shell, b"usermod authbefore -g || echo missing-group", b"missing-group")
                    expect_line(shell, b"useradd -d /etc/passwd/child badhome || echo home-rejected", b"home-rejected")
                    expect_line(shell, b"useradd -M badhome", b"useradd: created badhome")
                    expect_line(shell, b"useradd -d /usr/account-test/home hometest && cat /usr/account-test/home/lib/profile",
                                b"path=(. /bin /usr/bin /usr/sbin)")
                    expect_line(shell, b"group add -g 4096 shared", b"group: created shared")
                    expect_line(shell, b"usermod -aG shared authbefore", b"usermod: added authbefore to shared")
                    expect_line(shell, b"usermod -l authafter authbefore", b"usermod: updated authbefore")
                    expect_line(shell, b"group", b"shared:x:4096:authafter")
                    expect_line(shell, b"group del no-such-group || echo invalid-group", b"invalid-group")
                    expect_line(shell, b"group del authafter || echo primary-group-in-use", b"primary-group-in-use")
                    expect_line(shell, b"usermod -rG shared authafter && group", b"shared:x:4096:")
                    expect_line(shell, b"group del shared", b"group: deleted shared")
                    expect_line(shell, b"useradd -M authbefore", b"useradd: created authbefore")
                    expect_line(shell, b"echo wrong-password | auth/login glenda || echo bad-password-rejected",
                                b"bad-password-rejected")
                    expect_line(shell, b"mkdir /tmp/login-overlay && touch /tmp/login-marker && echo login-test-ready",
                                b"login-test-ready")
                    output = shell.command(
                        b"@ { login_marker=parent; bind /tmp /tmp/login-overlay && "
                        b"{ for(line in demo-old 'whoami' 'pwd' 'echo $service' "
                        b"'test -e /tmp/login-overlay/login-marker || echo namespace-isolated' "
                        b"'test -e /env/login_marker || echo environment-isolated' "
                        b"'echo wrong-password | auth/login glenda || echo same-user-password-rejected' "
                        b"'exit') echo $line } | auth/login glenda }").partition(b"\n")[2].splitlines()
                    output = [line for line in output if not line.startswith(b"[fs] ")]
                    if output != [b"Password: ", b"glenda", b"/usr/glenda", b"con", b"namespace-isolated",
                                  b"environment-isolated", b"Password: ", b"login: incorrect login",
                                  b"same-user-password-rejected"]:
                        raise RuntimeError(f"local login did not isolate credentials and session: {output!r}")
                    expect_line(shell, b"{ for(line in demo-old 'pwd' 'exit') echo $line } | auth/login authafter", b"/")
                    expect_line(shell, b"whoami", b"root")
                    expect_line(shell, b"/bin/aux/procsmoke passwords", b"password-smoke-ok", 120)
                elif args.plumber or args.rust_plumber:
                    shell.read_prompt(90)
                    wait_for_dhcp(shell)
                    with open(Path(args.log).with_name("plumb-host.log"), "wb", buffering=0) as host_log:
                        check_plumber(shell, args.plumber, args.rust_plumber, host_log)
                elif args.rc_reference:
                    shell.read_prompt(90)
                    check_rc_reference(shell, args.rc_reference)
                elif args.acid:
                    shell.read_prompt(90)
                    wait_for_dhcp(shell)
                    check_acid(shell, args.acid, args.native_acid_iso, Path(args.log).with_name("native-acid-serial.log"))
                elif args.plan9port:
                    boot = shell.read_prompt(90)
                    if args.arch == "ppc32" and b"[kernel] virtio RNG initialized" not in boot:
                        raise RuntimeError("PPC32 did not seed its CSPRNG from the PCI VirtIO RNG")
                    wait_for_dhcp(shell)
                    with open(Path(args.log).with_name("native-9p-host.log"), "wb", buffering=0) as host_log:
                        check_native_9p(shell, args.plan9port, host_log, args.ticket_port, args.rust_venti,
                                        args.rust_factotum, args.rust_factotum_server, args.ticket_protocol,
                                        args.rust_fossil, args.ticket_roles)
                else:
                    check_boot(args.arch, shell, qmp, Path(args.log).resolve().parent)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            log.write(process.stdout.read())
            if wire:
                wire.result(timeout=5)


if __name__ == "__main__":
    sys.exit(main())
