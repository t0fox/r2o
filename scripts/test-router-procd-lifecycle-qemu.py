#!/usr/bin/env python3
"""Проверить жизненный цикл службы R2O в настоящем procd через QEMU.

При запуске в WSL укажите пути на E: в R2O_OPENWRT_QEMU_KERNEL и
R2O_QEMU_ARTIFACT_DIR.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time


def require_on_e(path: pathlib.Path, label: str) -> pathlib.Path:
    resolved = path.resolve()
    if not resolved.is_relative_to(pathlib.Path("/mnt/e")):
        raise SystemExit(f"{label} must be on E: (/mnt/e): {resolved}")
    return resolved


def cpio_entry(name: str, data: bytes, mode: int, inode: int) -> bytes:
    encoded_name = name.encode() + b"\0"
    fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded_name), 0]
    header = b"070701" + b"".join(f"{field:08x}".encode() for field in fields)
    entry = header + encoded_name
    entry += b"\0" * (-len(entry) % 4)
    entry += data
    entry += b"\0" * (-len(data) % 4)
    return entry


class Guest:
    def __init__(self, process: subprocess.Popen[bytes], serial: socket.socket, log: pathlib.Path):
        self.process = process
        self.serial = serial
        self.log = log

    def read_until(self, token: bytes, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        received = bytearray()
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"QEMU exited with {self.process.returncode}")
            try:
                chunk = self.serial.recv(8192)
            except TimeoutError:
                continue
            if not chunk:
                continue
            received.extend(chunk)
            with self.log.open("ab") as output:
                output.write(chunk)
            if token in received:
                return bytes(received)
        excerpt = bytes(received[-1200:]).decode("utf-8", "replace")
        raise TimeoutError(f"timed out waiting for {token!r}: {excerpt}")

    def drain(self) -> None:
        while True:
            try:
                chunk = self.serial.recv(8192)
            except TimeoutError:
                return
            if not chunk:
                return
            with self.log.open("ab") as output:
                output.write(chunk)

    def command(self, name: str, command: str, timeout: float = 20) -> str:
        self.drain()
        self.serial.sendall((command + "\n").encode())
        result = self.read_until(b"~#", timeout).decode("utf-8", "replace").replace("\r", "")
        print(f"--- {name} ---\n{result[-2600:]}")
        return result


def trace_lines(output: str) -> list[str]:
    return [line.strip() for line in output.splitlines() if line.strip() in {
        "R2O:start", "R2O:stop"
    }]


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parents[1]
    kernel = require_on_e(pathlib.Path(os.environ["R2O_OPENWRT_QEMU_KERNEL"]), "QEMU kernel")
    artifacts = require_on_e(pathlib.Path(os.environ["R2O_QEMU_ARTIFACT_DIR"]), "artifact directory")
    artifacts.mkdir(parents=True, exist_ok=True)
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu:
        raise SystemExit("qemu-system-aarch64 is required in WSL")
    if not kernel.is_file():
        raise SystemExit(f"QEMU kernel not found: {kernel}")

    r2o_script = repo / "router" / "openwrt-init"
    today = time.strftime("%Y-%m-%d")
    serial_log = artifacts / f"r2o-procd-lifecycle-{today}.log"
    qemu_log = artifacts / f"r2o-procd-lifecycle-{today}-qemu.log"
    serial_log.unlink(missing_ok=True)
    qemu_log.unlink(missing_ok=True)

    with tempfile.TemporaryDirectory(prefix="r2o-procd-", dir=artifacts) as temporary:
        overlay = pathlib.Path(temporary) / "init-overlay.cpio"
        entries = [
            ("etc/init.d/r2o", r2o_script.read_bytes(), stat.S_IFREG | 0o755),
            ("etc/rc.d/S99r2o", b"../init.d/r2o", stat.S_IFLNK | 0o777),
        ]
        archive = b"".join(cpio_entry(name, data, mode, index + 1)
                           for index, (name, data, mode) in enumerate(entries))
        overlay.write_bytes(archive + cpio_entry("TRAILER!!!", b"", 0, 10))

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        args = [
            qemu, "-machine", "virt", "-cpu", "cortex-a57", "-smp", "2", "-m", "128M",
            "-kernel", str(kernel), "-initrd", str(overlay), "-append", "console=ttyAMA0",
            "-netdev", "user,id=management", "-device", "virtio-net-device,netdev=management",
            "-no-reboot", "-display", "none", "-monitor", "none",
            "-serial", f"tcp:127.0.0.1:{port},server=on,wait=off",
        ]
        with qemu_log.open("wb") as output:
            process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.STDOUT, start_new_session=True)
        serial = socket.socket()
        serial.settimeout(0.3)
        try:
            deadline = time.monotonic() + 30
            while True:
                try:
                    serial.connect(("127.0.0.1", port))
                    break
                except OSError:
                    if process.poll() is not None:
                        raise RuntimeError(f"QEMU exited with {process.returncode}")
                    if time.monotonic() >= deadline:
                        raise TimeoutError("QEMU serial did not start")
                    time.sleep(0.2)
            guest = Guest(process, serial, serial_log)
            guest.read_until(b"Please press Enter", 35)
            serial.sendall(b"\n")
            boot = guest.read_until(b"~#", 15)
            if b"OpenWrt 25.12.5" not in boot:
                raise AssertionError("expected the pinned OpenWrt 25.12.5 initramfs image")
            print("OpenWrt 25.12.5 запустил procd с установленной службой R2O.")
            # Консоль появляется до автоматического запуска служб из rc.d.
            autostarted = guest.command(
                "wait for cold-boot worker",
                "i=0; while [ \"$i\" -lt 35 ] && ! ps w | grep -q '[r]2o boot_wait'; "
                "do i=$((i + 1)); sleep 1; done; "
                "ps w | grep '[b]oot_wait' || echo NO_BOOT_WAITERS",
                timeout=40,
            )
            if "/etc/init.d/r2o boot_wait" not in autostarted:
                raise AssertionError("OpenWrt cold boot must start the R2O worker automatically")

            workers = guest.command(
                "start the worker through rc.d",
                '/etc/rc.d/S99r2o start; sleep 1; ps w | grep "[b]oot_wait"',
            )
            if "/etc/init.d/r2o boot_wait" not in workers:
                raise AssertionError("the R2O rc.d entry must start its procd worker")
            detached_waiters = guest.command(
                "detach the worker before /opt appears",
                '/etc/init.d/r2o detach && echo R2O_DETACHED; sleep 1; '
                'ps w | grep "[b]oot_wait" || echo NO_BOOT_WORKERS',
            )
            if "R2O_DETACHED" not in detached_waiters.splitlines():
                raise AssertionError(f"detach must succeed: {detached_waiters[-1000:]}")
            if "NO_BOOT_WORKERS" not in detached_waiters.splitlines():
                raise AssertionError("detach must cancel the pending boot worker")

            restarted_waiters = guest.command(
                "restart the detached worker",
                '/etc/rc.d/S99r2o start; sleep 1; '
                'ps w | grep "[b]oot_wait"',
            )
            if "/etc/init.d/r2o boot_wait" not in restarted_waiters:
                raise AssertionError("the detached worker must be startable again")
            stopped_waiters = guest.command(
                "stop the restarted worker before /opt appears",
                '/etc/init.d/r2o stop; sleep 1; '
                'ps w | grep "[b]oot_wait" || echo NO_BOOT_WORKERS',
            )
            if "NO_BOOT_WORKERS" not in stopped_waiters.splitlines():
                raise AssertionError("stop must cancel the pending boot worker")

            guest.command("prepare /opt fixtures", "mkdir -p /opt/etc/init.d /opt/r2o")
            guest.command(
                "install R2O service fixture",
                "cat > /opt/etc/init.d/S99r2o <<'SH'\n"
                "#!/bin/sh\n"
                "case \"${1:-}\" in\n"
                "  start|supervise|boot-recover)\n"
                "    [ -e /tmp/r2o-procd-r2o-alive ] && exit 0\n"
                "    : > /tmp/r2o-procd-r2o-alive\n"
                "    echo R2O:start >> /tmp/r2o-procd-trace\n"
                "    ;;\n"
                "  stop) rm -f /tmp/r2o-procd-r2o-alive; echo R2O:stop >> /tmp/r2o-procd-trace ;;\n"
                "  *) exit 2 ;;\n"
                "esac\n"
                "SH\nchmod 755 /opt/etc/init.d/S99r2o",
            )
            guest.command(
                "install manager and config",
                "cat > /opt/r2o/r2o-manager <<'SH'\n"
                "#!/bin/sh\n"
                "case \"${1:-}\" in\n"
                "  --help) printf 'usage: r2o-manager boot-supervise --root DIR\\n' ;;\n"
                "  boot-supervise)\n"
                "    shift\n"
                "    interval=60\n"
                "    while [ \"$#\" -gt 0 ]; do\n"
                "      case \"$1\" in --interval) interval=$2; shift 2 ;; *) shift ;; esac\n"
                "    done\n"
                "    [ \"$interval\" -ge 1 ] 2>/dev/null || interval=1\n"
                "    while :; do\n"
                "      /opt/etc/init.d/S99r2o boot-recover >/dev/null 2>&1 || true\n"
                "      sleep \"$interval\"\n"
                "    done ;;\n"
                "  *) exit 2 ;;\n"
                "esac\n"
                "SH\nchmod 755 /opt/r2o/r2o-manager; : > /opt/r2o/config",
            )
            canceled = guest.command(
                "canceled waiters do not start late",
                "test ! -e /tmp/r2o-procd-trace && echo CANCELLED_NO_LATE_START",
            )
            if "CANCELLED_NO_LATE_START" not in canceled.splitlines():
                raise AssertionError("a canceled waiter must not start after /opt appears")

            started = guest.command(
                "restart with delayed /opt ready",
                "/etc/rc.d/S99r2o start; sleep 3; cat /tmp/r2o-procd-trace",
            )
            if trace_lines(started) != ["R2O:start"]:
                raise AssertionError(f"expected one start: {trace_lines(started)}")
            supervised = guest.command(
                "verify boot_wait handed off to the Rust supervisor",
                "ps w | grep '[b]oot-supervise' || echo NO_SUPERVISOR",
            )
            if "boot-supervise" not in supervised:
                raise AssertionError("boot_wait did not exec r2o-manager boot-supervise after /opt appeared")
            stopped = guest.command(
                "stop R2O and check no repeated start",
                "/etc/init.d/r2o stop; sleep 3; cat /tmp/r2o-procd-trace",
            )
            expected = ["R2O:start", "R2O:stop"]
            if trace_lines(stopped) != expected:
                raise AssertionError(f"expected one start/stop: {trace_lines(stopped)}")

            guest.command(
                "prepare recovery traces",
                ": > /tmp/r2o-procd-trace; rm -f /tmp/r2o-procd-r2o-alive",
            )
            recovery_start = guest.command(
                "start short R2O recovery monitor",
                "R2O_RECOVERY_INTERVAL=1 /etc/rc.d/S99r2o start; sleep 2; cat /tmp/r2o-procd-trace",
            )
            if trace_lines(recovery_start) != ["R2O:start"]:
                raise AssertionError(f"service recovery setup unexpectedly repeated starts: {trace_lines(recovery_start)}")

            recovery = guest.command(
                "recover an R2O engine crash",
                "rm -f /tmp/r2o-procd-r2o-alive; "
                "i=0; while [ \"$i\" -lt 8 ] && [ ! -e /tmp/r2o-procd-r2o-alive ]; "
                "do sleep 1; i=$((i + 1)); done; "
                "test -e /tmp/r2o-procd-r2o-alive && echo R2O_AUTO_RECOVERED; "
                "cat /tmp/r2o-procd-trace",
                timeout=15,
            )
            if "R2O_AUTO_RECOVERED" not in recovery.splitlines():
                raise AssertionError(f"procd did not automatically recover R2O: {recovery[-1200:]}")
            if trace_lines(recovery) != ["R2O:start", "R2O:start"]:
                raise AssertionError(f"unexpected automatic recovery trace: {trace_lines(recovery)}")

            recovery_stopped = guest.command(
                "stop the recovery worker",
                "/etc/init.d/r2o stop; sleep 1; cat /tmp/r2o-procd-trace",
            )
            expected = ["R2O:start", "R2O:start", "R2O:stop"]
            if trace_lines(recovery_stopped) != expected:
                raise AssertionError(f"stop must cancel recovery before stopping R2O: {trace_lines(recovery_stopped)}")

            print("OpenWrt ARM64 procd восстановил службу R2O после сбоя.")
            print("R2O=" + subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip())
            print(f"serial log: {serial_log}")
            print(f"QEMU log: {qemu_log}")
            return 0
        finally:
            serial.close()
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    raise SystemExit(main())
