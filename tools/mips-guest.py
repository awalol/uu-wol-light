"""Headless, isolated OpenWrt Malta guest control for MIPS Linux testing.

Only QEMU processes launched by this script are managed. The serial listener is
loopback-only. Uploads use a temporary loopback HTTP server and QEMU user-mode
networking; no host interface, LAN scan, or router connection is required.
"""

import argparse
import http.server
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import threading
import time
import uuid


ROOT = Path(__file__).resolve().parent.parent


def state_path(endian):
    return ROOT / "build" / "toolchain" / f"guest-{endian}.json"


def read_available(sock, duration=1.0):
    result = bytearray()
    deadline = time.monotonic() + duration
    sock.settimeout(0.15)
    while time.monotonic() < deadline:
        try:
            chunk = sock.recv(65536)
            if not chunk:
                break
            result.extend(chunk)
        except socket.timeout:
            pass
    return result


def serial_command(state, command, timeout=20):
    with socket.create_connection(("127.0.0.1", state["serial_port"]), 5) as sock:
        read_available(sock, 0.15)
        token = uuid.uuid4().hex
        begin = f"UU_BEGIN_{token}".encode()
        end = f"UU_END_{token}".encode()
        argv = shlex.split(command)
        if any(arg in (";", "&&", "||", "|") for arg in argv):
            raise ValueError("The minimal test guest runs a single argv command per call")
        wrapped = "RUN " + token + " " + " ".join(arg.encode().hex() for arg in argv) + "\n"
        sock.sendall(wrapped.encode())
        result = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result.extend(read_available(sock, 0.25))
            if end + b":" in result:
                break
        text = bytes(result).decode("utf-8", "replace").replace("\r", "")
        start = text.find(begin.decode() + "\n")
        finish = text.find(end.decode() + ":", max(start, 0))
        if start < 0 or finish < 0:
            raise RuntimeError("Guest command did not complete: " + text[-3000:])
        body = text[start + len(begin) + 1 : finish].strip()
        status = int(text[finish + len(end) + 1 :].splitlines()[0])
        return body, status


def start(args):
    state_file = state_path(args.endian)
    if state_file.exists():
        state = json.loads(state_file.read_text())
        try:
            output, status = serial_command(state, "uname -a", 3)
            if status == 0:
                print(output)
                print(json.dumps(state))
                return
        except (OSError, RuntimeError):
            pass
    qemu_name = "qemu-system-mipsel.exe" if args.endian == "le" else "qemu-system-mips.exe"
    qemu_candidates = list((ROOT / "tools" / "qemu-w64").rglob(qemu_name))
    if len(qemu_candidates) != 1:
        raise RuntimeError(f"Expected exactly one extracted {qemu_name}, got {qemu_candidates}")
    kernel = ROOT / "tools" / f"openwrt-24.10.5-malta-{args.endian}-vmlinux-initramfs.elf"
    initramfs = ROOT / "build" / "toolchain" / f"guest-{args.endian}-overlay.cpio"
    port = args.serial_port or (23001 if args.endian == "le" else 23002)
    log_path = ROOT / "build" / "toolchain" / f"guest-{args.endian}-qemu.log"
    # Loopback forwards permit testing the router's LAN discovery listeners.
    http_port=26363 if args.endian=="le" else 36363
    https_port=24554 if args.endian=="le" else 34554
    command = [
        str(qemu_candidates[0]),
        "-M", "malta",
        "-cpu", "24Kc",
        "-m", str(args.memory),
        "-kernel", str(kernel),
        "-initrd", str(initramfs),
        "-append", "console=ttyS0",
        "-display", "none",
        "-monitor", "none",
        "-serial", f"tcp:127.0.0.1:{port},server=on,wait=off",
        "-nic", f"user,model=pcnet,hostfwd=tcp:127.0.0.1:{http_port}-:16363,"
                f"hostfwd=tcp:127.0.0.1:{https_port}-:14554",
        "-no-reboot",
    ]
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    state = {
        "pid": process.pid,
        "endian": args.endian,
        "serial_port": port,
        "memory_mib": args.memory,
        "http_forward":http_port,
        "https_forward":https_port,
        "qemu_path": str(qemu_candidates[0]),
        "kernel_path": str(kernel),
        "command": command,
    }
    state_file.write_text(json.dumps(state, indent=2) + "\n")
    deadline = time.monotonic() + 55
    last_error = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited {process.returncode}: {log_path.read_text(errors='replace')}")
        try:
            output, status = serial_command(state, "uname -a", 3)
            if status == 0:
                setup, _ = serial_command(state, "grep MemTotal /proc/meminfo", 5)
                print(output)
                print(setup)
                print(json.dumps(state))
                return
            last_error = output
        except (OSError, RuntimeError) as error:
            last_error = str(error)
        time.sleep(0.25)
    raise RuntimeError("Guest startup timed out: " + last_error)


def run(args):
    state = json.loads(state_path(args.endian).read_text())
    command = "BACKGROUND " + args.command if args.background else args.command
    output, status = serial_command(state, command, args.timeout)
    print(output)
    raise SystemExit(status)


def upload(args):
    state = json.loads(state_path(args.endian).read_text())
    source = Path(args.file).resolve(strict=True)
    target = args.destination or ("/tmp/" + source.name)
    if "'" in target or "\n" in target:
        raise ValueError("Unsupported destination path")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/artifact":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(source.stat().st_size))
            self.end_headers()
            with source.open("rb") as file:
                while chunk := file.read(65536):
                    self.wfile.write(chunk)

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        output, status = serial_command(
            state, f"FETCH 'http://10.0.2.2:{server.server_port}/artifact' '{target}'", args.timeout
        )
        if status == 0 and f"FETCH wrote {source.stat().st_size} bytes " not in output:
            raise RuntimeError("Guest did not receive the exact source file length: " + output)
        print(output)
        raise SystemExit(status)
    finally:
        server.shutdown()
        server.server_close()


def stop(args):
    state_file = state_path(args.endian)
    state = json.loads(state_file.read_text())
    if os.name == "nt":
        # Exact recorded process only; process image verified before termination.
        result = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-Process -Id {int(state['pid'])} -ErrorAction SilentlyContinue).Path"],
            text=True,
        ).strip()
        if result and Path(result).resolve() != Path(state["qemu_path"]).resolve():
            raise RuntimeError("Recorded PID now belongs to a different executable")
        if result:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"Stop-Process -Id {int(state['pid'])} -Force"],
                check=True,
            )
    else:
        os.kill(state["pid"], 15)
    state_file.unlink()
    print("Stopped recorded guest", args.endian)


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--endian", choices=["le", "be"], default="le")
sub = parser.add_subparsers(dest="operation", required=True)
start_parser = sub.add_parser("start")
start_parser.add_argument("--serial-port", type=int)
start_parser.add_argument("--memory", type=int, default=128)
start_parser.set_defaults(function=start)
run_parser = sub.add_parser("run")
run_parser.add_argument("command")
run_parser.add_argument("--timeout", type=int, default=20)
run_parser.add_argument("--background", action="store_true")
run_parser.set_defaults(function=run)
upload_parser = sub.add_parser("upload")
upload_parser.add_argument("file")
upload_parser.add_argument("--destination")
upload_parser.add_argument("--timeout", type=int, default=20)
upload_parser.set_defaults(function=upload)
stop_parser = sub.add_parser("stop")
stop_parser.set_defaults(function=stop)
parsed = parser.parse_args()
parsed.function(parsed)
