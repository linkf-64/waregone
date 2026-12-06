"""Optional ClamAV engine: clamd unix socket, `clamdscan`, or `clamscan`.

Waregone does not bundle ClamAV. `ClamAV.detect()` returns None when no engine exists.
Auto mode uses only the fast daemon methods (socket, clamdscan). `clamscan` loads the
whole database for every call (slow), so it needs `allow_clamscan=True`.
"""
from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import sys
from pathlib import Path

SOCKET_CANDIDATES = (
    "/var/run/clamav/clamd.ctl", "/run/clamav/clamd.ctl", "/var/run/clamd.scan/clamd.sock",
    "/run/clamd.scan/clamd.sock", "/tmp/clamd.socket",
)
ENV_SOCKET = "CLAMD_SOCKET"
ENV_TCP = "CLAMD_TCP"            # "host:port" of clamd (the only way clamd listens on Windows)
DEFAULT_TCP = "127.0.0.1:3310"   # clamd default TCPSocket / TCPAddr
WINDOWS_DIRS = (r"C:\Program Files\ClamAV", r"C:\Program Files (x86)\ClamAV", r"C:\ClamAV")


def _find_exe(name: str) -> str | None:
    """shutil.which, plus the usual ClamAV install folders on Windows (not on PATH by default)."""
    exe = shutil.which(name)
    if exe or sys.platform != "win32":
        return exe
    for d in WINDOWS_DIRS:
        cand = os.path.join(d, name + ".exe")
        if os.path.isfile(cand):
            return cand
    return None


def _split_tcp(target: str) -> tuple[str, int]:
    host, _, port = target.rpartition(":")
    return host or "127.0.0.1", int(port)


def parse_output(text: str) -> tuple[list[str], list[str]]:
    """Parse clamscan/clamdscan output. Return (signature names, error lines)."""
    found: list[str] = []
    errors: list[str] = []
    for line in text.splitlines():
        line = line.strip().rstrip("\0")
        if line.endswith(" FOUND"):
            _, _, rest = line.partition(": ")
            found.append(rest[: -len(" FOUND")].strip())
        elif line.endswith(" ERROR"):
            errors.append(line)
    return found, errors


class ClamAV:
    """Wrapper around one ClamAV access method. `method` is socket|clamdscan|clamscan."""

    def __init__(self, method: str, target: str, timeout: float = 120.0):
        self.method = method
        self.target = target  # socket path or executable path
        self.timeout = timeout

    @classmethod
    def detect(cls, allow_clamscan: bool = False) -> "ClamAV | None":
        env = os.environ.get(ENV_SOCKET)
        if hasattr(socket, "AF_UNIX"):       # missing in Python on Windows before 3.13
            for cand in ([env] if env else []) + list(SOCKET_CANDIDATES):
                try:
                    if cand and os.path.exists(cand) and _ping(cand):
                        return cls("socket", cand)
                except OSError:
                    continue
        tcp = os.environ.get(ENV_TCP) or (DEFAULT_TCP if sys.platform == "win32" else "")
        if tcp:
            try:
                if _ping_tcp(tcp):
                    return cls("tcp", tcp)
            except (OSError, ValueError):
                pass
        exe = _find_exe("clamdscan")
        if exe:
            return cls("clamdscan", exe)
        if allow_clamscan:
            exe = _find_exe("clamscan")
            if exe:
                return cls("clamscan", exe)
        return None

    def scan(self, path: Path) -> list[str]:
        """Return the signature names found in `path`. Raise RuntimeError on engine error."""
        if self.method in ("socket", "tcp"):
            return self._scan_socket(path)
        cmd = [self.target, "--no-summary"]
        if self.method == "clamdscan" and sys.platform != "win32":
            cmd.append("--fdpass")           # fd passing needs a unix socket: not on Windows
        cmd.append(str(path))
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                               timeout=self.timeout, **kw)
        except (OSError, subprocess.SubprocessError) as e:
            raise RuntimeError(f"{self.method} failed: {e}") from e
        found, errors = parse_output(r.stdout)
        if r.returncode == 1 or found:
            return found or ["unknown"]
        if r.returncode not in (0, 1) or errors:
            raise RuntimeError((errors[0] if errors else r.stderr.strip() or f"exit code {r.returncode}")[:200])
        return []

    def _connect(self) -> socket.socket:
        if self.method == "tcp":
            host, port = _split_tcp(self.target)
            return socket.create_connection((host, port), timeout=self.timeout)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.target)
        return s

    def _scan_socket(self, path: Path) -> list[str]:
        try:
            with self._connect() as s, open(path, "rb") as fh:
                s.sendall(b"zINSTREAM\0")
                for chunk in iter(lambda: fh.read(1 << 16), b""):
                    s.sendall(struct.pack(">I", len(chunk)) + chunk)
                s.sendall(struct.pack(">I", 0))
                reply = b""
                while not reply.endswith(b"\0") and (part := s.recv(4096)):
                    reply += part
        except OSError as e:
            raise RuntimeError(f"clamd socket error: {e}") from e
        text = reply.decode(errors="replace").strip("\0\n ")
        found, errors = parse_output(text)
        if errors or text.endswith("ERROR"):
            raise RuntimeError(text[:200])
        return found


def _ping(sock_path: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(sock_path)
            s.sendall(b"zPING\0")
            return s.recv(16).startswith(b"PONG")
    except OSError:
        return False


def _ping_tcp(target: str) -> bool:
    host, port = _split_tcp(target)
    try:
        with socket.create_connection((host, port), timeout=2) as s:
            s.sendall(b"zPING\0")
            return s.recv(16).startswith(b"PONG")
    except OSError:
        return False
