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
from pathlib import Path

SOCKET_CANDIDATES = (
    "/var/run/clamav/clamd.ctl", "/run/clamav/clamd.ctl", "/var/run/clamd.scan/clamd.sock",
    "/run/clamd.scan/clamd.sock", "/tmp/clamd.socket",
)
ENV_SOCKET = "CLAMD_SOCKET"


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
        for cand in ([env] if env else []) + list(SOCKET_CANDIDATES):
            try:
                if cand and os.path.exists(cand) and _ping(cand):
                    return cls("socket", cand)
            except OSError:
                continue
        exe = shutil.which("clamdscan")
        if exe:
            return cls("clamdscan", exe)
        if allow_clamscan:
            exe = shutil.which("clamscan")
            if exe:
                return cls("clamscan", exe)
        return None

    def scan(self, path: Path) -> list[str]:
        """Return the signature names found in `path`. Raise RuntimeError on engine error."""
        if self.method == "socket":
            return self._scan_socket(path)
        cmd = [self.target, "--no-summary"]
        if self.method == "clamdscan":
            cmd.append("--fdpass")
        cmd.append(str(path))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        except (OSError, subprocess.SubprocessError) as e:
            raise RuntimeError(f"{self.method} failed: {e}") from e
        found, errors = parse_output(r.stdout)
        if r.returncode == 1 or found:
            return found or ["unknown"]
        if r.returncode not in (0, 1) or errors:
            raise RuntimeError((errors[0] if errors else r.stderr.strip() or f"exit code {r.returncode}")[:200])
        return []

    def _scan_socket(self, path: Path) -> list[str]:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s, open(path, "rb") as fh:
                s.settimeout(self.timeout)
                s.connect(self.target)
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
