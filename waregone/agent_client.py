"""Client for the Rust background agent (`wg-agent`). No Qt, no extra packages.

The agent answers one JSON line per request. The endpoint follows the same rules as
`rust/crates/wg-agent/src/ipc.rs`:

* Linux: a Unix socket, ``$WG_AGENT_SOCKET``, else ``$XDG_RUNTIME_DIR/waregone/agent.sock``,
  else ``$WAREGONE_HOME/run/agent.sock``.
* Windows: a named pipe, ``$WG_AGENT_SOCKET``, else ``\\\\.\\pipe\\waregone-agent-<USERNAME>``.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

UNIT = "wg-agent.service"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"   # Windows login start (per user)
RUN_VALUE = "WaregoneAgent"


class AgentError(Exception):
    """The agent did not answer, or answered with an error."""


def _home() -> Path:
    env = os.environ.get("WAREGONE_HOME")
    return Path(env) if env else Path.home() / ".waregone"


def config_path() -> Path:
    """The agent settings file (`wg-agent config` writes the same file)."""
    return _home() / "agent.json"


def load_config() -> dict:
    """The agent settings. Missing keys use the agent defaults; a broken file gives {}."""
    try:
        data = json.loads(config_path().read_bytes())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_config(**updates) -> None:
    """Change some agent settings. The agent reads them when it starts."""
    data = load_config()
    data.update(updates)
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


WINDOWS = sys.platform == "win32"
PIPE_BUSY = 231  # ERROR_PIPE_BUSY: all pipe instances are in use; try again
MAX_RESPONSE = 16 << 20


def socket_path() -> Path:
    if os.environ.get("WG_AGENT_SOCKET"):
        return Path(os.environ["WG_AGENT_SOCKET"])
    if WINDOWS:
        user = re.sub(r"[^A-Za-z0-9._-]", "", os.environ.get("USERNAME", ""))
        return Path(rf"\\.\pipe\waregone-agent-{user}")
    run = os.environ.get("XDG_RUNTIME_DIR")
    if run:
        return Path(run) / "waregone" / "agent.sock"
    return _home() / "run" / "agent.sock"


def supported() -> bool:
    return WINDOWS or hasattr(socket, "AF_UNIX")


def _ask_socket(p: str, line: bytes, timeout: float) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(p)
        s.sendall(line)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_RESPONSE:
                raise AgentError("response too large")
        return buf


def _ask_pipe(p: str, line: bytes, timeout: float) -> bytes:
    """One request on a Windows named pipe. A busy pipe is tried again until ``timeout``."""
    end = time.monotonic() + timeout
    while True:
        try:
            f = open(p, "r+b", buffering=0)
            break
        except OSError as e:
            if getattr(e, "winerror", None) != PIPE_BUSY or time.monotonic() > end:
                raise
            time.sleep(0.05)
    with f:
        f.write(line)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = f.read(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_RESPONSE:
                raise AgentError("response too large")
        return buf


def request(req: dict, path: Path | None = None, timeout: float = 3.0) -> dict:
    """Send one request; return the response. Raises AgentError."""
    if not supported():
        raise AgentError("the background agent is not supported on this system")
    p = str(path or socket_path())
    line = (json.dumps(req) + "\n").encode()
    try:
        buf = (_ask_pipe if WINDOWS else _ask_socket)(p, line, timeout)
    except OSError as e:
        raise AgentError(f"the agent is not running ({e.strerror or e})") from None
    try:
        resp = json.loads(buf.decode("utf-8", errors="replace"))
    except ValueError:
        raise AgentError("bad response from the agent") from None
    if not resp.get("ok"):
        raise AgentError(str(resp.get("error", "request failed")))
    return resp


def status() -> dict | None:
    """The agent status, or None if it does not run."""
    try:
        return request({"cmd": "status"})
    except AgentError:
        return None


def alerts(after: int = 0, include_info: bool = False, limit: int = 500) -> tuple[list[dict], int]:
    """Events with a sequence number above ``after`` and the last sequence number."""
    r = request({"cmd": "alerts", "after": after, "all": include_info, "limit": limit})
    return list(r.get("events", [])), int(r.get("last_seq", 0))


def stop() -> None:
    request({"cmd": "stop"})


def find_binary() -> Path | None:
    """The wg-agent program: next to this package's repository build, in ~/.local/bin, or on PATH."""
    from .rust_engine import find_rust_binary
    return find_rust_binary("wg-agent")


def _run_value() -> str | None:
    """The Windows login start command (HKCU Run value), or None."""
    try:
        import winreg  # Windows only
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            return str(winreg.QueryValueEx(k, RUN_VALUE)[0])
    except (ImportError, OSError):
        return None


def unit_installed() -> bool:
    """True if the agent starts at login (systemd user unit, or the Windows Run value)."""
    if WINDOWS:
        return _run_value() is not None
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return (base / "systemd" / "user" / UNIT).is_file()


def _systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=20)


def start() -> str:
    """Start the agent: with systemd if the service is installed, else as a background process."""
    if not WINDOWS and unit_installed() and shutil.which("systemctl"):
        r = _systemctl("start", UNIT)
        if r.returncode != 0:
            raise AgentError(r.stderr.strip() or "systemctl start failed")
        return "started with systemd"
    exe = find_binary()
    if exe is None:
        raise AgentError("wg-agent was not found. Build it: cd rust && cargo build --release")
    if WINDOWS:
        # wg-agentw is the same agent without a console window.
        from .rust_engine import find_rust_binary
        w = find_rust_binary("wg-agentw")
        cmd = [str(w), "run"] if w else [str(exe), "run", "--quiet"]
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=flags)
        exe = Path(cmd[0])
    else:
        subprocess.Popen([str(exe), "run", "--quiet"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    return f"started {exe}"


def install_service() -> str:
    """Start the agent now and at each login: the systemd user unit, or on Windows the
    per-user Run registry value (`wg-agent service install` writes both kinds)."""
    exe = find_binary()
    if exe is None:
        raise AgentError("wg-agent was not found. Build it: cd rust && cargo build --release")
    r = subprocess.run([str(exe), "service", "install"], capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise AgentError(r.stderr.strip() or "wg-agent service install failed")
    if WINDOWS:
        if status() is None:
            start()
        return "The agent now starts at each login."
    for args in (("daemon-reload",), ("enable", "--now", UNIT)):
        r = _systemctl(*args)
        if r.returncode != 0:
            raise AgentError(r.stderr.strip() or f"systemctl {' '.join(args)} failed")
    return "The agent now starts at each login."
