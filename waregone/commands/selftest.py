"""`waregone selftest`: check that the main features work on this computer.

The test is safe. It runs inside a new temporary folder, uses only the EICAR test string
and random bytes, sets WAREGONE_HOME to that folder, installs nothing and removes all it
creates. It never reads or changes user files. Every check reports PASS, FAIL or SKIP.
Exit code 1 means at least one FAIL.

Written so the user can run it on a real Windows PC (see docs/windows-testing.md).
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Callable

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"
IS_WIN = sys.platform == "win32"


def register(sub) -> None:
    p = sub.add_parser("selftest", help="safe self-test of all features on this computer (PASS/FAIL/SKIP)")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--probe", action="store_true",
                   help="also run the decoy process-monitor test (takes about 10 seconds)")
    p.add_argument("--only", action="append", metavar="NAME",
                   help="run only the named check (repeatable; see --list)")
    p.add_argument("--list", action="store_true", help="list the check names and exit")
    p.set_defaults(fn=run)


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------

class Skip(Exception):
    """Raised by a check that cannot run here. The text is the reason."""


class Ctx:
    """Shared state: the temporary folder and the options."""

    def __init__(self, root: Path, probe: bool) -> None:
        self.root = root
        self.probe = probe
        self.home = root / "home"
        self.home.mkdir()

    def sub(self, name: str) -> Path:
        d = self.root / name
        d.mkdir(parents=True, exist_ok=True)
        return d


def is_elevated() -> bool:
    """True for Administrator (Windows) or root (Linux/macOS)."""
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _wait(pred: Callable[[], object], timeout: float = 15.0, step: float = 0.05):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


class _Events:
    def __init__(self) -> None:
        self.items: list = []
        self._lock = threading.Lock()

    def __call__(self, ev) -> None:
        with self._lock:
            self.items.append(ev)

    def find(self, kind: str):
        with self._lock:
            return [e for e in self.items if e.kind == kind]

    def kinds(self) -> list[str]:
        with self._lock:
            return [e.kind for e in self.items]


def _scanner():
    from ..scanner import Scanner
    return Scanner(clamav=False, vt=False)


def _write_eicar(path: Path) -> bytes:
    """Write the EICAR test file. An antivirus program may remove it at once: then SKIP."""
    from ..scanner import EICAR
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.write_bytes(EICAR)
    except PermissionError as e:
        raise Skip(f"cannot write the EICAR test file ({e}). An antivirus program probably blocked it. "
                   "Add an exclusion for the temporary folder for this test, then run again.")
    time.sleep(0.4)          # give a real-time antivirus a moment to react
    try:
        ok = path.read_bytes() == EICAR
    except OSError:
        ok = False
    if not ok:
        raise Skip("the EICAR test file was removed or blocked at once, so an antivirus program is "
                   "active. This is good. Add a temporary exclusion for the test folder to run this check.")
    return EICAR


def _hidden_attr(path: Path) -> bool | None:
    """True if the Windows hidden attribute is set. None when not on Windows."""
    if not IS_WIN:
        return None
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    k32.GetFileAttributesW.restype = ctypes.c_uint32
    a = k32.GetFileAttributesW(str(path))
    if a == 0xFFFFFFFF:
        raise OSError(f"GetFileAttributesW failed for {path}")
    return bool(a & 0x2)


# --------------------------------------------------------------------------------------
# Checks. Each returns a detail text, or raises Skip, or raises (= FAIL).
# --------------------------------------------------------------------------------------

def check_environment(ctx: Ctx) -> str:
    from .. import __version__
    py = sys.version_info
    if py < (3, 10):
        raise RuntimeError(f"Python {platform.python_version()} is too old (need 3.10 or newer)")
    return (f"waregone {__version__}, Python {platform.python_version()}, {platform.platform()}, "
            f"elevated={is_elevated()}")


def _dep(mod: str, extra: str, optional: bool = False) -> Callable[[Ctx], str]:
    def check(ctx: Ctx) -> str:
        try:
            m = __import__(mod)
        except ImportError as e:
            if optional:
                raise Skip(f"{mod} is not installed (pip install 'waregone[{extra}]'): {e}")
            raise RuntimeError(f"{mod} is not installed (pip install 'waregone[{extra}]'): {e}")
        return f"{mod} {getattr(m, '__version__', getattr(m, 'VERSION', ''))}".strip()
    return check


def check_scan_eicar(ctx: Ctx) -> str:
    d = ctx.sub("scan")
    f = d / "eicar.com"
    _write_eicar(f)
    r = _scanner().scan_file(f)
    if r.verdict != "malicious":
        raise RuntimeError(f"EICAR verdict is {r.verdict} (score {r.score}); expected malicious")
    return f"verdict {r.verdict}, score {r.score}"


def check_quarantine_restore(ctx: Ctx) -> str:
    from ..quarantine import Quarantine
    d = ctx.sub("quarantine_src")
    f = d / "eicar.com"
    data = _write_eicar(f)
    q = Quarantine(ctx.sub("vault"))
    qid = q.add(f, ["selftest"], "")
    if f.exists():
        raise RuntimeError("the original file is still there after quarantine")
    stored = (q.vault / f"{qid}.bin").read_bytes()
    if b"EICAR" in stored:
        raise RuntimeError("the quarantined copy is not defanged")
    dest = ctx.sub("restored") / "eicar-restored.com"
    out = q.restore(qid, dest)
    if out.read_bytes() != data:
        raise RuntimeError("restored content differs from the original")
    if list(q.list()):
        raise RuntimeError("the vault still lists the item after restore")
    return f"id {qid}: moved, defanged, restored byte for byte"


def check_unicode_paths(ctx: Ctx) -> str:
    d = ctx.sub("unicode") / "dossier \u00fcn\u00efc\u00f6d\u00e9 \u6587\u4ef6"
    d.mkdir()
    f = d / "r\u00e9sum\u00e9 \u6587\u4ef6.txt"
    f.write_text("plain text", encoding="utf-8")
    r = _scanner().scan_file(f)
    if r.verdict not in ("clean", "suspicious"):
        raise RuntimeError(f"scan of a Unicode path gave verdict {r.verdict}: {r.reasons}")
    from ..quarantine import Quarantine
    q = Quarantine(ctx.sub("vault_u"))
    qid = q.add(f, [], "")
    out = q.restore(qid, d / "restored.txt")
    if out.read_text(encoding="utf-8") != "plain text":
        raise RuntimeError("round trip of a Unicode path failed")
    return "scan, quarantine and restore work with non-ASCII names"


def check_long_path(ctx: Ctx) -> str:
    if not IS_WIN:
        raise Skip("long path test is for Windows only")
    base = "\\\\?\\" + str(ctx.sub("long").resolve())
    p = base
    while len(p) < 300:
        p += "\\" + "d" * 50
    os.makedirs(p)
    f = p + "\\file.txt"
    with open(f, "w", encoding="utf-8") as fh:
        fh.write("x")
    r = _scanner().scan_file(Path(f))
    if r.verdict == "error":
        raise RuntimeError(f"scanner cannot read a path longer than 260 characters: {r.reasons}")
    return f"scanned a {len(f)}-character path through the \\\\?\\ prefix: {r.verdict}"


def _monitor(ctx: Ctx, watch: Path, events: _Events, **kw):
    from ..realtime import Monitor
    kw.setdefault("canaries", False)
    kw.setdefault("debounce", 0.1)
    return Monitor([watch], events, scanner=_scanner(), **kw)


def check_monitor_eicar(ctx: Ctx) -> str:
    watch = ctx.sub("watch_eicar")
    ev = _Events()
    m = _monitor(ctx, watch, ev)
    m.start()
    try:
        _write_eicar(watch / "dropper.bin")
        hit = _wait(lambda: ev.find("malware"), 15)
        if not hit:
            raise RuntimeError(f"no malware event within 15 s; events: {ev.kinds()}")
        return f"malware event for {Path(hit[0].path).name} ({hit[0].action})"
    finally:
        m.stop()


def check_monitor_canary(ctx: Ctx) -> str:
    from ..realtime.canary import CANARY_NAMES
    watch = ctx.sub("watch_canary")
    ev = _Events()
    m = _monitor(ctx, watch, ev, canaries=True)
    m.start()
    paths = [watch / n for n in CANARY_NAMES]
    notes = []
    try:
        if not all(p.exists() for p in paths):
            raise RuntimeError("canary files were not created")
        if IS_WIN:
            flags = [_hidden_attr(p) for p in paths]
            if not all(flags):
                raise RuntimeError(f"canary files are not hidden on Windows: {flags}")
            notes.append("hidden attribute set")
        time.sleep(0.4)
        if ev.find("canary_touched"):
            raise RuntimeError("the creation of the canary files raised an alert")
        # Change the content like ransomware does. r+b: a hidden file cannot be opened with "w" on Windows.
        with open(paths[0], "r+b") as fh:
            fh.write(os.urandom(64))
        if not _wait(lambda: ev.find("canary_touched"), 15):
            raise RuntimeError(f"no canary_touched event; events: {ev.kinds()}")
        notes.append("change detected")
    finally:
        m.stop()
    left = [p.name for p in paths if p.exists()]
    if left:
        raise RuntimeError(f"canary files left after stop: {left}")
    notes.append("removed on stop")
    return ", ".join(notes)


def check_monitor_mass_encryption(ctx: Ctx) -> str:
    watch = ctx.sub("watch_mass")
    for i in range(30):
        (watch / f"doc{i}.docx").write_bytes(b"PK\x03\x04" + b"word " * 2000)
    ev = _Events()
    m = _monitor(ctx, watch, ev)
    m.start()
    try:
        for i in range(30):          # harmless simulator: random bytes in our own temp files
            (watch / f"doc{i}.docx").write_bytes(os.urandom(4096))
        hit = _wait(lambda: ev.find("mass_encryption"), 20)
        if not hit:
            raise RuntimeError(f"no mass_encryption event; events: {ev.kinds()}")
        return hit[0].detail[:120]
    finally:
        m.stop()


_CHILD = "import time\nt=time.time()+120\nwhile time.time()<t:\n    time.sleep(0.05)\n"


def check_process_suspend_resume(ctx: Ctx) -> str:
    try:
        import psutil
    except ImportError:
        raise RuntimeError("psutil is not installed")
    from ..realtime import safety
    child = subprocess.Popen([sys.executable, "-c", _CHILD],
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WIN else 0)
    try:
        p = psutil.Process(child.pid)
        if safety.protected_reason(child.pid) is not None:
            raise RuntimeError("the harmless child process is wrongly seen as protected")
        if not safety.protected_reason(os.getpid()):
            raise RuntimeError("the own process is not protected")
        action, note = safety.respond(child.pid, "suspend", name=p.name())
        if action != "process_suspended":
            raise RuntimeError(f"suspend gave action {action!r}: {note}")
        ok = _wait(lambda: p.status() == psutil.STATUS_STOPPED, 5)
        if not ok:
            raise RuntimeError(f"child status is {p.status()} after suspend")
        p.resume()
        ok = _wait(lambda: p.status() != psutil.STATUS_STOPPED, 5)
        if not ok:
            raise RuntimeError("child did not resume")
        p.kill()
        child.wait(timeout=10)
        return "suspend, resume and kill of own child process work; protected-process guard works"
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


def check_snapshots(ctx: Ctx) -> str:
    from ..recovery.snapshots import list_snapshots_with_notes
    target = Path(os.path.abspath(str(ctx.root)))
    snaps, notes = list_snapshots_with_notes(target)
    text = f"{len(snaps)} snapshot(s)"
    if snaps:
        text += ": " + ", ".join(f"{s.source}:{s.created}" for s in snaps[:3])
    denied = [n for n in notes if "could not" in n or "cannot read" in n or "error" in n.lower()]
    if not snaps and denied:
        raise Skip("needs more rights (run as Administrator/root): " + denied[0][:150])
    if not snaps:
        return text + " (none exist: this is normal)"
    return text


def check_snapshot_access(ctx: Ctx) -> str:
    """Windows: read the root of a shadow copy (tests the device path with a trailing backslash)."""
    if not IS_WIN:
        raise Skip("VSS is Windows only")
    from ..recovery.snapshots import list_snapshots_with_notes
    snaps, notes = list_snapshots_with_notes(Path(os.path.abspath(str(ctx.root))))
    snaps = [s for s in snaps if s.source == "vss"]
    if not snaps:
        raise Skip("no shadow copies found" + (f" ({notes[0][:120]})" if notes else ""))
    s = snaps[0]
    names = os.listdir(s.root)
    return f"read {len(names)} entries from {s.root}"


def check_system_checks(ctx: Ctx) -> str:
    from ..system import run_checks
    rep = run_checks(probe=False)
    return (f"checks {rep.checks_run}, elevated={rep.elevated}, {len(rep.findings)} result(s), "
            f"{len(rep.flagged)} flagged, {len(rep.notes)} note(s)")


def check_kernel_windows(ctx: Ctx) -> str:
    if not IS_WIN:
        raise Skip("Windows only")
    from ..system import kernel_windows as kw
    import psutil
    t0 = time.time()
    opened = kw._open_pids()
    listed = set(psutil.pids())
    me = os.getpid()
    if me not in opened:
        raise RuntimeError("OpenProcess did not find the own process: the Win32 calls are wrong")
    drv = kw._powershell_json("Get-CimInstance Win32_SystemDriver | Select-Object Name,PathName,State,StartMode")
    if not drv:
        raise RuntimeError("driver list is empty (PowerShell or CIM failed)")
    running = [d for d in drv if str(d.get("State", "")).lower() == "running"]
    f = kw.drivers(drv)
    return (f"{len(opened)} open PIDs vs {len(listed)} listed, {len(drv)} drivers ({len(running)} running), "
            f"{len(f)} driver finding(s), {time.time() - t0:.1f} s")


def check_probe(ctx: Ctx) -> str:
    if not ctx.probe:
        raise Skip("use --probe to run the decoy test")
    from ..system import antimonitor
    res = antimonitor.probe(seconds=2.0, cycles=1)
    return f"{len(res.findings)} finding(s), notes: {'; '.join(res.notes)[:150]}"


def check_sensor(ctx: Ctx) -> str:
    from ..sensor import available_backends
    rows = available_backends()
    return "; ".join(f"{n}={'yes' if ok else 'no'} ({why[:60]})" for n, ok, why in rows)


def check_clamav(ctx: Ctx) -> str:
    from ..detect.clamav import ClamAV
    eng = ClamAV.detect(allow_clamscan=True)
    if eng is None:
        raise Skip("no ClamAV found (optional)")
    return f"ClamAV via {eng.method}: {eng.target}"


def check_settings(ctx: Ctx) -> str:
    from ..gui.settings import Settings
    f = ctx.sub("settings") / "gui.json"
    s = Settings(f)
    s.set("theme", "dark")
    if Settings(f).get("theme") != "dark":
        raise RuntimeError("settings did not round trip")
    if list(f.parent.glob("*.tmp")):
        raise RuntimeError("temporary settings file left behind")
    return "settings file saved and read back"


_GUI_SCRIPT = r"""
import sys
from PySide6.QtWidgets import QApplication, QSystemTrayIcon
from waregone.gui.mainwindow import MainWindow
from waregone.gui.settings import Settings
app = QApplication.instance() or QApplication(sys.argv)
win = MainWindow(Settings())
win.show()
app.processEvents()
tray = QSystemTrayIcon.isSystemTrayAvailable()
win._quitting = True
win.close()
app.processEvents()
print("GUI_OK tray=%s" % tray)
"""


def check_gui(ctx: Ctx) -> str:
    try:
        import PySide6  # noqa: F401
    except ImportError:
        raise Skip("PySide6 is not installed (pip install 'waregone[gui]')")
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", WAREGONE_HOME=str(ctx.home))
    r = subprocess.run([sys.executable, "-c", _GUI_SCRIPT], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=90, env=env, cwd=str(ctx.root))
    if r.returncode != 0 or "GUI_OK" not in r.stdout:
        raise RuntimeError(f"GUI start failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout.strip().splitlines()[-1] + " (offscreen start and close)"


def check_service_text(ctx: Ctx) -> str:
    import xml.etree.ElementTree as ET
    from ..realtime import service
    folder = str(ctx.root / "watch dir \u00e9 & <x>")
    unit = service.systemd_unit([folder])
    xml = service.task_scheduler_xml([folder])
    if "ExecStart=" not in unit or "[Service]" not in unit:
        raise RuntimeError("systemd unit text is incomplete")
    root = ET.fromstring(xml.split("?>", 1)[-1].lstrip())      # must be well-formed XML
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    args = root.findtext("t:Actions/t:Exec/t:Arguments", namespaces=ns) or ""
    if "watch" not in args or "dir" not in args:
        raise RuntimeError(f"Task Scheduler XML has wrong arguments: {args}")
    return "systemd unit and Task Scheduler XML are valid (printed only, not installed)"


CHECKS: list[tuple[str, Callable[[Ctx], str]]] = [
    ("environment", check_environment),
    ("dep_yara", _dep("yara", "detect")),
    ("dep_pefile", _dep("pefile", "detect")),
    ("dep_psutil", _dep("psutil", "realtime")),
    ("dep_watchdog", _dep("watchdog", "realtime")),
    ("dep_pyside6", _dep("PySide6", "gui", optional=True)),
    ("scan_eicar", check_scan_eicar),
    ("quarantine_restore", check_quarantine_restore),
    ("unicode_paths", check_unicode_paths),
    ("long_path", check_long_path),
    ("monitor_eicar", check_monitor_eicar),
    ("monitor_canary", check_monitor_canary),
    ("monitor_mass_encryption", check_monitor_mass_encryption),
    ("process_suspend_resume", check_process_suspend_resume),
    ("snapshots", check_snapshots),
    ("snapshot_access", check_snapshot_access),
    ("system_checks", check_system_checks),
    ("kernel_windows", check_kernel_windows),
    ("decoy_probe", check_probe),
    ("sensor_backends", check_sensor),
    ("clamav", check_clamav),
    ("settings_file", check_settings),
    ("gui_offscreen", check_gui),
    ("service_text", check_service_text),
]


# --------------------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------------------

def run_checks(only: list[str] | None = None, probe: bool = False,
               progress: Callable[[str], None] | None = None) -> dict:
    """Run the checks and return the report dict. Cleans up all it creates."""
    say = progress or (lambda _m: None)
    old_home = os.environ.get("WAREGONE_HOME")
    root = Path(tempfile.mkdtemp(prefix="waregone-selftest-"))
    results: list[dict] = []
    try:
        ctx = Ctx(root, probe)
        os.environ["WAREGONE_HOME"] = str(ctx.home)
        for name, fn in CHECKS:
            if only and name not in only:
                continue
            say(name)
            t0 = time.time()
            try:
                status, detail = PASS, fn(ctx)
            except Skip as e:
                status, detail = SKIP, str(e)
            except Exception as e:  # noqa: BLE001 - every failure is a result, not a crash
                tb = traceback.extract_tb(e.__traceback__)[-1]
                status, detail = FAIL, f"{type(e).__name__}: {e} ({Path(tb.filename).name}:{tb.lineno})"
            results.append({"name": name, "status": status, "detail": detail,
                            "seconds": round(time.time() - t0, 2)})
    finally:
        if old_home is None:
            os.environ.pop("WAREGONE_HOME", None)
        else:
            os.environ["WAREGONE_HOME"] = old_home
        leftover = _remove_tree(root)
    from .. import __version__
    summary = {s: sum(1 for r in results if r["status"] == s) for s in (PASS, FAIL, SKIP)}
    return {"waregone": __version__, "python": platform.python_version(), "platform": platform.platform(),
            "elevated": is_elevated(), "results": results, "summary": summary,
            "cleanup": "ok" if not leftover else f"could not remove {root}"}


def _remove_tree(root: Path) -> bool:
    """Delete the temporary folder. Retry on Windows (a file may be open for a moment). True if left."""
    for i in range(6):
        shutil.rmtree(root, ignore_errors=True)
        if not root.exists():
            return False
        time.sleep(0.3 * (i + 1))
    if IS_WIN:       # a path longer than 260 characters: use the extended prefix
        shutil.rmtree("\\\\?\\" + str(root), ignore_errors=True)
    return root.exists()


def format_table(rep: dict) -> str:
    rows = rep["results"]
    w = max([len(r["name"]) for r in rows] + [4])
    lines = [f"Waregone self-test: waregone {rep['waregone']}, Python {rep['python']}, {rep['platform']}, "
             f"elevated={rep['elevated']}", ""]
    for r in rows:
        lines.append(f"[{r['status']}] {r['name']:<{w}}  {r['seconds']:>6.2f}s  {r['detail']}")
    s = rep["summary"]
    lines += ["", f"PASS {s[PASS]}   FAIL {s[FAIL]}   SKIP {s[SKIP]}   cleanup: {rep['cleanup']}"]
    return "\n".join(lines)


def run(a) -> int:
    from ..realtime.events import console_setup
    console_setup()
    names = {n for n, _ in CHECKS}
    if a.list:
        for n, _ in CHECKS:
            print(n)
        return 0
    if a.only:
        bad = [n for n in a.only if n not in names]
        if bad:
            print(f"error: unknown check(s): {', '.join(bad)} (see --list)", file=sys.stderr)
            return 2

    def say(msg: str) -> None:
        if not a.json:
            print(f"... {msg}", file=sys.stderr, flush=True)

    rep = run_checks(a.only, a.probe, say)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(format_table(rep))
    return 1 if rep["summary"][FAIL] else 0
