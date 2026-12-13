"""Monitor tests with real file events. Offline; every wait is a poll with a timeout."""
import json
import os
import subprocess
import sys
import textwrap
import threading
import time

import pytest

pytest.importorskip("watchdog")
psutil = pytest.importorskip("psutil")

from waregone.quarantine import Quarantine  # noqa: E402
from waregone.realtime import Event, Monitor  # noqa: E402
from waregone.realtime.canary import CANARY_NAMES  # noqa: E402
from waregone.scanner import EICAR, Scanner  # noqa: E402


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))


class Collector:
    def __init__(self):
        self.events: list[Event] = []
        self._lock = threading.Lock()

    def __call__(self, ev):
        with self._lock:
            self.events.append(ev)

    def kinds(self):
        with self._lock:
            return [e.kind for e in self.events]

    def find(self, kind):
        with self._lock:
            return [e for e in self.events if e.kind == kind]

    def wait(self, kind, timeout=10.0):
        end = time.time() + timeout
        while time.time() < end:
            hit = self.find(kind)
            if hit:
                return hit[0]
            time.sleep(0.05)
        raise AssertionError(f"no '{kind}' event; got {self.kinds()}")


def scanner():
    return Scanner(hash_db=None, rules_dir=None)


def make_monitor(paths, col, **kw):
    kw.setdefault("scanner", scanner())
    kw.setdefault("canaries", False)
    kw.setdefault("debounce", 0.1)
    return Monitor(paths, col, **kw)


def start(m):
    """Start the monitor. On Windows the watchdog observer is ready a short time after
    start() returns; changes in that time are lost (seen as a flaky CI test)."""
    m.start()
    if sys.platform == "win32":
        time.sleep(0.5)


@pytest.fixture
def watch(tmp_path):
    d = tmp_path / "watch"
    d.mkdir()
    return d


def test_malware_drop_detected(watch):
    col = Collector()
    m = make_monitor([watch], col)
    start(m)
    try:
        assert m.running
        (watch / "dropper.bin").write_bytes(EICAR)
        ev = col.wait("malware")
        assert ev.path.endswith("dropper.bin") and ev.action == "alerted"
        assert (watch / "dropper.bin").exists()
    finally:
        m.stop()
    assert not m.running


def test_quarantine_works(watch, tmp_path):
    col = Collector()
    q = Quarantine(tmp_path / "vault")
    m = make_monitor([watch], col, quarantine=q)
    start(m)
    try:
        (watch / "dropper.bin").write_bytes(EICAR)
        ev = col.wait("malware")
        assert ev.action == "quarantined"
    finally:
        m.stop()
    assert not (watch / "dropper.bin").exists()
    assert len(list(q.list())) == 1


def _simulate_encryption(folder, n=30, rename_ext=None):
    """Harmless simulator: overwrites files inside `folder` with random bytes."""
    files = sorted(folder.glob("doc*.docx"))[:n]
    for f in files:
        f.write_bytes(os.urandom(4096))
        if rename_ext:
            f.rename(f.with_name(f.name + rename_ext))


def test_encryption_simulator_triggers(watch):
    for i in range(30):
        (watch / f"doc{i}.docx").write_bytes(b"PK\x03\x04" + b"word " * 2000)
    col = Collector()
    m = make_monitor([watch], col)
    start(m)
    try:
        _simulate_encryption(watch)
        ev = col.wait("mass_encryption")
        assert "high-entropy" in ev.detail and ev.action == "alerted"
    finally:
        m.stop()


def test_rename_simulator_triggers(watch):
    for i in range(30):
        (watch / f"doc{i}.docx").write_bytes(b"PK\x03\x04" + b"word " * 2000)
    col = Collector()
    m = make_monitor([watch], col)
    start(m)
    try:
        _simulate_encryption(watch, rename_ext=".wgtest")
        ev = col.wait("mass_encryption")
        assert ".wgtest" in ev.detail
    finally:
        m.stop()


def test_normal_edits_do_not_trigger(watch):
    for i in range(40):
        (watch / f"note{i}.txt").write_text("first draft\n" * 100)
    col = Collector()
    m = make_monitor([watch], col)
    start(m)
    try:
        for i in range(40):
            (watch / f"note{i}.txt").write_text("second draft, more text\n" * 200)
        for i in range(30):  # compressed files with valid magic are fine
            (watch / f"pack{i}.zip").write_bytes(b"PK\x03\x04" + os.urandom(4096))
            (watch / f"img{i}.png").write_bytes(b"\x89PNG" + os.urandom(4096))
        (watch / "sentinel.bin").write_bytes(EICAR)  # queue is ordered: wait for the last file
        col.wait("malware")
        time.sleep(0.5)
    finally:
        m.stop()
    assert "mass_encryption" not in col.kinds()
    assert "canary_touched" not in col.kinds()


def test_canary_created_touched_and_removed(watch):
    col = Collector()
    m = make_monitor([watch], col, canaries=True)
    start(m)
    canaries = [watch / n for n in CANARY_NAMES]
    try:
        assert all(c.exists() for c in canaries)
        assert canaries[0].name < "0" and canaries[1].name > "z"  # sort first and last
        assert canaries[0].read_bytes()[:2] == b"PK" and canaries[1].read_bytes()[:4] == b"%PDF"
        time.sleep(0.3)
        assert "canary_touched" not in col.kinds()  # our own creation is not a touch
        # "r+b": Windows refuses "wb" (CREATE_ALWAYS) on a hidden file.
        with open(canaries[0], "r+b") as f:
            f.write(os.urandom(100))
        ev = col.wait("canary_touched")
        assert ev.path.endswith(CANARY_NAMES[0]) and ev.action == "alerted"
        canaries[1].unlink()
        end = time.time() + 10
        while len(col.find("canary_touched")) < 2 and time.time() < end:
            time.sleep(0.05)
        assert len(col.find("canary_touched")) == 2
    finally:
        m.stop()
    assert not any(c.exists() for c in canaries)


def test_canary_rename_detected(watch):
    col = Collector()
    m = make_monitor([watch], col, canaries=True)
    start(m)
    try:
        c = watch / CANARY_NAMES[1]
        c.rename(watch / (CANARY_NAMES[1] + ".locked"))
        ev = col.wait("canary_touched")
        assert "renamed" in ev.detail
    finally:
        m.stop()
        for f in watch.glob("*canary*"):
            f.unlink()


def test_canary_cleanup_stale_from_crash(watch, tmp_path):
    col = Collector()
    m = make_monitor([watch], col, canaries=True)
    start(m)
    # simulate a crash: the monitor's process died without cleanup
    manifest = tmp_path / "home" / "canaries.json"
    data = json.loads(manifest.read_text())
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    for e in data["entries"]:
        e["pid"] = dead.pid
    manifest.write_text(json.dumps(data))
    m.canaries._expected.clear()  # forget the files, like a fresh process
    m.stop()
    assert all((watch / n).exists() for n in CANARY_NAMES)  # stale files remain
    col2 = Collector()
    m2 = make_monitor([watch], col2, canaries=True)
    m2.start()
    try:
        assert any("stale" in e.detail for e in col2.find("info"))
    finally:
        m2.stop()
    assert not any((watch / n).exists() for n in CANARY_NAMES)


def test_start_without_folders_fails(tmp_path):
    with pytest.raises(FileNotFoundError):
        make_monitor([tmp_path / "missing"], Collector()).start()


def test_invalid_response_rejected(watch):
    with pytest.raises(ValueError):
        Monitor([watch], lambda e: None, response="nuke")


CHILD = textwrap.dedent("""
    import os, sys, time
    watch, ctl = sys.argv[1], sys.argv[2]
    held = open(os.path.join(watch, "held.bin"), "wb")   # keep a writable handle open
    open(os.path.join(ctl, "ready"), "w").close()
    end = time.time() + 40
    while time.time() < end:
        for i in range(30):
            with open(os.path.join(watch, "doc%d.docx" % i), "wb") as f:
                f.write(os.urandom(4096))                   # harmless simulator: random bytes
            time.sleep(0.01)
""")


def test_suspend_harmless_child_that_writes(tmp_path):
    watch, ctl = tmp_path / "w", tmp_path / "ctl"
    watch.mkdir()
    ctl.mkdir()
    for i in range(30):
        (watch / f"doc{i}.docx").write_bytes(b"PK\x03\x04" + b"word " * 2000)
    script = tmp_path / "child.py"
    script.write_text(CHILD)
    col = Collector()
    m = make_monitor([watch], col, response="suspend", threshold=80)
    child = subprocess.Popen([sys.executable, str(script), str(watch), str(ctl)])
    try:
        end = time.time() + 10
        while not (ctl / "ready").exists() and time.time() < end:
            time.sleep(0.05)
        assert (ctl / "ready").exists()
        start(m)
        ev = col.wait("mass_encryption", timeout=15)
        assert ev.pid == child.pid, ev.detail
        assert ev.action == "process_suspended"
        deadline = time.time() + 5
        while time.time() < deadline and psutil.Process(child.pid).status() != psutil.STATUS_STOPPED:
            time.sleep(0.05)
        assert psutil.Process(child.pid).status() == psutil.STATUS_STOPPED
    finally:
        m.stop()
        child.kill()
        child.wait()
