"""probe() with decoy windows: split phases, attribution, cleanup."""
import subprocess
import sys
import textwrap

import pytest

from waregone.system import antimonitor as am

psutil = pytest.importorskip("psutil")

SCRIPT = textwrap.dedent("""
    import os, sys, time
    flag = sys.argv[1]
    end = time.time() + 90
    while time.time() < end:
        if os.path.exists(flag): time.sleep(0.1)
        else: sum(i * i for i in range(20000))
""")


class FlagCtl:
    """Fake decoy controller: it makes a flag file. The test program hides while the file exists."""

    def __init__(self, path, names=("x",), fail=False):
        self.path, self.names, self.fail = path, list(names), fail
        self.started: list[str] = []
        self.error = "no display" if fail else ""
        self.calls: list[str] = []

    def start(self):
        self.calls.append("start")
        if self.fail:
            return False
        self.path.write_text("1")
        self.started = list(self.names)
        return True

    def stop(self):
        self.calls.append("stop")
        self.path.unlink(missing_ok=True)
        self.started = [] if isinstance(self, FlagCtl) and not hasattr(self, "keep") else self.started

    def cleanup(self):
        self.calls.append("cleanup")
        self.stop()


def spawn(flag):
    f = flag.parent / "evasive.py"
    f.write_text(SCRIPT)
    return subprocess.Popen([sys.executable, "-I", str(f), str(flag)])


def run(tmp_path, trigger, **kw):
    pflag, wflag = tmp_path / "p.flag", tmp_path / "w.flag"
    # the program watches the flag of its trigger only
    p = spawn(pflag if trigger == "process" else wflag if trigger == "window" else pflag)
    pc = FlagCtl(pflag, ("Taskmgr.exe",))
    wc = FlagCtl(wflag, ("Task Manager",))
    try:
        res = am.probe(seconds=1.2, cycles=2, pids={p.pid}, process_decoys=pc, window_decoys=wc, **kw)
    finally:
        p.kill()
    return p, pc, wc, res


def test_split_attributes_window_trigger(tmp_path):
    p, pc, wc, res = run(tmp_path, "window", split=True)
    f = [x for x in res.findings if x.pid == p.pid]
    assert len(f) == 1
    assert "Task Manager window exists" in f[0].title and f[0].evidence["trigger"] == "window"
    assert res.window_decoys == ["Task Manager"]


def test_split_attributes_process_trigger(tmp_path):
    p, pc, wc, res = run(tmp_path, "process", split=True)
    f = [x for x in res.findings if x.pid == p.pid]
    assert len(f) == 1
    assert "process named Taskmgr.exe runs" in f[0].title and f[0].evidence["trigger"] == "process"


def test_combined_mode_detects_window_trigger(tmp_path):
    p, pc, wc, res = run(tmp_path, "window")
    f = [x for x in res.findings if x.pid == p.pid]
    assert f and f[0].title.endswith("hides when a process monitor is open")
    assert f[0].evidence["trigger"] == "process or window"


def test_windows_false_does_not_use_window_decoys(tmp_path):
    p, pc, wc, res = run(tmp_path, "window", windows=False)
    assert not [x for x in res.findings if x.pid == p.pid]
    assert wc.calls == []


def test_split_window_failure_is_noted(tmp_path):
    pflag = tmp_path / "p.flag"
    p = spawn(pflag)
    pc, wc = FlagCtl(pflag, ("Taskmgr.exe",)), FlagCtl(tmp_path / "w.flag", fail=True)
    try:
        res = am.probe(seconds=1.2, cycles=2, pids={p.pid}, process_decoys=pc, window_decoys=wc, split=True)
    finally:
        p.kill()
    assert any("Decoy windows were not made: no display" in n for n in res.notes)
    assert [x for x in res.findings if x.pid == p.pid]    # the process phase still works


def test_cleanup_on_exception(tmp_path):
    pc, wc = FlagCtl(tmp_path / "p.flag"), FlagCtl(tmp_path / "w.flag")

    def boom(_s):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        am.probe(seconds=1, cycles=1, pids=set(), process_decoys=pc, window_decoys=wc, sleep=boom)
    assert "cleanup" in pc.calls and "cleanup" in wc.calls
    assert not (tmp_path / "p.flag").exists() and not (tmp_path / "w.flag").exists()


def test_cleanup_when_decoy_start_fails_midway(tmp_path):
    pc = FlagCtl(tmp_path / "p.flag")

    class Bad(FlagCtl):
        def start(self):
            raise RuntimeError("no window")

    wc = Bad(tmp_path / "w.flag")
    with pytest.raises(RuntimeError):
        am.probe(seconds=0.3, cycles=1, pids=set(), process_decoys=pc, window_decoys=wc)
    assert "cleanup" in pc.calls and not (tmp_path / "p.flag").exists()


def test_probe_signature_is_compatible():
    import inspect
    sig = inspect.signature(am.probe)
    for k in ("seconds", "cycles", "min_cpu", "pids", "decoy_names", "progress", "sleep"):
        assert k in sig.parameters
    assert sig.parameters["windows"].default is True
    assert sig.parameters["visible_windows"].default is False
    assert sig.parameters["split"].default is False
