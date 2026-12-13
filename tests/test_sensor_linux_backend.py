"""BpftraceSensor with a fake bpftrace process; available() reasons; live test (root only)."""
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest

from waregone.sensor import linux_ebpf as L
from waregone.sensor.analysis import AnalyzingSensor
from waregone.sensor.bpf import US


def line(*parts):
    return (json.dumps({"type": "printf", "data": US.join(["WG", *map(str, parts)]) + "\n"}) + "\n").encode()


class FakeStdout:
    """Yields recorded lines, then blocks until released (like a live pipe) or ends."""
    def __init__(self, lines, block):
        self.lines, self.block, self.release = list(lines), block, threading.Event()

    def readline(self):
        if self.lines:
            return self.lines.pop(0)
        if self.block:
            self.release.wait(5)
        return b""

    def close(self):
        pass


class FakeErr(FakeStdout):
    pass


class FakePopen:
    instances = []
    script = []     # list of (stdout lines, stderr lines, returncode or None=run until terminated)

    def __init__(self, cmd, **kw):
        self.cmd, self.kw = cmd, kw
        lines, err, rc = FakePopen.script.pop(0) if FakePopen.script else ([], [], 0)
        self.stdout = FakeStdout(lines, block=rc is None)
        self.stderr = FakeErr([e.encode() + b'\n' for e in err], block=False)
        self._rc, self.terminated, self.killed = rc, False, False
        self.pid = 424242
        FakePopen.instances.append(self)

    def poll(self):
        return None if (self._rc is None and not self.terminated and not self.killed) else (self._rc if self._rc is not None else -15)

    def terminate(self):
        self.terminated = True
        self.stdout.release.set()

    def kill(self):
        self.killed = True
        self.stdout.release.set()

    def wait(self, timeout=None):
        if self._rc is None and not (self.terminated or self.killed):
            raise subprocess.TimeoutExpired(self.cmd, timeout)
        return self.poll()


@pytest.fixture
def fake(monkeypatch):
    FakePopen.instances, FakePopen.script = [], []
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(L.shutil, "which", lambda n: "/usr/bin/bpftrace")
    return FakePopen


def collect(sensor, n=1, timeout=5):
    out = []
    sensor.start(out.append)
    t = time.time() + timeout
    while time.time() < t and len(out) < n:
        time.sleep(0.01)
    return out


class NoProc(L.ProcReader):
    def __init__(self): pass
    def cmdline(self, pid): return ["/dev/shm/sshd", "-D"]
    def exe(self, pid): return ""
    def comm(self, pid): return ""
    def ppid(self, pid): return None
    def fd_target(self, pid, fd): return ""


def test_events_and_clean_stop(fake):
    fake.script = [([b'{"type": "attached_probes", "data": {"probes": 12}}\n',
                     line("exec", 10, 0, 1, "ls", "/usr/bin/ls"), b"junk\n",
                     line("ptrace", 500, 1000, 16, 77, "inj")], [], None)]
    s = L.BpftraceSensor(proc=NoProc())
    out = collect(s, 3)
    assert [e.kind for e in out][:3] == ["process_start", "ptrace", "rootkit_behavior"]
    assert out[0].cmdline == ["/dev/shm/sshd", "-D"] and out[0].source == "bpftrace"
    s.stop(5)
    p = fake.instances[0]
    assert p.terminated and not s.running
    assert p.cmd[0] == "/usr/bin/bpftrace" and "json" in p.cmd and p.kw["env"]["BPFTRACE_STRLEN"]


def test_kill_after_terminate_timeout(fake, monkeypatch):
    class Stubborn(FakePopen):
        def terminate(self):
            self.terminated_called = True      # ignores SIGTERM

        def wait(self, timeout=None):
            if not self.killed:
                raise subprocess.TimeoutExpired(self.cmd, timeout)
            return -9

        def poll(self):
            return -9 if self.killed else None
    monkeypatch.setattr(subprocess, "Popen", Stubborn)
    Stubborn.script = [([line("exit", 1, 0, 0, "x")], [], None)]
    monkeypatch.setattr(L.BpftraceSensor, "_reap", staticmethod(lambda p, grace=0.05, _r=L.BpftraceSensor._reap: _r(p, 0.05)))
    s = L.BpftraceSensor(proc=NoProc())
    collect(s, 1)
    s.stop(5)
    assert Stubborn.instances[-1].killed


def test_early_exit_reports_stderr(fake):
    fake.script = [([], ["ERROR: Could not resolve symbol"], 1), ([], ["ERROR: still bad"], 1)]
    s = L.BpftraceSensor(proc=NoProc())
    out = collect(s, 2)
    time.sleep(0.2)
    errs = [e for e in out if e.kind == "error"]
    assert errs and "Could not resolve" in errs[0].detail and "simpler" in errs[0].detail
    assert any("still bad" in e.detail for e in out)
    assert len(fake.instances) == 2       # tried the simpler program
    s.stop(2)


def test_exit_after_start_is_reported_once(fake):
    fake.script = [([line("exec", 10, 0, 1, "ls", "/bin/ls")], ["bpftrace died"], 3)]
    s = L.BpftraceSensor(proc=NoProc())
    out = collect(s, 2)
    assert out[0].kind == "process_start"
    assert out[1].kind == "error" and "bpftrace died" in out[1].detail
    assert len(fake.instances) == 1


def test_flood_is_limited(fake):
    fake.script = [([line("exec", i + 10, 0, 1, "x", "/bin/x") for i in range(3000)], [], 0)]
    s = L.BpftraceSensor(proc=NoProc(), rate=1, burst=50)
    out = collect(s, 51)
    time.sleep(0.3)
    assert sum(e.kind == "process_start" for e in out) == 50


def test_end_to_end_analysis(fake):
    fake.script = [([line("exec", 900, 0, 1, "sshd", "/dev/shm/sshd")], [], None)]
    s = AnalyzingSensor(L.BpftraceSensor(proc=NoProc()))
    out = collect(s, 2)
    s.stop(5)
    kinds = [e.kind for e in out]
    assert "process_start" in kinds and "suspicious_exec" in kinds


def patch_env(monkeypatch, linux=True, root=True, tool=True, btf=True):
    monkeypatch.setattr(L.sys, "platform", "linux" if linux else "win32")
    monkeypatch.setattr(L.os, "geteuid", lambda: 0 if root else 1000, raising=False)
    monkeypatch.setattr(L.shutil, "which", lambda n: "/usr/bin/bpftrace" if tool else None)
    monkeypatch.setattr(L.os.path, "exists", lambda p: btf if "btf" in p else True)


@pytest.mark.parametrize("kw,word", [({"linux": False}, "Linux"), ({"root": False}, "root"),
                                     ({"tool": False}, "bpftrace"), ({"btf": False}, "BTF")])
def test_available_reasons(monkeypatch, kw, word):
    patch_env(monkeypatch, **kw)
    ok, why = L.BpftraceSensor.available()
    assert not ok and word in why


def test_available_ok(monkeypatch):
    patch_env(monkeypatch)
    assert L.BpftraceSensor.available() == (True, "")


def test_bcc_unavailable_never_raises(monkeypatch):
    patch_env(monkeypatch)
    monkeypatch.setitem(sys.modules, "bcc", None)
    ok, why = L.BccSensor.available()
    assert isinstance(ok, bool) and isinstance(why, str)


def test_bcc_event_mapping():
    ev = L.bcc_event("exec", 5, 0, 1, 0, 0, "ls", "/bin/ls")
    assert ev.kind == "process_start" and ev.ppid == 1
    assert L.bcc_event("kill", 5, 0, 0, 70, 9, "x", "").evidence["target"] == 70
    assert L.bcc_event("zzz", 1, 1, 1, 1, 1, "", "") is None


@pytest.mark.skipif(not (hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("bpftrace")),
                    reason="needs root and bpftrace")
def test_live_exec():
    s = L.BpftraceSensor()
    seen = []
    s.start(seen.append)
    try:
        time.sleep(3)
        subprocess.run(["/bin/true"])
        t = time.time() + 10
        while time.time() < t and not any(e.kind == "process_start" and e.path.endswith("/true") for e in seen):
            time.sleep(0.2)
        assert any(e.kind == "process_start" and e.path.endswith("/true") for e in seen), [e.detail for e in seen if e.kind == "error"]
    finally:
        s.stop(10)
