"""Sensor core: interface, analysis findings, AnalyzingSensor wrapper, CLI (fake backend)."""
import time
from pathlib import Path

import pytest

from waregone import sensor as S
from waregone.sensor.analysis import Analyzer, AnalyzingSensor
from waregone.sensor.base import KernelSensor
from waregone.sensor.events import SensorEvent


class FakeSensor(KernelSensor):
    name = "fake"
    platform = "linux"           # the test events are Linux paths

    def __init__(self, events=(), **kw):
        super().__init__(**kw)
        self.events = list(events)

    @classmethod
    def available(cls):
        return True, "fake"

    def _run(self, emit):
        for ev in self.events:
            emit(ev)
        self._stop.wait()


def collect(platform="linux", **kw):
    out = []
    clock = [0.0]
    a = Analyzer(out.append, platform=platform, delay=2.0, clock=lambda: clock[0], **kw)
    return a, out, clock


def make_proc(tmp_path, listed, modules=()):
    proc = tmp_path / "proc"
    proc.mkdir()
    for pid in listed:
        (proc / str(pid)).mkdir()
    (proc / "modules").write_text("".join(f"{m} 1 0 - Live 0x0\n" for m in modules))
    return proc


def test_masquerade_on_exec_linux():
    a, out, _ = collect()
    a.process(SensorEvent("process_start", 900, 1, "sshd", "/dev/shm/sshd", cmdline=["/usr/sbin/sshd"]))
    a.process(SensorEvent("process_start", 901, 1, "ls", "/usr/bin/ls", cmdline=["ls"]))
    kinds = [(e.kind, e.pid, e.severity) for e in out]
    assert kinds == [("suspicious_exec", 900, "malicious")]


def test_memfd_exec():
    a, out, _ = collect()
    a.process(SensorEvent("process_start", 5, 1, "x", "/memfd:payload (deleted)"))
    a.process(SensorEvent("process_start", 6, 1, "runc", "/memfd:runc_cloned:/proc/self/exe (deleted)"))
    assert [(e.kind, e.pid) for e in out] == [("memfd_exec", 5)]


def test_windows_parent_check_uses_tracked_names():
    a, out, _ = collect("windows")
    W = r"C:\Windows\System32"
    a.process(SensorEvent("process_start", 1000, 4, "explorer.exe", r"C:\Windows\explorer.exe"))
    a.process(SensorEvent("process_start", 1001, 1000, "lsass.exe", W + r"\lsass.exe"))
    assert out and out[0].kind == "suspicious_exec" and "Unexpected parent explorer.exe" in out[0].detail


def test_hidden_process_cross_view(tmp_path):
    proc = make_proc(tmp_path, listed=[1, 100])
    alive = {1, 100, 666}
    a, out, clock = collect(proc=proc, pid_alive=lambda p: p in alive)
    a.process(SensorEvent("process_start", 100, 1, "bash", "/usr/bin/bash"))
    a.process(SensorEvent("process_start", 666, 1, "bash", "/usr/bin/bash"))      # not listed
    a.process(SensorEvent("process_start", 777, 1, "true", "/usr/bin/true"))      # exited already
    a.run_pending()
    assert out == []                     # not due yet
    clock[0] = 3.0
    a.run_pending()
    assert [(e.kind, e.pid) for e in out] == [("hidden_process", 666)]


def test_hidden_module_cross_view(tmp_path):
    proc = make_proc(tmp_path, listed=[1], modules=["ext4", "snd_hda_intel"])
    a, out, clock = collect(proc=proc)
    for m in ("ext4", "snd-hda-intel", "diamorphine"):
        a.process(SensorEvent("module_load", name=m))
    clock[0] = 5
    a.run_pending()
    assert [(e.kind, e.name) for e in out] == [("hidden_module", "diamorphine")]


def test_windows_driver_load():
    a, out, _ = collect("windows", driver_hashes={"a" * 64: "vulnerable driver: RTCore64.sys"},
                        hasher=lambda p: "a" * 64 if "RTCore" in p else None)
    a.process(SensorEvent("driver_load", name="evil", path=r"C:\Users\bob\AppData\Local\Temp\evil.sys"))
    a.process(SensorEvent("driver_load", name="rtcore", path=r"C:\Windows\System32\drivers\RTCore64.sys"))
    a.process(SensorEvent("driver_load", name="disk", path=r"C:\Windows\System32\drivers\disk.sys"))
    assert [(e.kind, e.severity, e.name) for e in out] == [
        ("rootkit_behavior", "malicious", "evil"), ("rootkit_behavior", "malicious", "rtcore")]


def test_analyzing_sensor_wraps_backend():
    evs = [SensorEvent("process_start", 900, 1, "sshd", "/dev/shm/sshd"),
           SensorEvent("process_start", 901, 1, "ls", "/usr/bin/ls")]
    got = []
    s = AnalyzingSensor(FakeSensor(evs), platform="linux", delay=999)
    s.start(got.append)
    deadline = time.time() + 5
    while len(got) < 3 and time.time() < deadline:
        time.sleep(0.02)
    assert s.running
    s.stop()
    assert not s.running
    assert [e.kind for e in got] == ["process_start", "suspicious_exec", "process_start"]
    assert got[0].source == "fake" and got[1].source == "analysis"


def test_bad_callback_does_not_kill_sensor():
    s = FakeSensor([SensorEvent("info")])
    s.start(lambda ev: 1 / 0)
    time.sleep(0.1)
    assert s.running
    s.stop()


def test_open_sensor_unavailable(monkeypatch):
    monkeypatch.setattr(S, "_backend_classes", lambda p: [("fake", lambda: type(
        "Off", (FakeSensor,), {"available": classmethod(lambda c: (False, "needs root"))}))])
    with pytest.raises(S.SensorUnavailable, match="needs root"):
        S.open_sensor()
    assert S.available_backends() == [("fake", False, "needs root")]


def test_open_sensor_picks_backend(monkeypatch):
    monkeypatch.setattr(S, "_backend_classes", lambda p: [("fake", lambda: FakeSensor)])
    s = S.open_sensor()
    assert isinstance(s, AnalyzingSensor) and s.inner.name == "fake"
    assert isinstance(S.open_sensor(analyze=False), FakeSensor)


def test_cli_sensor(monkeypatch, capsys):
    from waregone.cli import main
    evs = [SensorEvent("process_start", 900, 1, "sshd", "/dev/shm/sshd")]
    monkeypatch.setattr(S, "_backend_classes", lambda p: [("fake", lambda: type(
        "F", (FakeSensor,), {"__init__": lambda self, **k: FakeSensor.__init__(self, evs)}))])
    assert main(["sensor", "--duration", "1", "--json"]) == 1
    out = capsys.readouterr().out
    assert '"kind": "suspicious_exec"' in out and '"kind": "process_start"' not in out
    assert main(["sensor", "--list"]) == 0
