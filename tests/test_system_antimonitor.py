"""Anti-monitoring checks: static strings and the live decoy probe."""
import subprocess
import sys
import textwrap

import pytest

from test_detect_samples import build_pe, home  # noqa: F401  (fixture)

from waregone.cli import main
from waregone.scanner import Scanner
from waregone.system import antimonitor as am
from waregone.system.report import SystemFinding, SystemReport


def total(hits):
    return sum(p for p, _ in hits)


def test_static_pe_with_monitor_list():
    head = b"MZ...taskmgr.exe\0procexp64.exe\0ProcessHacker.exe\0perfmon.exe\0CreateToolhelp32Snapshot\0"
    hits = am.static_hits(head, "pe")
    assert total(hits) >= 50
    assert any("Task Manager" in w for _, w in hits)


def test_static_utf16_and_window_class():
    head = "Taskmgr.exe".encode("utf-16le") + b"\0\0" + "procexp.exe".encode("utf-16le") + \
        b"TaskManagerWindow"
    hits = am.static_hits(head, "pe")
    assert any("Task Manager window" in w for _, w in hits) and total(hits) >= 55


def test_static_one_name_is_not_enough():
    assert am.static_hits(b"MZ start taskmgr.exe to see", "pe") == []


def test_static_linux_miner_script():
    script = b"#!/bin/sh\nwhile true; do if pgrep -x htop || pgrep -x btop || pgrep -x atop; then " \
             b"kill -STOP $(pidof xmrig); else kill -CONT $(pidof xmrig); fi; sleep 2; done\n"
    assert total(am.static_hits(script, "script")) >= 25


def test_static_installer_script_mentioning_htop_is_clean():
    script = b"#!/bin/sh\napt-get install -y htop btop atop nmon\n"
    assert am.static_hits(script, "script") == []


def test_static_ignores_source_and_text():
    head = b"taskmgr.exe procexp.exe processhacker.exe perfmon.exe"
    assert am.static_hits(head, "source") == [] and am.static_hits(head, "text") == []


def test_scanner_flags_evasive_pe(home, tmp_path):
    names = b"\0".join([b"taskmgr.exe", b"procexp.exe", b"procexp64.exe", b"processhacker.exe", b"perfmon.exe"])
    f = tmp_path / "miner.exe"
    f.write_bytes(build_pe(sections=((".text", 0x60000020, b"\x90" * 256), (".rdata", 0x40000040, names))))
    r = Scanner().scan_file(f)
    assert any("process-monitoring tools" in x for x in r.reasons) and r.score >= 40


# --- live probe -------------------------------------------------------------------------

EVASIVE = textwrap.dedent("""
    import os, sys, time
    MON = {"htop", "top", "btop"}
    def mon():
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    if open(f"/proc/{d}/comm").read().strip() in MON: return True
                except OSError: pass
        return False
    evasive = sys.argv[1] == "1"
    end = time.time() + 60; last = 0; seen = False
    while time.time() < end:
        if evasive and time.time() - last > 0.2: seen, last = mon(), time.time()
        if seen: time.sleep(0.2)
        else: sum(i * i for i in range(20000))
""")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="decoy probe test uses /proc")
def test_probe_finds_only_the_evasive_process(tmp_path):
    pytest.importorskip("psutil")
    script = tmp_path / "evasive.py"
    script.write_text(EVASIVE)
    ev = subprocess.Popen([sys.executable, "-I", str(script), "1"])
    steady = subprocess.Popen([sys.executable, "-I", str(script), "0"])
    try:
        res = am.probe(seconds=1.5, cycles=2, pids={ev.pid, steady.pid}, decoy_names=("htop", "top"))
    finally:
        ev.kill()
        steady.kill()
    pids = {f.pid for f in res.findings}
    assert ev.pid in pids and steady.pid not in pids
    assert res.decoys == ["htop", "top"]
    f = next(f for f in res.findings if f.pid == ev.pid)
    assert f.severity == "malicious" and f.category == "anti_monitor"


def test_decoys_are_cleaned_up():
    d = am._Decoys(("htop",))
    d.start()
    assert d.started == ["htop"] and d.pids
    d.cleanup()
    assert not d.dir.exists() and not d.procs


# --- CLI --------------------------------------------------------------------------------

def test_cli_system_json(monkeypatch, capsys):
    rep = SystemReport(findings=[SystemFinding("masquerade", "malicious", "Process x poses as svchost")],
                       notes=["n"], checks_run=["processes"])
    import waregone.system as system
    monkeypatch.setattr(system, "run_checks", lambda **k: rep)
    assert main(["system", "--json"]) == 1
    out = capsys.readouterr().out
    assert '"severity": "malicious"' in out
    rep.findings = [SystemFinding("kernel", "info", "Kernel is tainted")]
    assert main(["system"]) == 0
    assert "No threats found" in capsys.readouterr().out
