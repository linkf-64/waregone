"""Regression tests for Windows code paths (mocked: there is no Windows machine in CI)."""
import json
import os
import socket
import subprocess
import sys
from pathlib import Path, PureWindowsPath

import pytest

from waregone.recovery import snapshots as sn
from waregone.system import kernel_windows as kw
from waregone.system import masquerade


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))


class _FakeOs:
    """Proxy of the os module with a different `name`. (Patching os.name itself breaks pathlib.)"""

    def __init__(self, name="nt", **over):
        self.name = name
        self.__dict__.update(over)

    def __getattr__(self, item):
        return getattr(os, item)


# --- snapshots ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["/etc/passwd", "C:/Windows/x", "C:x", "\\\\server\\share\\x",
                                 "\\Windows\\x", "a/../../b", "..\\x"])
def test_safe_rel_rejects_anchored_paths_on_windows_rules(bad):
    with pytest.raises(ValueError):
        sn._safe_rel(bad, PureWindowsPath)


def test_safe_rel_accepts_relative_windows_paths():
    assert sn._safe_rel("Users\\me\\doc.txt", PureWindowsPath) == PureWindowsPath("Users/me/doc.txt")


def test_restore_rejects_rooted_path(tmp_path):
    snap = sn.Snapshot("vss:x", "vss", "", str(tmp_path))
    with pytest.raises(ValueError):
        sn.restore_from_snapshot(snap, Path("/etc/passwd"), tmp_path / "out")


GERMAN = """vssadmin 1.1 - Verwaltungsbefehlszeilenprogramm des Volumeschattenkopie-Dienstes

Inhalt des Schattenkopiesatz-ID: {11111111-aaaa-bbbb-cccc-000000000001}
   Enthaelt 1 Schattenkopien bei Erstellungszeit: 06.05.2024 15:04:05
      Schattenkopie-ID: {22222222-aaaa-bbbb-cccc-000000000002}
         Originalvolume: (C:)\\\\?\\Volume{abc}\\
         Schattenkopievolume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3
"""


def test_vssadmin_other_language_is_parsed():
    rows = sn.parse_vssadmin(GERMAN)
    assert len(rows) == 1
    r = rows[0]
    assert r["guid"] == "{22222222-aaaa-bbbb-cccc-000000000002}"
    assert r["volume"] == "C:" and r["created"].startswith("06.05.2024")
    assert r["device"].endswith("HarddiskVolumeShadowCopy3")


def test_cim_drive_letter_and_ps51_date_forms():
    data = [{"ID": "{A}", "InstallDate": {"value": "\\/Date(1714997045000)\\/", "DateTime": "Monday"},
             "DeviceObject": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1", "Drive": "d:"},
            {"ID": "{B}", "InstallDate": "/Date(1714997045000)/",
             "DeviceObject": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy2", "Drive": None}]
    rows = sn.parse_cim_json(json.dumps(data))
    assert rows[0]["volume"] == "D:" and rows[0]["created"] == "Monday"
    assert rows[1]["volume"] == "" and rows[1]["created"].startswith("2024-05-06")


def test_run_decodes_oem_output_without_crash(monkeypatch):
    seen = {}

    def fake(cmd, **kw_):
        seen.update(kw_)
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(sn.subprocess, "run", fake)
    monkeypatch.setattr(sn.sys, "platform", "win32")
    assert sn._run(["x"])[0] == 0
    assert seen["errors"] == "replace" and seen["encoding"] == "utf-8"
    assert seen["creationflags"] == getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


# --- kernel_windows ----------------------------------------------------------------------

def test_powershell_json_strips_bom_and_passes_encoding():
    seen = {}

    def run(cmd, **kw_):
        seen.update(kw_)
        return subprocess.CompletedProcess(cmd, 0, "\ufeff{\"Name\": \"x\"}", "")

    assert kw._powershell_json("Get-X", run=run) == [{"Name": "x"}]
    assert seen["errors"] == "replace"


def test_powershell_json_empty_output():
    run = lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "  ", "")
    assert kw._powershell_json("Get-X", run=run) == []


def test_expand_driver_paths():
    os.environ.setdefault("SystemRoot", r"C:\Windows")
    assert kw._expand(r"\SystemRoot\System32\drivers\a.sys").lower().endswith(r"system32\drivers\a.sys")
    assert kw._expand(r"\??\C:\x\a.sys") == r"C:\x\a.sys"
    assert kw._expand('"C:\\Program Files\\v\\v.sys"') == r"C:\Program Files\v\v.sys"


# --- canary / pid checks -----------------------------------------------------------------

def test_pid_alive_never_uses_os_kill_on_windows(monkeypatch):
    from waregone.realtime import canary
    monkeypatch.setattr(canary, "psutil", None)
    monkeypatch.setattr(canary, "os", _FakeOs("nt", kill=lambda *a: pytest.fail("os.kill(pid, 0) sends Ctrl+C on Windows")))
    called = []
    monkeypatch.setattr(canary, "_pid_alive_windows", lambda pid: called.append(pid) or True)
    assert canary._pid_alive(1234) is True and called == [1234]


def test_hide_is_noop_on_posix(tmp_path):
    from waregone.realtime import canary
    f = tmp_path / "x"
    f.write_text("a")
    canary._hide(f)     # must not raise
    assert f.exists()


def test_replace_retry_retries_permission_error(monkeypatch, tmp_path):
    from waregone.realtime import canary
    calls = []

    def flaky(a, b):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError(32, "in use")

    monkeypatch.setattr(canary, "os", _FakeOs("posix", replace=flaky))
    monkeypatch.setattr(canary.time, "sleep", lambda s: None)
    canary._replace_retry("a", "b")
    assert len(calls) == 3


# --- safety ------------------------------------------------------------------------------

def test_windows_system_pid_and_names_are_protected(monkeypatch):
    from waregone.realtime import safety
    monkeypatch.setattr(safety, "os", _FakeOs("nt"))
    assert "System process" in safety.protected_reason(4, "System")
    for n in ("dwm.exe", "MsMpEng.exe", "lsass.exe", "Secure System"):
        assert safety.protected_reason(99999, n)
    assert safety.protected_reason(99999, "ransom.exe") is None


# --- monitor keeps case ------------------------------------------------------------------

def test_monitor_roots_keep_letter_case(tmp_path):
    import pytest
    pytest.importorskip("watchdog")
    from waregone.realtime import Monitor
    d = tmp_path / "MixedCase"
    d.mkdir()
    m = Monitor([d], lambda e: None, canaries=False)
    m.start()
    try:
        assert m._roots == [os.path.abspath(d)]
    finally:
        m.stop()


# --- clamav ------------------------------------------------------------------------------

def test_clamav_no_af_unix_does_not_crash(monkeypatch):
    from waregone.detect import clamav
    monkeypatch.delattr(clamav.socket, "AF_UNIX", raising=False)
    monkeypatch.setenv("CLAMD_SOCKET", "/tmp/whatever")
    monkeypatch.setattr(clamav.shutil, "which", lambda n: None)
    assert clamav.ClamAV.detect() is None


def test_clamav_windows_uses_tcp_and_no_fdpass(monkeypatch):
    from waregone.detect import clamav
    monkeypatch.setattr(clamav.sys, "platform", "win32")
    monkeypatch.delenv("CLAMD_TCP", raising=False)
    monkeypatch.setattr(clamav, "_ping_tcp", lambda t: t == "127.0.0.1:3310")
    eng = clamav.ClamAV.detect()
    assert eng.method == "tcp" and eng.target == "127.0.0.1:3310"
    seen = {}

    def fake(cmd, **k):
        seen["cmd"], seen["kw"] = cmd, k
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(clamav.subprocess, "run", fake)
    clamav.ClamAV("clamdscan", r"C:\ClamAV\clamdscan.exe").scan(Path("x"))
    assert "--fdpass" not in seen["cmd"] and seen["kw"]["errors"] == "replace"
    assert "creationflags" in seen["kw"]


def test_clamav_tcp_instream():
    from waregone.detect import clamav
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    import threading

    def serve():
        c, _ = srv.accept()
        buf = b""
        while not buf.endswith(b"\0\0\0\0"):
            buf += c.recv(4096)
        c.sendall(b"stream: Eicar-Test-Signature FOUND\0")
        c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"abc")
    try:
        assert clamav.ClamAV("tcp", f"127.0.0.1:{port}").scan(Path(f.name)) == ["Eicar-Test-Signature"]
    finally:
        os.unlink(f.name)
        srv.close()


# --- settings / masquerade / console -----------------------------------------------------

def test_settings_save_retries_and_skips_chmod_on_nt(monkeypatch, tmp_path):
    from waregone.gui import settings as st
    real = os.replace
    n = []

    def flaky(a, b):
        n.append(1)
        if len(n) == 1:
            raise PermissionError(5, "denied")
        real(a, b)

    monkeypatch.setattr(st, "os", _FakeOs("nt", replace=flaky,
                                          chmod=lambda *a: pytest.fail("chmod must not run on Windows")))
    monkeypatch.setattr(st.time, "sleep", lambda s: None)
    s = st.Settings(tmp_path / "gui.json")
    s.set("theme", "dark")
    assert json.loads((tmp_path / "gui.json").read_text())["theme"] == "dark"
    assert not list(tmp_path.glob("*.tmp"))


def test_file_hits_handles_backslash_member_names():
    hits = masquerade.file_hits("pack.zip!sub\\svchost.exe", "pack.zip", "pe", {})
    assert any("system file" in h[1] for h in hits)


def test_console_setup_is_safe_on_posix():
    from waregone.realtime.events import console_setup
    console_setup()
