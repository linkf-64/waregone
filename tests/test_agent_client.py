"""Python client and GUI page for the Rust background agent (wg-agent)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from waregone import agent_client as ac

pytestmark = pytest.mark.skipif(not ac.supported(), reason="no local IPC on this system")
unix_only = pytest.mark.skipif(sys.platform == "win32", reason="the fake agent uses a Unix socket")
ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "rust" / "target" / "release" / ("wg-agent.exe" if sys.platform == "win32" else "wg-agent")


def endpoint(tmp_path: Path) -> str:
    """A private agent endpoint for one test: a socket file, or a named pipe on Windows."""
    if sys.platform == "win32":
        return rf"\\.\pipe\wg-agent-pytest-{os.getpid()}-{time.monotonic_ns()}"
    return str(tmp_path / "s" / "a.sock")


class FakeAgent:
    """A tiny agent that answers like wg-agent."""

    def __init__(self, path: Path):
        self.path = path
        self.events: list[dict] = []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.stop = False
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def add(self, kind: str, path: str) -> None:
        self.events.append({"seq": len(self.events) + 1, "kind": kind, "path": path, "detail": f"{kind} test",
                            "time": time.time(), "pid": None, "process": None, "action": "alerted"})

    def run(self) -> None:
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            with c:
                req = json.loads(c.makefile().readline())
                cmd = req.get("cmd")
                if cmd == "status":
                    resp = {"ok": True, "version": "test", "pid": 1, "paths": ["/docs"], "response": "alert",
                            "canaries": 2, "alerts_total": len(self.events)}
                elif cmd == "alerts":
                    after = req.get("after", 0)
                    resp = {"ok": True, "events": [e for e in self.events if e["seq"] > after],
                            "last_seq": len(self.events)}
                else:
                    resp = {"ok": False, "error": f"unknown command '{cmd}'"}
                c.sendall((json.dumps(resp) + "\n").encode())

    def close(self) -> None:
        self.stop = True
        self.t.join(2)
        self.sock.close()


@pytest.fixture
def fake(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("the fake agent uses a Unix socket")
    p = tmp_path / "agent.sock"
    monkeypatch.setenv("WG_AGENT_SOCKET", str(p))
    a = FakeAgent(p)
    yield a
    a.close()


@unix_only
def test_socket_path_rules(monkeypatch, tmp_path):
    monkeypatch.delenv("WG_AGENT_SOCKET", raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert ac.socket_path() == tmp_path / "waregone" / "agent.sock"
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "h"))
    assert ac.socket_path() == tmp_path / "h" / "run" / "agent.sock"


def test_socket_path_rules_windows(monkeypatch):
    monkeypatch.setattr(ac, "WINDOWS", True)
    monkeypatch.delenv("WG_AGENT_SOCKET", raising=False)
    monkeypatch.setenv("USERNAME", "Jo Smith/x")
    assert str(ac.socket_path()) == r"\\.\pipe\waregone-agent-JoSmithx"
    # Login start: the HKCU Run value.
    monkeypatch.setattr(ac, "_run_value", lambda: None)
    assert not ac.unit_installed()
    monkeypatch.setattr(ac, "_run_value", lambda: r'"C:\w\wg-agentw.exe" run')
    assert ac.unit_installed()


def test_install_service_windows_starts_the_agent(monkeypatch, tmp_path):
    monkeypatch.setattr(ac, "WINDOWS", True)
    calls = []
    monkeypatch.setattr(ac, "find_binary", lambda: tmp_path / "wg-agent.exe")
    monkeypatch.setattr(ac.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, "", ""))
    monkeypatch.setattr(ac, "status", lambda: None)
    monkeypatch.setattr(ac, "start", lambda: calls.append("start") or "started")
    assert "each login" in ac.install_service()
    assert calls == [[str(tmp_path / "wg-agent.exe"), "service", "install"], "start"]


def test_not_running(tmp_path, monkeypatch):
    monkeypatch.setenv("WG_AGENT_SOCKET", endpoint(tmp_path))
    assert ac.status() is None
    with pytest.raises(ac.AgentError, match="not running"):
        ac.alerts()


def test_fake_agent_status_alerts_errors(fake):
    assert ac.status()["canaries"] == 2
    fake.add("canary_touched", "/docs/!000_waregone_canary.docx")
    events, last = ac.alerts()
    assert last == 1 and events[0]["kind"] == "canary_touched"
    assert ac.alerts(after=1) == ([], 1)
    with pytest.raises(ac.AgentError, match="unknown command"):
        ac.request({"cmd": "nope"})


def test_gui_page_shows_and_notifies_new_alerts(fake, tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))
    from PySide6.QtWidgets import QApplication

    from waregone.gui.pages.agent import AgentPage
    from waregone.gui.settings import Settings
    app = QApplication.instance() or QApplication([])  # noqa: F841
    fake.add("malware", "/docs/old.exe")            # existed before the page opened: no notification
    page = AgentPage(Settings(tmp_path / "gui.json"), poll=False)
    seen = []
    page.alert_received.connect(seen.append)
    assert "running" in page.state.text() and page.table.rowCount() == 1
    assert not page.start_btn.isEnabled() and page.stop_btn.isEnabled()
    fake.add("mass_encryption", "/docs/a.txt.locked")
    page.poll()
    assert page.table.rowCount() == 2
    assert [e.kind for e in seen] == ["mass_encryption"]
    assert page.table.item(0, 2).text() == "mass_encryption"
    page.poll()
    assert len(seen) == 1, "no repeats"
    page.shutdown()


def test_main_window_has_agent_page(fake, tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))
    from PySide6.QtWidgets import QApplication

    from waregone.gui.mainwindow import PAGE_NAMES, MainWindow
    from waregone.gui.settings import Settings
    app = QApplication.instance() or QApplication([])  # noqa: F841
    w = MainWindow(Settings(tmp_path / "gui.json"))
    i = PAGE_NAMES.index("Background agent")
    assert w.pages[i] is w.agent
    w.show_page(0)
    assert w.dashboard.v_agent.text() == "Running"
    assert w.dashboard.v_prot.text() == "On (agent)"
    fake.add("canary_touched", "/docs/x")
    w.agent.poll()
    assert w.last_notification and w.last_notification[0] == "Canary file touched"
    w.agent.shutdown()


@pytest.mark.skipif(not AGENT.exists(), reason="wg-agent not built (cd rust && cargo build --release)")
def test_real_agent_end_to_end(tmp_path):
    env = dict(os.environ, WAREGONE_HOME=str(tmp_path / "home"), WG_AGENT_SOCKET=endpoint(tmp_path))
    docs = tmp_path / "docs"
    docs.mkdir()
    proc = subprocess.Popen([str(AGENT), "run", "--quiet", "--no-scan", "--path", str(docs)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    path = Path(env["WG_AGENT_SOCKET"])
    try:
        for _ in range(100):
            try:
                st = ac.request({"cmd": "status"}, path)
                break
            except ac.AgentError:
                time.sleep(0.05)
        else:
            pytest.fail(f"agent did not start: {proc.stderr.read().decode() if proc.poll() is not None else ''}")
        assert st["paths"] == [str(docs)] and st["canaries"] == 2
        time.sleep(0.3)
        (docs / "!000_waregone_canary.docx").write_bytes(b"changed")
        for _ in range(100):
            events = ac.request({"cmd": "alerts", "after": 0}, path)["events"]
            if events:
                break
            time.sleep(0.1)
        assert events and events[0]["kind"] == "canary_touched"
        ac.request({"cmd": "stop"}, path)
        assert proc.wait(10) == 0
        assert not (docs / "~zzz_waregone_canary.pdf").exists()
    finally:
        if proc.poll() is None:
            proc.kill()


def test_gui_quarantine_checkbox_saves_agent_config(fake, tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("WAREGONE_HOME", str(tmp_path / "home"))
    from PySide6.QtWidgets import QApplication

    from waregone.gui.pages.agent import AgentPage
    from waregone.gui.settings import Settings
    app = QApplication.instance() or QApplication([])  # noqa: F841
    st = Settings(tmp_path / "gui.json")
    st.set("vault", str(tmp_path / "myvault"))
    ac.save_config(response="suspend")
    page = AgentPage(st, poll=False)
    assert not page.quarantine_cb.isChecked()
    page.quarantine_cb.setChecked(True)
    cfg = ac.load_config()
    assert cfg == {"response": "suspend", "quarantine": True, "vault": str(tmp_path / "myvault")}
    assert "Stop and start" in page.note.text()          # the fake agent is running
    page.quarantine_cb.setChecked(False)
    assert ac.load_config()["quarantine"] is False
    page.shutdown()


@pytest.mark.skipif(not AGENT.exists(), reason="wg-agent not built")
def test_real_agent_quarantines_malware(tmp_path, monkeypatch):
    from waregone.quarantine import Quarantine
    from waregone.scanner import EICAR
    home = tmp_path / "home"
    monkeypatch.setenv("WAREGONE_HOME", str(home))
    vault = tmp_path / "vault"
    ac.save_config(quarantine=True, vault=str(vault))
    env = dict(os.environ, WAREGONE_HOME=str(home), WG_AGENT_SOCKET=endpoint(tmp_path))
    docs = tmp_path / "docs"
    docs.mkdir()
    proc = subprocess.Popen([str(AGENT), "run", "--quiet", "--no-canaries", "--path", str(docs)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    path = Path(env["WG_AGENT_SOCKET"])
    try:
        for _ in range(200):
            try:
                st = ac.request({"cmd": "status"}, path)
                break
            except ac.AgentError:
                time.sleep(0.05)
        else:
            pytest.fail("agent did not start")
        assert st["quarantine"] == str(vault)
        time.sleep(0.3)
        (docs / "invoice.com").write_bytes(EICAR)
        events = []
        for _ in range(100):
            events = [e for e in ac.request({"cmd": "alerts", "after": 0}, path)["events"]
                      if e["kind"] == "malware"]
            if events:
                break
            time.sleep(0.1)
        assert events and events[0]["action"] == "quarantined", events
        assert not (docs / "invoice.com").exists()
        items = list(Quarantine(vault).list())          # the Python vault code reads it
        assert len(items) == 1 and items[0]["original_path"].endswith("invoice.com")
        restored = Quarantine(vault).restore(items[0]["id"], tmp_path / "back.com")
        assert restored.read_bytes() == EICAR
        ac.request({"cmd": "stop"}, path)
        assert proc.wait(10) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
