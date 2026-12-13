"""Background agent page: status and alerts of the Rust `wg-agent` user service."""
from __future__ import annotations

import time
from typing import Any

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QLabel, QPushButton, QTableWidgetItem,
                               QVBoxLayout)

from waregone import agent_client as ac

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted

COLS = ["#", "Time", "Kind", "Action", "Path", "Process", "Detail"]
POLL_MS = 2000
MAX_ROWS = 1000


class AgentPage(Page):
    """Polls the agent every 2 s. New alerts are also sent with ``alert_received``."""

    alert_received = Signal(object)      # a SimpleNamespace-like dict wrapper (kind, path, detail)
    status_changed = Signal(object)      # status dict or None

    def __init__(self, settings: Settings, poll: bool = True) -> None:
        super().__init__()
        self.settings = settings
        self.status: dict | None = None
        self.last_seq = 0
        self._first_poll = True
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Background agent"))
        lay.addWidget(muted(
            "The agent (wg-agent) runs the ransomware guard all the time, also when this window is "
            "closed. It watches your document folders, uses canary files, and checks new files for "
            "malware. Settings: ~/.waregone/agent.json (wg-agent config)."))
        self.state = QLabel("Checking...")
        self.state.setWordWrap(True)
        lay.addWidget(self.state)
        row = QHBoxLayout()
        self.start_btn = QPushButton("Start agent")
        self.stop_btn = QPushButton("Stop agent")
        self.install_btn = QPushButton("Start at login...")
        self.install_btn.setToolTip("Start the agent at each login: a systemd user service, or on Windows "
                                    "a Run registry value of your user (no administrator rights needed)")
        for b in (self.start_btn, self.stop_btn, self.install_btn):
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.quarantine_cb = QCheckBox("Quarantine malicious files (move them to the vault)")
        self.quarantine_cb.setChecked(bool(ac.load_config().get("quarantine")))
        self.quarantine_cb.setToolTip(f"Vault: {settings.vault}")
        self.note = muted("")
        lay.addWidget(self.quarantine_cb)
        lay.addWidget(self.note)
        self.table = make_table(COLS, stretch_col=6)
        lay.addWidget(self.table, 1)
        self.start_btn.clicked.connect(self.start_agent)
        self.stop_btn.clicked.connect(self.stop_agent)
        self.install_btn.clicked.connect(self.install_service)
        self.quarantine_cb.toggled.connect(self.set_quarantine)
        if not ac.supported():
            self.state.setText("The background agent is not supported on this system.")
            for b in (self.start_btn, self.stop_btn, self.install_btn, self.quarantine_cb):
                b.setEnabled(False)
            return
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        if poll:
            self.timer.start(POLL_MS)
        self.poll()

    # ----- polling -----
    def poll(self) -> None:
        st = ac.status()
        changed = (st is None) != (self.status is None)
        self.status = st
        if st is None:
            self.state.setText("The agent is not running.")
        else:
            paths = ", ".join(st.get("paths", []))
            self.state.setText(
                f"The agent is running (version {st.get('version')}, PID {st.get('pid')}). "
                f"Watching: {paths}. Response: {st.get('response')}. Canaries: {st.get('canaries')}. "
                f"Quarantine: {'on' if st.get('quarantine') else 'off'}. "
                f"Alerts: {st.get('alerts_total')}.")
            try:
                events, last = ac.alerts(after=self.last_seq)
            except ac.AgentError:
                events, last = [], self.last_seq
            if last < self.last_seq:          # the agent restarted: numbers start again
                self.last_seq = 0
                events, last = ac.alerts(after=0)
            for ev in events:
                self._add_row(ev)
                if not self._first_poll:
                    self.alert_received.emit(_Ev(ev))
            self.last_seq = max(self.last_seq, last)
            self._first_poll = False
        self.start_btn.setEnabled(st is None)
        self.stop_btn.setEnabled(st is not None)
        self.install_btn.setEnabled(not ac.unit_installed())
        if changed:
            self.status_changed.emit(st)

    def _add_row(self, ev: dict) -> None:
        r = 0
        self.table.insertRow(r)
        vals = [str(ev.get("seq", "")), time.strftime("%H:%M:%S", time.localtime(float(ev.get("time", 0)))),
                str(ev.get("kind", "")), str(ev.get("action", "")), str(ev.get("path", "")),
                f"{ev.get('process') or ''} {ev.get('pid') or ''}".strip(), str(ev.get("detail", ""))]
        for c, v in enumerate(vals):
            it = QTableWidgetItem(v)
            if c == 6:
                it.setToolTip(v)
            self.table.setItem(r, c, it)
        while self.table.rowCount() > MAX_ROWS:
            self.table.removeRow(self.table.rowCount() - 1)

    # ----- actions -----
    def set_quarantine(self, on: bool) -> None:
        """Save the setting (with the vault of this app). It applies at the next agent start."""
        ac.save_config(quarantine=bool(on), vault=str(self.settings.vault))
        running = self.status is not None
        self.note.setText("Saved. Stop and start the agent to use the new setting." if running else "Saved.")

    def start_agent(self) -> None:
        try:
            ac.start()
        except ac.AgentError as e:
            dialogs.error(self, "Background agent", str(e))
        QTimer.singleShot(1000, self.poll)

    def stop_agent(self) -> None:
        if ac.unit_installed():
            off = "wg-agent service uninstall" if ac.WINDOWS else "systemctl --user disable wg-agent"
            dialogs.info(self, "Background agent",
                         "The agent stops now. Because it starts at login, it starts again at the "
                         f"next login. To turn that off: {off}")
        try:
            ac.stop()
        except ac.AgentError as e:
            dialogs.error(self, "Background agent", str(e))
        QTimer.singleShot(1000, self.poll)

    def install_service(self) -> None:
        if not dialogs.confirm(self, "Start at login",
                               "Start wg-agent now and at each login? It runs as your user "
                               "(no administrator or root rights)."):
            return
        try:
            msg = ac.install_service()
        except (ac.AgentError, OSError) as e:
            dialogs.error(self, "Background agent", str(e))
            return
        dialogs.info(self, "Background agent", msg)
        QTimer.singleShot(1000, self.poll)

    def refresh(self) -> None:
        if ac.supported():
            self.poll()

    def shutdown(self) -> None:
        t = getattr(self, "timer", None)
        if t is not None:
            t.stop()


class _Ev:
    """Attribute access for an alert dict (the tray notification reads .kind, .path, .detail)."""

    def __init__(self, d: dict[str, Any]) -> None:
        self.kind = d.get("kind", "")
        self.path = d.get("path", "")
        self.detail = d.get("detail", "")
        self.raw = d
