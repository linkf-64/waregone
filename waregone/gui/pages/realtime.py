"""Real-time protection page: folder watch, response mode and live event log."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel, QListWidget,
                               QPushButton, QTableWidgetItem, QVBoxLayout)

from .. import backend, dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted
from ..workers import Worker, start_worker

COLS = ["Time", "Kind", "Action", "Path", "Process", "Detail"]
MAX_ROWS = 1000
RESPONSES = ["alert", "suspend", "kill"]
KILL_WARNING = ("Kill mode ends a process at once when it looks like ransomware. "
                "Unsaved work in that program is lost. A wrong detection can stop a "
                "harmless program.")
NOTIFY_KINDS = ("malware", "mass_encryption", "canary_touched")


class _Bridge(QObject):
    """Carries events from the monitor thread to the Qt thread."""

    received = Signal(object)


class RealtimePage(Page):
    """Start and stop the monitor and show its events."""

    state_changed = Signal(bool)
    event_received = Signal(object)

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self._monitor: Any = None
        self._worker: Worker | None = None
        self._api = backend.realtime()
        self.available = self._api is not None
        self._bridge = _Bridge()
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Real-time protection"))
        if not self.available:
            self.unavailable_label = QLabel(
                "Real-time protection is not available in this build.\n"
                "The module waregone.realtime is missing. Install the realtime extra: "
                "pip install 'waregone[realtime]'.")
            self.unavailable_label.setWordWrap(True)
            self.unavailable_label.setObjectName("warn")
            lay.addWidget(self.unavailable_label)
            lay.addStretch(1)
            return

        self._bridge.received.connect(self._on_event)
        lay.addWidget(muted("Waregone watches the folders below and checks new and changed files. "
                            "It never runs them."))
        top = QHBoxLayout()
        self.paths = QListWidget()
        self.paths.setMaximumHeight(90)
        for p in settings.get("watch_paths"):
            self.paths.addItem(str(p))
        top.addWidget(self.paths, 1)
        col = QVBoxLayout()
        self.add_btn = QPushButton("Add folder...")
        self.remove_btn = QPushButton("Remove")
        col.addWidget(self.add_btn)
        col.addWidget(self.remove_btn)
        top.addLayout(col)
        lay.addLayout(top)

        opts = QHBoxLayout()
        opts.addWidget(QLabel("Response:"))
        self.response = QComboBox()
        self.response.addItems(RESPONSES)
        self.response.setCurrentText(str(settings.get("response")))
        opts.addWidget(self.response)
        self.canaries = QCheckBox("Canary files")
        self.canaries.setChecked(bool(settings.get("canaries")))
        self.auto_q = QCheckBox("Auto-quarantine")
        self.auto_q.setChecked(bool(settings.get("auto_quarantine")))
        self.tray_cb = QCheckBox("Minimize to tray")
        self.tray_cb.setChecked(bool(settings.get("minimize_to_tray")))
        for w in (self.canaries, self.auto_q, self.tray_cb):
            opts.addWidget(w)
        opts.addStretch(1)
        lay.addLayout(opts)
        self.warn_label = QLabel(KILL_WARNING)
        self.warn_label.setObjectName("warn")
        self.warn_label.setWordWrap(True)
        lay.addWidget(self.warn_label)

        ctl = QHBoxLayout()
        self.start_btn = QPushButton("Start protection")
        self.stop_btn = QPushButton("Stop protection")
        self.stop_btn.setEnabled(False)
        self.state_label = QLabel("Protection is off.")
        ctl.addWidget(self.start_btn)
        ctl.addWidget(self.stop_btn)
        ctl.addWidget(self.state_label)
        ctl.addStretch(1)
        self.clear_btn = QPushButton("Clear log")
        ctl.addWidget(self.clear_btn)
        lay.addLayout(ctl)

        self.table = make_table(COLS, stretch_col=5)
        lay.addWidget(self.table, 1)

        self.add_btn.clicked.connect(self.add_folder)
        self.remove_btn.clicked.connect(self.remove_selected)
        self.start_btn.clicked.connect(self.start_protection)
        self.stop_btn.clicked.connect(self.stop_protection)
        self.clear_btn.clicked.connect(lambda: self.table.setRowCount(0))
        self.response.currentTextChanged.connect(self._update_warning)
        self._update_warning()

    # ----- state -----
    @property
    def running(self) -> bool:
        """True while the monitor runs."""
        return self._monitor is not None and bool(getattr(self._monitor, "running", False))

    @property
    def busy(self) -> bool:
        """True while a start or stop is in progress."""
        return self._worker is not None

    def minimize_to_tray(self) -> bool:
        """Whether closing the window should hide it while protection runs."""
        return self.available and self.tray_cb.isChecked()

    def _update_warning(self) -> None:
        self.warn_label.setVisible(self.response.currentText() == "kill")

    def _set_ui(self) -> None:
        run, busy = self.running, self.busy
        self.start_btn.setEnabled(not run and not busy)
        self.stop_btn.setEnabled(run and not busy)
        for w in (self.add_btn, self.remove_btn, self.response, self.canaries, self.auto_q,
                  self.paths):
            w.setEnabled(not run and not busy)
        self.state_label.setText("Protection is ON." if run else "Protection is off.")
        self.state_changed.emit(run)

    def _save(self) -> None:
        self.settings.set("watch_paths", [self.paths.item(i).text() for i in range(self.paths.count())])
        self.settings.set("response", self.response.currentText())
        self.settings.set("canaries", self.canaries.isChecked())
        self.settings.set("auto_quarantine", self.auto_q.isChecked())
        self.settings.set("minimize_to_tray", self.tray_cb.isChecked())

    # ----- folder list -----
    def add_folder(self) -> None:
        """Choose a folder to watch."""
        d = dialogs.choose_dir(self, "Folder to watch", str(Path.home()))
        if d:
            self.paths.addItem(d)

    def remove_selected(self) -> None:
        """Remove the selected folders from the list."""
        for it in self.paths.selectedItems():
            self.paths.takeItem(self.paths.row(it))

    # ----- start / stop -----
    def start_protection(self) -> bool:
        """Start the monitor in a worker. Returns False if it did not start."""
        if not self.available or self.running or self.busy:
            return False
        watch = [Path(self.paths.item(i).text()) for i in range(self.paths.count())]
        if not watch:
            dialogs.info(self, "Real-time protection", "Add at least one folder to watch.")
            return False
        mode = self.response.currentText()
        if mode == "kill" and not dialogs.confirm(self, "Kill mode", KILL_WARNING + "\n\nUse kill mode?"):
            return False
        self._save()
        threshold = int(self.settings.get("threshold"))
        canaries, auto_q, vault = self.canaries.isChecked(), self.auto_q.isChecked(), self.settings.vault
        api, on_event = self._api, self.on_event_threadsafe

        def task(ctx):
            from waregone.quarantine import Quarantine
            from waregone.scanner import Scanner

            kwargs: dict[str, Any] = {"scanner": Scanner(threshold=threshold), "canaries": canaries,
                                      "response": mode}
            kwargs["quarantine"] = Quarantine(vault) if auto_q else None
            mon = api.Monitor(watch, on_event, **kwargs)
            mon.start()
            return mon

        self._begin(task, self._on_started)
        return True

    def stop_protection(self) -> None:
        """Stop the monitor in a worker."""
        if not self._monitor or self.busy:
            return
        mon = self._monitor

        def task(ctx):
            mon.stop()
            return None

        self._begin(task, self._on_stopped)

    def _begin(self, task, on_done) -> None:
        self._worker = start_worker(task, on_done=on_done, on_error=self._on_error,
                                    on_finished=self._on_finished)
        self._set_ui()

    def _on_started(self, mon: Any) -> None:
        self._monitor = mon

    def _on_stopped(self, _res: Any) -> None:
        self._monitor = None

    def _on_error(self, msg: str) -> None:
        dialogs.error(self, "Real-time protection", msg)

    def _on_finished(self) -> None:
        self._worker = None
        self._set_ui()

    def shutdown(self) -> None:
        """Stop the monitor when the app quits (removes canary files)."""
        if self._monitor is not None:
            try:
                self._monitor.stop()
            except Exception:  # never block quitting
                pass
            self._monitor = None

    # ----- events -----
    def on_event_threadsafe(self, ev: Any) -> None:
        """Callback for ``Monitor.on_event``. Safe to call from any thread."""
        self._bridge.received.emit(ev)

    def _on_event(self, ev: Any) -> None:
        t = getattr(ev, "time", None) or time.time()
        proc = getattr(ev, "process", None) or ""
        pid = getattr(ev, "pid", None)
        if pid is not None:
            proc = f"{proc} ({pid})".strip()
        vals = [time.strftime("%H:%M:%S", time.localtime(t)), getattr(ev, "kind", ""),
                getattr(ev, "action", ""), getattr(ev, "path", ""), proc, getattr(ev, "detail", "")]
        r = self.table.rowCount()
        self.table.insertRow(r)
        for c, v in enumerate(vals):
            self.table.setItem(r, c, QTableWidgetItem(str(v)))
        if getattr(ev, "kind", "") in NOTIFY_KINDS:
            for c in range(len(COLS)):
                self.table.item(r, c).setForeground(Qt.GlobalColor.red)
        while self.table.rowCount() > MAX_ROWS:
            self.table.removeRow(0)
        self.table.scrollToBottom()
        self.event_received.emit(ev)

    def event_count(self) -> int:
        """Number of rows in the event log."""
        return self.table.rowCount() if self.available else 0
