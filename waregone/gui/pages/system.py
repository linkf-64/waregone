"""System check page: rootkits (kernel integrity), masquerading processes, anti-monitoring malware."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QCheckBox, QDoubleSpinBox, QHBoxLayout, QLabel, QPushButton,
                               QTableWidgetItem, QVBoxLayout)

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted, verdict_item
from ..workers import TaskContext, start_worker

COLS = ["Severity", "Category", "Finding", "PID", "Path", "Detail"]
CATEGORY_NAMES = {"kernel": "Kernel / rootkit", "masquerade": "Poses as another app",
                  "anti_monitor": "Hides from Task Manager"}


class SystemPage(Page):
    """Run the system checks in a worker and show the findings."""

    finished = Signal(object)

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self.report: Any = None
        self._worker = None
        lay = QVBoxLayout(self)
        lay.addWidget(heading("System check"))
        lay.addWidget(muted(
            "Finds rootkits that hide processes, kernel modules, drivers or ports; programs that "
            "pose as system files or popular apps; and malware that pauses while Task Manager or "
            "htop is open. Run as Administrator or root for complete results."))

        row = QHBoxLayout()
        self.cb_kernel = QCheckBox("Kernel integrity (rootkits)")
        self.cb_procs = QCheckBox("Programs that pose as other apps")
        self.cb_ports = QCheckBox("Hidden network ports (Linux)")
        self.cb_probe = QCheckBox("Decoy Task Manager test")
        for cb in (self.cb_kernel, self.cb_procs):
            cb.setChecked(True)
        self.cb_probe.setToolTip("Starts harmless processes named like Task Manager / htop and finds "
                                 "processes that hide while they run. Takes about 30 seconds.")
        for cb in (self.cb_kernel, self.cb_procs, self.cb_ports, self.cb_probe):
            row.addWidget(cb)
        row.addWidget(QLabel("Probe phase (s):"))
        self.probe_secs = QDoubleSpinBox()
        self.probe_secs.setRange(1.0, 60.0)
        self.probe_secs.setValue(5.0)
        row.addWidget(self.probe_secs)
        row.addStretch(1)
        lay.addLayout(row)

        btns = QHBoxLayout()
        self.run_btn = QPushButton("Run system check")
        self.run_btn.setObjectName("primary")
        self.run_btn.clicked.connect(self.run_check)
        self.copy_btn = QPushButton("Copy details")
        self.copy_btn.clicked.connect(self.copy_selected)
        self.export_btn = QPushButton("Export JSON...")
        self.export_btn.clicked.connect(self.export_json)
        for b in (self.run_btn, self.copy_btn, self.export_btn):
            btns.addWidget(b)
        btns.addStretch(1)
        lay.addLayout(btns)

        self.status = muted("Not run yet.")
        lay.addWidget(self.status)
        self.table = make_table(COLS, stretch_col=5, multi=False)
        lay.addWidget(self.table, 1)
        self.notes = muted("")
        lay.addWidget(self.notes)
        self._update_buttons()

    # ----- state -----
    @property
    def busy(self) -> bool:
        return self._worker is not None

    def _update_buttons(self) -> None:
        self.run_btn.setEnabled(not self.busy)
        has = bool(self.report and self.report.findings)
        self.copy_btn.setEnabled(has)
        self.export_btn.setEnabled(self.report is not None)

    # ----- run -----
    def run_check(self) -> bool:
        """Start the checks in a worker. Returns False if already running."""
        if self.busy:
            return False
        opts = dict(kernel=self.cb_kernel.isChecked(), processes=self.cb_procs.isChecked(),
                    ports=self.cb_ports.isChecked(), probe=self.cb_probe.isChecked(),
                    probe_seconds=float(self.probe_secs.value()))

        def task(ctx: TaskContext):
            from waregone.system import run_checks
            return run_checks(progress=lambda m: ctx.progress(0, m), **opts)

        self.table.setRowCount(0)
        self.status.setText("Running...")
        self._worker = start_worker(task, on_progress=lambda _n, m: self.status.setText(f"Running: {m}"),
                                    on_done=self._on_done, on_error=self._on_error,
                                    on_finished=self._on_finished)
        self._update_buttons()
        return True

    def _on_done(self, rep: Any) -> None:
        self.report = rep
        self.table.setRowCount(0)
        for f in rep.findings:
            r = self.table.rowCount()
            self.table.insertRow(r)
            self.table.setItem(r, 0, verdict_item(f.severity))
            self.table.setItem(r, 1, QTableWidgetItem(CATEGORY_NAMES.get(f.category, f.category)))
            self.table.setItem(r, 2, QTableWidgetItem(f.title))
            self.table.setItem(r, 3, QTableWidgetItem("" if f.pid is None else str(f.pid)))
            self.table.setItem(r, 4, QTableWidgetItem(f.path or ""))
            it = QTableWidgetItem(f.detail)
            it.setToolTip(f.detail)
            self.table.setItem(r, 5, it)
        n = len(rep.flagged)
        self.status.setText(f"{n} threat(s) found." if n else "No threats found by the system checks.")
        self.notes.setText("\n".join(f"Note: {x}" for x in rep.notes))
        self.finished.emit(rep)

    def _on_error(self, msg: str) -> None:
        self.status.setText("The system check failed.")
        dialogs.error(self, "System check", msg)

    def _on_finished(self) -> None:
        self._worker = None
        self._update_buttons()

    # ----- actions -----
    def copy_selected(self) -> None:
        rows = {i.row() for i in self.table.selectedItems()} or ({0} if self.table.rowCount() else set())
        if not rows or not self.report:
            return
        f = self.report.findings[min(rows)]
        QGuiApplication.clipboard().setText(json.dumps(f.to_dict(), indent=2))

    def export_json(self) -> None:
        if not self.report:
            return
        path = dialogs.save_file(self, "Export system check", str(Path.home() / "waregone-system.json"),
                                 "JSON (*.json)")
        if path:
            Path(path).write_text(json.dumps(self.report.to_dict(), indent=2))

    def refresh(self) -> None:
        pass

    def shutdown(self) -> None:
        if self._worker is not None:
            self._worker.wait(5000)
