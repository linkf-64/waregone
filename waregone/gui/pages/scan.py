"""Scan page: choose targets, run a scan in a worker, review and act on results."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QListWidget, QProgressBar,
                               QPushButton, QSpinBox, QTableWidgetItem, QVBoxLayout)

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted, verdict_item
from ..workers import Worker, scan_task, start_worker

COLS = ["Verdict", "Score", "Path", "Reasons", "Status"]
FILTERS = ["All", "malicious", "suspicious", "error"]


class ScanPage(Page):
    """Scan files and folders; list findings."""

    scan_state_changed = Signal(bool)
    scan_finished = Signal(dict)
    vault_changed = Signal()

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self.findings: list[Any] = []
        self._worker: Worker | None = None
        self._clean = 0
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Scan"))

        top = QHBoxLayout()
        self.targets = QListWidget()
        self.targets.setMaximumHeight(70)
        top.addWidget(self.targets, 1)
        col = QVBoxLayout()
        self.add_files_btn = QPushButton("Add files...")
        self.add_folder_btn = QPushButton("Add folder...")
        self.clear_btn = QPushButton("Clear")
        for b in (self.add_files_btn, self.add_folder_btn, self.clear_btn):
            col.addWidget(b)
        top.addLayout(col)
        lay.addLayout(top)

        ctl = QHBoxLayout()
        ctl.addWidget(QLabel("Threshold:"))
        self.threshold = QSpinBox()
        self.threshold.setRange(1, 200)
        self.threshold.setValue(int(settings.get("threshold")))
        self.threshold.setToolTip("A file is malicious when its score reaches this value.")
        ctl.addWidget(self.threshold)
        self.start_btn = QPushButton("Start scan")
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        ctl.addWidget(self.start_btn)
        ctl.addWidget(self.cancel_btn)
        ctl.addStretch(1)
        ctl.addWidget(QLabel("Show:"))
        self.filter = QComboBox()
        self.filter.addItems(FILTERS)
        ctl.addWidget(self.filter)
        lay.addLayout(ctl)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setTextVisible(False)
        self.status = QLabel("Ready.")
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(self.progress)
        lay.addWidget(self.status)

        self.table = make_table(COLS, stretch_col=3)
        lay.addWidget(self.table, 1)

        act = QHBoxLayout()
        self.quar_btn = QPushButton("Quarantine selected")
        self.open_btn = QPushButton("Open containing folder")
        self.copy_btn = QPushButton("Copy SHA-256")
        self.export_btn = QPushButton("Export JSON report...")
        for b in (self.quar_btn, self.open_btn, self.copy_btn, self.export_btn):
            act.addWidget(b)
        act.addStretch(1)
        lay.addLayout(act)
        lay.addWidget(muted("Clean files are counted but not listed."))

        self.add_files_btn.clicked.connect(self.add_files)
        self.add_folder_btn.clicked.connect(self.add_folder)
        self.clear_btn.clicked.connect(self.targets.clear)
        self.start_btn.clicked.connect(lambda: self.start_scan())
        self.cancel_btn.clicked.connect(self.cancel)
        self.filter.currentTextChanged.connect(self.apply_filter)
        self.quar_btn.clicked.connect(self.quarantine_selected)
        self.open_btn.clicked.connect(self.open_folder)
        self.copy_btn.clicked.connect(self.copy_sha)
        self.export_btn.clicked.connect(self.export_json)

    # ----- state -----
    @property
    def busy(self) -> bool:
        """True while a scan worker runs."""
        return self._worker is not None

    def refresh(self) -> None:
        """Reload the default threshold when idle."""
        if not self.busy:
            self.threshold.setValue(int(self.settings.get("threshold")))

    def shutdown(self) -> None:
        """Cancel a running scan."""
        if self._worker:
            self._worker.cancel()

    # ----- targets -----
    def add_target(self, path: Path | str) -> None:
        """Add a path to the target list."""
        self.targets.addItem(str(path))

    def add_files(self) -> None:
        """Choose files to add."""
        for f in dialogs.choose_files(self, "Choose files to scan", str(Path.home())):
            self.add_target(f)

    def add_folder(self) -> None:
        """Choose a folder to add."""
        d = dialogs.choose_dir(self, "Choose a folder to scan", str(Path.home()))
        if d:
            self.add_target(d)

    # ----- scanning -----
    def start_scan(self, paths: list[Path] | None = None) -> bool:
        """Start a scan of ``paths`` (or the listed targets). Returns False if not started."""
        if self.busy:
            return False
        if paths is not None:
            self.targets.clear()
            for p in paths:
                self.add_target(p)
        paths = [Path(self.targets.item(i).text()) for i in range(self.targets.count())]
        if not paths:
            dialogs.info(self, "Scan", "Add at least one file or folder.")
            return False
        self.findings.clear()
        self.table.setRowCount(0)
        self._clean = 0
        self.settings.set("threshold", self.threshold.value())
        self._set_busy(True)
        self.progress.setRange(0, 0)
        self.status.setText("Starting...")
        vault = self.settings.vault
        self._worker = start_worker(
            scan_task(paths, self.threshold.value(), exclude=(vault,),
                      engine=str(self.settings.get("scan_engine"))),
            on_item=self._on_finding, on_progress=self._on_progress,
            on_done=self._on_done, on_error=self._on_error, on_finished=self._on_finished)
        return True

    def cancel(self) -> None:
        """Cancel the running scan."""
        if self._worker:
            self._worker.cancel()
            self.status.setText("Cancelling...")

    def _set_busy(self, busy: bool) -> None:
        self.start_btn.setEnabled(not busy)
        self.cancel_btn.setEnabled(busy)
        self.scan_state_changed.emit(busy)

    def _on_progress(self, count: int, current: str) -> None:
        self.status.setText(f"Files scanned: {count}   {current}" if current
                            else f"Files scanned: {count}")

    def _on_finding(self, f: Any) -> None:
        self.findings.append(f)
        self._add_row(f)

    def _add_row(self, f: Any, status: str = "") -> None:
        r = self.table.rowCount()
        self.table.insertRow(r)
        self.table.setItem(r, 0, verdict_item(f.verdict))
        score = QTableWidgetItem()
        score.setData(Qt.ItemDataRole.DisplayRole, int(f.score))
        self.table.setItem(r, 1, score)
        path = QTableWidgetItem(f.path)
        path.setData(Qt.ItemDataRole.UserRole, f.sha256)
        self.table.setItem(r, 2, path)
        self.table.setItem(r, 3, QTableWidgetItem("; ".join(f.reasons)))
        self.table.setItem(r, 4, QTableWidgetItem(status))
        self.table.setRowHidden(r, not self._row_visible(f.verdict))

    def _row_visible(self, verdict: str) -> bool:
        flt = self.filter.currentText()
        return flt == "All" or flt == verdict

    def apply_filter(self) -> None:
        """Hide rows that do not match the verdict filter."""
        for r in range(self.table.rowCount()):
            self.table.setRowHidden(r, not self._row_visible(self.table.item(r, 0).text()))

    def _on_done(self, summary: dict) -> None:
        result = "Cancelled" if summary["cancelled"] else (
            f"{summary['threats']} threat(s) found" if summary["threats"] else "No threats found")
        errs = len(summary["errors"])
        engine = " Engine: Rust + Python." if summary.get("engine") == "rust" else ""
        self.status.setText(f"{result}. Files scanned: {summary['scanned']}"
                            + (f". Errors: {errs}." if errs else ".") + engine)
        if errs:
            self.status.setToolTip("\n".join(summary["errors"]))
        if not summary["cancelled"]:
            self.settings.set("last_scan", {"time": time.strftime("%Y-%m-%d %H:%M"),
                                            "result": result, "scanned": summary["scanned"],
                                            "threats": summary["threats"]})
        self.scan_finished.emit(summary)

    def _on_error(self, msg: str) -> None:
        self.status.setText(f"Scan failed: {msg}")

    def _on_finished(self) -> None:
        self._worker = None
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        self._set_busy(False)

    # ----- actions -----
    def _selected_rows(self) -> list[int]:
        return sorted({i.row() for i in self.table.selectedIndexes()})

    def _finding_for_row(self, r: int) -> Any | None:
        path = self.table.item(r, 2).text()
        return next((f for f in self.findings if f.path == path), None)

    def quarantine_selected(self) -> None:
        """Move the selected files into the quarantine vault (after confirmation)."""
        rows = self._selected_rows()
        if not rows:
            dialogs.info(self, "Quarantine", "Select one or more rows first.")
            return
        if not dialogs.confirm(self, "Quarantine files",
                               f"Move {len(rows)} file(s) to quarantine? "
                               "You can restore them from the Quarantine page."):
            return
        from waregone.quarantine import Quarantine

        q = Quarantine(self.settings.vault)
        for r in rows:
            f = self._finding_for_row(r)
            if f is None or self.table.item(r, 4).text() == "quarantined":
                continue
            try:
                qid = q.add(Path(f.path), f.reasons, f.sha256)
            except OSError as exc:
                self.table.item(r, 4).setText(f"failed: {exc}")
            else:
                self.table.item(r, 4).setText("quarantined")
                self.table.item(r, 4).setData(Qt.ItemDataRole.UserRole, qid)
        self.vault_changed.emit()

    def open_folder(self) -> None:
        """Open the folder of the first selected file in the file manager."""
        rows = self._selected_rows()
        if rows:
            folder = Path(self.table.item(rows[0], 2).text()).parent
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def copy_sha(self) -> None:
        """Copy the SHA-256 of the first selected file."""
        rows = self._selected_rows()
        if rows:
            QGuiApplication.clipboard().setText(
                str(self.table.item(rows[0], 2).data(Qt.ItemDataRole.UserRole) or ""))

    def export_json(self, dest: str | None = None) -> bool:
        """Write all listed findings to a JSON file."""
        dest = dest or dialogs.save_file(self, "Export report", "waregone-report.json",
                                         "JSON (*.json)")
        if not dest:
            return False
        try:
            Path(dest).write_text(json.dumps([f.to_dict() for f in self.findings], indent=2),
                                  encoding="utf-8")
        except OSError as exc:
            dialogs.error(self, "Export failed", str(exc))
            return False
        return True
