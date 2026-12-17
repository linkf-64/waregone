"""Scan page: choose targets, run a scan in a worker, review and act on results."""
from __future__ import annotations

import json
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QPlainTextEdit, QProgressBar, QPushButton, QSpinBox,
                               QTableWidgetItem, QVBoxLayout)

from waregone import __version__

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted, verdict_item
from ..workers import Worker, scan_task, start_worker

COLS = ["Verdict", "Score", "Path", "Reasons", "Status"]
FILTERS = ["All", "malicious", "suspicious", "error", "Partly checked"]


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
        self.summary: dict = {}
        self._retry = False
        self._report: dict = {}
        # The worker writes overflow rows only while export is disabled. Keep a
        # bounded in-memory buffer and spill larger scans to a private temporary file.
        self._overflow = tempfile.SpooledTemporaryFile(max_size=1 << 20, mode="w+", encoding="utf-8")
        self.destroyed.connect(self._overflow.close)
        lay = QVBoxLayout(self)
        title = QHBoxLayout()
        title.addWidget(heading("Scan"), 1)
        self.summary_btn = QPushButton("Copy summary")
        self.summary_btn.setEnabled(False)
        self.summary_btn.setToolTip("Copy scan totals, status, time, engine and version without file details.")
        self.summary_btn.clicked.connect(self.copy_summary)
        self._copy_timer = QTimer(self)
        self._copy_timer.setSingleShot(True)
        self._copy_timer.timeout.connect(lambda: self.summary_btn.setText("Copy summary"))
        title.addWidget(self.summary_btn)
        lay.addLayout(title)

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
        self.retry_btn = QPushButton("Retry errors")
        self.retry_btn.setEnabled(False)
        self.errors_btn = QPushButton("View errors")
        self.errors_btn.setEnabled(False)
        self.start_btn = QPushButton("Start scan")
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        ctl.addWidget(self.start_btn)
        ctl.addWidget(self.cancel_btn)
        ctl.addWidget(self.errors_btn)
        ctl.addWidget(self.retry_btn)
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
        self.status.setWordWrap(True)
        lay.addWidget(self.status)

        search = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search paths and reasons")
        self.search.setAccessibleName("Search paths and reasons")
        self.search.setClearButtonEnabled(True)
        self.match_count = QLabel("0 of 0 rows")
        self._matches = 0
        search.addWidget(self.search, 1)
        search.addWidget(self.match_count)
        lay.addLayout(search)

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
        self.full_btn = QPushButton("Full JSON report...")
        self.full_btn.setEnabled(False)
        act.addWidget(self.full_btn)
        lay.addLayout(act)
        lay.addWidget(muted("The table shows up to 100 partly checked clean files. The totals include all files."))

        self.add_files_btn.clicked.connect(self.add_files)
        self.add_folder_btn.clicked.connect(self.add_folder)
        self.clear_btn.clicked.connect(self.targets.clear)
        self.start_btn.clicked.connect(lambda: self.start_scan())
        self.cancel_btn.clicked.connect(self.cancel)
        self.filter.currentTextChanged.connect(self.apply_filter)
        self.search.textChanged.connect(self.apply_filter)
        self.quar_btn.clicked.connect(self.quarantine_selected)
        self.open_btn.clicked.connect(self.open_folder)
        self.copy_btn.clicked.connect(self.copy_sha)
        self.export_btn.clicked.connect(lambda: self.export_json())
        self.full_btn.clicked.connect(lambda: self.export_json(full=True))
        self.retry_btn.clicked.connect(self.retry_errors)
        self.errors_btn.clicked.connect(self.show_errors)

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
        self._overflow.seek(0)
        self._overflow.truncate()
        self.findings.clear()
        self.table.setRowCount(0)
        self.search.clear()
        self.filter.setCurrentIndex(0)
        self.apply_filter()
        self.summary = {}
        self._retry = False
        self.settings.set("threshold", self.threshold.value())
        self._report = {"schema_version": 1, "app_version": __version__,
                        "targets": list(map(str, paths)), "threshold": self.threshold.value(),
                        "rust_jobs": self.settings.rust_jobs,
                        "started_at": datetime.now(timezone.utc).isoformat()}
        self._engine = str(self.settings.get("scan_engine"))
        return self._run(paths)

    def show_errors(self) -> None:
        errors = self.summary["errors"] + self.summary["rule_errors"]
        dialog = QDialog(self)
        dialog.setWindowTitle("Scan errors")
        layout = QVBoxLayout(dialog)
        details = QPlainTextEdit(dialog)
        details.setReadOnly(True)
        details.setPlainText("\n".join(errors))
        layout.addWidget(details)
        dialog.resize(640, 360)
        dialog.exec()
        dialog.deleteLater()

    def retry_errors(self) -> bool:
        if self.busy or not self.summary.get("retry_paths"):
            return False
        self._retry = True
        self._retry_start = len(self.findings)
        self._overflow.seek(0, os.SEEK_END)
        self._retry_offset = self._overflow.tell()
        return self._run([Path(path) for path in self.summary["retry_paths"]])

    def _run(self, paths: list[Path]) -> bool:
        self.status.setToolTip("")
        self._set_busy(True)
        self.progress.setRange(0, 0)
        self.status.setText("Starting...")
        vault = self.settings.vault
        limit = 100 - self.summary.get("partial_rows", 0)
        overflow = self._overflow

        def store_partial(finding):
            try:
                overflow.write(json.dumps(finding.to_dict()) + "\n")
            except OSError as exc:
                # This is a report failure, not a file read error to retry.
                raise RuntimeError(f"Cannot store partial results: {exc}") from exc

        self._worker = start_worker(
            scan_task(paths, self._report["threshold"], exclude=(vault,), engine=self._engine,
                      jobs=self._report["rust_jobs"], retry=self._retry,
                      partial_limit=limit, on_overflow=store_partial),
            on_item=self._on_finding, on_progress=self._on_progress,
            on_done=self._on_done, on_error=self._on_error, on_finished=self._on_finished)
        return True

    def cancel(self) -> None:
        """Cancel the running scan."""
        if self._worker:
            self._worker.cancel()
            self.status.setText("Cancelling...")

    def _set_busy(self, busy: bool) -> None:
        for button in (self.add_folder_btn, self.add_files_btn, self.clear_btn, self.threshold, self.quar_btn):
            button.setEnabled(not busy)
        self.start_btn.setEnabled(not busy)
        self.cancel_btn.setEnabled(busy)
        self.retry_btn.setEnabled(not busy and bool(self.summary.get("retry_paths")))
        self.errors_btn.setEnabled(not busy and bool(self.summary.get("errors") or self.summary.get("rule_errors")))
        self.full_btn.setEnabled(not busy and bool(self.summary))
        self.summary_btn.setEnabled(not busy and bool(self.summary))
        self._copy_timer.stop()
        self.summary_btn.setText("Copy summary")
        self.export_btn.setEnabled(not busy)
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
        self.table.setItem(r, 3, QTableWidgetItem("; ".join(f.reasons + f.partial)))
        self.table.setItem(r, 4, QTableWidgetItem(status or ("Partly checked" if f.partial else "")))
        visible = self._row_visible(f, self.search.text().strip().casefold())
        self.table.setRowHidden(r, not visible)
        self._matches += int(visible)
        self._update_match_count()

    def _row_visible(self, finding: Any, query: str) -> bool:
        flt = self.filter.currentText()
        if flt == "Partly checked":
            if not finding.partial:
                return False
        elif flt != "All" and flt != finding.verdict:
            return False
        return not query or query in finding.path.casefold() or any(
            query in reason.casefold() for reason in finding.reasons + finding.partial
        )

    def _update_match_count(self) -> None:
        self.match_count.setText(f"{self._matches} of {len(self.findings)} rows")

    def apply_filter(self) -> None:
        """Apply the verdict and text filters together, without changing reports."""
        query = self.search.text().strip().casefold()
        self._matches = 0
        for row, finding in enumerate(self.findings):
            visible = self._row_visible(finding, query)
            self.table.setRowHidden(row, not visible)
            self._matches += int(visible)
        self._update_match_count()

    def _merge_retry(self, summary: dict) -> None:
        previous = self.summary
        # Replace failed attempts only. Keep existing rows and their quarantine state.
        pending = summary.pop("pending", set())
        for path, message in zip(previous["retry_paths"], previous["errors"]):
            if path in pending:
                summary["errors"].insert(len(summary["retry_paths"]), message)
                summary["retry_paths"].append(path)
        for row in reversed(range(self._retry_start)):
            item = self.findings[row]
            if item.verdict != "error":
                continue
            if item.path in pending:
                summary["file_errors"] += 1
                summary["scanned"] += 1
            else:
                self.table.removeRow(row)
                del self.findings[row]
        summary["scanned"] += previous["scanned"] - previous["file_errors"]
        for key in ("clean", "threats", "partial", "malicious", "suspicious"):
            summary[key] += previous[key]
        summary["partial_rows"] += previous["partial_rows"]
        summary["rule_errors"] = list(dict.fromkeys(previous["rule_errors"] + summary["rule_errors"]))
        if previous["engine"] != summary["engine"]:
            summary["engine"] = "mixed"
        # A retry cannot complete an interrupted original scan or correct a process failure.
        summary["original_cancelled"] = previous.get("original_cancelled", previous["cancelled"])
        summary["cancelled"] |= summary["original_cancelled"]
        summary["errors"].extend(previous["errors"][len(previous["retry_paths"]):])

    def _on_done(self, summary: dict) -> None:
        if self._retry:
            self._merge_retry(summary)
            self.apply_filter()
        self.summary = summary
        self._report["ended_at"] = datetime.now(timezone.utc).isoformat()
        errs = len(summary["errors"])
        partial = summary["partial"]
        rules = len(summary["rule_errors"])
        summary["complete"] = not (summary["cancelled"] or errs or partial or rules)
        if summary["cancelled"]:
            result = "Cancelled"
        elif not summary["complete"]:
            result = "Scan incomplete"
        else:
            result = f"{summary['threats']} threat(s) found" if summary["threats"] else "No threats found"
        engine = " Engine: Rust + Python." if summary["engine"] != "python" else ""
        self.status.setText(f"{result}. Files scanned: {summary['scanned']}. Threats: {summary['threats']}. "
                            f"Errors: {errs}. Partly checked: {partial}. Rule errors: {rules}." + engine)
        self.status.setToolTip("\n".join((summary["errors"] + summary["rule_errors"])[:10]))
        self.settings.set("last_scan", {"time": time.strftime("%Y-%m-%d %H:%M"),
                                        "started_at": self._report["started_at"], "engine": summary["engine"],
                                        "result": result, "scanned": summary["scanned"],
                                        "errors": errs, "partial": partial, "rule_errors": rules,
                                        "complete": summary["complete"], "threats": summary["threats"],
                                        "malicious": summary["malicious"],
                                        "suspicious": summary["suspicious"]})
        self.scan_finished.emit(summary)

    def _on_error(self, msg: str) -> None:
        if self._retry:
            # The worker failed before it could supply counts. Keep the last consistent report.
            self._overflow.seek(self._retry_offset)
            self._overflow.truncate()
            self.status.setToolTip("\n".join((self.summary["errors"] + self.summary["rule_errors"])[:10]))
            while len(self.findings) > self._retry_start:
                self.findings.pop()
                self.table.removeRow(len(self.findings))
            self.apply_filter()
        self.status.setText(f"Scan failed: {msg}")

    def _on_finished(self) -> None:
        self._worker = None
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        self._set_busy(False)

    # ----- actions -----
    def _selected_rows(self) -> list[int]:
        return sorted({i.row() for i in self.table.selectedIndexes() if not self.table.isRowHidden(i.row())})

    def _finding_for_row(self, r: int) -> Any | None:
        return self.findings[r] if 0 <= r < len(self.findings) else None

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

    def copy_summary(self) -> None:
        """Copy only aggregate data, independent of the current table filters."""
        if self.busy or not self.summary:
            return
        summary = self.summary
        state = "Complete" if summary["complete"] else "Incomplete"
        if summary["cancelled"]:
            state = "Cancelled"
        engine = {"python": "Python", "rust": "Rust + Python", "mixed": "Mixed"}.get(
            summary["engine"], "Unknown")
        finished = datetime.fromisoformat(self._report["ended_at"])
        lines = [
            f"Waregone {__version__} scan summary",
            f"Finished: {finished:%Y-%m-%d %H:%M:%S} UTC",
            f"Status: {state}",
            f"Engine: {engine}",
            f"Files scanned: {summary['scanned']}",
            f"Clean verdicts: {summary['clean']}",
            f"Threats: {summary['threats']}",
            f"Partly checked: {summary['partial']}",
            f"Errors: {len(summary['errors'])}",
            f"Rule errors: {len(summary['rule_errors'])}",
        ]
        QGuiApplication.clipboard().setText("\n".join(lines))
        self.summary_btn.setText("Copied")
        self._copy_timer.start(1800)

    def _write_full_report(self, stream: TextIO, metadata: dict) -> None:
        """Stream findings without loading a potentially large overflow file into memory."""
        stream.write("{\n")
        for key, value in metadata.items():
            stream.write(f"  {json.dumps(key)}: ")
            json.dump(value, stream)
            stream.write(",\n")
        stream.write('  "findings": [')
        separator = ""
        for finding in self.findings:
            stream.write(separator)
            json.dump(finding.to_dict(), stream)
            separator = ",\n"
        self._overflow.seek(0)
        for line in self._overflow:
            stream.write(separator)
            stream.write(line)
            separator = ","
        stream.write("]\n}\n")

    def export_json(self, dest: str | None = None, *, full: bool = False) -> bool:
        """Write all listed findings to a JSON file."""
        if self.busy or (full and not self.summary):
            return False
        default_name = "waregone-full-report.json" if full else "waregone-report.json"
        dest = dest or dialogs.save_file(self, "Export report", default_name,
                                         "JSON (*.json)")
        if not dest:
            return False
        if full:
            summary = self.summary
            status = "complete" if summary["complete"] else "incomplete"
            counts = {key: summary[key] for key in ("scanned", "clean", "threats", "partial")}
            counts["errors"] = len(summary["errors"])
            data = {**self._report, "engine": summary["engine"], "counts": counts,
                    "status": "cancelled" if summary["cancelled"] else status,
                    "errors": summary["errors"], "rule_errors": summary["rule_errors"],
                    # This field counts rows omitted from the table, not this export.
                    "partial_rows_omitted": summary["partial"] - sum(bool(f.partial) for f in self.findings)}
        # Publish only a completely written report, even if the disk fills up.
        try:
            with tempfile.TemporaryDirectory(dir=Path(dest).parent) as folder:
                temp_path = Path(folder) / "report.json"
                with temp_path.open("w", encoding="utf-8") as stream:
                    if full:
                        self._write_full_report(stream, data)
                    else:
                        json.dump([f.to_dict() for f in self.findings], stream, indent=2)
                os.replace(temp_path, dest)
        except OSError as exc:
            dialogs.error(self, "Export failed", str(exc))
            return False
        return True
