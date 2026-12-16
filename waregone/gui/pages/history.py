"""Local scan summaries. This view never needs paths or file contents."""
from __future__ import annotations

import csv
import io

from PySide6.QtCore import QIODevice, QSaveFile
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QPushButton,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from .. import dialogs
from ..settings import HISTORY_LIMIT, Settings
from ..widgets import heading, make_table, muted

COLUMNS = {"time": "Finished (local)", "result": "Result", "engine": "Engine",
           "scanned": "Files", "threats": "Threats", "errors": "Errors",
           "partial": "Partial", "rule_errors": "Rule errors"}


class ScanHistory(QDialog):
    def __init__(self, settings: Settings, parent: QWidget | None = None):
        super().__init__(parent)
        self.settings = settings
        self.setWindowTitle("Scan history")
        self.resize(860, 430)
        layout = QVBoxLayout(self)
        layout.addWidget(heading("Scan history"))
        layout.addWidget(muted("Only summaries appear here. A retry updates the original scan."))
        self.table = make_table(list(COLUMNS.values()), stretch_col=1, multi=False)
        layout.addWidget(self.table)
        actions = QHBoxLayout()
        self.keep = QCheckBox(f"Keep the last {HISTORY_LIMIT} summaries on this computer")
        self.keep.setChecked(settings.get("keep_history"))
        self.keep.clicked.connect(self.change_retention)
        actions.addWidget(self.keep)
        actions.addStretch()
        self.export_btn = QPushButton("Export CSV...")
        self.export_btn.clicked.connect(self.export)
        self.clear_btn = QPushButton("Clear history")
        self.clear_btn.clicked.connect(self.clear)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        for button in (self.export_btn, self.clear_btn, close):
            actions.addWidget(button)
        layout.addLayout(actions)
        self.refresh()

    def refresh(self) -> None:
        rows = self.settings.history()
        self.table.setRowCount(len(rows))
        for index, row in enumerate(rows):
            for column, key in enumerate(COLUMNS):
                self.table.setItem(index, column, QTableWidgetItem(str(row.get(key, "—"))))
        self.export_btn.setEnabled(bool(rows))
        self.clear_btn.setEnabled(bool(rows) or bool(self.settings.get("last_scan")))

    def change_retention(self, keep: bool) -> None:
        if not self.settings.change_history(keep=keep):
            self.keep.setChecked(not keep)
            dialogs.error(self, "Scan history", "Cannot save the history preference.")

    def clear(self) -> None:
        if dialogs.confirm(self, "Clear scan history", "Remove all saved summaries and the last scan card result?"):
            if not self.settings.change_history():
                dialogs.error(self, "Scan history", "Cannot clear the saved history.")
            self.refresh()

    def export(self) -> None:
        path = dialogs.save_file(self, "Export scan history", "waregone-history.csv", "CSV (*.csv)")
        if not path:
            return
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(COLUMNS.values())
        for row in range(self.table.rowCount()):
            writer.writerow(self.table.item(row, col).text() for col in range(len(COLUMNS)))
        data = buffer.getvalue().encode("utf-8-sig")
        output = QSaveFile(path)
        if (not output.open(QIODevice.OpenModeFlag.WriteOnly)
                or output.write(data) != len(data) or not output.commit()):
            dialogs.error(self, "Export failed", output.errorString())
