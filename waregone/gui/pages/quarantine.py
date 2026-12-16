"""Quarantine page: list, restore and delete quarantined items."""
from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QPushButton, QTableWidgetItem, QVBoxLayout

from waregone.quarantine import Quarantine

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted

COLS = ["ID", "Quarantined at", "Original path", "SHA-256", "Reasons"]


class QuarantinePage(Page):
    """Manage the vault."""

    changed = Signal()

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Quarantine"))
        lay.addWidget(muted("Quarantined files are stored in an encoded form. They cannot run."))
        search_row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by file name, original path, SHA-256, ID or reason")
        self.search.setAccessibleName("Search quarantine")
        self.search.setClearButtonEnabled(True)
        self.match_count = QLabel("0 of 0 items")
        search_row.addWidget(self.search, 1)
        search_row.addWidget(self.match_count)
        lay.addLayout(search_row)
        self.table = make_table(COLS, stretch_col=4, multi=False)
        lay.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.restore_btn = QPushButton("Restore")
        self.restore_to_btn = QPushButton("Restore to...")
        self.delete_btn = QPushButton("Delete")
        self.refresh_btn = QPushButton("Refresh")
        for b in (self.restore_btn, self.restore_to_btn, self.delete_btn, self.refresh_btn):
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.restore_btn.clicked.connect(lambda: self.restore_selected())
        self.restore_to_btn.clicked.connect(self.restore_to)
        self.delete_btn.clicked.connect(self.delete_selected)
        self.refresh_btn.clicked.connect(self.refresh)
        self.search.textChanged.connect(self.apply_filter)
        self.table.itemSelectionChanged.connect(self._update_actions)
        self._update_actions()

    def _vault(self) -> Quarantine:
        return Quarantine(self.settings.vault)

    def refresh(self) -> None:
        """Reload the table from the vault."""
        self.table.setRowCount(0)
        self.match_count.setText("0 of 0 items")
        try:
            items = list(self._vault().list())
        except (OSError, ValueError) as exc:
            dialogs.error(self, "Quarantine", f"Cannot read the vault: {exc}")
            return
        for m in items:
            r = self.table.rowCount()
            self.table.insertRow(r)
            vals = [m.get("id", ""), m.get("quarantined_at", ""), m.get("original_path", ""),
                    str(m.get("sha256", ""))[:16], "; ".join(m.get("reasons", []))]
            for c, v in enumerate(vals):
                self.table.setItem(r, c, QTableWidgetItem(v))
            self.table.item(r, 0).setData(Qt.ItemDataRole.UserRole, m)
            # The table displays a short hash. Search and the tooltip use the full value.
            digest = str(m.get("sha256", ""))
            self.table.item(r, 3).setToolTip(digest)
            searchable = "\n".join((vals[0], vals[2], digest, vals[4]))
            self.table.item(r, 3).setData(Qt.ItemDataRole.UserRole, searchable.casefold())
        self.apply_filter()

    def apply_filter(self) -> None:
        """Search the current metadata without reading any quarantined file."""
        query = self.search.text().strip().casefold()
        count = 0
        for row in range(self.table.rowCount()):
            match = query in self.table.item(row, 3).data(Qt.ItemDataRole.UserRole)
            self.table.setRowHidden(row, not match)
            if match:
                count += 1
            elif self.table.item(row, 0).isSelected():
                self.table.clearSelection()
        self.match_count.setText(f"{count} of {self.table.rowCount()} items")
        self._update_actions()

    def _visible_selection(self) -> int | None:
        for index in self.table.selectionModel().selectedRows():
            if not self.table.isRowHidden(index.row()):
                return index.row()
        return None

    def _update_actions(self) -> None:
        enabled = self._visible_selection() is not None
        for button in (self.restore_btn, self.restore_to_btn, self.delete_btn):
            button.setEnabled(enabled)

    def _selected(self) -> dict | None:
        row = self._visible_selection()
        if row is None:
            dialogs.info(self, "Quarantine", "Select an item first.")
            return None
        return self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)

    def restore_selected(self, dest: Path | None = None) -> bool:
        """Restore the selected item (to ``dest`` or its original path). Returns success."""
        meta = self._selected()
        if meta is None:
            return False
        target = Path(dest or meta["original_path"])
        if not dialogs.confirm(self, "Restore file",
                               f"Restore this flagged file to:\n{target}\n\n"
                               "Only restore a file you trust."):
            return False
        q = self._vault()
        backup = None
        if target.exists():
            if not dialogs.confirm(self, "File exists",
                                   f"{target} already exists.\nThe existing file is renamed "
                                   "with the suffix .waregone-old and the restored file takes "
                                   "its place. Continue?"):
                return False
            backup = target.with_name(target.name + f".waregone-old-{int(time.time())}")
            try:
                target.rename(backup)
            except OSError as exc:
                dialogs.error(self, "Restore failed", str(exc))
                return False
        try:
            q.restore(meta["id"], target)
        except (OSError, KeyError) as exc:
            msg = str(exc)
            if backup is not None and not target.exists():
                try:
                    backup.rename(target)  # put the existing file back
                except OSError as exc2:
                    msg += f"\nThe existing file is now {backup}: {exc2}"
            dialogs.error(self, "Restore failed", msg)
            return False
        self.refresh()
        self.changed.emit()
        return True

    def restore_to(self) -> None:
        """Choose a destination folder, then restore there under the original name."""
        meta = self._selected()
        if meta is None:
            return
        d = dialogs.choose_dir(self, "Restore into folder", str(Path.home()))
        if d:
            self.restore_selected(Path(d) / Path(meta["original_path"]).name)

    def delete_selected(self) -> bool:
        """Delete the selected item for good (after confirmation)."""
        meta = self._selected()
        if meta is None:
            return False
        if not dialogs.confirm(self, "Delete permanently",
                               f"Delete {meta['original_path']} from quarantine for good?\n"
                               "This cannot be undone."):
            return False
        try:
            self._vault().delete(meta["id"])
        except (OSError, KeyError) as exc:
            dialogs.error(self, "Delete failed", str(exc))
            return False
        self.refresh()
        self.changed.emit()
        return True
