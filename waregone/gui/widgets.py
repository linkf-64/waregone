"""Small shared widget helpers."""
from __future__ import annotations

from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (QAbstractItemView, QFrame, QHeaderView, QLabel, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from .theme import VERDICT_COLORS


def heading(text: str) -> QLabel:
    """Page title label."""
    lab = QLabel(text)
    lab.setObjectName("h1")
    return lab


def muted(text: str) -> QLabel:
    """Secondary, wrapped text."""
    lab = QLabel(text)
    lab.setObjectName("muted")
    lab.setWordWrap(True)
    return lab


def make_table(headers: list[str], stretch_col: int | None = None,
               multi: bool = True) -> QTableWidget:
    """Read-only, row-selecting table."""
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection if multi
                       else QAbstractItemView.SelectionMode.SingleSelection)
    t.setAlternatingRowColors(True)
    t.verticalHeader().setVisible(False)
    t.setWordWrap(False)
    hh = t.horizontalHeader()
    hh.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    if stretch_col is not None:
        hh.setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    return t


def verdict_item(verdict: str) -> QTableWidgetItem:
    """Table cell coloured by verdict."""
    it = QTableWidgetItem(verdict)
    col = QColor(VERDICT_COLORS.get(verdict, VERDICT_COLORS["error"]))
    col.setAlpha(70)
    it.setBackground(QBrush(col))
    f = QFont()
    f.setBold(True)
    it.setFont(f)
    return it


def status_group(title: str) -> tuple[QFrame, QLabel, QLabel]:
    """Group a status value with its title and detail."""
    fr = QFrame()
    lay = QVBoxLayout(fr)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(4)
    lay.addWidget(muted(title))
    value = QLabel("-")
    value.setObjectName("statusValue")
    value.setWordWrap(True)
    detail = muted("")
    lay.addWidget(value)
    lay.addWidget(detail)
    lay.addStretch(1)
    return fr, value, detail


class Page(QWidget):
    """Base class of all pages. ``refresh`` reloads state from settings or disk."""

    def refresh(self) -> None:  # pragma: no cover - overridden
        """Reload data shown on the page."""

    def shutdown(self) -> None:
        """Release resources when the application closes."""
