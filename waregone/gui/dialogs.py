"""Thin wrappers around modal dialogs. Tests patch these functions."""
from __future__ import annotations

from PySide6.QtWidgets import QFileDialog, QMessageBox, QWidget


def confirm(parent: QWidget | None, title: str, text: str) -> bool:
    """Ask a yes/no question. The default answer is No."""
    box = QMessageBox(QMessageBox.Icon.Warning, title, text,
                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, parent)
    box.setDefaultButton(QMessageBox.StandardButton.No)
    return box.exec() == QMessageBox.StandardButton.Yes


def info(parent: QWidget | None, title: str, text: str) -> None:
    """Show an information box."""
    QMessageBox.information(parent, title, text)


def error(parent: QWidget | None, title: str, text: str) -> None:
    """Show an error box."""
    QMessageBox.critical(parent, title, text)


def choose_dir(parent: QWidget | None, title: str, start: str = "") -> str:
    """Pick a folder. Returns '' on cancel."""
    return QFileDialog.getExistingDirectory(parent, title, start)


def choose_files(parent: QWidget | None, title: str, start: str = "") -> list[str]:
    """Pick one or more files."""
    return list(QFileDialog.getOpenFileNames(parent, title, start)[0])


def choose_file(parent: QWidget | None, title: str, start: str = "") -> str:
    """Pick one file. Returns '' on cancel."""
    return QFileDialog.getOpenFileName(parent, title, start)[0]


def save_file(parent: QWidget | None, title: str, start: str = "", flt: str = "") -> str:
    """Pick a file name to save. Returns '' on cancel."""
    return QFileDialog.getSaveFileName(parent, title, start, flt)[0]
