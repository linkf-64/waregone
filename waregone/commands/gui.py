"""`waregone gui`: start the desktop application."""
from __future__ import annotations


def register(sub) -> None:
    """Add the ``gui`` sub-command."""
    p = sub.add_parser("gui", help="open the desktop application (needs PySide6)")
    p.set_defaults(fn=run)


def run(args) -> int:
    """Start the GUI. PySide6 is imported only here, so the CLI works without it."""
    from waregone.gui import run as run_gui

    return run_gui([])
