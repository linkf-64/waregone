"""Waregone desktop application (PySide6).

Importing this package does not import PySide6, so the command line works without it.
"""
from __future__ import annotations

__all__ = ["run"]


def run(argv: list[str] | None = None) -> int:
    """Start the desktop application and return the exit code."""
    try:
        from .app import run_app
    except ImportError as exc:  # PySide6 missing
        import sys

        print(f"error: the GUI needs PySide6 ({exc}). Install it with: pip install 'waregone[gui]'",
              file=sys.stderr)
        return 2
    return run_app(argv)
