"""Application entry point (imports PySide6)."""
from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from .mainwindow import MainWindow
from .settings import Settings
from .theme import apply_theme, make_icon


def run_app(argv: list[str] | None = None) -> int:
    """Create the QApplication and window, run the event loop, return the exit code."""
    if sys.platform == "win32":
        # Own taskbar identity and a proper name in tray notifications (not "python.exe").
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Waregone.Waregone")  # type: ignore[attr-defined]
        except Exception:
            pass
    app = QApplication.instance() or QApplication(list(argv) if argv is not None else sys.argv)
    app.setApplicationName("Waregone")
    app.setDesktopFileName("waregone")   # taskbar icon on Wayland (matches waregone.desktop)
    app.setWindowIcon(make_icon())
    app.setQuitOnLastWindowClosed(False)  # the window may hide to the tray
    settings = Settings()
    apply_theme(app, str(settings.get("theme")))  # type: ignore[arg-type]
    win = MainWindow(settings)
    win.closed_for_good.connect(app.quit)
    win.show()
    return app.exec()
