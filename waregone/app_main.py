"""Entry point of the built app (PyInstaller) and of `waregone-gui`.

With no arguments it opens the desktop window. With arguments it is the command
line (`Waregone system --json` ...): the app uses this to run checks as root.
"""
from __future__ import annotations

import os
import sys


def clean_child_env() -> None:
    """Built app on Linux: PyInstaller points LD_LIBRARY_PATH to the libraries of the app.
    Other programs (wg, systemctl, clamdscan) must use the system libraries, so restore it.
    This process is not changed: the loader read the variable when the process started."""
    if not getattr(sys, "frozen", False) or sys.platform == "win32":
        return
    old = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
    if old:
        os.environ["LD_LIBRARY_PATH"] = old
    else:
        os.environ.pop("LD_LIBRARY_PATH", None)


def gui_main() -> int:
    from waregone.gui import run
    return run([])


def main() -> int:
    import multiprocessing
    multiprocessing.freeze_support()
    clean_child_env()
    args = sys.argv[1:]
    if args and args[0] != "gui":
        from waregone.cli import main as cli_main
        return int(cli_main(args) or 0)
    return gui_main()


if __name__ == "__main__":
    sys.exit(main())
