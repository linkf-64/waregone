"""Entry point of the built app (PyInstaller) and of `waregone-gui`.

With no arguments it opens the desktop window. With arguments it is the command
line (`Waregone system --json` ...): the app uses this to run checks as root.
"""
from __future__ import annotations

import sys


def gui_main() -> int:
    from waregone.gui import run
    return run([])


def main() -> int:
    import multiprocessing
    multiprocessing.freeze_support()
    args = sys.argv[1:]
    if args and args[0] != "gui":
        from waregone.cli import main as cli_main
        return int(cli_main(args) or 0)
    return gui_main()


if __name__ == "__main__":
    sys.exit(main())
