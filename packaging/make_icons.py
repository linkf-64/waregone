"""Make the app icons (PNG, ICO, SVG) from the icon that the GUI draws.

    python packaging/make_icons.py packaging/build-icons
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSize  # noqa: E402
from PySide6.QtGui import QGuiApplication  # noqa: E402

from waregone.gui.theme import ACCENT, make_icon  # noqa: E402

SVG = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="256" height="256">
  <polygon points="32,4 56,13 54,38 32,60 10,38 8,13" fill="{ACCENT}" stroke="#ffffff" stroke-width="2"
           stroke-linejoin="round"/>
  <polyline points="21,32 29,40 44,22" fill="none" stroke="#ffffff" stroke-width="5"
            stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def main(out: Path) -> None:
    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])  # noqa: F841
    out.mkdir(parents=True, exist_ok=True)
    big = make_icon(size=256).pixmap(QSize(256, 256))
    for size in (16, 32, 48, 64, 128, 256):
        make_icon(size=size).pixmap(QSize(size, size)).save(str(out / f"waregone-{size}.png"))
    big.save(str(out / "waregone.png"))
    if not big.save(str(out / "waregone.ico"), "ICO"):
        print("note: this Qt cannot write .ico files; the Windows build uses the PNG", file=sys.stderr)
    (out / "waregone.svg").write_text(SVG, encoding="utf-8")
    print(f"icons written to {out}")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "packaging/build-icons"))
