"""Theme, colours and generated icons (no image files needed)."""
from __future__ import annotations

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QBrush, QColor, QIcon, QPainter, QPalette, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import QApplication

ACCENT = "#1f8a8a"
VERDICT_COLORS = {
    "malicious": QColor(220, 53, 69),
    "suspicious": QColor(240, 173, 30),
    "clean": QColor(40, 167, 69),
    "error": QColor(130, 130, 130),
}

STYLESHEET = f"""
QListWidget#nav {{ background: #14202e; color: #cfd8e3; border: 0; outline: 0; padding-top: 8px; font-size: 11pt; }}
QListWidget#nav::item {{ padding: 11px 20px; }}
QListWidget#nav::item:hover {{ background: #1c2d40; }}
QListWidget#nav::item:selected {{ background: {ACCENT}; color: white; }}
QLabel#h1 {{ font-size: 20pt; font-weight: 600; }}
QLabel#muted {{ color: palette(mid); }}
QWidget#dashboard QLabel#muted {{ color: palette(text); }}
QLabel#statusValue {{ font-size: 14pt; font-weight: 600; }}
QPushButton#primaryScan, QPushButton#folderScan {{
    padding: 9px 18px; border-radius: 4px; border: 1px solid palette(mid);
}}
QPushButton#primaryScan {{ background: #156969; color: white; }}
QPushButton#primaryScan:hover {{ background: #105454; }}
QPushButton#folderScan:hover {{ background: palette(midlight); }}
QPushButton#primaryScan:focus, QPushButton#folderScan:focus {{ border-color: palette(highlight); }}
QPushButton#primaryScan:disabled {{ background: palette(button); color: palette(button-text); }}
QLabel#warn {{ color: #b35c00; font-weight: 600; }}
"""


def make_icon(color: str = ACCENT, size: int = 64) -> QIcon:
    """Draw a simple shield icon."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = size / 64.0
    pts = [(32, 4), (56, 13), (54, 38), (32, 60), (10, 38), (8, 13)]
    poly = QPolygonF([QPointF(x * s, y * s) for x, y in pts])
    p.setBrush(QBrush(QColor(color)))
    p.setPen(QPen(QColor("white"), 2 * s))
    p.drawPolygon(poly)
    p.setPen(QPen(QColor("white"), 5 * s, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawLine(QPointF(21 * s, 32 * s), QPointF(29 * s, 40 * s))
    p.drawLine(QPointF(29 * s, 40 * s), QPointF(44 * s, 22 * s))
    p.end()
    return QIcon(pm)


def apply_theme(app: QApplication, name: str) -> None:
    """Apply ``light``, ``dark`` or ``system`` to the application."""
    if not hasattr(app, "_wg_system"):
        app._wg_system = (app.style().objectName(), QPalette(app.palette()))  # type: ignore[attr-defined]
    sys_style, sys_palette = app._wg_system  # type: ignore[attr-defined]
    if name == "system":
        app.setStyle(sys_style)
        app.setPalette(sys_palette)
    else:
        app.setStyle("Fusion")
        app.setPalette(_dark_palette() if name == "dark" else _light_palette())
    app.setStyleSheet(STYLESHEET)


def _light_palette() -> QPalette:
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(244, 246, 248))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(30, 36, 44))
    pal.setColor(QPalette.ColorRole.Base, QColor(255, 255, 255))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(240, 243, 246))
    pal.setColor(QPalette.ColorRole.Text, QColor(30, 36, 44))
    pal.setColor(QPalette.ColorRole.Button, QColor(232, 236, 240))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(30, 36, 44))
    pal.setColor(QPalette.ColorRole.Mid, QColor(170, 176, 184))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(ACCENT))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("white"))
    return pal


def _dark_palette() -> QPalette:
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(30, 34, 40))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(225, 230, 236))
    pal.setColor(QPalette.ColorRole.Base, QColor(22, 25, 30))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(36, 40, 47))
    pal.setColor(QPalette.ColorRole.Text, QColor(225, 230, 236))
    pal.setColor(QPalette.ColorRole.Button, QColor(46, 52, 60))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(225, 230, 236))
    pal.setColor(QPalette.ColorRole.Mid, QColor(95, 103, 114))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(ACCENT))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("white"))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(140, 148, 158))
    return pal
