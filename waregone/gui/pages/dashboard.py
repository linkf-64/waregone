"""Dashboard page: status cards and the main scan buttons."""
from __future__ import annotations

import tempfile
import time
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from .history import ScanHistory
from .. import dialogs
from ..settings import Settings
from ..widgets import Page, card, heading, muted


def quick_scan_targets() -> list[Path]:
    """Existing folders for the quick scan: Downloads, Desktop, Documents, temp."""
    home = Path.home()
    cands = [home / "Downloads", home / "Desktop", home / "Documents", Path(tempfile.gettempdir())]
    out: list[Path] = []
    for c in cands:
        if c.is_dir() and c not in out:
            out.append(c)
    return out


@lru_cache(maxsize=1)
def _hash_count(files: tuple[tuple[Path, int, int], ...]) -> int:
    """Count distinct hashes only when a source file changes."""
    from waregone.scanner import _read_hashes

    hashes: dict[str, str] = {}
    for path, _, _ in files:
        _read_hashes(path, hashes)
    return len(hashes)


def update_time(timestamp: float | None) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(timestamp)) if timestamp else "unknown"
    except (TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def last_update() -> dict:
    """Load a saved update even after a restart, if this build has the updater."""
    try:
        from waregone.detect.updates import update_status, user_signature_dir
    except ImportError:
        return {}
    return update_status(user_signature_dir())


def update_label(status: dict) -> str:
    outcome = status.get("outcome")
    if outcome == "partial":
        return "Partial update"
    if outcome == "failed":
        return "Update failed"
    return "Update with errors" if status.get("errors") else "Update complete"


def signature_info() -> tuple[str, str]:
    """Count installed signatures and distinguish the latest attempt from success."""
    from waregone import scanner

    user = scanner.user_signature_dir()
    files = []
    for path in (scanner.DEFAULT_HASHES, user / "hashes.txt"):
        try:
            stat = path.stat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            return "Unavailable", str(exc)
        files.append((path, stat.st_mtime_ns, stat.st_size))
    rules = sum(1 for folder in (scanner.DEFAULT_RULES, user / "rules")
                for path in folder.glob("*.yar") if path.is_file())
    status = last_update()
    good = status.get("success")
    detail = [f"YARA {'on' if scanner.yara else 'off'}. Last success: {update_time(good)}."]
    if isinstance(good, (float, int)) and time.time() - good > 7 * 86400:
        detail.append("Update overdue (over 7 days).")
    if status.get("errors"):
        errors = status["errors"]
        label = update_label(status)
        detail.append(f"{label}: {update_time(status.get('attempt'))}. "
                      f"{len(errors)} error(s): {str(errors[0])[:150]}")
    return f"{_hash_count(tuple(files))} hashes, {rules} rule files", " ".join(detail)


class DashboardPage(Page):
    """Shows protection state and starts scans."""

    scan_requested = Signal(list)  # list[Path]

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Dashboard"))
        grid = QGridLayout()
        self.c_prot, self.v_prot, self.d_prot = card("Real-time protection")
        self.c_scan, self.v_scan, self.d_scan = card("Last scan")
        badge = QHBoxLayout()
        self.scan_icon = QLabel()
        self.scan_icon.setFixedSize(30, 30)
        self.scan_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.scan_verdict = QLabel()
        badge.addWidget(self.scan_icon)
        badge.addWidget(self.scan_verdict, 1)
        self.c_scan.layout().insertLayout(1, badge)
        self.c_quar, self.v_quar, self.d_quar = card("Quarantine")
        self.c_sig, self.v_sig, self.d_sig = card("Signatures")
        self.c_agent, self.v_agent, self.d_agent = card("Background agent")
        grid.addWidget(self.c_prot, 0, 0)
        grid.addWidget(self.c_scan, 0, 1)
        grid.addWidget(self.c_quar, 1, 0)
        grid.addWidget(self.c_sig, 1, 1)
        grid.addWidget(self.c_agent, 2, 0)
        lay.addLayout(grid)
        row = QHBoxLayout()
        self.quick_btn = QPushButton("Quick scan")
        self.quick_btn.setObjectName("big")
        self.folder_btn = QPushButton("Scan a folder")
        self.folder_btn.setObjectName("big")
        row.addWidget(self.quick_btn)
        row.addWidget(self.folder_btn)
        self.history_btn = QPushButton("Scan history")
        self.history_btn.clicked.connect(self.open_history)
        row.addWidget(self.history_btn)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addWidget(muted("Quick scan checks Downloads, Desktop, Documents and the temp folder."))
        lay.addStretch(1)
        self.quick_btn.clicked.connect(self.quick_scan)
        self.folder_btn.clicked.connect(self.scan_folder)

    def open_history(self) -> None:
        history = ScanHistory(self.settings, self)
        history.exec()
        history.deleteLater()
        self.refresh_scan()

    def quick_scan(self) -> None:
        """Request a scan of the standard user folders."""
        targets = quick_scan_targets()
        if not targets:
            dialogs.info(self, "Quick scan", "No standard folders were found.")
            return
        self.scan_requested.emit(targets)

    def scan_folder(self) -> None:
        """Ask for a folder and request a scan of it."""
        d = dialogs.choose_dir(self, "Choose a folder to scan", str(Path.home()))
        if d:
            self.scan_requested.emit([Path(d)])

    def set_scanning(self, busy: bool) -> None:
        """Disable the scan buttons while a scan runs."""
        self.quick_btn.setEnabled(not busy)
        self.folder_btn.setEnabled(not busy)
        self.history_btn.setEnabled(not busy)

    def refresh(self, protection: str = "Off", protection_detail: str = "",  # type: ignore[override]
                agent: tuple[str, str] = ("Not running", "")) -> None:
        """Reload all cards."""
        self.v_prot.setText(protection)
        self.d_prot.setText(protection_detail)
        self.v_agent.setText(agent[0])
        self.d_agent.setText(agent[1])
        self.refresh_scan()
        try:
            from waregone.quarantine import Quarantine

            n = sum(1 for _ in Quarantine(self.settings.vault).list())
            self.v_quar.setText(f"{n} item(s)")
            self.d_quar.setText(str(self.settings.vault))
        except OSError as exc:
            self.v_quar.setText("Unavailable")
            self.d_quar.setText(str(exc))
        summary, detail = signature_info()
        self.v_sig.setText(summary)
        self.d_sig.setText(detail)

    def refresh_scan(self) -> None:
        last = self.settings.get("last_scan")
        scan = last or {}
        if scan.get("malicious"):
            symbol, color, label = "⚠︎", "#b91c1c", "Malware detected"
        elif scan.get("suspicious"):
            symbol, color, label = "−", "#facc15", "Potential threat"
        elif scan.get("threats"):
            symbol, color, label = "−", "#facc15", "Threat found. Severity unavailable."
        elif (scan.get("complete", True) and scan.get("scanned", 0) > 0
              and scan.get("result") == "No threats found"
              and not any(scan.get(key) for key in ("errors", "partial", "rule_errors"))):
            symbol, color, label = "✓", "#15803d", "No malware detected"
        else:
            symbol, color, label = "?", "#475569", "No conclusive scan result"
        ink = "#302300" if color == "#facc15" else "white"
        self.scan_icon.setText(symbol)
        self.scan_icon.setStyleSheet(
            f"background-color: {color}; color: {ink}; border-radius: 15px;"
            "font-size: 18px; font-weight: bold;"
        )
        self.scan_verdict.setText(label)
        if last:
            incomplete = not last.get("complete", True) or last.get("errors") or last.get("partial")
            result = last.get("result", "-")
            if incomplete and result != "Cancelled":
                result = "Scan incomplete"
            self.v_scan.setText(result)
            self.d_scan.setText(f"{last.get('time', '')} - {last.get('scanned', 0)} files")
            if incomplete:
                self.d_scan.setText(self.d_scan.text() +
                                    f" · {last.get('threats', 0)} threats · {last.get('errors', 0)} errors"
                                    f" · {last.get('partial', 0)} partial · {last.get('rule_errors', 0)} rule errors")
        else:
            self.v_scan.setText("Never")
            self.d_scan.setText("Run a quick scan to check this computer.")
