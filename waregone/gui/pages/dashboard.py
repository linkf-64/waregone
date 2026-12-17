"""Scan controls and current protection status."""
from __future__ import annotations

import tempfile
import time
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QPushButton, QVBoxLayout

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, muted, status_group


def quick_scan_targets() -> list[Path]:
    """Existing folders for the quick scan: Downloads, Desktop, Documents, temp."""
    home = Path.home()
    cands = [home / "Downloads", home / "Desktop", home / "Documents", Path(tempfile.gettempdir())]
    out: list[Path] = []
    for c in cands:
        if c.is_dir() and c not in out:
            out.append(c)
    return out


def signature_info() -> tuple[str, str]:
    """Return (summary, detail) about the signature files in use."""
    from waregone import scanner

    hashes = getattr(scanner, "DEFAULT_HASHES", None)
    rules = getattr(scanner, "DEFAULT_RULES", None)
    n_hash = n_rules = 0
    updated = "unknown"
    try:
        if hashes and Path(hashes).exists():
            n_hash = sum(1 for ln in Path(hashes).read_text(errors="replace").splitlines()
                         if ln.strip() and not ln.startswith("#"))
            updated = time.strftime("%Y-%m-%d %H:%M", time.localtime(Path(hashes).stat().st_mtime))
        if rules and Path(rules).is_dir():
            n_rules = len(list(Path(rules).glob("*.yar")))
    except OSError:
        pass
    engine = "YARA on" if getattr(scanner, "yara", None) else "YARA off"
    return f"{n_hash} hashes, {n_rules} rule files", f"{engine}. Hash file updated: {updated}"


class DashboardPage(Page):
    """Shows protection state and starts scans."""

    scan_requested = Signal(list)  # list[Path]

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self.setObjectName("dashboard")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 20, 24, 20)
        lay.setSpacing(16)
        lay.addWidget(heading("Dashboard"))
        row = QHBoxLayout()
        self.quick_btn = QPushButton("Quick scan")
        self.quick_btn.setObjectName("primaryScan")
        self.folder_btn = QPushButton("Scan a folder...")
        self.folder_btn.setObjectName("folderScan")
        row.addWidget(self.quick_btn)
        row.addWidget(self.folder_btn)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addWidget(muted("Quick scan checks Downloads, Desktop, Documents and the temp folder."))

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(16)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.c_prot, self.v_prot, self.d_prot = status_group("Real-time protection")
        self.c_scan, self.v_scan, self.d_scan = status_group("Last scan")
        self.c_quar, self.v_quar, self.d_quar = status_group("Quarantine")
        self.c_sig, self.v_sig, self.d_sig = status_group("Signatures")
        self.c_agent, self.v_agent, self.d_agent = status_group("Background agent")
        grid.addWidget(self.c_prot, 0, 0)
        grid.addWidget(self.c_agent, 0, 1)
        grid.addWidget(self.c_scan, 1, 0)
        grid.addWidget(self.c_quar, 1, 1)
        grid.addWidget(self.c_sig, 2, 0, 1, 2)
        lay.addLayout(grid)
        lay.addStretch(1)
        self.quick_btn.clicked.connect(self.quick_scan)
        self.folder_btn.clicked.connect(self.scan_folder)

    def quick_scan(self) -> None:
        """Request a scan of the standard user folders."""
        targets = quick_scan_targets()
        if not targets:
            dialogs.info(self, "Quick scan", "Waregone could not find a folder for the quick scan.")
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

    def refresh(self, protection: str = "Off", protection_detail: str = "",  # type: ignore[override]
                agent: tuple[str, str] = ("Not running", "")) -> None:
        """Reload the dashboard status."""
        self.v_prot.setText(protection)
        self.d_prot.setText(protection_detail)
        self.v_agent.setText(agent[0])
        self.d_agent.setText(agent[1])
        last = self.settings.get("last_scan")
        if last:
            self.v_scan.setText(last.get("result", "-"))
            count = last.get("scanned", 0)
            unit = "file" if count == 1 else "files"
            self.d_scan.setText(f"{last.get('time', '')}, {count} {unit}")
        else:
            self.v_scan.setText("Never")
            self.d_scan.clear()
        try:
            from waregone.quarantine import Quarantine

            n = sum(1 for _ in Quarantine(self.settings.vault).list())
            self.v_quar.setText(f"{n} item" if n == 1 else f"{n} items")
            self.d_quar.setText(str(self.settings.vault))
        except OSError as exc:
            self.v_quar.setText("Unavailable")
            self.d_quar.setText(str(exc))
        summary, detail = signature_info()
        self.v_sig.setText(summary)
        self.d_sig.setText(detail)
