"""Main window: side navigation, pages, tray icon."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Signal
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (QApplication, QHBoxLayout, QListWidget, QListWidgetItem, QMainWindow, QMenu,
                               QStackedWidget, QSystemTrayIcon, QWidget)

from . import dialogs
from .pages.agent import AgentPage
from .pages.dashboard import DashboardPage
from .pages.quarantine import QuarantinePage
from .pages.realtime import NOTIFY_KINDS, RealtimePage
from .pages.recovery import RecoveryPage
from .pages.scan import ScanPage
from .pages.settings_page import AboutPage, SettingsPage
from .pages.system import SystemPage
from .settings import Settings
from .theme import apply_theme, make_icon
from .workers import shutdown_workers

PAGE_NAMES = ["Dashboard", "Scan", "Quarantine", "Real-time protection", "Ransomware recovery",
              "System check", "Background agent", "Settings", "About"]


class MainWindow(QMainWindow):
    """The Waregone window."""

    closed_for_good = Signal()

    def __init__(self, settings: Settings | None = None) -> None:
        super().__init__()
        self.settings = settings or Settings()
        self.setWindowTitle("Waregone")
        self.setWindowIcon(make_icon())
        self.resize(1100, 720)
        self.last_notification: tuple[str, str] | None = None
        self._quitting = False

        self.dashboard = DashboardPage(self.settings)
        self.scan = ScanPage(self.settings)
        self.quarantine = QuarantinePage(self.settings)
        self.realtime = RealtimePage(self.settings)
        self.recovery = RecoveryPage(self.settings)
        self.system = SystemPage(self.settings)
        self.agent = AgentPage(self.settings)
        self.settings_page = SettingsPage(self.settings)
        self.about = AboutPage()
        self.pages: list[Any] = [self.dashboard, self.scan, self.quarantine, self.realtime,
                                 self.recovery, self.system, self.agent, self.settings_page, self.about]

        central = QWidget()
        row = QHBoxLayout(central)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(210)
        for name in PAGE_NAMES:
            item = QListWidgetItem(name)
            item.setSizeHint(QSize(0, 44))
            self.nav.addItem(item)
        self.stack = QStackedWidget()
        for p in self.pages:
            self.stack.addWidget(p)
        row.addWidget(self.nav)
        row.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.nav.currentRowChanged.connect(self.show_page)

        self.dashboard.scan_requested.connect(self.start_scan)
        self.scan.scan_state_changed.connect(self.dashboard.set_scanning)
        self.scan.scan_finished.connect(lambda _s: self.refresh_dashboard())
        self.scan.vault_changed.connect(self.refresh_dashboard)
        self.quarantine.changed.connect(self.refresh_dashboard)
        self.settings_page.vault_changed.connect(self.refresh_dashboard)
        self.settings_page.signatures_changed.connect(self.refresh_dashboard)
        self.settings_page.theme_changed.connect(self._theme_changed)
        self.realtime.state_changed.connect(self._protection_changed)
        if self.realtime.available:
            self.realtime.event_received.connect(self._notify)
        self.agent.alert_received.connect(self._notify)
        self.agent.status_changed.connect(lambda _s: self.refresh_dashboard())

        self.tray: QSystemTrayIcon | None = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self._init_tray()
        self.nav.setCurrentRow(0)
        self.refresh_dashboard()

    # ----- navigation -----
    def show_page(self, index: int) -> None:
        """Show page ``index`` and refresh it."""
        self.stack.setCurrentIndex(index)
        if self.nav.currentRow() != index:
            self.nav.setCurrentRow(index)
        page = self.pages[index]
        if page is self.dashboard:
            self.refresh_dashboard()
        else:
            page.refresh()

    def refresh_dashboard(self) -> None:
        """Reload the dashboard with the current protection state."""
        if not self.realtime.available:
            state, detail = "Not available", "Real-time module is missing in this build."
        elif self.realtime.running:
            state, detail = "On", "Watching your folders."
        else:
            state, detail = "Off", "Open Real-time protection to start it."
        st = self.agent.status
        if st is not None:
            agent = ("Running", f"{len(st.get('paths', []))} folder(s), {st.get('alerts_total', 0)} alert(s)")
            if not self.realtime.running:
                state, detail = "On (agent)", "The background agent guards your folders."
        else:
            agent = ("Not running", "Open Background agent to start it.")
        self.dashboard.refresh(state, detail, agent)

    def start_scan(self, paths: list[Path]) -> None:
        """Switch to the scan page and start scanning ``paths``."""
        self.show_page(1)
        self.scan.start_scan(paths)

    def _theme_changed(self, name: str) -> None:
        app = QApplication.instance()
        if app is not None:
            apply_theme(app, name)  # type: ignore[arg-type]
        self.settings.set("theme", name)

    # ----- tray -----
    def _init_tray(self) -> None:
        self.tray = QSystemTrayIcon(make_icon(), self)
        menu = QMenu()
        act_open = QAction("Open Waregone", menu)
        act_open.triggered.connect(self.restore_from_tray)
        act_quit = QAction("Quit", menu)
        act_quit.triggered.connect(self.quit_app)
        menu.addAction(act_open)
        menu.addAction(act_quit)
        self._tray_menu = menu
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self.restore_from_tray()
                                    if reason == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.setToolTip("Waregone")
        self.tray.show()

    def restore_from_tray(self) -> None:
        """Bring the window back from the tray."""
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _protection_changed(self, running: bool) -> None:
        self.refresh_dashboard()
        if self.tray:
            self.tray.setToolTip("Waregone - protection on" if running else "Waregone")

    def _notify(self, ev: Any) -> None:
        """Show a tray notification for serious events."""
        kind = getattr(ev, "kind", "")
        if kind not in NOTIFY_KINDS:
            return
        title = {"malware": "Malware detected", "mass_encryption": "Possible ransomware activity",
                 "canary_touched": "Canary file touched"}[kind]
        text = f"{getattr(ev, 'path', '')}\n{getattr(ev, 'detail', '')}".strip()
        self.last_notification = (title, text)
        if self.tray:
            self.tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Warning, 8000)

    # ----- closing -----
    def quit_app(self) -> None:
        """Stop everything and close for good."""
        self._quitting = True
        self.close()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt API
        """Hide to tray while protection runs; otherwise shut down."""
        if (not self._quitting and self.tray is not None and self.realtime.running
                and self.realtime.minimize_to_tray()):
            event.ignore()
            self.hide()
            self._notify_hidden()
            return
        if self.scan.busy or self.realtime.busy:
            pass  # workers are cancelled below
        for p in self.pages:
            p.shutdown()
        shutdown_workers()
        if self.tray:
            self.tray.hide()
        event.accept()
        self.closed_for_good.emit()

    def _notify_hidden(self) -> None:
        if self.tray:
            self.tray.showMessage("Waregone", "Protection keeps running in the tray.",
                                  QSystemTrayIcon.MessageIcon.Information, 4000)
