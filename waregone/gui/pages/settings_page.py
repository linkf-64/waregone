"""Settings page and About page."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
                               QPlainTextEdit, QPushButton, QSpinBox, QTextBrowser, QVBoxLayout)

from waregone import __version__

from .. import backend, dialogs
from ..settings import Settings
from ..widgets import Page, heading, muted
from ..workers import Worker, start_worker
from .dashboard import last_update, update_label, update_time

THEMES = ["system", "light", "dark"]

LIMITS = """
<h3>Honest limits</h3>
<ul>
<li>Waregone is a prototype. It is not a replacement for a maintained antivirus product.</li>
<li>Detection is static. Waregone never runs the files it checks.
It can miss new, packed or targeted malware, and it can flag harmless files.</li>
<li>Real-time protection reacts after a file changes. It cannot stop all damage.</li>
<li>Strong ransomware (AES, RSA, ChaCha) cannot be decrypted without the attacker's key.
Waregone can help only with snapshots, backups, weak schemes and released keys.</li>
<li>Keep offline backups. Do not pay a ransom.</li>
</ul>
"""


class SettingsPage(Page):
    """Edit application settings."""

    signatures_changed = Signal()

    theme_changed = Signal(str)
    vault_changed = Signal()

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self._worker: Worker | None = None
        lay = QVBoxLayout(self)
        lay.addWidget(heading("Settings"))
        form = QFormLayout()
        row = QHBoxLayout()
        self.vault = QLineEdit()
        self.vault_btn = QPushButton("Browse...")
        row.addWidget(self.vault, 1)
        row.addWidget(self.vault_btn)
        form.addRow("Vault folder", row)
        self.threshold = QSpinBox()
        self.threshold.setRange(1, 200)
        form.addRow("Scan threshold", self.threshold)
        self.engine = QComboBox()
        self.engine.addItem("Automatic (Rust scanner when available)", "auto")
        self.engine.addItem("Python only", "python")
        form.addRow("Scan engine", self.engine)
        self.jobs = QSpinBox()
        self.jobs.setRange(0, 64)
        self.jobs.setSpecialValueText("Automatic")
        self.jobs.setToolTip("Use one worker to reduce memory use on large scans.")
        self.engine.currentIndexChanged.connect(lambda: self.jobs.setEnabled(self.engine.currentData() == "auto"))
        form.addRow("Rust scan workers", self.jobs)
        krow = QHBoxLayout()
        self.vt_key = QLineEdit()
        self.vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.vt_key.setPlaceholderText("Optional")
        self.show_key = QCheckBox("Show")
        krow.addWidget(self.vt_key, 1)
        krow.addWidget(self.show_key)
        form.addRow("VirusTotal API key", krow)
        self.theme = QComboBox()
        self.theme.addItems(THEMES)
        form.addRow("Theme", self.theme)
        lay.addLayout(form)
        lay.addWidget(muted("The API key is stored in plain text in gui.json in your Waregone "
                            "folder (file mode 600 on Linux). This version does not send it anywhere."))
        self.save_btn = QPushButton("Save settings")
        lay.addWidget(self.save_btn)

        self.update_btn = QPushButton("Update signatures")
        self.update_log = QPlainTextEdit()
        self.update_log.setReadOnly(True)
        self.update_log.setMaximumHeight(140)
        self.details_btn = QPushButton("Last update details")
        update_row = QHBoxLayout()
        update_row.addWidget(self.update_btn)
        update_row.addWidget(self.details_btn)
        lay.addLayout(update_row)
        lay.addWidget(self.update_log)
        lay.addStretch(1)

        self.vault_btn.clicked.connect(self._browse_vault)
        self.show_key.toggled.connect(lambda on: self.vt_key.setEchoMode(
            QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password))
        self.save_btn.clicked.connect(self.save)
        self.update_btn.clicked.connect(self.update_signatures)
        self.details_btn.clicked.connect(self.show_update_details)
        self.theme.currentTextChanged.connect(self.theme_changed.emit)
        self.refresh()

    def refresh(self) -> None:
        """Load values from the settings store."""
        s = self.settings
        self.vault.setText(str(s.get("vault") or ""))
        self.vault.setPlaceholderText(str(s.vault))
        self.threshold.setValue(int(s.get("threshold")))
        i = self.engine.findData(str(s.get("scan_engine")))
        self.engine.setCurrentIndex(max(i, 0))
        self.jobs.setValue(s.rust_jobs)
        self.vt_key.setText(str(s.get("vt_api_key") or ""))
        self.theme.blockSignals(True)
        self.theme.setCurrentText(str(s.get("theme")))
        self.theme.blockSignals(False)
        ok = backend.update_signatures() is not None
        self.update_btn.setEnabled(ok and self._worker is None)
        self.details_btn.setEnabled(ok and self._worker is None)
        self.update_btn.setToolTip("" if ok else "Not available in this build (waregone.detect.updates).")

    def _browse_vault(self) -> None:
        d = dialogs.choose_dir(self, "Vault folder", str(self.settings.vault))
        if d:
            self.vault.setText(d)

    def save(self) -> None:
        """Save all fields."""
        old_vault = str(self.settings.get("vault") or "")
        self.settings.set("vault", self.vault.text().strip())
        self.settings.set("threshold", self.threshold.value())
        self.settings.set("scan_engine", self.engine.currentData())
        self.settings.set("rust_jobs", self.jobs.value())
        self.settings.set("vt_api_key", self.vt_key.text().strip())
        self.settings.set("theme", self.theme.currentText())
        if old_vault != self.vault.text().strip():
            self.vault_changed.emit()

    def show_update_details(self) -> None:
        """Show the saved result without starting a download."""
        status = last_update()
        if not status:
            self.update_log.setPlainText("No update record available.")
            return
        lines = [update_label(status),
                 f"Last attempt: {update_time(status.get('attempt'))}",
                 f"Last success: {update_time(status.get('success'))}"]
        lines.extend(f"Error: {error}" for error in status["errors"])
        self.update_log.setPlainText("\n".join(lines))

    def update_signatures(self) -> bool:
        """Run the signature update in a worker. Returns False if it did not start."""
        fn = backend.update_signatures()
        if fn is None or self._worker is not None:
            return False
        self.update_btn.setEnabled(False)
        self.details_btn.setEnabled(False)
        self.update_log.clear()

        def task(ctx):
            return fn(progress=lambda m: ctx.item(str(m)))

        def done(res):
            res = res or {}
            label = update_label(res)
            self.update_log.appendPlainText(
                f"{label}. Installed rules: {res.get('rules', 0)}, hashes: {res.get('hashes', 0)}.")
            for e in res.get("errors", []):
                self.update_log.appendPlainText(f"Error: {e}")

        self._worker = start_worker(task, on_item=self.update_log.appendPlainText, on_done=done,
                                    on_error=lambda m: self.update_log.appendPlainText(f"FAILED: {m}"),
                                    on_finished=self._idle)
        return True

    def _idle(self) -> None:
        self._worker = None
        self.update_btn.setEnabled(backend.update_signatures() is not None)
        self.details_btn.setEnabled(self.update_btn.isEnabled())
        self.signatures_changed.emit()

    def shutdown(self) -> None:
        """Cancel a running update."""
        if self._worker:
            self._worker.cancel()


class AboutPage(Page):
    """Version and honest limits."""

    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.addWidget(heading("About Waregone"))
        self.version_label = QLabel(f"Version {__version__}")
        lay.addWidget(self.version_label)
        lay.addWidget(muted("A defensive malware-detection and ransomware-recovery toolkit."))
        view = QTextBrowser()
        view.setOpenExternalLinks(True)
        view.setHtml(LIMITS)
        self.limits = view
        lay.addWidget(view, 1)
