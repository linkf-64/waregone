"""System check page: rootkits (kernel integrity), masquerading processes, anti-monitoring malware."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QCheckBox, QDoubleSpinBox, QHBoxLayout, QLabel, QPushButton,
                               QTableWidgetItem, QVBoxLayout)

from .. import dialogs
from ..settings import Settings
from ..widgets import Page, heading, make_table, muted, verdict_item
from ..workers import TaskContext, start_worker

COLS = ["Severity", "Category", "Finding", "PID", "Path", "Detail"]
CATEGORY_NAMES = {"kernel": "Kernel / rootkit", "masquerade": "Poses as another app",
                  "anti_monitor": "Hides from Task Manager", "sensor": "Live kernel sensor"}


class SystemPage(Page):
    """Run the system checks in a worker and show the findings."""

    finished = Signal(object)
    sensor_event = Signal(object)        # carries a SensorEvent from the sensor thread to the Qt thread

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self.report: Any = None
        self._worker = None
        self._sensor: Any = None
        self.sensor_events: list[Any] = []
        lay = QVBoxLayout(self)
        lay.addWidget(heading("System check"))
        lay.addWidget(muted(
            "Finds rootkits that hide processes, kernel modules, drivers or ports; programs that "
            "pose as system files or popular apps; and malware that pauses while Task Manager or "
            "htop is open. Run as Administrator or root for complete results."))

        row = QHBoxLayout()
        self.cb_kernel = QCheckBox("Kernel integrity (rootkits)")
        self.cb_procs = QCheckBox("Programs that pose as other apps")
        self.cb_ports = QCheckBox("Hidden network ports (Linux)")
        self.cb_probe = QCheckBox("Decoy Task Manager test")
        for cb in (self.cb_kernel, self.cb_procs):
            cb.setChecked(True)
        self.cb_probe.setToolTip("Starts harmless processes named like Task Manager / htop and finds "
                                 "processes that hide while they run. Takes about 30 seconds.")
        for cb in (self.cb_kernel, self.cb_procs, self.cb_ports, self.cb_probe):
            row.addWidget(cb)
        row.addWidget(QLabel("Probe phase (s):"))
        self.probe_secs = QDoubleSpinBox()
        self.probe_secs.setRange(1.0, 60.0)
        self.probe_secs.setValue(5.0)
        row.addWidget(self.probe_secs)
        row.addStretch(1)
        lay.addLayout(row)

        btns = QHBoxLayout()
        self.run_btn = QPushButton("Run system check")
        self.run_btn.setObjectName("primary")
        self.run_btn.clicked.connect(self.run_check)
        self.copy_btn = QPushButton("Copy details")
        self.copy_btn.clicked.connect(self.copy_selected)
        self.export_btn = QPushButton("Export JSON...")
        self.export_btn.clicked.connect(self.export_json)
        for b in (self.run_btn, self.copy_btn, self.export_btn):
            btns.addWidget(b)
        btns.addStretch(1)
        lay.addLayout(btns)

        arow = QHBoxLayout()
        from waregone.elevate import helper_available, is_elevated
        self.elevated = is_elevated()
        self.cb_admin = QCheckBox("Use administrator rights")
        self.admin_btn = QPushButton("Restart as Administrator")
        self.admin_btn.clicked.connect(self.restart_as_admin)
        self.admin_btn.setVisible(sys.platform == "win32" and not self.elevated)
        if self.elevated:
            self.cb_admin.setChecked(True)
            self.cb_admin.setEnabled(False)
            self.cb_admin.setText("Running with administrator rights")
        elif sys.platform == "win32":
            self.cb_admin.setVisible(False)
        else:
            ok, why = helper_available()
            self.cb_admin.setEnabled(ok)
            self.cb_admin.setToolTip(f"Runs the checks and the sensor as root in a separate process "
                                     f"({why}). The window itself does not run as root.")
        self.cb_admin.toggled.connect(lambda _on: self._update_sensor_status())
        arow.addWidget(self.cb_admin)
        arow.addWidget(self.admin_btn)
        arow.addStretch(1)
        lay.addLayout(arow)

        srow = QHBoxLayout()
        self.sensor_btn = QPushButton("Start live kernel sensor")
        self.sensor_btn.setToolTip("eBPF on Linux (needs root and bpftrace), ETW on Windows (needs Administrator). "
                                   "Shows suspicious process starts, hidden processes and modules, and "
                                   "driver loads as they happen.")
        self.sensor_btn.clicked.connect(self.toggle_sensor)
        self.sensor_status = muted("")
        srow.addWidget(self.sensor_btn)
        srow.addWidget(self.sensor_status, 1)
        lay.addLayout(srow)
        self.sensor_event.connect(self._on_sensor_event)
        self._update_sensor_status()

        self.status = muted("Not run yet.")
        lay.addWidget(self.status)
        self.table = make_table(COLS, stretch_col=5, multi=False)
        lay.addWidget(self.table, 1)
        self.notes = muted("")
        lay.addWidget(self.notes)
        self._update_buttons()

    # ----- state -----
    @property
    def busy(self) -> bool:
        return self._worker is not None

    def _update_buttons(self) -> None:
        self.run_btn.setEnabled(not self.busy)
        has = self.table.rowCount() > 0
        self.copy_btn.setEnabled(has)
        self.export_btn.setEnabled(self.report is not None)

    # ----- run -----
    def run_check(self) -> bool:
        """Start the checks in a worker. Returns False if already running."""
        if self.busy:
            return False
        opts = dict(kernel=self.cb_kernel.isChecked(), processes=self.cb_procs.isChecked(),
                    ports=self.cb_ports.isChecked(), probe=self.cb_probe.isChecked(),
                    probe_seconds=float(self.probe_secs.value()))

        if self.use_helper:
            cmd = self.helper_system_command(opts)

            def task(ctx: TaskContext):
                ctx.progress(0, "waiting for the administrator password")
                return run_system_helper(cmd)
        else:
            def task(ctx: TaskContext):
                from waregone.system import run_checks
                return run_checks(progress=lambda m: ctx.progress(0, m), **opts)

        self.table.setRowCount(0)
        self.status.setText("Running...")
        self._worker = start_worker(task, on_progress=lambda _n, m: self.status.setText(f"Running: {m}"),
                                    on_done=self._on_done, on_error=self._on_error,
                                    on_finished=self._on_finished)
        self._update_buttons()
        return True

    @property
    def use_helper(self) -> bool:
        """True if the checks and the sensor run in a separate root process (Linux)."""
        return sys.platform != "win32" and not self.elevated and self.cb_admin.isChecked() \
            and self.cb_admin.isEnabled()

    @staticmethod
    def helper_system_command(opts: dict) -> list[str]:
        from waregone.elevate import elevated_command
        args = ["system", "--json", "--probe-seconds", str(opts["probe_seconds"])]
        args += [flag for flag, on in (("--no-kernel", not opts["kernel"]),
                                       ("--no-processes", not opts["processes"]),
                                       ("--ports", opts["ports"]), ("--probe", opts["probe"])) if on]
        return elevated_command(args)

    def restart_as_admin(self) -> None:
        from waregone.elevate import relaunch_as_admin_windows
        if relaunch_as_admin_windows():
            win = self.window()
            closer = getattr(win, "quit_app", None) or win.close
            closer()
        else:
            dialogs.error(self, "Administrator", "Windows did not start Waregone as Administrator.")

    def _on_done(self, rep: Any) -> None:
        self.report = rep
        self.table.setRowCount(0)
        for f in rep.findings:
            r = self.table.rowCount()
            self.table.insertRow(r)
            sev = verdict_item(f.severity)
            sev.setData(Qt.ItemDataRole.UserRole, f)
            self.table.setItem(r, 0, sev)
            self.table.setItem(r, 1, QTableWidgetItem(CATEGORY_NAMES.get(f.category, f.category)))
            self.table.setItem(r, 2, QTableWidgetItem(f.title))
            self.table.setItem(r, 3, QTableWidgetItem("" if f.pid is None else str(f.pid)))
            self.table.setItem(r, 4, QTableWidgetItem(f.path or ""))
            it = QTableWidgetItem(f.detail)
            it.setToolTip(f.detail)
            self.table.setItem(r, 5, it)
        n = len(rep.flagged)
        self.status.setText(f"{n} threat(s) found." if n else "No threats found by the system checks.")
        self.notes.setText("\n".join(f"Note: {x}" for x in rep.notes))
        self.finished.emit(rep)

    def _on_error(self, msg: str) -> None:
        self.status.setText("The system check failed.")
        dialogs.error(self, "System check", msg)

    def _on_finished(self) -> None:
        self._worker = None
        self._update_buttons()

    # ----- actions -----
    def copy_selected(self) -> None:
        rows = {i.row() for i in self.table.selectedItems()} or ({0} if self.table.rowCount() else set())
        if not rows:
            return
        item = self.table.item(min(rows), 0)
        obj = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if obj is not None:
            QGuiApplication.clipboard().setText(json.dumps(obj.to_dict(), indent=2))

    def export_json(self) -> None:
        if not self.report:
            return
        path = dialogs.save_file(self, "Export system check", str(Path.home() / "waregone-system.json"),
                                 "JSON (*.json)")
        if path:
            Path(path).write_text(json.dumps(self.report.to_dict(), indent=2))

    # ----- live kernel sensor -----
    @property
    def sensor_running(self) -> bool:
        return self._sensor is not None and self._sensor.running

    def _update_sensor_status(self) -> None:
        if self.sensor_running:
            self.sensor_btn.setText("Stop live kernel sensor")
            self.sensor_status.setText(f"Sensor running ({self._sensor.name}). "
                                       f"{len(self.sensor_events)} finding(s).")
            return
        self.sensor_btn.setText("Start live kernel sensor")
        try:
            from waregone.sensor import available_backends
            backs = available_backends()
        except Exception as e:   # pragma: no cover - defensive
            backs = [("sensor", False, str(e))]
        usable = [n for n, ok, _ in backs if ok]
        if self.use_helper:
            self.sensor_status.setText("Starts as root with pkexec (asks for your password).")
        elif usable:
            self.sensor_status.setText(f"Available: {', '.join(usable)}.")
        else:
            why = "; ".join(f"{n}: {r}" for n, _, r in backs) or "no backend for this system"
            hint = (" Select \"Use administrator rights\" to start it as root."
                    if self.cb_admin.isEnabled() and not self.elevated and sys.platform != "win32" else "")
            self.sensor_status.setText(f"Not available ({why}).{hint}")

    def toggle_sensor(self) -> bool:
        """Start or stop the sensor. Returns True if the sensor runs afterwards."""
        if self.sensor_running:
            self.stop_sensor()
            return False
        from waregone.sensor import SensorUnavailable, open_sensor
        try:
            if self.use_helper:
                from waregone.sensor.helper import HelperSensor
                self._sensor = HelperSensor()
            else:
                self._sensor = open_sensor()
        except SensorUnavailable as e:
            hint = ("\n\nSelect \"Use administrator rights\" and try again."
                    if self.cb_admin.isEnabled() and not self.cb_admin.isChecked() else "")
            dialogs.error(self, "Live kernel sensor", f"The kernel sensor cannot run here:\n{e}{hint}")
            self._update_sensor_status()
            return False
        self._sensor.start(self.sensor_event.emit)
        self._update_sensor_status()
        return True

    def stop_sensor(self) -> None:
        if self._sensor is not None:
            s, self._sensor = self._sensor, None
            s.stop()
        self._update_sensor_status()

    def _on_sensor_event(self, ev: Any) -> None:
        if ev.severity == "info" and ev.kind not in ("error",):
            return                      # raw events are too many for the table
        self.sensor_events.append(ev)
        r = 0
        self.table.insertRow(r)
        sev = verdict_item(ev.severity)
        sev.setData(Qt.ItemDataRole.UserRole, ev)
        self.table.setItem(r, 0, sev)
        self.table.setItem(r, 1, QTableWidgetItem(CATEGORY_NAMES["sensor"]))
        self.table.setItem(r, 2, QTableWidgetItem(f"{ev.kind}: {ev.name}".rstrip(": ")))
        self.table.setItem(r, 3, QTableWidgetItem("" if ev.pid is None else str(ev.pid)))
        self.table.setItem(r, 4, QTableWidgetItem(ev.path or ""))
        it = QTableWidgetItem(ev.detail)
        it.setToolTip(ev.detail)
        self.table.setItem(r, 5, it)
        self._update_sensor_status()
        self._update_buttons()

    def refresh(self) -> None:
        pass

    def shutdown(self) -> None:
        self.stop_sensor()
        if self._worker is not None:
            self._worker.wait(5000)


def run_system_helper(cmd: list[str], timeout: float = 900.0) -> Any:
    """Run `waregone system --json` as root and return a SystemReport."""
    from waregone.sensor.helper import PKEXEC_DENIED
    from waregone.system import SystemReport
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode in PKEXEC_DENIED:
        raise RuntimeError(f"No administrator rights: {PKEXEC_DENIED[r.returncode]}.")
    try:
        data = json.loads(r.stdout)
    except ValueError:
        err = r.stderr.strip() or f"exit code {r.returncode}"
        raise RuntimeError(f"The administrator check did not complete: {err}") from None
    return SystemReport.from_dict(data)
