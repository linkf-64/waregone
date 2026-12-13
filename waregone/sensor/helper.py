"""Run the kernel sensor in a separate root process and read its events.

The desktop app uses this on Linux when it does not run as root: it starts
`pkexec waregone sensor --json --stop-on-stdin-close` and turns each JSON line back
into a SensorEvent. To stop, it closes the pipe to the helper (a normal user cannot
send a signal to a root process).
"""
from __future__ import annotations

import json
import subprocess

from .base import KernelSensor, OnEvent
from .events import SensorEvent

# pkexec exit codes: 126 = the user cancelled or authorization failed, 127 = not authorized.
PKEXEC_DENIED = {126: "the password dialog was cancelled", 127: "authorization failed"}


class HelperSensor(KernelSensor):
    """Sensor that runs `cmd` (default: the elevated `waregone sensor` command)."""

    name = "helper"
    platform = "linux"

    def __init__(self, cmd: list[str] | None = None, **options) -> None:
        super().__init__(**options)
        if cmd is None:
            from ..elevate import elevated_command
            cmd = elevated_command(["sensor", "--json", "--stop-on-stdin-close"])
        self.cmd = cmd
        self.proc: subprocess.Popen | None = None

    @classmethod
    def available(cls) -> tuple[bool, str]:
        from ..elevate import helper_available
        return helper_available()

    def _run(self, emit: OnEvent) -> None:
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, bufsize=1)
        assert self.proc.stdout is not None
        got = 0
        for line in self.proc.stdout:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            known = set(SensorEvent.__dataclass_fields__)
            ev = SensorEvent(**{k: v for k, v in d.items() if k in known})
            got += 1
            emit(ev)
        rc = self.proc.wait()
        if self._stop.is_set():
            return
        err = (self.proc.stderr.read() if self.proc.stderr else "").strip()
        why = PKEXEC_DENIED.get(rc) or (err.splitlines()[-1] if err else "")
        if rc not in (0, 1) or not got:
            emit(SensorEvent("error", severity="info",
                             detail=f"The administrator sensor stopped (exit code {rc})"
                                    + (f": {why}" if why else ".")))

    def _shutdown(self) -> None:
        p = self.proc
        if p is None or p.poll() is not None:
            return
        try:
            if p.stdin:
                p.stdin.close()          # the helper stops when its input closes
            p.wait(8)
        except (OSError, subprocess.TimeoutExpired):
            try:
                p.terminate()            # works only when the helper does not run as root
            except OSError:
                pass
