"""Kernel event sensor: live process, module and driver events from the kernel.

* Linux:   eBPF (waregone/sensor/linux_ebpf.py), via bpftrace or bcc. Needs root.
* Windows: ETW, Event Tracing for Windows (waregone/sensor/windows_etw.py), from user mode.
           Needs Administrator. Optional Sysmon event log source.

    from waregone.sensor import open_sensor
    s = open_sensor()                  # SensorUnavailable if no backend works here
    s.start(lambda ev: print(ev.kind, ev.name, ev.detail))
    ...
    s.stop()

Every backend sends raw events (process_start, module_load ...). `analysis.Analyzer`
adds findings (suspicious_exec, hidden_process, hidden_module ...) on top of them. Use
`open_sensor(analyze=True)` (the default) to get both.
"""
from __future__ import annotations

import sys
from collections.abc import Callable

from .events import KINDS, SensorEvent, SensorUnavailable
from .base import KernelSensor

__all__ = ["open_sensor", "available_backends", "KernelSensor", "SensorEvent", "SensorUnavailable", "KINDS"]


def _backend_classes(platform: str) -> list[tuple[str, Callable[[], type]]]:
    """(name, loader) per backend, in order of preference for this platform."""
    if platform == "win32":
        def etw():
            from .windows_etw import EtwSensor
            return EtwSensor

        def sysmon():
            from .windows_etw import SysmonSensor
            return SysmonSensor
        return [("etw", etw), ("sysmon", sysmon)]
    if platform.startswith("linux"):
        def bpftrace():
            from .linux_ebpf import BpftraceSensor
            return BpftraceSensor

        def bcc():
            from .linux_ebpf import BccSensor
            return BccSensor
        return [("bpftrace", bpftrace), ("bcc", bcc)]
    return []


def available_backends(platform: str | None = None) -> list[tuple[str, bool, str]]:
    """[(backend name, usable, reason)] for this computer."""
    out = []
    for name, load in _backend_classes(platform or sys.platform):
        try:
            cls = load()
            ok, why = cls.available()
        except ImportError as e:
            ok, why = False, f"not built: {e}"
        except Exception as e:  # pragma: no cover - defensive
            ok, why = False, str(e)
        out.append((name, ok, why))
    return out


def open_sensor(backend: str = "auto", analyze: bool = True, **options) -> KernelSensor:
    """Return a started-ready sensor. `backend` = "auto" or a name from available_backends().

    With analyze=True, the sensor is wrapped so that findings from `analysis.Analyzer`
    are sent to the same callback as the raw events.
    """
    reasons = []
    for name, load in _backend_classes(sys.platform):
        if backend not in ("auto", name):
            continue
        try:
            cls = load()
        except ImportError as e:
            reasons.append(f"{name}: not built ({e})")
            continue
        ok, why = cls.available()
        if not ok:
            reasons.append(f"{name}: {why}")
            continue
        sensor = cls(**options)
        if analyze:
            from .analysis import AnalyzingSensor
            sensor = AnalyzingSensor(sensor)
        return sensor
    raise SensorUnavailable("; ".join(reasons) or f"no kernel sensor backend for {sys.platform}")
