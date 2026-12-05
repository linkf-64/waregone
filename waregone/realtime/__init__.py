"""Real-time protection: folder monitor, mass-encryption detector, canary files.

Public API (see docs/INTERFACES.md)::

    from waregone.realtime import Monitor, Event

The optional dependencies ``watchdog`` and ``psutil`` are imported lazily, so this
package always imports. ``Monitor.start()`` raises ``ImportError`` if watchdog is
missing. Process attribution and response need psutil and degrade without it.
"""
from __future__ import annotations

from .events import Event, waregone_home
from .monitor import Monitor

__all__ = ["Monitor", "Event", "waregone_home"]
