"""Base class for kernel sensor backends."""
from __future__ import annotations

import threading
from collections.abc import Callable

from .events import SensorEvent

OnEvent = Callable[[SensorEvent], None]


class KernelSensor:
    """A backend. Subclasses implement available(), _run() and _shutdown().

    start() runs _run(emit) in a daemon thread and returns at once. _run must return
    when stop() is called (check self._stop or end in _shutdown()). Callbacks run on
    the sensor thread: a GUI must move them to its own thread.
    """

    name = "base"
    #: The system whose events the backend reports ("linux" or "windows"). None: this host.
    platform: str | None = None

    def __init__(self, **options) -> None:
        self.options = options
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._on_event: OnEvent | None = None

    @classmethod
    def available(cls) -> tuple[bool, str]:
        """(usable, reason). Must be fast and must not need the sensor to start."""
        return False, "not implemented"

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, on_event: OnEvent) -> None:
        if self.running:
            return
        self._on_event = on_event
        self._stop.clear()
        self._thread = threading.Thread(target=self._guarded_run, name=f"waregone-sensor-{self.name}",
                                        daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        try:
            self._shutdown()
        finally:
            if self._thread is not None:
                self._thread.join(timeout)
            self._thread = None

    def emit(self, ev: SensorEvent) -> None:
        if not ev.source:
            ev.source = self.name
        cb = self._on_event
        if cb is not None:
            try:
                cb(ev)
            except Exception:   # a bad callback must not kill the sensor
                pass

    def _guarded_run(self) -> None:
        try:
            self._run(self.emit)
        except Exception as e:
            self.emit(SensorEvent("error", detail=f"{self.name} sensor stopped: {e}", severity="info"))

    # --- for subclasses ---
    def _run(self, emit: OnEvent) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def _shutdown(self) -> None:
        """Stop the event source (kill the bpftrace process, close the ETW session ...)."""
