"""Windows kernel-event sensor: ETW (Event Tracing for Windows) from user mode, no driver.

EtwSensor    real-time ETW session on Microsoft-Windows-Kernel-Process (process start/stop,
             image load; driver loads show up as image loads). Needs Administrator.
SysmonSensor reads the Sysmon event log channel (see windows_sysmon.py). Needs Sysmon.

Layers (all but EtwApi run and are tested on Linux):
* pure parsers  - translate() turns decoded event properties into SensorEvent
* fake-able API - EtwApi wraps the Win32 calls; tests inject a fake with the same methods
* EtwSensor     - lifecycle, stale session cleanup, safe callback, correlation

UNTESTED ON REAL WINDOWS. See docs/sensor-windows.md for the checklist.
"""
from __future__ import annotations

import ctypes
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

from . import windows_structs as W
from .base import KernelSensor, OnEvent
from .events import SensorEvent
from .windows_ntpath import DeviceMap

# --- provider constants ---
# Microsoft-Windows-Kernel-Process. GUID: verified from public documentation and tools.
KERNEL_PROCESS_GUID = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"
# Keywords WINEVENT_KEYWORD_PROCESS 0x10 and WINEVENT_KEYWORD_IMAGE 0x40: from memory of
# the provider manifest (wevtutil gp Microsoft-Windows-Kernel-Process /ge /gm). NOT verified.
KW_PROCESS = 0x10
KW_IMAGE = 0x40
# Event IDs 1 (ProcessStart), 2 (ProcessStop), 5 (ImageLoad): from memory. NOT verified.
EID_PROCESS_START, EID_PROCESS_STOP, EID_IMAGE_LOAD = 1, 2, 5
SESSION_NAME = "WaregoneKernelSensor"

# Fallback layouts when TDH cannot give the schema: [(name, tdh in_type)]. From memory, NOT verified.
KNOWN_LAYOUTS: dict[int, list[tuple[str, int]]] = {
    EID_PROCESS_START: [("ProcessID", W.IN_UINT32), ("CreateTime", W.IN_FILETIME),
                        ("ParentProcessID", W.IN_UINT32), ("SessionID", W.IN_UINT32),
                        ("Flags", W.IN_UINT32), ("ImageName", W.IN_UNICODESTRING)],
    EID_PROCESS_STOP: [("ProcessID", W.IN_UINT32), ("CreateTime", W.IN_FILETIME),
                       ("ExitTime", W.IN_FILETIME), ("ExitCode", W.IN_UINT32)],
    EID_IMAGE_LOAD: [("ImageBase", W.IN_POINTER), ("ImageSize", W.IN_POINTER), ("ProcessID", W.IN_UINT32),
                     ("ImageCheckSum", W.IN_UINT32), ("TimeDateStamp", W.IN_UINT32),
                     ("DefaultBase", W.IN_POINTER), ("ImageName", W.IN_UNICODESTRING)],
}

RISKY_FOLDERS = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\", "\\programdata\\",
                 "\\$recycle.bin\\", "\\desktop\\")
SYSTEM_DRIVER_FOLDERS = ("\\windows\\system32\\drivers\\", "\\windows\\system32\\driverstore\\",
                         "\\windows\\syswow64\\drivers\\")


def is_windows() -> bool:
    return sys.platform == "win32"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] if path else ""


def is_risky_folder(path: str) -> bool:
    return any(r in path.lower() for r in RISKY_FOLDERS)


@dataclass
class RawEvent:
    """One ETW event after decoding. `props` holds the decoded properties (may be partial)."""
    provider: str
    event_id: int
    version: int = 0
    opcode: int = 0
    keyword: int = 0
    pid: int = 0              # process in the event header
    tid: int = 0
    time: float = 0.0         # Unix time
    props: dict = field(default_factory=dict)
    data: bytes = b""


# ---------------------------------------------------------------- pure parsing
def translate(raw: RawEvent, devices: Callable[[str], str], names: dict | None = None,
              image_loads: bool = False) -> SensorEvent | None:
    """RawEvent -> SensorEvent (or None for events we ignore). Never raises on bad data.

    `names` is an optional pid -> (name, path) map, updated here, to name exiting processes.
    """
    if raw.provider.lower().strip("{}") != KERNEL_PROCESS_GUID:
        return None
    p = raw.props
    eid = raw.event_id
    names = names if names is not None else {}
    if eid == EID_PROCESS_START:
        pid = _int(p.get("ProcessID"), raw.pid)
        ppid = _int(p.get("ParentProcessID"), None)
        path = devices(str(p.get("ImageName", "")))
        name = basename(path)
        cmd = p.get("CommandLine") or ""
        cmdline = [str(cmd)] if cmd else []
        names[pid] = (name, path)
        while len(names) > 20000 and isinstance(names, OrderedDict):
            names.popitem(last=False)
        return SensorEvent("process_start", pid, ppid, name, path, cmdline=cmdline, time=raw.time or time.time(),
                           evidence={"session_id": p.get("SessionID")} if "SessionID" in p else {})
    if eid == EID_PROCESS_STOP:
        pid = _int(p.get("ProcessID"), raw.pid)
        name, path = names.pop(pid, (basename(str(p.get("ImageName", ""))), ""))
        ev = SensorEvent("process_exit", pid, None, name, path, time=raw.time or time.time())
        if "ExitCode" in p:
            ev.evidence["exit_code"] = p["ExitCode"]
        return ev
    if eid == EID_IMAGE_LOAD:
        image = devices(str(p.get("ImageName", "")))
        if not image:
            return None
        loader = _int(p.get("ProcessID"), raw.pid)
        is_driver = image.lower().endswith(".sys") or loader == 4
        if not is_driver and not image_loads:
            return None
        lname, lpath = names.get(loader, ("System" if loader == 4 else "", ""))
        ev = SensorEvent("driver_load" if is_driver else "image_load", loader, None, basename(image), image,
                         time=raw.time or time.time(),
                         evidence={"loader_pid": loader, "loader": lname, "loader_path": lpath,
                                   "image_size": p.get("ImageSize"), "timestamp": p.get("TimeDateStamp")})
        if is_driver:
            ev.detail = "Kernel driver or system module loaded."
        else:
            ev.detail = f"Image loaded by {lname or loader}."
        return ev
    return None


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


class Correlator:
    """Backend finding: a process from a user-writable folder, then a driver load soon after.

    The kernel reports a driver load as an image load in System (pid 4), so the loader is not
    known. The signal is: untrusted-folder process started within `window` seconds before a
    driver that is not in a system driver folder. Severity "suspicious" (or "malicious" when
    the driver file itself is in a user-writable folder).
    """

    def __init__(self, window: float = 60.0, clock: Callable[[], float] = time.time) -> None:
        self.window = window
        self.clock = clock
        self.recent: OrderedDict[int, tuple[float, str, str]] = OrderedDict()

    def process(self, ev: SensorEvent) -> list[SensorEvent]:
        now = self.clock()
        if ev.kind == "process_start" and ev.pid is not None and is_risky_folder(ev.path):
            self.recent[ev.pid] = (now, ev.name, ev.path)
            while len(self.recent) > 256:
                self.recent.popitem(last=False)
            return []
        if ev.kind == "process_exit" and ev.pid is not None:
            # keep the entry: the process can exit right after it loads a driver
            return []
        if ev.kind != "driver_load":
            return []
        low = ev.path.lower().replace("/", "\\")
        if any(d in low for d in SYSTEM_DRIVER_FOLDERS):
            return []
        cands = [(pid, n, p) for pid, (t, n, p) in self.recent.items() if now - t <= self.window]
        if not cands:
            return []
        pid, n, p = cands[-1]
        sev = "malicious" if is_risky_folder(ev.path) else "suspicious"
        return [SensorEvent("rootkit_behavior", pid, None, n, ev.path, severity=sev, time=now,
                            detail=f"Process {n} (PID {pid}) started from a user-writable folder ({p}) and "
                                   f"{int(now - self.recent[pid][0])} s later the kernel loaded driver "
                                   f"{ev.name} from {ev.path}. Malware loads drivers this way to get kernel access.",
                            evidence={"process_path": p, "driver_path": ev.path, "candidates": [c[0] for c in cands]},
                            source="etw")]


# ---------------------------------------------------------------- Win32 layer
_CALLBACK_FACTORY = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
EVENT_RECORD_CALLBACK = _CALLBACK_FACTORY(None, ctypes.POINTER(W.EVENT_RECORD))
BUFFER_CALLBACK = _CALLBACK_FACTORY(ctypes.c_ulong, ctypes.POINTER(W.EVENT_TRACE_LOGFILEW))


def record_to_raw(rec: W.EVENT_RECORD, schema: Callable[[W.EVENT_RECORD], list | None] | None = None) -> RawEvent:
    """Convert an EVENT_RECORD into a RawEvent. `schema(rec)` returns TDH property info or None."""
    h = rec.EventHeader
    d = h.EventDescriptor
    n = rec.UserDataLength
    data = ctypes.string_at(rec.UserData, n) if rec.UserData and n else b""
    ptr = 4 if h.Flags & W.EVENT_HEADER_FLAG_32_BIT_HEADER else 8
    props_info = None
    if schema is not None:
        try:
            props_info = schema(rec)
        except Exception:
            props_info = None
    if not props_info:
        props_info = KNOWN_LAYOUTS.get(d.Id, [])
    return RawEvent(provider=str(h.ProviderId), event_id=d.Id, version=d.Version, opcode=d.Opcode,
                    keyword=d.Keyword, pid=h.ProcessId, tid=h.ThreadId, time=W.filetime_to_unix(h.TimeStamp),
                    props=W.decode_properties(data, props_info, ptr), data=data)


class EtwApi:
    """Thin wrapper over advapi32 / tdh. Windows only. Methods match what tests fake.

    open_trace(name, on_record, on_lost) -> handle; process_trace(handle) blocks until the
    trace is stopped or closed.
    """

    def __init__(self) -> None:
        if not is_windows():
            raise OSError("ETW needs Windows")
        self.adv = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
        self.tdh = ctypes.WinDLL("tdh", use_last_error=True)  # type: ignore[attr-defined]
        u32, u64, vp, wp = ctypes.c_uint32, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_wchar_p
        P = ctypes.POINTER
        self.adv.StartTraceW.argtypes = [P(u64), wp, P(W.EVENT_TRACE_PROPERTIES)]
        self.adv.StartTraceW.restype = u32
        self.adv.ControlTraceW.argtypes = [u64, wp, P(W.EVENT_TRACE_PROPERTIES), u32]
        self.adv.ControlTraceW.restype = u32
        self.adv.EnableTraceEx2.argtypes = [u64, P(W.GUID), u32, ctypes.c_uint8, u64, u64, u32, vp]
        self.adv.EnableTraceEx2.restype = u32
        self.adv.OpenTraceW.argtypes = [P(W.EVENT_TRACE_LOGFILEW)]
        self.adv.OpenTraceW.restype = u64
        self.adv.ProcessTrace.argtypes = [P(u64), u32, vp, vp]
        self.adv.ProcessTrace.restype = u32
        self.adv.CloseTrace.argtypes = [u64]
        self.adv.CloseTrace.restype = u32
        self.tdh.TdhGetEventInformation.argtypes = [P(W.EVENT_RECORD), u32, vp, vp, P(u32)]
        self.tdh.TdhGetEventInformation.restype = u32
        self._keep: dict[int, tuple] = {}       # trace handle -> objects that must stay alive
        self._schemas: dict[tuple, list | None] = {}

    # session
    def stop_stale(self, name: str) -> int:
        """Stop a session with this name (left over after a crash). Returns the Win32 error."""
        buf, props = W.make_trace_properties(name)
        return self.adv.ControlTraceW(0, name, ctypes.byref(props), W.EVENT_TRACE_CONTROL_STOP)

    def start_session(self, name: str) -> int:
        buf, props = W.make_trace_properties(name)
        handle = ctypes.c_uint64(0)
        err = self.adv.StartTraceW(ctypes.byref(handle), name, ctypes.byref(props))
        if err == W.ERROR_ACCESS_DENIED:
            raise PermissionError("StartTrace: access denied (run as Administrator)")
        if err != 0:
            raise OSError(err, f"StartTraceW failed with error {err}")
        return handle.value

    def enable_provider(self, session: int, guid: str, keywords: int, level: int = W.TRACE_LEVEL_VERBOSE) -> None:
        g = W.GUID.from_string(guid)
        err = self.adv.EnableTraceEx2(session, ctypes.byref(g), W.EVENT_CONTROL_CODE_ENABLE_PROVIDER, level,
                                      keywords, 0, 0, None)
        if err != 0:
            raise OSError(err, f"EnableTraceEx2 failed with error {err}")

    def stop_session(self, name: str, session: int = 0) -> int:
        buf, props = W.make_trace_properties(name)
        return self.adv.ControlTraceW(session, name, ctypes.byref(props), W.EVENT_TRACE_CONTROL_STOP)

    # consumer
    def open_trace(self, name: str, on_record: Callable[[RawEvent], None], on_lost: Callable[[int], None]) -> int:
        state = {"lost": 0}

        def record_cb(rec_ptr):
            try:
                on_record(record_to_raw(rec_ptr.contents, self._schema))
            except Exception:           # never let an exception cross into ProcessTrace
                pass

        def buffer_cb(log_ptr):
            try:
                lost = log_ptr.contents.EventsLost
                if lost > state["lost"]:
                    on_lost(lost - state["lost"])
                    state["lost"] = lost
            except Exception:
                pass
            return 1                    # TRUE: continue

        rcb = EVENT_RECORD_CALLBACK(record_cb)
        bcb = BUFFER_CALLBACK(buffer_cb)
        lf = W.EVENT_TRACE_LOGFILEW()
        lf.LoggerName = name
        lf.ProcessTraceMode = W.PROCESS_TRACE_MODE_REAL_TIME | W.PROCESS_TRACE_MODE_EVENT_RECORD
        lf.EventRecordCallback = ctypes.cast(rcb, ctypes.c_void_p).value
        lf.BufferCallback = ctypes.cast(bcb, ctypes.c_void_p).value
        handle = self.adv.OpenTraceW(ctypes.byref(lf))
        if handle == W.INVALID_PROCESSTRACE_HANDLE:
            raise OSError(ctypes.get_last_error(), "OpenTraceW failed")
        self._keep[handle] = (rcb, bcb, lf)      # keep the callbacks alive: GC would crash ProcessTrace
        return handle

    def process_trace(self, handle: int) -> int:
        arr = (ctypes.c_uint64 * 1)(handle)
        return self.adv.ProcessTrace(arr, 1, None, None)

    def close_trace(self, handle: int) -> int:
        err = self.adv.CloseTrace(handle)
        return err

    def release(self, handle: int) -> None:
        self._keep.pop(handle, None)

    def _schema(self, rec: W.EVENT_RECORD):
        d = rec.EventHeader.EventDescriptor
        key = (str(rec.EventHeader.ProviderId), d.Id, d.Version)
        if key in self._schemas:
            return self._schemas[key]
        size = ctypes.c_uint32(0)
        err = self.tdh.TdhGetEventInformation(ctypes.byref(rec), 0, None, None, ctypes.byref(size))
        info = None
        if err == W.ERROR_INSUFFICIENT_BUFFER and size.value:
            buf = ctypes.create_string_buffer(size.value)
            if self.tdh.TdhGetEventInformation(ctypes.byref(rec), 0, None, buf, ctypes.byref(size)) == 0:
                info = W.parse_trace_event_info(buf.raw) or None
        self._schemas[key] = info
        return info


# ---------------------------------------------------------------- sensor
class EtwSensor(KernelSensor):
    platform = "windows"
    """Real-time ETW consumer. Options: api (fake for tests), session_name, image_loads (bool),
    device_map (DeviceMap or None), correlate (bool, default True)."""

    name = "etw"

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.session_name: str = options.get("session_name", SESSION_NAME)
        self.image_loads: bool = bool(options.get("image_loads", False))
        self._api = options.get("api")
        self._devices = options.get("device_map")
        self._correlator = Correlator() if options.get("correlate", True) else None
        self._names: OrderedDict[int, tuple[str, str]] = OrderedDict()
        self._lock = threading.Lock()
        self._session: int | None = None
        self._trace: int | None = None
        self._closed = False
        self.events_lost = 0

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            if not is_windows():
                return False, "ETW needs Windows"
            if not is_admin():
                return False, "needs Administrator (start the terminal with Run as administrator)"
            return True, "ETW real-time session (Microsoft-Windows-Kernel-Process)"
        except Exception as e:      # never raise
            return False, f"ETW check failed: {e}"

    # --- event path (runs on the ProcessTrace thread) ---
    def _handle(self, raw: RawEvent) -> None:
        try:
            ev = translate(raw, self._devices.convert, self._names, self.image_loads)
            if ev is None:
                return
            ev.source = self.name
            self.emit(ev)
            if self._correlator is not None:
                for f in self._correlator.process(ev):
                    self.emit(f)
        except Exception as e:
            try:
                self.emit(SensorEvent("error", detail=f"ETW event ignored: {e}", source=self.name))
            except Exception:
                pass

    def _on_lost(self, n: int) -> None:
        self.events_lost += n
        self.emit(SensorEvent("info", detail=f"ETW lost {n} events (buffers full). A burst of activity can "
                                             "hide events; an attacker can also flood the session on purpose.",
                              severity="suspicious", evidence={"lost": n}, source=self.name))

    # --- lifecycle ---
    def _run(self, emit: OnEvent) -> None:
        api = self._api if self._api is not None else EtwApi()
        self._api = api
        if self._devices is None:
            self._devices = DeviceMap()
        self._closed = False
        api.stop_stale(self.session_name)
        with self._lock:
            self._session = api.start_session(self.session_name)
        try:
            api.enable_provider(self._session, KERNEL_PROCESS_GUID, KW_PROCESS | KW_IMAGE)
            with self._lock:
                if self._closed or self._stop.is_set():
                    return
                self._trace = api.open_trace(self.session_name, self._handle, self._on_lost)
            emit(SensorEvent("info", detail=f"ETW session {self.session_name} started "
                                            "(Kernel-Process: process start/stop, image load).", source=self.name))
            api.process_trace(self._trace)      # blocks until the session stops or the trace closes
        finally:
            self._cleanup()

    def _shutdown(self) -> None:
        self._cleanup()

    def _cleanup(self) -> None:
        """Stop the session and close the trace handle. Safe to call twice and from any thread."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            api, session, trace = self._api, self._session, self._trace
            self._session = self._trace = None
        if api is None:
            return
        if session is not None:
            try:
                api.stop_session(self.session_name, session)
            except Exception:
                pass
        if trace is not None:
            try:
                api.close_trace(trace)         # unblocks ProcessTrace
            except Exception:
                pass
            try:
                getattr(api, "release", lambda h: None)(trace)
            except Exception:
                pass


from .windows_sysmon import SysmonSensor  # noqa: E402,F401  (backend loader imports it from here)
