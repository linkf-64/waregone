"""Sysmon event log source (Microsoft-Windows-Sysmon/Operational) for the Windows sensor.

Sysmon (Microsoft Sysinternals) is optional. When it is installed, this backend reads its
event log channel in real time with EvtSubscribe (wevtapi) and maps the events. The XML
parser is a pure function. Field names follow the Sysmon documentation.

UNTESTED ON REAL WINDOWS.
"""
from __future__ import annotations

import ctypes
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import datetime, timezone

from .base import KernelSensor, OnEvent
from .events import SensorEvent

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# GrantedAccess bits that let a process read or change lsass memory (credential theft).
PROCESS_CREATE_THREAD = 0x0002
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
LSASS_DANGEROUS = PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE
# Normal system programs that open lsass.
LSASS_TRUSTED_SOURCES = ("\\windows\\system32\\csrss.exe", "\\windows\\system32\\wininit.exe",
                         "\\windows\\system32\\winlogon.exe", "\\windows\\system32\\services.exe",
                         "\\windows\\system32\\lsm.dll", "\\windows\\system32\\svchost.exe",
                         "\\windows\\system32\\wbem\\wmiprvse.exe", "\\windows\\system32\\taskmgr.exe",
                         "\\programdata\\microsoft\\windows defender\\platform\\", "\\program files\\windows defender\\")


def _basename(p: str) -> str:
    return re.split(r"[\\/]", p.rstrip("\\/"))[-1] if p else ""


def _to_int(v, default=None):
    try:
        return int(str(v), 0)
    except (TypeError, ValueError):
        return default


def parse_event_xml(xml: str) -> tuple[int, dict, dict] | None:
    """-> (event id, {Data name: value}, system dict) or None for XML we cannot read."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sysn = root.find(f"{NS}System")
    if sysn is None:
        sysn = root.find("System")
    if sysn is None:
        return None

    def find(parent, tag):
        e = parent.find(f"{NS}{tag}")
        return e if e is not None else parent.find(tag)

    eid_e = find(sysn, "EventID")
    eid = _to_int(eid_e.text if eid_e is not None else None)
    if eid is None:
        return None
    system = {}
    tc = find(sysn, "TimeCreated")
    if tc is not None:
        system["SystemTime"] = tc.get("SystemTime", "")
    data: dict = {}
    ed = find(root, "EventData")
    if ed is not None:
        for d in list(ed):
            n = d.get("Name")
            if n:
                data[n] = (d.text or "").strip()
    return eid, data, system


def _time(system: dict, data: dict) -> float:
    for s in (data.get("UtcTime"), system.get("SystemTime")):
        if not s:
            continue
        s = s.replace("Z", "").strip()
        m = re.match(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(\.\d+)?", s)
        if m:
            try:
                dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{(m.group(3) or '')[:7]}")
                return dt.replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                pass
    return time.time()


def _is_trusted_lsass_source(image: str) -> bool:
    low = image.lower().replace("/", "\\")
    return any(t in low for t in LSASS_TRUSTED_SOURCES)


def parse_sysmon_xml(xml: str) -> SensorEvent | None:
    """One Sysmon event XML string -> SensorEvent. Returns None for IDs we do not map."""
    parsed = parse_event_xml(xml)
    if parsed is None:
        return None
    eid, d, system = parsed
    t = _time(system, d)
    src = "sysmon"
    if eid == 1:
        cmd = d.get("CommandLine", "")
        image = d.get("Image", "")
        return SensorEvent("process_start", _to_int(d.get("ProcessId")), _to_int(d.get("ParentProcessId")),
                           _basename(image), image, cmdline=[cmd] if cmd else [], time=t, source=src,
                           evidence={"user": d.get("User", ""), "hashes": d.get("Hashes", ""),
                                     "parent_image": d.get("ParentImage", ""),
                                     "parent_command_line": d.get("ParentCommandLine", ""),
                                     "integrity": d.get("IntegrityLevel", ""),
                                     "current_directory": d.get("CurrentDirectory", ""),
                                     "process_guid": d.get("ProcessGuid", "")})
    if eid == 5:
        image = d.get("Image", "")
        return SensorEvent("process_exit", _to_int(d.get("ProcessId")), None, _basename(image), image,
                           time=t, source=src)
    if eid == 6:
        path = d.get("ImageLoaded", "")
        signed = d.get("Signed", "").lower() == "true"
        return SensorEvent("driver_load", 4, None, _basename(path), path, time=t, source=src,
                           detail="Driver loaded" + ("" if signed else " (not signed)") + ".",
                           evidence={"hashes": d.get("Hashes", ""), "signed": signed,
                                     "signature": d.get("Signature", ""),
                                     "signature_status": d.get("SignatureStatus", "")})
    if eid == 7:
        path = d.get("ImageLoaded", "")
        image = d.get("Image", "")
        return SensorEvent("image_load", _to_int(d.get("ProcessId")), None, _basename(path), path, time=t,
                           source=src, detail=f"Loaded by {image}.",
                           evidence={"loader": image, "hashes": d.get("Hashes", ""),
                                     "signed": d.get("Signed", "").lower() == "true"})
    if eid == 8:
        src_img, tgt_img = d.get("SourceImage", ""), d.get("TargetImage", "")
        same = _to_int(d.get("SourceProcessId")) == _to_int(d.get("TargetProcessId"))
        sev = "malicious" if _basename(tgt_img).lower() == "lsass.exe" else "suspicious"
        return SensorEvent("rootkit_behavior", _to_int(d.get("SourceProcessId")), None, _basename(src_img),
                           src_img, severity=sev, time=t, source=src,
                           detail=f"Code injection: {src_img} created a remote thread in {tgt_img}"
                                  + (" (same process)" if same else "") + ".",
                           evidence={"technique": "CreateRemoteThread", "target_pid": _to_int(d.get("TargetProcessId")),
                                     "target_image": tgt_img, "start_address": d.get("StartAddress", ""),
                                     "start_module": d.get("StartModule", ""),
                                     "start_function": d.get("StartFunction", "")})
    if eid == 10:
        tgt = d.get("TargetImage", "")
        if _basename(tgt).lower() != "lsass.exe":
            return None
        mask = _to_int(d.get("GrantedAccess"), 0) or 0
        image = d.get("SourceImage", "")
        if not (mask & LSASS_DANGEROUS) or _is_trusted_lsass_source(image):
            return None
        return SensorEvent("rootkit_behavior", _to_int(d.get("SourceProcessId")), None, _basename(image), image,
                           severity="malicious", time=t, source=src,
                           detail=f"Credential theft: {image} opened lsass.exe with access {d.get('GrantedAccess')} "
                                  "(can read its memory).",
                           evidence={"technique": "lsass access", "granted_access": d.get("GrantedAccess", ""),
                                     "target_pid": _to_int(d.get("TargetProcessId")),
                                     "call_trace": d.get("CallTrace", "")})
    if eid == 25:
        image = d.get("Image", "")
        kind = d.get("Type", "")
        return SensorEvent("rootkit_behavior", _to_int(d.get("ProcessId")), None, _basename(image), image,
                           severity="malicious", time=t, source=src,
                           detail=f"Process tampering ({kind}): {image}. Process hollowing or herpaderping "
                                  "changes what a process runs.",
                           evidence={"technique": "process tampering", "type": kind})
    return None


# ---------------------------------------------------------------- wevtapi layer
EvtSubscribeToFutureEvents = 1
EvtSubscribeActionDeliver = 1
EvtRenderEventXml = 1
ERROR_INSUFFICIENT_BUFFER = 122
_CB = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
EVT_SUBSCRIBE_CALLBACK = _CB(ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p)


def channel_exists_wevtutil(channel: str = CHANNEL, run=subprocess.run) -> bool:
    try:
        r = run(["wevtutil.exe", "gl", channel], capture_output=True, text=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


class WevtApi:
    """wevtapi wrapper. Windows only. subscribe() returns a handle; handler(xml) runs on a system thread."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("event log needs Windows")
        self.dll = ctypes.WinDLL("wevtapi", use_last_error=True)  # type: ignore[attr-defined]
        vp, u32, wp = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p
        self.dll.EvtSubscribe.argtypes = [vp, vp, wp, wp, vp, vp, EVT_SUBSCRIBE_CALLBACK, u32]
        self.dll.EvtSubscribe.restype = vp
        self.dll.EvtRender.argtypes = [vp, vp, u32, u32, vp, ctypes.POINTER(u32), ctypes.POINTER(u32)]
        self.dll.EvtRender.restype = ctypes.c_int
        self.dll.EvtClose.argtypes = [vp]
        self.dll.EvtClose.restype = ctypes.c_int
        self.dll.EvtOpenChannelConfig.argtypes = [vp, wp, u32]
        self.dll.EvtOpenChannelConfig.restype = vp
        self._keep: dict = {}

    def channel_exists(self, channel: str = CHANNEL) -> bool:
        h = self.dll.EvtOpenChannelConfig(None, channel, 0)
        if h:
            self.dll.EvtClose(h)
            return True
        return False

    def subscribe(self, channel: str, handler: Callable[[str], None]) -> int:
        def cb(action, _ctx, event):
            if action == EvtSubscribeActionDeliver and event:
                try:
                    handler(self._render(event))
                except Exception:
                    pass
            return 0

        ccb = EVT_SUBSCRIBE_CALLBACK(cb)
        h = self.dll.EvtSubscribe(None, None, channel, "*", None, None, ccb, EvtSubscribeToFutureEvents)
        if not h:
            err = ctypes.get_last_error()
            if err == 5:
                raise PermissionError("EvtSubscribe: access denied (Administrator or Event Log Readers needed)")
            raise OSError(err, f"EvtSubscribe failed with error {err}")
        self._keep[h] = ccb          # keep the callback alive
        return h

    def _render(self, event) -> str:
        used, count = ctypes.c_uint32(0), ctypes.c_uint32(0)
        self.dll.EvtRender(None, event, EvtRenderEventXml, 0, None, ctypes.byref(used), ctypes.byref(count))
        buf = ctypes.create_string_buffer(used.value or 8192)
        if not self.dll.EvtRender(None, event, EvtRenderEventXml, len(buf), buf, ctypes.byref(used),
                                  ctypes.byref(count)):
            raise OSError(ctypes.get_last_error(), "EvtRender failed")
        return buf.raw[:used.value].decode("utf-16-le", "replace").rstrip("\x00")

    def close(self, handle: int) -> None:
        self.dll.EvtClose(handle)
        self._keep.pop(handle, None)


class SysmonSensor(KernelSensor):
    """Sysmon event log reader. Options: api (fake for tests), channel."""

    name = "sysmon"
    platform = "windows"

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self._api = options.get("api")
        self.channel = options.get("channel", CHANNEL)
        self._handle = None
        self._lock = threading.Lock()

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            if sys.platform != "win32":
                return False, "Sysmon needs Windows"
            try:
                ok = WevtApi().channel_exists(CHANNEL)
            except Exception:
                ok = channel_exists_wevtutil(CHANNEL)
            if not ok:
                return False, f"Sysmon is not installed (event log {CHANNEL} not found)"
            return True, f"Sysmon event log {CHANNEL}"
        except Exception as e:
            return False, f"Sysmon check failed: {e}"

    def _handle_xml(self, xml: str) -> None:
        try:
            ev = parse_sysmon_xml(xml)
            if ev is not None:
                self.emit(ev)
        except Exception as e:
            self.emit(SensorEvent("error", detail=f"Sysmon event ignored: {e}", source=self.name))

    def _run(self, emit: OnEvent) -> None:
        api = self._api if self._api is not None else WevtApi()
        self._api = api
        with self._lock:
            self._handle = api.subscribe(self.channel, self._handle_xml)
        emit(SensorEvent("info", detail=f"Reading Sysmon event log {self.channel}.", source=self.name))
        self._stop.wait()

    def _shutdown(self) -> None:
        with self._lock:
            h, self._handle = self._handle, None
        if h is not None and self._api is not None:
            try:
                self._api.close(h)
            except Exception:
                pass
