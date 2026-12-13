"""EtwSensor and SysmonSensor lifecycle with fake Win32 layers, and end-to-end analysis."""
import sys
import threading
import time

import pytest

from waregone import sensor as S
from waregone.sensor import windows_etw as E
from waregone.sensor.analysis import AnalyzingSensor
from waregone.sensor.windows_ntpath import DeviceMap
from waregone.sensor.windows_sysmon import SysmonSensor

VOL = {"C:": "\\Device\\HarddiskVolume3"}


def devmap():
    return DeviceMap(VOL.get)


class FakeEtw:
    def __init__(self, records=(), stale=True, fail_enable=False, raise_in_process=False):
        self.records = list(records)
        self.calls = []
        self.fail_enable = fail_enable
        self.handler = None
        self.on_lost = None
        self.closed = threading.Event()
        self.raise_in_process = raise_in_process

    def stop_stale(self, name):
        self.calls.append(("stop_stale", name))
        return 0

    def start_session(self, name):
        self.calls.append(("start_session", name))
        return 11

    def enable_provider(self, session, guid, keywords, level=5):
        self.calls.append(("enable", guid, keywords))
        if self.fail_enable:
            raise OSError(5, "denied")

    def open_trace(self, name, on_record, on_lost):
        self.handler, self.on_lost = on_record, on_lost
        self.calls.append(("open_trace", name))
        return 22

    def process_trace(self, handle):
        for r in self.records:
            self.handler(r)
        self.on_lost(3)
        if self.raise_in_process:
            raise RuntimeError("boom")
        self.closed.wait(5)          # blocks like ProcessTrace until closed
        return 1223

    def stop_session(self, name, session=0):
        self.calls.append(("stop_session", session))
        return 0

    def close_trace(self, handle):
        self.calls.append(("close_trace", handle))
        self.closed.set()
        return 0


def R(eid, props, pid=0, t=1.0):
    return E.RawEvent(E.KERNEL_PROCESS_GUID, eid, pid=pid, props=props, time=t)


TEMP = "C:\\Users\\bob\\AppData\\Local\\Temp"
RECORDS = [
    R(1, {"ProcessID": 900, "ParentProcessID": 700, "ImageName": "\\Device\\HarddiskVolume3\\Users\\bob\\AppData\\Local\\Temp\\drop.exe"}),
    R(5, {"ProcessID": 4, "ImageName": "\\Device\\HarddiskVolume3\\Users\\bob\\AppData\\Local\\Temp\\evil.sys"}),
    R(2, {"ProcessID": 900}),
]


def wait_for(cond, t=3.0):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


@pytest.mark.skipif(sys.platform == "win32", reason="checks the result off Windows")
def test_available_on_linux_never_raises():
    ok, why = E.EtwSensor.available()
    assert ok is False and "Windows" in why
    assert SysmonSensor.available()[0] is False
    names = {n: ok for n, ok, _ in S.available_backends("win32")}
    assert names == {"etw": False, "sysmon": False}


def test_etw_lifecycle_and_events():
    api = FakeEtw(RECORDS)
    s = E.EtwSensor(api=api, device_map=devmap())
    out = []
    s.start(out.append)
    assert wait_for(lambda: any(e.kind == "process_exit" for e in out))
    s.stop(timeout=3)
    assert not s.running
    kinds = [e.kind for e in out]
    assert "process_start" in kinds and "driver_load" in kinds and "process_exit" in kinds
    assert all(e.source == "etw" for e in out)
    start = next(e for e in out if e.kind == "process_start")
    assert start.path == f"{TEMP}\\drop.exe" and start.name == "drop.exe"
    names = [c[0] for c in api.calls]
    assert names[:4] == ["stop_stale", "start_session", "enable", "open_trace"]       # stale first
    assert api.calls[2][1:] == (E.KERNEL_PROCESS_GUID, E.KW_PROCESS | E.KW_IMAGE)
    assert names.count("stop_session") == 1 and names.count("close_trace") == 1
    assert any(e.kind == "info" and "lost 3" in e.detail for e in out)
    assert s.events_lost == 3
    # backend finding: temp process, then driver
    rb = [e for e in out if e.kind == "rootkit_behavior"]
    assert rb and rb[0].pid == 900 and rb[0].severity == "malicious"


def test_stop_unblocks_process_trace_and_twice_is_safe():
    api = FakeEtw()
    s = E.EtwSensor(api=api, device_map=devmap())
    s.start(lambda e: None)
    assert wait_for(lambda: ("open_trace", "WaregoneKernelSensor") in api.calls)
    t0 = time.time()
    s.stop(timeout=3)
    assert time.time() - t0 < 2 and not s.running
    s.stop()
    assert [c[0] for c in api.calls].count("close_trace") == 1


def test_enable_failure_cleans_up_and_reports_error():
    api = FakeEtw(fail_enable=True)
    s = E.EtwSensor(api=api, device_map=devmap())
    out = []
    s.start(out.append)
    assert wait_for(lambda: any(e.kind == "error" for e in out))
    s.stop(timeout=3)
    assert ("stop_session", 11) in api.calls


def test_bad_callback_and_bad_event_do_not_stop_sensor():
    def cb(ev):
        raise RuntimeError("consumer bug")
    bad = E.RawEvent(E.KERNEL_PROCESS_GUID, 1, props={"ProcessID": 1, "ImageName": 5})
    api = FakeEtw([bad] + RECORDS)
    s = E.EtwSensor(api=api, device_map=devmap())
    s.start(cb)
    assert wait_for(lambda: api.handler is not None and ("stop_session", 11) not in api.calls
                    and s.events_lost == 3)
    assert s.running
    s.stop(timeout=3)


def test_process_trace_exception_still_cleans_up():
    api = FakeEtw(raise_in_process=True)
    s = E.EtwSensor(api=api, device_map=devmap())
    out = []
    s.start(out.append)
    assert wait_for(lambda: any(e.kind == "error" for e in out))
    assert wait_for(lambda: ("close_trace", 22) in api.calls)
    s.stop(timeout=3)


def test_end_to_end_driver_from_temp_gives_rootkit_behavior():
    api = FakeEtw(RECORDS)
    inner = E.EtwSensor(api=api, device_map=devmap(), correlate=False)
    s = AnalyzingSensor(inner, platform="windows")
    out = []
    s.start(out.append)
    assert wait_for(lambda: any(e.kind == "rootkit_behavior" for e in out))
    s.stop(timeout=3)
    f = next(e for e in out if e.kind == "rootkit_behavior")
    assert f.path.lower().endswith("temp\\evil.sys") and f.severity == "malicious"
    assert f.source == "analysis"


def test_end_to_end_lsass_started_by_explorer_is_suspicious_exec():
    recs = [
        R(1, {"ProcessID": 700, "ParentProcessID": 1, "ImageName": "\\Device\\HarddiskVolume3\\Windows\\explorer.exe"}),
        R(1, {"ProcessID": 650, "ParentProcessID": 700, "ImageName": "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe"}),
    ]
    api = FakeEtw(recs)
    s = AnalyzingSensor(E.EtwSensor(api=api, device_map=devmap()), platform="windows")
    out = []
    s.start(out.append)
    assert wait_for(lambda: any(e.kind == "suspicious_exec" for e in out))
    s.stop(timeout=3)
    f = next(e for e in out if e.kind == "suspicious_exec")
    assert f.pid == 650 and "lsass" in f.name.lower()


# ---- Sysmon with a fake wevtapi
class FakeWevt:
    def __init__(self, xmls):
        self.xmls, self.closed, self.handler = xmls, [], None

    def subscribe(self, channel, handler):
        self.handler = handler
        for x in self.xmls:
            handler(x)
        return 7

    def close(self, h):
        self.closed.append(h)


def test_sysmon_sensor_lifecycle():
    from test_sensor_windows_parsers import sx
    api = FakeWevt([sx(1, ProcessId="5", Image="C:\\a.exe", ParentProcessId="1"), "garbage",
                    sx(6, ImageLoaded="C:\\Temp\\bad.sys", Signed="false")])
    s = SysmonSensor(api=api)
    out = []
    s.start(out.append)
    assert wait_for(lambda: len(out) >= 3)
    s.stop(timeout=3)
    assert [e.kind for e in out if e.kind != "info"] == ["process_start", "driver_load"]
    assert api.closed == [7] and not s.running
