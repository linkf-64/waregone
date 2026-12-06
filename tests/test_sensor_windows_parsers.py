"""ETW event translation and Sysmon XML parsing (pure, run on Linux)."""
import ctypes
import struct
import sys

from waregone.sensor import windows_structs as W
from waregone.sensor import windows_etw as E
from waregone.sensor.windows_ntpath import nt_to_dos
from waregone.sensor.windows_sysmon import parse_sysmon_xml

TABLE = {"\\device\\harddiskvolume3": "C:"}


def dev(p):
    return nt_to_dos(p, TABLE, "C:\\Windows")


def raw(eid, props, pid=0, provider=E.KERNEL_PROCESS_GUID, t=1000.0):
    return E.RawEvent(provider, eid, pid=pid, props=props, time=t)


def test_process_start():
    names = {}
    ev = E.translate(raw(1, {"ProcessID": 812, "ParentProcessID": 700,
                             "ImageName": "\\Device\\HarddiskVolume3\\Users\\bob\\AppData\\Local\\Temp\\a.exe",
                             "CommandLine": "a.exe -x"}, pid=700), dev, names)
    assert (ev.kind, ev.pid, ev.ppid, ev.name) == ("process_start", 812, 700, "a.exe")
    assert ev.path == "C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe"
    assert ev.cmdline == ["a.exe -x"] and ev.time == 1000.0
    assert names[812][0] == "a.exe"


def test_process_exit_uses_name_table():
    names = {5: ("x.exe", "C:\\x.exe")}
    ev = E.translate(raw(2, {"ProcessID": 5, "ExitCode": 1}), dev, names)
    assert (ev.kind, ev.pid, ev.name, ev.evidence["exit_code"]) == ("process_exit", 5, "x.exe", 1)
    assert 5 not in names
    ev = E.translate(raw(2, {"ProcessID": 6}), dev, names)
    assert ev.kind == "process_exit" and ev.pid == 6


def test_image_load_driver_rules():
    sys_drv = E.translate(raw(5, {"ProcessID": 4, "ImageName": "\\Device\\HarddiskVolume3\\x\\evil.sys"}), dev)
    assert sys_drv.kind == "driver_load" and sys_drv.path == "C:\\x\\evil.sys" and sys_drv.pid == 4
    by_sys = E.translate(raw(5, {"ProcessID": 4, "ImageName": "\\Device\\HarddiskVolume3\\x\\hal.dll"}), dev)
    assert by_sys.kind == "driver_load"
    dll = {"ProcessID": 100, "ImageName": "\\Device\\HarddiskVolume3\\Windows\\a.dll"}
    assert E.translate(raw(5, dll), dev) is None
    ev = E.translate(raw(5, dll), dev, {100: ("explorer.exe", "C:\\explorer.exe")}, image_loads=True)
    assert ev.kind == "image_load" and ev.evidence["loader"] == "explorer.exe"
    drv_by_proc = E.translate(raw(5, {"ProcessID": 100, "ImageName": "\\SystemRoot\\System32\\drivers\\b.sys"}), dev)
    assert drv_by_proc.kind == "driver_load" and drv_by_proc.path.endswith("drivers\\b.sys")


def test_translate_ignores_other_providers_and_bad_data():
    assert E.translate(raw(1, {}, provider="00000000-0000-0000-0000-000000000000"), dev) is None
    assert E.translate(raw(99, {}), dev) is None
    ev = E.translate(raw(1, {"ProcessID": "bad"}, pid=9), dev)
    assert ev.pid == 9
    assert E.translate(raw(5, {}), dev) is None


def u(s):
    return s.encode("utf-16-le") + b"\0\0"


def make_record(eid, data, provider=E.KERNEL_PROCESS_GUID):
    buf = ctypes.create_string_buffer(data, len(data))
    r = W.EVENT_RECORD()
    r.EventHeader.EventDescriptor.Id = eid
    r.EventHeader.ProviderId = W.GUID.from_string(provider)
    r.EventHeader.ProcessId = 700
    r.EventHeader.Flags = W.EVENT_HEADER_FLAG_64_BIT_HEADER
    r.EventHeader.TimeStamp = W.FILETIME_UNIX_EPOCH + 5 * 10_000_000
    r.UserData = ctypes.addressof(buf)
    r.UserDataLength = len(data)
    return r, buf


def test_record_to_raw_fallback_layout_end_to_end():
    data = struct.pack("<IQIII", 812, 0, 700, 1, 0) + u("\\Device\\HarddiskVolume3\\a\\b.exe")
    r, _keep = make_record(1, data)
    raw_ev = E.record_to_raw(r, schema=None)
    assert raw_ev.event_id == 1 and raw_ev.pid == 700 and raw_ev.time == 5.0
    assert raw_ev.provider == E.KERNEL_PROCESS_GUID
    ev = E.translate(raw_ev, dev)
    assert (ev.pid, ev.ppid, ev.path) == (812, 700, "C:\\a\\b.exe")


def test_record_to_raw_uses_schema_and_survives_schema_error():
    data = struct.pack("<I", 77)
    r, _keep = make_record(2, data)
    ok = E.record_to_raw(r, lambda rec: [("ProcessID", W.IN_UINT32)])
    assert ok.props == {"ProcessID": 77}

    def boom(rec):
        raise RuntimeError("tdh failed")
    assert E.record_to_raw(r, boom).props["ProcessID"] == 77       # fallback layout


# ------------------------------------------------------------ Sysmon
def sx(eid, **fields):
    data = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in fields.items())
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            '<Provider Name="Microsoft-Windows-Sysmon"/>'
            f'<EventID>{eid}</EventID><TimeCreated SystemTime="2025-01-02T03:04:05.123456700Z"/>'
            f'</System><EventData>{data}</EventData></Event>')


def test_sysmon_1_process_create():
    ev = parse_sysmon_xml(sx(1, UtcTime="2025-01-02 03:04:05.100", ProcessId="812", Image="C:\\Temp\\a.exe",
                             CommandLine="a.exe /s", ParentProcessId="700", ParentImage="C:\\Windows\\explorer.exe",
                             User="PC\\bob", Hashes="SHA256=AB"))
    assert (ev.kind, ev.pid, ev.ppid, ev.name, ev.path) == ("process_start", 812, 700, "a.exe", "C:\\Temp\\a.exe")
    assert ev.cmdline == ["a.exe /s"] and ev.evidence["parent_image"].endswith("explorer.exe")
    assert ev.source == "sysmon" and ev.time > 1.7e9


def test_sysmon_5_6_7():
    ev = parse_sysmon_xml(sx(5, ProcessId="812", Image="C:\\Temp\\a.exe"))
    assert (ev.kind, ev.pid, ev.name) == ("process_exit", 812, "a.exe")
    ev = parse_sysmon_xml(sx(6, ImageLoaded="C:\\Users\\bob\\evil.sys", Signed="false", Hashes="SHA256=CD"))
    assert (ev.kind, ev.name, ev.path) == ("driver_load", "evil.sys", "C:\\Users\\bob\\evil.sys")
    assert ev.evidence["signed"] is False and "not signed" in ev.detail
    ev = parse_sysmon_xml(sx(7, ProcessId="9", Image="C:\\a.exe", ImageLoaded="C:\\Temp\\x.dll", Signed="true"))
    assert (ev.kind, ev.pid, ev.name) == ("image_load", 9, "x.dll") and ev.evidence["signed"]


def test_sysmon_8_remote_thread():
    ev = parse_sysmon_xml(sx(8, SourceProcessId="10", SourceImage="C:\\Temp\\m.exe", TargetProcessId="20",
                             TargetImage="C:\\Windows\\explorer.exe", StartAddress="0x7FF0"))
    assert ev.kind == "rootkit_behavior" and ev.severity == "suspicious" and ev.pid == 10
    assert "remote thread" in ev.detail and ev.evidence["target_pid"] == 20
    ev = parse_sysmon_xml(sx(8, SourceProcessId="10", SourceImage="C:\\Temp\\m.exe", TargetProcessId="20",
                             TargetImage="C:\\Windows\\System32\\lsass.exe"))
    assert ev.severity == "malicious"


def test_sysmon_10_lsass_access():
    base = dict(SourceProcessId="10", SourceImage="C:\\Users\\bob\\Downloads\\m.exe", TargetProcessId="600",
                TargetImage="C:\\Windows\\system32\\lsass.exe")
    ev = parse_sysmon_xml(sx(10, GrantedAccess="0x1010", **base))
    assert ev.kind == "rootkit_behavior" and ev.severity == "malicious" and "Credential theft" in ev.detail
    assert parse_sysmon_xml(sx(10, GrantedAccess="0x1FFFFF", **base)) is not None
    assert parse_sysmon_xml(sx(10, GrantedAccess="0x1000", **base)) is None            # query only
    trusted = dict(base, SourceImage="C:\\Windows\\System32\\csrss.exe")
    assert parse_sysmon_xml(sx(10, GrantedAccess="0x1010", **trusted)) is None
    other = dict(base, TargetImage="C:\\Windows\\notepad.exe")
    assert parse_sysmon_xml(sx(10, GrantedAccess="0x1010", **other)) is None


def test_sysmon_25_and_bad_input():
    ev = parse_sysmon_xml(sx(25, ProcessId="33", Image="C:\\Temp\\h.exe", Type="Image is replaced"))
    assert ev.kind == "rootkit_behavior" and "tampering" in ev.detail and ev.pid == 33
    assert parse_sysmon_xml(sx(3, Image="x")) is None          # network connect: not mapped
    assert parse_sysmon_xml("<not xml") is None
    assert parse_sysmon_xml("<Event/>") is None


def test_sysmon_xml_without_namespace():
    xml = "<Event><System><EventID>5</EventID></System><EventData><Data Name='ProcessId'>4</Data></EventData></Event>"
    assert parse_sysmon_xml(xml).pid == 4


def test_correlator():
    now = [100.0]
    c = E.Correlator(window=60, clock=lambda: now[0])
    from waregone.sensor.events import SensorEvent as SE
    assert c.process(SE("process_start", 9, 1, "a.exe", "C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe")) == []
    now[0] = 110
    out = c.process(SE("driver_load", 4, None, "evil.sys", "C:\\Users\\bob\\AppData\\Local\\Temp\\evil.sys"))
    assert out[0].kind == "rootkit_behavior" and out[0].severity == "malicious" and out[0].pid == 9
    assert c.process(SE("driver_load", 4, None, "ok.sys", "C:\\Windows\\System32\\drivers\\ok.sys")) == []
    out = c.process(SE("driver_load", 4, None, "v.sys", "C:\\Program Files\\Vendor\\v.sys"))
    assert out[0].severity == "suspicious"
    now[0] = 500
    assert c.process(SE("driver_load", 4, None, "late.sys", "C:\\x\\late.sys")) == []
