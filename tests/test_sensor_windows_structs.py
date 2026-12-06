"""ETW ctypes layouts, TDH decoding and device path conversion (pure, run on Linux)."""
import ctypes
import struct

import pytest

from waregone.sensor import windows_structs as W
from waregone.sensor.windows_ntpath import DeviceMap, build_device_table, nt_to_dos

X64 = ctypes.sizeof(ctypes.c_void_p) == 8


@pytest.mark.skipif(not X64, reason="x64 sizes")
def test_struct_sizes_x64():
    assert ctypes.sizeof(W.GUID) == 16
    assert ctypes.sizeof(W.WNODE_HEADER) == 48
    assert ctypes.sizeof(W.EVENT_TRACE_PROPERTIES) == 120
    assert ctypes.sizeof(W.EVENT_DESCRIPTOR) == 16
    assert ctypes.sizeof(W.EVENT_HEADER) == 80
    assert ctypes.sizeof(W.EVENT_RECORD) == 112
    assert ctypes.sizeof(W.EVENT_TRACE) == 88
    assert ctypes.sizeof(W.TIME_ZONE_INFORMATION) == 172
    assert ctypes.sizeof(W.TRACE_LOGFILE_HEADER) == 280
    assert ctypes.sizeof(W.EVENT_TRACE_LOGFILEW) == 448


@pytest.mark.skipif(not X64, reason="x64 offsets")
def test_struct_offsets_x64():
    assert W.EVENT_TRACE_PROPERTIES.LogFileMode.offset == 64
    assert W.EVENT_TRACE_PROPERTIES.LoggerThreadId.offset == 104
    assert W.EVENT_TRACE_PROPERTIES.LoggerNameOffset.offset == 116
    assert W.EVENT_HEADER.ProcessId.offset == 12
    assert W.EVENT_HEADER.EventDescriptor.offset == 40
    assert W.EVENT_RECORD.UserDataLength.offset == 86
    assert W.EVENT_RECORD.UserData.offset == 96
    assert W.EVENT_TRACE_LOGFILEW.ProcessTraceMode.offset == 28
    assert W.EVENT_TRACE_LOGFILEW.EventRecordCallback.offset == 424


def test_trace_properties_layout():
    buf, p = W.make_trace_properties("WaregoneKernelSensor")
    assert p.Wnode.BufferSize == len(buf)
    assert p.LoggerNameOffset == ctypes.sizeof(W.EVENT_TRACE_PROPERTIES)
    assert p.LogFileNameOffset == p.LoggerNameOffset + (len("WaregoneKernelSensor") + 1) * 2
    assert p.LogFileNameOffset < len(buf)
    assert p.LogFileMode & W.EVENT_TRACE_REAL_TIME_MODE
    assert p.Wnode.Flags == W.WNODE_FLAG_TRACED_GUID


def test_guid_roundtrip():
    g = W.GUID.from_string("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716")
    assert str(g) == "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"
    assert g.Data1 == 0x22FB2CD6 and g.Data4[0] == 0xA0
    assert bytes(g)[:4] == bytes.fromhex("d62cfb22")        # little endian


def u(s):
    return s.encode("utf-16-le") + b"\0\0"


def test_decode_properties_types():
    data = struct.pack("<I", 4242) + struct.pack("<Q", 133000000000000000) + struct.pack("<I", 100) + \
        u("\\Device\\HarddiskVolume3\\x.exe") + b"abc\0" + struct.pack("<Q", 0x7FF600000000)
    props = [("ProcessID", W.IN_UINT32), ("CreateTime", W.IN_FILETIME), ("ParentProcessID", W.IN_UINT32),
             ("ImageName", W.IN_UNICODESTRING), ("Ansi", W.IN_ANSISTRING), ("Base", W.IN_POINTER)]
    d = W.decode_properties(data, props)
    assert d["ProcessID"] == 4242 and d["ParentProcessID"] == 100
    assert d["ImageName"].endswith("x.exe") and d["Ansi"] == "abc" and d["Base"] == 0x7FF600000000


def test_decode_properties_truncated_and_complex():
    d = W.decode_properties(struct.pack("<I", 7) + b"\x01", [("A", W.IN_UINT32), ("B", W.IN_UINT32), ("C", W.IN_UINT32)])
    assert d == {"A": 7}
    d = W.decode_properties(struct.pack("<II", 1, 2), [("A", W.IN_UINT32), ("S", W.IN_SID), ("B", W.IN_UINT32)])
    assert d == {"A": 1}
    assert W.decode_properties(b"", [("A", W.IN_UINT32)]) == {}
    d = W.decode_properties(struct.pack("<II", 1, 2), [("A", W.IN_UINT32, 0x1), ("B", W.IN_UINT32)])
    assert d == {}


def test_parse_trace_event_info():
    names = ["ProcessID", "ImageName"]
    n = len(names)
    hdr = bytearray(W.TEI_HEADER_SIZE + n * W.EPI_SIZE)
    struct.pack_into("<I", hdr, W.TEI_OFF_PROPERTY_COUNT, n)
    struct.pack_into("<I", hdr, W.TEI_OFF_TOPLEVEL_COUNT, n)
    tail = bytearray()
    for i, (nm, it) in enumerate(zip(names, (W.IN_UINT32, W.IN_UNICODESTRING))):
        off = len(hdr) + len(tail)
        tail += nm.encode("utf-16-le") + b"\0\0"
        struct.pack_into("<IIHHI", hdr, W.TEI_HEADER_SIZE + i * W.EPI_SIZE, 0, off, it, 0, 0)
    out = W.parse_trace_event_info(bytes(hdr + tail))
    assert [(o[0], o[1]) for o in out] == [("ProcessID", W.IN_UINT32), ("ImageName", W.IN_UNICODESTRING)]
    assert W.parse_trace_event_info(b"short") == []


def test_filetime():
    assert W.filetime_to_unix(W.FILETIME_UNIX_EPOCH + 10_000_000) == 1.0
    assert W.filetime_to_unix(0) == 0.0


TABLE_QUERY = {"C:": "\\Device\\HarddiskVolume3", "D:": "\\Device\\HarddiskVolume12", "E:": "\\Device\\CdRom0"}


def test_device_table_and_conversion():
    t = build_device_table(TABLE_QUERY.get)
    assert t["\\device\\harddiskvolume3"] == "C:"
    assert nt_to_dos("\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe", t) == "C:\\Windows\\System32\\cmd.exe"
    # volume 12 must not match volume 1 or 3 by prefix
    assert nt_to_dos("\\Device\\HarddiskVolume12\\a.sys", t) == "D:\\a.sys"
    assert nt_to_dos("\\device\\harddiskvolume3", t) == "C:"
    assert nt_to_dos("\\??\\C:\\x\\y.sys", t) == "C:\\x\\y.sys"
    assert nt_to_dos("\\SystemRoot\\System32\\drivers\\a.sys", t, "C:\\Windows") == "C:\\Windows\\System32\\drivers\\a.sys"
    assert nt_to_dos("\\Device\\Unknown\\z", t) == "\\Device\\Unknown\\z"
    assert nt_to_dos("", t) == ""


def test_device_map_reloads_once():
    state = {"vol": {"C:": "\\Device\\HarddiskVolume3"}}
    calls = []

    def q(d):
        calls.append(d)
        return state["vol"].get(d)
    m = DeviceMap(q)
    state["vol"]["F:"] = "\\Device\\HarddiskVolume9"
    assert m.convert("\\Device\\HarddiskVolume9\\u.exe") == "F:\\u.exe"
    n = len(calls)
    assert m.convert("\\Device\\HarddiskVolume77\\u.exe") == "\\Device\\HarddiskVolume77\\u.exe"
    m.convert("\\Device\\HarddiskVolume77\\v.exe")
    assert len(calls) == n + 26          # one reload for the unknown volume, not two
