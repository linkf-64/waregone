"""ctypes structures, constants and pure decoders for the Windows ETW sensor.

Everything here imports and runs on Linux (no windll, no wintypes), so the layouts and the
decoders are tested without Windows. Layouts are for Windows 10/11 x64 (they also follow
the 32-bit rules because ctypes computes the alignment).

Sources: evntrace.h, evntcons.h, evntprov.h, tdh.h from the Windows SDK, as remembered. The
structure sizes have unit tests (tests/test_sensor_windows_structs.py), but they are NOT
verified on a real Windows system.
"""
from __future__ import annotations

import ctypes
import struct
import uuid
from ctypes import (POINTER, Structure, Union, c_int32, c_int64, c_uint8, c_uint16, c_uint32, c_uint64,
                    c_void_p, c_wchar, c_wchar_p)

# --- constants (evntrace.h / evntcons.h) ---
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_CONTROL_STOP = 1
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_RAW_TIMESTAMP = 0x00001000
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_VERBOSE = 5
EVENT_HEADER_FLAG_32_BIT_HEADER = 0x0020
EVENT_HEADER_FLAG_64_BIT_HEADER = 0x0040
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ALREADY_EXISTS = 183
ERROR_MORE_DATA = 234
ERROR_CANCELLED = 1223
ERROR_WMI_INSTANCE_NOT_FOUND = 4201
ERROR_CTX_CLOSE_PENDING = 7007

# Client context 2 = system time (FILETIME) in EVENT_HEADER.TimeStamp.
CLIENT_CONTEXT_SYSTEM_TIME = 2
FILETIME_UNIX_EPOCH = 116444736000000000   # 100 ns ticks between 1601-01-01 and 1970-01-01

MAX_SESSION_NAME = 1024


class GUID(Structure):
    _fields_ = [("Data1", c_uint32), ("Data2", c_uint16), ("Data3", c_uint16), ("Data4", c_uint8 * 8)]

    @classmethod
    def from_string(cls, s: str) -> "GUID":
        u = uuid.UUID(s)
        g = cls()
        g.Data1, g.Data2, g.Data3 = u.time_low, u.time_mid, u.time_hi_version
        for i, b in enumerate(u.bytes[8:]):
            g.Data4[i] = b
        return g

    def __str__(self) -> str:
        return str(uuid.UUID(bytes_le=bytes(self))).lower()


class WNODE_HEADER(Structure):
    _fields_ = [("BufferSize", c_uint32), ("ProviderId", c_uint32), ("HistoricalContext", c_uint64),
                ("TimeStamp", c_int64), ("Guid", GUID), ("ClientContext", c_uint32), ("Flags", c_uint32)]


class EVENT_TRACE_PROPERTIES(Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", c_uint32), ("MinimumBuffers", c_uint32),
                ("MaximumBuffers", c_uint32), ("MaximumFileSize", c_uint32), ("LogFileMode", c_uint32),
                ("FlushTimer", c_uint32), ("EnableFlags", c_uint32), ("AgeLimit", c_int32),
                ("NumberOfBuffers", c_uint32), ("FreeBuffers", c_uint32), ("EventsLost", c_uint32),
                ("BuffersWritten", c_uint32), ("LogBuffersLost", c_uint32), ("RealTimeBuffersLost", c_uint32),
                ("LoggerThreadId", c_void_p), ("LogFileNameOffset", c_uint32), ("LoggerNameOffset", c_uint32)]


def make_trace_properties(session_name: str, buffer_kb: int = 64, min_buffers: int = 4,
                          max_buffers: int = 32, flush_seconds: int = 1):
    """Return (buffer, properties) for StartTraceW / ControlTraceW.

    The buffer holds EVENT_TRACE_PROPERTIES, then the logger name, then room for a log file
    name (unused in real-time mode). `properties` is a view on the start of the buffer.
    """
    name_bytes = (len(session_name) + 1) * 2
    base = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    total = base + name_bytes + 1024 * 2      # logger name + log file name (MAX_PATH-ish wide chars)
    buf = ctypes.create_string_buffer(total)
    props = EVENT_TRACE_PROPERTIES.from_buffer(buf)
    props.Wnode.BufferSize = total
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = CLIENT_CONTEXT_SYSTEM_TIME
    props.BufferSize = buffer_kb
    props.MinimumBuffers = min_buffers
    props.MaximumBuffers = max_buffers
    props.FlushTimer = flush_seconds
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    props.LoggerNameOffset = base
    props.LogFileNameOffset = base + name_bytes
    return buf, props


class EVENT_DESCRIPTOR(Structure):
    _fields_ = [("Id", c_uint16), ("Version", c_uint8), ("Channel", c_uint8), ("Level", c_uint8),
                ("Opcode", c_uint8), ("Task", c_uint16), ("Keyword", c_uint64)]


class EVENT_HEADER(Structure):
    _fields_ = [("Size", c_uint16), ("HeaderType", c_uint16), ("Flags", c_uint16), ("EventProperty", c_uint16),
                ("ThreadId", c_uint32), ("ProcessId", c_uint32), ("TimeStamp", c_int64),
                ("ProviderId", GUID), ("EventDescriptor", EVENT_DESCRIPTOR), ("KernelTime", c_uint32),
                ("UserTime", c_uint32), ("ActivityId", GUID)]


class ETW_BUFFER_CONTEXT(Structure):
    _fields_ = [("ProcessorNumber", c_uint8), ("Alignment", c_uint8), ("LoggerId", c_uint16)]


class EVENT_RECORD(Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", c_uint16), ("UserDataLength", c_uint16), ("ExtendedData", c_void_p),
                ("UserData", c_void_p), ("UserContext", c_void_p)]


class EVENT_TRACE_HEADER(Structure):
    _fields_ = [("Size", c_uint16), ("FieldTypeFlags", c_uint16), ("Version", c_uint32),
                ("ThreadId", c_uint32), ("ProcessId", c_uint32), ("TimeStamp", c_int64), ("Guid", GUID),
                ("KernelTime", c_uint32), ("UserTime", c_uint32)]


class EVENT_TRACE(Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", c_uint32), ("ParentInstanceId", c_uint32),
                ("ParentGuid", GUID), ("MofData", c_void_p), ("MofLength", c_uint32),
                ("ClientContext", c_uint32)]


class SYSTEMTIME(Structure):
    _fields_ = [("wYear", c_uint16), ("wMonth", c_uint16), ("wDayOfWeek", c_uint16), ("wDay", c_uint16),
                ("wHour", c_uint16), ("wMinute", c_uint16), ("wSecond", c_uint16), ("wMilliseconds", c_uint16)]


class TIME_ZONE_INFORMATION(Structure):
    _fields_ = [("Bias", c_int32), ("StandardName", c_uint16 * 32), ("StandardDate", SYSTEMTIME),
                ("StandardBias", c_int32), ("DaylightName", c_uint16 * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", c_int32)]


class TRACE_LOGFILE_HEADER(Structure):
    _fields_ = [("BufferSize", c_uint32), ("Version", c_uint32), ("ProviderVersion", c_uint32),
                ("NumberOfProcessors", c_uint32), ("EndTime", c_int64), ("TimerResolution", c_uint32),
                ("MaximumFileSize", c_uint32), ("LogFileMode", c_uint32), ("BuffersWritten", c_uint32),
                ("LogInstanceGuid", GUID), ("LoggerName", c_wchar_p), ("LogFileName", c_wchar_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", c_int64), ("PerfFreq", c_int64),
                ("StartTime", c_int64), ("ReservedFlags", c_uint32), ("BuffersLost", c_uint32)]


class EVENT_TRACE_LOGFILEW(Structure):
    # BufferCallback / EventRecordCallback are stored as raw pointers; the real API assigns
    # ctypes function pointers with ctypes.cast(..., c_void_p).
    _fields_ = [("LogFileName", c_wchar_p), ("LoggerName", c_wchar_p), ("CurrentTime", c_int64),
                ("BuffersRead", c_uint32), ("ProcessTraceMode", c_uint32), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", c_void_p),
                ("BufferSize", c_uint32), ("Filled", c_uint32), ("EventsLost", c_uint32),
                ("EventRecordCallback", c_void_p), ("IsKernelTrace", c_uint32), ("Context", c_void_p)]


# --- TDH ---
# TRACE_EVENT_INFO header is 112 bytes; EVENT_PROPERTY_INFO elements are 24 bytes each.
TEI_HEADER_SIZE = 112
TEI_OFF_PROPERTY_COUNT = 100
TEI_OFF_TOPLEVEL_COUNT = 104
EPI_SIZE = 24

# TDH_IN_TYPE values (tdh.h)
IN_UNICODESTRING, IN_ANSISTRING, IN_INT8, IN_UINT8, IN_INT16, IN_UINT16, IN_INT32, IN_UINT32 = range(1, 9)
IN_INT64, IN_UINT64, IN_FLOAT, IN_DOUBLE, IN_BOOLEAN, IN_BINARY, IN_GUID, IN_POINTER = range(9, 17)
IN_FILETIME, IN_SYSTEMTIME, IN_SID, IN_HEXINT32, IN_HEXINT64 = 17, 18, 19, 20, 21

_FIXED = {IN_INT8: ("<b", 1), IN_UINT8: ("<B", 1), IN_INT16: ("<h", 2), IN_UINT16: ("<H", 2),
          IN_INT32: ("<i", 4), IN_UINT32: ("<I", 4), IN_INT64: ("<q", 8), IN_UINT64: ("<Q", 8),
          IN_FLOAT: ("<f", 4), IN_DOUBLE: ("<d", 8), IN_BOOLEAN: ("<i", 4), IN_HEXINT32: ("<I", 4),
          IN_HEXINT64: ("<Q", 8), IN_FILETIME: ("<Q", 8)}

# PROPERTY_FLAGS bits that make a property not "flat": struct, param length/count, etc.
PROP_COMPLEX_MASK = 0x1 | 0x2 | 0x4 | 0x8 | 0x10


def parse_trace_event_info(buf: bytes) -> list[tuple[str, int, int, int, int]]:
    """Read a TRACE_EVENT_INFO buffer: [(name, in_type, flags, count, length)] for top-level properties."""
    if len(buf) < TEI_HEADER_SIZE:
        return []
    count = struct.unpack_from("<I", buf, TEI_OFF_TOPLEVEL_COUNT)[0]
    out = []
    for i in range(min(count, 512)):
        off = TEI_HEADER_SIZE + i * EPI_SIZE
        if off + EPI_SIZE > len(buf):
            break
        flags, name_off, in_type, _out, _map = struct.unpack_from("<IIHHI", buf, off)
        cnt, length = struct.unpack_from("<HH", buf, off + 16)
        out.append((read_wstr(buf, name_off), in_type, flags, cnt, length))
    return out


def read_wstr(buf: bytes, offset: int) -> str:
    if not offset or offset >= len(buf):
        return ""
    end = offset
    while end + 1 < len(buf) and buf[end:end + 2] != b"\x00\x00":
        end += 2
    return buf[offset:end].decode("utf-16-le", "replace")


def decode_properties(data: bytes, props, pointer_size: int = 8) -> dict:
    """Decode event user data with a flat property list [(name, in_type, ...)].

    Stops (and returns what it has) at the first property it cannot walk: arrays, structures,
    SIDs, unknown types, or data that is too short. Never raises.
    """
    out: dict = {}
    pos = 0
    for p in props:
        name, in_type = p[0], p[1]
        flags = p[2] if len(p) > 2 else 0
        count = p[3] if len(p) > 3 else 0
        length = p[4] if len(p) > 4 else 0
        if flags & PROP_COMPLEX_MASK or count > 1:
            break
        try:
            if in_type == IN_UNICODESTRING:
                end = pos
                while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
                    end += 2
                if end + 1 >= len(data) and data[end:end + 2] != b"\x00\x00":
                    out[name] = data[pos:end].decode("utf-16-le", "replace")   # unterminated: take the rest
                    break
                out[name] = data[pos:end].decode("utf-16-le", "replace")
                pos = end + 2
            elif in_type == IN_ANSISTRING:
                end = data.find(b"\x00", pos)
                if end < 0:
                    out[name] = data[pos:].decode("latin-1")
                    break
                out[name] = data[pos:end].decode("latin-1")
                pos = end + 1
            elif in_type == IN_POINTER:
                if pos + pointer_size > len(data):
                    break
                out[name] = int.from_bytes(data[pos:pos + pointer_size], "little")
                pos += pointer_size
            elif in_type in _FIXED:
                fmt, size = _FIXED[in_type]
                if pos + size > len(data):
                    break
                v = struct.unpack_from(fmt, data, pos)[0]
                out[name] = bool(v) if in_type == IN_BOOLEAN else v
                pos += size
            elif in_type == IN_GUID:
                if pos + 16 > len(data):
                    break
                out[name] = str(uuid.UUID(bytes_le=bytes(data[pos:pos + 16])))
                pos += 16
            elif in_type == IN_SYSTEMTIME:
                if pos + 16 > len(data):
                    break
                out[name] = struct.unpack_from("<8H", data, pos)
                pos += 16
            elif in_type == IN_BINARY and length:
                if pos + length > len(data):
                    break
                out[name] = bytes(data[pos:pos + length])
                pos += length
            else:
                break
        except (struct.error, ValueError):
            break
    return out


def filetime_to_unix(ft: int) -> float:
    return (ft - FILETIME_UNIX_EPOCH) / 1e7 if ft > FILETIME_UNIX_EPOCH else 0.0
