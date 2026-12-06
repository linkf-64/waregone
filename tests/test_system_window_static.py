"""Static window-based monitor detection."""
from test_detect_samples import build_pe, home  # noqa: F401  (fixture)

from waregone.scanner import Scanner
from waregone.system import antimonitor as am


def total(hits):
    return sum(p for p, _ in hits)


def u16(s):
    return s.encode("utf-16le") + b"\0\0"


def test_findwindow_with_taskmgr_class():
    head = b"MZ..FindWindowW\0user32.dll\0TaskManagerWindow\0"
    hits = am.static_hits(head, "pe")
    assert total(hits) >= 50
    assert any("FindWindow" in w for _, w in hits)


def test_findwindow_with_procexp_class_ascii_and_utf16():
    for blob in (b"FindWindowA\0PROCEXPL\0", b"FindWindowExW\0" + u16("PROCEXPL")):
        hits = am.static_hits(b"MZ" + blob, "pe")
        assert any("PROCEXPL" in w.upper() for _, w in hits), hits


def test_titles_utf16_with_api():
    head = b"MZ" + b"FindWindowW\0" + u16("Task Manager") + u16("Process Explorer") + u16("Process Hacker")
    hits = am.static_hits(head, "pe")
    assert total(hits) >= 20 and any("titles" in w for _, w in hits)


def test_enumwindows_gettext_titles():
    head = b"MZ EnumWindows\0GetWindowTextW\0" + u16("Process Hacker")
    assert any("Lists all windows" in w for _, w in am.static_hits(head, "pe"))


def test_foreground_window_titles():
    head = b"MZ GetForegroundWindow\0GetWindowTextA\0System Informer\0"
    assert any("active window" in w for _, w in am.static_hits(head, "pe"))


def test_weak_class_needs_title():
    assert am.static_hits(b"MZ FindWindowW\0MainWindowClassName\0", "pe") == []
    head = b"MZ FindWindowW\0MainWindowClassName\0Process Hacker\0"
    assert any("mainwindowclassname" in w for _, w in am.static_hits(head, "pe"))


def test_anti_debug_with_monitor_names():
    head = b"MZ CheckRemoteDebuggerPresent\0IsDebuggerPresent\0taskmgr.exe\0procexp.exe\0"
    assert any("anti-analysis" in w for _, w in am.static_hits(head, "pe"))


def test_combinations_raise_score():
    a = b"MZ FindWindowW\0TaskManagerWindow\0"
    b = a + b"EnumWindows\0GetWindowTextW\0Task Manager\0Process Explorer\0Process Hacker\0"
    assert total(am.static_hits(b, "pe")) > total(am.static_hits(a, "pe"))


# --- benign ------------------------------------------------------------------------------

def test_benign_findwindow_normal_class():
    assert am.static_hits(b"MZ FindWindowW\0GetWindowTextW\0EnumWindows\0Notepad\0Chrome_WidgetWin_1\0", "pe") == []


def test_benign_is_debugger_present_only():
    assert am.static_hits(b"MZ IsDebuggerPresent\0KERNEL32.dll\0", "pe") == []


def test_benign_title_strings_without_api():
    assert am.static_hits(b"MZ Press Ctrl+Shift+Esc to open Task Manager or Resource Monitor", "pe") == []


def test_benign_debug_apis_alone():
    assert am.static_hits(b"MZ CheckRemoteDebuggerPresent\0IsDebuggerPresent\0", "pe") == []


def test_benign_findwindow_one_title():
    assert am.static_hits(b"MZ FindWindowW\0Task Manager\0", "pe") == []


def test_elf_and_text_ignored():
    head = b"FindWindowW TaskManagerWindow"
    assert am.static_hits(head, "elf") == [] and am.static_hits(head, "text") == []


def test_scanner_flags_window_checker(home, tmp_path):
    rd = b"\0".join([b"FindWindowW", b"EnumWindows", b"GetWindowTextW", b"TaskManagerWindow", b"PROCEXPL"]) + \
        b"\0" + u16("Process Hacker") + u16("Task Manager")
    f = tmp_path / "evader.exe"
    f.write_bytes(build_pe(sections=((".text", 0x60000020, b"\x90" * 256), (".rdata", 0x40000040, rd))))
    r = Scanner().scan_file(f)
    assert any("window" in x.lower() for x in r.reasons) and r.score >= 50


def test_scanner_benign_findwindow(home, tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(build_pe(sections=((".text", 0x60000020, b"\x90" * 256),
                                     (".rdata", 0x40000040, b"FindWindowW\0Notepad\0")),
                           imports={"user32.dll": ["FindWindowW"]}))
    r = Scanner().scan_file(f)
    assert not any("monitor" in x.lower() for x in r.reasons)
