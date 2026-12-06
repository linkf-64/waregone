"""Decoy windows: fake user32 on any OS, real Qt helper with the offscreen platform."""
import os
import subprocess
import sys
import threading
import time

import pytest

from waregone.system import decoywin as dw
from waregone.system import names as N


class FakeUser32:
    def __init__(self, fail_create_at=None, raise_in_loop=False):
        self.calls = []
        self.quit = threading.Event()
        self.fail_create_at = fail_create_at
        self.raise_in_loop = raise_in_loop
        self._n = 0

    def DefWindowProcW(self, *a):
        return 0

    def RegisterClassExW(self, wc):
        self.calls.append(("RegisterClassExW", wc._obj.lpszClassName))
        return 1

    def CreateWindowExW(self, ex, cls, title, style, x, y, w, h, *rest):
        self.calls.append(("CreateWindowExW", cls, title, x))
        self._n += 1
        if self.fail_create_at == self._n:
            raise RuntimeError("boom")
        return 1000 + self._n

    def ShowWindow(self, h, cmd):
        self.calls.append(("ShowWindow", h, cmd))

    def GetMessageW(self, *a):
        if self.raise_in_loop:
            raise RuntimeError("loop failed")
        self.quit.wait(5)
        return 0

    def TranslateMessage(self, m):
        pass

    def DispatchMessageW(self, m):
        pass

    def PostThreadMessageW(self, tid, msg, w, l):
        self.calls.append(("PostThreadMessageW", msg))
        self.quit.set()

    def DestroyWindow(self, h):
        self.calls.append(("DestroyWindow", h))

    def UnregisterClassW(self, cls, inst):
        self.calls.append(("UnregisterClassW", cls))


class FakeKernel32:
    def GetModuleHandleW(self, n):
        return 1

    def GetCurrentThreadId(self):
        return 42


def make(user, **kw):
    api = dw.Win32Api(user32=user, kernel32=FakeKernel32())
    return dw.DecoyWindows(platform="win32", api=api, **kw)


def names(calls, what):
    return [c for c in calls if c[0] == what]


def test_windows_path_creates_and_cleans_up():
    u = FakeUser32()
    d = make(u)
    assert d.start()
    assert d.started == [t for _, t in N.WINDOW_DECOYS]
    classes = {c[1] for c in names(u.calls, "RegisterClassExW")}
    assert {"TaskManagerWindow", "PROCEXPL"} <= classes
    assert len(names(u.calls, "RegisterClassExW")) == len(classes)       # one registration per class
    assert len(names(u.calls, "CreateWindowExW")) == len(N.WINDOW_DECOYS)
    assert not names(u.calls, "ShowWindow")                              # hidden by default
    d.stop()
    assert len(names(u.calls, "DestroyWindow")) == len(N.WINDOW_DECOYS)
    assert {c[1] for c in names(u.calls, "UnregisterClassW")} == classes
    assert d.started == []


def test_visible_windows_are_minimized_and_offscreen():
    u = FakeUser32()
    d = make(u, visible=True)
    assert d.start()
    d.stop()
    assert all(c[2] == dw.SW_SHOWMINNOACTIVE for c in names(u.calls, "ShowWindow"))
    assert len(names(u.calls, "ShowWindow")) == len(N.WINDOW_DECOYS)
    assert all(c[3] == dw.OFFSCREEN for c in names(u.calls, "CreateWindowExW"))


def test_cleanup_on_error_while_creating():
    u = FakeUser32(fail_create_at=3)
    d = make(u)
    assert not d.start()
    assert d.error and "boom" in d.error
    assert len(names(u.calls, "DestroyWindow")) == 2        # the two windows made before the error
    assert names(u.calls, "UnregisterClassW")


def test_cleanup_on_error_in_message_loop():
    u = FakeUser32(raise_in_loop=True)
    d = make(u)
    d.start()
    d.stop()
    assert len(names(u.calls, "DestroyWindow")) == len(N.WINDOW_DECOYS)
    assert names(u.calls, "UnregisterClassW")


def test_context_manager_stops_on_exception():
    u = FakeUser32()
    with pytest.raises(KeyError):
        with make(u):
            raise KeyError("x")
    assert names(u.calls, "DestroyWindow")


def test_module_imports_and_win32_api_needs_windows():
    if sys.platform != "win32":
        with pytest.raises(OSError):
            dw.Win32Api()


# --- Linux ------------------------------------------------------------------------------

def test_linux_skips_without_display(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    d = dw.DecoyWindows(platform="linux")
    assert d.start() is False
    assert "no display" in d.error


def test_linux_wayland_only_message(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert "Wayland" in dw.DecoyWindows(platform="linux").available()[1]


def test_helper_requires_matching_args(capsys):
    with pytest.raises(SystemExit):
        dw.main(["--class", "A"])


def test_helper_skips_without_display(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    assert dw.main(["--class", "A", "--title", "B"]) in (dw.EXIT_SKIP, 0) or sys.platform == "win32"


def test_qt_offscreen_helper_smoke():
    pytest.importorskip("PySide6")
    d = dw.DecoyWindows(platform="linux", helper_args=["--platform", "offscreen"],
                        entries=[("gnome-system-monitor", "System Monitor")])
    # the display check is for real X11: bypass it for this smoke test
    d.available = lambda: (True, "")
    try:
        assert d.start(), d.error
        assert d.started == ["System Monitor"]
        procs = list(d._host.procs)
        assert all(p.poll() is None for p in procs)
    finally:
        d.stop()
    assert all(p.poll() is not None for p in procs)
