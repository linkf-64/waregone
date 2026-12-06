"""Decoy windows that look like process-monitor windows.

Some malware does not look for a process name. It calls FindWindow with the class
"TaskManagerWindow" (or a title such as "Task Manager") and pauses when the window exists.
This module creates harmless top-level windows with these classes and titles.

* Windows: ctypes only. A thread makes the windows, runs a message loop, and destroys the
  windows (DestroyWindow, UnregisterClassW) when it stops. UNTESTED on real Windows: the
  tests use a fake user32 object.
* Linux: optional. A helper process makes an X11 window with a WM_CLASS and title of a
  system monitor (PySide6 needed). It is skipped when there is no X11 display
  (Wayland-only or no display). Linux malware rarely checks windows.

Host modes:

* "thread": the windows belong to the waregone process. Simple. A check of the window
  owner (GetWindowThreadProcessId) shows python.exe, not Taskmgr.exe.
* "process": a helper process `python -I -m waregone.system.decoywin` owns the windows. The
  windows then do not belong to the scanner process. The helper process is still named
  python, not Taskmgr.exe. To get both (window and process name) use the process decoys
  of `antimonitor.probe` together with the windows.

The helper stops when its standard input closes, so it ends too when the parent dies.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import subprocess
import sys
import threading
from collections.abc import Sequence

from . import names as N

Entry = tuple[str, str]       # (window class, window title)

WM_QUIT = 0x0012
WS_OVERLAPPEDWINDOW = 0x00CF0000
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000
SW_SHOWMINNOACTIVE = 7
OFFSCREEN = -32000
EXIT_SKIP = 3


class _WNDCLASSEXW(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("style", ctypes.c_uint), ("lpfnWndProc", ctypes.c_void_p),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", ctypes.c_void_p),
                ("hIcon", ctypes.c_void_p), ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", ctypes.c_wchar_p), ("lpszClassName", ctypes.c_wchar_p),
                ("hIconSm", ctypes.c_void_p)]


class _MSG(ctypes.Structure):
    _fields_ = [("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint), ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t), ("time", ctypes.c_uint), ("ptx", ctypes.c_long),
                ("pty", ctypes.c_long)]


_WNDPROC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)


class Win32Api:
    """user32 and kernel32. Tests give a fake object with the same attributes."""

    def __init__(self, user32=None, kernel32=None):
        if user32 is None:
            if sys.platform != "win32":
                raise OSError("Win32 windows need Windows")
            user32 = ctypes.WinDLL("user32", use_last_error=True)       # type: ignore[attr-defined]
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
            self._declare(user32, kernel32)
        self.user32, self.kernel32 = user32, kernel32

    @staticmethod
    def _declare(u, k) -> None:
        vp, ui, sz, ss = ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t
        u.DefWindowProcW.argtypes, u.DefWindowProcW.restype = [vp, ui, sz, ss], ss
        u.RegisterClassExW.argtypes, u.RegisterClassExW.restype = [ctypes.c_void_p], ctypes.c_ushort
        u.UnregisterClassW.argtypes, u.UnregisterClassW.restype = [ctypes.c_wchar_p, vp], ctypes.c_int
        u.CreateWindowExW.argtypes = [ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint,
                                      ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, vp, vp, vp, vp]
        u.CreateWindowExW.restype = vp
        u.DestroyWindow.argtypes, u.DestroyWindow.restype = [vp], ctypes.c_int
        u.ShowWindow.argtypes, u.ShowWindow.restype = [vp, ctypes.c_int], ctypes.c_int
        u.GetMessageW.argtypes, u.GetMessageW.restype = [ctypes.c_void_p, vp, ui, ui], ctypes.c_int
        u.TranslateMessage.argtypes = [ctypes.c_void_p]
        u.DispatchMessageW.argtypes, u.DispatchMessageW.restype = [ctypes.c_void_p], ss
        u.PostThreadMessageW.argtypes, u.PostThreadMessageW.restype = [ctypes.c_uint, ui, sz, ss], ctypes.c_int
        k.GetModuleHandleW.argtypes, k.GetModuleHandleW.restype = [ctypes.c_wchar_p], vp
        k.GetCurrentThreadId.restype = ctypes.c_uint


class _Win32Host:
    """Windows in one thread with a message loop. All calls (create, destroy) run in that thread."""

    def __init__(self, entries: Sequence[Entry], visible: bool, api: Win32Api, timeout: float = 5.0):
        self.entries, self.visible, self.api, self.timeout = list(entries), visible, api, timeout
        self.started: list[str] = []
        self.error = ""
        self._ready = threading.Event()
        self._tid = 0
        self._thread: threading.Thread | None = None
        self._proc = _WNDPROC(self._wndproc)    # keep a reference: the callback must live as long as the classes

    def _wndproc(self, hwnd, msg, wparam, lparam):
        return self.api.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def start(self) -> bool:
        self._thread = threading.Thread(target=self._run, name="waregone-decoywin", daemon=True)
        self._thread.start()
        if not self._ready.wait(self.timeout):
            self.error = self.error or "The window thread did not start in time."
        if not self.started:
            self.stop()
        return bool(self.started)

    def _run(self) -> None:
        u, k = self.api.user32, self.api.kernel32
        classes: list[str] = []
        hwnds: list = []
        try:
            hinst = k.GetModuleHandleW(None)
            for cls in dict.fromkeys(c for c, _ in self.entries):
                wc = _WNDCLASSEXW()
                wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
                wc.lpfnWndProc = ctypes.cast(self._proc, ctypes.c_void_p).value
                wc.hInstance = hinst
                wc.lpszClassName = cls
                if u.RegisterClassExW(ctypes.byref(wc)):
                    classes.append(cls)
                # else: the class may exist already (ERROR_CLASS_ALREADY_EXISTS). Try the window anyway.
            for cls, title in self.entries:
                x = y = OFFSCREEN if self.visible else 0
                hwnd = u.CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, cls, title, WS_OVERLAPPEDWINDOW,
                                         x, y, 200, 100, None, None, hinst, None)
                if not hwnd:
                    continue
                hwnds.append(hwnd)
                if self.visible:
                    u.ShowWindow(hwnd, SW_SHOWMINNOACTIVE)
                self.started.append(title)
            self._tid = k.GetCurrentThreadId()
            self._ready.set()
            msg = _MSG()
            while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                u.TranslateMessage(ctypes.byref(msg))
                u.DispatchMessageW(ctypes.byref(msg))
        except Exception as e:      # noqa: BLE001 - report and clean up
            self.error = f"{type(e).__name__}: {e}"
            self.started = []
        finally:
            for h in hwnds:
                try:
                    u.DestroyWindow(h)
                except Exception:   # noqa: BLE001
                    pass
            for cls in classes:
                try:
                    u.UnregisterClassW(cls, k.GetModuleHandleW(None))
                except Exception:   # noqa: BLE001
                    pass
            self._ready.set()

    def stop(self) -> None:
        t = self._thread
        if t is None:
            return
        if t.is_alive() and self._tid:
            try:
                self.api.user32.PostThreadMessageW(self._tid, WM_QUIT, 0, 0)
            except Exception:       # noqa: BLE001
                pass
        t.join(timeout=5)
        self._thread = None
        self.started = []


class _ProcessHost:
    """One or more helper processes (`python -I -m waregone.system.decoywin`)."""

    def __init__(self, entries: Sequence[Entry], visible: bool, per_window: bool, timeout: float = 15.0,
                 extra_args: Sequence[str] = ()):
        groups = [[e] for e in entries] if per_window else [list(entries)]
        self.groups, self.visible, self.timeout, self.extra = groups, visible, timeout, list(extra_args)
        self.procs: list[subprocess.Popen] = []
        self.started: list[str] = []
        self.error = ""

    def _cmd(self, group: Sequence[Entry]) -> list[str]:
        # Same as `python -I -m waregone.system.decoywin`, but it also works when waregone is not
        # installed: -I ignores PYTHONPATH, so the code adds the package folder itself.
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        cmd = [sys.executable, "-I", "-c",
               "import sys; sys.path.insert(0, sys.argv.pop(1)); "
               "from waregone.system.decoywin import main; sys.exit(main())", root]
        for c, t in group:
            cmd += ["--class", c, "--title", t]
        if self.visible:
            cmd.append("--visible")
        return cmd + self.extra

    def start(self) -> bool:
        env = dict(os.environ)
        flags = 0x08000000 if sys.platform == "win32" else 0     # CREATE_NO_WINDOW
        for g in self.groups:
            try:
                p = subprocess.Popen(self._cmd(g), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env, text=True, creationflags=flags)
            except OSError as e:
                self.error = str(e)
                continue
            self.procs.append(p)
            ok = self._wait_ready(p)
            if ok:
                self.started += [t for _, t in g]
            else:
                self._kill(p)
                self.procs.remove(p)
        return bool(self.started)

    def _wait_ready(self, p: subprocess.Popen) -> bool:
        result: list[str] = []
        t = threading.Thread(target=lambda: result.append(p.stdout.readline()), daemon=True)  # type: ignore[union-attr]
        t.start()
        t.join(self.timeout)
        line = result[0] if result else ""
        if line.startswith("READY"):
            return True
        if not line:
            try:
                p.wait(timeout=1)
                err = (p.stderr.read() or "").strip()    # type: ignore[union-attr]
            except Exception:       # noqa: BLE001
                err = ""
            self.error = err.replace("SKIP: ", "") or "The window helper did not start."
        return False

    @staticmethod
    def _kill(p: subprocess.Popen) -> None:
        try:
            if p.stdin:
                p.stdin.close()
        except Exception:           # noqa: BLE001
            pass
        try:
            p.wait(timeout=3)
        except Exception:           # noqa: BLE001
            try:
                p.kill()
                p.wait(timeout=3)
            except Exception:       # noqa: BLE001
                pass
        for f in (p.stdout, p.stderr):
            try:
                if f:
                    f.close()
            except Exception:       # noqa: BLE001
                pass

    def stop(self) -> None:
        for p in self.procs:
            self._kill(p)
        self.procs.clear()
        self.started = []


class DecoyWindows:
    """Start and stop decoy monitor windows. Safe to use as a context manager.

    visible=False: hidden windows (FindWindow finds them). visible=True: windows that are
    shown (IsWindowVisible is true) but small, minimized and off-screen.
    host: "thread", "process" or "auto" (Windows: thread, Linux: one helper per window).
    """

    def __init__(self, visible: bool = False, host: str = "auto", entries: Sequence[Entry] | None = None,
                 api: Win32Api | None = None, platform: str | None = None,
                 helper_args: Sequence[str] = ()):
        self.visible, self.api, self.helper_args = visible, api, list(helper_args)
        self.platform = platform or sys.platform
        self.entries: list[Entry] = list(entries if entries is not None else (
            N.WINDOW_DECOYS if self.platform == "win32" else N.LINUX_WINDOW_DECOYS))
        self.host_mode = ("thread" if self.platform == "win32" else "process") if host == "auto" else host
        self.started: list[str] = []
        self.error = ""
        self._host: _Win32Host | _ProcessHost | None = None

    def available(self) -> tuple[bool, str]:
        if self.platform == "win32":
            return True, ""
        return _linux_display_check()

    def start(self) -> bool:
        self.stop()
        if self.platform == "win32":
            if self.host_mode == "process":
                self._host = _ProcessHost(self.entries, self.visible, per_window=False, extra_args=self.helper_args)
            else:
                try:
                    self._host = _Win32Host(self.entries, self.visible, self.api or Win32Api())
                except OSError as e:
                    self.error = str(e)
                    return False
        else:
            ok, why = self.available()
            if not ok:
                self.error = why
                return False
            self._host = _ProcessHost(self.entries, self.visible, per_window=True, extra_args=self.helper_args)
        try:
            ok = self._host.start()
        except BaseException:
            self.stop()
            raise
        self.started, self.error = list(self._host.started), self._host.error or self.error
        return ok

    def stop(self) -> None:
        h, self._host = self._host, None
        if h is not None:
            h.stop()
        self.started = []

    cleanup = stop

    def __enter__(self) -> "DecoyWindows":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


# --------------------------------------------------------------------------------------
# Linux helper (X11 window with PySide6) and command line
# --------------------------------------------------------------------------------------

def _linux_display_check() -> tuple[bool, str]:
    if sys.platform == "win32":
        return True, ""
    if not os.environ.get("DISPLAY"):
        wl = os.environ.get("WAYLAND_DISPLAY")
        return False, ("Wayland without XWayland: no X11 display for decoy windows" if wl
                       else "no display: decoy windows skipped")
    try:
        import importlib.util
        if importlib.util.find_spec("PySide6") is None:
            return False, "PySide6 is not installed: decoy windows skipped"
    except Exception:       # noqa: BLE001
        return False, "PySide6 is not installed: decoy windows skipped"
    return True, ""


def _wait_stdin_eof(stop: threading.Event, seconds: float) -> None:
    def reader() -> None:
        try:
            while sys.stdin.read(1):
                pass
        except Exception:   # noqa: BLE001
            pass
        stop.set()
    threading.Thread(target=reader, daemon=True).start()
    stop.wait(seconds)


def _run_qt(entries: Sequence[Entry], visible: bool, platform: str | None, seconds: float) -> int:
    if platform is None:
        ok, why = _linux_display_check()
        if not ok:
            print("SKIP: " + why, file=sys.stderr)
            return EXIT_SKIP
        platform = "xcb"
    os.environ["QT_QPA_PLATFORM"] = platform
    try:
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QApplication, QWidget
    except ImportError:
        print("SKIP: PySide6 is not installed", file=sys.stderr)
        return EXIT_SKIP
    cls, _title = entries[0]
    app = QApplication([cls])
    app.setApplicationName(cls)         # Qt on X11 uses the application name for WM_CLASS
    widgets = []
    stop = threading.Event()
    try:
        for _c, title in entries:
            w = QWidget()
            w.setWindowTitle(title)
            w.resize(200, 100)
            if visible:
                w.move(OFFSCREEN, OFFSCREEN)
                w.showMinimized()
            else:
                w.winId()               # make the native window, but do not map it
            widgets.append(w)
        print(f"READY {len(widgets)}", flush=True)
        threading.Thread(target=_wait_stdin_eof, args=(stop, seconds), daemon=True).start()
        timer = QTimer()
        timer.timeout.connect(lambda: app.quit() if stop.is_set() else None)
        timer.start(200)
        app.exec()
    finally:
        for w in widgets:
            w.close()
            w.deleteLater()
    return 0


def _run_win(entries: Sequence[Entry], visible: bool, seconds: float) -> int:
    try:
        host = _Win32Host(entries, visible, Win32Api())
    except OSError as e:
        print("SKIP: " + str(e), file=sys.stderr)
        return EXIT_SKIP
    try:
        if not host.start():
            print("SKIP: " + (host.error or "no window made"), file=sys.stderr)
            return EXIT_SKIP
        print(f"READY {len(host.started)}", flush=True)
        _wait_stdin_eof(threading.Event(), seconds)
    finally:
        host.stop()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -I -m waregone.system.decoywin",
                                 description="Host harmless decoy process-monitor windows.")
    ap.add_argument("--class", dest="classes", action="append", default=[], help="window class (repeat)")
    ap.add_argument("--title", dest="titles", action="append", default=[], help="window title (repeat)")
    ap.add_argument("--visible", action="store_true", help="show small off-screen minimized windows")
    ap.add_argument("--seconds", type=float, default=900.0, help="stop after this time (safety limit)")
    ap.add_argument("--platform", default=None, help="Qt platform (test option, for example offscreen)")
    a = ap.parse_args(argv)
    if not a.classes or len(a.classes) != len(a.titles):
        ap.error("give the same number of --class and --title")
    entries = list(zip(a.classes, a.titles))
    try:
        if sys.platform == "win32":
            return _run_win(entries, a.visible, a.seconds)
        return _run_qt(entries, a.visible, a.platform, a.seconds)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
