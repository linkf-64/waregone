"""Safety rules: protected and own processes are never touched."""
import os
import subprocess
import sys
import time

import pytest

from waregone.realtime import safety

psutil = pytest.importorskip("psutil")


def test_reserved_and_own_pids_are_protected():
    assert safety.protected_reason(0)
    assert safety.protected_reason(1)
    assert safety.protected_reason(os.getpid())
    assert safety.protected_reason(os.getppid())


@pytest.mark.parametrize("name", ["lsass.exe", "SVCHOST.EXE", "System", "explorer.exe", "csrss.exe",
                                  "sshd", "systemd", "kthreadd", "Xorg", "gnome-shell",
                                  "plasmashell", "dbus-daemon", "kwin_wayland", "systemd-logind"])
def test_protected_names(name):
    assert safety.protected_reason(999_999, name)


@pytest.mark.parametrize("mode", ["suspend", "kill"])
def test_respond_refuses_protected(mode):
    for pid, name in ((os.getpid(), None), (os.getppid(), None), (1, "init"), (0, None),
                      (999_999, "lsass.exe")):
        action, note = safety.respond(pid, mode, name)
        assert action == "alerted" and note


def test_alert_mode_never_acts():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert safety.respond(child.pid, "alert")[0] == "alerted"
        assert psutil.Process(child.pid).status() != psutil.STATUS_STOPPED
    finally:
        child.kill()
        child.wait()


def test_suspend_and_kill_harmless_child():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        time.sleep(0.2)
        assert safety.respond(child.pid, "suspend")[0] == "process_suspended"
        end = time.time() + 5
        while psutil.Process(child.pid).status() != psutil.STATUS_STOPPED and time.time() < end:
            time.sleep(0.02)
        assert psutil.Process(child.pid).status() == psutil.STATUS_STOPPED
        assert safety.respond(child.pid, "kill")[0] == "process_killed"
        assert child.wait(timeout=5) is not None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
