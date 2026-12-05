"""Generate (never install) autostart definitions for ``waregone watch``."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape


def _systemd_quote(arg: str) -> str:
    if arg and all(c.isalnum() or c in "/._-=:+@%" for c in arg):
        return arg
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def systemd_unit(paths: list[str], extra_args: list[str] | None = None,
                 python: str | None = None) -> str:
    """Return the text of a systemd *user* unit that runs ``waregone watch``."""
    argv = [python or sys.executable, "-m", "waregone", "watch", *paths, *(extra_args or [])]
    cmd = " ".join(_systemd_quote(a) for a in argv)
    return (
        "# Save as ~/.config/systemd/user/waregone-watch.service, then run:\n"
        "#   systemctl --user daemon-reload && systemctl --user enable --now waregone-watch.service\n"
        "[Unit]\n"
        "Description=Waregone real-time ransomware and malware protection\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={cmd}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def task_scheduler_xml(paths: list[str], extra_args: list[str] | None = None,
                       python: str | None = None) -> str:
    """Return a Task Scheduler XML (start at logon) for ``waregone watch``."""
    exe = python or sys.executable
    args = subprocess.list2cmdline(["-m", "waregone", "watch", *paths, *(extra_args or [])])
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<!-- Save as waregone-watch.xml, then run: schtasks /Create /TN WaregoneWatch '
        '/XML waregone-watch.xml -->\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo><Description>Waregone real-time protection</Description>"
        "</RegistrationInfo>\n"
        "  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n"
        "  <Principals><Principal id=\"Author\"><LogonType>InteractiveToken</LogonType>"
        "<RunLevel>LeastPrivilege</RunLevel></Principal></Principals>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
        "    <Enabled>true</Enabled>\n"
        "  </Settings>\n"
        "  <Actions Context=\"Author\"><Exec>\n"
        f"    <Command>{escape(exe)}</Command>\n"
        f"    <Arguments>{escape(args)}</Arguments>\n"
        "  </Exec></Actions>\n"
        "</Task>\n"
    )


def default_paths() -> list[str]:
    """Default watch folder for a service definition: the user's home folder."""
    return [str(Path.home())]
