"""Name tables and helpers for masquerade and anti-monitoring checks.

All names are lower case. Paths are compared in a normalised form: lower case with
"/" separators (see `norm_path`), so the same rules work for Windows paths, Linux
paths and Windows folders mounted on Linux.
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------------------
# Windows system processes: name -> (expected folders under the Windows folder,
#                                    expected parent process names or None, single instance)
# A folder "" means the Windows folder itself (explorer.exe).
# --------------------------------------------------------------------------------------
WINDOWS_SYSTEM: dict[str, tuple[tuple[str, ...], frozenset[str] | None, bool]] = {
    "smss.exe": (("system32",), frozenset({"system", "smss.exe"}), False),
    "csrss.exe": (("system32",), None, False),
    "wininit.exe": (("system32",), None, True),
    "winlogon.exe": (("system32",), None, False),
    "services.exe": (("system32",), frozenset({"wininit.exe"}), True),
    "lsass.exe": (("system32",), frozenset({"wininit.exe"}), True),
    "lsaiso.exe": (("system32",), frozenset({"wininit.exe"}), True),
    "svchost.exe": (("system32", "syswow64"), frozenset({"services.exe", "svchost.exe"}), False),
    "spoolsv.exe": (("system32",), frozenset({"services.exe"}), True),
    "searchindexer.exe": (("system32",), frozenset({"services.exe"}), False),
    "runtimebroker.exe": (("system32",), frozenset({"svchost.exe"}), False),
    "taskhostw.exe": (("system32",), None, False),
    "sihost.exe": (("system32",), None, False),
    "dwm.exe": (("system32",), None, False),
    "fontdrvhost.exe": (("system32",), None, False),
    "ctfmon.exe": (("system32", "syswow64"), None, False),
    "conhost.exe": (("system32",), None, False),
    "dllhost.exe": (("system32", "syswow64"), None, False),
    "wmiprvse.exe": (("system32/wbem", "syswow64/wbem"), None, False),
    "taskmgr.exe": (("system32", "syswow64"), None, False),
    "explorer.exe": (("",), None, False),
    "rundll32.exe": (("system32", "syswow64"), None, False),
    "regsvr32.exe": (("system32", "syswow64"), None, False),
    "cmd.exe": (("system32", "syswow64"), None, False),
    "powershell.exe": (("system32/windowspowershell/v1.0", "syswow64/windowspowershell/v1.0"), None, False),
}

# Folders inside a Windows folder where real copies of system files also live.
WINDOWS_COPY_DIRS = ("winsxs", "servicing", "softwaredistribution", "systemapps")

# Popular applications: name -> path fragments where the real program is installed.
POPULAR_APPS: dict[str, tuple[str, ...]] = {
    "chrome.exe": ("/google/chrome/", "/chromium/"),
    "msedge.exe": ("/microsoft/edge/", "/microsoft/edgecore/", "/microsoft/edgewebview/"),
    "firefox.exe": ("/mozilla firefox/", "/firefox/"),
    "onedrive.exe": ("/microsoft/onedrive/", "/microsoft onedrive/"),
    "teams.exe": ("/microsoft/teams/", "/windowsapps/"),
    "ms-teams.exe": ("/windowsapps/",),
    "outlook.exe": ("/microsoft office/", "/windowsapps/"),
    "winword.exe": ("/microsoft office/",),
    "excel.exe": ("/microsoft office/",),
    "powerpnt.exe": ("/microsoft office/",),
    "acrord32.exe": ("/adobe/",),
    "acrobat.exe": ("/adobe/",),
    "discord.exe": ("/discord/",),
    "slack.exe": ("/slack/", "/windowsapps/"),
    "zoom.exe": ("/zoom/",),
    "spotify.exe": ("/spotify/", "/windowsapps/"),
    "steam.exe": ("/steam/",),
}

# Vendors that malware often claims in its version information.
BIG_VENDORS = ("microsoft", "google", "mozilla", "adobe", "apple", "intel", "nvidia", "oracle")

# Linux daemons that malware often imitates. Real copies live in SYSTEM_BIN_DIRS.
LINUX_DAEMONS = frozenset({
    "sshd", "systemd", "init", "cron", "crond", "atd", "dbus-daemon", "dbus-broker",
    "rsyslogd", "syslogd", "systemd-journald", "systemd-logind", "systemd-udevd", "udevd",
    "systemd-resolved", "systemd-networkd", "networkmanager", "polkitd", "agetty", "login",
    "auditd", "chronyd", "ntpd", "avahi-daemon", "cupsd", "xorg", "xwayland", "gdm",
    "sddm", "lightdm", "bash", "sh", "kthreadd",
})
SYSTEM_BIN_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/lib64/",
                   "/lib64/", "/usr/libexec/", "/usr/local/bin/", "/usr/local/sbin/", "/nix/store/",
                   "/snap/", "/opt/", "/gnu/store/")

# Linux kernel thread names (they have no executable and their parent is kthreadd, PID 2).
KERNEL_THREAD_RX = re.compile(
    r"^\[?(kworker|ksoftirqd|kthreadd|migration|rcu_\w+|watchdog|kswapd\d*|jbd2|kblockd|khugepaged|"
    r"kcompactd\d*|kdevtmpfs|kauditd|oom_reaper|writeback|cpuhp|idle_inject|irq|scsi_\w+|"
    r"kintegrityd|kthrotld|ecryptfs|xfs\w*|btrfs\w*|ext4\w*|card\d+-crtc\d+|nvme\w*)(\b|/|$)",
    re.I)

# Folders where programs should not normally run from.
LINUX_RISKY_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")
LINUX_RISKY_EXCEPT = ("/tmp/.mount_",)           # AppImage mount points
WINDOWS_RISKY_DIRS = ("/appdata/local/temp/", "/windows/temp/", "/users/public/", "/$recycle.bin/",
                      "/downloads/", "/programdata/")

# --------------------------------------------------------------------------------------
# Process-monitoring tools that evasive malware looks for (it pauses or exits while they run).
# --------------------------------------------------------------------------------------
WINDOWS_MONITORS = (
    "taskmgr.exe", "procexp.exe", "procexp64.exe", "procexp64a.exe", "processhacker.exe",
    "systeminformer.exe", "perfmon.exe", "resmon.exe", "procmon.exe", "procmon64.exe",
    "tcpview.exe", "autoruns.exe", "wireshark.exe", "x64dbg.exe", "x32dbg.exe", "ollydbg.exe",
    "ida.exe", "ida64.exe", "processlasso.exe", "anvir.exe", "prockiller.exe",
)
LINUX_MONITORS = ("htop", "btop", "atop", "nmon", "glances", "iotop", "gnome-system-monitor",
                  "ksysguard", "plasma-systemmonitor", "mission-center")
# Names used for the live decoy test.
LINUX_DECOYS = ("htop", "top", "btop", "atop", "nmon", "gnome-system-monitor", "plasma-systemmonitor")
WINDOWS_DECOYS = ("Taskmgr.exe", "procexp64.exe", "ProcessHacker.exe", "perfmon.exe")

# Process-monitor windows: (window class, window title, class status, tool).
# Status "documented": class is widely listed in anti-analysis and malware reports.
# Status "unverified": taken from memory of the tool source code. Not checked on a real
# Windows system and not checked against a web source. Treat as best effort.
WINDOW_MONITORS = (
    ("TaskManagerWindow", "Task Manager", "documented", "Windows Task Manager"),
    ("PROCEXPL", "Process Explorer", "documented", "Sysinternals Process Explorer"),
    ("MainWindowClassName", "Process Hacker", "unverified", "Process Hacker 2.x"),
    ("MainWindowClassName", "System Informer", "unverified", "System Informer"),
    ("ResMon", "Resource Monitor", "unverified", "Windows Resource Monitor"),
)
WINDOW_TITLES = tuple(dict.fromkeys(t for _, t, _, _ in WINDOW_MONITORS))
# Classes of debuggers (used with the debugger checks): OLLYDBG is documented.
WINDOW_CLASSES = tuple(dict.fromkeys(c for c, _, _, _ in WINDOW_MONITORS)) + ("OLLYDBG",)
# A class that other programs could use too: it counts only with a Process Hacker or
# System Informer title.
WEAK_WINDOW_CLASSES = frozenset({"MainWindowClassName", "ResMon"})
# Decoy windows for the live test: (class, title).
WINDOW_DECOYS = tuple((c, t) for c, t, _, _ in WINDOW_MONITORS)
# Linux: (WM_CLASS, title). Linux malware rarely checks windows. Best effort.
LINUX_WINDOW_DECOYS = (("gnome-system-monitor", "System Monitor"),
                       ("plasma-systemmonitor", "System Monitor"),
                       ("ksysguard", "KSysGuard"))

RLO = "‮"   # right-to-left override: makes "exe.jpg" display as "gpj.exe"
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "$": "s", "3": "e",
                            "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
                            "х": "x", "і": "l", "ӏ": "l"})
# Real program names that are one edit away from a protected name.
TYPO_EXCEPTIONS = frozenset({"service.exe", "spoolss.exe", "iexplore.exe", "conhost.exe", "chromium.exe",
                             "msedge_proxy.exe", "svchost.exe"})
TYPO_TARGETS = tuple(n for n in WINDOWS_SYSTEM if n not in {"cmd.exe"}) + (
    "chrome.exe", "msedge.exe", "firefox.exe", "onedrive.exe", "outlook.exe")


def norm_path(p: str) -> str:
    """Lower case, "/" separators, no Windows device prefix (\\\\?\\, \\??\\)."""
    s = str(p).replace("\\", "/").lower()
    for pre in ("//?/", "/??/", "//./"):
        if s.startswith(pre):
            s = s[len(pre):]
    return s


def windows_dir_ok(path: str, expected: tuple[str, ...]) -> bool:
    """True if `path` is in one of the `expected` folders of a Windows folder (any drive or
    mount point), or in a folder that holds real copies of system files (WinSxS ...)."""
    s = norm_path(path)
    s = s.replace("/systemroot/", "/windows/")
    if s.startswith("systemroot/"):
        s = "/windows/" + s[len("systemroot/"):]
    m = re.search(r"/windows(\.old)?/(.*)$", s)
    if not m:
        return False
    rest = m.group(2)
    folder = rest.rsplit("/", 1)[0] if "/" in rest else ""
    if any(rest.startswith(d + "/") for d in WINDOWS_COPY_DIRS):
        return True
    return folder in expected


def _dl1(a: str, b: str) -> bool:
    """True if the Damerau-Levenshtein distance between a and b is exactly 1."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    for i in range(len(b)):
        if a == b[:i] + b[i + 1:]:
            return True
    return False


def imitates(name: str) -> str | None:
    """Return the protected program name that `name` imitates, or None.

    Matches homoglyph tricks of any length ("svch0st.exe", "isass.exe") and one-letter
    typos for names of 6 or more letters ("scvhost.exe", "svchosts.exe").
    """
    n = name.lower()
    if n in TYPO_EXCEPTIONS or n in WINDOWS_SYSTEM or n in POPULAR_APPS:
        return None
    if not n.endswith((".exe", ".scr", ".com")):
        return None
    stem = n.rsplit(".", 1)[0]
    mapped = stem.translate(HOMOGLYPHS)
    for t in TYPO_TARGETS:
        ts = t.rsplit(".", 1)[0]
        if mapped == ts.translate(HOMOGLYPHS) and stem != ts:
            return t
        if len(ts) >= 6 and _dl1(stem, ts):
            return t
    return None
