"""Masquerade checks: static (files) and live (process snapshots)."""
from test_detect_samples import build_pe, home  # noqa: F401  (fixture)

from waregone.scanner import Scanner
from waregone.system import names as N
from waregone.system.masquerade import ProcInfo, check_processes, file_hits


# --- names ------------------------------------------------------------------------------

def test_imitates_homoglyphs_and_typos():
    assert N.imitates("svch0st.exe") == "svchost.exe"
    assert N.imitates("scvhost.exe") == "svchost.exe"
    assert N.imitates("svchosts.exe") == "svchost.exe"
    assert N.imitates("isass.exe") == "lsass.exe"
    assert N.imitates("1sass.exe") == "lsass.exe"
    assert N.imitates("expl0rer.exe") == "explorer.exe"
    assert N.imitates("chr0me.exe") == "chrome.exe"
    assert N.imitates("svch\u043est.exe") == "svchost.exe"      # Cyrillic "o"


def test_imitates_ignores_real_names():
    for n in ("svchost.exe", "lsass.exe", "iexplore.exe", "spoolss.exe", "service.exe", "notepad.exe",
              "conhost.exe", "chrome.exe", "stream.exe", "svchost.dll", "setup.exe"):
        assert N.imitates(n) is None, n


def test_windows_dir_ok():
    ok = N.windows_dir_ok
    assert ok(r"C:\Windows\System32\svchost.exe", ("system32", "syswow64"))
    assert ok(r"\SystemRoot\System32\smss.exe", ("system32",))
    assert ok("/mnt/c/Windows/SysWOW64/svchost.exe", ("system32", "syswow64"))
    assert ok(r"D:\Windows.old\System32\lsass.exe", ("system32",))
    assert ok(r"C:\Windows\WinSxS\amd64_x\svchost.exe", ("system32",))
    assert ok(r"C:\Windows\explorer.exe", ("",))
    assert not ok(r"C:\Users\bob\AppData\Roaming\svchost.exe", ("system32",))
    assert not ok(r"C:\Windows\Temp\svchost.exe", ("system32",))
    assert not ok(r"C:\Windows\System32\Tasks\lsass.exe", ("system32",))


# --- static -----------------------------------------------------------------------------

def reasons(hits):
    return " | ".join(h[1] for h in hits)


def test_file_hits_system_name_in_wrong_folder():
    h = file_hits("svchost.exe", r"C:\Users\bob\AppData\svchost.exe", "pe", {})
    assert sum(p for p, _ in h) >= 45 and "Windows system file" in reasons(h)
    assert file_hits("svchost.exe", r"C:\Windows\System32\svchost.exe", "pe", {}) == []
    assert file_hits("svchost.exe", "/home/u/notes/svchost.exe", "text", {}) == []   # not a PE


def test_file_hits_version_info_mismatch():
    vi = {"CompanyName": "Microsoft Corporation", "OriginalFilename": "notepad.exe"}
    h = file_hits("invoice.exe", "/dl/invoice.exe", "pe", {"version_info": vi, "authenticode": "absent"})
    assert sum(p for p, _ in h) >= 40 and "claims Microsoft" in reasons(h)
    # Same mismatch but signed: small weight only (renamed genuine files are common).
    h2 = file_hits("invoice.exe", "/dl/invoice.exe", "pe",
                   {"version_info": vi, "authenticode": "present (not verified)"})
    assert sum(p for p, _ in h2) == 10
    # Unknown vendor: not checked.
    vi3 = {"CompanyName": "Tiny Tools Ltd", "OriginalFilename": "tool.exe"}
    assert file_hits("x.exe", "/dl/x.exe", "pe", {"version_info": vi3}) == []


def test_file_hits_system_name_with_foreign_vendor():
    vi = {"CompanyName": "Acme", "OriginalFilename": "lsass.exe"}
    h = file_hits("lsass.exe", r"C:\Windows\System32\lsass.exe", "pe", {"version_info": vi})
    assert "version info says Acme" in reasons(h)


def test_file_hits_rlo_and_spaces():
    assert sum(p for p, _ in file_hits("invoice\u202egpj.exe", "/x", "binary", {})) >= 60
    assert file_hits("photo.jpg          .exe", "/x", "pe", {})[0][0] == 40


def test_scanner_flags_masquerading_pe(home, tmp_path):
    d = tmp_path / "AppData"
    d.mkdir()
    fake = d / "svch0st.exe"
    fake.write_bytes(build_pe())
    r = Scanner().scan_file(fake)
    assert any("imitates svchost.exe" in x for x in r.reasons)
    real_dir = tmp_path / "Windows" / "System32"
    real_dir.mkdir(parents=True)
    ok = real_dir / "svchost.exe"
    ok.write_bytes(build_pe())
    assert not any("Windows system file" in x for x in Scanner().scan_file(ok).reasons)


# --- live: Windows ----------------------------------------------------------------------

W = r"C:\Windows\System32"


def _win(*procs):
    by = {p.pid: p for p in procs}
    for p in procs:
        if p.ppid in by:
            p.parent_name = by[p.ppid].name
    return check_processes(list(procs), platform="windows")


def test_windows_clean_tree_has_no_findings():
    procs = [ProcInfo(4, 0, "System"), ProcInfo(500, 4, "wininit.exe", W + r"\wininit.exe"),
             ProcInfo(600, 500, "services.exe", W + r"\services.exe"),
             ProcInfo(700, 500, "lsass.exe", W + r"\lsass.exe"),
             ProcInfo(800, 600, "svchost.exe", W + r"\svchost.exe"),
             ProcInfo(900, 800, "RuntimeBroker.exe", W + r"\RuntimeBroker.exe"),
             ProcInfo(1000, 1, "explorer.exe", r"C:\Windows\explorer.exe"),
             ProcInfo(1100, 1000, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
             ProcInfo(1200, 1000, "notepad.exe", W + r"\notepad.exe")]
    assert _win(*procs) == []


def test_windows_masquerades_found():
    procs = [ProcInfo(500, 4, "wininit.exe", W + r"\wininit.exe"),
             ProcInfo(600, 500, "services.exe", W + r"\services.exe"),
             ProcInfo(700, 500, "lsass.exe", W + r"\lsass.exe"),
             ProcInfo(701, 1000, "lsass.exe", W + r"\lsass.exe"),                       # 2nd lsass, wrong parent
             ProcInfo(1000, 1, "explorer.exe", r"C:\Windows\explorer.exe"),
             ProcInfo(1300, 1000, "svchost.exe", r"C:\Users\bob\AppData\Local\Temp\svchost.exe"),
             ProcInfo(1400, 1000, "scvhost.exe", r"C:\Users\bob\scvhost.exe"),
             ProcInfo(1500, 1000, "chrome.exe", r"C:\Users\bob\Downloads\chrome.exe")]
    found = {f.pid: f for f in _win(*procs)}
    assert found[1300].severity == "malicious" and "runs from" in found[1300].detail
    assert found[1400].severity == "malicious" and "imitates svchost.exe" in found[1400].detail
    assert found[701].severity == "malicious" and "Unexpected parent" in found[701].detail
    assert found[1500].severity in ("suspicious", "malicious")
    assert 600 not in found and 1000 not in found


# --- live: Linux ------------------------------------------------------------------------

def _lin(*procs):
    return {f.pid: f for f in check_processes(list(procs), platform="linux")}


def test_linux_clean_processes():
    procs = [ProcInfo(1, 0, "systemd", "/usr/lib/systemd/systemd", ["/sbin/init"]),
             ProcInfo(2, 0, "kthreadd"), ProcInfo(50, 2, "kworker/0:1H"), ProcInfo(51, 2, "watchdogd"),
             ProcInfo(300, 1, "watchdog", "/usr/sbin/watchdog", ["/usr/sbin/watchdog"]),   # userspace daemon
             ProcInfo(301, 1, "watchdog", None, ["/usr/sbin/watchdog"]),                   # exe unreadable
             ProcInfo(400, 1, "sshd", "/usr/bin/sshd", ["sshd: /usr/bin/sshd -D"]),
             ProcInfo(401, 400, "sshd", None, ["sshd: bob [priv]"]),
             ProcInfo(500, 1, "Web Content", "/usr/lib/firefox/firefox", ["/usr/lib/firefox/firefox", "-contentproc"]),
             ProcInfo(600, 1, "pacman", "/usr/bin/pacman (deleted)", ["pacman"]),          # upgraded binary
             ProcInfo(700, 1, "MyApp", "/tmp/.mount_MyAppX/usr/bin/myapp", ["myapp"]),     # AppImage
             ProcInfo(800, 1, "runc", "/memfd:runc_cloned:/proc/self/exe (deleted)", ["runc"])]
    assert _lin(*procs) == {}


def test_linux_masquerades_found():
    procs = [ProcInfo(1000, 1, "kworker/0:2", "/tmp/.x/kw", ["[kworker/0:2]"]),        # fake kernel thread
             ProcInfo(1001, 1, "bash", None, ["[kworker/u8:1]"]),                       # renamed argv, no exe
             ProcInfo(1002, 1, "sshd", "/dev/shm/sshd", ["/usr/sbin/sshd"]),            # daemon name, tmp path
             ProcInfo(1003, 1, "xmrig", "/var/tmp/.cache/xmrig (deleted)", ["xmrig"]),  # deleted, tmp
             ProcInfo(1004, 1, "a", "/memfd:payload (deleted)", ["a"])]                 # fileless
    f = _lin(*procs)
    assert f[1000].severity == "malicious" and "kernel thread" in f[1000].detail
    assert f[1001].severity == "malicious"
    assert f[1002].severity == "malicious" and "name of sshd" in f[1002].detail
    assert f[1003].severity in ("suspicious", "malicious")
    assert f[1004].severity == "suspicious" and "memory-only" in f[1004].detail
