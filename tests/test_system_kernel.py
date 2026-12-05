"""Kernel-integrity checks with fake /proc and /sys trees (Linux) and mocked data (Windows)."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from test_detect_samples import home  # noqa: F401  (fixture)

from waregone.detect import updates
from waregone.scanner import Scanner
from waregone.system import kernel_linux as kl
from waregone.system import kernel_windows as kw


def make_proc(root: Path, pids: dict[int, int]) -> Path:
    """pids: pid -> tgid. Creates proc/<pid>/{status,comm} and pid_max."""
    proc = root / "proc"
    (proc / "sys/kernel").mkdir(parents=True)
    (proc / "sys/kernel/pid_max").write_text("200\n")
    for pid, tgid in pids.items():
        d = proc / str(pid)
        d.mkdir()
        (d / "status").write_text(f"Name:\tx\nTgid:\t{tgid}\nPid:\t{pid}\n")
        (d / "comm").write_text(f"proc{pid}\n")
    return proc


# --- hidden processes -------------------------------------------------------------------

def test_hidden_process_found_and_threads_ignored(tmp_path, monkeypatch):
    # 10, 11 listed. 50 = hidden process. 12 = thread of 10 (reachable, never listed).
    proc = make_proc(tmp_path, {10: 10, 11: 11, 50: 50, 12: 10})
    monkeypatch.setattr(kl, "_listed_pids", lambda p: {10, 11})
    out = kl.hidden_processes(proc, use_signals=False)
    assert [f.pid for f in out] == [50]
    assert out[0].severity == "malicious" and "proc50" in out[0].title


def test_hidden_process_race_is_ignored(tmp_path, monkeypatch):
    proc = make_proc(tmp_path, {10: 10, 50: 50})
    calls = iter([{10}, {10, 50}])            # 50 appears in the second listing: a new process
    monkeypatch.setattr(kl, "_listed_pids", lambda p: next(calls))
    assert kl.hidden_processes(proc, use_signals=False) == []


def test_no_hidden_processes_on_real_proc_tree(tmp_path):
    proc = make_proc(tmp_path, {1: 1, 2: 2, 3: 3})
    assert kl.hidden_processes(proc, use_signals=False) == []


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="Linux only")
def test_live_hidden_process_scan_is_clean():
    # A normal system has no hidden processes. This also checks speed and thread handling.
    assert kl.hidden_processes(max_pid=1 << 16) == []


def test_hidepid_detected(tmp_path):
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self/mountinfo").write_text(
        "22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw,hidepid=invisible\n")
    assert kl.proc_hidepid(proc)
    (proc / "self/mountinfo").write_text("22 1 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n")
    assert not kl.proc_hidepid(proc)


# --- hidden modules ---------------------------------------------------------------------

def make_sys(tmp_path, proc: Path, modules, sysmods, kallsyms_mods):
    (proc / "modules").write_text("".join(f"{m} 16384 0 - Live 0x0\n" for m in modules))
    sysr = tmp_path / "sys"
    for m, loadable in sysmods.items():
        d = sysr / "module" / m
        d.mkdir(parents=True)
        if loadable:
            (d / "initstate").write_text("live\n")
    (proc / "kallsyms").write_text("".join(f"0000000000000000 t sym_{i} [{m}]\n" for i, m in enumerate(kallsyms_mods))
                                   + "0000000000000000 T start_kernel\n")
    return sysr


def test_hidden_module_found(tmp_path):
    proc = make_proc(tmp_path, {1: 1})
    sysr = make_sys(tmp_path, proc, ["ext4", "nvidia"],
                    {"ext4": True, "nvidia": True, "printk": False, "diamorphine": True},
                    ["ext4", "nvidia", "bpf", "__builtin__kprobes", "reptile"])
    out = {f.path: f for f in kl.hidden_modules(proc, sysr)}
    assert set(out) == {"diamorphine", "reptile"}
    assert "/sys/module" in out["diamorphine"].detail and "/proc/kallsyms" in out["reptile"].detail


def test_no_hidden_modules(tmp_path):
    proc = make_proc(tmp_path, {1: 1})
    sysr = make_sys(tmp_path, proc, ["ext4"], {"ext4": True, "printk": False}, ["ext4", "bpf"])
    assert kl.hidden_modules(proc, sysr) == []


# --- taint, preload, eBPF, ports ----------------------------------------------------------

def test_taint_decoded(tmp_path):
    proc = make_proc(tmp_path, {1: 1})
    (proc / "sys/kernel/tainted").write_text(str((1 << 12) | (1 << 13) | (1 << 0)) + "\n")
    sysr = tmp_path / "sys"
    (sysr / "module/nvidia").mkdir(parents=True)
    (sysr / "module/nvidia/taint").write_text("POE\n")
    (f,) = kl.kernel_taint(proc, sysr)
    assert f.severity == "info" and f.evidence["flags"] == ["P", "O", "E"] and "nvidia [POE]" in f.detail
    (proc / "sys/kernel/tainted").write_text("0\n")
    assert kl.kernel_taint(proc, sysr) == []


def test_ld_so_preload(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    proc = make_proc(tmp_path, {1: 1})
    (etc / "ld.so.preload").write_text("/tmp/.hide/libhide.so\n# comment\n")
    (proc / "1" / "environ").write_bytes(b"HOME=/root\0LD_PRELOAD=/dev/shm/x.so\0")
    out = kl.preload_hooks(etc, proc)
    sev = {f.title: f.severity for f in out}
    assert sev["Library forced into every program: /tmp/.hide/libhide.so"] == "malicious"
    assert any(f.severity == "suspicious" and "LD_PRELOAD" in f.title for f in out)


def test_ebpf_programs(monkeypatch):
    monkeypatch.setattr(kl.shutil, "which", lambda n: "/usr/bin/bpftool")
    progs = [{"id": 1, "type": "cgroup_skb", "name": "sd_fw"},
             {"id": 2, "type": "kprobe", "name": "hide_getdents", "pids": [{"comm": "evil"}]}]
    run = lambda *a, **k: subprocess.CompletedProcess(a, 0, json.dumps(progs), "")
    found, notes = kl.ebpf_programs(run)
    assert len(found) == 1 and "hide_getdents (kprobe)" in found[0].detail and "evil" in found[0].detail
    run_fail = lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "permission denied")
    assert kl.ebpf_programs(run_fail)[1] == ["bpftool needs root: eBPF programs were not checked."]


def test_hidden_port(tmp_path):
    proc = make_proc(tmp_path, {1: 1})
    hdr = "  sl  local_address rem_address   st\n"
    (proc / "net").mkdir()
    (proc / "net/tcp").write_text(hdr + "   0: 00000000:0016 00000000:0000 0A\n")   # port 22 listed
    (proc / "net/tcp6").write_text(hdr)
    in_use = lambda p: p in (22, 31337)
    out = kl.hidden_ports(proc, first=1, last=40000, in_use=in_use)
    assert [f.evidence["port"] for f in out] == [31337]


# --- Windows (mocked) -------------------------------------------------------------------

def test_windows_hidden_processes():
    out = kw.hidden_processes(listed={4, 8, 12}, opened={4, 8, 12, 666})
    assert [f.pid for f in out] == [666]
    assert kw.hidden_processes(listed={4, 8}, opened={4, 8}) == []


def test_windows_drivers():
    lst = [{"Name": "disk", "PathName": r"\SystemRoot\System32\drivers\disk.sys", "State": "Running"},
           {"Name": "evil", "PathName": r"\??\C:\Users\bob\AppData\Local\Temp\evil.sys", "State": "Running"},
           {"Name": "vpn", "PathName": r"C:\Program Files\VPN\vpn.sys", "State": "Running"},
           {"Name": "rtcore", "PathName": r"C:\Windows\System32\drivers\RTCore64.sys", "State": "Running"},
           {"Name": "off", "PathName": r"C:\Temp\off.sys", "State": "Stopped"}]
    bad = {"a" * 64: "vulnerable driver: RTCore64.sys"}
    hasher = lambda p: "a" * 64 if p.lower().endswith("rtcore64.sys") else "b" * 64
    out = kw.drivers(lst, bad, hasher)
    by = {(f.path.rsplit("\\", 1)[-1], f.severity) for f in out}
    assert ("evil.sys", "malicious") in by
    assert ("vpn.sys", "suspicious") in by
    assert ("RTCore64.sys", "malicious") in by
    assert not any(f.path.endswith(("disk.sys", "off.sys")) for f in out)


# --- LOLDrivers update and scanner ----------------------------------------------------------

LOL = [{"Category": "vulnerable driver", "Tags": ["RTCore64.sys"],
        "KnownVulnerableSamples": [{"SHA256": "A" * 64}, {"SHA256": "not-a-hash"}]},
       {"Category": "malicious", "Tags": ["evil.sys"], "KnownVulnerableSamples": [{"SHA256": "c" * 64}]}]


def test_parse_loldrivers():
    out = updates.parse_loldrivers(json.dumps(LOL).encode())
    assert out == {"a" * 64: "vulnerable driver: RTCore64.sys", "c" * 64: "malicious: evil.sys"}
    with pytest.raises(updates.UpdateError):
        updates.parse_loldrivers(b'{"not": "a list"}')


def test_update_writes_driver_list(home, monkeypatch):
    monkeypatch.setattr(updates, "_download", lambda url, **k: json.dumps(LOL).encode())
    res = updates.update_signatures(sources=["drivers:https://example.invalid/drivers.json"])
    assert res["drivers"] == 2 and not res["errors"]
    text = (home / "signatures" / "vulnerable_drivers.txt").read_text()
    assert "a" * 64 + " vulnerable driver: RTCore64.sys" in text


def test_scanner_uses_driver_list(home, tmp_path):
    sig = home / "signatures"
    sig.mkdir()
    vuln, evil = tmp_path / "RTCore64.sys", tmp_path / "evil.sys"
    vuln.write_bytes(b"vulnerable driver bytes")
    evil.write_bytes(b"malicious driver bytes")
    s0 = Scanner()
    hv, he = s0.scan_file(vuln).sha256, s0.scan_file(evil).sha256
    (sig / "vulnerable_drivers.txt").write_text(f"{hv} vulnerable driver: RTCore64.sys\n{he} malicious: evil.sys\n")
    s = Scanner()
    rv, re_ = s.scan_file(vuln), s.scan_file(evil)
    assert rv.verdict == "suspicious" and "LOLDrivers" in rv.reasons[0]
    assert re_.verdict == "malicious"
