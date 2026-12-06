"""Linux eBPF sensor: parser, findings, rate limit (offline, no root)."""
import json

from waregone.sensor import linux_ebpf as L
from waregone.sensor.bpf import BPFTRACE_PROGRAMS, BCC_PROGRAM, US


def wg(kind, *vals):
    return US.join(["WG", kind, *map(str, vals)])


def jl(text):
    return json.dumps({"type": "printf", "data": text + "\n"})


def test_exec():
    ev = L.parse_line(jl(wg("exec", 10, 1000, 5, "bash", "/usr/bin/bash")))
    assert (ev.kind, ev.pid, ev.ppid, ev.uid, ev.name, ev.path) == ("process_start", 10, 5, 1000, "bash", "/usr/bin/bash")


def test_odd_names():
    name = 'we ird\t"q\'\\'
    path = '/tmp/a b\t"c"/x' + US + "y"
    ev = L.parse_line(jl(wg("exec", 10, 0, 5, name, path)))
    assert ev.name == name and ev.path == path
    # plain mode too
    ev = L.parse_line(wg("exec", 11, 0, 5, "x y", "/a b/c"))
    assert ev.pid == 11 and ev.path == "/a b/c"


def test_each_type():
    cases = [
        (wg("exit", 7, 0, 3, "sh"), "process_exit"),
        (wg("modload", 1, 0, "modprobe", "nf_tables"), "module_load"),
        (wg("modfree", 1, 0, "rmmod", "nf_tables"), "module_unload"),
        (wg("memfd", 9, 1000, 1, "me", "payload"), "memfd_create"),
        (wg("ptrace", 9, 1000, 16, 55, "inj"), "ptrace"),
        (wg("bpf", 9, 0, 5, 2, "x"), "bpf_load"),
        (wg("modsys", 9, 0, 4, "x", "finit_module"), "module_load"),
        (wg("kill", 9, 0, 55, 9, "x"), "kill"),
        (wg("setuid", 9, 1000, 0, "x", "setuid"), "setuid"),
    ]
    for line, kind in cases:
        ev = L.parse_line(jl(line))
        assert ev is not None and ev.kind == kind, line
    assert L.parse_line(jl(wg("modload", 1, 0, "m", "nf"))).name == "nf"
    assert L.parse_line(jl(wg("ptrace", 9, 0, 16, 55, "i"))).evidence["target"] == 55
    assert L.parse_line(jl(wg("bpf", 9, 0, 5, 29, "i"))).evidence["prog_type_name"] == "lsm"


def test_malformed():
    for bad in ["", "garbage", "{", "{not json}", "[1,2]", jl("WG"), jl(wg("exec", "x", 0, 0, "a", "b")),
                jl(wg("exec", 1, 0)), jl(wg("nope", 1)), b"\xff\xfe\x00", '{"type":"printf","data":5}',
                '{"type":"attached_probes","data":{"probes":3}}']:
        assert L.parse_line(bad) is None


def test_errors_and_lost():
    ev = L.parse_line('{"type": "lost_events", "data": {"events": 12}}')
    assert ev.kind == "error" and "12" in ev.detail
    ev = L.parse_line("ERROR: Could not resolve symbol: /sys/kernel/btf/vmlinux")
    assert ev.kind == "error" and "btf" in ev.detail
    assert L.parse_line("stdin:1:1-5: ERROR: bad").kind == "error"


def test_programs_look_sane():
    for _, prog in BPFTRACE_PROGRAMS:
        assert prog.count("{") == prog.count("}")
        for t in ("sched_process_exec", "sched_process_exit", "module_load", "sys_enter_memfd_create",
                  "sys_enter_ptrace", "sys_enter_bpf", "sys_enter_kill", "sys_enter_setuid"):
            assert t in prog
    assert "perf_submit" in BCC_PROGRAM


class FakeProc(L.ProcReader):
    def __init__(self, ppids=None, comms=None, exes=None, cmds=None, fds=None):
        self._p, self._c, self._e, self._m, self._f = ppids or {}, comms or {}, exes or {}, cmds or {}, fds or {}

    def ppid(self, pid): return self._p.get(pid)
    def comm(self, pid): return self._c.get(pid, "")
    def exe(self, pid): return self._e.get(pid, "")
    def cmdline(self, pid): return self._m.get(pid, [])
    def fd_target(self, pid, fd): return self._f.get((pid, fd), "")


def judge(line, **kw):
    j = L.Judge(FakeProc(**kw), {1})
    ev = L.parse_line(line)
    return j.judge(ev)


def test_ptrace_findings():
    f = judge(wg("ptrace", 500, 1000, 16, 77, "inj"), ppids={77: 1})
    assert f and f[0].kind == "rootkit_behavior" and f[0].severity == "suspicious"
    f = judge(wg("ptrace", 500, 1000, 4, 77, "inj"), ppids={77: 1})
    assert f[0].severity == "malicious"
    assert judge(wg("ptrace", 500, 1000, 16, 77, "inj"), ppids={77: 500}) == []     # child
    assert judge(wg("ptrace", 500, 1000, 16, 77, "gdb"), ppids={77: 1}) == []


def test_module_loader():
    assert judge(wg("modsys", 5, 0, 3, "modprobe", "finit_module")) == []
    f = judge(wg("modsys", 5, 0, 3, "evil", "finit_module"), exes={5: "/tmp/evil"}, fds={(5, 3): "/tmp/r.ko"})
    assert f[0].severity == "malicious" and "/tmp/r.ko" in f[0].detail
    assert judge(wg("modload", 5, 0, "evil", "rk")) == []     # tracepoint alone: no finding


def test_bpf_findings():
    assert judge(wg("bpf", 5, 0, 5, 2, "ananicy-cpp")) == []
    assert judge(wg("bpf", 5, 0, 5, 29, "libvirtd")) == []
    assert judge(wg("bpf", 5, 0, 5, 29, "systemd")) == []
    assert judge(wg("bpf", 5, 0, 5, 1, "evil")) == []                  # socket filter: not sensitive
    f = judge(wg("bpf", 5, 0, 5, 29, "evil"))
    assert f[0].kind == "rootkit_behavior" and "lsm" in f[0].detail
    assert judge(wg("bpf", 5, 0, 5, -1, "evil"))        # unreadable type: still reported


def test_kill_findings():
    f = judge(wg("kill", 5, 0, 70, 9, "bash"), comms={70: "clamd"})
    assert f and f[0].severity == "malicious"
    assert judge(wg("kill", 5, 0, 70, 9, "bash"), comms={70: "firefox"}) == []
    assert judge(wg("kill", 5, 0, 70, 9, "systemd"), comms={70: "clamd"}) == []
    f = judge(wg("kill", 5, 0, 70, 19, "bash"), comms={70: "python3"}, cmds={70: ["python3", "-m", "waregone", "sensor"]})
    assert f and f[0].severity == "suspicious"


def test_setuid_findings():
    assert judge(wg("setuid", 5, 1000, 0, "sudo", "setuid")) == []
    assert judge(wg("setuid", 5, 1000, 0, "pkexec", "setresuid")) == []
    f = judge(wg("setuid", 5, 1000, 0, "exploit", "setuid"), exes={5: "/tmp/exploit"})
    assert f[0].severity == "malicious"


def test_rate_limiter():
    t = [0.0]
    r = L.RateLimiter(rate=10, burst=5, clock=lambda: t[0])
    assert sum(r.allow("proc") for _ in range(100)) == 5
    t[0] = 1.5
    s = r.summary()
    assert s is not None and s.kind == "error" and "95" in s.detail
    assert r.summary() is None
