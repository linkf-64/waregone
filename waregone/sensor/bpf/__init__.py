"""eBPF programs for the Linux sensor, as text.

The programs live in Python strings because the package data of waregone does not
include this folder. Every printf line has the same shape:

    WG <US> type <US> field <US> field ...

<US> is the byte 0x1f (unit separator). Numbers come first. Free text (process name,
file name) comes last, so a name with a tab, a quote or a space cannot break the line.
`waregone.sensor.linux_ebpf.parse_line` reads these lines.

Field lists (after "WG" and the type):

    exec     pid uid ppid comm filename
    exit     pid uid code comm
    modload  pid uid comm name            (module:module_load)
    modfree  pid uid comm name            (module:module_free)
    memfd    pid uid flags comm name
    ptrace   pid uid request target comm
    bpf      pid uid cmd progtype comm    (progtype is -1 when the program cannot read it)
    modsys   pid uid fd comm what         (init_module / finit_module)
    kill     pid uid target sig comm
    setuid   pid uid newuid comm what
"""
from __future__ import annotations

US = "\x1f"
_S = '\\x1f'   # the same byte inside a bpftrace string


def _p(kind: str, fmt: str, args: str) -> str:
    return f'printf("WG{_S}{kind}{_S}{fmt}\\n", {args});'


_PROBES_BASE = f"""
tracepoint:sched:sched_process_exec
{{
  {_p("exec", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", "pid, uid, curtask->real_parent->tgid, comm, str(args->filename)")}
}}

tracepoint:sched:sched_process_exit
/pid == tid/
{{
  {_p("exit", f"%d{_S}%d{_S}%d{_S}%s", "pid, uid, curtask->exit_code >> 8, comm")}
}}

tracepoint:module:module_load
{{
  {_p("modload", f"%d{_S}%d{_S}%s{_S}%s", "pid, uid, comm, str(args->name)")}
}}

tracepoint:module:module_free
{{
  {_p("modfree", f"%d{_S}%d{_S}%s{_S}%s", "pid, uid, comm, str(args->name)")}
}}

tracepoint:syscalls:sys_enter_memfd_create
{{
  {_p("memfd", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", "pid, uid, args->flags, comm, str(args->uname)")}
}}

/* PTRACE_POKETEXT 4, POKEDATA 5, ATTACH 16, SEIZE 0x4206 */
tracepoint:syscalls:sys_enter_ptrace
/args->request == 4 || args->request == 5 || args->request == 16 || args->request == 16902/
{{
  {_p("ptrace", f"%d{_S}%d{_S}%d{_S}%d{_S}%s", "pid, uid, args->request, args->pid, comm")}
}}

tracepoint:syscalls:sys_enter_init_module
{{
  {_p("modsys", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", 'pid, uid, -1, comm, "init_module"')}
}}

tracepoint:syscalls:sys_enter_finit_module
{{
  {_p("modsys", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", 'pid, uid, args->fd, comm, "finit_module"')}
}}

/* SIGKILL 9, SIGSTOP 19, to another process */
tracepoint:syscalls:sys_enter_kill
/(args->sig == 9 || args->sig == 19) && args->pid > 0 && args->pid != pid/
{{
  {_p("kill", f"%d{_S}%d{_S}%d{_S}%d{_S}%s", "pid, uid, args->pid, args->sig, comm")}
}}

/* setuid(0) and friends, from a process whose real uid is not 0 */
tracepoint:syscalls:sys_enter_setuid
/uid != 0 && args->uid == 0/
{{
  {_p("setuid", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", 'pid, uid, 0, comm, "setuid"')}
}}

tracepoint:syscalls:sys_enter_setresuid
/uid != 0 && (args->ruid == 0 || args->euid == 0)/
{{
  {_p("setuid", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", 'pid, uid, 0, comm, "setresuid"')}
}}

tracepoint:syscalls:sys_enter_setreuid
/uid != 0 && (args->ruid == 0 || args->euid == 0)/
{{
  {_p("setuid", f"%d{_S}%d{_S}%d{_S}%s{_S}%s", 'pid, uid, 0, comm, "setreuid"')}
}}
"""

# BPF_PROG_LOAD is command 5. The program type is the first u32 of the attr union
# (a user-space pointer).
_BPF_FULL = f"""
tracepoint:syscalls:sys_enter_bpf
/args->cmd == 5/
{{
  $t = *(uint32 *)args->uattr;
  {_p("bpf", f"%d{_S}%d{_S}%d{_S}%d{_S}%s", "pid, uid, args->cmd, (int32)$t, comm")}
}}
"""

_BPF_SAFE = f"""
tracepoint:syscalls:sys_enter_bpf
/args->cmd == 5/
{{
  {_p("bpf", f"%d{_S}%d{_S}%d{_S}%d{_S}%s", "pid, uid, args->cmd, -1, comm")}
}}
"""

#: Program variants, tried in order. A later one is simpler (more likely to load).
BPFTRACE_PROGRAMS: list[tuple[str, str]] = [
    ("full", _PROBES_BASE + _BPF_FULL),
    ("safe", _PROBES_BASE + _BPF_SAFE),
]

#: bcc program (C). Events go through one perf buffer.
BCC_PROGRAM = r"""
#include <linux/sched.h>
#include <linux/ptrace.h>

enum { T_EXEC = 1, T_EXIT, T_MODLOAD, T_MODFREE, T_MEMFD, T_PTRACE, T_BPF, T_MODSYS, T_KILL, T_SETUID };

struct data_t {
    u32 type, pid, uid, ppid;
    s64 a, b;
    char comm[16];
    char name[200];
};
BPF_PERF_OUTPUT(events);
BPF_PERCPU_ARRAY(scratch, struct data_t, 1);

static inline struct data_t *begin(u32 type) {
    int z = 0;
    struct data_t *d = scratch.lookup(&z);
    if (!d) return 0;
    d->type = type;
    u64 id = bpf_get_current_pid_tgid();
    d->pid = id >> 32;
    d->uid = bpf_get_current_uid_gid();
    d->ppid = 0; d->a = 0; d->b = 0; d->name[0] = 0;
    bpf_get_current_comm(&d->comm, sizeof(d->comm));
    return d;
}

TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct data_t *d = begin(T_EXEC);
    if (!d) return 0;
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    d->ppid = t->real_parent->tgid;
    bpf_probe_read_kernel_str(d->name, sizeof(d->name), (char *)args + (args->__data_loc_filename & 0xFFFF));
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(sched, sched_process_exit) {
    u64 id = bpf_get_current_pid_tgid();
    if ((id >> 32) != (u32)id) return 0;
    struct data_t *d = begin(T_EXIT);
    if (!d) return 0;
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(module, module_load) {
    struct data_t *d = begin(T_MODLOAD);
    if (!d) return 0;
    bpf_probe_read_kernel_str(d->name, sizeof(d->name), (char *)args + (args->__data_loc_name & 0xFFFF));
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(module, module_free) {
    struct data_t *d = begin(T_MODFREE);
    if (!d) return 0;
    bpf_probe_read_kernel_str(d->name, sizeof(d->name), (char *)args + (args->__data_loc_name & 0xFFFF));
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_memfd_create) {
    struct data_t *d = begin(T_MEMFD);
    if (!d) return 0;
    d->a = args->flags;
    bpf_probe_read_user_str(d->name, sizeof(d->name), args->uname);
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_ptrace) {
    long r = args->request;
    if (r != 4 && r != 5 && r != 16 && r != 0x4206) return 0;
    struct data_t *d = begin(T_PTRACE);
    if (!d) return 0;
    d->a = r; d->b = args->pid;
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_bpf) {
    if (args->cmd != 5) return 0;
    struct data_t *d = begin(T_BPF);
    if (!d) return 0;
    u32 t = 0;
    bpf_probe_read_user(&t, sizeof(t), (void *)args->uattr);
    d->a = args->cmd; d->b = t;
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_init_module) {
    struct data_t *d = begin(T_MODSYS);
    if (!d) return 0;
    d->a = -1;
    __builtin_memcpy(d->name, "init_module", 12);
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_finit_module) {
    struct data_t *d = begin(T_MODSYS);
    if (!d) return 0;
    d->a = args->fd;
    __builtin_memcpy(d->name, "finit_module", 13);
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_kill) {
    u64 id = bpf_get_current_pid_tgid();
    if ((args->sig != 9 && args->sig != 19) || args->pid <= 0 || args->pid == (id >> 32)) return 0;
    struct data_t *d = begin(T_KILL);
    if (!d) return 0;
    d->a = args->pid; d->b = args->sig;
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
    struct data_t *d = begin(T_SETUID);
    if (!d || d->uid == 0 || args->uid != 0) return 0;
    __builtin_memcpy(d->name, "setuid", 7);
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_setresuid) {
    struct data_t *d = begin(T_SETUID);
    if (!d || d->uid == 0 || (args->ruid != 0 && args->euid != 0)) return 0;
    __builtin_memcpy(d->name, "setresuid", 10);
    events.perf_submit(args, d, sizeof(*d));
    return 0;
}
"""

#: Type numbers of BCC_PROGRAM -> the type word used in the printf lines.
BCC_TYPES = {1: "exec", 2: "exit", 3: "modload", 4: "modfree", 5: "memfd", 6: "ptrace", 7: "bpf",
             8: "modsys", 9: "kill", 10: "setuid"}
