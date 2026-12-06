# Linux kernel sensor (eBPF)

The Linux sensor watches the kernel in real time. It uses eBPF. It shows events
as they happen: new programs, kernel modules, and risky system calls.

## What it sees

| Event | Source in the kernel |
|---|---|
| Program start (name, path, parent, user, command line) | tracepoint `sched:sched_process_exec` |
| Program exit | tracepoint `sched:sched_process_exit` |
| Kernel module load and unload | tracepoints `module:module_load`, `module:module_free` |
| `memfd_create` (file in memory) | syscall tracepoint |
| `ptrace` attach, seize, poke | syscall tracepoint |
| `bpf` program load, with the program type | syscall tracepoint |
| `init_module`, `finit_module` | syscall tracepoint |
| `kill` with signal 9 or 19 to another process | syscall tracepoint |
| `setuid(0)`, `setresuid`, `setreuid` to root from a non-root process | syscall tracepoint |

The analysis layer adds findings on top: `suspicious_exec`, `memfd_exec`,
`hidden_process`, `hidden_module`.

## Findings from this backend

The backend sends `rootkit_behavior` findings for these cases:

1. A process uses ptrace attach or poke on a process that is not its child. Poke is `malicious`.
2. A process that is not modprobe, udev or kmod loads a kernel module.
3. A process that is not a known eBPF tool loads a kprobe, tracepoint, tracing or LSM program.
4. A process other than the tool itself or systemd sends SIGKILL or SIGSTOP to a security tool.
5. A non-root process that is not a setuid helper calls `setuid(0)`.

A finding is `malicious` when the program runs from `/tmp`, `/dev/shm`, `/var/tmp` or a home folder.
The lists of known tools are at the top of `waregone/sensor/linux_ebpf.py`
(`MODULE_LOADERS`, `BPF_TOOLS`, `SETUID_HELPERS`, `DEBUGGERS`, `SECURITY_TOOLS`).
On CachyOS, `systemd`, `ananicy-cpp` and `libvirtd` are on the eBPF list.

## Requirements

- Linux kernel with BTF. Make sure `/sys/kernel/btf/vmlinux` exists.
- Root.
- `bpftrace` (main backend), or the Python module `bcc` (second backend).
  The module `bcc` must work in the Python that runs waregone.

## Install bpftrace

1. Arch and CachyOS: `sudo pacman -S bpftrace`
2. Debian and Ubuntu: `sudo apt install bpftrace`
3. Fedora: `sudo dnf install bpftrace`

## Run

WARNING: The sensor needs root. Run only trusted waregone code as root.

1. Start the sensor: `sudo waregone sensor`
2. Make sure the first line names the `bpftrace` backend.
3. Press Ctrl+C to stop. The sensor stops bpftrace and removes all probes.

If the sensor does not start, it prints the reason. Typical reasons:
"needs root", "bpftrace not found", "kernel has no BTF".

## Limits

- An attacker with root can unload or blind eBPF programs, or kill the sensor.
- eBPF sees system calls and scheduler events. It does not see everything.
- Under load, the kernel can lose events. The sensor reports "dropped events".
- The sensor limits the event rate. A fork bomb shows one "Event flood" message, not every event.
- The command line comes from `/proc` after the event. A short-lived process can be gone by then.
- Names (`comm`) have 15 characters. A user can choose them. A name on a known-tool list is not proof.
- If the bpf program type cannot be read on your bpftrace version, the sensor uses a simpler program.
  It then reports every BPF_PROG_LOAD from unknown tools with the type "unreadable".
