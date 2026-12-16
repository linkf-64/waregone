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

## Rust file sensor (aya, optional)

The Rust guard (`wg guard`) can use its own eBPF sensor. It tells the guard
which process (real PID and name) opens, renames or deletes a file.
This sensor is separate from the bpftrace sensor above.
It is off by default.

### What it does

1. It hooks the syscall tracepoints `sys_enter_openat` and `sys_enter_open` (only when the flags can change the file).
2. It hooks `sys_enter_renameat2`, `sys_enter_renameat` and `sys_enter_rename`.
3. It hooks `sys_enter_unlinkat` and `sys_enter_unlink`.
4. It only observes. It never changes a syscall result.
5. The guard gives the events to the mass-encryption detector.
6. The guard names the process in `mass_encryption` and `canary_touched` alerts. The confidence text is `kernel_event`.
7. A process that the sensor names can be suspended or killed (`--response`), like a process found through an open file.
8. If no process touched the exact file, the busiest process is named as `kernel_busiest`. The guard never acts on that guess.
9. If more than one process touched the file, the guard names only the last one. Thus it does not stop the editor that saved the file before the attack.

The root tests passed on kernel 7.3.8 (x86_64) on 2026-12-16. Other kernels are not tested.

Plain `write` calls are not hooked. A `write` has only a file descriptor, not a path.
The open-for-write event gives the same information.

### Kernel features needed

- Linux 5.8 or newer (ring buffer map).
- Syscall tracepoints (`CONFIG_FTRACE_SYSCALLS`). All common distributions have them.
- `/sys/kernel/btf/vmlinux` is useful but the programs do not need it.
- Root, or the capabilities `CAP_BPF` and `CAP_PERFMON`.
- Tracepoints `sys_enter_open`, `sys_enter_rename` and `sys_enter_unlink` do not exist on aarch64. The sensor then uses the `*at` calls only.

### Build

You need these tools. They are installed for your user. No system package is needed
if a system LLVM that `bpf-linker` accepts is present.

1. Install nightly Rust: `rustup toolchain install nightly --component rust-src`
2. Install the linker: `cargo install bpf-linker`
3. Build the eBPF object: `scripts/build-ebpf.sh`
4. Build the guard with the feature: `cd rust && cargo build --release -p wg --features ebpf`

The object is `rust/ebpf/out/wg-sensor.bpf.o`. The feature `ebpf` embeds it in the binary.
If the object is missing, the build stops and tells you to run step 3.
The feature needs Rust 1.98 or newer (the `aya` crate). A normal build (no feature) needs neither nightly nor `bpf-linker`.

### Run

1. Start the guard as root: `sudo wg guard --ebpf DIR`
2. Make sure the first event says `eBPF sensor active`.
3. Press Ctrl+C to stop. The kernel removes the programs.

### Fallback

The guard keeps working without the sensor. It starts the user-space file monitor in all cases.
The guard prints an `info` event that names the reason when the sensor is not used:

| Reason | Meaning |
|---|---|
| `this build has no eBPF support` | The binary was built without the feature `ebpf`. |
| `the eBPF sensor works on Linux only` | The system is not Linux. |
| `cannot load the eBPF object ... needs root` | The user has no permission. |
| `cannot attach sys_enter_openat` | The kernel has no syscall tracepoints. |

Other hooks can fail alone. The guard then lists them as "not available" and goes on.

### Test as root

The tests load real eBPF programs. They are ignored in a normal `cargo test`.

1. Build the object: `scripts/build-ebpf.sh`
2. Run the tests: `scripts/test-ebpf-root.sh`
3. Enter your password in the `sudo -A` dialog. The script builds as your user and runs only the test binary as root.

The tests check that the sensor reports the real PID and name of a shell that opens, renames and deletes a file.
They also check that the guard names the `fake-ransom` process in an alert.

### Limits of the Rust sensor

- A relative path is made absolute from `/proc/PID/cwd`. A process that exits very fast can be gone. The event is then dropped.
- A relative new name in `rename` uses the folder of the old name.
- The ring buffer has 8 MiB. Under heavy load the kernel drops events. The guard reports "eBPF sensor lost N events".
- Names have 15 characters. A user can choose them.
- A process with root can unload the programs.
