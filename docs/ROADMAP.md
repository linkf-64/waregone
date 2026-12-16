# Waregone roadmap

## The goal

Waregone becomes a small open-source EDR (endpoint detection and response) with a Rust core:

1. `wg scan`: a fast malware scanner (hashes and YARA).
2. `wg guard`: ransomware detection that watches folders.
3. `wg-agent`: a system service that protects the computer when the app is closed.
4. The desktop app (the current Python/PySide6 app), which uses the Rust core.

## The method

Claude writes the Rust code. The owner of the project learns Rust in their own time; the
lessons in [rust-walkthrough/](rust-walkthrough/README.md) are optional reading.

The Python code stays. It is the prototype and the specification. Each Rust part replaces one
Python part, and the tests compare the two versions (`tests/test_rust_parity.py`).

The Rust code is in [`rust/`](../rust/README.md).

## Plan

At about 8 hours each week:

| Part | Lessons | Result | Time | Release |
|---|---|---|---|---|
| 1 | 1 to 9 | `wg scan` with hash lists, JSON output and parallel scans | 2 to 3 weeks | |
| 2 | 10 to 15 | `wg guard` finds and stops mass encryption | 2 to 3 weeks | |
| 3 | 16 to 19 | YARA in Rust, the app uses `wg`, CI on Linux and Windows | 2 weeks | v0.6.0 |
| 4 | 20 to 24 | `wg-agent` as a systemd service, the app shows its alerts | 3 weeks | v0.7.0 |
| 5 | optional | eBPF sensor in Rust (`aya`), evaluation lab with real malware in a VM, Windows service for all users (done, see `windows-service.md`; CI tests it on Windows Server), installers (see `app.md`) | open | v1.0.0 |

Total for Parts 1 to 4: about 10 to 12 weeks.

Status on 2026-12-13 (v0.6.0 and v0.7.0 tagged):

| Part | Status |
|---|---|
| 1 | Done (`wg hash`, `wg scan`) |
| 2 | Done (`wg guard`, `fake-ransom`) |
| 3 | YARA, ELF, ZIP/OOXML, PE and OLE/VBA macro analysis, ClamAV and VirusTotal done. The app scans with `wg` (Python does unusual PE and OLE files). CI on GitHub: Linux and Windows, all jobs green and blocking |
| 4 | `wg-agent`, systemd user unit, the app page and quarantine done. The agent and the app also run on Windows (named pipe, start at login with the per-user Run key) |

Part 5 is done in v1.0.0, without the test with real malware. That test needs the checklist
in [lab.md](lab.md).

## Safety

> **WARNING:** No lesson in Parts 1 to 4 uses real malware. The tests use harmless test files
> and a simulator that changes only its own temporary folder. Use real malware only in Part 5,
> only in a virtual machine with no network, and only after Claude reviews the lab setup. The lab and its review checklist are in [lab.md](lab.md).

## Progress

The progress table is in [rust-walkthrough/README.md](rust-walkthrough/README.md#progress).
