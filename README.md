# Waregone v1.0

Waregone is a defensive toolkit for Windows and Linux. It finds malware, stops ransomware
early, and helps you get your files back after an attack.

Waregone does static analysis only. It never runs the files that it examines.

## Features

| Area | What it does | Guide |
|---|---|---|
| Detection | Hash reputation, YARA rules, heuristics for scripts, PE and ELF files, scans inside ZIP and Office files, optional ClamAV engine, optional VirusTotal hash lookup, signature updates, allowlist | [docs/detect.md](docs/detect.md) |
| Real-time protection | Watches folders, scans new files, finds mass encryption, uses canary (decoy) files, can suspend or kill the process that encrypts files | [docs/realtime.md](docs/realtime.md) |
| Recovery | Identifies the ransomware family, finds free decryptors, breaks weak encryption, recovers the intact parts of partly encrypted files, restores from Shadow Copies and Linux snapshots, carves deleted originals from a disk image | [docs/recovery.md](docs/recovery.md) |
| System check | Finds rootkits by cross-view checks (hidden processes, kernel modules, drivers, ports), known vulnerable drivers, programs that pose as system files or popular apps, and malware that hides while Task Manager or htop is open (decoy processes and decoy Task Manager windows) | [docs/system.md](docs/system.md) |
| Live kernel sensor | Kernel events as they happen: eBPF on Linux (bpftrace or bcc, needs root), ETW and optional Sysmon on Windows (needs Administrator). Finds suspicious process starts, fileless programs, hidden processes and modules, code injection, unknown module and eBPF loads, and drivers from unusual folders | [docs/sensor-linux.md](docs/sensor-linux.md), [docs/sensor-windows.md](docs/sensor-windows.md) |
| Desktop app | PySide6 window for all of the above, with a tray icon and notifications. Installs as a normal app (menu entry, icon). Gets administrator rights only when you ask (pkexec on Linux, UAC on Windows) | [docs/gui.md](docs/gui.md), [docs/app.md](docs/app.md) |

## Roadmap

Waregone is a small EDR with a Rust core and an always-on agent.
Refer to [docs/ROADMAP.md](docs/ROADMAP.md). The Rust lessons are in
[docs/rust-walkthrough/](docs/rust-walkthrough/README.md).

## Honest limits

- Strong modern ransomware (correct AES, RSA, ChaCha) **cannot be decrypted without the attacker's key**. No tool can do this.
- Waregone recovers files only by these methods: a free decryptor exists, the encryption is weak, the ransomware encrypted only part of each file, a snapshot or backup exists, or the deleted originals are still on the disk.
- If none of these apply: isolate the computer, keep the encrypted files, restore from a backup, and check [No More Ransom](https://www.nomoreransom.org/) again later.
- The live kernel sensor uses eBPF (Linux) and ETW (Windows). An attacker with root or Administrator rights can stop or blind them. Waregone has no signed Windows kernel driver.
- The Windows version is tested only on GitHub (Windows Server), not on a normal Windows PC. To test it on your PC, follow [docs/windows-testing.md](docs/windows-testing.md) (`scripts/windows-selftest.ps1`).
- The kernel checks run in user mode. A rootkit with full kernel control can hide from them. A clean result is not proof.
- No one has measured the detection rate with real malware yet.
- Waregone does not replace a maintained antivirus product.

## Install the desktop app

Download the installer for your system from the GitHub releases page: a `.deb`, an Arch
package or a Windows MSI. Refer to [docs/app.md](docs/app.md).

To build and install from the source on Linux (for your user only, no root necessary):

```bash
scripts/build-app.sh          # makes dist/waregone/ (about 230 MB, includes Python and Qt)
scripts/install-linux.sh      # adds Waregone to the application menu
scripts/install-linux.sh --remove
```

Windows: run `scripts\build-app.ps1` on a Windows PC. It makes `dist\waregone\waregone.exe` and
`dist\waregone-windows.zip`. Refer to [docs/app.md](docs/app.md).

## Install for development

Python 3.10 or later is necessary. Use Python 3.12 if your system Python is 3.14, because `yara-python` has no wheel for 3.14 yet.

```bash
uv venv -p 3.12 .venv
VIRTUAL_ENV=.venv uv pip install -e ".[all,dev]"   # all = detect + realtime + recovery + gui
```

| Extra | Contents |
|---|---|
| `detect` | yara-python, pefile, pyelftools, oletools |
| `realtime` | watchdog, psutil |
| `recovery` | no extra packages |
| `gui` | PySide6 |
| `full` | detect + realtime + recovery |
| `all` | full + gui |

The core works with no extras, but with fewer checks.

## Quick start

```bash
waregone scan ~/Downloads                     # exit code 1 if threats are found, 2 on error
waregone scan ~/Downloads --quarantine --jobs 4
waregone update                               # download YARA rules and hash lists
waregone watch ~/Documents ~/Desktop          # real-time protection (Ctrl+C to stop)
waregone recover plan /path/to/encrypted      # what can be recovered, and how
sudo .venv/bin/waregone system --probe        # rootkits, fake system processes, Task Manager evasion
sudo .venv/bin/waregone sensor                # live kernel events (eBPF / ETW)
waregone selftest                             # check that every feature works on this computer
waregone gui                                  # desktop app
```

## Commands

| Command | Purpose |
|---|---|
| `scan PATH` | Scan a file or folder. Options: `--quarantine`, `--jobs N`, `--exclude PATH`, `--threshold N`, `--json`, `--vt`, `--clamav` |
| `quarantine list \| restore ID \| delete ID` | Manage quarantined files |
| `update` | Download signatures into `$WAREGONE_HOME/signatures` |
| `watch PATH ...` | Real-time protection. `--response alert\|suspend\|kill` (default `alert`). `--print-service` shows a systemd or Task Scheduler file |
| `system` | Rootkit, masquerade and anti-monitoring checks on this computer. Options: `--ports`, `--probe`, `--split`, `--visible-windows`, `--no-decoy-windows`, `--info`, `--json` |
| `sensor` | Live kernel event sensor. Options: `--list`, `--backend`, `--all`, `--json`, `--duration N` |
| `selftest` | Test every feature on this computer and print PASS / FAIL / SKIP. Options: `--json`, `--probe`, `--only NAME` |
| `ransom-id DIR` | Identify the ransomware family |
| `recover plan DIR` | Full recovery plan |
| `recover snapshots PATH` / `recover restore ID REL_PATH --out DIR` | Find and restore from snapshots |
| `recover salvage FILE_OR_DIR --out DIR` | Recover the intact parts of partly encrypted files |
| `recover break ORIGINAL ENCRYPTED --decrypt-dir DIR --out DIR` | Break weak encryption with one original file |
| `recover carve IMAGE --out DIR` | Carve deleted originals from a disk image (read-only) |
| `xor-recover`, `unpack` | Older recovery command and analyst helper |
| `gui` | Desktop app |

## Settings and data

All user data is in `$WAREGONE_HOME` (default `~/.waregone`): the quarantine vault, downloaded signatures, `allowlist.txt`, `sources.txt`, `events.log` and `gui.json`.

| Variable | Use |
|---|---|
| `WAREGONE_HOME` | Change the data folder |
| `WAREGONE_VT_API_KEY` | Turn on the VirusTotal hash lookup (only the SHA-256 is sent, never the file) |
| `WAREGONE_ABUSECH_KEY` | Free abuse.ch Auth-Key for the MalwareBazaar hash feed |

## Safety rules in the design

- Waregone never runs the files that it examines.
- Process suspend and kill are never the default. Waregone never acts on itself, its parent processes or system processes.
- Recovery never changes the encrypted files. All output goes to a different folder.
- Disk carving reads the image only, and refuses an output folder on the same disk.
- The decoy test starts only copies of harmless system programs (`sleep`, `ping.exe`) with monitor names, and deletes them at the end.

## Development

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest -q
```

- Tests run offline and use only EICAR and synthetic samples.
- The work areas and their APIs are in [docs/INTERFACES.md](docs/INTERFACES.md).
- To add CLI commands, add a module in `waregone/commands/`.

## How this project was made

The author made Waregone together with Claude, an AI model. Claude wrote most of the code. The
chat history is in [docs/CHAT-HISTORY.md](docs/CHAT-HISTORY.md).

To report a security problem, refer to [SECURITY.md](SECURITY.md).

## Licence

Waregone is free software: GPL-3.0-or-later. Refer to [LICENSE](LICENSE). Parts from other
projects keep their licences. Refer to [THIRD-PARTY.md](THIRD-PARTY.md).
