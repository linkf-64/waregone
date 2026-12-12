# Waregone Rust core

| Crate | Kind | Contents |
|---|---|---|
| `wg-core` | library | SHA-256 hashing, hash lists, folder walk, file kinds, YARA rules (yara-x), heuristics, allowlist, the scanner |
| `wg-guard` | library | Ransomware guard: mass-encryption detector, canary files, process attribution, safe suspend/kill, folder watcher |
| `wg-agent` | binary | Background agent: runs the guard all the time, keeps the alerts, answers the desktop app on a local socket |
| `wg` | binary | `wg hash`, `wg scan`, `wg guard` |
| `fake-ransom` | binary (test tool) | Safe ransomware simulator. Works only in its own sandbox in the temp folder |

## Build and test

```bash
cd rust
cargo build --release          # binary: target/release/wg
cargo test
cargo clippy --all-targets
```

The Python parity test runs when the binary exists:

```bash
.venv/bin/python -m pytest tests/test_rust_parity.py
```

## Commands

| Command | Result |
|---|---|
| `wg hash FILE...` | SHA-256 in the `sha256sum` format |
| `wg scan PATH` | Known-bad hashes, LOLDrivers hashes, YARA rules, script and shell patterns, double extensions and file-name tricks, with the same points as Python. Uses `$WAREGONE_HOME/allowlist.txt` |
| `wg scan PATH --rules DIR` | Use the `*.yar` files of DIR instead of the bundled rules |
| `wg scan PATH --no-yara` | Only the built-in EICAR check (no YARA) |
| `wg scan PATH --json` | The same JSON keys as `waregone scan --json` |
| `wg scan PATH -j N` | N threads (0 = one for each CPU, the default) |
| `wg scan PATH... --jsonl` | One JSON line for each file as soon as it is scanned (also clean files), then `{"type":"done",...}`. The desktop app uses this |
| `wg guard DIR...` | Watch folders: mass encryption, canary files, malware drops. Events also go to `$WAREGONE_HOME/events.log` |
| `wg guard DIR --response suspend` | Also suspend the attacking process (`kill`: suspend, then kill) |

Exit codes: 0 no threats, 1 threats found, 2 error. These are the same as the Python version.

## `wg guard`

The same signals, points and texts as `waregone watch`:

| Signal | Points |
|---|---|
| File created or changed | 0.5 each, at most 30 |
| High-entropy content that does not match the extension | 10 each |
| Rename to the same new, unknown extension (5 or more files) | 5 each |
| Ransom-note name / name and ransom words | 15 / 40 (notes at most 80) |
| Score 100 or more in 10 s | `mass_encryption` alert |
| Any change to a canary file | `canary_touched` alert |

The guard acts on a process only for these two alerts, only when the process has a file in
the watched folder open, at most 3 processes, and never on a protected or own process.

Test it safely:

```bash
fake-ransom prepare /tmp/wg-sandbox --files 60
wg guard /tmp/wg-sandbox --response suspend &
fake-ransom attack /tmp/wg-sandbox --delay-ms 20 --linger 15
```

In this test, the guard suspended the simulator after 3 of 62 files: the first file it
touched was the canary `!000_waregone_canary.docx`.

Guard differences from Python:

- No quarantine of malicious files yet (alert only).
- Open-file attribution is Linux only (`/proc`). On Windows only the weak "top writer"
  guess is available, so the guard does not act on a process there yet.
- `--response suspend` is not available on Windows yet (`kill` works).

## `wg-agent`

The agent runs `wg guard` without a terminal. The desktop app ("Background agent" page)
talks to it, starts it and shows its alerts. The dashboard shows "On (agent)".

| Command | Result |
|---|---|
| `wg-agent run` | Start the agent in the foreground (Ctrl+C stops it) |
| `wg-agent status` | Show the state. Exit code 3 if the agent does not run |
| `wg-agent alerts` | Show the last alerts |
| `wg-agent stop` | Stop the agent |
| `wg-agent config` | Show the settings (`$WAREGONE_HOME/agent.json`) |
| `wg-agent service print` / `install` / `uninstall` | systemd **user** unit (`~/.config/systemd/user/wg-agent.service`) |

`service install` writes the unit only. To start the agent at login:

```bash
systemctl --user daemon-reload
systemctl --user enable --now wg-agent.service
```

Settings in `agent.json`: `paths` (default: Documents, Desktop, Pictures, Music, Videos,
Downloads), `response` (`alert`, `suspend`, `kill`), `canaries`, `scan`, `threshold`.

Socket: `$WG_AGENT_SOCKET`, else `$XDG_RUNTIME_DIR/waregone/agent.sock`. The folder is
0700, the socket 0600, and the agent accepts only connections from the same user
(`SO_PEERCRED`). One JSON object per line:

| Request | Answer |
|---|---|
| `{"cmd":"ping"}` | `{"ok":true,"version":...}` |
| `{"cmd":"status"}` | paths, response, uptime, event and alert counts, last alert |
| `{"cmd":"alerts","after":N,"limit":M,"alerts_only":true}` | events with a sequence number above N |
| `{"cmd":"stop"}` | the agent stops |

## The desktop app uses `wg`

The app scans with `wg` when it finds the program (`rust/target/release/wg`,
`~/.local/bin/wg` or PATH; `WAREGONE_WG` sets the path, `WAREGONE_WG=off` turns it off).
Settings > Scan engine: "Automatic" or "Python only". `waregone/rust_engine.py`:

1. `wg scan --jsonl` scans all files on all CPUs.
2. Files with `details.deep_analysis` (PE, ELF, ZIP, OLE) are scanned again by Python.
3. ClamAV and VirusTotal (if on) run in Python on the `wg` results.

The results are the same as a Python-only scan (`tests/test_rust_engine.py`).
The deep analysis in Python is now the slow part (about 75 ms for each ELF file):

| Folder | Files | Deep files | `wg` only | App (hybrid) | Python only |
|---|---|---|---|---|---|
| `/usr/lib/python3.14` | 5,122 | 172 | 0.2 s | 6.0 s | 15.2 s |
| A desktop folder | 66,214 | 1,201 | 19 s | 145 s | |

## Self-detection

The binaries contain the YARA rules and the pattern table. In plain text, every scanner
(also Waregone) would flag `wg` as ransomware. `wg-core/build.rs` stores them encoded and
the library decodes them in memory at start, as antivirus products do. The pattern table
is in `crates/wg-core/data/patterns.tsv`. It must stay the same as `SCRIPT_PATTERNS` and
`SHELL_PATTERNS` in Python (the parity samples test this).

## Differences from Python (today)

- No deep analysis of PE, ELF, ZIP and OLE files yet, and no PE masquerade and
  anti-monitoring checks. For these kinds, Python can give a higher score.
  `details.deep_analysis` tells you when this applies.
- No ClamAV and no VirusTotal.
- A folder that cannot be read is reported as an `error` result. Python skips it silently.
- yara-x is stricter than libyara. A community rule file that libyara accepts can fail in
  yara-x. `wg` then leaves that file out and shows a note.

## Build without YARA

```bash
cargo build --release --no-default-features -p wg-core
```

The `yara` feature (on by default) adds the yara-x engine. Without it, the scanner uses
the built-in EICAR check, as Python does when `yara-python` is not installed.

## Speed

5,122 files (155 MB, `/usr/lib/python3.14`), hashes + YARA + heuristics:

| Scanner | Time |
|---|---|
| `wg scan` (all CPUs) | 0.20 s |
| `wg scan -j 1` | 0.44 s |
| `waregone scan --jobs 8` (Python, also deep analysis) | 15.2 s |
