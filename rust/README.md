# Waregone Rust core

| Crate | Kind | Contents |
|---|---|---|
| `wg-core` | library | SHA-256 hashing, hash lists, folder walk, file kinds, YARA rules (yara-x), heuristics, allowlist, the scanner |
| `wg-guard` | library | Ransomware guard: mass-encryption detector, canary files, process attribution, safe suspend/kill, folder watcher |
| `wg-agent` | binary | Background agent: runs the guard all the time, keeps the alerts, answers the desktop app on a local socket |
| `wg` | binary | `wg hash`, `wg scan`, `wg guard` |
| `fake-ransom` | binary (test tool) | Safe ransomware simulator. Works only in its own sandbox in the temp folder |

## Build and test

Needs Rust 1.95 or newer (yara-x needs it). CI (`.github/workflows/ci.yml`) runs fmt,
clippy (warnings are errors) and the tests on Linux and Windows, checks Rust 1.95, runs the
Python tests on Python 3.10 and 3.13 (Linux) and 3.12 (Windows), and runs all Python tests
with the Rust binaries. All jobs block, the Windows jobs too.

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
| `wg guard DIR --quarantine [--vault DIR]` | Move malicious files that appear in the folder to the quarantine vault |
| `wg scan PATH --quarantine [--vault DIR]` | Move malicious files to the vault after the scan (as `waregone scan --quarantine`) |
| `wg quarantine list` / `restore ID [--dest PATH]` / `delete ID` | The vault (default `~/.waregone/quarantine`, `--vault DIR`) |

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

Open-file attribution and the response by system:

| | Linux | Windows |
|---|---|---|
| Open files | `/proc/<pid>/fd` | Restart Manager: the file, then the 64 most recently changed files of its folder. Windows Search processes are ignored |
| Suspend | SIGSTOP | Suspend every thread (Toolhelp snapshot + `SuspendThread`) |
| Kill | SIGSTOP, then SIGKILL | Suspend, then `TerminateProcess` |

Python uses psutil for the same steps. The Windows tests (`suspend_and_kill_a_child_windows`,
`open_file_is_found_with_restart_manager`) run in CI on Windows and pass.

## Quarantine

`wg-core/src/quarantine.rs` uses the same vault format as `waregone/quarantine.py`:
`<id>.bin` (content XOR 0xA5) and `<id>.json` (`id`, `original_path`, `sha256`, `reasons`,
`quarantined_at`). The desktop app, `waregone quarantine` and `wg quarantine` can list,
restore and delete the items of the other. Differences: Rust copies in blocks (not the
whole file in memory), makes new vault files with mode 0600, and removes the vault copy
again if the original file cannot be removed. A restore never overwrites a file.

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
| `wg-agent service print` / `install` / `uninstall` | Start at login: systemd **user** unit (`~/.config/systemd/user/wg-agent.service`), or on Windows the `Run` registry value of the user |

Linux: `service install` writes the unit only. To start the agent at login:

```bash
systemctl --user daemon-reload
systemctl --user enable --now wg-agent.service
```

Windows: `service install` writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
value `WaregoneAgent` = `"<folder>\wg-agentw.exe" run`. No administrator rights are
necessary. `wg-agentw.exe` is the same agent without a console window, so no window
opens at login. It writes start errors to `$WAREGONE_HOME\wg-agentw.log`. The app button
"Start at login..." runs `service install` and starts the agent. Windows does not restart
the agent after a crash (systemd does).

Settings in `agent.json`: `paths` (default: Documents, Desktop, Pictures, Music, Videos,
Downloads), `response` (`alert`, `suspend`, `kill`), `canaries`, `scan`, `threshold`,
`quarantine` (move malicious files to the vault) and `vault` (default
`$WAREGONE_HOME/quarantine`, the desktop app default). The app page "Background agent" has
a check box for `quarantine`; it applies at the next agent start.

Linux socket: `$WG_AGENT_SOCKET`, else `$XDG_RUNTIME_DIR/waregone/agent.sock`. The folder is
0700, the socket 0600, and the agent accepts only connections from the same user
(`SO_PEERCRED`).

Windows named pipe: `$WG_AGENT_SOCKET`, else `\\.\pipe\waregone-agent-<USERNAME>`. The
agent makes the first pipe instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`), so a second agent or
another program cannot take the name. Remote clients are refused. The default pipe
security applies: other users can open the pipe for read only, so they cannot send a
request. The Windows tests run in CI on Windows and pass.

One JSON object per line:

| Request | Answer |
|---|---|
| `{"cmd":"ping"}` | `{"ok":true,"version":...}` |
| `{"cmd":"status"}` | paths, response, uptime, event and alert counts, last alert |
| `{"cmd":"alerts","after":N,"limit":M,"alerts_only":true}` | events with a sequence number above N |
| `{"cmd":"stop"}` | the agent stops |

## The desktop app uses `wg`

The app scans with `wg` when it finds the program (`rust/target/release/wg`,
`~/.local/bin/wg`, or `waregone-wg` in PATH; WireGuard also has a `wg`; `WAREGONE_WG` sets the path, `WAREGONE_WG=off` turns it off).
Settings > Scan engine: "Automatic" or "Python only". `waregone/rust_engine.py`:

1. `wg scan --jsonl` scans all files on all CPUs.
2. Files whose deep analysis is not in Rust yet (`details.deep_analysis` starts with
   "not in the Rust scanner yet") are scanned again by Python: some OLE files (see
   "OLE files"), unusual PE files (see "PE analysis"), and ZIP files with
   such members, with bzip2/LZMA members or with a VBA macro project.
3. ClamAV and VirusTotal (if on) run in Python on the `wg` results. The app starts `wg`
   with `--no-clamav`, so no file is scanned twice.

The results are the same as a Python-only scan (`tests/test_rust_engine.py`).

| Folder | Files | Rescanned by Python | Before the ELF port | Now |
|---|---|---|---|---|
| `/usr/lib/python3.14` | 5,122 | 1 | 6.0 s | 1.3 s |
| A desktop folder | 66,214 | 47 | 145 s | 25.7 s |
| A projects folder | 31,195 | 16 | | 17.7 s |

## ELF analysis

`wg-core/src/elf.rs` does the same checks as `waregone/detect/elfscan.py`: suspicious
strings, persistence paths, UPX, no section headers, high-entropy sections, statically
linked and stripped, ptrace, LD_PRELOAD hook exports and the reverse-shell imports.
Python uses pyelftools 0.33. A file that pyelftools cannot read is "Malformed ELF", and
the checks after the error do not run. The Rust parser does the same reads and checks in
the same order, so it gives the same result also for broken files. The entropy is
computed as in CPython 3.12 (compensated `sum`), so the values in the reasons are the same.

Test result: 600 system files and 600 damaged ELF files (cut short, random bytes
changed; 206 of them "Malformed ELF") gave the same score, reasons and details in both.

`wg-core/src/antimonitor.rs` does the anti-monitoring check for ELF files and scripts
(Python `antimonitor.static_hits`). Before, Rust did not do it for scripts.

## ZIP and OOXML analysis

`wg-core/src/zip.rs` reads ZIP files as CPython 3.12 `zipfile` does, step by step: the
end records (also zip64 and data in front of the archive), the central directory, the
file name rules (cp437 or UTF-8, the 0x7075 field), the local header checks, the
overlapped-entry check, and the chunked read loop with the CRC check. So a damaged
member fails at the same place, and Python and Rust see the same member data. Deflate
uses the `zlib-rs` backend of `flate2` (a port of zlib, as in CPython).

`Worker::scan_zip` in `scan.rs` follows `archives.scan_zip` and `Scanner._scan_zip`: OOXML
macro projects, Excel 4.0 sheets and remote templates, zip bombs, encrypted members,
path traversal names, nesting (3 levels), the limits (1000 members, 64 MB for each
member, 256 MB in total), and each member as its own finding with all checks.

Test result: 36 samples and 15,000 damaged ZIP files gave the same score, reasons and
details in both. About 7 % went to Python (bzip2/LZMA, macros, PE members).

## PE analysis

`wg-core/src/pe.rs` does the same checks as `waregone/detect/pescan.py`: suspicious
imports, UPX and packer sections, writable and executable sections, high-entropy
sections and overlay, non-standard section names, the Authenticode check, embedded PE
files in resources and overlay, TLS callbacks, .NET, the version information and the
imphash (`ordlookup.rs` has the pefile ordinal tables). Python uses pefile 2024.8.26.
The Rust parser does the same reads in the same order, also the pefile limits and the
Python slice rules, so it gives the same result also for damaged files.

`masquerade.rs` (names that imitate system programs, also with the version information)
and the PE part of `antimonitor.rs` are also in Rust now.

Some files go to Python, because pefile behaves there in a way that the port does not
copy: files that pefile cannot load, errors that are not a `PEFormatError` (rich header,
some debug and load configuration entries), sections that overlap in memory, a writable
and executable section named PAGE, and files that make pefile loop for a long time.

Test result: 5,394 files (PE files built with clang and lld-link, damaged copies, and
PE files in ZIP files) gave the same score, reasons and details in both. About 8 %
went to Python.

## OLE files

Python checks OLE files (old Office files, MSI) with oletools: `archives.ole_macro_hits`.
That check gives hits only when oletools finds VBA macros.

1. `wg-core/src/ole.rs` is a fast first check. It does not parse the file. It proves
   that oletools cannot find macros: no storage named "VBA", no `Attribut\0` (the start
   of compressed VBA code, also split across two 64-byte sectors), no PowerPoint
   streams, no ZIP, XML or MHT data, and normal sector sizes. Then the result is "no
   hits", as in Python.
2. Other OLE files go to `wg-core/src/olevba.rs`, a port of olevba 0.60.2 and olefile
   0.47: the OLE parse with the olefile defect rules, the VBA project `dir` stream, the
   module streams, compressed code in other streams, MS-OVBA decompression, the form
   strings, and the keyword scanner (auto-run macros, suspicious keywords, URLs, IP
   addresses, executable names, hex and base64 strings). Python's `re` rules for `\w`,
   `\s` and case-insensitive matches are copied (`probe` in `olevba.rs`).

These OLE files still go to Python: PowerPoint files, Excel files (the Excel 4.0 macro
check uses plugin_biff), VBA projects with a code page other than 1252, very deep
directory trees, and files that make the parse very large.

Test result: 11,000 OLE files gave the same score, reasons and details in both. They
were built with random streams, real VBA projects (a compressor written for the test,
checked against olevba), forms, compressed code outside the project, `Attribut\0` split
across sectors that are not next to each other, and damaged copies. About 8 % went to
Python.

## ClamAV and VirusTotal

`wg-core/src/engines.rs` does the same as `detect/clamav.py` and `detect/virustotal.py`.
`wg scan` uses the same options as `waregone scan`:

| Option | Effect |
|---|---|
| (none) | Use a clamd daemon (unix socket, `CLAMD_TCP`, 127.0.0.1:3310 on Windows) or `clamdscan` if one is found |
| `--clamav` | Also allow `clamscan` (slow: it loads the database for each file) |
| `--no-clamav` | Do not use ClamAV |
| `--vt` | Look up the SHA-256 of suspicious files (needs `WAREGONE_VT_API_KEY`) |

The VirusTotal request uses the system `curl` program (in Windows 10 and later, and in
all common Linux systems), so `wg` has no TLS library. The API key goes to curl on stdin,
so it is not in the process list. Only the SHA-256 is sent. The rate limit
(`WAREGONE_VT_RATE`, 4 a minute by default) and the cache (`$WAREGONE_HOME/vt_cache.json`)
are shared with Python.

Test result: a fake clamd (TCP), a fake `clamdscan` and a fake VirusTotal server gave
the same score, reasons, engine hits and details in both (`tests/test_rust_engine.py`).

## Self-detection

The binaries contain the YARA rules and the pattern table. In plain text, every scanner
(also Waregone) would flag `wg` as ransomware. `wg-core/build.rs` stores them encoded and
the library decodes them in memory at start, as antivirus products do. The pattern table
is in `crates/wg-core/data/patterns.tsv`. It must stay the same as `SCRIPT_PATTERNS` and
`SHELL_PATTERNS` in Python (the parity samples test this).

## Differences from Python (today)

- No deep analysis of unusual PE files and some OLE files yet (also as ZIP members), no
  bzip2/LZMA ZIP members, and no macro analysis of OOXML files with a VBA project. For
  these files, Python can give a higher score.
  `details.deep_analysis` tells you when this applies.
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
