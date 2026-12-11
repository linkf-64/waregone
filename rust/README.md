# Waregone Rust core

| Crate | Kind | Contents |
|---|---|---|
| `wg-core` | library | SHA-256 hashing, hash lists, folder walk, file kinds, YARA rules (yara-x), heuristics, allowlist, the scanner |
| `wg` | binary | `wg hash`, `wg scan` |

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

Exit codes: 0 no threats, 1 threats found, 2 error. These are the same as the Python version.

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
