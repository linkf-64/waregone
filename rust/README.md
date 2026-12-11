# Waregone Rust core

| Crate | Kind | Contents |
|---|---|---|
| `wg-core` | library | SHA-256 hashing, hash lists, folder walk, the scanner |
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
| `wg scan PATH` | Known-bad hashes (bundled list and `waregone update` lists) and LOLDrivers hashes |
| `wg scan PATH --json` | The same JSON keys as `waregone scan --json` |
| `wg scan PATH -j N` | N threads (0 = one for each CPU, the default) |

Exit codes: 0 no threats, 1 threats found, 2 error. These are the same as the Python version.

## Differences from Python (today)

- Only hash checks. YARA and the heuristics come later, so Python can give a higher score.
- A folder that cannot be read is reported as an `error` result. Python skips it silently.
