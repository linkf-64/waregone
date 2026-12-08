# Learn Rust by building Waregone

This walkthrough teaches Rust from zero. You do not read a book first. Each lesson adds one
real part to Waregone and teaches the Rust ideas that this part needs.

At the end of Part 4 you have:

- `wg scan`: a fast malware scanner in Rust (hashes and YARA).
- `wg guard`: ransomware detection that watches folders.
- `wg-agent`: a system service that protects the computer when the app is closed.
- The Waregone desktop app, which uses your Rust code.

## How to use a lesson

Each lesson has the same parts:

| Part | What it is |
|---|---|
| **Goal** | What works at the end of the lesson |
| **New Rust ideas** | The concepts that the lesson teaches, with a short explanation |
| **Steps** | Small steps. Do them in sequence. Each step tells you what to do and why |
| **Check** | Commands and the output that you must see. If you see it, the step is correct |
| **Hint** | Collapsed. Open it only when you are stuck |
| **Answer** | Collapsed. Open it only after you try. Then type it yourself, do not copy it |
| **Commit** | The git command that saves your work |
| **Journal** | 2 or 3 questions. Write the answers in `docs/journal.md` in your own words |

Rules that make you faster:

1. Type the code yourself. Do not copy and paste. Your hands learn the syntax.
2. Run `cargo run` or `cargo test` after each small change. Small errors are easy to fix.
3. Read the compiler error from the top. The Rust compiler often tells you the fix.
4. If you are stuck for more than 20 minutes, send the error to Claude.
5. When a lesson is done, tell Claude "lesson N done". Claude reviews your code and writes
   the next lessons if they do not exist yet.

## Time

One lesson takes about 1 to 3 hours. At 8 hours each week, Parts 1 to 4 take about
10 to 12 weeks. More hours each week make it faster.

## Lessons

Lessons with a link are ready. Claude writes the other lessons when you reach them, so they
match your code.

### Part 1: the hash scanner, `wg scan` (about 2 to 3 weeks)

| # | Lesson | What you build | New Rust ideas |
|---|---|---|---|
| 1 | [Install Rust and run your first program](01-first-program.md) | The `core/` project, `wg` prints a message | cargo, `main`, `println!`, macros |
| 2 | [Variables, functions and tests](02-functions-and-tests.md) | `format_size(1536)` gives `"1.5 KB"` | `let`, `mut`, number types, `if`, `String`, `#[test]` |
| 3 | [Hash a file](03-hash-a-file.md) | The SHA-256 hash of any file | crates, `Result`, `?`, borrowing (`&`), `&mut` |
| 4 | [The command line](04-command-line.md) | `wg hash FILE` gives the same output as `sha256sum` | `struct`, `enum`, `match`, `derive`, clap |
| 5 | Walk a folder | `wg scan DIR` hashes every file, and continues after errors | `for` loops, iterators, `match` on `Result`, `continue` |
| 6 | Load the hash list | `wg scan` reports files on the Waregone hash list (`hashes.txt`) | `HashSet`, string parsing, `Option` |
| 7 | Modules and integration tests | Code in `lib.rs` and modules. A test with 1,000 temporary files | `mod`, `pub`, `use`, dev-dependencies, `tempfile` |
| 8 | JSON output and exit codes | `wg scan --json`, exit codes 0, 1 and 2 like the Python version | `serde`, `derive(Serialize)`, `ExitCode` |
| 9 | Make it fast | `wg scan --jobs N`. A speed comparison with `waregone scan` | closures, `rayon`, threads, `Send` and `Sync` |

### Part 2: the ransomware guard, `wg guard` (about 2 to 3 weeks)

| # | Lesson | What you build | New Rust ideas |
|---|---|---|---|
| 10 | Entropy | A number from 0 to 8 that shows if data looks encrypted | `f64`, arrays, iterator methods (`map`, `sum`) |
| 11 | A safe ransomware simulator | `fake-ransom` changes files in its own temporary folder only, and refuses all other folders | path checks, `rand`, a second binary |
| 12 | Watch a folder | Print each file change as it happens | the `notify` crate, channels (`mpsc`) |
| 13 | The detection rule | Alert when many files change quickly and the new data has high entropy | `struct` with state, `impl`, `VecDeque`, `Instant`, `Duration` |
| 14 | Canary files | Decoy files that give an alert when something changes them, and that clean up | the `Drop` trait |
| 15 | Stop the attacker | Find the process that changes the files and suspend it | `sysinfo`, `#[cfg(unix)]` and `#[cfg(windows)]` |

### Part 3: YARA and the desktop app (about 2 weeks)

| # | Lesson | What you build | New Rust ideas |
|---|---|---|---|
| 16 | YARA rules | `wg scan --rules DIR` with the `yara-x` engine | using a large library, lifetimes (a first look) |
| 17 | One result format | A JSON format that Python and Rust share, in `docs/INTERFACES.md` | `enum` with data, `serde` attributes |
| 18 | The app uses `wg` | The Python app runs `wg` and reads its JSON. It uses the Python scanner if `wg` is not there | (Python) `subprocess`, testing both paths |
| 19 | Continuous integration | GitHub Actions runs `cargo test` and `pytest` on Linux and Windows | CI, `cargo clippy`, `cargo fmt --check` |

### Part 4: the always-on agent, `wg-agent` (about 3 weeks)

| # | Lesson | What you build | New Rust ideas |
|---|---|---|---|
| 20 | A Cargo workspace | Split the code into `wg-scan`, `wg-guard`, `wg-cli` and `wg-agent` | workspaces, library crates |
| 21 | Async Rust | The agent runs the guard and waits for commands at the same time | `async`, `.await`, `tokio`, tasks |
| 22 | Talk to the agent | A Unix socket that only your user can open. Commands: `status`, `alerts` | sockets, file permissions, JSON lines |
| 23 | A systemd service | The agent starts at boot and restarts after a crash | systemd unit files, logs to the journal |
| 24 | The app shows the agent | Agent status and alerts in the desktop app. Release v0.7 | (Python) socket client |

### Part 5: advanced, optional

- An eBPF kernel sensor in Rust with the `aya` crate. This replaces bpftrace.
- An evaluation lab with real malware in an isolated VM, for real detection numbers.
- A Windows service with a named pipe.

### Side quests (no code)

Do these when you want a break from code:

- Check the 9 `verified=False` entries in `waregone/ransomware.py` and
  `waregone/recovery/decryptors.py` against https://www.nomoreransom.org/. Correct or remove each one.
- Check the download sources in `waregone/detect/updates.py`. They are marked UNVERIFIED.

## Progress

| Lesson | Done | Date |
|---|---|---|
| 1 | | |
| 2 | | |
| 3 | | |
| 4 | | |
