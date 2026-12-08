# Lesson 1: Install Rust and run your first program

**Goal:** Rust is installed, and the new `core/` project prints a message.

**Time:** about 1 hour.

## New Rust ideas

| Idea | Short explanation |
|---|---|
| `rustc` | The Rust compiler. It changes your source code into a program that the computer can run. |
| `cargo` | The Rust build tool. It makes projects, downloads libraries, compiles, runs and tests. You use `cargo` for almost everything, and you seldom use `rustc` directly. |
| crate | A Rust package. Your project is a crate. Libraries that you download are also crates. |
| `fn main()` | The function where your program starts. |
| `println!` | A **macro** that prints a line. The `!` tells you that it is a macro, not a function. A macro writes code for you when the program compiles. |

## Before you start: save the v0.5 work

The v0.5 app changes are not committed yet. Commit them now, so that your Rust work is
separate from them.

1. Go to the project folder:
   ```bash
   cd ~/projects/waregone
   ```
2. Show the changed files:
   ```bash
   git status
   ```
3. Add all changes to the next commit:
   ```bash
   git add -A
   ```
4. Make the commit:
   ```bash
   git commit -m "v0.5.0: desktop app, admin helper, roadmap and Rust walkthrough"
   ```
5. Give the commit a version tag:
   ```bash
   git tag v0.5.0
   ```

**Check:** `git status` says `nothing to commit, working tree clean`.

## Steps

### Step 1: Install Rust

The official installer is `rustup`. It installs `rustc`, `cargo`, the formatter `rustfmt`
and the linter `clippy` into `~/.cargo` and `~/.rustup`. It does not need root.

1. Run the installer:
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```
2. When it asks, select `1) Proceed with standard installation`.
3. Close the terminal and open a new one. The new terminal reads the new `PATH`.

**Check:**

```bash
rustc --version
cargo --version
```

Each command prints a version number, for example `cargo 1.9x.0`.

<details><summary>Hint: "command not found" in fish</summary>

Your login shell is fish. If the new terminal does not find `cargo`, add the folder to your
`PATH` one time:

```fish
fish_add_path ~/.cargo/bin
```
</details>

### Step 2: Install rust-analyzer in your editor

rust-analyzer shows errors while you type, shows the type of each value, and completes code.
It makes learning much faster.

- VS Code: install the extension **rust-analyzer**.
- Other editors: refer to https://rust-analyzer.github.io/.

### Step 3: Make the project

1. Go to the project folder:
   ```bash
   cd ~/projects/waregone
   ```
2. Make a new crate in the folder `core`. Its name is `wg`:
   ```bash
   cargo new core --name wg
   ```

Cargo made these files:

| File | Purpose |
|---|---|
| `core/Cargo.toml` | The project settings: name, version, Rust edition, and later the libraries that you use |
| `core/src/main.rs` | The source code of the program |

Open `core/src/main.rs`. It contains:

```rust
fn main() {
    println!("Hello, world!");
}
```

- `fn` starts a function. `main` is its name. `()` shows that it takes no inputs.
- The code of the function is between `{` and `}`.
- The line ends with `;`. Most lines in Rust end with `;`.

### Step 4: Tell git to ignore the build folder

Cargo puts compiled files in `core/target/`. This folder becomes large, and you must not commit it.

1. Open `.gitignore` in the project root.
2. Add this line at the end:
   ```text
   /core/target/
   ```

### Step 5: Run the program

1. Go to the crate folder:
   ```bash
   cd ~/projects/waregone/core
   ```
2. Compile and run:
   ```bash
   cargo run
   ```

**Check:** The last line of the output is `Hello, world!`.

`cargo run` does two things: it compiles the program (`cargo build`), then it starts it. The
compiled program is in `target/debug/wg`. You can also start it directly:

```bash
./target/debug/wg
```

### Step 6: Change the message

Change the program so that it prints these 2 lines:

```text
wg 0.1.0
Waregone core in Rust
```

Do not type `0.1.0` yourself. Read it from `Cargo.toml` with the macro `env!("CARGO_PKG_VERSION")`.
Cargo gives this value to the compiler.

`println!` can put values into the text. Each `{}` is a place for one value:

```rust
let name = "Waregone";
println!("Hello, {}!", name);   // prints: Hello, Waregone!
println!("Hello, {name}!");     // the same, with the name in the braces
```

`let` makes a variable. Text after `//` is a comment, and the compiler ignores it.

<details><summary>Hint</summary>

You need 2 `println!` lines. The first one has a `{}` and the `env!(...)` value.
</details>

<details><summary>Answer</summary>

```rust
fn main() {
    println!("wg {}", env!("CARGO_PKG_VERSION"));
    println!("Waregone core in Rust");
}
```
</details>

**Check:** `cargo run` prints the 2 lines.

### Step 7: Make an error on purpose

You will see many compiler errors. Learn to read them now, while the program is small.

1. Remove the `;` at the end of the first `println!` line.
2. Run `cargo run`.
3. Read the error. Find these parts:
   - `error: expected ';'`: what is wrong.
   - `--> src/main.rs:2:...`: the file, the line and the column.
   - `help:`: the fix that the compiler suggests.
4. Put the `;` back.
5. Now remove the last `"` in the same line, and read that error too. Then fix it.

### Step 8: Use the formatter and the linter

| Command | What it does |
|---|---|
| `cargo fmt` | Formats your code in the standard Rust style. It changes your files. |
| `cargo clippy` | Finds code that works but is not good Rust. It does not change your files. |

1. Run `cargo fmt`.
2. Run `cargo clippy`.

**Check:** `cargo clippy` shows no warnings.

Do these 2 commands before each commit from now on.

## Commit

```bash
cd ~/projects/waregone
git add .gitignore core
git commit -m "core: lesson 1, first Rust program"
```

**Check:** `git status` does not show `core/target/`.

## Journal

Write the answers in `docs/journal.md`:

1. What is the difference between `rustc` and `cargo`?
2. How do you know that `println!` is a macro?
3. What did the compiler tell you in step 7, and where was the fix?
