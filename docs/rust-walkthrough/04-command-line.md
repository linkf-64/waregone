# Lesson 4: The command line

**Goal:** `wg` is a real command with subcommands and help text:

```text
wg hash FILE     the SHA-256 hash of a file, in the same format as sha256sum
wg size FILE     the size of a file, for example "1.5 KB"
wg scan PATH     (not ready yet, lesson 5)
```

**Time:** about 2 hours.

## New Rust ideas

| Idea | Short explanation |
|---|---|
| `struct` | A type that groups named values ("fields"). |
| `enum` | A type that is **one of** a list of variants. Each variant can hold its own data. |
| `match` | Does a different thing for each variant of an enum. The compiler makes sure that you handle all variants. |
| `#[derive(...)]` | Tells the compiler to write code for your type automatically. clap uses it to make a command-line parser from your struct. |
| `///` | A documentation comment. clap uses it as the help text. |
| `PathBuf` | A file path that you own. `&Path` is the borrowed version, like `String` and `&str`. |
| closure, `\|\| ...` | A small function without a name, written inline. |

## Background: `struct`, `enum` and `match`

Read these examples. Do not type them.

A `struct` groups values:

```rust
struct Finding {
    path: String,
    size: u64,
}

let f = Finding { path: String::from("/tmp/x"), size: 12 };
println!("{} has {} bytes", f.path, f.size);
```

An `enum` is one of several variants:

```rust
enum Verdict {
    Clean,
    Malware { family: String },
    Error(String),
}
```

`match` handles each variant. You must handle all of them, or the code does not compile:

```rust
match verdict {
    Verdict::Clean => println!("clean"),
    Verdict::Malware { family } => println!("malware: {family}"),
    Verdict::Error(message) => println!("error: {message}"),
}
```

This is why Rust programs have fewer bugs: if you add a new variant later, the compiler shows
you every `match` that must handle it.

`Result` and `Option` are enums too. `Result` has the variants `Ok(value)` and `Err(error)`.

## Steps

Work in `core/`.

### Step 1: Add clap

clap is the most popular command-line library for Rust.

```bash
cd ~/projects/waregone/core
cargo add clap@4 --features derive
```

`--features derive` turns on the part of clap that works with `#[derive(Parser)]`.

### Step 2: Describe the command line

You describe the command line with a struct and an enum. clap reads them and makes the parser,
the help text and the error messages.

1. Add these lines at the top of `main.rs`:
   ```rust
   use clap::{Parser, Subcommand};
   use std::path::PathBuf;
   ```
2. Add this code above `main`:
   ```rust
   /// Waregone core: a fast malware scanner.
   #[derive(Parser)]
   #[command(name = "wg", version)]
   struct Cli {
       #[command(subcommand)]
       command: Command,
   }

   #[derive(Subcommand)]
   enum Command {
       /// Print the SHA-256 hash of a file
       Hash {
           /// The file to hash
           file: PathBuf,
       },
       /// Print the size of a file
       Size {
           /// The file to measure
           file: PathBuf,
       },
       /// Scan a file or a folder for malware
       Scan {
           /// The file or folder to scan
           path: PathBuf,
       },
   }
   ```
   - `#[derive(Parser)]` makes clap write the parser for `Cli`.
   - `#[command(subcommand)]` says: the field `command` is one of the subcommands.
   - Each variant of `Command` is one subcommand. clap changes `Hash` into `hash`.
   - Each field in a variant is one argument.

### Step 3: Use the parsed command in `main`

1. Delete everything inside `main`. Keep the functions and the tests.
2. Change `main` so that it gives back `anyhow::Result<()>`. `()` means "no value". With
   this return type you can use `?` in `main`. If `main` gives back an error, Rust prints it
   and the program stops with exit code 1.
3. Parse the command line:
   ```rust
   let cli = Cli::parse();
   ```
4. Write a `match cli.command { ... }` with 3 arms:
   - `Command::Hash { file }`: hash the file with `hash_file`, and print the hash, 2 spaces and
     the path. `sha256sum` uses this format. Print a path with `file.display()`.
   - `Command::Size { file }`: get the size and print it with `format_size`. The size is
     `fs::metadata(&file)?.len()`.
   - `Command::Scan { path }`: print `scan is not ready yet: <path>`.
5. After the `match`, give back `Ok(())`.

<details><summary>Hint: the shape of main</summary>

```rust
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Hash { file } => {
            // 2 lines
        }
        Command::Size { file } => {
            // 2 lines
        }
        Command::Scan { path } => {
            // 1 line
        }
    }
    Ok(())
}
```

`hash_file` needs a `&Path`. You have a `PathBuf`. Give it `&file`: Rust changes `&PathBuf`
into `&Path` automatically.
</details>

<details><summary>Answer</summary>

```rust
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Hash { file } => {
            let hash = hash_file(&file)?;
            println!("{hash}  {}", file.display());
        }
        Command::Size { file } => {
            let bytes = fs::metadata(&file)?.len();
            println!("{}", format_size(bytes));
        }
        Command::Scan { path } => {
            println!("scan is not ready yet: {}", path.display());
        }
    }
    Ok(())
}
```
</details>

### Step 4: Try the command line

To give arguments to your program through cargo, put them after `--`. The arguments before
`--` are for cargo, the arguments after it are for `wg`.

1. Show the help:
   ```bash
   cargo run -- --help
   ```
2. Show the help of one subcommand:
   ```bash
   cargo run -- hash --help
   ```
3. Hash a file, and compare with `sha256sum`:
   ```bash
   cargo run -- hash Cargo.toml
   sha256sum Cargo.toml
   ```
4. Show a size:
   ```bash
   cargo run -- size Cargo.lock
   ```
5. Give a wrong subcommand:
   ```bash
   cargo run -- hsh Cargo.toml
   ```

**Check:**

- The help shows the 3 subcommands with the text from your `///` comments.
- `hash` prints exactly the same line as `sha256sum`.
- `size` prints a value like `25.3 KB`.
- `hsh` gives an error, and clap suggests `hash`. You wrote no code for this.

### Step 5: Better error messages

1. Hash a file that does not exist:
   ```bash
   cargo run -- hash no-such-file
   ```
   The error is `Error: No such file or directory (os error 2)`. It does not say which file.
   In a scan of 100,000 files, this message does not help.

2. Add the `Context` trait from anyhow at the top of the file:
   ```rust
   use anyhow::Context;
   ```
3. In `hash_file`, change the line with `File::open` to add a message to the error:
   ```rust
   let mut file = fs::File::open(path)
       .with_context(|| format!("cannot open {}", path.display()))?;
   ```
   `|| format!(...)` is a closure: a small function with no inputs. anyhow calls it only if
   there is an error. Thus the program makes the message text only when it needs it.

4. Run the command from step 5.1 again.

**Check:** The output is:

```text
Error: cannot open no-such-file

Caused by:
    No such file or directory (os error 2)
```

5. Show the exit code of the last command:
   ```bash
   echo $status
   ```
   (In bash or zsh, use `echo $?`.) The exit code is `1`. Scripts use the exit code to see that
   the command failed.

6. Do the same for `size`: add a context message to `fs::metadata`.

### Step 6: Install `wg` for your user

1. Compile an optimized program and copy it to `~/.cargo/bin`:
   ```bash
   cargo install --path .
   ```
2. Run it from any folder:
   ```bash
   cd ~
   wg hash .bashrc
   ```

**Check:** `wg --version` prints `wg 0.1.0`.

> **CAUTION:** WireGuard also has a command with the name `wg`. If you install WireGuard later,
> one command hides the other. Run `which wg` to see which one runs. To remove your `wg`, run
> `cargo uninstall wg`.

### Step 7: Format, lint and test

1. Run `cargo fmt`.
2. Run `cargo clippy`.
3. Run `cargo test`.

**Check:** No warnings, and 7 tests pass.

## Commit

```bash
cd ~/projects/waregone
git add core
git commit -m "core: lesson 4, wg hash, wg size and help text with clap"
```

## Journal

1. What does `#[derive(Parser)]` do for you? What would you write without it?
2. What happens if you remove the `Command::Scan` arm from the `match`? Try it, then put it back.
3. Why is `with_context` better than a plain `?` in a scanner?

## Part 1 so far

You now have a real command-line tool. Next, in lesson 5, `wg scan` walks through a folder and
hashes every file.
