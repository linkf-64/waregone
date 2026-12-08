# Lesson 3: Hash a file

**Goal:** A function `hash_file` that gives the SHA-256 hash of any file. Waregone uses this
hash to find known malware: if the hash of a file is on a list of malware hashes, the file is
malware.

**Time:** about 2 to 3 hours. This lesson has the most important Rust ideas. Take your time.

## Background: what is a hash?

A hash function reads data of any size and gives a short, fixed-size "fingerprint". SHA-256
gives 32 bytes, written as 64 hexadecimal characters. If one byte of the file changes, the hash
is completely different. Two different files almost never have the same hash. Thus a hash
identifies a file exactly.

## New Rust ideas

| Idea | Short explanation |
|---|---|
| dependency | A crate from https://crates.io that your project uses. `cargo add` adds it to `Cargo.toml`. |
| `use` | Brings a name from a crate or module into your file, so you can write `Sha256` and not `sha2::Sha256`. |
| `Result<T, E>` | The value of an operation that can fail. It is `Ok(value)` or `Err(error)`. Rust has no exceptions: errors are normal values. |
| `?` | "If this is an error, give the error back to my caller now. Else, give me the value." |
| ownership | Each value has one owner. When the owner goes away, Rust frees the value. |
| borrowing, `&` | `&x` lets a function look at `x` without owning it. The caller keeps `x`. |
| `&mut` | Lets a function change a value that it borrows. Only one `&mut` borrow can exist at a time. |
| `&[u8]` | A borrowed view of some bytes. `u8` is one byte. |
| `&Path` | A borrowed file path. |

## Steps

Work in `core/`.

### Step 1: Add the libraries

1. Go to the crate folder:
   ```bash
   cd ~/projects/waregone/core
   ```
2. Add the `sha2` crate, version 0.10. It calculates SHA-256:
   ```bash
   cargo add sha2@0.10
   ```
3. Add the `anyhow` crate. It makes error handling easy in programs:
   ```bash
   cargo add anyhow@1
   ```
4. Open `Cargo.toml`. It now has a `[dependencies]` section with the 2 crates.

**Check:** `cargo build` downloads and compiles the crates with no errors.

### Step 2: Hash some bytes

First you hash bytes in memory. This is easier than files, and you can test it with known values.

1. At the top of `main.rs`, add:
   ```rust
   use sha2::{Digest, Sha256};
   ```
   `Sha256` is the hash function. `Digest` is a **trait**: a set of methods that a type has.
   You must `use` a trait to call its methods. You learn more about traits later.

2. Write this function:
   ```rust
   fn hash_bytes(data: &[u8]) -> String {
       let digest = Sha256::digest(data);
       format!("{:x}", digest)
   }
   ```
   - `data: &[u8]`: the function borrows some bytes. It does not take ownership.
   - `{:x}` writes the hash as lowercase hexadecimal.

3. Add 2 tests in your `tests` module. These are the official SHA-256 values for empty data and for the text `abc`:
   ```rust
   #[test]
   fn hash_of_empty_data() {
       assert_eq!(
           hash_bytes(b""),
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
       );
   }

   #[test]
   fn hash_of_abc() {
       assert_eq!(
           hash_bytes(b"abc"),
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
       );
   }
   ```
   `b"abc"` is a byte string: the 3 bytes of the text, not a `&str`.

**Check:** `cargo test` shows 6 passed tests.

### Step 3: Understand `Result` and `?`

Reading a file can fail: the file does not exist, or you do not have permission. In Rust, a
function that can fail gives back a `Result`.

Read this example. Do not type it:

```rust
use std::fs;

fn file_length(path: &str) -> std::io::Result<usize> {
    let data = fs::read(path)?;     // if read fails, give back the error now
    Ok(data.len())                  // else, give back the length in Ok(...)
}
```

Without `?`, you write the same thing with `match`:

```rust
let data = match fs::read(path) {
    Ok(bytes) => bytes,
    Err(e) => return Err(e),
};
```

`?` is a short way to write this `match`. You use it all the time.

`anyhow::Result<T>` is a `Result` that can hold any type of error. Use it in this project, so
that you can use `?` on errors from different libraries in the same function.

### Step 4: Hash a file, the simple way

1. Add these lines at the top of the file:
   ```rust
   use std::fs;
   use std::path::Path;
   ```
2. Write this function. Use `fs::read`, which reads the full file into memory, and your
   `hash_bytes`:
   ```rust
   fn hash_file(path: &Path) -> anyhow::Result<String> {
       // your code
   }
   ```

<details><summary>Hint</summary>

2 lines: read the file with `?`, then give back `Ok(...)` with the hash. `fs::read` gives a
`Vec<u8>` (a list of bytes that you own). Give `hash_bytes` a borrow of it: `&data`.
</details>

<details><summary>Answer</summary>

```rust
fn hash_file(path: &Path) -> anyhow::Result<String> {
    let data = fs::read(path)?;
    Ok(hash_bytes(&data))
}
```
</details>

### Step 5: Test `hash_file`

The test writes a temporary file with the text `abc`, hashes it, and removes it.

```rust
#[test]
fn hash_of_a_file() {
    let path = std::env::temp_dir().join("wg-lesson3-test.txt");
    std::fs::write(&path, "abc").unwrap();

    let hash = hash_file(&path).unwrap();

    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        hash,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
```

- `temp_dir()` gives the system temporary folder, for example `/tmp`.
- `.join(...)` adds a file name to a path.
- `.unwrap()` means "I am sure that this is `Ok`. If it is an `Err`, stop the program". This is
  correct in tests. In real code, use `?`.
- `&path`: the functions borrow `path`. Thus you can use `path` again on the next line.

**Check:** `cargo test` shows 7 passed tests.

### Step 6: Understand ownership with an experiment

1. In the test, change `std::fs::write(&path, "abc")` to `std::fs::write(path, "abc")` (no `&`).
2. Run `cargo test`. Read the error: `borrow of moved value: path`.

Without `&`, you **move** `path` into `fs::write`. After the move, `fs::write` owns the path, and
your test does not have it any more. With `&`, you only lend it.

3. Put the `&` back.

### Step 7: Hash large files with less memory

`fs::read` loads the full file into memory. A 4 GB video needs 4 GB of memory. A scanner must
work with any file, so read the file in small pieces and give each piece to the hash function.

The standard library can do this for you. `std::io::copy` reads from a source and writes into a
destination until the source is empty. A `Sha256` hasher can be the destination.

1. Change `hash_file` to this:
   ```rust
   fn hash_file(path: &Path) -> anyhow::Result<String> {
       let mut file = fs::File::open(path)?;
       let mut hasher = Sha256::new();
       std::io::copy(&mut file, &mut hasher)?;
       Ok(format!("{:x}", hasher.finalize()))
   }
   ```
   - `File::open` opens the file but does not read it.
   - `Sha256::new()` makes an empty hasher.
   - `io::copy` reads from `file` and changes `hasher`, so it needs `&mut` for both. Thus both
     variables are `let mut`.
   - `finalize()` gives the hash when all data is in the hasher.

2. Run `cargo test`.

**Check:** All 7 tests still pass. The tests prove that the new code gives the same result as the old code.

### Step 8: Hash a real file

1. In `main`, hash `Cargo.toml` and print the result:
   ```rust
   let hash = hash_file(Path::new("Cargo.toml"));
   println!("{:?}", hash);
   ```
   `{:?}` is the **debug** format. It can print values that `{}` cannot print, for example a `Result`.
2. Run `cargo run`.
3. Compare with the Linux tool:
   ```bash
   sha256sum Cargo.toml
   ```

**Check:** Your program prints `Ok("...")` with the same 64 characters that `sha256sum` prints.

4. Change `"Cargo.toml"` to `"no-such-file"` and run again. Your program prints
   `Err(No such file or directory ...)`. It does not crash: the error is a normal value.
5. Change it back to `"Cargo.toml"`.

### Step 9: Format and lint

1. Run `cargo fmt`.
2. Run `cargo clippy`.

The compiler now warns: ``function `hash_bytes` is never used``. This is true: the real program
does not use it after step 7. Only the tests use it.

3. Move the full `hash_bytes` function into the `tests` module, above the first test. Now it is
   a test helper, and the real program does not contain it.
4. Run `cargo clippy` and `cargo test` again.

**Check:** No warnings, and 7 tests pass.

## Commit

```bash
cd ~/projects/waregone
git add core
git commit -m "core: lesson 3, SHA-256 of a file"
```

## Journal

1. What does `?` do? Write it as a `match`.
2. In step 6, why did the error go away when you added `&`?
3. Why is the version in step 7 better for a malware scanner than the version in step 4?
