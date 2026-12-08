# Lesson 2: Variables, functions and tests

**Goal:** A function `format_size` that changes a number of bytes into easy text, for example
`1536` into `"1.5 KB"`. Tests prove that it is correct. The scanner uses it later to show how
much data it scanned.

**Time:** about 1 to 2 hours.

## New Rust ideas

| Idea | Short explanation |
|---|---|
| `let` | Makes a variable. A variable cannot change after you set it. |
| `let mut` | Makes a variable that can change ("mutable"). |
| number types | `u64` is a whole number from 0 to about 18 billion billion. `i64` can also be negative. `f64` is a number with a decimal point. The `u` means "unsigned" (no minus). The number is the size in bits. |
| `as` | Changes one number type into another, for example `bytes as f64`. |
| function | `fn name(input: Type) -> ReturnType { ... }` |
| expression | The last line of a function **without** `;` is the value that the function gives back. |
| `if` | `if` gives a value, so you can use it as the last line of a function. |
| `String` | Text that your program owns and can change. `format!` makes a `String`. |
| `&str` | Text that you only look at, for example `"hello"` in your code. |
| `const` | A value with a name that never changes. Names are in CAPITAL letters. |
| `#[test]` | Marks a function as a test. `cargo test` runs it. |
| `assert_eq!(a, b)` | The test fails if `a` and `b` are not equal. |

## Steps

Work in `core/src/main.rs`.

### Step 1: Try `let` and `let mut`

1. Put this code in `main`, after your 2 `println!` lines:
   ```rust
   let files = 3;
   files = files + 1;
   println!("files: {files}");
   ```
2. Run `cargo run`. The compiler stops with `cannot assign twice to immutable variable`.
3. Read the `help:` line. Do what it says: change `let files` to `let mut files`.
4. Run `cargo run` again.

**Check:** The program prints `files: 4`.

Why does Rust do this? Most variables never change. When Rust stops changes by default, you
see at once which values can change. This prevents many bugs.

5. Remove the 3 lines again. You do not need them.

### Step 2: Write the tests first

You write the tests before the function. The tests are the specification: they say exactly
what the function must do.

1. Add this function above `main`. It is not correct yet. It only lets the code compile:
   ```rust
   fn format_size(bytes: u64) -> String {
       String::from("todo")
   }
   ```
   - `bytes: u64`: the function takes one input with the name `bytes` and the type `u64`.
   - `-> String`: the function gives back a `String`.
   - `String::from("todo")` has no `;`, so it is the value that the function gives back.

2. Add this test module at the **end** of the file:
   ```rust
   #[cfg(test)]
   mod tests {
       use super::*;

       #[test]
       fn small_sizes_use_bytes() {
           assert_eq!(format_size(0), "0 B");
           assert_eq!(format_size(1023), "1023 B");
       }

       #[test]
       fn kilobytes() {
           assert_eq!(format_size(1024), "1.0 KB");
           assert_eq!(format_size(1536), "1.5 KB");
       }

       #[test]
       fn megabytes_and_gigabytes() {
           assert_eq!(format_size(1_048_576), "1.0 MB");
           assert_eq!(format_size(5_368_709_120), "5.0 GB");
       }

       #[test]
       fn very_large_sizes_stay_in_gigabytes() {
           assert_eq!(format_size(1_099_511_627_776), "1024.0 GB");
       }
   }
   ```
   - `#[cfg(test)]`: compile this module only for `cargo test`, not in the real program.
   - `mod tests`: a module. It is a group of code with a name.
   - `use super::*;`: use everything from the outer file, so that the tests can call `format_size`.
   - `1_048_576`: the `_` only makes long numbers easier to read. It is the same as `1048576`.

3. Run the tests:
   ```bash
   cargo test
   ```

The compiler also warns that `bytes` is not used, and that `format_size` is never used. These
warnings are correct for now. They go away in steps 3 and 5.

**Check:** 4 tests run, and all 4 fail. Each failure shows `left: "todo"` and the `right` value
that the test expected. This is correct: the function is not written yet.

### Step 3: Make the bytes test pass

Use `if` to handle the small sizes. Text with a value inside is made with `format!`, which works
like `println!` but gives back a `String`:

```rust
let text = format!("{} files", 12);   // text is "12 files"
```

`if` gives a value. The two parts must give the same type:

```rust
fn describe(n: u64) -> String {
    if n == 1 {
        String::from("one file")
    } else {
        format!("{n} files")
    }
}
```

1. Change `format_size`: if `bytes` is less than 1024, give back `"<bytes> B"`. Else give back `"todo"`.
2. Run `cargo test`.

**Check:** `small_sizes_use_bytes` passes. The other 3 tests still fail.

<details><summary>Hint</summary>

```rust
if bytes < 1024 {
    format!(...)
} else {
    String::from("todo")
}
```
</details>

### Step 4: Kilobytes, megabytes and gigabytes

For KB, MB and GB you need a decimal number. `1536 / 1024` with whole numbers gives `1`, not `1.5`.
Change the number to `f64` first:

```rust
let size = bytes as f64;
```

To show 1 digit after the decimal point, use `{:.1}`:

```rust
println!("{:.1}", 1.4999);   // prints 1.5
```

Use constants for the unit sizes. Put them above the function:

```rust
const KB: f64 = 1024.0;
const MB: f64 = KB * 1024.0;
const GB: f64 = MB * 1024.0;
```

1. Add the 3 constants.
2. Change `format_size` so that all 4 tests pass. Use `if`, `else if` and `else`.
   Sizes of 1 TB and more stay in GB.
3. Run `cargo test` after each change.

**Check:** `test result: ok. 4 passed`.

<details><summary>Hint</summary>

The order of the checks is: less than `KB`, less than `MB`, less than `GB`, else GB.
Divide `size` by the unit: `size / KB`.
</details>

<details><summary>Answer</summary>

```rust
const KB: f64 = 1024.0;
const MB: f64 = KB * 1024.0;
const GB: f64 = MB * 1024.0;

fn format_size(bytes: u64) -> String {
    let size = bytes as f64;
    if size < KB {
        format!("{bytes} B")
    } else if size < MB {
        format!("{:.1} KB", size / KB)
    } else if size < GB {
        format!("{:.1} MB", size / MB)
    } else {
        format!("{:.1} GB", size / GB)
    }
}
```
</details>

### Step 5: Use the function in the program

1. In `main`, add a line that prints `format_size(5_000_000)`.
2. Run `cargo run`.

**Check:** The program prints `4.8 MB` after your 2 first lines.

### Step 6: Format and lint

1. Run `cargo fmt`.
2. Run `cargo clippy`.

**Check:** No warnings.

## Commit

```bash
cd ~/projects/waregone
git add core
git commit -m "core: lesson 2, format_size with tests"
```

## Journal

1. Why does `format!("{bytes} B")` have no `;` at the end, inside the function?
2. What is the difference between `String` and `&str`, in your words?
3. Try `format_size(1_048_575)`. What does it give, and why? Is this a bug? (There is no
   correct answer. Think about it.)
