//! Waregone core: hashing, hash lists and the file scanner.
//!
//! The Python package `waregone` is the specification. Each part here gives the same
//! results as its Python version (see `tests/test_rust_parity.py` in the repository).

pub mod hash;
pub mod hashlist;
pub mod home;
pub mod scan;
pub mod walk;

pub use hash::{sha256_bytes, sha256_file};
pub use hashlist::HashList;
pub use scan::{Finding, Scanner, Verdict};
