//! Waregone core: hashing, hash lists and the file scanner.
//!
//! The Python package `waregone` is the specification. Each part here gives the same
//! results as its Python version (see `tests/test_rust_parity.py` in the repository).

pub mod allowlist;
pub mod antimonitor;
pub mod elf;
mod embedded;
pub mod engines;
pub mod filetype;
pub mod hash;
pub mod hashlist;
pub mod heuristics;
pub mod home;
pub mod masquerade;
pub mod ole;
pub mod olevba;
mod ordlookup;
pub mod pe;
pub mod quarantine;
#[cfg(feature = "yara")]
pub mod rules;
pub mod scan;
pub mod walk;
pub mod zip;

pub use hash::{sha256_bytes, sha256_file};
pub use hashlist::HashList;
pub use scan::{Finding, Options, Scanner, Verdict};
