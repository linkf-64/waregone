//! Encode the detection data (YARA rules, heuristic patterns) into the library.
//!
//! Plain rule text in the binary would make every scanner, also Waregone itself, flag
//! `wg` as malware (it "contains" the ransomware strings it looks for). Antivirus
//! products solve this the same way: the signatures are stored encoded and decoded in
//! memory at start. This is not encryption; it only stops false self-detection.

use std::path::Path;

const KEY: &[u8] = b"waregone-signature-data";

fn encode(data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ KEY[i % KEY.len()] ^ (i as u8).wrapping_mul(31))
        .collect()
}

fn emit(out: &mut String, name: &str, src: &Path) {
    println!("cargo:rerun-if-changed={}", src.display());
    let data = std::fs::read(src).unwrap_or_else(|e| panic!("{}: {e}", src.display()));
    out.push_str(&format!(
        "pub static {name}: &[u8] = &{:?};\n",
        encode(&data)
    ));
}

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = String::new();
    emit(
        &mut out,
        "BASIC_YAR",
        &dir.join("../../../waregone/signatures/rules/basic.yar"),
    );
    emit(&mut out, "PATTERNS_TSV", &dir.join("data/patterns.tsv"));
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("embedded.rs");
    std::fs::write(dest, out).unwrap();
}
