//! Detection data stored encoded in the binary (see `build.rs` for the reason).

mod raw {
    include!(concat!(env!("OUT_DIR"), "/embedded.rs"));
}

const KEY: &[u8] = b"waregone-signature-data";

fn decode(data: &[u8]) -> String {
    let bytes: Vec<u8> = data
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ KEY[i % KEY.len()] ^ (i as u8).wrapping_mul(31))
        .collect();
    String::from_utf8(bytes).expect("embedded data is UTF-8")
}

/// The bundled YARA rules (`waregone/signatures/rules/basic.yar`).
pub fn basic_yar() -> String {
    decode(raw::BASIC_YAR)
}

/// The heuristic pattern table (`data/patterns.tsv`).
pub fn patterns_tsv() -> String {
    decode(raw::PATTERNS_TSV)
}
