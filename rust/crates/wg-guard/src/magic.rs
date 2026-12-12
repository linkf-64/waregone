//! Entropy and magic bytes. Same tables as `waregone/realtime/magic.py`.

/// Extension to the accepted magic prefixes.
const MAGIC: &[(&str, &[&[u8]])] = &[
    (".docx", &[b"PK\x03\x04"]),
    (".xlsx", &[b"PK\x03\x04"]),
    (".pptx", &[b"PK\x03\x04"]),
    (".odt", &[b"PK\x03\x04"]),
    (".ods", &[b"PK\x03\x04"]),
    (".odp", &[b"PK\x03\x04"]),
    (".zip", &[b"PK\x03\x04", b"PK\x05\x06"]),
    (".jar", &[b"PK\x03\x04"]),
    (".apk", &[b"PK\x03\x04"]),
    (".epub", &[b"PK\x03\x04"]),
    (".doc", &[b"\xd0\xcf\x11\xe0"]),
    (".xls", &[b"\xd0\xcf\x11\xe0"]),
    (".ppt", &[b"\xd0\xcf\x11\xe0"]),
    (".pdf", &[b"%PDF"]),
    (".png", &[b"\x89PNG"]),
    (".jpg", &[b"\xff\xd8\xff"]),
    (".jpeg", &[b"\xff\xd8\xff"]),
    (".gif", &[b"GIF8"]),
    (".bmp", &[b"BM"]),
    (".gz", &[b"\x1f\x8b"]),
    (".7z", &[b"7z\xbc\xaf"]),
    (".rar", &[b"Rar!"]),
    (".bz2", &[b"BZh"]),
    (".xz", &[b"\xfd7zXZ"]),
    (".sqlite", &[b"SQLite format 3"]),
    (".db", &[b"SQLite format 3"]),
    (".exe", &[b"MZ"]),
    (".dll", &[b"MZ"]),
];

/// Text-like extensions: real content has low entropy.
pub const TEXT_EXTS: &[&str] = &[
    ".txt", ".csv", ".log", ".md", ".json", ".xml", ".html", ".htm", ".css", ".js", ".py", ".c",
    ".h", ".cpp", ".java", ".sh", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".rtf", ".tex", ".sql",
    ".bat", ".ps1", ".toml", ".svg",
];

/// Normal rename targets (editors, downloads, backups).
const BENIGN_RENAME_EXTS: &[&str] = &[
    ".tmp",
    ".temp",
    ".part",
    ".crdownload",
    ".download",
    ".partial",
    ".bak",
    ".swp",
    ".swx",
    ".old",
    ".orig",
    ".lock",
    ".new",
    ".save",
    ".sav",
    ".bk",
    ".~",
];

pub const SAMPLE_SIZE: usize = 64 * 1024;
pub const MIN_SAMPLE: usize = 1024;

/// Shannon entropy in bits per byte (0.0 to 8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| c as f64 / n)
        .map(|p| -p * p.log2())
        .sum()
}

/// Some(true/false) if `ext` has known magic bytes; None if the extension is not known.
pub fn magic_matches(ext: &str, head: &[u8]) -> Option<bool> {
    let ext = ext.to_lowercase();
    MAGIC
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, sigs)| sigs.iter().any(|s| head.starts_with(s)))
}

pub fn is_text_ext(ext: &str) -> bool {
    TEXT_EXTS.contains(&ext.to_lowercase().as_str())
}

/// True for extensions we know (magic table, text, benign rename targets).
pub fn is_known_extension(ext: &str) -> bool {
    let e = ext.to_lowercase();
    MAGIC.iter().any(|(m, _)| *m == e)
        || TEXT_EXTS.contains(&e.as_str())
        || BENIGN_RENAME_EXTS.contains(&e.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(&[7u8; 1000]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 64).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
        assert!(shannon_entropy(b"hello hello hello hello") < 3.0);
    }

    #[test]
    fn magic_and_known() {
        assert_eq!(magic_matches(".ZIP", b"PK\x05\x06..."), Some(true));
        assert_eq!(magic_matches(".pdf", b"garbage"), Some(false));
        assert_eq!(magic_matches(".locked", b"x"), None);
        assert!(
            is_known_extension(".tmp") && is_known_extension(".TXT") && is_known_extension(".docx")
        );
        assert!(!is_known_extension(".locked"));
    }
}
