//! Coarse file kinds, so heuristics apply only where they make sense.
//! Same rules as `waregone/detect/filetype.py`.

use regex::bytes::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Pe,
    Elf,
    Ole,
    Zip,
    Pdf,
    Script,
    Text,
    Source,
    Skip,
    Binary,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Pe => "pe",
            Kind::Elf => "elf",
            Kind::Ole => "ole",
            Kind::Zip => "zip",
            Kind::Pdf => "pdf",
            Kind::Script => "script",
            Kind::Text => "text",
            Kind::Source => "source",
            Kind::Skip => "skip",
            Kind::Binary => "binary",
        }
    }
}

static SHELL_SHEBANG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?-u)(?:#!\s*\S*/(env\s+(-S\s+)?)?(ba|z|da|k|a|fi)?sh\b|#!\s*\S*/(env\s+)?(pwsh|powershell)\b)",
    )
    .unwrap()
});

const SCRIPT_EXTS: &[&str] = &[
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".bash",
    ".zsh", ".bas", ".vba",
];
const SOURCE_EXTS: &[&str] = &[
    ".py", ".pyi", ".md", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".yar",
    ".yara", ".c", ".h", ".cpp", ".hpp", ".cs", ".java", ".go", ".rs", ".rb", ".pl", ".php", ".ts",
    ".css", ".html", ".htm", ".xml", ".tex", ".csv", ".lock", ".in", ".sql", ".patch", ".diff",
];
const SKIP_EXTS: &[&str] = &[
    ".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".mp3", ".mp4",
    ".mkv", ".avi", ".wav", ".flac", ".ogg", ".ttf", ".otf", ".woff", ".woff2",
];

/// The extension like Python's `Path(name).suffix.lower()`: ".txt", or "" (also for
/// ".bashrc" and "name.").
pub fn suffix(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let trimmed = base.trim_start_matches('.');
    match trimmed.rfind('.') {
        Some(i) if i + 1 < trimmed.len() => trimmed[i..].to_lowercase(),
        _ => String::new(),
    }
}

pub fn looks_like_text(head: &[u8]) -> bool {
    let sample = &head[..head.len().min(8192)];
    if sample.is_empty() {
        return true;
    }
    if sample.contains(&0) {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&b| (32..127).contains(&b) || b == 9 || b == 10 || b == 13 || b >= 128)
        .count();
    printable as f64 / sample.len() as f64 > 0.95
}

/// The kind for a file name and its first bytes.
pub fn classify(name: &str, head: &[u8]) -> Kind {
    let ext = suffix(name);
    let ext = ext.as_str();
    if head.starts_with(b"MZ") && head.len() >= 64 {
        return Kind::Pe;
    }
    if head.starts_with(b"\x7fELF") {
        return Kind::Elf;
    }
    if head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return Kind::Ole;
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return Kind::Zip;
    }
    if head.starts_with(b"%PDF-") {
        return Kind::Pdf;
    }
    if SKIP_EXTS.contains(&ext) {
        return Kind::Skip;
    }
    if SCRIPT_EXTS.contains(&ext) {
        return Kind::Script;
    }
    if head.starts_with(b"#!") && SHELL_SHEBANG.is_match(&head[..head.len().min(128)]) {
        return Kind::Script;
    }
    if SOURCE_EXTS.contains(&ext) {
        return Kind::Source;
    }
    if looks_like_text(head) {
        return Kind::Text;
    }
    Kind::Binary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_like_python() {
        assert_eq!(suffix("a.TXT"), ".txt");
        assert_eq!(suffix("a.tar.gz"), ".gz");
        assert_eq!(suffix(".bashrc"), "");
        assert_eq!(suffix("name."), "");
        assert_eq!(suffix("dir.d/file"), "");
        assert_eq!(suffix("noext"), "");
    }

    #[test]
    fn kinds() {
        let mut pe = b"MZ".to_vec();
        pe.resize(64, 0);
        assert_eq!(classify("x.dat", &pe), Kind::Pe);
        assert_eq!(classify("x", b"MZ"), Kind::Text, "short MZ is not PE");
        assert_eq!(classify("x", b"\x7fELF\x02"), Kind::Elf);
        assert_eq!(classify("x.zip", b"PK\x03\x04rest"), Kind::Zip);
        assert_eq!(classify("x.png", b"data"), Kind::Skip);
        assert_eq!(classify("run.ps1", b"Write-Host"), Kind::Script);
        assert_eq!(classify("run", b"#!/bin/bash\necho"), Kind::Script);
        assert_eq!(classify("run", b"#!/usr/bin/env -S zsh\n"), Kind::Script);
        assert_eq!(classify("run", b"#!/usr/bin/env python3\n"), Kind::Text);
        assert_eq!(classify("main.rs", b"fn main(){}"), Kind::Source);
        assert_eq!(classify("blob", b"\x00\x01\x02"), Kind::Binary);
        assert_eq!(classify("empty", b""), Kind::Text);
    }
}
