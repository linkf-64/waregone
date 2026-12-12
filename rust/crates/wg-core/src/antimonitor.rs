//! Anti-monitoring check for ELF files and scripts, the same as
//! `waregone/system/antimonitor.py::static_hits` (the PE part is not in Rust yet).
//!
//! Malware that pauses while Task Manager or htop runs contains a list of their names.

use crate::filetype::Kind;
use crate::heuristics::{names, BytesRegex};
use std::collections::BTreeSet;
use std::sync::LazyLock;

struct Tables {
    win: BytesRegex,
    win16: BytesRegex,
    lin: Vec<Vec<u8>>,
    proc_check: BytesRegex,
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let win = names("winmon");
    let ascii: Vec<String> = win.iter().map(|n| regex::escape(n)).collect();
    let wide: Vec<String> = win
        .iter()
        .map(|n| {
            n.chars()
                .map(|c| format!("{}\\x00", regex::escape(&c.to_string())))
                .collect()
        })
        .collect();
    let proc_rx = crate::embedded::patterns_tsv()
        .lines()
        .find_map(|l| {
            l.strip_prefix("procchk\t")
                .map(|r| r.splitn(3, '\t').nth(2).unwrap_or("").to_string())
        })
        .expect("procchk pattern");
    Tables {
        win: BytesRegex::new(&format!("(?i-u){}", ascii.join("|"))).expect("valid"),
        win16: BytesRegex::new(&format!("(?i-u){}", wide.join("|"))).expect("valid"),
        lin: names("linmon")
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        proc_check: BytesRegex::new(&proc_rx).expect("valid"),
    }
});

/// `[\w.-]` for bytes (ASCII `\w`, as in a Python bytes pattern).
fn wordish(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'
}

/// The names that `(?<![\w.-])(htop|btop|...)(?![\w.-])` finds (Python `finditer`).
fn linux_names(head: &[u8], lin: &[Vec<u8>]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut i = 0;
    while i < head.len() {
        if i > 0 && wordish(head[i - 1]) {
            i += 1;
            continue;
        }
        let hit = lin.iter().find(|n| {
            head[i..].starts_with(n) && head.get(i + n.len()).is_none_or(|&b| !wordish(b))
        });
        match hit {
            Some(n) => {
                found.insert(String::from_utf8_lossy(n).to_lowercase());
                i += n.len();
            }
            None => i += 1,
        }
    }
    found
}

pub fn static_hits(head: &[u8], kind: Kind) -> Vec<(i64, String)> {
    if !matches!(kind, Kind::Elf | Kind::Script) {
        return Vec::new();
    }
    let t = &*TABLES;
    let mut all: BTreeSet<String> = BTreeSet::new();
    if kind == Kind::Script {
        for m in t.win.find_iter(head) {
            all.insert(String::from_utf8_lossy(m.as_bytes()).to_lowercase());
        }
        for m in t.win16.find_iter(head) {
            let s: Vec<u8> = m.as_bytes().iter().step_by(2).copied().collect();
            all.insert(String::from_utf8_lossy(&s).to_lowercase());
        }
    }
    let mut lin = linux_names(head, &t.lin);
    if kind == Kind::Script && !lin.is_empty() && !t.proc_check.is_match(head) {
        lin.clear(); // a script that only mentions "htop" (e.g. an installer) is fine
    }
    all.extend(lin);
    let names: Vec<String> = all.into_iter().collect();
    let mut hits = Vec::new();
    if names.len() >= 4 {
        let shown: Vec<&str> = names.iter().take(6).map(String::as_str).collect();
        hits.push((
            40,
            format!(
                "Checks for process-monitoring tools (may hide when Task Manager is open): {}",
                shown.join(", ")
            ),
        ));
    } else if names.len() >= 2 {
        hits.push((
            25,
            format!("Checks for process-monitoring tools: {}", names.join(", ")),
        ));
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_word_boundaries() {
        let lin = &TABLES.lin;
        let got = linux_names(b"htop btop x-atop atop.x nmon\0glances iotop2", lin);
        assert_eq!(
            got.into_iter().collect::<Vec<_>>(),
            ["btop", "glances", "htop", "nmon"]
        );
    }

    #[test]
    fn elf_and_script() {
        let elf = b"\x7fELF\0htop\0btop\0";
        assert_eq!(static_hits(elf, Kind::Elf)[0].0, 25);
        // A script needs a process check for the Linux names.
        assert!(static_hits(b"apt install htop btop", Kind::Script).is_empty());
        let s = b"pgrep -x htop || pgrep btop; TASKMGR.EXE";
        let h = static_hits(s, Kind::Script);
        assert_eq!(
            h[0],
            (
                25,
                "Checks for process-monitoring tools: btop, htop, taskmgr.exe".into()
            )
        );
        let wide: Vec<u8> = "ProcExp.exe"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut s2 = b"wireshark.exe ".to_vec();
        s2.extend(wide);
        assert_eq!(
            static_hits(&s2, Kind::Script)[0].1,
            "Checks for process-monitoring tools: procexp.exe, wireshark.exe"
        );
        assert!(static_hits(b"htop btop", Kind::Text).is_empty());
    }
}
