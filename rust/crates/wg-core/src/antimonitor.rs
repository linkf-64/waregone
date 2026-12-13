//! Anti-monitoring check for PE and ELF files and scripts, the same as
//! `waregone/system/antimonitor.py::static_hits`.
//!
//! Malware that pauses while Task Manager or htop runs contains a list of their names.

use crate::filetype::Kind;
use crate::heuristics::{names, BytesRegex};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

struct Tables {
    win: BytesRegex,
    win16: BytesRegex,
    lin: Vec<Vec<u8>>,
    proc_check: BytesRegex,
    title: BytesRegex,
    class: BytesRegex,
    weak: Vec<String>,
    taskclass: Vec<Vec<u8>>,
    apis: BTreeMap<&'static str, Vec<Vec<u8>>>,
}

/// UTF-16LE bytes of an ASCII text.
fn utf16(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

/// `antimonitor._wide`: each word as ASCII and as UTF-16LE, any case.
fn wide_rx(words: &[String]) -> BytesRegex {
    let alts: Vec<String> = words
        .iter()
        .flat_map(|w| {
            let w16: String = w
                .chars()
                .map(|c| format!("{}\\x00", regex::escape(&c.to_string())))
                .collect();
            [regex::escape(w), w16]
        })
        .collect();
    BytesRegex::new(&format!("(?i-u){}", alts.join("|"))).expect("valid")
}

/// API name tables of the PE checks (`antimonitor._*_APIS`).
const API_TABLES: [&str; 6] = [
    "winenum", "winfind", "winwalk", "wintext", "winfg", "windebug",
];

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
        title: wide_rx(&names("wintitle")),
        class: wide_rx(&names("winclass")),
        weak: names("winweak").iter().map(|c| c.to_lowercase()).collect(),
        taskclass: names("taskclass")
            .iter()
            .flat_map(|c| [c.as_bytes().to_vec(), utf16(c)])
            .collect(),
        apis: API_TABLES
            .iter()
            .map(|t| (*t, names(t).into_iter().map(String::into_bytes).collect()))
            .collect(),
    }
});

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

/// `_has`: the names of one API table that are in `head`, in table order.
fn has<'a>(head: &[u8], table: &'a [Vec<u8>]) -> Vec<&'a [u8]> {
    table
        .iter()
        .filter(|a| contains(head, a))
        .map(|a| a.as_slice())
        .collect()
}

/// `antimonitor._norm`: UTF-16LE if the match has a zero byte, then lower case.
fn norm(raw: &[u8]) -> String {
    if raw.contains(&0) {
        let units: Vec<u16> = raw
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        String::from_utf16_lossy(&units).to_lowercase()
    } else {
        String::from_utf8_lossy(raw).to_lowercase()
    }
}

/// `antimonitor._window_hits`: an API together with a monitor window class or title.
fn window_hits(head: &[u8], names: &[String]) -> Vec<(i64, String)> {
    let t = &*TABLES;
    let titles: Vec<String> = t
        .title
        .find_iter(head)
        .map(|m| norm(m.as_bytes()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ph_title = titles
        .iter()
        .any(|x| x == "process hacker" || x == "system informer");
    let classes: BTreeSet<String> = t
        .class
        .find_iter(head)
        .map(|m| norm(m.as_bytes()))
        .filter(|c| !t.weak.contains(c) || ph_title)
        .collect();
    let strong_class = !classes.is_empty();
    let find = !has(head, &t.apis["winfind"]).is_empty();
    let walk = !has(head, &t.apis["winwalk"]).is_empty();
    let text = !has(head, &t.apis["wintext"]).is_empty();
    let fg = !has(head, &t.apis["winfg"]).is_empty();
    let mut hits = Vec::new();
    if find && strong_class {
        let c: Vec<&str> = classes.iter().map(String::as_str).collect();
        hits.push((
            20,
            format!(
                "Looks for process-monitor windows by class (FindWindow + {})",
                c.join(", ")
            ),
        ));
    }
    if (find || walk) && titles.len() >= 2 {
        hits.push((
            if titles.len() >= 3 { 20 } else { 15 },
            format!(
                "Looks for process-monitor window titles: {}",
                titles.join(", ")
            ),
        ));
    }
    if walk && text && !titles.is_empty() {
        hits.push((
            15,
            "Lists all windows and reads their titles or classes, and has monitor titles".into(),
        ));
    }
    if fg && text && !titles.is_empty() {
        hits.push((
            10,
            "Reads the active window title and has process-monitor titles".into(),
        ));
    }
    let debug = has(head, &t.apis["windebug"]);
    let strong_dbg = debug.iter().any(|a| *a != b"IsDebuggerPresent".as_slice());
    let evidence = names.len() >= 2 || strong_class || titles.len() >= 2;
    if evidence && (strong_dbg || debug.len() >= 2) {
        let d: Vec<String> = debug
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        hits.push((
            15,
            format!(
                "Debugger checks ({}) together with process-monitor names (anti-analysis)",
                d.join(", ")
            ),
        ));
    }
    hits
}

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
    if !matches!(kind, Kind::Pe | Kind::Elf | Kind::Script) {
        return Vec::new();
    }
    let t = &*TABLES;
    let mut all: BTreeSet<String> = BTreeSet::new();
    if matches!(kind, Kind::Pe | Kind::Script) {
        for m in t.win.find_iter(head) {
            all.insert(String::from_utf8_lossy(m.as_bytes()).to_lowercase());
        }
        for m in t.win16.find_iter(head) {
            let s: Vec<u8> = m.as_bytes().iter().step_by(2).copied().collect();
            all.insert(String::from_utf8_lossy(&s).to_lowercase());
        }
    }
    let mut lin = if matches!(kind, Kind::Elf | Kind::Script) {
        linux_names(head, &t.lin)
    } else {
        BTreeSet::new()
    };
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
    if kind == Kind::Pe {
        if !names.is_empty() && !has(head, &t.apis["winenum"]).is_empty() {
            hits.push((
                10,
                "Lists running processes (process-enumeration API)".into(),
            ));
        }
        if t.taskclass.iter().any(|c| contains(head, c)) {
            hits.push((
                30,
                "Looks for the Task Manager window (TaskManagerWindow class)".into(),
            ));
        }
        hits.extend(window_hits(head, &names));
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
