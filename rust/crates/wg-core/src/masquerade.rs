//! The PE part of `waregone/system/masquerade.py::file_hits` and the name tables of
//! `waregone/system/names.py`: system-file names in the wrong folder, look-alike names
//! (svch0st.exe), and version information that claims a big vendor but does not match
//! the file name. (The file-name tricks for all kinds are in `heuristics::name_hits`.)

use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// `names.WINDOWS_SYSTEM`: name and the expected folders under the Windows folder.
const WINDOWS_SYSTEM: [(&str, &[&str]); 25] = [
    ("smss.exe", &["system32"]),
    ("csrss.exe", &["system32"]),
    ("wininit.exe", &["system32"]),
    ("winlogon.exe", &["system32"]),
    ("services.exe", &["system32"]),
    ("lsass.exe", &["system32"]),
    ("lsaiso.exe", &["system32"]),
    ("svchost.exe", &["system32", "syswow64"]),
    ("spoolsv.exe", &["system32"]),
    ("searchindexer.exe", &["system32"]),
    ("runtimebroker.exe", &["system32"]),
    ("taskhostw.exe", &["system32"]),
    ("sihost.exe", &["system32"]),
    ("dwm.exe", &["system32"]),
    ("fontdrvhost.exe", &["system32"]),
    ("ctfmon.exe", &["system32", "syswow64"]),
    ("conhost.exe", &["system32"]),
    ("dllhost.exe", &["system32", "syswow64"]),
    ("wmiprvse.exe", &["system32/wbem", "syswow64/wbem"]),
    ("taskmgr.exe", &["system32", "syswow64"]),
    ("explorer.exe", &[""]),
    ("rundll32.exe", &["system32", "syswow64"]),
    ("regsvr32.exe", &["system32", "syswow64"]),
    ("cmd.exe", &["system32", "syswow64"]),
    (
        "powershell.exe",
        &[
            "system32/windowspowershell/v1.0",
            "syswow64/windowspowershell/v1.0",
        ],
    ),
];

/// `names.WINDOWS_COPY_DIRS`: folders that hold real copies of system files.
const WINDOWS_COPY_DIRS: [&str; 4] = ["winsxs", "servicing", "softwaredistribution", "systemapps"];

/// `names.POPULAR_APPS`: name and the path fragments of the real install folder.
const POPULAR_APPS: [(&str, &[&str]); 17] = [
    ("chrome.exe", &["/google/chrome/", "/chromium/"]),
    (
        "msedge.exe",
        &[
            "/microsoft/edge/",
            "/microsoft/edgecore/",
            "/microsoft/edgewebview/",
        ],
    ),
    ("firefox.exe", &["/mozilla firefox/", "/firefox/"]),
    (
        "onedrive.exe",
        &["/microsoft/onedrive/", "/microsoft onedrive/"],
    ),
    ("teams.exe", &["/microsoft/teams/", "/windowsapps/"]),
    ("ms-teams.exe", &["/windowsapps/"]),
    ("outlook.exe", &["/microsoft office/", "/windowsapps/"]),
    ("winword.exe", &["/microsoft office/"]),
    ("excel.exe", &["/microsoft office/"]),
    ("powerpnt.exe", &["/microsoft office/"]),
    ("acrord32.exe", &["/adobe/"]),
    ("acrobat.exe", &["/adobe/"]),
    ("discord.exe", &["/discord/"]),
    ("slack.exe", &["/slack/", "/windowsapps/"]),
    ("zoom.exe", &["/zoom/"]),
    ("spotify.exe", &["/spotify/", "/windowsapps/"]),
    ("steam.exe", &["/steam/"]),
];

/// `names.BIG_VENDORS`: vendors that malware often claims in its version information.
const BIG_VENDORS: [&str; 8] = [
    "microsoft",
    "google",
    "mozilla",
    "adobe",
    "apple",
    "intel",
    "nvidia",
    "oracle",
];

/// `names.TYPO_EXCEPTIONS`: real program names one edit away from a protected name.
const TYPO_EXCEPTIONS: [&str; 7] = [
    "service.exe",
    "spoolss.exe",
    "iexplore.exe",
    "conhost.exe",
    "chromium.exe",
    "msedge_proxy.exe",
    "svchost.exe",
];

/// `names.TYPO_TARGETS`, in the same order.
static TYPO_TARGETS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    WINDOWS_SYSTEM
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| *n != "cmd.exe")
        .chain([
            "chrome.exe",
            "msedge.exe",
            "firefox.exe",
            "onedrive.exe",
            "outlook.exe",
        ])
        .collect()
});

fn system_dirs(name: &str) -> Option<&'static [&'static str]> {
    WINDOWS_SYSTEM
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
}

fn app_dirs(name: &str) -> Option<&'static [&'static str]> {
    POPULAR_APPS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
}

/// `names.HOMOGLYPHS` (`str.translate`).
fn homoglyph(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | 'i' | '|' | 'і' | 'ӏ' => 'l',
        '5' | '$' => 's',
        '3' => 'e',
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'х' => 'x',
        c => c,
    }
}

fn translate(s: &str) -> String {
    s.chars().map(homoglyph).collect()
}

/// `names.norm_path`: lower case, "/" separators, no Windows device prefix.
pub fn norm_path(p: &str) -> String {
    let mut s = p.replace('\\', "/").to_lowercase();
    for pre in ["//?/", "/??/", "//./"] {
        if let Some(rest) = s.strip_prefix(pre) {
            s = rest.to_string();
        }
    }
    s
}

/// `re.search(r"/windows(\.old)?/(.*)$", s)` (no DOTALL: "." stops at a newline, and
/// "$" also matches before a final newline).
static WINDOWS_RX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/windows(\.old)?/([^\n]*)\n?\z").unwrap());

/// `names.windows_dir_ok`.
pub fn windows_dir_ok(path: &str, expected: &[&str]) -> bool {
    let mut s = norm_path(path).replace("/systemroot/", "/windows/");
    if let Some(rest) = s.strip_prefix("systemroot/") {
        s = format!("/windows/{rest}");
    }
    let Some(m) = WINDOWS_RX.captures(&s) else {
        return false;
    };
    let rest = m.get(2).map_or("", |g| g.as_str());
    let folder = rest.rsplit_once('/').map_or("", |(f, _)| f);
    if WINDOWS_COPY_DIRS
        .iter()
        .any(|d| rest.starts_with(&format!("{d}/")))
    {
        return true;
    }
    expected.contains(&folder)
}

/// `names._dl1`: the Damerau-Levenshtein distance is exactly 1 (code points).
fn dl1(a: &str, b: &str) -> bool {
    let (mut a, mut b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    if a.len() == b.len() {
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        if diff.len() == 1 {
            return true;
        }
        return diff.len() == 2
            && diff[1] == diff[0] + 1
            && a[diff[0]] == b[diff[1]]
            && a[diff[1]] == b[diff[0]];
    }
    if a.len() > b.len() {
        std::mem::swap(&mut a, &mut b);
    }
    (0..b.len()).any(|i| a[..] == [&b[..i], &b[i + 1..]].concat()[..])
}

/// `names.imitates`: the protected program name that `name` imitates.
pub fn imitates(name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    if TYPO_EXCEPTIONS.contains(&n.as_str()) || system_dirs(&n).is_some() || app_dirs(&n).is_some()
    {
        return None;
    }
    if ![".exe", ".scr", ".com"].iter().any(|e| n.ends_with(e)) {
        return None;
    }
    let stem = n.rsplit_once('.').map_or(n.as_str(), |(s, _)| s);
    let mapped = translate(stem);
    for t in TYPO_TARGETS.iter() {
        let ts = t.rsplit_once('.').map_or(*t, |(s, _)| s);
        if mapped == translate(ts) && stem != ts {
            return Some(t);
        }
        if ts.chars().count() >= 6 && dl1(stem, ts) {
            return Some(t);
        }
    }
    None
}

/// The PE part of `masquerade.file_hits`. `version_info` and `signed` come from the
/// PE analysis (`details["version_info"]` and `details["authenticode"]`).
pub fn pe_hits(
    name: &str,
    path: &str,
    version_info: &BTreeMap<String, String>,
    signed: bool,
) -> Vec<(i64, String)> {
    let mut hits = Vec::new();
    let last = name.rsplit('!').next().unwrap_or(name).replace('\\', "/");
    let base = last.rsplit('/').next().unwrap_or(&last);
    let low = base.to_lowercase();

    let system = system_dirs(&low);
    let app = app_dirs(&low);
    if let Some(expected) = system {
        if !windows_dir_ok(path, expected) {
            hits.push((
                45,
                format!("Named like the Windows system file {low} but not in the Windows folder"),
            ));
        }
    }
    if let Some(target) = imitates(&low) {
        hits.push((45, format!("Name imitates {target}")));
    }
    if let Some(frags) = app {
        let np = norm_path(path);
        if !frags.iter().any(|fr| np.contains(fr)) {
            hits.push((
                20,
                format!("Named like the application {low} but not in its install folder"),
            ));
        }
    }

    // {k.lower(): v}: a later key with the same lower-case form wins.
    let mut vi: BTreeMap<String, &str> = BTreeMap::new();
    for (k, v) in version_info {
        vi.insert(k.to_lowercase(), v);
    }
    let company_raw = vi.get("companyname").copied().unwrap_or("");
    let company = company_raw.to_lowercase();
    let orig_low = vi
        .get("originalfilename")
        .copied()
        .unwrap_or("")
        .to_lowercase();
    let orig = orig_low.strip_suffix(".mui").unwrap_or(&orig_low);
    let orig = crate::heuristics::py_strip(orig).to_string();
    let stem = |s: &str| s.rsplit_once('.').map_or(s, |(a, _)| a).to_string();
    if !orig.is_empty() && !company.is_empty() && BIG_VENDORS.iter().any(|v| company.contains(v)) {
        if orig != low && stem(&orig) != stem(&low) {
            let pts = if signed { 10 } else { 40 };
            hits.push((
                pts,
                format!(
                    "Version info claims {company_raw} {orig}, but the file is named {base}{}",
                    if signed { "" } else { " and is not signed" }
                ),
            ));
        } else if !signed && (system.is_some() || app.is_some()) {
            hits.push((
                15,
                format!("Claims to be {company_raw} {orig} but has no signature"),
            ));
        }
    }
    if system.is_some() && !company.is_empty() && !company.contains("microsoft") {
        hits.push((
            30,
            format!("System file name {low} but the version info says {company_raw}"),
        ));
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn look_alike_names() {
        assert_eq!(imitates("svch0st.exe"), Some("svchost.exe"));
        assert_eq!(imitates("isass.exe"), Some("lsass.exe"));
        assert_eq!(imitates("scvhost.exe"), Some("svchost.exe"));
        assert_eq!(imitates("svchosts.exe"), Some("svchost.exe"));
        assert_eq!(imitates("svchost.exe"), None);
        assert_eq!(imitates("notepad.exe"), None);
        assert_eq!(imitates("svch0st.dll"), None);
    }

    #[test]
    fn windows_folders() {
        assert!(windows_dir_ok(
            "C:\\Windows\\System32\\svchost.exe",
            &["system32"]
        ));
        assert!(windows_dir_ok(
            "/mnt/c/Windows/WinSxS/x/svchost.exe",
            &["system32"]
        ));
        assert!(windows_dir_ok(
            "\\SystemRoot\\System32\\smss.exe",
            &["system32"]
        ));
        assert!(!windows_dir_ok("C:\\Users\\a\\svchost.exe", &["system32"]));
        assert!(windows_dir_ok("C:\\Windows\\explorer.exe", &[""]));
    }

    #[test]
    fn version_info_claims() {
        let mut vi = BTreeMap::new();
        vi.insert(
            "CompanyName".to_string(),
            "Microsoft Corporation".to_string(),
        );
        vi.insert("OriginalFilename".to_string(), "notepad.exe".to_string());
        let h = pe_hits("x.zip!evil.exe", "evil.exe", &vi, false);
        assert_eq!(h[0].0, 40);
        assert!(h[0].1.ends_with("named evil.exe and is not signed"));
        assert_eq!(pe_hits("notepad.exe", "notepad.exe", &vi, true), vec![]);
    }
}
