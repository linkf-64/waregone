//! YARA rules with the yara-x engine. Same rule sources, namespaces, external
//! variables and points as `Scanner._compile_rules` and `_analyze` in Python.
//!
//! Namespaces: `b_<stem>` for bundled rules, `u_<stem>` for user rules (from
//! `waregone update`). A rule without a `score` meta gets 60 (bundled) or 40 (user).

pub use crate::scan::RuleHit;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// The rule file that ships with Waregone.
pub const BUNDLED_RULES: &str = include_str!("../../../../waregone/signatures/rules/basic.yar");

/// External variables that rules can use. All are strings.
pub const EXTERNALS: [&str; 5] = ["filename", "filepath", "extension", "filetype", "owner"];

pub struct RuleSet {
    rules: yara_x::Rules,
    /// Rule files that did not compile. They are left out; the other rules still work.
    pub errors: Vec<String>,
    pub count: usize,
}

pub struct Source {
    pub namespace: String,
    pub code: String,
    pub origin: String,
}

/// The `*.yar` files of a folder, sorted by name (missing folder: none).
pub fn sources_in(dir: &Path, prefix: &str) -> Vec<Source> {
    let mut paths: Vec<_> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "yar") && p.is_file())
            .collect(),
        Err(_) => return Vec::new(),
    };
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| {
            let code = fs::read(&p).ok()?;
            let stem = p.file_stem()?.to_string_lossy().into_owned();
            Some(Source {
                namespace: format!("{prefix}{stem}"),
                code: String::from_utf8_lossy(&code).into_owned(),
                origin: p.file_name()?.to_string_lossy().into_owned(),
            })
        })
        .collect()
}

pub fn bundled_sources() -> Vec<Source> {
    vec![Source {
        namespace: "b_basic".into(),
        code: BUNDLED_RULES.into(),
        origin: "basic.yar (bundled)".into(),
    }]
}

impl RuleSet {
    /// Compile the sources. A source that fails is recorded in `errors` and left out.
    /// Returns None if no rule compiled.
    pub fn compile(sources: &[Source]) -> Option<RuleSet> {
        let mut errors = Vec::new();
        let mut good = Vec::new();
        // Check each source alone first, so one bad file cannot break the others.
        for s in sources {
            let mut c = new_compiler();
            c.new_namespace(&s.namespace);
            match c.add_source(s.code.as_str()) {
                Ok(_) => good.push(s),
                Err(e) => errors.push(format!("{}: {}", s.origin, first_line(&e.to_string()))),
            }
        }
        if good.is_empty() {
            return None;
        }
        let mut c = new_compiler();
        for s in &good {
            c.new_namespace(&s.namespace);
            if let Err(e) = c.add_source(s.code.as_str()) {
                errors.push(format!("{}: {}", s.origin, first_line(&e.to_string())));
            }
        }
        let rules = c.build();
        let count = rules.iter().count();
        if count == 0 {
            return None;
        }
        Some(RuleSet {
            rules,
            errors,
            count,
        })
    }

    /// A scanner for one thread. Reuse it for many files.
    pub fn scanner(&self) -> yara_x::Scanner<'_> {
        let mut s = yara_x::Scanner::new(&self.rules);
        s.set_timeout(Duration::from_secs(60));
        s
    }
}

fn new_compiler<'a>() -> yara_x::Compiler<'a> {
    let mut c = yara_x::Compiler::new();
    for name in EXTERNALS {
        c.define_global(name, "").expect("valid external");
    }
    c
}

fn first_line(s: &str) -> String {
    let line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s);
    line.chars().take(150).collect()
}

/// Values for the external variables of one file.
pub struct Externals<'a> {
    pub filename: &'a str,
    pub filepath: &'a str,
    pub extension: &'a str,
    pub filetype: &'a str,
}

/// Scan `data` with `scanner`. Errors (for example a timeout) are returned as text.
pub fn scan(
    scanner: &mut yara_x::Scanner<'_>,
    data: &[u8],
    ext: &Externals<'_>,
) -> Result<Vec<RuleHit>, String> {
    for (k, v) in [
        ("filename", ext.filename),
        ("filepath", ext.filepath),
        ("extension", ext.extension),
        ("filetype", ext.filetype),
        ("owner", ""),
    ] {
        scanner.set_global(k, v).map_err(|e| e.to_string())?;
    }
    let results = scanner.scan(data).map_err(|e| e.to_string())?;
    let mut hits: Vec<RuleHit> = results
        .matching_rules()
        .map(|r| {
            let mut score = None;
            let mut full_context = String::new();
            for (key, value) in r.metadata() {
                match key {
                    "score" => score = meta_int(&value),
                    "full_context" => full_context = meta_text(&value),
                    _ => {}
                }
            }
            RuleHit {
                rule: r.identifier().to_string(),
                namespace: r.namespace().to_string(),
                score,
                full_context,
            }
        })
        .collect();
    // yara-x gives matches in any order; Python gives them in rule order. Sort for stable output.
    hits.sort_by(|a, b| (&a.namespace, &a.rule).cmp(&(&b.namespace, &b.rule)));
    Ok(hits)
}

/// Python: `int(meta["score"])`. A value that is not a number gives None (use the default).
fn meta_int(v: &yara_x::MetaValue<'_>) -> Option<i64> {
    match v {
        yara_x::MetaValue::Integer(i) => Some(*i),
        yara_x::MetaValue::Float(f) => Some(f.trunc() as i64),
        yara_x::MetaValue::Bool(b) => Some(*b as i64),
        yara_x::MetaValue::String(s) => s.trim().parse().ok(),
        yara_x::MetaValue::Bytes(_) => None,
    }
}

fn meta_text(v: &yara_x::MetaValue<'_>) -> String {
    match v {
        yara_x::MetaValue::String(s) => s.to_string(),
        yara_x::MetaValue::Integer(i) => i.to_string(),
        yara_x::MetaValue::Float(f) => f.to_string(),
        yara_x::MetaValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        yara_x::MetaValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext<'a>() -> Externals<'a> {
        Externals {
            filename: "f",
            filepath: "/x/f",
            extension: "",
            filetype: "text",
        }
    }

    #[test]
    fn bundled_rules_compile_and_match() {
        let rs = RuleSet::compile(&bundled_sources()).unwrap();
        assert!(rs.errors.is_empty(), "{:?}", rs.errors);
        assert_eq!(rs.count, 3);
        let mut sc = rs.scanner();
        let hits = scan(
            &mut sc,
            b"Your files have been encrypted. Pay in Bitcoin.",
            &ext(),
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "Ransom_Note_Language");
        assert_eq!(hits[0].namespace, "b_basic");
        assert_eq!(hits[0].score, Some(30));
        assert_eq!(hits[0].full_context, "text,script");
        assert!(scan(&mut sc, b"hello", &ext()).unwrap().is_empty());
    }

    #[test]
    fn bad_user_rule_is_dropped_but_others_work() {
        let mut src = bundled_sources();
        src.push(Source {
            namespace: "u_bad".into(),
            code: "rule broken { condition: nope }".into(),
            origin: "bad.yar".into(),
        });
        src.push(Source {
            namespace: "u_good".into(),
            code: "rule Uses_Externals { condition: filetype == \"text\" and filename == \"f\" }"
                .into(),
            origin: "good.yar".into(),
        });
        let rs = RuleSet::compile(&src).unwrap();
        assert_eq!(rs.errors.len(), 1);
        assert!(rs.errors[0].starts_with("bad.yar:"));
        let hits = scan(&mut rs.scanner(), b"anything", &ext()).unwrap();
        assert_eq!(
            hits.iter().map(|h| h.rule.as_str()).collect::<Vec<_>>(),
            vec!["Uses_Externals"]
        );
        assert_eq!(hits[0].score, None);
    }

    #[test]
    fn user_rules_folder() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("b.yar"), "rule B { condition: true }").unwrap();
        fs::write(d.path().join("a.yar"), "rule A { condition: true }").unwrap();
        fs::write(d.path().join("notes.txt"), "not a rule").unwrap();
        let s = sources_in(d.path(), "u_");
        assert_eq!(
            s.iter().map(|s| s.namespace.as_str()).collect::<Vec<_>>(),
            vec!["u_a", "u_b"]
        );
        assert!(sources_in(&d.path().join("missing"), "u_").is_empty());
    }
}
