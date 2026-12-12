//! Canary (decoy) files: any change to one is a strong sign of ransomware.
//! Same names, content and manifest as `waregone/realtime/canary.py`, so the Python and
//! Rust guards can clean up each other's stale canaries.
//!
//! Two decoys go in each watched folder. Their names sort first and last, so ransomware
//! that walks files in name order touches them early. On Windows they get the hidden
//! attribute. A manifest (`$WAREGONE_HOME/canaries.json`) lets the next start remove
//! canaries that a crash left behind.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wg_core::sha256_bytes;

pub const CANARY_NAMES: [&str; 2] = ["!000_waregone_canary.docx", "~zzz_waregone_canary.pdf"];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    path: String,
    sha256: String,
    pid: u32,
    #[serde(default)]
    created: f64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Manifest {
    #[serde(default)]
    entries: Vec<Entry>,
}

pub struct CanaryManager {
    pub manifest: PathBuf,
    expected: HashMap<String, Vec<u8>>, // normalized path -> original bytes
}

/// Absolute path; lower case on Windows (like `os.path.normcase(os.path.abspath())`).
pub fn key(path: &Path) -> String {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy().into_owned();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn token() -> String {
    let seed = format!(
        "{}-{}-{:?}",
        std::process::id(),
        now_secs(),
        std::thread::current().id()
    );
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    sha256_bytes(&h.finalize())[..32].to_string()
}

impl CanaryManager {
    pub fn new(manifest: PathBuf) -> Self {
        CanaryManager {
            manifest,
            expected: HashMap::new(),
        }
    }

    fn load(&self) -> Vec<Entry> {
        fs::read(&self.manifest)
            .ok()
            .and_then(|b| serde_json::from_slice::<Manifest>(&b).ok())
            .map(|m| m.entries)
            .unwrap_or_default()
    }

    fn save(&self, entries: Vec<Entry>) {
        if let Some(dir) = self.manifest.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = self
            .manifest
            .with_extension(format!("{}.tmp", std::process::id()));
        let text = match serde_json::to_string_pretty(&Manifest { entries }) {
            Ok(t) => t,
            Err(_) => return,
        };
        if fs::write(&tmp, text).is_ok() {
            for i in 0..5 {
                if fs::rename(&tmp, &self.manifest).is_ok() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50 * (i + 1)));
            }
            let _ = fs::remove_file(&tmp);
        }
    }

    /// Remove canaries from the manifest whose owner process is gone. Only a decoy
    /// with its original content is deleted. Returns the removed (or kept) paths.
    pub fn cleanup_stale(&mut self) -> Vec<String> {
        let me = std::process::id();
        let mut removed = Vec::new();
        let mut keep = Vec::new();
        for e in self.load() {
            if e.pid == me || (e.pid != 0 && pid_alive(e.pid)) {
                keep.push(e);
                continue;
            }
            let p = Path::new(&e.path);
            if p.is_file() {
                match fs::read(p) {
                    Ok(b) if sha256_bytes(&b) == e.sha256 => {
                        if fs::remove_file(p).is_ok() {
                            removed.push(e.path.clone());
                        }
                    }
                    Ok(_) => removed.push(format!("{} (kept: content changed)", e.path)),
                    Err(_) => {}
                }
            }
        }
        self.save(keep);
        removed
    }

    /// Create both canaries in each root. Never overwrites a file. Returns the created paths.
    pub fn create(&mut self, roots: &[PathBuf]) -> Vec<PathBuf> {
        let tok = token();
        let mut made = Vec::new();
        let mut entries = self.load();
        for root in roots {
            for (i, name) in CANARY_NAMES.iter().enumerate() {
                let p = root.join(name);
                let data = if i == 0 {
                    make_docx(&tok)
                } else {
                    make_pdf(&tok)
                };
                if write_new(&p, &data).is_err() {
                    continue; // exists (a user file) or not writable
                }
                self.expected.insert(key(&p), data.clone());
                entries.push(Entry {
                    path: p.to_string_lossy().into_owned(),
                    sha256: sha256_bytes(&data),
                    pid: std::process::id(),
                    created: now_secs(),
                });
                made.push(p);
            }
        }
        self.save(entries);
        made
    }

    pub fn is_canary(&self, path: &Path) -> bool {
        self.expected.contains_key(&key(path))
    }

    /// True if the canary exists with its original content.
    pub fn is_intact(&self, path: &Path) -> bool {
        match self.expected.get(&key(path)) {
            Some(exp) => fs::read(path).map(|b| &b == exp).unwrap_or(false),
            None => false,
        }
    }

    pub fn paths(&self) -> Vec<String> {
        self.expected.keys().cloned().collect()
    }

    /// Delete every canary this manager created and drop them from the manifest.
    pub fn remove_all(&mut self) {
        let mine: Vec<String> = self.expected.keys().cloned().collect();
        for k in &mine {
            let _ = fs::remove_file(k);
        }
        self.expected.clear();
        let me = std::process::id();
        let entries = self
            .load()
            .into_iter()
            .filter(|e| !(e.pid == me && mine.contains(&key(Path::new(&e.path)))))
            .collect();
        self.save(entries);
    }
}

impl Drop for CanaryManager {
    /// Never leave decoys behind, also after a panic in the guard.
    fn drop(&mut self) {
        if !self.expected.is_empty() {
            self.remove_all();
        }
    }
}

fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.attributes(0x2); // FILE_ATTRIBUTE_HIDDEN
    }
    let mut f = o.open(path)?;
    f.write_all(data)
}

/// True if a process with this PID exists.
pub fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // kill(pid, 0) sends no signal; ESRCH means the process does not exist.
        let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
        r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let p = sysinfo::Pid::from_u32(pid);
        match crate::safety::system() {
            Some(mut sys) => {
                sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[p]), true);
                sys.process(p).is_some()
            }
            None => true, // unknown: keep the canary
        }
    }
}

pub fn make_pdf(token: &str) -> Vec<u8> {
    let mut v = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n\
trailer<</Root 1 0 R/Size 4>>\n% Waregone canary file. Do not edit. "
        .to_vec();
    v.extend_from_slice(token.as_bytes());
    v.extend_from_slice(b"\n%%EOF\n");
    v
}

/// A minimal valid .docx (a ZIP with stored, uncompressed members).
pub fn make_docx(token: &str) -> Vec<u8> {
    let members: [(&str, String); 3] = [
        (
            "[Content_Types].xml",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>".to_string(),
        ),
        (
            "_rels/.rels",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>".to_string(),
        ),
        (
            "word/document.xml",
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Waregone canary file. Do not edit. {token}</w:t></w:r></w:p></w:body></w:document>"),
        ),
    ];
    stored_zip(
        &members
            .iter()
            .map(|(n, d)| (*n, d.as_bytes()))
            .collect::<Vec<_>>(),
    )
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in members {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let (n, len) = (name.len() as u16, data.len() as u32);
        // local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]); // version, flags, method=0, time, date (1980-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&n.to_le_bytes());
        central.extend_from_slice(&[0; 12]); // extra, comment, disk, internal attr, external attr (4)
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    let count = members.len() as u16;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn create_detect_remove() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join(CANARY_NAMES[1]),
            b"a user file with this name",
        )
        .unwrap();
        let mut m = CanaryManager::new(home.path().join("canaries.json"));
        let made = m.create(&[root.path().to_path_buf()]);
        assert_eq!(made.len(), 1, "never overwrite an existing file");
        let docx = &made[0];
        assert!(fs::read(docx).unwrap().starts_with(b"PK\x03\x04"));
        assert!(m.is_canary(docx) && m.is_intact(docx));
        assert!(!m.is_canary(&root.path().join(CANARY_NAMES[1])));
        fs::write(docx, b"encrypted!").unwrap();
        assert!(!m.is_intact(docx));
        m.remove_all();
        assert!(!docx.exists());
        assert!(
            root.path().join(CANARY_NAMES[1]).exists(),
            "user file stays"
        );
        let manifest: Manifest = serde_json::from_slice(&fs::read(&m.manifest).unwrap()).unwrap();
        assert!(manifest.entries.is_empty());
    }

    #[test]
    fn stale_canaries_from_dead_process_are_removed() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let manifest = home.path().join("canaries.json");
        let intact = root.path().join("intact.pdf");
        let changed = root.path().join("changed.pdf");
        let data = make_pdf("t");
        fs::write(&intact, &data).unwrap();
        fs::write(&changed, b"changed by someone").unwrap();
        let dead_pid = 0x3FFF_FFF0; // above pid_max: no such process
        let m0 = Manifest {
            entries: vec![
                Entry {
                    path: intact.to_string_lossy().into(),
                    sha256: sha256_bytes(&data),
                    pid: dead_pid,
                    created: 0.0,
                },
                Entry {
                    path: changed.to_string_lossy().into(),
                    sha256: sha256_bytes(&data),
                    pid: dead_pid,
                    created: 0.0,
                },
            ],
        };
        fs::write(&manifest, serde_json::to_vec(&m0).unwrap()).unwrap();
        let mut m = CanaryManager::new(manifest);
        let out = m.cleanup_stale();
        assert!(!intact.exists());
        assert!(changed.exists());
        assert_eq!(out.len(), 2);
        assert!(out[1].ends_with("(kept: content changed)"));
    }

    #[test]
    fn drop_removes_canaries() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let made = {
            let mut m = CanaryManager::new(home.path().join("c.json"));
            m.create(&[root.path().to_path_buf()])
        };
        assert_eq!(made.len(), 2);
        assert!(made.iter().all(|p| !p.exists()));
    }

    #[test]
    fn pid_alive_self() {
        assert!(pid_alive(std::process::id()));
        assert!(!pid_alive(0x3FFF_FFF0));
    }
}
