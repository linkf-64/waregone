//! Quarantine vault, compatible with `waregone/quarantine.py`.
//!
//! Each item is two files in the vault:
//!
//! - `<id>.bin`: the file content, each byte XOR 0xA5 (the stored copy cannot run and
//!   does not match signatures, so scanners do not flag the vault again),
//! - `<id>.json`: `id`, `original_path`, `sha256`, `reasons`, `quarantined_at`.
//!
//! `id` is 12 lowercase hex characters. Python and Rust can list, restore and delete
//! the items of the other.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const KEY: u8 = 0xA5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Item {
    pub id: String,
    pub original_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub quarantined_at: String,
}

pub struct Quarantine {
    pub vault: PathBuf,
}

/// True for a well-formed ID (12 lowercase hex characters). Stops path tricks.
pub fn valid_id(id: &str) -> bool {
    id.len() == 12
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Copy `src` to the new file `dst`, XOR-encoded. Returns the SHA-256 of what was read
/// and of what was written.
fn xor_copy(src: &Path, dst: &Path) -> io::Result<(String, String)> {
    let (mut read, mut written) = (Sha256::new(), Sha256::new());
    let mut input = File::open(src)?;
    let mut out = create_new(dst)?;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read.update(&buf[..n]);
        buf[..n].iter_mut().for_each(|b| *b ^= KEY);
        written.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    Ok((hex(&read.finalize()), hex(&written.finalize())))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn create_new(p: &Path) -> io::Result<File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
}

impl Quarantine {
    /// Open the vault. It is made (mode 0700 on Unix) if it does not exist.
    pub fn open(vault: &Path) -> io::Result<Quarantine> {
        if !vault.is_dir() {
            fs::create_dir_all(vault)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(vault, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(Quarantine {
            vault: vault.to_path_buf(),
        })
    }

    fn files(&self, id: &str) -> (PathBuf, PathBuf) {
        (
            self.vault.join(format!("{id}.bin")),
            self.vault.join(format!("{id}.json")),
        )
    }

    /// Move `path` into the vault. Returns the new ID. If the original cannot be removed,
    /// the vault copy is removed again and the error is returned (nothing changes).
    ///
    /// The metadata gets the SHA-256 of the bytes in the vault, not the one of the caller:
    /// the file can change between the scan and this call.
    pub fn add(&self, path: &Path, reasons: &[String], _sha256: &str) -> io::Result<String> {
        let path = fs::canonicalize(path)?;
        if !path.is_file() {
            return Err(io::Error::other(format!("not a file: {}", path.display())));
        }
        let id = loop {
            let id = new_id(&path);
            if !self.files(&id).1.exists() && !self.files(&id).0.exists() {
                break id;
            }
        };
        let (bin, meta) = self.files(&id);
        let mut item = Item {
            id: id.clone(),
            original_path: path.to_string_lossy().into_owned(),
            sha256: String::new(),
            reasons: reasons.to_vec(),
            quarantined_at: local_timestamp(),
        };
        let result = (|| {
            item.sha256 = xor_copy(&path, &bin)?.0;
            let mut m = create_new(&meta)?;
            m.write_all(serde_json::to_string_pretty(&item)?.as_bytes())?;
            m.sync_all()?;
            fs::remove_file(&path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&bin);
            let _ = fs::remove_file(&meta);
            return Err(e);
        }
        Ok(id)
    }

    pub fn exists(&self, id: &str) -> bool {
        valid_id(id) && self.files(id).1.is_file()
    }

    pub fn get(&self, id: &str) -> io::Result<Item> {
        if !self.exists(id) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no quarantined item with ID {id}"),
            ));
        }
        let text = fs::read(self.files(id).1)?;
        serde_json::from_slice(&text).map_err(io::Error::other)
    }

    /// All items, sorted by ID (the same order as Python). Broken metadata is skipped.
    pub fn list(&self) -> io::Result<Vec<Item>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.vault)? {
            let p = e?.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            if let Ok(item) = fs::read(&p)
                .map_err(io::Error::other)
                .and_then(|b| serde_json::from_slice::<Item>(&b).map_err(io::Error::other))
            {
                out.push(item);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Restore an item to `dest` (default: the original path). Never overwrites a file.
    /// If the vault copy changed (SHA-256), it stays in the vault and this is an error.
    /// Items without a SHA-256 (from old versions) are not checked.
    pub fn restore(&self, id: &str, dest: Option<&Path>) -> io::Result<PathBuf> {
        let item = self.get(id)?;
        let dest = dest
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&item.original_path));
        if dest.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", dest.display()),
            ));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let (bin, meta) = self.files(id);
        let copied = xor_copy(&bin, &dest).and_then(|(_, got)| {
            if is_sha256(&item.sha256) && !got.eq_ignore_ascii_case(&item.sha256) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the quarantined copy of {} is damaged (SHA-256 does not match); \
                         it stays in quarantine",
                        item.original_path
                    ),
                ));
            }
            Ok(())
        });
        if let Err(e) = copied {
            let _ = fs::remove_file(&dest);
            return Err(e);
        }
        fs::remove_file(bin)?;
        fs::remove_file(meta)?;
        Ok(dest)
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        if !valid_id(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid quarantine ID {id}"),
            ));
        }
        for p in [self.files(id).0, self.files(id).1] {
            match fs::remove_file(p) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }
}

/// A new random-looking ID: SHA-256 of the time, process, a counter and the path.
fn new_id(path: &Path) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(nanos.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    h.update(path.to_string_lossy().as_bytes());
    let d = h.finalize();
    d.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// Local time as `YYYY-MM-DDTHH:MM:SS` (Python `time.strftime("%Y-%m-%dT%H:%M:%S")`).
pub fn local_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    #[cfg(unix)]
    {
        let t = secs as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: localtime_r only writes the given struct.
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            return format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            );
        }
    }
    utc_timestamp(secs)
}

/// UTC `YYYY-MM-DDTHH:MM:SS` (civil-from-days, Howard Hinnant's algorithm).
fn utc_timestamp(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_list_restore_delete() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(&dir.path().join("vault")).unwrap();
        let f = dir.path().join("evil.exe");
        fs::write(&f, b"MZ evil content").unwrap();
        let id = q.add(&f, &["Test reason".into()], "abc").unwrap();
        assert!(valid_id(&id) && !f.exists());
        let stored = fs::read(q.vault.join(format!("{id}.bin"))).unwrap();
        assert_eq!(
            stored,
            b"MZ evil content"
                .iter()
                .map(|b| b ^ KEY)
                .collect::<Vec<_>>()
        );
        let items = q.list().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].reasons, ["Test reason"]);
        assert!(items[0].original_path.ends_with("evil.exe"));
        // restore never overwrites
        fs::write(&f, b"new").unwrap();
        assert!(q.restore(&id, None).is_err());
        fs::remove_file(&f).unwrap();
        assert_eq!(
            q.restore(&id, None).unwrap(),
            fs::canonicalize(dir.path()).unwrap().join("evil.exe")
        );
        assert_eq!(fs::read(&f).unwrap(), b"MZ evil content");
        assert!(q.list().unwrap().is_empty());
        let id2 = q.add(&f, &[], "").unwrap();
        q.delete(&id2).unwrap();
        assert!(!q.exists(&id2) && q.list().unwrap().is_empty());
    }

    #[test]
    fn damaged_copy_stays_in_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(&dir.path().join("vault")).unwrap();
        let f = dir.path().join("a.bin");
        fs::write(&f, b"content").unwrap();
        let id = q.add(&f, &[], "wrong hash from the caller").unwrap();
        assert_eq!(
            q.get(&id).unwrap().sha256,
            crate::hash::sha256_bytes(b"content")
        );
        let bin = q.vault.join(format!("{id}.bin"));
        let good = fs::read(&bin).unwrap();
        fs::write(&bin, b"damaged").unwrap();
        let e = q.restore(&id, None).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(!f.exists() && q.exists(&id) && bin.is_file());
        fs::write(&bin, good).unwrap();
        q.restore(&id, None).unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"content");
    }

    #[test]
    fn bad_ids_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::open(dir.path()).unwrap();
        for id in ["../../etc/x", "ABCDEF123456", "abc", "abcdef12345g"] {
            assert!(!q.exists(id));
            assert!(q.get(id).is_err());
        }
        assert!(q.delete("../x").is_err());
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00");
        assert_eq!(utc_timestamp(951_782_400), "2000-02-29T00:00:00");
        assert_eq!(utc_timestamp(1_796_961_176), "2026-12-11T03:52:56");
    }
}
