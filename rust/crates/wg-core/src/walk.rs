//! Find the regular files under a folder. Same rules as `iter_files` in `waregone/util.py`:
//! symbolic links are not followed, and excluded folders are not entered.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// A file or folder that could not be read during the walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkError {
    pub path: PathBuf,
    pub message: String,
}

pub type WalkItem = Result<PathBuf, WalkError>;

/// The regular files under `root` (or `root` itself if it is a file).
///
/// Returns `Err(NotFound)` if `root` does not exist, so a wrong path is never reported as
/// a clean result. Folders under a path in `exclude` are not entered. Unlike Python, a
/// folder that cannot be read is reported as a `WalkError` item, not silently skipped.
pub fn files(root: &Path, exclude: &[PathBuf]) -> io::Result<impl Iterator<Item = WalkItem>> {
    if !root.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("No such file or folder: {}", root.display()),
        ));
    }
    let excl: Vec<PathBuf> = exclude
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();
    let iter = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(move |e| {
            if excl.is_empty() || e.depth() == 0 || !e.file_type().is_dir() {
                return true;
            }
            match fs::canonicalize(e.path()) {
                Ok(real) => !excl.iter().any(|x| real.starts_with(x)),
                Err(_) => true,
            }
        })
        .filter_map(|r| match r {
            Ok(e) if e.file_type().is_file() => Some(Ok(e.into_path())),
            Ok(_) => None, // folders, symbolic links, devices, sockets
            Err(err) => Some(Err(WalkError {
                path: err.path().map(Path::to_path_buf).unwrap_or_default(),
                message: err.to_string(),
            })),
        });
    Ok(iter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn names(root: &Path, exclude: &[PathBuf]) -> BTreeSet<String> {
        files(root, exclude)
            .unwrap()
            .map(|r| {
                r.unwrap()
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    #[test]
    fn walks_and_excludes() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        fs::create_dir_all(r.join("a/b")).unwrap();
        fs::create_dir_all(r.join("skip/deep")).unwrap();
        fs::write(r.join("top.txt"), "1").unwrap();
        fs::write(r.join("a/b/inner.bin"), "2").unwrap();
        fs::write(r.join("skip/deep/hidden.txt"), "3").unwrap();
        let all = names(r, &[]);
        assert_eq!(all.len(), 3);
        let some = names(r, &[r.join("skip")]);
        let want: BTreeSet<String> = ["a/b/inner.bin", "top.txt"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(some, want);
    }

    #[test]
    fn single_file_root() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("one.txt");
        fs::write(&f, "x").unwrap();
        let got: Vec<_> = files(&f, &[]).unwrap().collect();
        assert_eq!(got, vec![Ok(f)]);
    }

    #[test]
    fn missing_root_is_an_error() {
        let err = files(Path::new("/no/such/folder/wg"), &[]).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "s").unwrap();
        fs::write(d.path().join("real.txt"), "r").unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("link-dir")).unwrap();
        std::os::unix::fs::symlink(d.path().join("real.txt"), d.path().join("link-file")).unwrap();
        let want: BTreeSet<String> = ["real.txt".to_string()].into_iter().collect();
        assert_eq!(names(d.path(), &[]), want);
    }
}
