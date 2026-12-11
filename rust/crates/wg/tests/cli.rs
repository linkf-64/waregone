//! End-to-end tests: run the built `wg` binary.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn wg(args: &[&str], home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wg"))
        .args(args)
        .env("WAREGONE_HOME", home)
        .output()
        .expect("run wg")
}

fn eicar() -> Vec<u8> {
    let mut s = String::from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
    s.push_str("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    s.into_bytes()
}

#[test]
fn hash_matches_sha256sum_format() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("abc.txt");
    fs::write(&f, b"abc").unwrap();
    let out = wg(&["hash", f.to_str().unwrap()], d.path());
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        text,
        format!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  {}\n",
            f.display()
        )
    );
}

#[test]
fn hash_missing_file_exit_1() {
    let d = tempfile::tempdir().unwrap();
    let out = wg(&["hash", "/no/such/file"], d.path());
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn scan_finds_eicar_json_and_exit_codes() {
    let home = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("eicar.com"), eicar()).unwrap();
    fs::write(d.path().join("clean.txt"), b"hello").unwrap();

    let out = wg(&["scan", d.path().to_str().unwrap(), "--json"], home.path());
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 1, "clean files are hidden without --all");
    assert_eq!(arr[0]["verdict"], "malicious");
    assert_eq!(arr[0]["reasons"][0], "Known-bad hash: EICAR-Test-File");

    let out = wg(
        &["scan", d.path().to_str().unwrap(), "--json", "--all"],
        home.path(),
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);

    fs::remove_file(d.path().join("eicar.com")).unwrap();
    let out = wg(&["scan", d.path().to_str().unwrap()], home.path());
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("No threats found."));
}

#[test]
fn scan_missing_path_exit_2() {
    let home = tempfile::tempdir().unwrap();
    let out = wg(&["scan", "/no/such/folder/for/wg"], home.path());
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn user_signatures_are_loaded_and_can_be_skipped() {
    let home = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let sigs = home.path().join("signatures");
    fs::create_dir_all(&sigs).unwrap();
    fs::write(d.path().join("x.bin"), b"user-listed").unwrap();
    let h = wg_core::sha256_bytes(b"user-listed");
    fs::write(sigs.join("hashes.txt"), format!("{h} User-Family\n")).unwrap();

    let out = wg(&["scan", d.path().to_str().unwrap(), "--json"], home.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("User-Family"));

    let out = wg(
        &[
            "scan",
            d.path().to_str().unwrap(),
            "--json",
            "--no-user-signatures",
        ],
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn custom_hash_list_missing_exit_2() {
    let home = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let out = wg(
        &[
            "scan",
            d.path().to_str().unwrap(),
            "--hashes",
            "/no/such/list.txt",
        ],
        home.path(),
    );
    assert_eq!(out.status.code(), Some(2));
}
