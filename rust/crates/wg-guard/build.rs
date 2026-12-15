//! Only for the cargo feature "ebpf": check that the eBPF object exists, so that a missing
//! object gives a clear message. The object is built by `scripts/build-ebpf.sh`
//! (nightly Rust and bpf-linker). A normal build does not need it.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=WG_SENSOR_BPF_OBJECT");
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let path = match std::env::var_os("WG_SENSOR_BPF_OBJECT") {
        Some(p) => PathBuf::from(p),
        None => manifest.join("../../ebpf/out/wg-sensor.bpf.o"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    if !path.is_file() {
        panic!(
            "the eBPF object {} does not exist. Run scripts/build-ebpf.sh first \
             (see docs/sensor-linux.md), or set WG_SENSOR_BPF_OBJECT.",
            path.display()
        );
    }
    let path = path.canonicalize().unwrap_or(path);
    println!("cargo:rustc-env=WG_SENSOR_BPF_OBJECT={}", path.display());
}
