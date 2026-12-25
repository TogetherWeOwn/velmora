//! Embeds a digest of the sources this binary is built from. `native_inventory.py` recomputes it
//! from the checkout, so a binary older than its sources is refused there.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The same list, in the same order, as `SOURCES` in workers/s3-bridge/ops/native_inventory.py.
const SOURCES: [&str; 7] = [
    "Cargo.lock",
    "Cargo.toml",
    "crates/velmora-inventory/Cargo.toml",
    "crates/velmora-inventory/build.rs",
    "crates/velmora-inventory/src",
    "vendor/tokio-postgres-0.7.18/Cargo.toml",
    "vendor/tokio-postgres-0.7.18/src",
];

fn files(root: &Path, name: &str, out: &mut Vec<String>) {
    let path = root.join(name);
    if !path.is_dir() {
        out.push(name.to_owned());
        return;
    }
    for entry in std::fs::read_dir(&path).expect("source directory is readable") {
        let entry = entry.expect("source directory entry is readable");
        let child = entry.file_name().into_string().expect("UTF-8 source name");
        files(root, &format!("{name}/{child}"), out);
    }
}

fn main() {
    let root =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo")).join("../..");
    let mut names = Vec::new();
    for source in SOURCES {
        println!("cargo:rerun-if-changed={}", root.join(source).display());
        files(&root, source, &mut names);
    }
    names.sort();
    let mut hash = Sha256::new();
    for name in names {
        let body = std::fs::read(root.join(&name)).expect("source file is readable");
        hash.update(format!("{name}\n{}\n", body.len()));
        hash.update(&body);
    }
    let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    println!("cargo:rustc-env=VELMORA_INVENTORY_SOURCE={hex}");
}
