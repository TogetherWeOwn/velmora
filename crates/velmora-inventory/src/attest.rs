//! How `native_inventory.py` tells this engine from any other program.
//!
//! An exit code says nothing about who set it. The launcher sends a fresh nonce and accepts only a
//! line that hashes it with this build's rules and sources and, after a run, with the exit code and
//! the report. This catches a wrong, old or broken program, not one written to forge the line.

use sha2::{Digest, Sha256};

pub const PROTOCOL: &str = "velmora-inventory-engine/1";
/// The digest of the Python files whose rules this crate ports (`RULES` in native_inventory.py).
/// Change it only together with the port: test_pg_inventory.py fails until it matches.
pub const PORTED_RULES: &str = "2dbc755fb26fe553591e1e7c8bbaa24b3ad99b7ffcf5b7329e5955088c86e825";
/// The digest of the sources this binary was built from (build.rs).
pub const SOURCE: &str = env!("VELMORA_INVENTORY_SOURCE");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn line(parts: &[&str]) -> String {
    let body = [&[PROTOCOL, PORTED_RULES, SOURCE], parts].concat();
    format!("{PROTOCOL} {}\n", hex(&Sha256::digest(body.join("\n"))))
}

/// The answer to `--identify NONCE`, given before the launcher names any input.
pub fn identity(nonce: &str) -> String {
    line(&["identify", nonce])
}

/// The last line of a report written under `--attest NONCE`.
pub fn attestation(nonce: &str, code: i32, report: &str) -> String {
    let digest = hex(&Sha256::digest(report));
    line(&["report", nonce, &code.to_string(), &digest])
}
