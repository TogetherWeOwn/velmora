use sha2::{Digest, Sha256};

pub const SCRATCH_ROOT: &str = "ingest-scratch";
pub const MAX_SCRATCH_FILES: usize = 1024;
pub const MAX_SCRATCH_TOTAL_BYTES: u64 = 8 << 30;
pub const MAX_FILE_NAME_BYTES: usize = 255;

fn validate_job_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Canonical scratch prefix for one repair round:
/// `ingest-scratch/{job_id}/r{round}/`. `None` for an unsafe job id or a
/// zero round (rounds are 1-based; the ingest budget caps the maximum).
pub fn scratch_prefix(job_id: &str, round: u32) -> Option<String> {
    if round == 0 || !validate_job_id(job_id) {
        return None;
    }
    Some(format!("{SCRATCH_ROOT}/{job_id}/r{round}/"))
}

/// True only when `prefix` is exactly the canonical prefix for
/// `(job_id, round)` — no extra segments, no traversal, no other job.
pub fn validate_scratch_prefix(prefix: &str, job_id: &str, round: u32) -> bool {
    scratch_prefix(job_id, round).as_deref() == Some(prefix)
}

/// A staged file name is a single path component: no separators, no
/// `.`/`..`, no NUL or control bytes, at most [`MAX_FILE_NAME_BYTES`].
pub fn validate_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FILE_NAME_BYTES
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b != b'/' && b != b'\\' && b != 0 && !b.is_ascii_control())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn object_key_for_file_name(file_name: &str) -> String {
    sha256_hex(file_name.as_bytes())
}

/// A `staging_id` is the content-derived token for one staging
/// (verify hashes every staged file's index, content hash and size;
/// currently 64-char lowercase hex): 16–128 chars of `[A-Za-z0-9_-]`
/// are accepted, long enough that two stagings never collide in
/// practice. Anything else cannot prove which staging a stored
/// repair result belongs to, so it is rejected.
pub fn validate_staging_id(raw: &str) -> bool {
    (16..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn validate_object_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
