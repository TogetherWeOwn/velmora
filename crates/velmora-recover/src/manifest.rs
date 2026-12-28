use crate::catalogue::decode_hex;
use sha2::{Digest, Sha256};

pub(crate) const MANIFEST: &str = "manifest.json";
pub(crate) const SHA256_HEX_LEN: usize = 64;
pub(crate) const INVALID: &str = "invalid recovery kit manifest";

/// Check the detached SHA-256 against the exact manifest bytes before parsing JSON.
pub fn verify_checksum(bytes: &[u8], checksum: &[u8]) -> Result<(), &'static str> {
    let expected = manifest_checksum(checksum).ok_or(INVALID)?;
    if <[u8; 32]>::from(Sha256::digest(bytes)) != expected {
        return Err("kit manifest SHA-256 mismatch");
    }
    Ok(())
}

fn manifest_checksum(input: &[u8]) -> Option<[u8; 32]> {
    let (hex, suffix) = input.split_at_checked(SHA256_HEX_LEN)?;
    // A legacy bare digest may end in LF or CRLF. A sha256sum line must
    // contain the mode marker, the exact manifest basename, and a final LF.
    if !matches!(suffix, b"" | b"\n" | b"\r\n") {
        let filename = suffix
            .strip_prefix(b"  ")
            .or_else(|| suffix.strip_prefix(b" *"))?
            .strip_suffix(b"\n")?;
        if filename != MANIFEST.as_bytes() {
            return None;
        }
    }
    if hex.iter().any(u8::is_ascii_uppercase) {
        return None;
    }
    decode_hex(hex)
}
