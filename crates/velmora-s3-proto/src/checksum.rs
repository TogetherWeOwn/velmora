//! Incremental S3 checksums: the one algorithm a request asked for.
//!
//! CRC-32C and CRC-64/NVME are reflected, table-driven CRCs with an
//! all-ones initial value and final XOR, as S3 and the AWS SDKs compute
//! them. Values are the big-endian bytes of the CRC, base64-encoded on the
//! wire.

use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::ChecksumAlgorithm;

const fn table32(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn table64(poly: u64) -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const fn tables64(poly: u64) -> [[u64; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    tables[0] = table64(poly);
    let mut lane = 1;
    while lane < tables.len() {
        let mut byte = 0;
        while byte < tables[lane].len() {
            let previous = tables[lane - 1][byte];
            tables[lane][byte] = tables[0][previous as u8 as usize] ^ (previous >> 8);
            byte += 1;
        }
        lane += 1;
    }
    tables
}

/// CRC-32C (Castagnoli), reflected polynomial.
static CRC32C: [u32; 256] = table32(0x82F6_3B78);
/// CRC-64/NVME, reflected polynomial. Table n advances the contribution
/// of one byte through n more bytes, so an eight-byte block takes eight
/// independent lookups instead of eight dependent CRC updates.
static CRC64NVME: [[u64; 256]; 8] = tables64(0x9A6C_9329_AC4B_C9B5);

fn crc64nvme_update(crc: &mut u64, bytes: &[u8]) {
    let (blocks, tail) = bytes.as_chunks::<8>();
    for block in blocks {
        let word = (*crc ^ u64::from_le_bytes(*block)).to_le_bytes();
        *crc = CRC64NVME[7][usize::from(word[0])]
            ^ CRC64NVME[6][usize::from(word[1])]
            ^ CRC64NVME[5][usize::from(word[2])]
            ^ CRC64NVME[4][usize::from(word[3])]
            ^ CRC64NVME[3][usize::from(word[4])]
            ^ CRC64NVME[2][usize::from(word[5])]
            ^ CRC64NVME[1][usize::from(word[6])]
            ^ CRC64NVME[0][usize::from(word[7])];
    }
    for byte in tail {
        *crc = CRC64NVME[0][usize::from((*crc as u8) ^ byte)] ^ (*crc >> 8);
    }
}

/// The running state of one checksum.
pub(crate) enum Running {
    Crc32(crc32fast::Hasher),
    Crc32c(u32),
    Crc64Nvme(u64),
    Sha1(Sha1),
    Sha256(Sha256),
}

impl Running {
    pub(crate) fn new(algorithm: ChecksumAlgorithm) -> Self {
        match algorithm {
            ChecksumAlgorithm::Crc32 => Self::Crc32(crc32fast::Hasher::new()),
            ChecksumAlgorithm::Crc32c => Self::Crc32c(!0),
            ChecksumAlgorithm::Crc64Nvme => Self::Crc64Nvme(!0),
            ChecksumAlgorithm::Sha1 => Self::Sha1(Sha1::new()),
            ChecksumAlgorithm::Sha256 => Self::Sha256(Sha256::new()),
        }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Crc32(h) => h.update(bytes),
            Self::Crc32c(c) => {
                for b in bytes {
                    *c = CRC32C[((*c ^ u32::from(*b)) & 0xff) as usize] ^ (*c >> 8);
                }
            }
            Self::Crc64Nvme(c) => crc64nvme_update(c, bytes),
            Self::Sha1(h) => h.update(bytes),
            Self::Sha256(h) => h.update(bytes),
        }
    }

    /// The raw digest bytes (CRCs big-endian).
    pub(crate) fn finish(self) -> Vec<u8> {
        match self {
            Self::Crc32(h) => h.finalize().to_be_bytes().to_vec(),
            Self::Crc32c(c) => (!c).to_be_bytes().to_vec(),
            Self::Crc64Nvme(c) => (!c).to_be_bytes().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    fn digest(algorithm: ChecksumAlgorithm, parts: &[&[u8]]) -> Vec<u8> {
        let mut r = Running::new(algorithm);
        for p in parts {
            r.update(p);
        }
        r.finish()
    }

    #[test]
    fn crc_check_values() {
        // The catalogue "check" value of each CRC: the CRC of "123456789".
        let check = b"123456789";
        assert_eq!(
            digest(ChecksumAlgorithm::Crc32, &[check]),
            0xCBF4_3926u32.to_be_bytes()
        );
        assert_eq!(
            digest(ChecksumAlgorithm::Crc32c, &[check]),
            0xE306_9283u32.to_be_bytes()
        );
        assert_eq!(
            digest(ChecksumAlgorithm::Crc64Nvme, &[check]),
            0xAE8B_1486_0A79_9888u64.to_be_bytes()
        );
    }

    #[test]
    fn values_match_aws_clients() {
        // CRC64NVME header aws-cli 2.31.23 sent for this body.
        let body: &[u8] = b"hello world, this is a test body\n";
        assert_eq!(
            STANDARD.encode(digest(
                ChecksumAlgorithm::Crc64Nvme,
                &[&body[..5], &body[5..]]
            )),
            "bgGah9vCkZ4="
        );
        // CRC32C trailer of the AWS signed-trailer example (66560 x 'a').
        let a = vec![b'a'; 66560];
        assert_eq!(
            STANDARD.encode(digest(ChecksumAlgorithm::Crc32c, &[&a])),
            "sOO8/Q=="
        );
        assert_eq!(
            STANDARD.encode(digest(ChecksumAlgorithm::Sha1, &[b"abc"])),
            "qZk+NkcGgWq6PiVxeFDCbJzQ2J0="
        );
    }

    #[test]
    fn crc64_blocks_and_tails_match_the_bytewise_checksum() {
        let bytes: Vec<u8> = (0..256_u16).map(|i| (i * 73 + 3) as u8).collect();
        let expected = !bytes.iter().fold(!0, |crc, byte| {
            CRC64NVME[0][usize::from(crc as u8 ^ byte)] ^ (crc >> 8)
        });
        for size in 1..=31 {
            let pieces = bytes.chunks(size).collect::<Vec<_>>();
            assert_eq!(
                digest(ChecksumAlgorithm::Crc64Nvme, &pieces),
                expected.to_be_bytes()
            );
        }
    }
}
