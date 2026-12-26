//! # Parser contract
//!
//! Callers distinguish "repair it" from "dead-letter it" by error variant:
//!
//! - [`Error::Malformed`] means the *set metadata* is invalid: bad packet
//!   framing, a failed packet checksum, an under/over-counted IFSC, an empty
//!   filename, or a breached [`MAX_PAR2_FILES`]/[`MAX_PAR2_RECOVERY_SLICES`]
//!   bound. Both [`RecoverySet::verify`] and [`RecoverySet::precheck`] map the
//!   same four metadata root causes (unknown/unprotected file, zero block
//!   size, empty checksums, checksum-count mismatch) to `Malformed`, so either
//!   path dead-letters the same sets.
//! - [`Error::Par2Unhealthy`] (from `verify`) or `Ok(false)` (from `precheck`)
//!   means the *candidate bytes* disagree with valid metadata: a wrong
//!   length, whole-file MD5 mismatch, or per-block CRC32 mismatch in
//!   `verify`; a per-block CRC32 disagreement in `precheck`. (A `precheck`
//!   segment list whose lengths do not even sum to the file length is
//!   `Malformed`: the segments contradict the metadata before any comparison
//!   runs.) Candidate damage is what the repair binary may fix, never a
//!   reason to distrust the set.
//!
//! Every bound below is enforced on the untrusted value *before* any
//! narrowing or slicing, identically on 64-bit and wasm32: packet lengths
//! are validated as `u64` before becoming `usize`, and every
//! per-packet-accumulated map fails closed once its documented cap is hit.
//! Byte-identical duplicate packets never consume unique-entry capacity,
//! and unknown packet types are checksum-verified, then skipped without
//! retaining anything.

use std::collections::HashMap;

use crate::error::{Error, Result};

const PACKET_HEADER_SIZE: usize = 64;
const PACKET_MAGIC: [u8; 8] = *b"PAR2\0PKT";
const MAIN_HEADER_SIZE: usize = 12;
const IFSC_ENTRY_SIZE: usize = 20;

/// Validated PAR2 slice size: non-zero, 4-byte aligned, at most
/// [`MAX_BLOCK_SIZE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockSize(u32);

impl BlockSize {
    pub const MAX: Self = Self(256 << 20);

    pub fn new(bytes: u64) -> Result<Self> {
        if bytes == 0 || !bytes.is_multiple_of(4) {
            return Err(malformed(format!(
                "Main packet slice size {bytes} is not a non-zero multiple of 4"
            )));
        }
        if bytes > u64::from(Self::MAX.0) {
            return Err(malformed(format!(
                "Main packet slice size {bytes} exceeds the supported bound of {}",
                Self::MAX.0
            )));
        }
        let raw = u32::try_from(bytes).expect("validated PAR2 block size fits in u32");
        Ok(Self(raw))
    }

    pub const fn as_u32(self) -> u32 {
        self.0
    }

    pub fn as_u64(self) -> u64 {
        u64::from(self.0)
    }

    pub fn as_usize(self) -> usize {
        usize::try_from(self.0).expect("PAR2 block size fits in usize")
    }
}

impl std::fmt::Display for BlockSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Largest accepted Main-packet slice size (256 MiB).
pub const MAX_BLOCK_SIZE: BlockSize = BlockSize::MAX;

pub const MAX_PAR2_FILES: usize = 4_096;

pub const MAX_PAR2_RECOVERY_SLICES: usize = 65_536;

/// Streaming zero-run hasher chunk: zero padding is hashed in pieces of this
/// size so verification never holds a slice-sized zero allocation.
const ZERO_CHUNK_SIZE: usize = 8192;

fn packet_type(suffix: &[u8]) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(b"PAR 2.0\0");
    t[8..8 + suffix.len().min(8)].copy_from_slice(&suffix[..suffix.len().min(8)]);
    t
}

fn main_type() -> [u8; 16] {
    packet_type(b"Main\0\0\0\0")
}
fn filedesc_type() -> [u8; 16] {
    packet_type(b"FileDesc")
}
fn ifsc_type() -> [u8; 16] {
    packet_type(b"IFSC\0\0\0\0")
}
fn recv_slic_type() -> [u8; 16] {
    packet_type(b"RecvSlic")
}

#[derive(Debug, Clone)]
pub struct RecoveryFile {
    pub file_id: [u8; 16],
    pub whole_md5: [u8; 16],
    pub first16k_md5: [u8; 16],
    /// Lossy display name (PAR2 metadata, never a storage key).
    pub filename: String,
    /// Original filename bytes, excluding NUL padding; authoritative identity.
    pub filename_bytes: Vec<u8>,
    pub length: u64,
    /// Per-block CRC32s from the IFSC packet (each covers a full
    /// block-size slice, zero-padded past end-of-file).
    pub block_crc32s: Vec<u32>,
    /// True when the Main packet lists this file among its recoverable
    /// (first-N) IDs. Only protected files may vouch for bytes.
    pub protected: bool,
    pub has_file_desc: bool,
}

#[derive(Debug, Clone)]
pub struct RecoverySet {
    pub set_id: [u8; 16],
    pub block_size: BlockSize,
    pub recovery_blocks: usize,
    pub files: HashMap<[u8; 16], RecoveryFile>,
}

#[derive(Debug, Clone, Default)]
pub struct RecoverySetBuilder {
    set_id: [u8; 16],
    block_size: Option<BlockSize>,
    recovery_blocks: usize,
    files: HashMap<[u8; 16], RecoveryFile>,
    members: HashMap<[u8; 16], ()>,
    protected: HashMap<[u8; 16], ()>,
    filenames: HashMap<Vec<u8>, [u8; 16]>,
    recovery_packets: HashMap<u32, [u8; 16]>,
    set_id_seen: bool,
    main_digest: [u8; 16],
    filedesc_digests: HashMap<[u8; 16], [u8; 16]>,
    ifsc_digests: HashMap<[u8; 16], [u8; 16]>,
}

/// Set id carried by the first packet in `data`, without validating the
/// stream: enough for a caller restoring several sets to route each
/// object to its [`RecoverySetBuilder`] (which then fully validates it).
/// `None` when `data` does not start with a PAR2 packet header.
pub fn peek_set_id(data: &[u8]) -> Option<[u8; 16]> {
    if data.len() < PACKET_HEADER_SIZE || data[..8] != PACKET_MAGIC {
        return None;
    }
    data[32..48].try_into().ok()
}

impl RecoverySetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_id(&self) -> Option<[u8; 16]> {
        self.set_id_seen.then_some(self.set_id)
    }

    /// Feed one packet stream. `data` must begin and end on packet
    /// boundaries (splitting between packets is fine, splitting inside
    /// one is not). Packets are checksum- and set-verified before they
    /// are applied, so an error leaves earlier accepted packets intact;
    /// the caller decides whether the offending stream dooms the set.
    pub fn add_stream(&mut self, data: &[u8]) -> Result<()> {
        let Self {
            set_id: stored_set_id,
            block_size,
            recovery_blocks,
            files,
            members,
            protected,
            filenames,
            recovery_packets,
            set_id_seen,
            main_digest,
            filedesc_digests,
            ifsc_digests,
        } = self;
        let mut offset = 0usize;
        while offset < data.len() {
            let remaining = &data[offset..];
            if remaining.len() < PACKET_HEADER_SIZE {
                return Err(malformed(format!(
                    "truncated packet header at offset {offset}"
                )));
            }
            if remaining[..8] != PACKET_MAGIC {
                return Err(malformed(format!("bad magic at offset {offset}")));
            }
            // Validated as u64 BEFORE narrowing: `as usize` would truncate a
            // hostile length like (1 << 32) + 68 to a plausible 68 on wasm32
            // and admit a forged packet. The checks below refuse anything
            // that cannot fit `remaining` on any target.
            let declared = read_u64_le(&remaining[8..16], "truncated packet length")?;
            if declared < PACKET_HEADER_SIZE as u64
                || declared % 4 != 0
                || declared > remaining.len() as u64
            {
                return Err(malformed(format!(
                    "invalid packet length at offset {offset}"
                )));
            }
            let length = usize::try_from(declared).map_err(|_| {
                malformed(format!("packet length overflows usize at offset {offset}"))
            })?;
            let packet = &remaining[..length];
            let declared_md5: [u8; 16] = read_array(&packet[16..32], "truncated packet checksum")?;
            if md5::compute(&packet[32..]).0 != declared_md5 {
                return Err(malformed(format!(
                    "packet checksum mismatch at offset {offset}"
                )));
            }
            let set_id: [u8; 16] = read_array(&packet[32..48], "truncated packet set ID")?;
            if !*set_id_seen {
                *stored_set_id = set_id;
                *set_id_seen = true;
            } else if *stored_set_id != set_id {
                return Err(malformed(format!("mixed recovery set at offset {offset}")));
            }

            let mut kind = [0u8; 16];
            kind.copy_from_slice(&packet[48..64]);
            let body = &packet[64..];
            if kind == main_type() {
                parse_main_body(body, members, protected, block_size, main_digest, set_id)?;
            } else if kind == filedesc_type() {
                parse_filedesc_body(body, files, filenames, filedesc_digests)?;
            } else if kind == ifsc_type() {
                parse_ifsc_body(body, files, ifsc_digests)?;
            } else if kind == recv_slic_type() {
                if body.len() < 4 {
                    return Err(malformed("recovery slice body too short"));
                }
                let exponent = read_u32_le(&body[..4], "recovery slice body too short")?;
                let digest = md5::compute(body).0;
                match recovery_packets.get(&exponent) {
                    Some(prev) if *prev != digest => {
                        return Err(malformed("conflicting duplicate recovery slice"));
                    }
                    Some(_) => {}
                    None => {
                        if recovery_packets.len() >= MAX_PAR2_RECOVERY_SLICES {
                            return Err(malformed(format!(
                                "recovery set carries more than {MAX_PAR2_RECOVERY_SLICES} unique recovery slices"
                            )));
                        }
                        recovery_packets.insert(exponent, digest);
                        *recovery_blocks += 1;
                    }
                }
            }
            offset += length;
        }
        Ok(())
    }

    /// Validate the accumulated streams as one recovery set: a Main
    /// packet must have been seen, and it is the only authority on
    /// membership (checked last because packet order is not fixed).
    pub fn finish(mut self) -> Result<RecoverySet> {
        let Some(block_size) = self.block_size else {
            return Err(malformed("no Main packet found"));
        };
        for (id, file) in self.files.iter_mut() {
            if !self.members.contains_key(id) {
                return Err(malformed(format!(
                    "file ID {} is not listed in the Main packet",
                    hex16(id)
                )));
            }
            file.protected = self.protected.contains_key(id);
        }
        let _ = self.main_digest;
        Ok(RecoverySet {
            set_id: self.set_id,
            block_size,
            recovery_blocks: self.recovery_blocks,
            files: self.files,
        })
    }
}

impl RecoverySet {
    /// Parses and fully validates a concatenated PAR2 packet stream (one or
    /// more `.par2` objects back to back). Repeated metadata packets are
    /// normal across volume files, but only byte-identical repeats pass.
    pub fn parse(data: &[u8]) -> Result<RecoverySet> {
        let mut builder = RecoverySetBuilder::new();
        builder.add_stream(data)?;
        builder.finish()
    }

    /// Resolves a display name only when it identifies exactly one file.
    /// Distinct legacy encodings may have the same lossy display name.
    pub fn file_by_name(&self, name: &str) -> Option<&RecoveryFile> {
        let mut matches = self
            .files
            .values()
            .filter(|f| f.has_file_desc && f.filename == name);
        let file = matches.next()?;
        if matches.next().is_some() {
            None
        } else {
            Some(file)
        }
    }

    pub fn file_by_name_bytes(&self, name: &[u8]) -> Option<&RecoveryFile> {
        self.files
            .values()
            .find(|f| f.has_file_desc && f.filename_bytes == name)
    }

    /// Resolves a name only when the set actually protects that file. A
    /// non-recovery description carries a real name and real hashes but no
    /// recovery blocks: accepting one as repair metadata would let a crafted
    /// Main packet certify bytes the set cannot reconstruct.
    pub fn protected_file_by_name(&self, name: &str) -> Option<&RecoveryFile> {
        self.file_by_name(name)
            .filter(|f| f.protected && f.has_file_desc)
    }

    pub fn protected_file_by_name_bytes(&self, name: &[u8]) -> Option<&RecoveryFile> {
        self.file_by_name_bytes(name).filter(|f| f.protected)
    }

    /// Verifies candidate bytes against a protected file's metadata: length,
    /// whole-file MD5, and every per-block CRC32 (each block zero-padded to
    /// the set's block size, per the PAR2 spec). `Ok(())` means healthy.
    ///
    /// Taxonomy (see the module-level parser contract): invalid *metadata*
    /// (unknown file, zero block size, missing or miscounted checksums) is
    /// [`Error::Malformed`], exactly as in [`Self::precheck`]; only damaged
    /// *candidate bytes* are [`Error::Par2Unhealthy`].
    pub fn verify(&self, name: &str, data: &[u8]) -> Result<()> {
        let file = self.protected_file_by_name(name).ok_or_else(|| {
            Error::Malformed(format!("par2 verify: no protected entry for {name:?}"))
        })?;
        self.verify_file(file, data)
    }

    pub fn verify_bytes(&self, name: &[u8], data: &[u8]) -> Result<()> {
        let file = self.protected_file_by_name_bytes(name).ok_or_else(|| {
            Error::Malformed(format!("par2 verify: no protected entry for {name:?}"))
        })?;
        self.verify_file(file, data)
    }

    fn verify_file(&self, file: &RecoveryFile, data: &[u8]) -> Result<()> {
        let name = &file.filename;
        if file.block_crc32s.is_empty() {
            return Err(Error::Malformed(
                "par2 verify: recovery set carries no block checksums for this file".into(),
            ));
        }
        let bs = self.block_size.as_u64();
        let blocks = file.length.div_ceil(bs);
        if file.block_crc32s.len() as u64 != blocks {
            return Err(Error::Malformed(format!(
                "par2 verify: recovery set carries {} block checksums for a {}-byte file at {}-byte slices (want {blocks})",
                file.block_crc32s.len(),
                file.length,
                bs
            )));
        }
        if data.len() as u64 != file.length {
            return Err(Error::Par2Unhealthy {
                filename: name.to_string(),
                detail: format!(
                    "size {} differs from recovery-set length {}",
                    data.len(),
                    file.length
                ),
            });
        }
        if md5::compute(data).0 != file.whole_md5 {
            return Err(Error::Par2Unhealthy {
                filename: name.to_string(),
                detail: "whole-file MD5 mismatch".into(),
            });
        }
        let bs_usize = self.block_size.as_usize();
        for (i, &want) in file.block_crc32s.iter().enumerate() {
            let start = i.saturating_mul(bs_usize);
            let end = start.saturating_add(bs_usize).min(data.len());
            let mut hash = crc32fast::Hasher::new();
            hash.update(&data[start..end]);
            let chunk_len = end - start;
            if chunk_len < bs_usize {
                update_zero_run(&mut hash, (bs_usize - chunk_len) as u64);
            }
            if hash.finalize() != want {
                return Err(Error::Par2Unhealthy {
                    filename: name.to_string(),
                    detail: format!("block {i} CRC32 mismatch"),
                });
            }
        }
        Ok(())
    }

    /// Whole-file precheck without re-hashing: recombines independently
    /// computed per-segment CRC32s (captured at yEnc-decode time) via
    /// [`crc32_combine`], recombines the recovery set's per-block CRC32s the
    /// same way, and reports whether they match. A match proves the file
    /// intact without ever invoking the repair binary. `segments` is
    /// `(crc32, length)` in file order.
    ///
    /// Like v1, only protected files with block checksums qualify; anything
    /// else is an error, never a silent pass. Taxonomy matches
    /// [`Self::verify`] exactly (see the module-level parser contract):
    /// invalid metadata is [`Error::Malformed`], damaged bytes are `Ok(false)`.
    pub fn precheck(&self, name: &str, segments: &[(u32, u64)]) -> Result<bool> {
        let file = self.protected_file_by_name(name).ok_or_else(|| {
            Error::Malformed(format!("par2 precheck: no protected entry for {name:?}"))
        })?;
        self.precheck_file(file, segments)
    }

    pub fn precheck_bytes(&self, name: &[u8], segments: &[(u32, u64)]) -> Result<bool> {
        let file = self.protected_file_by_name_bytes(name).ok_or_else(|| {
            Error::Malformed(format!("par2 precheck: no protected entry for {name:?}"))
        })?;
        self.precheck_file(file, segments)
    }

    fn precheck_file(&self, file: &RecoveryFile, segments: &[(u32, u64)]) -> Result<bool> {
        if file.block_crc32s.is_empty() {
            return Err(Error::Malformed(
                "par2 precheck: recovery set carries no block checksums for this file".into(),
            ));
        }
        let bs = self.block_size.as_u64();
        if file.block_crc32s.len() as u64 != file.length.div_ceil(bs) {
            return Err(Error::Malformed(format!(
                "par2 precheck: recovery set carries {} block checksums for a {}-byte file",
                file.block_crc32s.len(),
                file.length
            )));
        }
        let mut actual_len = 0u64;
        let mut actual_crc = 0u32;
        for (i, &(crc, len)) in segments.iter().enumerate() {
            actual_crc = if i == 0 {
                crc
            } else {
                crc32_combine(actual_crc, crc, len)
            };
            actual_len = actual_len.checked_add(len).ok_or_else(|| {
                Error::Malformed("par2 precheck: segment length sum overflows u64".into())
            })?;
        }
        if actual_len != file.length {
            return Err(Error::Malformed(
                "par2 precheck: segment lengths do not sum to the recovery set's file length"
                    .into(),
            ));
        }
        let mut expected_crc = 0u32;
        for (i, &block_crc) in file.block_crc32s.iter().enumerate() {
            expected_crc = if i == 0 {
                block_crc
            } else {
                crc32_combine(expected_crc, block_crc, bs)
            };
        }
        let padded = file.block_crc32s.len() as u64 * bs;
        if padded > actual_len {
            let pad = padded - actual_len;
            actual_crc = crc32_combine(actual_crc, zero_run_crc32(pad), pad);
        }
        Ok(actual_crc == expected_crc)
    }
}

fn malformed(detail: impl Into<String>) -> Error {
    Error::Malformed(format!("par2: malformed recovery set: {}", detail.into()))
}

fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_main_body(
    body: &[u8],
    members: &mut HashMap<[u8; 16], ()>,
    protected: &mut HashMap<[u8; 16], ()>,
    stored_block_size: &mut Option<BlockSize>,
    main_digest: &mut [u8; 16],
    set_id: [u8; 16],
) -> Result<()> {
    if body.len() < MAIN_HEADER_SIZE {
        return Err(malformed("Main packet body too short"));
    }
    if !(body.len() - MAIN_HEADER_SIZE).is_multiple_of(16) {
        return Err(malformed(
            "Main packet file ID list is not a whole number of 16-byte IDs",
        ));
    }
    let listed = (body.len() - MAIN_HEADER_SIZE) / 16;
    let recoverable = read_u32_le(&body[8..12], "Main packet body too short")?;
    if recoverable == 0 || recoverable as usize > listed {
        return Err(malformed(format!(
            "Main packet declares {recoverable} recovery files but lists {listed} file IDs"
        )));
    }
    if listed > MAX_PAR2_FILES {
        return Err(malformed(format!(
            "Main packet lists {listed} file IDs, more than the bound of {MAX_PAR2_FILES}"
        )));
    }
    let block_size = BlockSize::new(read_u64_le(&body[0..8], "Main packet body too short")?)?;
    // PAR2 derives the set ID from the Main packet: setid == MD5(body). A set
    // whose declared ID does not derive from its own Main packet is forged or
    // corrupt however many individual packet checksums agree.
    let digest = md5::compute(body).0;
    if digest != set_id {
        return Err(malformed(
            "recovery set ID is not the MD5 of the Main packet body",
        ));
    }
    if stored_block_size.is_some() {
        return Ok(());
    }
    for (index, chunk) in body[MAIN_HEADER_SIZE..]
        .as_chunks::<16>()
        .0
        .iter()
        .enumerate()
    {
        let mut id = [0u8; 16];
        id.copy_from_slice(chunk);
        if members.contains_key(&id) {
            return Err(malformed(format!(
                "Main packet lists file ID {} twice",
                hex16(&id)
            )));
        }
        members.insert(id, ());
        if index < recoverable as usize {
            protected.insert(id, ());
        }
    }
    *stored_block_size = Some(block_size);
    *main_digest = digest;
    Ok(())
}

fn parse_filedesc_body(
    body: &[u8],
    files: &mut HashMap<[u8; 16], RecoveryFile>,
    filenames: &mut HashMap<Vec<u8>, [u8; 16]>,
    digests: &mut HashMap<[u8; 16], [u8; 16]>,
) -> Result<()> {
    if body.len() < 56 {
        return Err(malformed("FileDesc packet body too short"));
    }
    let mut file_id = [0u8; 16];
    file_id.copy_from_slice(&body[0..16]);
    let mut whole_md5 = [0u8; 16];
    whole_md5.copy_from_slice(&body[16..32]);
    let mut first16k = [0u8; 16];
    first16k.copy_from_slice(&body[32..48]);
    let length = read_u64_le(&body[48..56], "FileDesc packet body too short")?;
    let name = &body[56..];
    let end = name.iter().rposition(|&b| b != 0).map_or(0, |n| n + 1);
    let name = &name[..end];
    if name.is_empty() {
        return Err(malformed("FileDesc filename is empty after NUL trimming"));
    }
    if name[0] == 0 {
        return Err(malformed("FileDesc filename starts with a NUL byte"));
    }
    let filename = String::from_utf8_lossy(name).into_owned();

    // Identity uses original bytes, not a UTF-8 replacement character. Legacy
    // PAR2 writers commonly put ANSI filenames in the FileDesc packet.
    let mut seed = Vec::with_capacity(24 + name.len());
    seed.extend_from_slice(&body[32..56]);
    seed.extend_from_slice(name);
    if md5::compute(&seed).0 != file_id {
        return Err(malformed(
            "FileDesc file ID is not derived from its own 16k hash, length, and name",
        ));
    }
    if let Some(&other) = filenames.get(name) {
        if other != file_id {
            return Err(malformed(
                "duplicate filename belongs to different file IDs",
            ));
        }
    }
    let digest = md5::compute(body).0;
    if let Some(&prev) = digests.get(&file_id) {
        if prev != digest {
            return Err(malformed("conflicting duplicate FileDesc packet"));
        }
        return Ok(());
    }
    if !files.contains_key(&file_id) && files.len() >= MAX_PAR2_FILES {
        return Err(malformed(format!(
            "recovery set carries more than {MAX_PAR2_FILES} unique files"
        )));
    }
    digests.insert(file_id, digest);
    let file = files.entry(file_id).or_insert(RecoveryFile {
        file_id,
        whole_md5: [0; 16],
        first16k_md5: [0; 16],
        filename: String::new(),
        filename_bytes: Vec::new(),
        length: 0,
        block_crc32s: Vec::new(),
        protected: false,
        has_file_desc: false,
    });
    file.whole_md5 = whole_md5;
    file.first16k_md5 = first16k;
    file.length = length;
    file.filename = filename;
    file.filename_bytes = name.to_vec();
    file.has_file_desc = true;
    filenames.insert(name.to_vec(), file_id);
    Ok(())
}

fn parse_ifsc_body(
    body: &[u8],
    files: &mut HashMap<[u8; 16], RecoveryFile>,
    digests: &mut HashMap<[u8; 16], [u8; 16]>,
) -> Result<()> {
    if body.len() < 16 {
        return Err(malformed("IFSC packet body too short"));
    }
    let mut file_id = [0u8; 16];
    file_id.copy_from_slice(&body[0..16]);
    let entries = &body[16..];
    if !entries.len().is_multiple_of(IFSC_ENTRY_SIZE) {
        return Err(malformed(
            "IFSC packet body is not a whole number of slice checksums",
        ));
    }
    let digest = md5::compute(body).0;
    if let Some(&prev) = digests.get(&file_id) {
        if prev != digest {
            return Err(malformed("conflicting duplicate IFSC packet"));
        }
        return Ok(());
    }
    if !files.contains_key(&file_id) && files.len() >= MAX_PAR2_FILES {
        return Err(malformed(format!(
            "recovery set carries more than {MAX_PAR2_FILES} unique files"
        )));
    }
    digests.insert(file_id, digest);
    let crc32s = entries
        .as_chunks::<IFSC_ENTRY_SIZE>()
        .0
        .iter()
        .map(|e| u32::from_le_bytes([e[16], e[17], e[18], e[19]]))
        .collect();
    let file = files.entry(file_id).or_insert(RecoveryFile {
        file_id,
        whole_md5: [0; 16],
        first16k_md5: [0; 16],
        filename: String::new(),
        filename_bytes: Vec::new(),
        length: 0,
        block_crc32s: Vec::new(),
        protected: false,
        has_file_desc: false,
    });
    file.block_crc32s = crc32s;
    Ok(())
}

const GF2_DIMENSION: usize = 32;

fn read_array<const N: usize>(slice: &[u8], what: &str) -> Result<[u8; N]> {
    slice.try_into().map_err(|_| malformed(what))
}

fn read_u32_le(slice: &[u8], what: &str) -> Result<u32> {
    Ok(u32::from_le_bytes(read_array(slice, what)?))
}

fn read_u64_le(slice: &[u8], what: &str) -> Result<u64> {
    Ok(u64::from_le_bytes(read_array(slice, what)?))
}

/// CRC-32 (IEEE) of the concatenation of two byte sequences, given the CRC-32
/// of each and the byte length of the second. Lets a whole-file CRC32 be
/// recombined from independently computed per-segment CRC32s without
/// re-reading the bytes.
pub fn crc32_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    let mut even = [0u32; GF2_DIMENSION];
    let mut odd = [0u32; GF2_DIMENSION];

    odd[0] = 0xedb88320;
    let mut row = 1u32;
    for slot in odd.iter_mut().skip(1) {
        *slot = row;
        row <<= 1;
    }

    gf2_matrix_square(&mut even, &odd);
    gf2_matrix_square(&mut odd, &even);

    let mut crc = crc1;
    let mut len = len2;
    loop {
        gf2_matrix_square(&mut even, &odd);
        if len & 1 != 0 {
            crc = gf2_matrix_times(&even, crc);
        }
        len >>= 1;
        if len == 0 {
            break;
        }
        gf2_matrix_square(&mut odd, &even);
        if len & 1 != 0 {
            crc = gf2_matrix_times(&odd, crc);
        }
        len >>= 1;
        if len == 0 {
            break;
        }
    }
    crc ^ crc2
}

fn gf2_matrix_times(matrix: &[u32; GF2_DIMENSION], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while vec != 0 {
        if vec & 1 != 0 {
            sum ^= matrix[i];
        }
        vec >>= 1;
        i += 1;
    }
    sum
}

fn gf2_matrix_square(square: &mut [u32; GF2_DIMENSION], mat: &[u32; GF2_DIMENSION]) {
    for i in 0..GF2_DIMENSION {
        square[i] = gf2_matrix_times(mat, mat[i]);
    }
}

/// Feeds `n` zero bytes into the hasher in fixed chunks, so padding work
/// never allocates proportionally to an untrusted block size.
fn update_zero_run(hash: &mut crc32fast::Hasher, mut n: u64) {
    let zeros = [0u8; ZERO_CHUNK_SIZE];
    while n > 0 {
        let take = usize::try_from(n.min(ZERO_CHUNK_SIZE as u64))
            .expect("clamped zero run fits in ZERO_CHUNK_SIZE");
        hash.update(&zeros[..take]);
        n -= take as u64;
    }
}

fn zero_run_crc32(n: u64) -> u32 {
    if n == 0 {
        return 0;
    }
    let mut hash = crc32fast::Hasher::new();
    update_zero_run(&mut hash, n);
    hash.finalize()
}

pub mod creator;
pub mod gf16;

/// Repair via an external `par2` binary (`par2cmdline-turbo`). This spawns a
/// subprocess and needs a writable scratch directory: it is a Container batch
/// job, never a Worker. On wasm32 the function exists but always reports
/// [`Error::UnsupportedOnWasm`].
pub mod repair;
pub mod scratch;
