use velmora::error::Error;
use velmora::par2::RecoverySet;

const PAR2_RS: &str = include_str!("../src/par2.rs");

/// Local mirror of the crate's IFSC stride, used to build fixtures below (not
/// imported: the constant is private). Must stay 20: 16-byte MD5 + 4-byte LE
/// CRC32 per slice checksum.
const IFSC_ENTRY_SIZE: usize = 20;
const ZERO_CHUNK_SIZE: usize = 8192;

const FILENAME: &str = "track.flac";
const IFSC_REMAINDER_MSG: &str =
    "par2: malformed recovery set: IFSC packet body is not a whole number of slice checksums";

fn file_bytes() -> Vec<u8> {
    let mut x = 0x51ab_3c7d_29e1_04f5u64;
    let mut out = vec![0u8; 100];
    for b in out.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 24) as u8;
    }
    out
}

fn block_crcs(data: &[u8], block_size: u64) -> Vec<u32> {
    let bs = block_size as usize;
    data.chunks(bs)
        .map(|block| {
            let mut h = crc32fast::Hasher::new();
            h.update(block);
            let zeros = [0u8; ZERO_CHUNK_SIZE];
            let mut n = (bs - block.len()) as u64;
            while n > 0 {
                let take = n.min(ZERO_CHUNK_SIZE as u64) as usize;
                h.update(&zeros[..take]);
                n -= take as u64;
            }
            h.finalize()
        })
        .collect()
}

fn packet(set_id: &[u8; 16], kind: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut aligned = body.to_vec();
    while !aligned.len().is_multiple_of(4) {
        aligned.push(0);
    }
    let mut p = Vec::new();
    p.extend_from_slice(b"PAR2\0PKT");
    p.extend_from_slice(&((64 + aligned.len()) as u64).to_le_bytes());
    p.extend_from_slice(&[0u8; 16]);
    p.extend_from_slice(set_id);
    p.extend_from_slice(kind);
    p.extend_from_slice(&aligned);
    let digest = md5::compute(&p[32..]).0;
    p[16..32].copy_from_slice(&digest);
    p
}

fn ptype(suffix: &[u8]) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(b"PAR 2.0\0");
    t[8..8 + suffix.len().min(8)].copy_from_slice(&suffix[..suffix.len().min(8)]);
    t
}

fn derive_file_id(first16k: &[u8; 16], len: u64, name: &[u8]) -> [u8; 16] {
    let mut seed = Vec::with_capacity(24 + name.len());
    seed.extend_from_slice(first16k);
    seed.extend_from_slice(&len.to_le_bytes());
    seed.extend_from_slice(name);
    md5::compute(&seed).0
}

fn set_bytes(block_size: u64, entries: &[u8]) -> Vec<u8> {
    let data = file_bytes();
    let whole_md5 = md5::compute(&data).0;
    let first16k = md5::compute(&data[..data.len().min(16 * 1024)]).0;
    let file_id = derive_file_id(&first16k, data.len() as u64, FILENAME.as_bytes());

    let mut main_body = Vec::new();
    main_body.extend_from_slice(&block_size.to_le_bytes());
    main_body.extend_from_slice(&1u32.to_le_bytes());
    main_body.extend_from_slice(&file_id);
    let set_id = md5::compute(&main_body).0;

    let mut fd_body = Vec::new();
    fd_body.extend_from_slice(&file_id);
    fd_body.extend_from_slice(&whole_md5);
    fd_body.extend_from_slice(&first16k);
    fd_body.extend_from_slice(&(data.len() as u64).to_le_bytes());
    fd_body.extend_from_slice(FILENAME.as_bytes());

    let mut ifsc_body = Vec::new();
    ifsc_body.extend_from_slice(&file_id);
    ifsc_body.extend_from_slice(entries);

    let mut set_bytes = Vec::new();
    set_bytes.extend(packet(&set_id, &ptype(b"FileDesc"), &fd_body));
    set_bytes.extend(packet(&set_id, &ptype(b"IFSC\0\0\0\0"), &ifsc_body));
    set_bytes.extend(packet(&set_id, &ptype(b"Main\0\0\0\0"), &main_body));
    set_bytes
}

fn entry(crc: u32) -> [u8; 20] {
    let mut e = [0u8; 20];
    e[16..20].copy_from_slice(&crc.to_le_bytes());
    e
}

fn malformed_message(err: &Error) -> &str {
    match err {
        Error::Malformed(msg) => msg.as_str(),
        other => panic!("expected Error::Malformed, got {other:?}"),
    }
}

fn declaration_lines(name: &str) -> Vec<&str> {
    PAR2_RS
        .lines()
        .filter(|l| l.trim().starts_with(&format!("const {name}")))
        .collect()
}

#[test]
fn ifsc_entry_size_is_20() {
    assert_eq!(
        IFSC_ENTRY_SIZE, 20,
        "local stride must be 16-byte MD5 + 4-byte CRC"
    );
    let found = declaration_lines("IFSC_ENTRY_SIZE");
    assert_eq!(
        found.len(),
        1,
        "want exactly one IFSC_ENTRY_SIZE declaration, got: {found:?}"
    );
    assert_eq!(
        found[0].trim(),
        "const IFSC_ENTRY_SIZE: usize = 20;",
        "IFSC stride moved; this pin exists to catch exactly that"
    );
}

#[test]
fn zero_chunk_size_is_8192() {
    assert_eq!(ZERO_CHUNK_SIZE, 8192, "local chunk must be 8 KiB");
    let found = declaration_lines("ZERO_CHUNK_SIZE");
    assert_eq!(
        found.len(),
        1,
        "want exactly one ZERO_CHUNK_SIZE declaration, got: {found:?}"
    );
    assert_eq!(
        found[0].trim(),
        "const ZERO_CHUNK_SIZE: usize = 8192;",
        "zero-run chunk moved; this pin exists to catch exactly that"
    );
}

#[test]
fn twenty_byte_entries_parse_walk_in_stride_and_verify() {
    let data = file_bytes();
    let crcs = block_crcs(&data, 64);
    assert_eq!(crcs.len(), 2);
    let mut entries = Vec::new();
    for &crc in &crcs {
        entries.extend_from_slice(&entry(crc));
    }
    assert_eq!(entries.len(), 2 * IFSC_ENTRY_SIZE);

    let set =
        RecoverySet::parse(&set_bytes(64, &entries)).expect("whole 20-byte entries must parse");
    let file_id = derive_file_id(
        &md5::compute(&data[..data.len().min(16 * 1024)]).0,
        data.len() as u64,
        FILENAME.as_bytes(),
    );
    assert_eq!(
        set.files
            .get(&file_id)
            .expect("IFSC file present")
            .block_crc32s,
        crcs,
        "each 20-byte entry must feed its own block checksum in order"
    );
    set.verify(FILENAME, &data)
        .expect("correct 20-byte entries must verify");
}

#[test]
fn corrupt_second_entry_crc_fails_verify_on_block_1() {
    let data = file_bytes();
    let mut entries = Vec::new();
    for &crc in &block_crcs(&data, 64) {
        entries.extend_from_slice(&entry(crc));
    }
    entries[16 + IFSC_ENTRY_SIZE + 3] ^= 0x01;

    let set = RecoverySet::parse(&set_bytes(64, &entries)).expect("wrong values still parse");
    let err = set.verify(FILENAME, &data).unwrap_err();
    match err {
        Error::Par2Unhealthy { detail, .. } => assert!(
            detail.contains("block 1 CRC32 mismatch"),
            "want block-1 mismatch, got: {detail}"
        ),
        other => panic!("expected Par2Unhealthy, got {other:?}"),
    }
}

#[test]
fn ifsc_tail_not_a_multiple_of_20_is_rejected() {
    for tail in [1usize, 7, 11, 15] {
        let pad = (4 - (16 + IFSC_ENTRY_SIZE + tail) % 4) % 4;
        let visible = IFSC_ENTRY_SIZE + tail + pad;
        assert_ne!(
            visible % IFSC_ENTRY_SIZE,
            0,
            "tail {tail} must stay fractional after {pad} pad bytes"
        );
        let mut entries = entry(0x1234_5678).to_vec();
        entries.extend(std::iter::repeat_n(0xABu8, tail));
        let err = RecoverySet::parse(&set_bytes(64, &entries)).unwrap_err();
        assert_eq!(
            malformed_message(&err),
            IFSC_REMAINDER_MSG,
            "tail {tail} (parser-visible {visible} bytes) must pin the remainder message, got: {err}"
        );
    }
}

#[test]
fn empty_ifsc_entries_parse_with_no_checksums() {
    let set = RecoverySet::parse(&set_bytes(64, &[])).expect("empty IFSC must parse");
    let data = file_bytes();
    let file_id = derive_file_id(
        &md5::compute(&data[..data.len().min(16 * 1024)]).0,
        data.len() as u64,
        FILENAME.as_bytes(),
    );
    assert!(set
        .files
        .get(&file_id)
        .expect("IFSC file present")
        .block_crc32s
        .is_empty());
    let err = set.verify(FILENAME, &data).unwrap_err();
    let msg = malformed_message(&err);
    assert!(
        msg.contains("carries no block checksums"),
        "empty IFSC must fail verify for lack of checksums, got: {msg}"
    );
}

#[test]
fn verify_hashes_multi_chunk_zero_padding() {
    const BLOCK: u64 = 16 * 1024;
    let data = file_bytes();
    let padding = BLOCK - data.len() as u64;
    assert_eq!(padding, 16_284);
    assert!(
        padding > ZERO_CHUNK_SIZE as u64,
        "padding must exceed one chunk to exercise the loop"
    );
    let crcs = block_crcs(&data, BLOCK);
    assert_eq!(crcs.len(), 1);
    let mut entries = Vec::new();
    entries.extend_from_slice(&entry(crcs[0]));

    let set = RecoverySet::parse(&set_bytes(BLOCK, &entries)).expect("single-entry set must parse");
    set.verify(FILENAME, &data)
        .expect("multi-chunk zero padding must verify");
}
