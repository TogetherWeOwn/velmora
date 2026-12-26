use velmora::par2::{RecoverySet, MAX_BLOCK_SIZE};

const CAP: u64 = 256 << 20;
const FILENAME: &str = "cap-bound.flac";
const CAP_NEXT_ALIGNED: u64 = (256 << 20) + 4;
const ALIGNED_U64_MAX: u64 = u64::MAX - 3;
const ZERO_CHUNK: usize = 8192;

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

fn padded_block_crc(data: &[u8], block_size: u64) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(data);
    let zeros = [0u8; ZERO_CHUNK];
    let mut n = block_size - data.len() as u64;
    while n > 0 {
        let take = n.min(ZERO_CHUNK as u64) as usize;
        h.update(&zeros[..take]);
        n -= take as u64;
    }
    h.finalize()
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

fn set_bytes_for(block_size: u64, block_crc: u32) -> Vec<u8> {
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
    ifsc_body.extend_from_slice(&[0u8; 16]);
    ifsc_body.extend_from_slice(&block_crc.to_le_bytes());

    let mut set_bytes = Vec::new();
    set_bytes.extend(packet(&set_id, &ptype(b"FileDesc"), &fd_body));
    set_bytes.extend(packet(&set_id, &ptype(b"IFSC\0\0\0\0"), &ifsc_body));
    set_bytes.extend(packet(&set_id, &ptype(b"Main\0\0\0\0"), &main_body));
    set_bytes
}

fn main_only_bytes(block_size: u64, file_id: &[u8; 16]) -> Vec<u8> {
    let mut main_body = Vec::new();
    main_body.extend_from_slice(&block_size.to_le_bytes());
    main_body.extend_from_slice(&1u32.to_le_bytes());
    main_body.extend_from_slice(file_id);
    let set_id = md5::compute(&main_body).0;
    packet(&set_id, &ptype(b"Main\0\0\0\0"), &main_body)
}

fn fixture_file_id() -> [u8; 16] {
    let data = file_bytes();
    let first16k = md5::compute(&data[..data.len().min(16 * 1024)]).0;
    derive_file_id(&first16k, data.len() as u64, FILENAME.as_bytes())
}

#[test]
fn cap_value_is_pinned() {
    assert_eq!(CAP, 256 << 20, "local literal must be 256 MiB");
    assert_eq!(
        MAX_BLOCK_SIZE.as_u64(),
        CAP,
        "crate cap moved; this pin exists to catch exactly that"
    );
    assert_eq!(CAP % 4, 0, "cap must stay a multiple of 4");
    assert_eq!(CAP_NEXT_ALIGNED, CAP + 4);
    assert_eq!(ALIGNED_U64_MAX % 4, 0);
}

#[test]
fn main_packet_at_cap_is_accepted_and_verifies() {
    let data = file_bytes();
    let crc = padded_block_crc(&data, CAP);
    let set_bytes = set_bytes_for(CAP, crc);
    let set = RecoverySet::parse(&set_bytes).expect("cap-sized Main must parse");
    assert_eq!(set.block_size, MAX_BLOCK_SIZE);
    set.verify(FILENAME, &data)
        .expect("cap-sized set must verify");
}

#[test]
fn just_over_cap_is_rejected_with_bound_message() {
    let file_id = fixture_file_id();
    for block_size in [CAP_NEXT_ALIGNED, ALIGNED_U64_MAX] {
        let bytes = main_only_bytes(block_size, &file_id);
        let err = RecoverySet::parse(&bytes).unwrap_err();
        assert!(
            err.to_string().contains("exceeds the supported bound"),
            "block size {block_size}: want exceeds-bound rejection, got: {err}"
        );
    }
}

#[test]
fn unaligned_over_cap_values_hit_the_alignment_guard_first() {
    let file_id = fixture_file_id();
    assert_eq!((CAP + 1) % 4, 1);
    assert_eq!(u64::MAX % 4, 3);
    for block_size in [CAP + 1, u64::MAX] {
        let bytes = main_only_bytes(block_size, &file_id);
        let err = RecoverySet::parse(&bytes).unwrap_err();
        assert!(
            err.to_string().contains("not a non-zero multiple of 4"),
            "block size {block_size}: want alignment-guard rejection, got: {err}"
        );
    }
}
