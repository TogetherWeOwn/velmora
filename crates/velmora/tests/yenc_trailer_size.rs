use velmora::yenc::{decode_to, encode_segment, SegmentParams};
use velmora::Error;

fn single(payload: &[u8]) -> Vec<u8> {
    let mut article = Vec::new();
    encode_segment(&mut article, &SegmentParams::single("t.bin"), payload).unwrap();
    article
}

fn multipart(payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u64;
    let mut article = Vec::new();
    let params = SegmentParams {
        name: "m.bin".into(),
        part: 1,
        total: 2,
        begin: 1,
        end: len,
        file_size: 2 * len,
    };
    encode_segment(&mut article, &params, payload).unwrap();
    article
}

fn with_trailer_size(article: &[u8], size: Option<&str>) -> Vec<u8> {
    let needle = b"=yend size=";
    let start = article
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("encoded article has a =yend size= trailer")
        + needle.len();
    let mut end = start;
    while end < article.len() && article[end] != b' ' && article[end] != b'\r' {
        end += 1;
    }
    let mut out = Vec::new();
    match size {
        Some(value) => {
            out.extend_from_slice(&article[..start]);
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(&article[end..]);
        }
        None => {
            out.extend_from_slice(&article[..start - "size=".len()]);
            let rest = if article.get(end) == Some(&b' ') {
                &article[end + 1..]
            } else {
                &article[end..]
            };
            out.extend_from_slice(rest);
        }
    }
    out
}

fn assert_decodes_to(article: &[u8], payload: &[u8], label: &str) {
    let mut dst = vec![0u8; payload.len() + 64];
    let n = decode_to("trailer-size", article, &mut dst)
        .unwrap_or_else(|e| panic!("{label}: expected successful decode, got {e}"));
    assert_eq!(n, payload.len(), "{label}: decoded length");
    assert_eq!(&dst[..n], payload, "{label}: decoded bytes");
}

fn assert_malformed(article: &[u8], payload_len: usize, label: &str) {
    let mut dst = vec![0u8; payload_len + 64];
    match decode_to("trailer-size", article, &mut dst) {
        Err(Error::Malformed(_)) => {}
        Err(other) => panic!("{label}: expected Error::Malformed, got {other}"),
        Ok(n) => panic!("{label}: expected Error::Malformed, decoded {n} bytes instead"),
    }
}

fn assert_all_invalid_sizes_malformed(good: &[u8], payload_len: usize, prefix: &str) {
    let mut slipped = Vec::new();
    for (label, value) in INVALID_SIZES {
        let article = with_trailer_size(good, Some(value));
        let mut dst = vec![0u8; payload_len + 64];
        match decode_to("trailer-size", &article, &mut dst) {
            Err(Error::Malformed(_)) => {}
            Err(other) => slipped.push(format!("{label} size={value:?}: got {other}")),
            Ok(n) => slipped.push(format!("{label} size={value:?}: decoded {n} bytes")),
        }
    }
    assert!(
        slipped.is_empty(),
        "{prefix}: present-but-invalid trailer sizes not rejected as Error::Malformed:\n  {}",
        slipped.join("\n  ")
    );
}

const INVALID_SIZES: &[(&str, &str)] = &[
    ("empty", ""),
    ("non-numeric", "bogus"),
    ("trailing junk", "5junk"),
    ("decimal point", "5.0"),
    ("hex-like", "0x5"),
    ("negative", "-1"),
    ("negative equal magnitude", "-5"),
    ("i64 overflow by one", "9223372036854775808"),
    ("u64 overflow by one", "18446744073709551616"),
    ("huge overflow", "999999999999999999999999999999999999999"),
    ("negative underflow", "-9223372036854775809"),
];

#[test]
fn single_part_valid_trailer_size_is_accepted() {
    let payload = b"hello";
    assert_decodes_to(&single(payload), payload, "single valid control");
}

#[test]
fn single_part_absent_trailer_size_stays_optional() {
    let payload = b"hello";
    let article = with_trailer_size(&single(payload), None);
    assert_decodes_to(&article, payload, "single absent trailer size");
}

#[test]
fn single_part_absent_trailer_size_and_crc_stay_optional() {
    let mut encoded = single(b"hello");
    let yend = encoded
        .windows(5)
        .position(|w| w == b"=yend")
        .expect("trailer present");
    encoded.truncate(yend);
    encoded.extend_from_slice(b"=yend\r\n");
    assert_decodes_to(&encoded, b"hello", "single bare =yend");
}

#[test]
fn single_part_malformed_trailer_sizes_are_rejected() {
    let payload = b"hello";
    let good = single(payload);
    assert_all_invalid_sizes_malformed(&good, payload.len(), "single");
}

#[test]
fn single_part_wrong_but_numeric_trailer_sizes_are_rejected() {
    let payload = b"hello";
    let good = single(payload);
    for value in ["0", "4", "6", "500"] {
        let article = with_trailer_size(&good, Some(value));
        assert_malformed(
            &article,
            payload.len(),
            &format!("single wrong size={value}"),
        );
    }
}

#[test]
fn multipart_valid_trailer_size_is_accepted() {
    let payload = b"hello";
    assert_decodes_to(&multipart(payload), payload, "multipart valid control");
}

#[test]
fn multipart_absent_trailer_size_stays_optional() {
    let payload = b"hello";
    let article = with_trailer_size(&multipart(payload), None);
    assert_decodes_to(&article, payload, "multipart absent trailer size");
}

#[test]
fn multipart_malformed_trailer_sizes_are_rejected() {
    let payload = b"hello";
    let good = multipart(payload);
    assert_all_invalid_sizes_malformed(&good, payload.len(), "multipart");
}

#[test]
fn multipart_wrong_but_numeric_trailer_sizes_are_rejected() {
    let payload = b"hello";
    let good = multipart(payload);
    for value in ["0", "4", "6", "10"] {
        let article = with_trailer_size(&good, Some(value));
        assert_malformed(
            &article,
            payload.len(),
            &format!("multipart wrong size={value}"),
        );
    }
}

#[test]
fn malformed_trailer_size_is_rejected_for_empty_payload_too() {
    let good = single(b"");
    assert_decodes_to(&good, b"", "empty valid control");
    assert_all_invalid_sizes_malformed(&good, 0, "empty payload");
}
