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

fn with_name_bytes(article: &[u8], name: &[u8]) -> Vec<u8> {
    assert!(
        !name.contains(&b'\r') && !name.contains(&b'\n'),
        "test bug: filename bytes must stay on the =ybegin line"
    );
    let needle = b" name=";
    let start = article
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("encoded article has a =ybegin name= field")
        + needle.len();
    let end = article[start..]
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .map(|p| start + p)
        .expect("=ybegin line is terminated");
    let mut out = Vec::with_capacity(article.len() - (end - start) + name.len());
    out.extend_from_slice(&article[..start]);
    out.extend_from_slice(name);
    out.extend_from_slice(&article[end..]);
    out
}

fn with_header_size(article: &[u8], size: &str) -> Vec<u8> {
    let needle = b"=ybegin";
    let begin = article
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("encoded article has =ybegin");
    let tag = b" size=";
    let start = begin
        + article[begin..]
            .windows(tag.len())
            .position(|w| w == tag)
            .expect("=ybegin line has size=")
        + tag.len();
    let mut end = start;
    while end < article.len() && article[end] != b' ' && article[end] != b'\r' {
        end += 1;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&article[..start]);
    out.extend_from_slice(size.as_bytes());
    out.extend_from_slice(&article[end..]);
    out
}

fn assert_decodes_to(article: &[u8], payload: &[u8], label: &str) {
    let mut dst = vec![0u8; payload.len() + 64];
    let n = decode_to("header-bytes", article, &mut dst)
        .unwrap_or_else(|e| panic!("{label}: expected successful decode, got {e}"));
    assert_eq!(n, payload.len(), "{label}: decoded length");
    assert_eq!(&dst[..n], payload, "{label}: decoded bytes");
}

fn assert_rejected(article: &[u8], payload_len: usize, label: &str) {
    let mut dst = vec![0u8; payload_len + 64];
    match decode_to("header-bytes", article, &mut dst) {
        Err(_) => {}
        Ok(n) => panic!("{label}: expected rejection, decoded {n} bytes instead"),
    }
}

const NON_UTF8_NAMES: &[(&str, &[u8])] = &[
    ("latin-1 o-umlaut", b"Bj\xf6rk.flac"),
    ("latin-1 e-acute", b"caf\xe9.flac"),
    ("latin-1 u-umlaut", b"\xfcber.flac"),
    ("cp1252 euro sign", b"price \x805.flac"),
    ("cp1252 curly quotes", b"\x93song\x94.flac"),
    ("0xff 0xfe", b"\xff\xfetrack.flac"),
    ("truncated utf-8 lead at end", b"track\xc3"),
    ("invalid utf-8 continuation", b"track\xc3(.flac"),
    ("lone continuations", b"\x80\x80\x80.flac"),
];

#[test]
fn ascii_and_utf8_names_still_decode() {
    let payload = b"hello";
    assert_decodes_to(&single(payload), payload, "ascii name control");
    let utf8 = with_name_bytes(&single(payload), "Björk.flac".as_bytes());
    assert_decodes_to(&utf8, payload, "valid utf-8 name control");
}

#[test]
fn single_part_non_utf8_names_decode_to_payload() {
    let payload = b"hello yEnc";
    let good = single(payload);
    let mut failures = Vec::new();
    for (label, name) in NON_UTF8_NAMES {
        let article = with_name_bytes(&good, name);
        let mut dst = vec![0u8; payload.len() + 64];
        match decode_to("header-bytes", &article, &mut dst) {
            Ok(n) if &dst[..n] == payload => {}
            Ok(n) => failures.push(format!(
                "{label} name={name:?}: decoded {n} wrong bytes {:?}",
                &dst[..n]
            )),
            Err(e) => failures.push(format!("{label} name={name:?}: got {e}")),
        }
    }
    assert!(
        failures.is_empty(),
        "single-part articles with non-UTF-8 filename bytes must decode:\n  {}",
        failures.join("\n  ")
    );
}

#[test]
fn tiny_single_byte_article_with_latin1_name_decodes() {
    let payload = b"X";
    let article = with_name_bytes(&single(payload), b"Bj\xf6rk.flac");
    assert_decodes_to(&article, payload, "size=1 latin-1 name");
}

#[test]
fn empty_payload_with_non_utf8_name_decodes() {
    let article = with_name_bytes(&single(b""), b"Bj\xf6rk.flac");
    assert_decodes_to(&article, b"", "empty payload latin-1 name");
}

#[test]
fn multipart_non_utf8_name_decodes_to_payload() {
    let payload = b"hello";
    let article = with_name_bytes(&multipart(payload), b"Bj\xf6rk.flac");
    assert_decodes_to(&article, payload, "multipart latin-1 name");
}

#[test]
fn tag_looking_bytes_inside_filename_are_not_control_fields() {
    let payload = b"hello";
    let good = single(payload);
    let article = with_name_bytes(&good, b"Bj\xf6rk size=999 part=9 total=9 line=1.flac");
    assert_decodes_to(&article, payload, "tag-looking filename after space");
    let article = with_name_bytes(&good, b"\xf6size=999.flac");
    assert_decodes_to(&article, payload, "tag-looking filename no space");
    let article = with_name_bytes(&good, b"\xf6 =ypart begin=1 end=999.flac");
    assert_decodes_to(&article, payload, "ypart-looking filename");
}

#[test]
fn malformed_header_sizes_stay_rejected_with_non_utf8_name() {
    let payload = b"hello";
    for (label, size) in [
        ("empty", ""),
        ("non-numeric", "bogus"),
        ("trailing junk", "5junk"),
        ("negative", "-1"),
        ("overflow", "999999999999999999999999999999999999999"),
    ] {
        let ascii = with_header_size(&single(payload), size);
        assert_rejected(&ascii, payload.len(), &format!("ascii size {label}"));
        let latin1 = with_name_bytes(&ascii, b"Bj\xf6rk.flac");
        assert_rejected(&latin1, payload.len(), &format!("latin-1 size {label}"));
    }
}

#[test]
fn wrong_but_numeric_header_size_stays_rejected_with_non_utf8_name() {
    let payload = b"hello";
    for size in ["0", "4", "6", "500"] {
        let article = with_name_bytes(&with_header_size(&single(payload), size), b"Bj\xf6rk.flac");
        assert_rejected(
            &article,
            payload.len(),
            &format!("latin-1 wrong header size={size}"),
        );
    }
}

#[test]
fn destination_bounds_stay_enforced_with_non_utf8_name() {
    let payload = b"hello";
    let article = with_name_bytes(&single(payload), b"Bj\xf6rk.flac");
    let mut dst = vec![0u8; payload.len() - 1];
    let err = decode_to("header-bytes", &article, &mut dst)
        .expect_err("short destination must be rejected");
    assert!(
        matches!(err, Error::Malformed(_)),
        "expected Error::Malformed, got {err:?}"
    );
    let mut dst = vec![0u8; payload.len()];
    let n = decode_to("header-bytes", &article, &mut dst).expect("exact-fit destination decodes");
    assert_eq!(&dst[..n], payload);
}

#[test]
fn crc_mismatch_stays_reported_with_non_utf8_name() {
    let payload = b"hello";
    let mut article = with_name_bytes(&single(payload), b"Bj\xf6rk.flac");
    let pos = article
        .windows(6)
        .position(|w| w == b"crc32=")
        .expect("trailer has crc32=")
        + 6;
    article[pos] = if article[pos] == b'0' { b'1' } else { b'0' };
    let mut dst = vec![0u8; payload.len() + 64];
    match decode_to("header-bytes", &article, &mut dst) {
        Err(Error::CrcMismatch { .. }) => {}
        Err(other) => panic!("expected Error::CrcMismatch, got {other}"),
        Ok(n) => panic!("expected Error::CrcMismatch, decoded {n} bytes instead"),
    }
}

#[test]
fn malformed_trailer_size_stays_malformed_with_non_utf8_name() {
    let payload = b"hello";
    let mut article = with_name_bytes(&single(payload), b"Bj\xf6rk.flac");
    let needle = b"=yend size=";
    let start = article
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("trailer has =yend size=")
        + needle.len();
    let mut end = start;
    while end < article.len() && article[end] != b' ' && article[end] != b'\r' {
        end += 1;
    }
    article.splice(start..end, b"bogus".iter().copied());
    let mut dst = vec![0u8; payload.len() + 64];
    match decode_to("header-bytes", &article, &mut dst) {
        Err(Error::Malformed(_)) => {}
        Err(other) => panic!("expected Error::Malformed, got {other}"),
        Ok(n) => panic!("expected Error::Malformed, decoded {n} bytes instead"),
    }
}
