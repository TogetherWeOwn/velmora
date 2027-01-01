use velmora::yenc::{decode_to, encode_body, encode_segment, SegmentParams};

static VECTORS: &[u8] = include_bytes!("../testdata/yenc_go_vectors.bin");

struct Case {
    kind: String,
    raw: Vec<u8>,
    crc: u32,
    decoded_len: usize,
    article: Vec<u8>,
}

fn parse_vectors() -> Vec<Case> {
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    for (i, &b) in VECTORS.iter().enumerate() {
        if b == b'\n' {
            lines.push(&VECTORS[start..=i]);
            start = i + 1;
        }
    }
    if start < VECTORS.len() {
        lines.push(&VECTORS[start..]);
    }

    fn text(line: &[u8]) -> Option<&str> {
        let t = line.strip_suffix(b"\n").unwrap_or(line);
        std::str::from_utf8(t).ok()
    }
    fn is_single(t: &str) -> bool {
        let mut p = t.split(' ');
        matches!(
            (p.next(), p.next(), p.next(), p.next(), p.next(), p.next()),
            (Some("single"), Some(_), Some(r), Some(c), Some(d), None)
                if r.starts_with("raw=") && c.starts_with("crc=") && d.starts_with("decoded=")
        )
    }
    fn is_multi(t: &str) -> bool {
        t.starts_with("multi part=")
            && t.contains(" begin=")
            && t.contains(" end=")
            && t.contains(" crc=")
            && t.contains(" decoded=")
    }
    fn is_article(t: &str) -> bool {
        (t.starts_with("article ") || t.starts_with("article mp"))
            && t.ends_with(':')
            && t["article ".len()..t.len() - 1]
                .trim_start_matches("mp")
                .chars()
                .all(|c| c.is_ascii_digit())
    }

    let mut cases = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let Some(t) = text(lines[i]) else {
            panic!("expected header line at {}", i);
        };
        if is_single(t) || is_multi(t) {
            let header = t.to_string();
            i += 1;
            let Some(at) = text(lines[i]) else {
                panic!("expected article line after {header}");
            };
            assert!(is_article(at), "expected article line, got {at:?}");
            i += 1;
            let mut article = Vec::new();
            while i < lines.len() {
                match text(lines[i]) {
                    Some(t) if is_single(t) || is_multi(t) => break,
                    _ => article.extend_from_slice(lines[i]),
                }
                i += 1;
            }
            assert!(!article.is_empty(), "empty article for header {header:?}");
            let (kind, raw, crc, decoded_len) = if header.starts_with("single") {
                let parts: Vec<&str> = header.split(' ').collect();
                let raw_hex = parts[2].strip_prefix("raw=").unwrap();
                let raw = (0..raw_hex.len())
                    .step_by(2)
                    .map(|j| u8::from_str_radix(&raw_hex[j..j + 2], 16).unwrap())
                    .collect();
                let crc = u32::from_str_radix(parts[3].strip_prefix("crc=").unwrap(), 16).unwrap();
                let n = parts[4].strip_prefix("decoded=").unwrap().parse().unwrap();
                ("single".to_string(), raw, crc, n)
            } else {
                let get = |k: &str| {
                    header
                        .split(' ')
                        .find(|p| p.starts_with(k))
                        .unwrap()
                        .strip_prefix(k)
                        .unwrap()
                        .to_string()
                };
                let crc = u32::from_str_radix(&get("crc="), 16).unwrap();
                let n = get("decoded=").parse().unwrap();
                ("multi".to_string(), Vec::new(), crc, n)
            };
            cases.push(Case {
                kind,
                raw,
                crc,
                decoded_len,
                article,
            });
        } else {
            panic!("unexpected line {i}: {t:?}");
        }
    }
    cases
}

#[test]
fn go_single_part_vectors_decode_byte_identical() {
    let cases: Vec<Case> = parse_vectors()
        .into_iter()
        .filter(|c| c.kind == "single")
        .collect();
    assert_eq!(cases.len(), 7, "exporter must emit 7 single-part cases");
    for (i, case) in cases.iter().enumerate() {
        let mut dst = vec![0u8; case.raw.len() + 64];
        let n = decode_to(&format!("vec{i}"), &case.article, &mut dst)
            .unwrap_or_else(|e| panic!("case {i} failed to decode: {e}"));
        assert_eq!(n, case.decoded_len, "case {i} length");
        assert_eq!(&dst[..n], &case.raw, "case {i} bytes");
        let mut h = crc32fast::Hasher::new();
        h.update(&dst[..n]);
        assert_eq!(h.finalize(), case.crc, "case {i} crc32");
    }
}

#[test]
fn go_multipart_vectors_decode_with_ypart_ranges() {
    let cases: Vec<Case> = parse_vectors()
        .into_iter()
        .filter(|c| c.kind == "multi")
        .collect();
    assert_eq!(cases.len(), 3, "exporter must emit 3 multipart cases");
    let mut reassembled = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let mut dst = vec![0u8; case.decoded_len + 64];
        let n = decode_to(&format!("mp{}", i + 1), &case.article, &mut dst)
            .unwrap_or_else(|e| panic!("part {} failed to decode: {e}", i + 1));
        assert_eq!(n, case.decoded_len, "part {} length", i + 1);
        let mut h = crc32fast::Hasher::new();
        h.update(&dst[..n]);
        assert_eq!(h.finalize(), case.crc, "part {} crc32", i + 1);
        reassembled.extend_from_slice(&dst[..n]);
    }
    assert_eq!(
        reassembled.len(),
        3000,
        "multipart file reassembles to 3000 bytes"
    );
}

#[test]
fn decode_rejects_go_style_malformations() {
    let mut dst = vec![0u8; 64];
    let mut article = Vec::new();
    encode_segment(&mut article, &SegmentParams::single("t.bin"), b"hello").unwrap();
    let pos = article
        .windows(6)
        .position(|w| w == b"crc32=")
        .expect("trailer has crc32=")
        + 6;
    let n = decode_to("t", &article[..pos + 8], &mut dst).unwrap();
    assert_eq!(&dst[..n], b"hello");

    let err = decode_to("t", &article[..pos + 2], &mut dst).unwrap_err();
    assert!(
        matches!(
            err,
            velmora::Error::CrcMismatch {
                want: 0x36,
                got: 0x3610a686,
                ..
            }
        ),
        "truncated checksum: got {err}"
    );

    article[pos] = if article[pos] == b'0' { b'1' } else { b'0' };
    let err = decode_to("t", &article, &mut dst).unwrap_err();
    assert!(
        matches!(err, velmora::Error::CrcMismatch { .. }),
        "want CrcMismatch, got {err}"
    );

    let bad = b"=ybegin line=128 size=1 name=t.bin\r\n=\r\n=yend size=1 crc32=00000000\r\n";
    assert!(decode_to("t", bad, &mut dst).is_err());

    let bad = b"=ybegin line=128 size=99 name=t.bin\r\nK\r\n=yend size=99 crc32=00000000\r\n";
    assert!(decode_to("t", bad, &mut dst).is_err());
}

fn scalar_decode_article(article: &[u8], dst: &mut [u8]) -> Result<usize, String> {
    let mut lines = article
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    for line in lines.by_ref() {
        if line.starts_with(b"=ybegin ") {
            break;
        }
    }
    let mut written = 0;
    for line in lines {
        if line.starts_with(b"=yend") {
            break;
        }
        if line.starts_with(b"=ypart ") {
            continue;
        }
        let n = scalar_decode_line(line, &mut dst[written..]).map_err(str::to_string)?;
        written += n;
    }
    Ok(written)
}

fn scalar_decode_line(line: &[u8], dst: &mut [u8]) -> Result<usize, &'static str> {
    let mut i = 0;
    let mut o = 0;
    while i < line.len() {
        let mut b = line[i];
        i += 1;
        if b == b'=' {
            if i >= line.len() {
                return Err("escape at end");
            }
            b = line[i].wrapping_sub(64);
            i += 1;
        }
        if o >= dst.len() {
            return Err("overflow");
        }
        dst[o] = b.wrapping_sub(42);
        o += 1;
    }
    Ok(o)
}

#[test]
fn simd_path_agrees_with_scalar_oracle() {
    let mut x = 0x243f_6a88_85a3_08d3u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..200 {
        let len = (next() % 300) as usize;
        let mut raw = vec![0u8; len];
        let bias = round % 4 == 0;
        for b in raw.iter_mut() {
            let v = next() as u8;
            *b = if bias {
                [0xd6, 0xe3, 0xe8, 0x13, v][(next() % 5) as usize]
            } else {
                v
            };
        }
        let mut article = Vec::new();
        encode_segment(&mut article, &SegmentParams::single("f.bin"), &raw).unwrap();
        let mut dst = vec![0u8; len + 64];
        let n = decode_to("fuzz", &article, &mut dst).expect("must decode");
        assert_eq!(&dst[..n], &raw);

        let mut expect = vec![0u8; len + 64];
        let m = scalar_decode_article(&article, &mut expect).expect("oracle decodes");
        assert_eq!(&expect[..m], &dst[..n], "round {round} SIMD/scalar agree");
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn encode_matches_go_framing_rules() {
    let mut out = Vec::new();
    encode_segment(&mut out, &SegmentParams::single("a.bin"), b"abc").unwrap();
    assert!(out.starts_with(b"=ybegin line=128 size=3 name=a.bin\r\n"));
    assert!(!contains(&out, b"=ypart"));
    assert!(out.ends_with(b"=yend size=3 crc32=352441c2\r\n"));

    let mut out = Vec::new();
    let p = SegmentParams {
        name: "m.bin".into(),
        part: 2,
        total: 3,
        begin: 101,
        end: 200,
        file_size: 300,
    };
    encode_segment(&mut out, &p, &[0x41; 100]).unwrap();
    assert!(out.starts_with(b"=ybegin part=2 total=3 line=128 size=300 name=m.bin\r\n"));
    assert!(contains(&out, b"=ypart begin=101 end=200\r\n"));
    assert!(contains(&out, b"pcrc32="));

    let mut body = Vec::new();
    let crc = encode_body(&mut body, b"hello").unwrap();
    assert_eq!(crc, 0x3610a686);
}
