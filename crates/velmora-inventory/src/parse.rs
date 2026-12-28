use crate::json::{mark_field, sha256_b64_streaming, Scanner};
use crate::types::{
    fail, require, BlobSpan, BucketAttrs, CoreFacts, DigestBlob, Failure, FloorAttrs, GenExtents,
    GenerationRecord, GrantAttrs, KeyAttrs, PieceAttrs, PlacementAttrs, PlanRecord, RecordExtent,
    RecordsData, RevocationAttrs, RevocationRecord, SegmentEntry, SegmentRecord, Str,
    TombstoneRecord, VersionAttrs, FORMAT, OFFSITE_FORMAT, RECORDS_FORMAT_1, RECORDS_FORMAT_2,
    RECORD_SEGMENTS_MAX, WRAPPED,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// The most rows to reserve for on a closing row's word: its counts are checked only afterwards.
const ROWS_HINT: usize = 1 << 20;

/// The JSON of one line, `raw` being what stands between two newlines.
///
/// Python's text mode ends a line at any carriage return, and `json.loads` takes only spaces and tabs
/// around the value. So a lone carriage return is refused, and any other white space stays.
fn json_line(raw: &[u8]) -> Result<&[u8], Failure> {
    let mut line = raw.strip_suffix(b"\r").unwrap_or(raw);
    require(
        memchr::memchr(b'\r', line).is_none(),
        "a carriage return without a newline",
    )?;
    while let [b' ' | b'\t', rest @ ..] = line {
        line = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = line {
        line = rest;
    }
    Ok(line)
}

pub fn read_first_nonempty_line(data: &[u8]) -> Result<Option<&[u8]>, Failure> {
    let mut start = 0;
    while start < data.len() {
        let end = memchr::memchr(b'\n', &data[start..])
            .map(|i| start + i)
            .unwrap_or(data.len());
        let line = json_line(&data[start..end])?;
        if !line.is_empty() {
            return Ok(Some(line));
        }
        start = end + 1;
    }
    Ok(None)
}

// Split data into (first_line, body_slice, last_line) in O(line_len) without scanning the middle.
type HeaderBodyFooter<'a> = (&'a [u8], &'a [u8], &'a [u8]);

fn split_header_body_footer(data: &[u8]) -> Result<HeaderBodyFooter<'_>, Failure> {
    let mut start = 0;
    let first = loop {
        if start >= data.len() {
            return Err(fail("input is empty"));
        }
        let end = memchr::memchr(b'\n', &data[start..])
            .map(|i| start + i)
            .unwrap_or(data.len());
        let line = json_line(&data[start..end])?;
        start = if end < data.len() {
            end + 1
        } else {
            data.len()
        };
        if !line.is_empty() {
            break line;
        }
    };
    let mut tail_end = data.len();
    let (last, body_end) = loop {
        if tail_end <= start {
            return Err(fail("input has no closing count row (truncated?)"));
        }
        let line_start = memchr::memrchr(b'\n', &data[start..tail_end])
            .map(|i| start + i + 1)
            .unwrap_or(start);
        let line = json_line(&data[line_start..tail_end])?;
        let next_end = if line_start > start {
            line_start - 1
        } else {
            start
        };
        if !line.is_empty() {
            break (line, next_end);
        }
        tail_end = next_end;
    };
    Ok((first, &data[start..body_end], last))
}

// Partition a byte slice into `chunks` newline-aligned sub-slices in O(chunks).
fn split_newline_chunks(body: &[u8], chunks: usize) -> Vec<&[u8]> {
    if body.is_empty() {
        return Vec::new();
    }
    let chunks = chunks.max(1);
    if chunks == 1 || body.len() < 32_768 {
        return vec![body];
    }
    let step = body.len() / chunks;
    let mut out = Vec::with_capacity(chunks);
    let mut pos = 0;
    for i in 1..chunks {
        let target = i * step;
        if target <= pos {
            continue;
        }
        if target >= body.len() {
            break;
        }
        if let Some(rel) = memchr::memchr(b'\n', &body[target..]) {
            let cut = target + rel + 1;
            out.push(&body[pos..cut]);
            pos = cut;
        } else {
            break;
        }
    }
    if pos < body.len() {
        out.push(&body[pos..]);
    }
    out
}

pub fn parse_header_line<'a>(
    line: &'a [u8],
    allowed: &[&str],
    what: &str,
) -> Result<(Str<'a>, i64), Failure> {
    let mut sc = Scanner::new(line);
    let mut seen = 0u32;
    let mut format = None;
    let mut cutoff = None;
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"format" => {
            mark_field(&mut seen, 0)?;
            format = Some(s.parse_str()?);
            Ok(())
        }
        b"cutoff_ms" => {
            mark_field(&mut seen, 1)?;
            cutoff = Some(s.parse_safe_int()?);
            Ok(())
        }
        _ => Err(fail(format!("{what} header has unknown field"))),
    })?;
    sc.finish()?;
    require(
        seen == 0b11,
        &format!("{what} header must have format and cutoff_ms"),
    )?;
    let fmt = format.ok_or_else(|| fail("missing header format"))?;
    require(
        allowed.contains(&fmt.as_ref()),
        &format!("{what} header format is unsupported"),
    )?;
    let cutoff_ms = cutoff.ok_or_else(|| fail("missing header cutoff_ms"))?;
    Ok((fmt, cutoff_ms))
}

fn parse_end_counts(
    line: &[u8],
    expected_kinds: &[&str],
    what: &str,
) -> Result<FxHashMap<String, usize>, Failure> {
    let mut sc = Scanner::new(line);
    let mut outer_seen = 0u32;
    let mut counts: FxHashMap<String, usize> = FxHashMap::default();
    let mut has_end = false;
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"end" => {
            mark_field(&mut outer_seen, 0)?;
            has_end = true;
            s.parse_object(|ck, cs| {
                let key = ck.into_owned();
                require(
                    !counts.contains_key(&key),
                    "an object names one field twice: it is ambiguous",
                )?;
                let n = cs.parse_safe_int()?;
                require(
                    n >= 0,
                    &format!("{what}: closing count must be non-negative"),
                )?;
                counts.insert(key, n as usize);
                Ok(())
            })
        }
        _ => Err(fail(format!(
            "{what}: input has no closing count row (truncated?)"
        ))),
    })?;
    sc.finish()?;
    require(
        has_end,
        &format!("{what}: input has no closing count row (truncated?)"),
    )?;
    require(
        counts.len() == expected_kinds.len()
            && expected_kinds.iter().all(|k| counts.contains_key(*k)),
        &format!("{what}: closing row must count every kind"),
    )?;
    Ok(counts)
}

fn capture_raw_json<'a>(bytes: &'a [u8], sc: &mut Scanner<'a>) -> Result<&'a [u8], Failure> {
    sc.skip_ws();
    let start = sc.pos();
    sc.skip_value()?;
    let end = sc.pos();
    Ok(&bytes[start..end])
}

enum ParsedId<'a> {
    Bucket(Str<'a>, Str<'a>),
    Key(Str<'a>, Str<'a>),
    Grant(Str<'a>, Str<'a>, Str<'a>),
    Revocation(Str<'a>),
    Version(Str<'a>, Str<'a>, Str<'a>, Str<'a>),
    Placement(Str<'a>, i64),
    Piece(Str<'a>, Str<'a>, Str<'a>),
    Floor(Str<'a>, Str<'a>, Str<'a>),
}

enum ParsedAttrs<'a> {
    Bucket(BucketAttrs<'a>),
    Key(KeyAttrs<'a>),
    Grant(GrantAttrs<'a>),
    Revocation(RevocationAttrs),
    Version(VersionAttrs<'a>),
    Placement(PlacementAttrs<'a>),
    Piece(PieceAttrs<'a>),
    Floor(FloorAttrs<'a>),
}

fn parse_id_for_kind<'a>(kind: &str, sc: &mut Scanner<'a>) -> Result<ParsedId<'a>, Failure> {
    match kind {
        "bucket" => {
            let (mut a, mut b, mut idx) = (None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_str()?),
                    _ => return Err(fail("bucket id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 2, "bucket id has the wrong length")?;
            Ok(ParsedId::Bucket(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
            ))
        }
        "key" => {
            let (mut a, mut b, mut idx) = (None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_str()?),
                    _ => return Err(fail("key id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 2, "key id has the wrong length")?;
            Ok(ParsedId::Key(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
            ))
        }
        "grant" => {
            let (mut a, mut b, mut c, mut idx) = (None, None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_str()?),
                    2 => c = Some(s.parse_str()?),
                    _ => return Err(fail("grant id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 3, "grant id has the wrong length")?;
            Ok(ParsedId::Grant(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
                c.ok_or_else(|| fail("id"))?,
            ))
        }
        "revocation" => {
            let (mut a, mut idx) = (None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    _ => return Err(fail("revocation id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 1, "revocation id has the wrong length")?;
            Ok(ParsedId::Revocation(a.ok_or_else(|| fail("id"))?))
        }
        "version" => {
            let (mut a, mut b, mut c, mut d, mut idx) = (None, None, None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_str()?),
                    2 => c = Some(s.parse_str()?),
                    3 => d = Some(s.parse_str()?),
                    _ => return Err(fail("version id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 4, "version id has the wrong length")?;
            Ok(ParsedId::Version(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
                c.ok_or_else(|| fail("id"))?,
                d.ok_or_else(|| fail("id"))?,
            ))
        }
        "placement" => {
            let (mut a, mut b, mut idx) = (None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_safe_int()?),
                    _ => return Err(fail("placement id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 2, "placement id has the wrong length")?;
            Ok(ParsedId::Placement(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
            ))
        }
        "piece" => {
            let (mut a, mut b, mut c, mut idx) = (None, None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_str()?),
                    2 => c = Some(s.parse_str()?),
                    _ => return Err(fail("piece id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 3, "piece id has the wrong length")?;
            Ok(ParsedId::Piece(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
                c.ok_or_else(|| fail("id"))?,
            ))
        }
        "floor" => {
            let (mut a, mut b, mut c, mut idx) = (None, None, None, 0usize);
            sc.parse_array(|s| {
                match idx {
                    0 => a = Some(s.parse_str()?),
                    1 => b = Some(s.parse_str()?),
                    2 => c = Some(s.parse_str()?),
                    _ => return Err(fail("floor id has the wrong length")),
                }
                idx += 1;
                Ok(())
            })?;
            require(idx == 3, "floor id has the wrong length")?;
            Ok(ParsedId::Floor(
                a.ok_or_else(|| fail("id"))?,
                b.ok_or_else(|| fail("id"))?,
                c.ok_or_else(|| fail("id"))?,
            ))
        }
        _ => Err(fail(
            "fact must have exactly kind, id and attrs of a known kind",
        )),
    }
}

fn parse_attrs_for_kind<'a>(kind: &str, sc: &mut Scanner<'a>) -> Result<ParsedAttrs<'a>, Failure> {
    match kind {
        "bucket" => {
            let mut seen = 0u32;
            let (mut versioning, mut wrapped_key, mut kek_version, mut disposable, mut at) =
                (None, false, 0, false, 0);
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"versioning" => {
                    mark_field(&mut seen, 0)?;
                    versioning = s.parse_opt_str()?;
                    Ok(())
                }
                b"wrapped_key" => {
                    mark_field(&mut seen, 1)?;
                    wrapped_key = s.parse_bool()?;
                    Ok(())
                }
                b"kek_version" => {
                    mark_field(&mut seen, 2)?;
                    kek_version = s.parse_safe_int()?;
                    Ok(())
                }
                b"disposable" => {
                    mark_field(&mut seen, 3)?;
                    disposable = s.parse_bool()?;
                    Ok(())
                }
                b"at" => {
                    mark_field(&mut seen, 4)?;
                    at = s.parse_safe_int()?;
                    Ok(())
                }
                _ => Err(fail("bucket attrs are incomplete or unknown")),
            })?;
            require(seen == 0b1_1111, "bucket attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Bucket(BucketAttrs {
                versioning,
                wrapped_key,
                kek_version,
                disposable,
                at,
            }))
        }
        "key" => {
            let mut seen = 0u32;
            let (mut status, mut wrapped_secret, mut kek_version, mut at) =
                (Cow::Borrowed(""), false, 0, 0);
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"status" => {
                    mark_field(&mut seen, 0)?;
                    status = s.parse_str()?;
                    Ok(())
                }
                b"wrapped_secret" => {
                    mark_field(&mut seen, 1)?;
                    wrapped_secret = s.parse_bool()?;
                    Ok(())
                }
                b"kek_version" => {
                    mark_field(&mut seen, 2)?;
                    kek_version = s.parse_safe_int()?;
                    Ok(())
                }
                b"at" => {
                    mark_field(&mut seen, 3)?;
                    at = s.parse_safe_int()?;
                    Ok(())
                }
                _ => Err(fail("key attrs are incomplete or unknown")),
            })?;
            require(seen == 0b1111, "key attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Key(KeyAttrs {
                status,
                wrapped_secret,
                kek_version,
                at,
            }))
        }
        "grant" => {
            let mut seen = 0u32;
            let (mut perm, mut key_status) = (Cow::Borrowed(""), Cow::Borrowed(""));
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"perm" => {
                    mark_field(&mut seen, 0)?;
                    perm = s.parse_str()?;
                    Ok(())
                }
                b"key_status" => {
                    mark_field(&mut seen, 1)?;
                    key_status = s.parse_str()?;
                    Ok(())
                }
                _ => Err(fail("grant attrs are incomplete or unknown")),
            })?;
            require(seen == 0b11, "grant attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Grant(GrantAttrs { perm, key_status }))
        }
        "revocation" => {
            let mut seen = 0u32;
            let mut at = 0;
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"at" => {
                    mark_field(&mut seen, 0)?;
                    at = s.parse_safe_int()?;
                    Ok(())
                }
                _ => Err(fail("revocation attrs are incomplete or unknown")),
            })?;
            require(seen == 0b1, "revocation attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Revocation(RevocationAttrs { at }))
        }
        "version" => {
            let mut seen = 0u32;
            let (
                mut state,
                mut versioned,
                mut delete_marker,
                mut current,
                mut size,
                mut etag,
                mut pieces,
                mut at,
            ) = (
                Cow::Borrowed(""),
                0,
                false,
                false,
                0,
                Cow::Borrowed(""),
                0,
                0,
            );
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"state" => {
                    mark_field(&mut seen, 0)?;
                    state = s.parse_str()?;
                    Ok(())
                }
                b"versioned" => {
                    mark_field(&mut seen, 1)?;
                    versioned = s.parse_safe_int()?;
                    Ok(())
                }
                b"delete_marker" => {
                    mark_field(&mut seen, 2)?;
                    delete_marker = s.parse_bool()?;
                    Ok(())
                }
                b"current" => {
                    mark_field(&mut seen, 3)?;
                    current = s.parse_bool()?;
                    Ok(())
                }
                b"size" => {
                    mark_field(&mut seen, 4)?;
                    size = s.parse_safe_int()?;
                    Ok(())
                }
                b"etag" => {
                    mark_field(&mut seen, 5)?;
                    etag = s.parse_str()?;
                    Ok(())
                }
                b"pieces" => {
                    mark_field(&mut seen, 6)?;
                    pieces = s.parse_safe_int()?;
                    Ok(())
                }
                b"at" => {
                    mark_field(&mut seen, 7)?;
                    at = s.parse_safe_int()?;
                    Ok(())
                }
                _ => Err(fail("version attrs are incomplete or unknown")),
            })?;
            require(seen == 0xff, "version attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Version(VersionAttrs {
                state,
                versioned,
                delete_marker,
                current,
                size,
                etag,
                pieces,
                at,
            }))
        }
        "placement" => {
            let mut seen = 0u32;
            let (mut piece, mut offset, mut size) = (Cow::Borrowed(""), 0, 0);
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"piece" => {
                    mark_field(&mut seen, 0)?;
                    piece = s.parse_str()?;
                    Ok(())
                }
                b"offset" => {
                    mark_field(&mut seen, 1)?;
                    offset = s.parse_safe_int()?;
                    Ok(())
                }
                b"size" => {
                    mark_field(&mut seen, 2)?;
                    size = s.parse_safe_int()?;
                    Ok(())
                }
                _ => Err(fail("placement attrs are incomplete or unknown")),
            })?;
            require(seen == 0b111, "placement attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Placement(PlacementAttrs {
                piece,
                offset,
                size,
            }))
        }
        "piece" => {
            let mut seen = 0u32;
            let (
                mut state,
                mut protection,
                mut plain_size,
                mut cipher_size,
                mut articles,
                mut wrapped_key,
                mut at,
            ) = (Cow::Borrowed(""), Cow::Borrowed(""), 0, 0, 0, false, 0);
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"state" => {
                    mark_field(&mut seen, 0)?;
                    state = s.parse_str()?;
                    Ok(())
                }
                b"protection" => {
                    mark_field(&mut seen, 1)?;
                    protection = s.parse_str()?;
                    Ok(())
                }
                b"plain_size" => {
                    mark_field(&mut seen, 2)?;
                    plain_size = s.parse_safe_int()?;
                    Ok(())
                }
                b"cipher_size" => {
                    mark_field(&mut seen, 3)?;
                    cipher_size = s.parse_safe_int()?;
                    Ok(())
                }
                b"articles" => {
                    mark_field(&mut seen, 4)?;
                    articles = s.parse_safe_int()?;
                    Ok(())
                }
                b"wrapped_key" => {
                    mark_field(&mut seen, 5)?;
                    wrapped_key = s.parse_bool()?;
                    Ok(())
                }
                b"at" => {
                    mark_field(&mut seen, 6)?;
                    at = s.parse_safe_int()?;
                    Ok(())
                }
                _ => Err(fail("piece attrs are incomplete or unknown")),
            })?;
            require(seen == 0x7f, "piece attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Piece(PieceAttrs {
                state,
                protection,
                plain_size,
                cipher_size,
                articles,
                wrapped_key,
                at,
            }))
        }
        "floor" => {
            let mut seen = 0u32;
            let (mut floor, mut unpublished) = (Cow::Borrowed(""), false);
            sc.parse_object_bytes(|k, s| match k.as_ref() {
                b"floor" => {
                    mark_field(&mut seen, 0)?;
                    floor = s.parse_str()?;
                    Ok(())
                }
                b"unpublished" => {
                    mark_field(&mut seen, 1)?;
                    unpublished = s.parse_bool()?;
                    Ok(())
                }
                _ => Err(fail("floor attrs are incomplete or unknown")),
            })?;
            require(seen == 0b11, "floor attrs are incomplete or unknown")?;
            Ok(ParsedAttrs::Floor(FloorAttrs { floor, unpublished }))
        }
        _ => Err(fail(
            "fact must have exactly kind, id and attrs of a known kind",
        )),
    }
}

fn parse_ledger_line_into<'a>(line: &'a [u8], out: &mut CoreFacts<'a>) -> Result<(), Failure> {
    let mut sc = Scanner::new(line);
    let mut seen = 0u32;
    let mut kind: Option<Str<'a>> = None;
    let mut parsed_id: Option<ParsedId<'a>> = None;
    let mut parsed_attrs: Option<ParsedAttrs<'a>> = None;
    let mut deferred_id: Option<&'a [u8]> = None;
    let mut deferred_attrs: Option<&'a [u8]> = None;

    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"kind" => {
            mark_field(&mut seen, 0)?;
            kind = Some(s.parse_str()?);
            Ok(())
        }
        b"id" => {
            mark_field(&mut seen, 1)?;
            if let Some(ref kd) = kind {
                parsed_id = Some(parse_id_for_kind(kd, s)?);
            } else {
                deferred_id = Some(capture_raw_json(line, s)?);
            }
            Ok(())
        }
        b"attrs" => {
            mark_field(&mut seen, 2)?;
            if let Some(ref kd) = kind {
                parsed_attrs = Some(parse_attrs_for_kind(kd, s)?);
            } else {
                deferred_attrs = Some(capture_raw_json(line, s)?);
            }
            Ok(())
        }
        b"end" => Err(fail("data after the closing count row")),
        _ => Err(fail(
            "fact must have exactly kind, id and attrs of a known kind",
        )),
    })?;
    sc.finish()?;
    require(
        seen == 0b111,
        "fact must have exactly kind, id and attrs of a known kind",
    )?;
    let kd = kind.ok_or_else(|| fail("missing kind"))?;
    let id = match parsed_id {
        Some(v) => v,
        None => {
            let mut isc = Scanner::new(deferred_id.ok_or_else(|| fail("missing id"))?);
            let v = parse_id_for_kind(&kd, &mut isc)?;
            isc.finish()?;
            v
        }
    };
    let attrs = match parsed_attrs {
        Some(v) => v,
        None => {
            let mut asc = Scanner::new(deferred_attrs.ok_or_else(|| fail("missing attrs"))?);
            let v = parse_attrs_for_kind(&kd, &mut asc)?;
            asc.finish()?;
            v
        }
    };
    match (id, attrs) {
        (ParsedId::Bucket(a, b), ParsedAttrs::Bucket(v)) => out.bucket.push(((a, b), v)),
        (ParsedId::Key(a, b), ParsedAttrs::Key(v)) => out.key.push(((a, b), v)),
        (ParsedId::Grant(a, b, c), ParsedAttrs::Grant(v)) => out.grant.push(((a, b, c), v)),
        (ParsedId::Revocation(a), ParsedAttrs::Revocation(v)) => out.revocation.push((a, v)),
        (ParsedId::Version(a, b, c, d), ParsedAttrs::Version(v)) => {
            out.version.push(((a, b, c, d), v))
        }
        (ParsedId::Placement(a, b), ParsedAttrs::Placement(v)) => out.placement.push(((a, b), v)),
        (ParsedId::Piece(a, b, c), ParsedAttrs::Piece(v)) => out.piece.push(((a, b, c), v)),
        (ParsedId::Floor(a, b, c), ParsedAttrs::Floor(v)) => out.floor.push(((a, b, c), v)),
        _ => return Err(fail("fact kind mismatch")),
    }
    Ok(())
}

const LEDGER_KINDS: [&str; 8] = [
    "bucket",
    "key",
    "grant",
    "revocation",
    "version",
    "placement",
    "piece",
    "floor",
];

pub fn read_ledger<'a>(data: &'a [u8]) -> Result<(CoreFacts<'a>, i64), Failure> {
    let (first, body, last) = split_header_body_footer(data)
        .map_err(|_| fail("ledger is empty or has no closing count row"))?;
    let (_, cutoff) = parse_header_line(first, &[FORMAT], "ledger")?;
    let end = parse_end_counts(last, &LEDGER_KINDS, "ledger")?;

    let chunks = split_newline_chunks(body, rayon::current_num_threads() * 2);
    let parse_chunk = |chunk: &'a [u8]| -> Result<CoreFacts<'a>, Failure> {
        let mut local = CoreFacts::default();
        let mut start = 0;
        while start < chunk.len() {
            let nl = memchr::memchr(b'\n', &chunk[start..])
                .map(|i| start + i)
                .unwrap_or(chunk.len());
            let line = json_line(&chunk[start..nl])?;
            if !line.is_empty() {
                parse_ledger_line_into(line, &mut local)?;
            }
            start = nl + 1;
        }
        Ok(local)
    };

    let mut partials: Vec<CoreFacts<'a>> = if chunks.len() > 1 {
        chunks
            .into_par_iter()
            .map(parse_chunk)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        chunks
            .into_iter()
            .map(parse_chunk)
            .collect::<Result<Vec<_>, _>>()?
    };

    let facts = if partials.len() == 1 {
        partials.pop().unwrap_or_default()
    } else {
        let mut merged = CoreFacts::default();
        merged.bucket.reserve(end["bucket"].min(ROWS_HINT));
        merged.key.reserve(end["key"].min(ROWS_HINT));
        merged.grant.reserve(end["grant"].min(ROWS_HINT));
        merged.revocation.reserve(end["revocation"].min(ROWS_HINT));
        merged.version.reserve(end["version"].min(ROWS_HINT));
        merged.placement.reserve(end["placement"].min(ROWS_HINT));
        merged.piece.reserve(end["piece"].min(ROWS_HINT));
        merged.floor.reserve(end["floor"].min(ROWS_HINT));
        for mut p in partials {
            merged.bucket.append(&mut p.bucket);
            merged.key.append(&mut p.key);
            merged.grant.append(&mut p.grant);
            merged.revocation.append(&mut p.revocation);
            merged.version.append(&mut p.version);
            merged.placement.append(&mut p.placement);
            merged.piece.append(&mut p.piece);
            merged.floor.append(&mut p.floor);
        }
        merged
    };

    require(facts.bucket.len() == end["bucket"], "bucket count mismatch")?;
    require(facts.key.len() == end["key"], "key count mismatch")?;
    require(facts.grant.len() == end["grant"], "grant count mismatch")?;
    require(
        facts.revocation.len() == end["revocation"],
        "revocation count mismatch",
    )?;
    require(
        facts.version.len() == end["version"],
        "version count mismatch",
    )?;
    require(
        facts.placement.len() == end["placement"],
        "placement count mismatch",
    )?;
    require(facts.piece.len() == end["piece"], "piece count mismatch")?;
    require(facts.floor.len() == end["floor"], "floor count mismatch")?;

    let mut seen_gids: FxHashSet<&str> = FxHashSet::default();
    seen_gids.reserve(facts.version.len());
    for ((_, _, _, gid), _) in &facts.version {
        require(
            seen_gids.insert(gid.as_ref()),
            "ledger confirms one generation id twice",
        )?;
    }

    Ok((facts, cutoff))
}

#[derive(Debug)]
pub enum ParsedName<'a> {
    Revocation(&'a str),
    Generation {
        root: &'a str,
        tenant: Option<&'a str>,
        gid: &'a str,
    },
    Tombstone {
        root: &'a str,
        tenant: Option<&'a str>,
        tid: &'a str,
    },
    Segment {
        root: &'a str,
        tenant: Option<&'a str>,
        set: &'a str,
    },
    Plan {
        root: &'a str,
        tenant: Option<&'a str>,
        piece: &'a str,
    },
}

#[inline]
fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn is_generation_id(id: &str) -> bool {
    id.len() == 31 && id.starts_with("g_") && id.bytes().skip(2).all(is_lower_hex)
}

#[inline]
fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_digit() || b.is_ascii_lowercase()
}

pub fn is_valid_set_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("s_") else {
        return false;
    };
    (1..=64).contains(&rest.len()) && rest.bytes().all(is_lower_alnum)
}

pub fn parse_record_name(name: &str) -> Option<ParsedName<'_>> {
    if let Some(ak) = name.strip_prefix("m/rk/") {
        if (1..=128).contains(&ak.len()) && ak.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Some(ParsedName::Revocation(ak));
        }
        return None;
    }
    let after_m = name.strip_prefix("m/")?;
    let (root, tenant, tail) = if let Some(after_x) = after_m.strip_prefix("x/") {
        let slash = after_x.find('/')?;
        let t = &after_x[..slash];
        if !(1..=64).contains(&t.len())
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        let root_len = 4 + slash + 1;
        (&name[..root_len], Some(t), &after_x[slash + 1..])
    } else {
        ("m/", None, after_m)
    };
    if let Some(gid) = tail.strip_prefix("del/") {
        if is_generation_id(gid) {
            return Some(ParsedName::Tombstone {
                root,
                tenant,
                tid: gid,
            });
        }
        return None;
    }
    if is_generation_id(tail) {
        return Some(ParsedName::Generation {
            root,
            tenant,
            gid: tail,
        });
    }
    if let Some(rest) = tail.strip_prefix("seg/") {
        let slash = rest.find('/')?;
        let set = &rest[..slash];
        let idx = &rest[slash + 1..];
        if is_valid_set_id(set) && idx.len() == 5 && idx.bytes().all(|b| b.is_ascii_digit()) {
            return Some(ParsedName::Segment { root, tenant, set });
        }
        return None;
    }
    if let Some(piece) = tail.strip_prefix("art/") {
        let body = piece.strip_prefix("x_")?;
        if (1..=64).contains(&body.len())
            && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Some(ParsedName::Plan {
                root,
                tenant,
                piece,
            });
        }
    }
    None
}

fn cow_subslice<'a>(base: &Str<'a>, sub: &str) -> Str<'a> {
    if sub.is_empty() {
        return Cow::Borrowed("");
    }
    if let Cow::Borrowed(full) = base {
        let base_start = full.as_ptr() as usize;
        let base_end = base_start + full.len();
        let sub_start = sub.as_ptr() as usize;
        let sub_end = sub_start + sub.len();
        if sub_start >= base_start && sub_end <= base_end {
            let off = sub_start - base_start;
            return Cow::Borrowed(&full[off..off + sub.len()]);
        }
    }
    Cow::Owned(sub.to_owned())
}

fn parse_extent_record<'a>(
    sc: &mut Scanner<'a>,
    arena_idx: u16,
    arena: &mut Vec<u8>,
) -> Result<RecordExtent<'a>, Failure> {
    let mut seen = 0u32;
    let (
        mut id,
        mut seq,
        mut plain_offset,
        mut plain_size,
        mut cipher_size,
        mut media_header,
        mut key_mode,
        mut wrapped_file_key,
        mut plain_md5,
        mut plain_sha256,
        mut cipher_sha256,
    ) = (
        Cow::Borrowed(""),
        0,
        0,
        0,
        0,
        (0u32, 0u32),
        0,
        (0u32, 0u32),
        (0u32, 0u32),
        (0u32, 0u32),
        (0u32, 0u32),
    );
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"id" => {
            mark_field(&mut seen, 0)?;
            id = s.parse_str()?;
            Ok(())
        }
        b"seq" => {
            mark_field(&mut seen, 1)?;
            seq = s.parse_uint(32)?;
            Ok(())
        }
        b"plain_offset" => {
            mark_field(&mut seen, 2)?;
            plain_offset = s.parse_uint(64)?;
            Ok(())
        }
        b"plain_size" => {
            mark_field(&mut seen, 3)?;
            plain_size = s.parse_uint(64)?;
            Ok(())
        }
        b"cipher_size" => {
            mark_field(&mut seen, 4)?;
            cipher_size = s.parse_uint(64)?;
            Ok(())
        }
        b"media_header" => {
            mark_field(&mut seen, 5)?;
            media_header = s.parse_b64_into(arena, "extent media_header")?;
            Ok(())
        }
        b"key_mode" => {
            mark_field(&mut seen, 6)?;
            key_mode = s.parse_uint(8)?;
            Ok(())
        }
        b"wrapped_file_key" => {
            mark_field(&mut seen, 7)?;
            wrapped_file_key = s.parse_b64_into(arena, "extent wrapped_file_key")?;
            Ok(())
        }
        b"plain_md5" => {
            mark_field(&mut seen, 8)?;
            plain_md5 = s.parse_b64_into(arena, "extent plain_md5")?;
            Ok(())
        }
        b"plain_sha256" => {
            mark_field(&mut seen, 9)?;
            plain_sha256 = s.parse_b64_into(arena, "extent plain_sha256")?;
            Ok(())
        }
        b"cipher_sha256" => {
            mark_field(&mut seen, 10)?;
            cipher_sha256 = s.parse_b64_into(arena, "extent cipher_sha256")?;
            Ok(())
        }
        b"created_at" => {
            mark_field(&mut seen, 11)?;
            let _ = s.parse_safe_int()?;
            Ok(())
        }
        _ => Err(fail("extent fields are incomplete or unknown")),
    })?;
    require(seen == 0xfff, "extent fields are incomplete or unknown")?;
    Ok(RecordExtent {
        id,
        seq,
        plain_offset,
        plain_size,
        cipher_size,
        key_mode,
        arena: arena_idx,
        media_header,
        wrapped_file_key,
        plain_md5,
        plain_sha256,
        cipher_sha256,
    })
}

struct ParsedBucket<'a> {
    id: Str<'a>,
    owner: Str<'a>,
    name: Str<'a>,
    bdk_arena: u16,
    bdk_wrapped: BlobSpan,
    kek_version: i64,
    disposable: bool,
    created_at: i64,
}

fn parse_record_bucket<'a>(
    sc: &mut Scanner<'a>,
    arena_idx: u16,
    arena: &mut Vec<u8>,
) -> Result<ParsedBucket<'a>, Failure> {
    let mut seen = 0u32;
    let (
        mut id,
        mut owner,
        mut name,
        mut bdk_wrapped,
        mut kek_version,
        mut disposable,
        mut created_at,
    ) = (
        Cow::Borrowed(""),
        Cow::Borrowed(""),
        Cow::Borrowed(""),
        (0u32, 0u32),
        0,
        false,
        0,
    );
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"id" => {
            mark_field(&mut seen, 0)?;
            id = s.parse_str()?;
            Ok(())
        }
        b"owner" => {
            mark_field(&mut seen, 1)?;
            owner = s.parse_str()?;
            Ok(())
        }
        b"name" => {
            mark_field(&mut seen, 2)?;
            name = s.parse_str()?;
            Ok(())
        }
        b"bdk_wrapped" => {
            mark_field(&mut seen, 3)?;
            bdk_wrapped = s.parse_b64_into(arena, "record bucket bdk_wrapped")?;
            Ok(())
        }
        b"kek_version" => {
            mark_field(&mut seen, 4)?;
            kek_version = s.parse_uint(32)?;
            Ok(())
        }
        b"disposable" => {
            mark_field(&mut seen, 5)?;
            disposable = s.parse_bool()?;
            Ok(())
        }
        b"created_at" => {
            mark_field(&mut seen, 6)?;
            created_at = s.parse_safe_int()?;
            Ok(())
        }
        _ => Err(fail("record bucket fields are incomplete or unknown")),
    })?;
    require(
        seen == 0x7f,
        "record bucket fields are incomplete or unknown",
    )?;
    Ok(ParsedBucket {
        id,
        owner,
        name,
        bdk_arena: arena_idx,
        bdk_wrapped,
        kek_version,
        disposable,
        created_at,
    })
}

struct ParsedGen<'a> {
    id: Str<'a>,
    key: Str<'a>,
    size: i64,
    etag: Str<'a>,
    checksum_json: Option<Str<'a>>,
    content_json: Str<'a>,
    user_meta_json: Str<'a>,
    created_at: i64,
}

fn parse_record_gen<'a>(sc: &mut Scanner<'a>) -> Result<ParsedGen<'a>, Failure> {
    let mut seen = 0u32;
    let (
        mut id,
        mut key,
        mut size,
        mut etag,
        mut checksum_json,
        mut content_json,
        mut user_meta_json,
        mut created_at,
    ) = (
        Cow::Borrowed(""),
        Cow::Borrowed(""),
        0,
        Cow::Borrowed(""),
        None,
        Cow::Borrowed(""),
        Cow::Borrowed(""),
        0,
    );
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"id" => {
            mark_field(&mut seen, 0)?;
            id = s.parse_str()?;
            Ok(())
        }
        b"key" => {
            mark_field(&mut seen, 1)?;
            key = s.parse_str()?;
            Ok(())
        }
        b"size" => {
            mark_field(&mut seen, 2)?;
            size = s.parse_uint(64)?;
            Ok(())
        }
        b"etag" => {
            mark_field(&mut seen, 3)?;
            etag = s.parse_str()?;
            Ok(())
        }
        b"checksum_json" => {
            mark_field(&mut seen, 4)?;
            checksum_json = s.parse_opt_str()?;
            Ok(())
        }
        b"content_json" => {
            mark_field(&mut seen, 5)?;
            content_json = s.parse_str()?;
            Ok(())
        }
        b"user_meta_json" => {
            mark_field(&mut seen, 6)?;
            user_meta_json = s.parse_str()?;
            Ok(())
        }
        b"created_at" => {
            mark_field(&mut seen, 7)?;
            created_at = s.parse_safe_int()?;
            Ok(())
        }
        _ => Err(fail("record generation fields are incomplete or unknown")),
    })?;
    require(
        seen == 0xff,
        "record generation fields are incomplete or unknown",
    )?;
    Ok(ParsedGen {
        id,
        key,
        size,
        etag,
        checksum_json,
        content_json,
        user_meta_json,
        created_at,
    })
}

fn parse_segment_entry(sc: &mut Scanner<'_>) -> Result<SegmentEntry, Failure> {
    let mut seen = 0u32;
    let (mut seq, mut count, mut plain_offset, mut plain_size, mut sha) = (0, 0, 0, 0, Vec::new());
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"seq" => {
            mark_field(&mut seen, 0)?;
            seq = s.parse_uint(32)?;
            Ok(())
        }
        b"count" => {
            mark_field(&mut seen, 1)?;
            count = s.parse_uint(32)?;
            Ok(())
        }
        b"plain_offset" => {
            mark_field(&mut seen, 2)?;
            plain_offset = s.parse_uint(64)?;
            Ok(())
        }
        b"plain_size" => {
            mark_field(&mut seen, 3)?;
            plain_size = s.parse_uint(64)?;
            Ok(())
        }
        b"sha256" => {
            mark_field(&mut seen, 4)?;
            sha = s.parse_b64_vec("record segment sha256")?;
            Ok(())
        }
        _ => Err(fail("record segment fields are incomplete or unknown")),
    })?;
    require(
        seen == 0x1f,
        "record segment fields are incomplete or unknown",
    )?;
    require(sha.len() == 32, "format 2 head segments do not follow on")?;
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&sha);
    Ok(SegmentEntry {
        seq,
        count,
        plain_offset,
        plain_size,
        sha256,
    })
}

struct HeadInfo<'a> {
    root: Str<'a>,
    set: Str<'a>,
    entries: Vec<SegmentEntry>,
}

struct RawGenerationRecord<'a> {
    name: Str<'a>,
    tenant: Option<Str<'a>>,
    bucket: ParsedBucket<'a>,
    gen: ParsedGen<'a>,
    extents: Vec<RecordExtent<'a>>,
    head: Option<HeadInfo<'a>>,
}

fn parse_generation_body<'a>(
    sc: &mut Scanner<'a>,
    name: Str<'a>,
    root: Str<'a>,
    tenant: Option<Str<'a>>,
    arena_idx: u16,
    arena: &mut Vec<u8>,
) -> Result<RawGenerationRecord<'a>, Failure> {
    let mut seen = 0u32;
    let mut version: Option<i64> = None;
    let mut bucket: Option<ParsedBucket<'a>> = None;
    let mut gen: Option<ParsedGen<'a>> = None;
    let mut extents: Option<Vec<RecordExtent<'a>>> = None;
    let mut set_name: Option<Str<'a>> = None;
    let mut segments: Option<Vec<SegmentEntry>> = None;
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"v" => {
            mark_field(&mut seen, 0)?;
            version = Some(s.parse_uint(32)?);
            Ok(())
        }
        b"bucket" => {
            mark_field(&mut seen, 1)?;
            bucket = Some(parse_record_bucket(s, arena_idx, arena)?);
            Ok(())
        }
        b"generation" => {
            mark_field(&mut seen, 2)?;
            gen = Some(parse_record_gen(s)?);
            Ok(())
        }
        b"extents" => {
            mark_field(&mut seen, 3)?;
            let mut list = Vec::with_capacity(2);
            s.parse_array(|es| {
                list.push(parse_extent_record(es, arena_idx, arena)?);
                Ok(())
            })?;
            extents = Some(list);
            Ok(())
        }
        b"set" => {
            mark_field(&mut seen, 4)?;
            set_name = Some(s.parse_str()?);
            Ok(())
        }
        b"segments" => {
            mark_field(&mut seen, 5)?;
            let mut list = Vec::new();
            s.parse_array(|es| {
                list.push(parse_segment_entry(es)?);
                Ok(())
            })?;
            segments = Some(list);
            Ok(())
        }
        _ => Err(fail("unsupported generation record")),
    })?;

    let v = version.ok_or_else(|| fail("unsupported generation record"))?;
    let bucket = bucket.ok_or_else(|| fail("unsupported generation record"))?;
    let gen = gen.ok_or_else(|| fail("unsupported generation record"))?;

    if v == 1 {
        require(seen == 0b001111, "unsupported generation record")?;
        Ok(RawGenerationRecord {
            name,
            tenant,
            bucket,
            gen,
            extents: extents.unwrap_or_default(),
            head: None,
        })
    } else if v == 2 {
        require(
            seen == 0b110111,
            "format 2 head fields are incomplete or unknown",
        )?;
        let set = set_name.ok_or_else(|| fail("format 2 head has no segment set"))?;
        let entries = segments.unwrap_or_default();
        require(
            is_valid_set_id(&set),
            "format 2 head has bad segment set id",
        )?;
        require(
            !entries.is_empty() && entries.len() <= RECORD_SEGMENTS_MAX,
            "format 2 head segments do not follow on",
        )?;
        let mut next_seq = 0i64;
        let mut next_offset = 0i64;
        for entry in &entries {
            require(
                entry.count >= 1 && entry.seq == next_seq && entry.plain_offset == next_offset,
                "format 2 head segments do not follow on",
            )?;
            next_seq += entry.count;
            next_offset += entry.plain_size;
            require(
                next_seq < 1 << 32,
                "format 2 head extent count overflows u32",
            )?;
        }
        require(
            next_offset == gen.size,
            "format 2 head segments do not follow on",
        )?;
        Ok(RawGenerationRecord {
            name,
            tenant,
            bucket,
            gen,
            extents: Vec::new(),
            head: Some(HeadInfo { root, set, entries }),
        })
    } else {
        Err(fail("unsupported generation record"))
    }
}

#[inline]
pub fn feed_check(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

#[inline]
pub fn feed_check_buf(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

pub fn packed_check(packed: &[u8]) -> Option<[u8; 16]> {
    let at = match packed.first().copied() {
        Some(1) => 25,
        Some(2) => 1,
        _ => return None,
    };
    let slice = packed.get(at..at + 16)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(slice);
    Some(out)
}

fn parse_plan_articles_streaming<'a>(
    sc: &mut Scanner<'a>,
    hash_buf: &mut Vec<u8>,
    scratch: &mut Vec<u8>,
) -> Result<(), Failure> {
    let mut expected_idx = 0i64;
    sc.parse_array(|as_| {
        let mut aseen = 0u32;
        scratch.clear();
        let (
            mut idx,
            mut message_id,
            mut newsgroup,
            mut headers,
            mut cipher_offset,
            mut cipher_len,
            mut payload_sha256,
            mut yenc_name,
        ) = (
            0,
            Cow::Borrowed(""),
            Cow::Borrowed(""),
            (0u32, 0u32),
            0,
            0,
            (0u32, 0u32),
            None,
        );
        as_.parse_object_bytes(|ak, av| match ak.as_ref() {
            b"idx" => {
                mark_field(&mut aseen, 0)?;
                idx = av.parse_uint(32)?;
                Ok(())
            }
            b"message_id" => {
                mark_field(&mut aseen, 1)?;
                message_id = av.parse_str()?;
                Ok(())
            }
            b"newsgroup" => {
                mark_field(&mut aseen, 2)?;
                newsgroup = av.parse_str()?;
                Ok(())
            }
            b"headers" => {
                mark_field(&mut aseen, 3)?;
                headers = av.parse_b64_into(scratch, "plan article headers")?;
                Ok(())
            }
            b"cipher_offset" => {
                mark_field(&mut aseen, 4)?;
                cipher_offset = av.parse_uint(64)?;
                Ok(())
            }
            b"cipher_len" => {
                mark_field(&mut aseen, 5)?;
                cipher_len = av.parse_uint(64)?;
                Ok(())
            }
            b"payload_sha256" => {
                mark_field(&mut aseen, 6)?;
                payload_sha256 = av.parse_b64_into(scratch, "plan article payload_sha256")?;
                Ok(())
            }
            b"yenc_name" => {
                mark_field(&mut aseen, 7)?;
                yenc_name = av.parse_opt_str()?;
                Ok(())
            }
            _ => Err(fail("plan article fields are incomplete or unknown")),
        })?;
        require(
            (aseen & 0x7f) == 0x7f,
            "plan article fields are incomplete or unknown",
        )?;
        require(
            idx == expected_idx,
            "plan record is not version 1 with its articles in order",
        )?;
        expected_idx += 1;
        let hdr = &scratch[headers.0 as usize..(headers.0 + headers.1) as usize];
        let psha =
            &scratch[payload_sha256.0 as usize..(payload_sha256.0 + payload_sha256.1) as usize];
        feed_check_buf(hash_buf, message_id.as_bytes());
        feed_check_buf(hash_buf, newsgroup.as_bytes());
        feed_check_buf(hash_buf, hdr);
        feed_check_buf(hash_buf, yenc_name.as_deref().unwrap_or("").as_bytes());
        feed_check_buf(hash_buf, psha);
        feed_check_buf(hash_buf, &(cipher_offset as u64).to_be_bytes());
        feed_check_buf(hash_buf, &(cipher_len as u64).to_be_bytes());
        Ok(())
    })
}

fn parse_plan_body<'a>(
    line: &'a [u8],
    sc: &mut Scanner<'a>,
    name: Str<'a>,
    tenant: Option<Str<'a>>,
    piece: Str<'a>,
    scratch: &mut Vec<u8>,
    hash_buf: &mut Vec<u8>,
) -> Result<PlanRecord<'a>, Failure> {
    let mut seen = 0u32;
    let mut v = 0i64;
    let mut extent_id: Option<Str<'a>> = None;
    let mut plan_rev = 0i64;
    let mut has_eid = false;
    let mut deferred_articles: Option<&'a [u8]> = None;
    let mut packed_raw: Option<Vec<u8>> = None;
    let mut parity_raw: Option<Vec<u8>> = None;

    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"v" => {
            mark_field(&mut seen, 0)?;
            v = s.parse_uint(32)?;
            Ok(())
        }
        b"extent_id" => {
            mark_field(&mut seen, 1)?;
            let eid = s.parse_str()?;
            hash_buf.clear();
            hash_buf.extend_from_slice(b"velmora article plan v1 check");
            feed_check_buf(hash_buf, eid.as_bytes());
            has_eid = true;
            extent_id = Some(eid);
            Ok(())
        }
        b"plan_rev" => {
            mark_field(&mut seen, 2)?;
            plan_rev = s.parse_uint(32)?;
            Ok(())
        }
        b"articles" => {
            mark_field(&mut seen, 3)?;
            if has_eid {
                parse_plan_articles_streaming(s, hash_buf, scratch)?;
            } else {
                deferred_articles = Some(capture_raw_json(line, s)?);
            }
            Ok(())
        }
        b"packed" => {
            mark_field(&mut seen, 4)?;
            packed_raw = Some(s.parse_b64_vec("plan packed")?);
            Ok(())
        }
        b"parity" => {
            mark_field(&mut seen, 5)?;
            parity_raw = Some(s.parse_b64_vec("plan parity")?);
            Ok(())
        }
        _ => Err(fail("plan record fields are incomplete or unknown")),
    })?;

    require(
        (seen & 0x0f) == 0x0f,
        "plan record fields are incomplete or unknown",
    )?;
    require(
        v == 1,
        "plan record is not version 1 with its articles in order",
    )?;
    let eid = extent_id.ok_or_else(|| fail("plan record missing extent_id"))?;
    if let Some(raw_arts) = deferred_articles {
        let mut asc = Scanner::new(raw_arts);
        parse_plan_articles_streaming(&mut asc, hash_buf, scratch)?;
        asc.finish()?;
    }
    let full = Sha256::digest(&*hash_buf);
    let mut check = [0u8; 16];
    check.copy_from_slice(&full[..16]);

    let (packed, own_matches) = match packed_raw {
        None => (DigestBlob::Absent, true),
        // Python counts an empty form as one that fails its own check too.
        Some(ref bytes) if bytes.is_empty() => (DigestBlob::EmptyBytes, false),
        Some(ref bytes) => {
            let own = packed_check(bytes);
            let ok = own.is_none_or(|c| c == check);
            let digest: [u8; 32] = Sha256::digest(bytes).into();
            (DigestBlob::Sha256(digest), ok)
        }
    };
    let parity = match parity_raw {
        None => DigestBlob::Absent,
        Some(ref bytes) if bytes.is_empty() => DigestBlob::EmptyBytes,
        Some(ref bytes) => DigestBlob::Sha256(Sha256::digest(bytes).into()),
    };

    Ok(PlanRecord {
        name,
        tenant,
        piece,
        extent_id: eid,
        rev: plan_rev,
        check,
        packed,
        parity,
        own_matches,
    })
}

fn parse_segment_body<'a>(
    sc: &mut Scanner<'a>,
    sha256: [u8; 32],
    arena_idx: u16,
    arena: &mut Vec<u8>,
) -> Result<SegmentRecord<'a>, Failure> {
    if sc.peek() == Some(b'n') {
        sc.parse_null()?;
        return Err(fail(
            "segment is sealed and not opened: its contents cannot be checked",
        ));
    }
    let mut seen = 0u32;
    let (mut v, mut set, mut index, mut extents) =
        (0, Cow::Borrowed(""), 0, Vec::with_capacity(4096));
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"v" => {
            mark_field(&mut seen, 0)?;
            v = s.parse_uint(32)?;
            Ok(())
        }
        b"set" => {
            mark_field(&mut seen, 1)?;
            set = s.parse_str()?;
            Ok(())
        }
        b"index" => {
            mark_field(&mut seen, 2)?;
            index = s.parse_uint(32)?;
            Ok(())
        }
        b"extents" => {
            mark_field(&mut seen, 3)?;
            s.parse_array(|es| {
                extents.push(parse_extent_record(es, arena_idx, arena)?);
                Ok(())
            })
        }
        _ => Err(fail("segment fields are incomplete or unknown")),
    })?;
    require(seen == 0x0f, "segment fields are incomplete or unknown")?;
    Ok(SegmentRecord {
        sha256,
        v,
        set,
        index,
        extents,
    })
}

fn parse_tombstone_body<'a>(
    sc: &mut Scanner<'a>,
    name: Str<'a>,
    tenant: Option<Str<'a>>,
) -> Result<TombstoneRecord<'a>, Failure> {
    let mut tseen = 0u32;
    let (mut v, mut id, mut bucket_id, mut key, mut at) = (
        0,
        Cow::Borrowed(""),
        Cow::Borrowed(""),
        Cow::Borrowed(""),
        0,
    );
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"v" => {
            mark_field(&mut tseen, 0)?;
            v = s.parse_uint(32)?;
            Ok(())
        }
        b"id" => {
            mark_field(&mut tseen, 1)?;
            id = s.parse_str()?;
            Ok(())
        }
        b"bucket_id" => {
            mark_field(&mut tseen, 2)?;
            bucket_id = s.parse_str()?;
            Ok(())
        }
        b"key" => {
            mark_field(&mut tseen, 3)?;
            key = s.parse_str()?;
            Ok(())
        }
        b"deleted_at" => {
            mark_field(&mut tseen, 4)?;
            at = s.parse_safe_int()?;
            Ok(())
        }
        b"generation" => {
            mark_field(&mut tseen, 5)?;
            require(
                is_generation_id(&s.parse_str()?),
                "held tombstone generation is invalid",
            )
        }
        b"void" => {
            mark_field(&mut tseen, 6)?;
            s.parse_bool()?;
            Ok(())
        }
        _ => Err(fail("tombstone fields are incomplete or unknown")),
    })?;
    let held = v == 2;
    require(
        tseen == if held { 0x7f } else { 0x1f },
        "tombstone fields are incomplete or unknown",
    )?;
    require(held || v == 1, "unsupported tombstone version")?;
    Ok(TombstoneRecord {
        name,
        tenant,
        id,
        bucket_id,
        key,
        at,
        held,
    })
}

fn parse_revocation_body<'a>(
    sc: &mut Scanner<'a>,
    name: Str<'a>,
    key: Str<'a>,
) -> Result<RevocationRecord<'a>, Failure> {
    let mut rseen = 0u32;
    let (mut v, mut akid, mut at) = (0, Cow::Borrowed(""), 0);
    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"v" => {
            mark_field(&mut rseen, 0)?;
            v = s.parse_uint(32)?;
            Ok(())
        }
        b"access_key_id" => {
            mark_field(&mut rseen, 1)?;
            akid = s.parse_str()?;
            Ok(())
        }
        b"revoked_at" => {
            mark_field(&mut rseen, 2)?;
            at = s.parse_safe_int()?;
            Ok(())
        }
        _ => Err(fail("revocation record fields are incomplete or unknown")),
    })?;
    require(
        rseen == 0x07,
        "revocation record fields are incomplete or unknown",
    )?;
    require(v == 1, "unsupported revocation record")?;
    Ok(RevocationRecord {
        name,
        key,
        access_key_id: akid,
        revoked_at_ms: at,
    })
}

#[derive(Default)]
struct RecordChunk<'a> {
    first_name: Option<Str<'a>>,
    last_name: Option<Str<'a>>,
    inline_gens: Vec<(Str<'a>, GenerationRecord<'a>)>,
    raw_heads: Vec<(Str<'a>, RawGenerationRecord<'a>)>,
    tombstones: Vec<(Str<'a>, TombstoneRecord<'a>)>,
    plans: Vec<PlanRecord<'a>>,
    revocations: Vec<RevocationRecord<'a>>,
    segments: Vec<(Str<'a>, SegmentRecord<'a>)>,
    arena: Vec<u8>,
}

enum OwnedNameKind<'a> {
    Revocation(Str<'a>),
    Generation {
        root: Str<'a>,
        tenant: Option<Str<'a>>,
        gid: Str<'a>,
    },
    Tombstone {
        tenant: Option<Str<'a>>,
        tid: Str<'a>,
    },
    Segment,
    Plan {
        tenant: Option<Str<'a>>,
        piece: Str<'a>,
    },
}

fn classify_name<'a>(name: &Str<'a>) -> Result<OwnedNameKind<'a>, Failure> {
    let parsed = parse_record_name(name).ok_or_else(|| {
        fail("record name is not a generation, tombstone, segment, plan or revocation record")
    })?;
    Ok(match parsed {
        ParsedName::Revocation(ak) => OwnedNameKind::Revocation(cow_subslice(name, ak)),
        ParsedName::Generation { root, tenant, gid } => OwnedNameKind::Generation {
            root: cow_subslice(name, root),
            tenant: tenant.map(|t| cow_subslice(name, t)),
            gid: cow_subslice(name, gid),
        },
        ParsedName::Tombstone { tenant, tid, .. } => OwnedNameKind::Tombstone {
            tenant: tenant.map(|t| cow_subslice(name, t)),
            tid: cow_subslice(name, tid),
        },
        ParsedName::Segment { .. } => OwnedNameKind::Segment,
        ParsedName::Plan { tenant, piece, .. } => OwnedNameKind::Plan {
            tenant: tenant.map(|t| cow_subslice(name, t)),
            piece: cow_subslice(name, piece),
        },
    })
}

fn parse_record_line_into<'a>(
    line: &'a [u8],
    allow_v2_kinds: bool,
    arena_idx: u16,
    out: &mut RecordChunk<'a>,
    scratch: &mut Vec<u8>,
    hash_buf: &mut Vec<u8>,
) -> Result<(), Failure> {
    let mut sc = Scanner::new(line);
    let mut seen = 0u32;
    let mut name: Option<Str<'a>> = None;
    let mut name_kind: Option<OwnedNameKind<'a>> = None;
    let mut sealed_sha: Option<[u8; 32]> = None;
    let mut sealed_b64_late: Option<Str<'a>> = None;
    let mut deferred_record: Option<&'a [u8]> = None;

    let mut parsed_gen: Option<RawGenerationRecord<'a>> = None;
    let mut parsed_tomb: Option<TombstoneRecord<'a>> = None;
    let mut parsed_plan: Option<PlanRecord<'a>> = None;
    let mut parsed_rev: Option<RevocationRecord<'a>> = None;
    let mut parsed_seg: Option<SegmentRecord<'a>> = None;

    sc.parse_object_bytes(|k, s| match k.as_ref() {
        b"name" => {
            mark_field(&mut seen, 0)?;
            let n = s.parse_str()?;
            name_kind = Some(classify_name(&n)?);
            name = Some(n);
            Ok(())
        }
        b"sealed" => {
            mark_field(&mut seen, 2)?;
            if matches!(name_kind, Some(OwnedNameKind::Segment) | None) {
                sealed_sha = Some(s.parse_b64_sha256("segment sealed")?);
            } else {
                sealed_b64_late = Some(s.parse_str()?);
            }
            Ok(())
        }
        b"record" => {
            mark_field(&mut seen, 1)?;
            match name_kind {
                Some(OwnedNameKind::Generation {
                    ref root,
                    ref tenant,
                    ..
                }) => {
                    let n = name.clone().unwrap_or(Cow::Borrowed(""));
                    parsed_gen = Some(parse_generation_body(
                        s,
                        n,
                        root.clone(),
                        tenant.clone(),
                        arena_idx,
                        &mut out.arena,
                    )?);
                }
                Some(OwnedNameKind::Tombstone { ref tenant, .. }) => {
                    let n = name.clone().unwrap_or(Cow::Borrowed(""));
                    parsed_tomb = Some(parse_tombstone_body(s, n, tenant.clone())?);
                }
                Some(OwnedNameKind::Plan {
                    ref tenant,
                    ref piece,
                }) => {
                    require(
                        allow_v2_kinds,
                        "records: listing format holds no plan records",
                    )?;
                    let n = name.clone().unwrap_or(Cow::Borrowed(""));
                    parsed_plan = Some(parse_plan_body(
                        line,
                        s,
                        n,
                        tenant.clone(),
                        piece.clone(),
                        scratch,
                        hash_buf,
                    )?);
                }
                Some(OwnedNameKind::Revocation(ref ak)) => {
                    require(
                        allow_v2_kinds,
                        "records: listing format holds no revocation records",
                    )?;
                    let n = name.clone().unwrap_or(Cow::Borrowed(""));
                    parsed_rev = Some(parse_revocation_body(s, n, ak.clone())?);
                }
                Some(OwnedNameKind::Segment) => {
                    let sha = sealed_sha.unwrap_or([0u8; 32]);
                    parsed_seg = Some(parse_segment_body(s, sha, arena_idx, &mut out.arena)?);
                }
                None => {
                    deferred_record = Some(capture_raw_json(line, s)?);
                }
            }
            Ok(())
        }
        b"end" => Err(fail("records: data after the closing count row")),
        _ => Err(fail("records entry has unknown field")),
    })?;
    sc.finish()?;

    let name_str = name.ok_or_else(|| fail("records entry missing name"))?;
    let nk = name_kind.ok_or_else(|| fail("records entry missing name"))?;

    if let Some(ref prev) = out.last_name {
        if name_str.as_ref() == prev.as_ref() {
            return Err(fail("records list a record name twice"));
        }
        require(
            name_str.as_bytes() > prev.as_bytes(),
            "records: record names are out of listing order",
        )?;
    } else {
        out.first_name = Some(name_str.clone());
    }
    out.last_name = Some(name_str.clone());

    match nk {
        OwnedNameKind::Segment => {
            require(
                seen == 0b111,
                "segment entry must be name, sealed and record",
            )?;
            let sha = match sealed_sha {
                Some(s) => s,
                None => {
                    let sb = sealed_b64_late.ok_or_else(|| fail("missing segment sealed"))?;
                    sha256_b64_streaming(sb.as_bytes(), "segment sealed")?
                }
            };
            let mut seg = match parsed_seg {
                Some(s) => s,
                None => {
                    let mut rs =
                        Scanner::new(deferred_record.ok_or_else(|| fail("missing record"))?);
                    let s = parse_segment_body(&mut rs, sha, arena_idx, &mut out.arena)?;
                    rs.finish()?;
                    s
                }
            };
            seg.sha256 = sha;
            out.segments.push((name_str, seg));
        }
        OwnedNameKind::Revocation(ak) => {
            require(
                allow_v2_kinds,
                "records: listing format holds no revocation records",
            )?;
            require(seen == 0b011, "records entry must be name and record")?;
            let rec = match parsed_rev {
                Some(r) => r,
                None => {
                    let mut rs =
                        Scanner::new(deferred_record.ok_or_else(|| fail("missing record"))?);
                    let r = parse_revocation_body(&mut rs, name_str, ak)?;
                    rs.finish()?;
                    r
                }
            };
            out.revocations.push(rec);
        }
        OwnedNameKind::Plan { tenant, piece } => {
            require(
                allow_v2_kinds,
                "records: listing format holds no plan records",
            )?;
            require(seen == 0b011, "records entry must be name and record")?;
            let rec = match parsed_plan {
                Some(r) => r,
                None => {
                    let raw = deferred_record.ok_or_else(|| fail("missing record"))?;
                    let mut rs = Scanner::new(raw);
                    let r =
                        parse_plan_body(raw, &mut rs, name_str, tenant, piece, scratch, hash_buf)?;
                    rs.finish()?;
                    r
                }
            };
            out.plans.push(rec);
        }
        OwnedNameKind::Tombstone { tenant, tid } => {
            require(seen == 0b011, "records entry must be name and record")?;
            let rec = match parsed_tomb {
                Some(r) => r,
                None => {
                    let mut rs =
                        Scanner::new(deferred_record.ok_or_else(|| fail("missing record"))?);
                    let r = parse_tombstone_body(&mut rs, name_str, tenant)?;
                    rs.finish()?;
                    r
                }
            };
            out.tombstones.push((tid, rec));
        }
        OwnedNameKind::Generation { root, tenant, gid } => {
            require(seen == 0b011, "records entry must be name and record")?;
            let rec = match parsed_gen {
                Some(r) => r,
                None => {
                    let mut rs =
                        Scanner::new(deferred_record.ok_or_else(|| fail("missing record"))?);
                    let r = parse_generation_body(
                        &mut rs,
                        name_str,
                        root,
                        tenant,
                        arena_idx,
                        &mut out.arena,
                    )?;
                    rs.finish()?;
                    r
                }
            };
            if rec.head.is_some() {
                out.raw_heads.push((gid, rec));
            } else {
                out.inline_gens
                    .push((gid, summarize_inline_generation(rec)));
            }
        }
    }
    Ok(())
}

fn segment_name(head: &HeadInfo<'_>, index: usize) -> String {
    format!("{}seg/{}/{:05}", head.root, head.set, index)
}

fn summarize_inline_generation<'a>(raw: RawGenerationRecord<'a>) -> GenerationRecord<'a> {
    let mut covered = raw.bucket.bdk_wrapped.1 as usize == WRAPPED && raw.bucket.kek_version >= 1;
    let mut already_sorted = true;
    let mut prev_key: Option<(i64, &str, i64, i64)> = None;
    for e in &raw.extents {
        covered &= e.key_mode == 1 && e.wrapped_file_key.1 as usize == WRAPPED;
        let cur_key = (e.seq, e.id.as_ref(), e.plain_offset, e.plain_size);
        if let Some(pk) = prev_key {
            if cur_key < pk {
                already_sorted = false;
            }
        }
        prev_key = Some(cur_key);
    }
    let sorted_override = if already_sorted {
        None
    } else {
        let mut sorted: Vec<(i64, Str<'a>, i64, i64)> = raw
            .extents
            .iter()
            .map(|e| (e.seq, e.id.clone(), e.plain_offset, e.plain_size))
            .collect();
        sorted.sort();
        Some(sorted)
    };
    GenerationRecord {
        name: raw.name,
        tenant: raw.tenant,
        ident: (raw.bucket.owner, raw.bucket.name, raw.gen.key, raw.gen.id),
        bucket_id: raw.bucket.id,
        bucket_key_arena: raw.bucket.bdk_arena,
        bucket_key: raw.bucket.bdk_wrapped,
        bucket_kek_version: raw.bucket.kek_version,
        bucket_disposable: raw.bucket.disposable,
        bucket_at: raw.bucket.created_at,
        size: raw.gen.size,
        etag: raw.gen.etag,
        at: raw.gen.created_at,
        extents: GenExtents::Inline {
            extents: raw.extents,
            sorted_override,
        },
        content_json: raw.gen.content_json,
        user_meta_json: raw.gen.user_meta_json,
        checksum_json: raw.gen.checksum_json,
        key_covered: covered,
        unreadable: BTreeMap::new(),
    }
}

fn summarize_generation<'a>(
    raw: RawGenerationRecord<'a>,
    segments: &[SegmentRecord<'a>],
    seg_lookup: &FxHashMap<&str, usize>,
) -> GenerationRecord<'a> {
    let mut unreadable: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut covered = raw.bucket.bdk_wrapped.1 as usize == WRAPPED && raw.bucket.kek_version >= 1;

    let extents = if let Some(head) = raw.head {
        let mut seg_indices = Vec::with_capacity(head.entries.len());
        let mut total_extents = 0usize;
        let mut already_sorted = true;
        let mut prev_key: Option<(i64, &str, i64, i64)> = None;

        for (index, entry) in head.entries.iter().enumerate() {
            let sname = segment_name(&head, index);
            let Some(&sidx) = seg_lookup.get(sname.as_str()) else {
                *unreadable.entry("missing").or_insert(0) += 1;
                continue;
            };
            seg_indices.push(sidx);
            let seg = &segments[sidx];
            total_extents += seg.extents.len();
            let mut offset = entry.plain_offset;
            let mut run = true;
            let mut digests_ok = true;
            for (seq, e) in (entry.seq..).zip(&seg.extents) {
                run &= e.seq == seq && e.plain_offset == offset;
                offset += e.plain_size;
                digests_ok &=
                    e.plain_md5.1 == 16 && e.plain_sha256.1 == 32 && e.cipher_sha256.1 == 32;
                covered &= e.key_mode == 1 && e.wrapped_file_key.1 as usize == WRAPPED;
                let cur_key = (e.seq, e.id.as_ref(), e.plain_offset, e.plain_size);
                if let Some(pk) = prev_key {
                    if cur_key < pk {
                        already_sorted = false;
                    }
                }
                prev_key = Some(cur_key);
            }
            if seg.sha256 != entry.sha256 {
                *unreadable.entry("digest").or_insert(0) += 1;
            }
            if seg.v != 2 {
                *unreadable.entry("version").or_insert(0) += 1;
            }
            if seg.set != head.set {
                *unreadable.entry("set").or_insert(0) += 1;
            }
            if seg.index != index as i64 {
                *unreadable.entry("index").or_insert(0) += 1;
            }
            if seg.extents.len() as i64 != entry.count {
                *unreadable.entry("count").or_insert(0) += 1;
            }
            if !run {
                *unreadable.entry("run").or_insert(0) += 1;
            }
            if !digests_ok {
                *unreadable.entry("digests").or_insert(0) += 1;
            }
            if offset - entry.plain_offset != entry.plain_size {
                *unreadable.entry("size").or_insert(0) += 1;
            }
        }

        let sorted_override = if already_sorted {
            None
        } else {
            let mut sorted = Vec::with_capacity(total_extents);
            for &sidx in &seg_indices {
                for e in &segments[sidx].extents {
                    sorted.push((e.seq, e.id.clone(), e.plain_offset, e.plain_size));
                }
            }
            sorted.sort();
            Some(sorted)
        };
        GenExtents::Segments {
            seg_indices,
            total_extents,
            sorted_override,
        }
    } else {
        let mut already_sorted = true;
        let mut prev_key: Option<(i64, &str, i64, i64)> = None;
        for e in &raw.extents {
            covered &= e.key_mode == 1 && e.wrapped_file_key.1 as usize == WRAPPED;
            let cur_key = (e.seq, e.id.as_ref(), e.plain_offset, e.plain_size);
            if let Some(pk) = prev_key {
                if cur_key < pk {
                    already_sorted = false;
                }
            }
            prev_key = Some(cur_key);
        }
        let sorted_override = if already_sorted {
            None
        } else {
            let mut sorted: Vec<(i64, Str<'a>, i64, i64)> = raw
                .extents
                .iter()
                .map(|e| (e.seq, e.id.clone(), e.plain_offset, e.plain_size))
                .collect();
            sorted.sort();
            Some(sorted)
        };
        GenExtents::Inline {
            extents: raw.extents,
            sorted_override,
        }
    };

    GenerationRecord {
        name: raw.name,
        tenant: raw.tenant,
        ident: (raw.bucket.owner, raw.bucket.name, raw.gen.key, raw.gen.id),
        bucket_id: raw.bucket.id,
        bucket_key_arena: raw.bucket.bdk_arena,
        bucket_key: raw.bucket.bdk_wrapped,
        bucket_kek_version: raw.bucket.kek_version,
        bucket_disposable: raw.bucket.disposable,
        bucket_at: raw.bucket.created_at,
        size: raw.gen.size,
        etag: raw.gen.etag,
        at: raw.gen.created_at,
        extents,
        content_json: raw.gen.content_json,
        user_meta_json: raw.gen.user_meta_json,
        checksum_json: raw.gen.checksum_json,
        key_covered: unreadable.is_empty() && covered,
        unreadable,
    }
}

const REC_COUNTS_V1: [&str; 3] = ["generation", "tombstone", "segment"];
const REC_COUNTS_V2: [&str; 5] = ["generation", "tombstone", "segment", "plan", "revocation"];

pub fn read_records<'a>(data: &'a [u8]) -> Result<(RecordsData<'a>, i64), Failure> {
    let (first, body, last) = split_header_body_footer(data)
        .map_err(|_| fail("records listing is empty or has no closing count row"))?;
    let (fmt, cutoff) = parse_header_line(first, &[RECORDS_FORMAT_1, RECORDS_FORMAT_2], "records")?;
    let is_v2 = fmt == RECORDS_FORMAT_2;
    let allowed: &[&str] = if is_v2 {
        &REC_COUNTS_V2
    } else {
        &REC_COUNTS_V1
    };
    let end = parse_end_counts(last, allowed, "records")?;

    let chunks = split_newline_chunks(body, rayon::current_num_threads() * 8);
    let parse_chunk = |(idx, chunk): (usize, &'a [u8])| -> Result<RecordChunk<'a>, Failure> {
        let mut out = RecordChunk {
            arena: Vec::with_capacity(chunk.len() / 3),
            ..RecordChunk::default()
        };
        let mut scratch = Vec::with_capacity(256);
        let mut hash_buf = Vec::with_capacity(4096);
        let arena_idx = u16::try_from(idx).map_err(|_| fail("too many record chunks"))?;
        let mut start = 0usize;
        while start < chunk.len() {
            let nl = memchr::memchr(b'\n', &chunk[start..])
                .map(|i| start + i)
                .unwrap_or(chunk.len());
            let line = json_line(&chunk[start..nl])?;
            start = nl + 1;
            if !line.is_empty() {
                parse_record_line_into(
                    line,
                    is_v2,
                    arena_idx,
                    &mut out,
                    &mut scratch,
                    &mut hash_buf,
                )?;
            }
        }
        Ok(out)
    };

    let partials: Vec<RecordChunk<'a>> = if chunks.len() > 1 {
        chunks
            .into_par_iter()
            .enumerate()
            .map(parse_chunk)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        chunks
            .into_iter()
            .enumerate()
            .map(parse_chunk)
            .collect::<Result<Vec<_>, _>>()?
    };

    let mut prev_last: Option<Str<'a>> = None;
    for ch in &partials {
        if let Some(ref first_n) = ch.first_name {
            if let Some(ref prev) = prev_last {
                if first_n.as_ref() == prev.as_ref() {
                    return Err(fail("records list a record name twice"));
                }
                require(
                    first_n.as_bytes() > prev.as_bytes(),
                    "records: record names are out of listing order",
                )?;
            }
            prev_last = ch.last_name.clone();
        }
    }

    let mut gens: Vec<(Str<'a>, GenerationRecord<'a>)> =
        Vec::with_capacity(end["generation"].min(ROWS_HINT));
    let mut gen_idx: FxHashMap<Str<'a>, u32> = FxHashMap::default();
    gen_idx.reserve(end["generation"].min(ROWS_HINT));
    let mut raw_heads: Vec<(Str<'a>, RawGenerationRecord<'a>)> = Vec::new();
    let mut tombstones: FxHashMap<Str<'a>, TombstoneRecord<'a>> = FxHashMap::default();
    tombstones.reserve(end["tombstone"].min(ROWS_HINT));
    let mut segments: Vec<SegmentRecord<'a>> = Vec::with_capacity(end["segment"].min(ROWS_HINT));
    let mut segment_names: Vec<Str<'a>> = Vec::with_capacity(end["segment"].min(ROWS_HINT));
    let mut plans: Option<Vec<PlanRecord<'a>>> = if is_v2 {
        Some(Vec::with_capacity(end["plan"].min(ROWS_HINT)))
    } else {
        None
    };
    let mut revocations: Option<Vec<RevocationRecord<'a>>> = if is_v2 {
        Some(Vec::with_capacity(end["revocation"].min(ROWS_HINT)))
    } else {
        None
    };

    let mut arenas: Vec<Vec<u8>> = Vec::with_capacity(partials.len());
    let mut count_gen = 0usize;
    let mut count_tomb = 0usize;
    let mut count_seg = 0usize;
    let mut count_plan = 0usize;
    let mut count_rev = 0usize;

    for mut ch in partials {
        arenas.push(ch.arena);
        count_gen += ch.inline_gens.len() + ch.raw_heads.len();
        count_tomb += ch.tombstones.len();
        count_seg += ch.segments.len();
        count_plan += ch.plans.len();
        count_rev += ch.revocations.len();

        let base = gens.len();
        for (i, (gid, _)) in ch.inline_gens.iter().enumerate() {
            if gen_idx.insert(gid.clone(), (base + i) as u32).is_some() {
                return Err(fail("records list the same generation twice"));
            }
        }
        gens.append(&mut ch.inline_gens);
        raw_heads.extend(ch.raw_heads);
        for (tid, rec) in ch.tombstones {
            if tombstones.insert(tid, rec).is_some() {
                return Err(fail("records list the same tombstone twice"));
            }
        }
        for (sname, seg) in ch.segments {
            segment_names.push(sname);
            segments.push(seg);
        }
        if let Some(ref mut pv) = plans {
            pv.append(&mut ch.plans);
        }
        if let Some(ref mut rv) = revocations {
            rv.append(&mut ch.revocations);
        }
    }

    require(
        count_gen == end["generation"],
        "records: generation count mismatch",
    )?;
    require(
        count_tomb == end["tombstone"],
        "records: tombstone count mismatch",
    )?;
    require(
        count_seg == end["segment"],
        "records: segment count mismatch",
    )?;
    if is_v2 {
        require(count_plan == end["plan"], "records: plan count mismatch")?;
        require(
            count_rev == end["revocation"],
            "records: revocation count mismatch",
        )?;
    }

    let mut seg_lookup: FxHashMap<&str, usize> = FxHashMap::default();
    if !segments.is_empty() {
        seg_lookup.reserve(segments.len());
        for (idx, sname) in segment_names.iter().enumerate() {
            seg_lookup.insert(sname.as_ref(), idx);
        }
    }

    let mut named: FxHashSet<String> = FxHashSet::default();
    for (_, raw) in &raw_heads {
        if let Some(ref head) = raw.head {
            for index in 0..head.entries.len() {
                named.insert(segment_name(head, index));
            }
        }
    }

    let headless_segments: Vec<i64> = segment_names
        .iter()
        .enumerate()
        .filter(|(_, name)| !named.contains(name.as_ref()))
        .map(|(idx, _)| segments[idx].extents.iter().map(|e| e.plain_size).sum())
        .collect();

    for (gid, r) in raw_heads {
        let rec = summarize_generation(r, &segments, &seg_lookup);
        let idx = gens.len() as u32;
        if gen_idx.insert(gid.clone(), idx).is_some() {
            return Err(fail("records list the same generation twice"));
        }
        gens.push((gid, rec));
    }

    let lacks = if is_v2 {
        Vec::new()
    } else {
        vec!["plan", "revocation"]
    };

    Ok((
        RecordsData {
            gens,
            gen_idx,
            tombstone: tombstones,
            plan: plans,
            revocation: revocations,
            segments,
            arenas,
            segment_names,
            headless_segments,
            lacks,
        },
        cutoff,
    ))
}

pub fn read_offsite<'a>(data: &'a [u8]) -> Result<(FxHashSet<Str<'a>>, i64), Failure> {
    let (first, body, last) = split_header_body_footer(data)
        .map_err(|_| fail("off-site listing is empty or has no closing count row"))?;
    let (_, cutoff) = parse_header_line(first, &[OFFSITE_FORMAT], "off-site")?;
    let end = parse_end_counts(last, &["name"], "off-site")?;

    let mut names: FxHashSet<Str<'a>> = FxHashSet::default();
    names.reserve(end["name"].min(ROWS_HINT));
    let mut last_seen: Option<Str<'a>> = None;
    let mut start = 0;
    while start < body.len() {
        let nl = memchr::memchr(b'\n', &body[start..])
            .map(|i| start + i)
            .unwrap_or(body.len());
        let line = json_line(&body[start..nl])?;
        start = nl + 1;
        if line.is_empty() {
            continue;
        }
        let mut sc = Scanner::new(line);
        let mut seen = 0u32;
        let mut name: Option<Str<'a>> = None;
        sc.parse_object_bytes(|k, s| match k.as_ref() {
            b"name" => {
                mark_field(&mut seen, 0)?;
                name = Some(s.parse_str()?);
                Ok(())
            }
            b"end" => Err(fail("off-site: data after the closing count row")),
            _ => Err(fail(
                "off-site entry must be one record name of a listed family",
            )),
        })?;
        sc.finish()?;
        require(
            seen == 0b1,
            "off-site entry must be one record name of a listed family",
        )?;
        let n = name.ok_or_else(|| fail("missing offsite name"))?;
        require(
            parse_record_name(&n).is_some(),
            "off-site entry must be one record name of a listed family",
        )?;
        if let Some(ref prev) = last_seen {
            if n.as_ref() == prev.as_ref() {
                return Err(fail("off-site list a record name twice"));
            }
            require(
                n.as_bytes() > prev.as_bytes(),
                "off-site: record names are out of listing order",
            )?;
        }
        last_seen = Some(n.clone());
        names.insert(n);
    }
    require(names.len() == end["name"], "off-site: name count mismatch")?;
    Ok((names, cutoff))
}
