//! ListObjectVersions pages: what is parsed, how rows fold, and what the
//! XML says.

use velmora_s3_proto::versions::{ListObjectVersions, VersionRow};
use velmora_s3_proto::*;

/// 2026-11-13T00:00:00Z.
const T0: i64 = 1_794_528_000_000;
const HEAD: &str = "<ListVersionsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">";

fn policy() -> Policy {
    // Fixture values only.
    Policy::new(
        "s3.example.test".into(),
        "auto".into(),
        Limits {
            target_bytes: 8192,
            control_xml_bytes: 256 * 1024,
            header_bytes: 16384,
            header_count: 64,
            query_pairs: 64,
            upload_bytes: 1024,
            clock_skew_seconds: 900,
            presign_seconds: 60,
        },
    )
    .unwrap()
}

fn page(query: &str) -> Result<ListObjectVersions> {
    ListObjectVersions::parse(&Target::parse(&format!("/bkt?versions{query}"), &policy()).unwrap())
}

fn version(key: &str, id: &str, is_latest: bool) -> VersionRow {
    VersionRow {
        key: key.into(),
        version_id: id.into(),
        is_latest,
        delete_marker: false,
        last_modified_ms: T0,
        etag: "\"e\"".into(),
        size: 7,
    }
}

fn marker(key: &str, id: &str, is_latest: bool) -> VersionRow {
    VersionRow {
        delete_marker: true,
        size: 0,
        etag: String::new(),
        ..version(key, id, is_latest)
    }
}

fn text(resp: &Response) -> String {
    assert_eq!(resp.status, 200);
    String::from_utf8(resp.body.clone()).unwrap()
}

/// The text of every `<tag>…</tag>` in `xml`, in order.
fn values(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    xml.split(&open)
        .skip(1)
        .map(|s| s.split(&close).next().unwrap().to_owned())
        .collect()
}

fn run(query: &str, rows: Vec<VersionRow>, exhausted: bool) -> String {
    let mut p = page(query).unwrap();
    for row in rows {
        if !p.wants_more() {
            break;
        }
        if p.skip_prefix().is_some_and(|s| row.key.starts_with(s)) {
            continue;
        }
        p.push(row).unwrap();
    }
    text(&p.finish(exhausted).unwrap())
}

#[test]
fn parameters_are_validated() {
    let p = page("&prefix=a%2F&delimiter=%2F&key-marker=a%2Fk&version-id-marker=v1&max-keys=5")
        .unwrap();
    assert_eq!(p.prefix(), "a/");
    assert_eq!(p.delimiter(), Some("/"));
    assert_eq!(p.key_marker(), Some("a/k"));
    assert_eq!(p.version_id_marker(), Some("v1"));
    assert_eq!(p.wanted(), 6);
    assert!(p.wants_more());

    // A version marker needs a key marker; an empty one is absent.
    assert_eq!(
        page("&version-id-marker=v1").unwrap_err(),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        page("&key-marker=&version-id-marker=v1").unwrap_err(),
        ErrorCode::InvalidArgument
    );
    let p = page("&key-marker=k&version-id-marker=").unwrap();
    assert_eq!(p.version_id_marker(), None);
    assert_eq!(p.delimiter(), None);

    assert_eq!(
        page("&encoding-type=base64").unwrap_err(),
        ErrorCode::InvalidArgument
    );
    assert!(page("&max-keys=x").is_err());
    // Capped at 1000, as S3 does.
    assert_eq!(page("&max-keys=5000").unwrap().wanted(), 1001);
    assert_eq!(page("").unwrap().wanted(), 1001);
}

#[test]
fn versions_and_markers_render_in_order() {
    let xml = run(
        "",
        vec![
            marker("a", "m2", true),
            version("a", "v1", false),
            version("b & c", "null", true),
        ],
        true,
    );
    assert_eq!(
        xml,
        format!(
            "{HEAD}<Name>bkt</Name><Prefix></Prefix><KeyMarker></KeyMarker><VersionIdMarker></VersionIdMarker>\
             <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>\
             <DeleteMarker><Key>a</Key><VersionId>m2</VersionId><IsLatest>true</IsLatest>\
             <LastModified>2026-11-13T00:00:00.000Z</LastModified></DeleteMarker>\
             <Version><Key>a</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest>\
             <LastModified>2026-11-13T00:00:00.000Z</LastModified><ETag>&quot;e&quot;</ETag>\
             <Size>7</Size><StorageClass>STANDARD</StorageClass></Version>\
             <Version><Key>b &amp; c</Key><VersionId>null</VersionId><IsLatest>true</IsLatest>\
             <LastModified>2026-11-13T00:00:00.000Z</LastModified><ETag>&quot;e&quot;</ETag>\
             <Size>7</Size><StorageClass>STANDARD</StorageClass></Version></ListVersionsResult>"
        )
    );
}

#[test]
fn a_full_page_names_the_next_version_to_list() {
    let rows = vec![
        version("a", "v3", true),
        version("a", "v2", false),
        version("a", "v1", false),
    ];
    let xml = run("&max-keys=2", rows, false);
    assert_eq!(values(&xml, "IsTruncated"), ["true"]);
    assert_eq!(values(&xml, "VersionId"), ["v3", "v2"]);
    assert_eq!(values(&xml, "NextKeyMarker"), ["a"]);
    assert_eq!(values(&xml, "NextVersionIdMarker"), ["v2"]);

    // The next page resumes there.
    let xml = run(
        "&max-keys=2&key-marker=a&version-id-marker=v2",
        vec![version("a", "v1", false)],
        true,
    );
    assert!(xml.contains("<KeyMarker>a</KeyMarker><VersionIdMarker>v2</VersionIdMarker>"));
    assert_eq!(values(&xml, "IsTruncated"), ["false"]);
    assert!(!xml.contains("NextKeyMarker"));

    // A page cut short by the caller's budget ends on the last row scanned.
    let xml = run("", vec![version("a", "v3", true)], false);
    assert_eq!(values(&xml, "IsTruncated"), ["true"]);
    assert_eq!(values(&xml, "NextVersionIdMarker"), ["v3"]);
    // ... but one that scanned nothing would loop the client.
    assert_eq!(
        page("").unwrap().finish(false).unwrap_err(),
        ErrorCode::InternalError
    );
}

#[test]
fn a_delimiter_folds_every_version_of_a_group() {
    let rows = vec![
        version("a/1", "v2", true),
        version("a/1", "v1", false),
        marker("a/2", "m1", true),
        version("b", "v1", true),
        version("c/1", "v1", true),
    ];
    let xml = run("&delimiter=%2F", rows.clone(), true);
    assert_eq!(values(&xml, "Prefix"), ["", "a/", "c/"]);
    assert_eq!(values(&xml, "Key"), ["b"]);
    assert_eq!(values(&xml, "Delimiter"), ["/"]);

    // A group counts once; after one the next marker is the group itself.
    let mut p = page("&delimiter=%2F&max-keys=1").unwrap();
    p.push(rows[0].clone()).unwrap();
    assert_eq!(p.skip_prefix(), Some("a/"));
    p.push(rows[3].clone()).unwrap();
    assert!(!p.wants_more());
    let xml = text(&p.finish(false).unwrap());
    assert_eq!(values(&xml, "NextKeyMarker"), ["a/"]);
    assert!(!xml.contains("NextVersionIdMarker"));
    assert_eq!(values(&xml, "Prefix"), ["", "a/"]);

    // A budget-cut page that ended inside a group resumes after it.
    let mut p = page("&delimiter=%2F").unwrap();
    p.push(rows[0].clone()).unwrap();
    p.push(rows[1].clone()).unwrap();
    let xml = text(&p.finish(false).unwrap());
    assert_eq!(values(&xml, "NextKeyMarker"), ["a/"]);
    assert!(!xml.contains("NextVersionIdMarker"));
}

#[test]
fn a_key_marker_that_is_a_group_skips_it() {
    let mut p = page("&delimiter=%2F&key-marker=a%2F").unwrap();
    assert_eq!(p.skip_prefix(), Some("a/"));
    // Rows of the group are ignored but scanned.
    p.push(version("a/1", "v1", true)).unwrap();
    p.push(version("b/1", "v1", true)).unwrap();
    let xml = text(&p.finish(true).unwrap());
    assert_eq!(values(&xml, "Prefix"), ["", "b/"]);

    // A key marker that is not a group skips nothing.
    assert_eq!(
        page("&delimiter=%2F&key-marker=a").unwrap().skip_prefix(),
        None
    );
    assert_eq!(page("&key-marker=a%2F").unwrap().skip_prefix(), None);

    // A page that would name its own marker is the caller's bug.
    let mut p = page("&delimiter=%2F&key-marker=a%2F").unwrap();
    p.push(version("a/1", "v1", true)).unwrap();
    assert_eq!(p.finish(false).unwrap_err(), ErrorCode::InternalError);
}

/// A key-marker inside a group: the group sorts before the marker and was
/// listed on an earlier page, so S3 does not list it again.
#[test]
fn a_group_before_the_key_marker_is_not_listed() {
    let xml = run(
        "&delimiter=%2F&key-marker=a%2F1",
        vec![
            version("a/2", "v2", true),
            version("a/3", "v3", true),
            version("b/1", "v1", true),
        ],
        true,
    );
    assert_eq!(values(&xml, "Prefix"), ["", "b/"]);
    assert!(values(&xml, "Key").is_empty(), "{xml}");

    // The group is skipped, so the caller may seek past it.
    let mut p = page("&delimiter=%2F&key-marker=a%2F1").unwrap();
    p.push(version("a/2", "v2", true)).unwrap();
    assert_eq!(p.skip_prefix(), Some("a/"));

    // A group after the key-marker is listed.
    let xml = run(
        "&delimiter=%2F&key-marker=a",
        vec![version("a/2", "v2", true)],
        true,
    );
    assert_eq!(values(&xml, "Prefix"), ["", "a/"]);
}

#[test]
fn rows_out_of_range_are_refused() {
    let mut p = page("&prefix=b&key-marker=bb").unwrap();
    assert_eq!(
        p.push(version("a", "v1", true)).unwrap_err(),
        ErrorCode::InternalError
    );
    assert_eq!(
        p.push(version("ba", "v1", true)).unwrap_err(),
        ErrorCode::InternalError
    );
    p.push(version("bb", "v1", false)).unwrap();
}

#[test]
fn url_encoding_covers_keys_prefixes_and_markers() {
    let xml = run(
        "&encoding-type=url&prefix=a%20&key-marker=a%20%01&delimiter=%2F",
        vec![version("a \u{1}x", "v1", true), version("a /1", "v1", true)],
        true,
    );
    assert_eq!(values(&xml, "Prefix"), ["a%20", "a%20%2F"]);
    assert_eq!(values(&xml, "KeyMarker"), ["a%20%01"]);
    assert_eq!(values(&xml, "Key"), ["a%20%01x"]);
    assert_eq!(values(&xml, "Delimiter"), ["%2F"]);
    assert_eq!(values(&xml, "EncodingType"), ["url"]);

    // Without it, a key XML cannot carry is refused.
    let mut p = page("").unwrap();
    p.push(version("a\u{1}", "v1", true)).unwrap();
    assert_eq!(p.finish(true).unwrap_err(), ErrorCode::InvalidArgument);
}
