use velmora_s3_proto::multipart_listing::{ListParts, ListUploads, PartEntry, UploadEntry};
use velmora_s3_proto::mutation::{delete_result, parse_delete, DeleteOutcome};
use velmora_s3_proto::*;

const T0: i64 = 1_794_528_000_000;

fn policy() -> Policy {
    policy_with(256 * 1024)
}

fn policy_with(control_xml_bytes: usize) -> Policy {
    Policy::new(
        "s3.example.test".into(),
        "auto".into(),
        Limits {
            target_bytes: 8192,
            control_xml_bytes,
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

fn target(raw: &str) -> Target {
    Target::parse(raw, &policy()).unwrap()
}

fn text(resp: &Response) -> String {
    assert_eq!(resp.status, 200);
    String::from_utf8(resp.body.clone()).unwrap()
}

fn values(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        rest = &rest[i + open.len()..];
        let j = rest.find(&close).unwrap();
        out.push(rest[..j].to_string());
        rest = &rest[j + close.len()..];
    }
    out
}

fn delete_xml(keys: usize) -> String {
    let mut xml = String::from("<Delete>");
    for i in 0..keys {
        xml.push_str(&format!("<Object><Key>k{i}</Key></Object>"));
    }
    xml.push_str("</Delete>");
    xml
}

#[test]
fn a_delete_document_names_its_keys_in_order() {
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
               <Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
               <Object><Key>b</Key></Object><Object><Key>a &amp; &lt;c&gt;</Key></Object>\
               <Object><Key>b</Key></Object><Quiet>true</Quiet></Delete>";
    let request = parse_delete(xml.as_bytes(), &policy(), 1000).unwrap();
    assert_eq!(request.keys, ["b", "a & <c>", "b"]);
    assert!(request.quiet);

    let request = parse_delete(delete_xml(1000).as_bytes(), &policy(), 1000).unwrap();
    assert_eq!(request.keys.len(), 1000);
    assert!(!request.quiet);
}

#[test]
fn a_delete_document_that_is_not_one_is_refused() {
    let malformed = |xml: &str| parse_delete(xml.as_bytes(), &policy(), 1000).unwrap_err();
    assert_eq!(malformed(&delete_xml(1001)), ErrorCode::MalformedXML);
    // The caller's own limit holds too, and S3's caps it.
    assert_eq!(
        parse_delete(delete_xml(3).as_bytes(), &policy(), 2).unwrap_err(),
        ErrorCode::MalformedXML
    );
    assert_eq!(
        parse_delete(delete_xml(1001).as_bytes(), &policy(), 5000).unwrap_err(),
        ErrorCode::MalformedXML
    );
    assert_eq!(malformed("<Delete></Delete>"), ErrorCode::MalformedXML);
    assert_eq!(
        malformed("<Delete><Quiet>true</Quiet></Delete>"),
        ErrorCode::MalformedXML
    );
    assert_eq!(malformed(""), ErrorCode::MalformedXML);
    assert_eq!(malformed("not xml"), ErrorCode::MalformedXML);
    assert_eq!(
        malformed("<Delete><Object><Key>k</Key></Object>"),
        ErrorCode::MalformedXML
    );
    assert_eq!(
        malformed("<Remove><Object><Key>k</Key></Object></Remove>"),
        ErrorCode::MalformedXML
    );
    for xml in [
        "<Delete><Object><Key></Key></Object></Delete>",
        "<Delete><Object><Key>k</Key></Object><Other/></Delete>",
        "<Delete><Quiet>true</Quiet><Quiet>false</Quiet><Object><Key>k</Key></Object></Delete>",
    ] {
        assert!(
            parse_delete(xml.as_bytes(), &policy(), 1000).is_err(),
            "{xml}"
        );
    }
    assert_eq!(
        malformed("<Delete><Quiet>maybe</Quiet><Object><Key>k</Key></Object></Delete>"),
        ErrorCode::InvalidArgument
    );
    for condition in [
        "<LastModifiedTime>Fri, 15 Jan 2027 08:00:00 GMT</LastModifiedTime>",
        "<Size>7</Size>",
    ] {
        for object in [
            format!("<Key>k</Key>{condition}"),
            format!("{condition}<Key>k</Key>"),
        ] {
            assert_eq!(
                malformed(&format!(
                    "<Delete><Object><Key>a</Key></Object><Object>{object}</Object></Delete>"
                )),
                ErrorCode::NotImplemented,
                "{object}"
            );
        }
    }
    assert!(parse_delete(delete_xml(10).as_bytes(), &policy_with(64), 1000).is_err());
}

#[test]
fn a_delete_document_may_open_only_as_many_elements_as_1000_entries_need() {
    let entries =
        "<Object><Key>k</Key><VersionId>v</VersionId><ETag>e</ETag></Object>".repeat(1000);
    let full = format!("<Delete><Quiet>true</Quiet>{entries}</Delete>");
    let request = parse_delete(full.as_bytes(), &policy(), 1000).unwrap();
    assert_eq!((request.keys.len(), request.quiet), (1000, true));
    assert_eq!(request.version_ids.len(), 1000);
    assert_eq!(request.etags.len(), 1000);
    let malformed = |xml: &str| parse_delete(xml.as_bytes(), &policy(), 1000).unwrap_err();

    let few = format!("<Delete>{}</Delete>", "<a></a>".repeat(5));
    assert_eq!(malformed(&few), ErrorCode::InvalidRequest);
    let unknown = format!("<Delete>{}</Delete>", "<a></a>".repeat(7002));
    assert_eq!(malformed(&unknown), ErrorCode::MalformedXML);
    let nested = format!("<Delete>{}</Delete>", "<a><b></b></a>".repeat(3501));
    assert_eq!(malformed(&nested), ErrorCode::MalformedXML);
    let three = format!(
        "<Delete>{}</Delete>",
        "<Object><Key>k</Key></Object>".repeat(3)
    );
    assert_eq!(
        parse_delete(three.as_bytes(), &policy(), 2).unwrap_err(),
        ErrorCode::MalformedXML
    );
    assert_eq!(
        parse_delete(three.as_bytes(), &policy(), 3)
            .unwrap()
            .keys
            .len(),
        3
    );
}

#[test]
fn a_delete_result_has_one_entry_per_key_in_request_order() {
    let keys = ["a".to_string(), "b & <c>".to_string(), "a".to_string()];
    let failed = DeleteOutcome::Failed {
        code: "InternalError",
        message: "We encountered an internal error. Please try again.",
    };
    let outcomes = [DeleteOutcome::Deleted, failed, DeleteOutcome::Deleted];

    let xml = text(&delete_result(&keys, &outcomes, false).unwrap());
    assert_eq!(
        xml,
        "<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Deleted><Key>a</Key></Deleted>\
         <Error><Key>b &amp; &lt;c&gt;</Key><Code>InternalError</Code>\
         <Message>We encountered an internal error. Please try again.</Message></Error>\
         <Deleted><Key>a</Key></Deleted></DeleteResult>"
    );

    let xml = text(&delete_result(&keys, &outcomes, true).unwrap());
    assert_eq!(values(&xml, "Key"), ["b &amp; &lt;c&gt;"]);
    assert!(!xml.contains("<Deleted>"));
    let xml = text(&delete_result(&keys[..1], &outcomes[..1], true).unwrap());
    assert!(xml.ends_with(
        "<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></DeleteResult>"
    ));

    assert_eq!(
        delete_result(&keys, &outcomes[..2], false).unwrap_err(),
        ErrorCode::InternalError
    );
}

#[test]
fn a_delete_entry_may_name_one_version_of_its_key() {
    let xml = "<Delete><Object><Key>a</Key><VersionId>v1</VersionId></Object>\
               <Object><VersionId>null</VersionId><Key>b</Key></Object>\
               <Object><Key>c</Key></Object></Delete>";
    let request = parse_delete(xml.as_bytes(), &policy(), 1000).unwrap();
    assert_eq!(request.keys, ["a", "b", "c"]);
    assert_eq!(
        request.version_ids,
        [Some("v1".to_string()), Some("null".to_string()), None]
    );

    let refused = |object: &str| {
        parse_delete(
            format!("<Delete><Object>{object}</Object></Delete>").as_bytes(),
            &policy(),
            1000,
        )
        .unwrap_err()
    };
    assert_eq!(
        refused("<Key>k</Key><VersionId></VersionId>"),
        ErrorCode::InvalidArgument
    );
    for object in [
        "<Key>k</Key><VersionId>v</VersionId><VersionId>w</VersionId>",
        "<Key>k</Key><Key>k</Key>",
        "<VersionId>v</VersionId>",
        "<Key>k</Key><VersionId><a/></VersionId>",
    ] {
        assert!(
            matches!(
                refused(object),
                ErrorCode::InvalidRequest | ErrorCode::MalformedXML
            ),
            "{object}"
        );
    }
    assert_eq!(
        refused("<Key>k</Key><VersionId>v</VersionId><Other/>"),
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        refused("<VersionId>v</VersionId><Key>k</Key><Size>1</Size>"),
        ErrorCode::NotImplemented
    );
}

#[test]
fn a_delete_entry_may_name_the_etag_of_its_object() {
    let xml = "<Delete><Object><Key>a</Key><ETag>&quot;e-2&quot;</ETag></Object>\
               <Object><Key>b</Key></Object>\
               <Object><ETag></ETag><Key>c</Key></Object></Delete>";
    let request = parse_delete(xml.as_bytes(), &policy(), 1000).unwrap();
    assert_eq!(request.keys, ["a", "b", "c"]);
    assert_eq!(
        request.etags,
        [Some("\"e-2\"".to_string()), None, Some(String::new())]
    );
    for object in [
        "<Key>k</Key><ETag>e</ETag><ETag>e</ETag>",
        "<Key>k</Key><ETag><a></a></ETag>",
        "<ETag>e</ETag>",
    ] {
        let xml = format!("<Delete><Object>{object}</Object></Delete>");
        assert!(
            parse_delete(xml.as_bytes(), &policy(), 1000).is_err(),
            "{object}"
        );
    }
}

const COPY: &str = "<Bucket>b</Bucket><Key>to &amp; fro</Key><UploadId>u</UploadId>";

fn parse_one(object: &str) -> Result<mutation::DeleteRequest> {
    let xml = format!("<Delete><Object>{object}</Object></Delete>");
    parse_delete(xml.as_bytes(), &policy(), 1000)
}

#[test]
fn a_delete_entry_may_name_its_generation_and_the_copy_that_must_stand() {
    let xml = format!(
        "<Delete><Object><Key>a</Key><Generation>g</Generation></Object>\
         <Object><Key>b</Key></Object><Object> <WhileCopied> {COPY} </WhileCopied>\
         <Generation>h</Generation><Key>c</Key></Object></Delete>"
    );
    let request = parse_delete(xml.as_bytes(), &policy(), 1000).unwrap();
    assert_eq!(request.keys, ["a", "b", "c"]);
    assert_eq!(
        request.generations,
        [Some("g".to_string()), None, Some("h".to_string())]
    );
    let copy = mutation::CopiedTo {
        bucket: "b".into(),
        key: "to & fro".into(),
        upload_id: "u".into(),
    };
    assert_eq!(request.copies, [None, None, Some(copy)]);
}

#[test]
fn a_malformed_generation_or_copy_is_refused() {
    let while_copied = |inner: &str| {
        format!("<Key>k</Key><Generation>g</Generation><WhileCopied>{inner}</WhileCopied>")
    };
    for object in [
        "<Key>k</Key><Generation></Generation>".to_string(),
        "<Key>k</Key><Generation>g</Generation><Generation>g</Generation>".to_string(),
        "<Key>k</Key><Generation><a>g</a></Generation>".to_string(),
        "<Generation>g</Generation>".to_string(),
        format!("<Key>k</Key><WhileCopied>{COPY}</WhileCopied>"),
        while_copied(""),
        while_copied("text"),
        while_copied(&format!("text{COPY}")),
        while_copied("<Key>k</Key><Bucket>b</Bucket><UploadId>u</UploadId>"),
        while_copied("<Bucket>b</Bucket><UploadId>u</UploadId>"),
        while_copied("<Bucket>b</Bucket><Key></Key><UploadId>u</UploadId>"),
        while_copied("<Bucket>b</Bucket><Key>k</Key><UploadId><a>u</a></UploadId>"),
        while_copied(&format!("{COPY}<UploadId>u</UploadId>")),
        while_copied(&format!("{COPY}<Other>u</Other>")),
        format!("{}<WhileCopied>{COPY}</WhileCopied>", while_copied(COPY)),
    ] {
        let refused = parse_one(&object).unwrap_err();
        assert_eq!(refused.status(), 400, "{object}: {refused:?}");
    }
    for beside in ["<ETag>e</ETag>", "<VersionId>v</VersionId>"] {
        let object = format!("{}{beside}", while_copied(COPY));
        assert_eq!(
            parse_one(&object).unwrap_err(),
            ErrorCode::NotImplemented,
            "{beside}"
        );
    }
}

#[test]
fn a_full_delete_document_of_moves_fits_its_limits() {
    const LIMIT: usize = 2 * 1024 * 1024;
    let moves = |n: usize, key: usize| {
        let entry = format!(
            "<Object><Key>{}</Key><Generation>g_{}</Generation><WhileCopied><Bucket>{}</Bucket>\
             <Key>{}</Key><UploadId>{}</UploadId></WhileCopied></Object>",
            "k".repeat(key),
            "0".repeat(29),
            "b".repeat(63),
            "d".repeat(key),
            "f".repeat(32),
        );
        format!("<Delete><Quiet>false</Quiet>{}</Delete>", entry.repeat(n))
    };
    let parse = |xml: String| parse_delete(xml.as_bytes(), &policy_with(LIMIT), 1000);
    assert_eq!(parse(moves(1000, 800)).unwrap().copies.len(), 1000);
    assert_eq!(parse(moves(800, 1024)).unwrap().copies.len(), 800);
    // One entry too many, and the longest names a thousand times over:
    // refused whole, never cut short.
    assert_eq!(parse(moves(1001, 8)).unwrap_err(), ErrorCode::MalformedXML);
    let long = moves(1000, 1024);
    assert!(long.len() > LIMIT);
    assert_eq!(parse(long).unwrap_err(), ErrorCode::InvalidRequest);
    // Nothing may nest deeper than a name of the copy.
    let deep = "<Key>k</Key><Generation>g</Generation><WhileCopied><Bucket><a><b>c</b></a>\
                </Bucket></WhileCopied>";
    assert_eq!(parse_one(deep).unwrap_err(), ErrorCode::MalformedXML);
}

#[test]
fn a_versioned_delete_result_names_versions_and_markers() {
    let keys = ["a".to_string(), "b".to_string(), "c &".to_string()];
    let outcomes = [
        DeleteOutcome::Removed {
            version_id: Some("v1".into()),
            delete_marker: false,
            delete_marker_version_id: None,
        },
        DeleteOutcome::Removed {
            version_id: None,
            delete_marker: true,
            delete_marker_version_id: Some("m1".into()),
        },
        DeleteOutcome::Removed {
            version_id: Some("m0".into()),
            delete_marker: true,
            delete_marker_version_id: Some("m0".into()),
        },
    ];
    let xml = text(&delete_result(&keys, &outcomes, false).unwrap());
    assert_eq!(
        xml,
        "<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Deleted><Key>a</Key><VersionId>v1</VersionId></Deleted>\
         <Deleted><Key>b</Key><DeleteMarker>true</DeleteMarker>\
         <DeleteMarkerVersionId>m1</DeleteMarkerVersionId></Deleted>\
         <Deleted><Key>c &amp;</Key><VersionId>m0</VersionId><DeleteMarker>true</DeleteMarker>\
         <DeleteMarkerVersionId>m0</DeleteMarkerVersionId></Deleted></DeleteResult>"
    );
    let xml = text(&delete_result(&keys, &outcomes, true).unwrap());
    assert!(!xml.contains("<Deleted>"));
}

fn upload(key: &str, id: &str) -> UploadEntry {
    UploadEntry {
        key: key.to_string(),
        upload_id: id.to_string(),
        initiated_ms: T0,
    }
}

fn run(mut page: ListUploads, rows: &[UploadEntry], batch: usize) -> String {
    let mut exhausted = false;
    while page.wants_more() {
        let got: Vec<UploadEntry> = rows
            .iter()
            .filter(|r| r.key.starts_with(page.prefix()))
            .filter(|r| match page.after() {
                None => true,
                Some((key, id)) => {
                    r.key.as_str() > key
                        || (r.key == key && id.is_some_and(|id| r.upload_id.as_str() > id))
                }
            })
            .filter(|r| page.skip_prefix().is_none_or(|p| !r.key.starts_with(p)))
            .take(batch)
            .cloned()
            .collect();
        let short = got.len() < batch;
        for row in got {
            if !page.wants_more() {
                break;
            }
            page.push(row).unwrap();
        }
        if short {
            exhausted = true;
            break;
        }
    }
    text(&page.finish(exhausted).unwrap())
}

fn rows() -> Vec<UploadEntry> {
    vec![
        upload("a.txt", "01"),
        upload("a.txt", "02"),
        upload("dir/one", "03"),
        upload("dir/two", "04"),
        upload("dir/two", "05"),
        upload("e/deep/x", "06"),
        upload("z", "07"),
    ]
}

#[test]
fn uploads_list_by_key_and_id_with_the_fields_of_the_request() {
    let xml = run(
        ListUploads::parse(&target("/bkt?uploads")).unwrap(),
        &rows(),
        3,
    );
    assert!(xml.starts_with(
        "<ListMultipartUploadsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Bucket>bkt</Bucket><KeyMarker></KeyMarker><UploadIdMarker></UploadIdMarker>\
         <Prefix></Prefix><MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated>\
         <Upload><Key>a.txt</Key><UploadId>01</UploadId><StorageClass>STANDARD</StorageClass>\
         <Initiated>2026-11-13T00:00:00.000Z</Initiated></Upload>"
    ));
    assert_eq!(
        values(&xml, "UploadId"),
        ["01", "02", "03", "04", "05", "06", "07"]
    );
    assert!(!xml.contains("NextKeyMarker") && !xml.contains("CommonPrefixes"));

    let xml = run(
        ListUploads::parse(&target("/bkt?uploads&prefix=dir%2F")).unwrap(),
        &rows(),
        2,
    );
    assert_eq!(values(&xml, "UploadId"), ["03", "04", "05"]);
    assert!(xml.contains("<Prefix>dir/</Prefix>"));
}

#[test]
fn a_delimiter_folds_keys_into_common_prefixes() {
    let xml = run(
        ListUploads::parse(&target("/bkt?uploads&delimiter=%2F")).unwrap(),
        &rows(),
        2,
    );
    assert_eq!(values(&xml, "UploadId"), ["01", "02", "07"]);
    assert!(xml.contains("<Delimiter>/</Delimiter>"));
    assert!(xml.contains(
        "<CommonPrefixes><Prefix>dir/</Prefix></CommonPrefixes>\
         <CommonPrefixes><Prefix>e/</Prefix></CommonPrefixes>"
    ));

    let xml = run(
        ListUploads::parse(&target("/bkt?uploads&delimiter=%2F&prefix=e%2F")).unwrap(),
        &rows(),
        2,
    );
    assert!(xml.contains("<CommonPrefixes><Prefix>e/deep/</Prefix></CommonPrefixes>"));
    assert!(values(&xml, "UploadId").is_empty());
}

fn walk(query: &str, rows: &[UploadEntry], batch: usize) -> (Vec<String>, usize) {
    let mut seen = Vec::new();
    let mut marker = String::new();
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(pages < 50, "the listing does not end");
        let page = ListUploads::parse(&target(&format!("/bkt?uploads{query}{marker}"))).unwrap();
        let xml = run(page, rows, batch);
        let mut rest = xml.as_str();
        while let Some(i) = rest
            .find("<Upload>")
            .into_iter()
            .chain(rest.find("<CommonPrefixes>"))
            .min()
        {
            rest = &rest[i..];
            if rest.starts_with("<Upload>") {
                seen.push(values(rest, "UploadId").remove(0));
                rest = &rest["<Upload>".len()..];
            } else {
                seen.push(values(rest, "Prefix").remove(0));
                rest = &rest["<CommonPrefixes>".len()..];
            }
        }
        if values(&xml, "IsTruncated") == ["false"] {
            assert!(!xml.contains("NextKeyMarker"));
            return (seen, pages);
        }
        let key = values(&xml, "NextKeyMarker").remove(0);
        let id = values(&xml, "NextUploadIdMarker").remove(0);
        marker = format!("&key-marker={}", key.replace('/', "%2F"));
        if !id.is_empty() {
            marker.push_str(&format!("&upload-id-marker={id}"));
        }
    }
}

#[test]
fn the_markers_of_a_truncated_page_continue_the_listing() {
    let page = ListUploads::parse(&target("/bkt?uploads&max-uploads=1")).unwrap();
    let xml = run(page, &rows(), 10);
    assert_eq!(values(&xml, "UploadId"), ["01"]);
    assert!(xml.contains(
        "<NextKeyMarker>a.txt</NextKeyMarker><NextUploadIdMarker>01</NextUploadIdMarker>"
    ));
    assert!(xml.contains("<MaxUploads>1</MaxUploads><IsTruncated>true</IsTruncated>"));
    let page = ListUploads::parse(&target(
        "/bkt?uploads&max-uploads=1&key-marker=a.txt&upload-id-marker=01",
    ))
    .unwrap();
    let xml = run(page, &rows(), 10);
    assert_eq!(values(&xml, "UploadId"), ["02"]);
    assert!(xml.contains("<KeyMarker>a.txt</KeyMarker><UploadIdMarker>01</UploadIdMarker>"));

    let all = ["01", "02", "03", "04", "05", "06", "07"];
    let folded = ["01", "02", "dir/", "e/", "07"];
    for max in 1..=8 {
        for batch in 1..=4 {
            let (seen, pages) = walk(&format!("&max-uploads={max}"), &rows(), batch);
            assert_eq!(seen, all, "max {max} batch {batch}");
            assert_eq!(pages, all.len().div_ceil(max), "max {max} batch {batch}");
            let (seen, _) = walk(&format!("&max-uploads={max}&delimiter=%2F"), &rows(), batch);
            assert_eq!(seen, folded, "folded, max {max} batch {batch}");
        }
    }

    let page = ListUploads::parse(&target("/bkt?uploads&key-marker=a.txt")).unwrap();
    assert_eq!(page.after(), Some(("a.txt", None)));
    let xml = run(page, &rows(), 10);
    assert_eq!(values(&xml, "UploadId"), ["03", "04", "05", "06", "07"]);
    let page = ListUploads::parse(&target("/bkt?uploads&upload-id-marker=03")).unwrap();
    assert_eq!(page.after(), None);
    assert_eq!(values(&run(page, &rows(), 10), "UploadId").len(), 7);
}

#[test]
fn a_key_marker_skips_a_group_only_when_it_ends_at_the_first_delimiter() {
    let skip = |query: &str| {
        let page = ListUploads::parse(&target(&format!("/bkt?uploads{query}"))).unwrap();
        page.skip_prefix().map(str::to_owned)
    };
    for (query, skipped) in [
        ("&delimiter=%2F&key-marker=dir%2F", Some("dir/")),
        (
            "&prefix=dir%2F&delimiter=%2F&key-marker=dir%2Fa%2F",
            Some("dir/a/"),
        ),
        ("&prefix=d&delimiter=--&key-marker=dir--", Some("dir--")),
        ("&prefix=dir%2F&delimiter=%2F&key-marker=dir%2F", None),
        ("&prefix=dir--&delimiter=--&key-marker=dir--", None),
        ("&prefix=dir&delimiter=--&key-marker=dir-", None),
        ("&prefix=dir%2F&delimiter=%2F&key-marker=dir%2Fa", None),
        (
            "&prefix=dir%2F&delimiter=%2F&key-marker=dir%2Fa%2Fb%2F",
            None,
        ),
        ("&prefix=other%2F&delimiter=%2F&key-marker=dir%2Fa%2F", None),
        ("&prefix=dir%2F&key-marker=dir%2Fa%2F", None),
        (
            "&prefix=dir%2F&delimiter=%2F&key-marker=dir%2Fa%2F&upload-id-marker=01",
            None,
        ),
    ] {
        assert_eq!(skip(query).as_deref(), skipped, "{query}");
    }
}

#[test]
fn a_page_cut_short_by_the_caller_is_truncated_and_continues() {
    let mut page = ListUploads::parse(&target("/bkt?uploads")).unwrap();
    for row in &rows()[..2] {
        page.push(row.clone()).unwrap();
    }
    let xml = text(&page.finish(false).unwrap());
    assert_eq!(values(&xml, "UploadId"), ["01", "02"]);
    assert!(xml.contains(
        "<NextKeyMarker>a.txt</NextKeyMarker><NextUploadIdMarker>02</NextUploadIdMarker>"
    ));
    assert!(xml.contains("<IsTruncated>true</IsTruncated>"));

    let page = ListUploads::parse(&target("/bkt?uploads")).unwrap();
    assert_eq!(page.finish(false).unwrap_err(), ErrorCode::InternalError);

    let mut page = ListUploads::parse(&target("/bkt?uploads&prefix=dir%2F")).unwrap();
    assert_eq!(
        page.push(upload("z", "07")).unwrap_err(),
        ErrorCode::InternalError
    );
    page.push(upload("dir/two", "04")).unwrap();
    assert_eq!(
        page.push(upload("dir/one", "03")).unwrap_err(),
        ErrorCode::InternalError
    );
    assert_eq!(
        page.push(upload("dir/two", "04")).unwrap_err(),
        ErrorCode::InternalError
    );
}

#[test]
fn page_sizes_and_encodings_of_an_upload_listing() {
    let page = ListUploads::parse(&target("/bkt?uploads&max-uploads=0")).unwrap();
    assert!(!page.wants_more());
    let xml = text(&page.finish(true).unwrap());
    assert!(xml.contains("<MaxUploads>0</MaxUploads><IsTruncated>false</IsTruncated>"));
    let page = ListUploads::parse(&target("/bkt?uploads&max-uploads=5000")).unwrap();
    assert!(text(&page.finish(true).unwrap()).contains("<MaxUploads>1000</MaxUploads>"));

    for bad in [
        "/bkt?uploads&max-uploads=ten",
        "/bkt?uploads&max-uploads=-1",
        "/bkt?uploads&encoding-type=base64",
    ] {
        assert_eq!(
            ListUploads::parse(&target(bad)).unwrap_err(),
            ErrorCode::InvalidArgument,
            "{bad}"
        );
    }
    assert!(ListUploads::parse(&target("/bkt?uploads&prefix=a&prefix=b")).is_err());

    let rows = [upload("a b&c/é", "01")];
    let xml = run(
        ListUploads::parse(&target("/bkt?uploads&encoding-type=url")).unwrap(),
        &rows,
        10,
    );
    assert!(xml.contains("<EncodingType>url</EncodingType>"));
    assert_eq!(values(&xml, "Key"), ["a%20b%26c%2F%C3%A9"]);
    let xml = run(
        ListUploads::parse(&target("/bkt?uploads")).unwrap(),
        &rows,
        10,
    );
    assert_eq!(values(&xml, "Key"), ["a b&amp;c/é"]);
}

fn parts(numbers: &[u16]) -> Vec<PartEntry> {
    numbers
        .iter()
        .map(|&n| PartEntry {
            part_number: n,
            size: 100 + u64::from(n),
            etag: format!("\"etag{n}\""),
            last_modified_ms: T0 + 1500,
            checksum_sha256: None,
        })
        .collect()
}

const ID: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn parts_list_in_number_order_with_their_fields() {
    let list = ListParts::parse(&target(&format!("/bkt/dir/k?uploadId={ID}"))).unwrap();
    assert_eq!(
        list,
        ListParts {
            part_number_marker: 0,
            max_parts: 1000
        }
    );
    let xml = text(
        &list
            .respond("bkt", "dir/k & co", ID, &parts(&[1, 3]))
            .unwrap(),
    );
    assert_eq!(
        xml,
        format!(
            "<ListPartsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Bucket>bkt</Bucket><Key>dir/k &amp; co</Key><UploadId>{ID}</UploadId>\
             <PartNumberMarker>0</PartNumberMarker><MaxParts>1000</MaxParts>\
             <IsTruncated>false</IsTruncated>\
             <Part><PartNumber>1</PartNumber><LastModified>2026-11-13T00:00:01.500Z</LastModified>\
             <ETag>&quot;etag1&quot;</ETag><Size>101</Size></Part>\
             <Part><PartNumber>3</PartNumber><LastModified>2026-11-13T00:00:01.500Z</LastModified>\
             <ETag>&quot;etag3&quot;</ETag><Size>103</Size></Part>\
             <StorageClass>STANDARD</StorageClass></ListPartsResult>"
        )
    );

    let xml = text(&list.respond("bkt", "k", ID, &[]).unwrap());
    assert!(xml.contains("<IsTruncated>false</IsTruncated><StorageClass>"));
    assert_eq!(
        list.respond("bkt", "k", ID, &parts(&[2, 1])).unwrap_err(),
        ErrorCode::InternalError
    );
    assert_eq!(
        list.respond("bkt", "k", ID, &parts(&[2, 2])).unwrap_err(),
        ErrorCode::InternalError
    );
}

#[test]
fn the_part_number_marker_continues_a_truncated_page() {
    let all = parts(&[1, 2, 5, 9, 10]);
    let mut marker = 0;
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        pages += 1;
        let list = ListParts::parse(&target(&format!(
            "/bkt/k?uploadId={ID}&max-parts=2&part-number-marker={marker}"
        )))
        .unwrap();
        let xml = text(&list.respond("bkt", "k", ID, &all).unwrap());
        assert!(xml.contains(&format!("<PartNumberMarker>{marker}</PartNumberMarker>")));
        seen.extend(values(&xml, "PartNumber"));
        if values(&xml, "IsTruncated") == ["false"] {
            assert!(!xml.contains("NextPartNumberMarker"));
            break;
        }
        marker = values(&xml, "NextPartNumberMarker")[0].parse().unwrap();
    }
    assert_eq!(seen, ["1", "2", "5", "9", "10"]);
    assert_eq!(pages, 3);

    let list = ListParts::parse(&target(&format!("/bkt/k?uploadId={ID}&max-parts=5"))).unwrap();
    let xml = text(&list.respond("bkt", "k", ID, &all).unwrap());
    assert!(xml.contains("<MaxParts>5</MaxParts><IsTruncated>false</IsTruncated>"));
    let list = ListParts::parse(&target(&format!(
        "/bkt/k?uploadId={ID}&part-number-marker=10000"
    )))
    .unwrap();
    assert!(values(
        &text(&list.respond("bkt", "k", ID, &all).unwrap()),
        "PartNumber"
    )
    .is_empty());
    let list = ListParts::parse(&target(&format!("/bkt/k?uploadId={ID}&max-parts=0"))).unwrap();
    let xml = text(&list.respond("bkt", "k", ID, &all).unwrap());
    assert!(xml.contains("<MaxParts>0</MaxParts><IsTruncated>false</IsTruncated><StorageClass>"));
    let list = ListParts::parse(&target(&format!("/bkt/k?uploadId={ID}&max-parts=99999"))).unwrap();
    assert_eq!(list.max_parts, 1000);

    for bad in ["max-parts=x", "part-number-marker=x", "max-parts=-3"] {
        assert_eq!(
            ListParts::parse(&target(&format!("/bkt/k?uploadId={ID}&{bad}"))).unwrap_err(),
            ErrorCode::InvalidArgument,
            "{bad}"
        );
    }
}
