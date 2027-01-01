mod service_support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use service_support::*;
use velmora_bridge::*;

const BUCKET: &str = "versions";

fn doc(status: &str) -> Vec<u8> {
    format!(
        "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Status>{status}</Status></VersioningConfiguration>"
    )
    .into_bytes()
}

async fn set_versioning(rig: &Rig, signer: &Signer, body: &[u8]) -> Resp {
    rig.call(
        signer,
        Method::Put,
        &format!("/{BUCKET}"),
        &[("versioning", "")],
        &[],
        body,
    )
    .await
}

async fn get_versioning(rig: &Rig, signer: &Signer) -> Resp {
    rig.call(
        signer,
        Method::Get,
        &format!("/{BUCKET}"),
        &[("versioning", "")],
        &[],
        b"",
    )
    .await
}

async fn put(rig: &Rig, signer: &Signer, key: &str, body: &[u8]) -> Resp {
    let resp = rig.put(signer, BUCKET, key, body).await;
    resp.expect(200);
    resp
}

async fn get(rig: &Rig, signer: &Signer, key: &str, query: &[(&str, &str)]) -> Resp {
    rig.call(signer, Method::Get, &path(BUCKET, key), query, &[], b"")
        .await
}

async fn delete(rig: &Rig, signer: &Signer, key: &str, query: &[(&str, &str)]) -> Resp {
    rig.call(signer, Method::Delete, &path(BUCKET, key), query, &[], b"")
        .await
}

async fn list(rig: &Rig, signer: &Signer, query: &[(&str, &str)]) -> Resp {
    let mut q = vec![("versions", "")];
    q.extend_from_slice(query);
    let resp = rig
        .call(signer, Method::Get, &format!("/{BUCKET}"), &q, &[], b"")
        .await;
    resp.expect(200);
    resp
}

fn version(resp: &Resp) -> String {
    resp.header("x-amz-version-id")
        .unwrap_or_else(|| panic!("no version id: {} {}", resp.status, resp.text()))
        .to_owned()
}

async fn enabled_rig() -> (Rig, Bucket, Signer) {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    (rig, bucket, signer)
}

fn listed(resp: &Resp) -> Vec<(String, String, bool, bool)> {
    let text = resp.text();
    let mut out = Vec::new();
    let mut rest = text.as_str();
    loop {
        let v = rest.find("<Version>");
        let m = rest.find("<DeleteMarker>");
        let (start, marker, close) = match (v, m) {
            (Some(v), Some(m)) if m < v => (m, true, "</DeleteMarker>"),
            (Some(v), _) => (v, false, "</Version>"),
            (None, Some(m)) => (m, true, "</DeleteMarker>"),
            (None, None) => break,
        };
        let end = start + rest[start..].find(close).unwrap();
        let entry = &rest[start..end];
        let field = |tag: &str| {
            let open = format!("<{tag}>");
            let at = entry.find(&open).unwrap() + open.len();
            entry[at..at + entry[at..].find('<').unwrap()].to_owned()
        };
        out.push((
            field("Key"),
            field("VersionId"),
            field("IsLatest") == "true",
            marker,
        ));
        rest = &rest[end..];
    }
    out
}

#[tokio::test(flavor = "current_thread")]
async fn unversioned_bucket_answers_as_before() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let resp = get_versioning(&rig, &signer).await;
    resp.expect(200);
    assert!(resp.values("Status").is_empty(), "{}", resp.text());
    let put_resp = put(&rig, &signer, "k", b"one").await;
    assert_eq!(put_resp.header("x-amz-version-id"), None);
    let got = get(&rig, &signer, "k", &[]).await;
    got.expect(200);
    assert_eq!(got.header("x-amz-version-id"), None);
    assert_eq!(got.body, b"one");
    let gone = delete(&rig, &signer, "k", &[]).await;
    gone.expect(204);
    assert_eq!(gone.header("x-amz-delete-marker"), None);
    assert_eq!(gone.header("x-amz-version-id"), None);
    get(&rig, &signer, "k", &[]).await.expect(404);
    put(&rig, &signer, "n", b"null one").await;
    let got = get(&rig, &signer, "n", &[("versionId", "null")]).await;
    got.expect(200);
    assert_eq!(got.body, b"null one");
    delete(&rig, &signer, "n", &[("versionId", "null")])
        .await
        .expect(204);
    get(&rig, &signer, "n", &[]).await.expect(404);
    assert_eq!(rig.count("bucket_versioning"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_get_costs_the_same_round_trips_with_and_without_versioning() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "k", b"same").await;
    let before = rig.round_trips();
    get(&rig, &signer, "k", &[]).await.expect(200);
    let plain = rig.round_trips() - before;
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"same").await;
    let before = rig.round_trips();
    let got = get(&rig, &signer, "k", &[]).await;
    got.expect(200);
    assert!(got.header("x-amz-version-id").is_some());
    assert_eq!(rig.round_trips() - before, plain);
}

#[tokio::test(flavor = "current_thread")]
async fn configuration_is_read_back_and_never_removed() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    let mfa = b"<VersioningConfiguration><Status>Enabled</Status>\
                <MfaDelete>Enabled</MfaDelete></VersioningConfiguration>";
    let resp = set_versioning(&rig, &signer, mfa).await;
    assert_eq!(resp.status, 501, "{}", resp.text());
    let resp = set_versioning(&rig, &signer, &doc("Off")).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert_eq!(rig.count("bucket_versioning"), 0);
    set_versioning(&rig, &signer, b"<VersioningConfiguration/>")
        .await
        .expect(200);
    set_versioning(
        &rig,
        &signer,
        b"<VersioningConfiguration></VersioningConfiguration>",
    )
    .await
    .expect(200);
    assert_eq!(rig.count("bucket_versioning"), 0);
    for status in ["Enabled", "Suspended", "Enabled"] {
        set_versioning(&rig, &signer, &doc(status))
            .await
            .expect(200);
        let resp = get_versioning(&rig, &signer).await;
        resp.expect(200);
        assert_eq!(resp.values("Status"), vec![status.to_owned()]);
    }
    let ro = rig
        .key("AKIDVERSIONRO0000001", secret(), KeyStatus::Active)
        .await;
    rig.grant("AKIDVERSIONRO0000001", &b, Perm::Ro).await;
    get_versioning(&rig, &ro).await.expect(200);
    set_versioning(&rig, &ro, &doc("Suspended"))
        .await
        .expect(403);
}

#[tokio::test(flavor = "current_thread")]
async fn versions_are_kept_read_and_deleted_by_id() {
    let (rig, _, signer) = enabled_rig().await;
    let v1 = version(&put(&rig, &signer, "k", b"first").await);
    let gc_before = rig.count("gc");
    let v2 = version(&put(&rig, &signer, "k", b"second").await);
    assert_ne!(v1, v2);
    assert!(v1.starts_with("g_") && v2.starts_with("g_"));
    assert_eq!(rig.count("gc"), gc_before);

    let got = get(&rig, &signer, "k", &[]).await;
    got.expect(200);
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"second"[..], v2.clone())
    );
    let old = get(&rig, &signer, "k", &[("versionId", &v1)]).await;
    old.expect(200);
    assert_eq!(
        (old.body.as_slice(), version(&old)),
        (&b"first"[..], v1.clone())
    );
    let head = rig
        .call(
            &signer,
            Method::Head,
            &path(BUCKET, "k"),
            &[("versionId", &v1)],
            &[],
            b"",
        )
        .await;
    head.expect(200);
    assert_eq!(head.header("content-length"), Some("5"));

    let bad = get(&rig, &signer, "k", &[("versionId", "nope")]).await;
    assert_eq!((bad.status, bad.code()), (400, "InvalidArgument".into()));
    let unknown = "g_00000000000000000000000000000";
    let missing = get(&rig, &signer, "k", &[("versionId", unknown)]).await;
    assert_eq!(
        (missing.status, missing.code()),
        (404, "NoSuchVersion".into())
    );
    let missing = get(&rig, &signer, "k", &[("versionId", "null")]).await;
    assert_eq!(missing.code(), "NoSuchVersion");

    let gone = delete(&rig, &signer, "k", &[]).await;
    gone.expect(204);
    assert_eq!(gone.header("x-amz-delete-marker"), Some("true"));
    let marker = version(&gone);
    assert!(marker > v2);
    let after = get(&rig, &signer, "k", &[]).await;
    assert_eq!((after.status, after.code()), (404, "NoSuchKey".into()));
    assert_eq!(after.header("x-amz-delete-marker"), Some("true"));
    assert_eq!(after.header("x-amz-version-id"), Some(marker.as_str()));
    let of_marker = get(&rig, &signer, "k", &[("versionId", &marker)]).await;
    assert_eq!(of_marker.status, 405, "{}", of_marker.text());
    assert_eq!(of_marker.header("x-amz-delete-marker"), Some("true"));
    assert_eq!(
        get(&rig, &signer, "k", &[("versionId", &v2)]).await.body,
        b"second"
    );
    let gc_before = rig.count("gc");

    let undo = delete(&rig, &signer, "k", &[("versionId", &marker)]).await;
    undo.expect(204);
    assert_eq!(undo.header("x-amz-delete-marker"), Some("true"));
    assert_eq!(undo.header("x-amz-version-id"), Some(marker.as_str()));
    let got = get(&rig, &signer, "k", &[]).await;
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"second"[..], v2.clone())
    );

    let purge = delete(&rig, &signer, "k", &[("versionId", &v2)]).await;
    purge.expect(204);
    assert_eq!(purge.header("x-amz-delete-marker"), None);
    assert_eq!(purge.header("x-amz-version-id"), Some(v2.as_str()));
    assert!(rig.count("gc") > gc_before);
    let got = get(&rig, &signer, "k", &[]).await;
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"first"[..], v1.clone())
    );
    get(&rig, &signer, "k", &[("versionId", &v2)])
        .await
        .expect(404);
    delete(&rig, &signer, "k", &[("versionId", &v2)])
        .await
        .expect(204);
    delete(&rig, &signer, "k", &[("versionId", "bad")])
        .await
        .expect(400);
    delete(&rig, &signer, "k", &[("versionId", &v1)])
        .await
        .expect(204);
    let none = get(&rig, &signer, "k", &[]).await;
    assert_eq!(none.code(), "NoSuchKey");
    assert_eq!(none.header("x-amz-delete-marker"), None);
    put(&rig, &signer, "c", b"x").await;
    let cond = rig
        .call(
            &signer,
            Method::Delete,
            &path(BUCKET, "c"),
            &[],
            &[("if-match", "*")],
            b"",
        )
        .await;
    assert_eq!(cond.status, 501, "{}", cond.text());
}

#[tokio::test(flavor = "current_thread")]
async fn suspended_versioning_writes_the_null_version() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "k", b"before").await;
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    let v1 = version(&put(&rig, &signer, "k", b"enabled").await);
    let got = get(&rig, &signer, "k", &[("versionId", "null")]).await;
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"before"[..], "null".into())
    );

    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    let null = put(&rig, &signer, "k", b"suspended").await;
    assert_eq!(null.header("x-amz-version-id"), Some("null"));
    let got = get(&rig, &signer, "k", &[("versionId", "null")]).await;
    assert_eq!(got.body, b"suspended");
    assert_eq!(
        get(&rig, &signer, "k", &[("versionId", &v1)]).await.body,
        b"enabled"
    );
    let versions = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(
        versions,
        vec![
            ("k".into(), "null".into(), true, false),
            ("k".into(), v1.clone(), false, false),
        ]
    );
    let gone = delete(&rig, &signer, "k", &[]).await;
    assert_eq!(gone.header("x-amz-delete-marker"), Some("true"));
    assert_eq!(gone.header("x-amz-version-id"), Some("null"));
    let versions = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(
        versions,
        vec![
            ("k".into(), "null".into(), true, true),
            ("k".into(), v1.clone(), false, false),
        ]
    );
    delete(&rig, &signer, "k", &[("versionId", "null")])
        .await
        .expect(204);
    let got = get(&rig, &signer, "k", &[]).await;
    assert_eq!((got.body.as_slice(), version(&got)), (&b"enabled"[..], v1));
}

#[tokio::test(flavor = "current_thread")]
async fn list_object_versions_pages_with_markers() {
    let (rig, _, signer) = enabled_rig().await;
    let mut ids = Vec::new();
    for (key, body) in [
        ("a", "1"),
        ("a", "2"),
        ("b/x", "3"),
        ("b/y", "4"),
        ("c", "5"),
    ] {
        ids.push((
            key,
            version(&put(&rig, &signer, key, body.as_bytes()).await),
        ));
    }
    let marker = version(&delete(&rig, &signer, "c", &[]).await);
    let all = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(
        all,
        vec![
            ("a".into(), ids[1].1.clone(), true, false),
            ("a".into(), ids[0].1.clone(), false, false),
            ("b/x".into(), ids[2].1.clone(), true, false),
            ("b/y".into(), ids[3].1.clone(), true, false),
            ("c".into(), marker.clone(), true, true),
            ("c".into(), ids[4].1.clone(), false, false),
        ]
    );
    let mut paged = Vec::new();
    let mut next: Option<(String, String)> = None;
    for _ in 0..10 {
        let mut query = vec![("max-keys", "1".to_owned())];
        if let Some((key, id)) = &next {
            query.push(("key-marker", key.clone()));
            query.push(("version-id-marker", id.clone()));
        }
        let q: Vec<(&str, &str)> = query.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let page = list(&rig, &signer, &q).await;
        paged.extend(listed(&page));
        if page.values("IsTruncated") != vec!["true".to_owned()] {
            break;
        }
        next = Some((
            page.values("NextKeyMarker").remove(0),
            page.values("NextVersionIdMarker").remove(0),
        ));
    }
    assert_eq!(paged, all);
    let page = list(&rig, &signer, &[("prefix", "b/")]).await;
    assert_eq!(listed(&page).len(), 2);
    let page = list(&rig, &signer, &[("delimiter", "/")]).await;
    assert!(page.values("Prefix").contains(&"b/".to_owned()));
    assert_eq!(listed(&page).len(), 4);
    let page = list(&rig, &signer, &[("key-marker", "b/x")]).await;
    assert_eq!(listed(&page)[0].0, "b/y");
}

#[tokio::test(flavor = "current_thread")]
async fn deleting_each_page_of_versions_empties_the_bucket() {
    let (rig, _, signer) = enabled_rig().await;
    for key in ["a", "b"] {
        put(&rig, &signer, key, b"one").await;
        put(&rig, &signer, key, b"two").await;
    }
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    delete(&rig, &signer, "a", &[]).await.expect(204);
    put(&rig, &signer, "b", b"null").await;
    let mut markers: Vec<(&str, String)> = Vec::new();
    for _ in 0..10 {
        let mut query = vec![("max-keys", "1")];
        query.extend(markers.iter().map(|(name, v)| (*name, v.as_str())));
        let page = list(&rig, &signer, &query).await;
        for (key, id, _, _) in listed(&page) {
            delete(&rig, &signer, &key, &[("versionId", &id)])
                .await
                .expect(204);
        }
        if page.values("IsTruncated") != ["true"] {
            break;
        }
        markers = vec![
            ("key-marker", page.values("NextKeyMarker").remove(0)),
            (
                "version-id-marker",
                page.values("NextVersionIdMarker").remove(0),
            ),
        ];
    }
    assert_eq!(listed(&list(&rig, &signer, &[]).await), []);
    for key in ["a", "b"] {
        get(&rig, &signer, key, &[]).await.expect(404);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn resuming_after_deleting_the_current_null_version_lists_the_new_latest() {
    let (rig, _, signer) = enabled_rig().await;
    let oldest = version(&put(&rig, &signer, "k", b"one").await);
    let newest = version(&put(&rig, &signer, "k", b"two").await);
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    assert_eq!(version(&put(&rig, &signer, "k", b"current").await), "null");

    let first = list(&rig, &signer, &[("max-keys", "1")]).await;
    assert_eq!(listed(&first), [("k".into(), "null".into(), true, false)]);
    assert_eq!(first.values("IsTruncated"), ["true"]);
    let key = first.values("NextKeyMarker").remove(0);
    let id = first.values("NextVersionIdMarker").remove(0);
    let resume = [
        ("key-marker", key.as_str()),
        ("version-id-marker", id.as_str()),
    ];
    assert_eq!(
        listed(&list(&rig, &signer, &resume).await),
        [
            ("k".into(), newest.clone(), false, false),
            ("k".into(), oldest.clone(), false, false),
        ]
    );

    delete(&rig, &signer, "k", &[("versionId", "null")])
        .await
        .expect(204);
    let current = get(&rig, &signer, "k", &[]).await;
    current.expect(200);
    assert_eq!(version(&current), newest);
    assert_eq!(current.body, b"two");
    let survivors = [
        ("k".into(), newest, true, false),
        ("k".into(), oldest, false, false),
    ];
    assert_eq!(listed(&list(&rig, &signer, &[]).await), survivors);
    for _ in 0..2 {
        let next = list(&rig, &signer, &resume).await;
        assert_eq!(listed(&next), survivors);
        assert_eq!(next.values("IsTruncated"), ["false"]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_listing_goes_on_below_a_null_version_deleted_since() {
    let (rig, _, signer) = enabled_rig().await;
    let oldest = version(&put(&rig, &signer, "k", b"oldest").await);
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"null").await;
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    let newest = version(&put(&rig, &signer, "k", b"newest").await);
    let first = list(&rig, &signer, &[("max-keys", "2")]).await;
    assert_eq!(
        listed(&first),
        [
            ("k".into(), newest, true, false),
            ("k".into(), "null".into(), false, false),
        ]
    );
    delete(&rig, &signer, "k", &[("versionId", "null")])
        .await
        .expect(204);
    let key = first.values("NextKeyMarker").remove(0);
    let id = first.values("NextVersionIdMarker").remove(0);
    let next = list(
        &rig,
        &signer,
        &[("key-marker", &key), ("version-id-marker", &id)],
    )
    .await;
    assert_eq!(listed(&next), [("k".into(), oldest, false, false)]);
}

#[tokio::test(flavor = "current_thread")]
async fn copy_reads_a_version_by_id() {
    let (rig, _, signer) = enabled_rig().await;
    let v1 = version(&put(&rig, &signer, "src", b"old bytes").await);
    put(&rig, &signer, "src", b"new bytes").await;
    let copy = |source: String| {
        let rig = &rig;
        let signer = &signer;
        async move {
            rig.call(
                signer,
                Method::Put,
                &path(BUCKET, "dst"),
                &[],
                &[("x-amz-copy-source", source.as_str())],
                b"",
            )
            .await
        }
    };
    let done = copy(format!("/{BUCKET}/src?versionId={v1}")).await;
    done.expect(200);
    assert_eq!(
        done.header("x-amz-copy-source-version-id"),
        Some(v1.as_str())
    );
    let dst = version(&done);
    let got = get(&rig, &signer, "dst", &[]).await;
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"old bytes"[..], dst)
    );
    let restored = rig
        .call(
            &signer,
            Method::Put,
            &path(BUCKET, "src"),
            &[],
            &[(
                "x-amz-copy-source",
                &format!("/{BUCKET}/src?versionId={v1}"),
            )],
            b"",
        )
        .await;
    restored.expect(200);
    assert_eq!(get(&rig, &signer, "src", &[]).await.body, b"old bytes");

    let unknown = copy(format!(
        "/{BUCKET}/src?versionId=g_00000000000000000000000000000"
    ))
    .await;
    assert_eq!(unknown.code(), "NoSuchVersion");
    let marker = version(&delete(&rig, &signer, "src", &[]).await);
    let of_marker = copy(format!("/{BUCKET}/src?versionId={marker}")).await;
    assert_eq!(
        (of_marker.status, of_marker.code()),
        (400, "InvalidRequest".into())
    );
    let current = copy(format!("/{BUCKET}/src")).await;
    assert_eq!(current.code(), "NoSuchKey");
}

async fn multipart(rig: &Rig, signer: &Signer, key: &str, bytes: &[u8]) -> (String, String) {
    let created = rig
        .call(
            signer,
            Method::Post,
            &path(BUCKET, key),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    created.expect(200);
    let id = created.values("UploadId").remove(0);
    let part = rig
        .call(
            signer,
            Method::Put,
            &path(BUCKET, key),
            &[("partNumber", "1"), ("uploadId", &id)],
            &[],
            bytes,
        )
        .await;
    part.expect(200);
    let etag = part.header("etag").unwrap().to_owned();
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>\
         <ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    (id, xml)
}

/// S3 lets the last part of an upload be empty. Such a version is copied
/// and restored as any other is.
#[tokio::test(flavor = "current_thread")]
async fn copy_reads_a_version_that_ends_with_an_empty_part() {
    let (rig, _, signer) = enabled_rig().await;
    let target = path(BUCKET, "src");
    let bytes = vec![7u8; 5 * 1024 * 1024];
    let (id, xml) = multipart(&rig, &signer, "src", &bytes).await;
    let query = [("partNumber", "2"), ("uploadId", id.as_str())];
    let tail = rig
        .call(&signer, Method::Put, &target, &query, &[], b"")
        .await;
    tail.expect(200);
    let end = "</CompleteMultipartUpload>";
    let part = format!(
        "<Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part>{end}",
        tail.header("etag").unwrap()
    );
    let query = [("uploadId", id.as_str())];
    let xml = xml.replace(end, &part);
    let done = rig
        .call(&signer, Method::Post, &target, &query, &[], xml.as_bytes())
        .await;
    done.expect(200);
    let v1 = version(&done);
    put(&rig, &signer, "src", b"newer").await;

    let source = format!("/{BUCKET}/src?versionId={v1}");
    for key in ["dst", "src"] {
        let copied = rig
            .call(
                &signer,
                Method::Put,
                &path(BUCKET, key),
                &[],
                &[("x-amz-copy-source", source.as_str())],
                b"",
            )
            .await;
        copied.expect(200);
        assert!(get(&rig, &signer, key, &[]).await.body == bytes, "{key}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn complete_answers_with_its_version_also_when_retried() {
    let (rig, _, signer) = enabled_rig().await;
    let v1 = version(&put(&rig, &signer, "mp", b"single").await);
    let (id, xml) = multipart(&rig, &signer, "mp", b"multipart body").await;
    let target = path(BUCKET, "mp");
    let query = [("uploadId", id.as_str())];
    let headers = [("content-type", "application/xml")];
    let complete = || {
        rig.call(
            &signer,
            Method::Post,
            &target,
            &query,
            &headers,
            xml.as_bytes(),
        )
    };
    let done = complete().await;
    done.expect(200);
    let v2 = version(&done);
    assert_ne!(v1, v2);
    let again = complete().await;
    again.expect(200);
    assert_eq!(version(&again), v2);
    assert_eq!(
        get(&rig, &signer, "mp", &[("versionId", &v1)]).await.body,
        b"single"
    );
    assert_eq!(get(&rig, &signer, "mp", &[]).await.body, b"multipart body");
}

fn delete_body(entries: &[(&str, Option<&str>)]) -> Vec<u8> {
    let mut xml = String::from("<Delete>");
    for (key, version) in entries {
        xml.push_str(&format!("<Object><Key>{key}</Key>"));
        if let Some(v) = version {
            xml.push_str(&format!("<VersionId>{v}</VersionId>"));
        }
        xml.push_str("</Object>");
    }
    xml.push_str("</Delete>");
    xml.into_bytes()
}

async fn delete_objects(rig: &Rig, signer: &Signer, body: &[u8]) -> Resp {
    let md5 = STANDARD.encode(md5::compute(body).0);
    rig.call(
        signer,
        Method::Post,
        &format!("/{BUCKET}"),
        &[("delete", "")],
        &[("content-md5", &md5)],
        body,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn delete_objects_names_versions_and_markers() {
    let (rig, _, signer) = enabled_rig().await;
    let a1 = version(&put(&rig, &signer, "a", b"a1").await);
    let a2 = version(&put(&rig, &signer, "a", b"a2").await);
    put(&rig, &signer, "b", b"b").await;
    let body = delete_body(&[("a", Some(&a1)), ("b", None), ("a", Some("bad"))]);
    let resp = delete_objects(&rig, &signer, &body).await;
    resp.expect(200);
    let text = resp.text();
    assert!(
        text.contains(&format!("<VersionId>{a1}</VersionId>")),
        "{text}"
    );
    assert!(text.contains("<DeleteMarker>true</DeleteMarker>"), "{text}");
    assert_eq!(resp.values("DeleteMarkerVersionId").len(), 1, "{text}");
    assert_eq!(resp.values("Code"), vec!["InvalidArgument".to_owned()]);
    get(&rig, &signer, "a", &[("versionId", &a1)])
        .await
        .expect(404);
    assert_eq!(get(&rig, &signer, "a", &[]).await.body, b"a2");
    assert_eq!(get(&rig, &signer, "b", &[]).await.code(), "NoSuchKey");
    let _ = a2;
}

#[tokio::test(flavor = "current_thread")]
async fn a_catalogue_without_versioning_does_not_serve_it() {
    let rig = rig_selected();
    rig.bridge.catalog.sql.no_versioning.set(true);
    let (_, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "k", b"x").await;
    for resp in [
        set_versioning(&rig, &signer, &doc("Enabled")).await,
        get_versioning(&rig, &signer).await,
        rig.call(
            &signer,
            Method::Get,
            &format!("/{BUCKET}"),
            &[("versions", "")],
            &[],
            b"",
        )
        .await,
        get(&rig, &signer, "k", &[("versionId", "null")]).await,
        delete(&rig, &signer, "k", &[("versionId", "null")]).await,
        rig.call(
            &signer,
            Method::Put,
            &path(BUCKET, "dst"),
            &[],
            &[("x-amz-copy-source", &format!("/{BUCKET}/k?versionId=null"))],
            b"",
        )
        .await,
    ] {
        assert_eq!(resp.status, 501, "{}", resp.text());
    }
    let body = delete_body(&[("k", Some("null"))]);
    let resp = delete_objects(&rig, &signer, &body).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    let held =
        b"<Delete><Object><Key>k</Key><VersionId>null</VersionId><ETag>*</ETag></Object></Delete>";
    let resp = delete_objects(&rig, &signer, held).await;
    assert_eq!((resp.status, resp.code()), (501, "NotImplemented".into()));
    assert_eq!(get(&rig, &signer, "k", &[]).await.body, b"x");
    delete(&rig, &signer, "k", &[]).await.expect(204);
    let gone = get(&rig, &signer, "k", &[]).await;
    gone.expect(404);
    assert_eq!(gone.code(), "NoSuchKey");

    // A conditional delete reads the newest id in a statement of its own.
    let kept = put(&rig, &signer, "held", b"y").await;
    let etag = kept.header("etag").unwrap();
    for (tag, status, left) in [("\"other\"", 412, 200), (etag, 204, 404)] {
        let resp = rig
            .call(
                &signer,
                Method::Delete,
                &path(BUCKET, "held"),
                &[],
                &[("if-match", tag)],
                b"",
            )
            .await;
        resp.expect(status);
        get(&rig, &signer, "held", &[]).await.expect(left);
    }
    assert_eq!(rig.count("bucket_versioning"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_bucket_goes_once_its_only_markers_are_removed() {
    // An active delete marker keeps the bucket, as S3 does.
    let (rig, bucket, signer) = enabled_rig().await;
    let marker = version(&delete(&rig, &signer, "never-written", &[]).await);
    assert!(rig.bridge.catalog.bucket_in_use(&bucket.id).await.unwrap());
    let kept = rig.bridge.catalog.delete_bucket(&bucket).await.unwrap();
    assert!(matches!(kept, Guard::Lost));
    // Removed by its version id, the marker of a key that never held
    // data leaves nothing that keeps the bucket: its row and its floor go
    // with the bucket.
    delete(&rig, &signer, "never-written", &[("versionId", &marker)])
        .await
        .expect(204);
    assert!(listed(&list(&rig, &signer, &[]).await).is_empty());
    assert!(!rig.bridge.catalog.bucket_in_use(&bucket.id).await.unwrap());
    let gone = rig.bridge.catalog.delete_bucket(&bucket).await.unwrap();
    assert!(matches!(gone, Guard::Applied(())));
    assert_eq!(rig.count("bucket_versioning"), 0);
    assert_eq!(rig.count("generations"), 0);
    assert_eq!(rig.count("key_floors"), 0);

    // A key that held data keeps the bucket after every version of it is
    // gone, as a deleted object does without versioning.
    let (rig, bucket, signer) = enabled_rig().await;
    let v = version(&put(&rig, &signer, "k", b"data").await);
    delete(&rig, &signer, "k", &[("versionId", &v)])
        .await
        .expect(204);
    assert!(listed(&list(&rig, &signer, &[]).await).is_empty());
    let kept = rig.bridge.catalog.delete_bucket(&bucket).await.unwrap();
    assert!(matches!(kept, Guard::Lost));
    assert_eq!(rig.count("bucket_versioning"), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn an_unversioned_delete_is_refused_once_versioning_is_configured() {
    use velmora_bridge::ports::{Catalog as _, SqlValue};
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "k", b"one").await.expect(200);
    let (live, _) = rig.live(&b, "k").await.unwrap();
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
             VALUES (?1, 'Enabled', 1)",
            &[SqlValue::Text(b.id.as_str().into())],
        )
        .await
        .unwrap();
    let tombstone = velmora_bridge::recovery::tombstone_id(rig.now().plus_ms(1), &live.id, [7; 8]);
    let deleted = rig
        .bridge
        .catalog
        .delete_object_before(&b.id, "k", &tombstone, rig.now())
        .await
        .unwrap();
    assert!(!deleted, "the unversioned batch must refuse");
    let (still, _) = rig.live(&b, "k").await.unwrap();
    assert_eq!(still.id, live.id);
    assert_eq!(rig.count("gc"), 0);
    let resp = delete(&rig, &signer, "k", &[]).await;
    resp.expect(204);
    assert_eq!(resp.header("x-amz-delete-marker"), Some("true"));
    let resp = get(&rig, &signer, "k", &[("versionId", "null")]).await;
    resp.expect(200);
    assert_eq!(resp.body, b"one");
}

#[tokio::test(flavor = "current_thread")]
async fn an_unversioned_delete_objects_batch_is_refused_once_versioning_is_configured() {
    use velmora_bridge::ports::{Catalog as _, SqlValue};
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "a", b"one").await;
    put(&rig, &signer, "b", b"two").await;
    let (a, _) = rig.live(&b, "a").await.unwrap();
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
             VALUES (?1, 'Enabled', 1)",
            &[SqlValue::Text(b.id.as_str().into())],
        )
        .await
        .unwrap();
    let tombstone = velmora_bridge::recovery::tombstone_id(rig.now().plus_ms(1), &a.id, [7; 8]);
    let deleted = rig
        .bridge
        .catalog
        .delete_objects_before(
            &b.id,
            &[("a", &tombstone, rig.now()), ("b", &tombstone, rig.now())],
        )
        .await
        .unwrap();
    assert!(!deleted, "the unversioned batch must refuse");
    assert!(rig.live(&b, "a").await.is_some() && rig.live(&b, "b").await.is_some());
    let resp = delete_objects(&rig, &signer, &delete_body(&[("a", None), ("b", None)])).await;
    resp.expect(200);
    assert_eq!(
        resp.values("DeleteMarker"),
        ["true", "true"],
        "{}",
        resp.text()
    );
    for key in ["a", "b"] {
        get(&rig, &signer, key, &[("versionId", "null")])
            .await
            .expect(200);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_new_version_sorts_after_every_listed_entry() {
    let (rig, _, signer) = enabled_rig().await;
    put(&rig, &signer, "k", b"first").await;
    let marker = version(&delete(&rig, &signer, "k", &[]).await);
    let v = version(&put(&rig, &signer, "k", b"second").await);
    delete(&rig, &signer, "k", &[("versionId", &v)])
        .await
        .expect(204);
    assert_eq!(get(&rig, &signer, "k", &[]).await.code(), "NoSuchKey");
    let next = version(&put(&rig, &signer, "k", b"third").await);
    assert!(next > marker, "{next} must sort after {marker}");
    let got = get(&rig, &signer, "k", &[]).await;
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"third"[..], next.clone())
    );
    let versions = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(versions[0], ("k".into(), next.clone(), true, false));
    assert_eq!(versions[1], ("k".into(), marker, false, true));
    let first = versions[2].1.clone();
    delete(&rig, &signer, "k", &[("versionId", &first)])
        .await
        .expect(204);
    assert_eq!(get(&rig, &signer, "k", &[]).await.body, b"third");
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_keeps_the_versions_of_a_bucket_with_versioning() {
    let (rig, b, signer) = enabled_rig().await;
    let v1 = version(&put(&rig, &signer, "k", b"first").await);
    let v2 = version(&put(&rig, &signer, "k", b"second").await);
    let (current, extents) = rig.live(&b, "k").await.unwrap();
    let id = velmora_bridge::recovery::id_after(rig.now(), Some(&current.id), [9; 8]);
    let replayed = GenerationRow {
        id: id.clone(),
        ..current.clone()
    };
    let placements: Vec<ExtentPlacement> = extents
        .iter()
        .map(|e| ExtentPlacement {
            extent_id: e.id.clone(),
            seq: e.seq.unwrap(),
            plain_offset: e.plain_offset.unwrap(),
        })
        .collect();
    let outcome = rig
        .in_replay(
            rig.bridge
                .catalog
                .replay_publish(UnixMs(0), &replayed, &placements, rig.now()),
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        velmora_bridge::replay::ReplayPublish::Published
    ));
    for (v, body) in [(&v1, &b"first"[..]), (&v2, &b"second"[..])] {
        let got = get(&rig, &signer, "k", &[("versionId", v)]).await;
        assert_eq!(got.body, body);
    }
    let got = get(&rig, &signer, "k", &[]).await;
    assert_eq!(
        (got.body.as_slice(), version(&got)),
        (&b"second"[..], id.as_str().to_owned())
    );
    let older = GenerationRow {
        id: velmora_bridge::recovery::id_after(UnixMs(1), None, [3; 8]),
        ..current.clone()
    };
    let refused = rig
        .in_replay(
            rig.bridge
                .catalog
                .replay_publish(UnixMs(0), &older, &placements, rig.now()),
        )
        .await
        .unwrap();
    assert!(!matches!(
        refused,
        velmora_bridge::replay::ReplayPublish::Published
    ));

    let tomb = velmora_bridge::recovery::id_after(rig.now(), Some(&id), [5; 8]);
    assert!(rig
        .in_replay(rig.bridge.catalog.replay_tombstone(
            UnixMs(0),
            &b.id,
            "k",
            &tomb,
            rig.now(),
            rig.now()
        ))
        .await
        .unwrap());
    let gone = get(&rig, &signer, "k", &[]).await;
    assert_eq!(gone.code(), "NoSuchKey");
    assert_eq!(gone.header("x-amz-version-id"), Some(tomb.as_str()));
    assert_eq!(
        get(&rig, &signer, "k", &[("versionId", &v1)]).await.body,
        b"first"
    );
    assert!(!rig
        .in_replay(rig.bridge.catalog.replay_tombstone(
            UnixMs(0),
            &b.id,
            "k",
            &tomb,
            rig.now(),
            rig.now()
        ))
        .await
        .unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_replayed_marker_keeps_the_time_of_its_delete() {
    let (rig, _, signer) = enabled_rig().await;
    put(&rig, &signer, "k", b"one").await;
    rig.bridge.clock.advance_secs(60);
    let marker = version(&delete(&rig, &signer, "k", &[]).await);
    let before = list(&rig, &signer, &[]).await.text();

    let older = "DELETE FROM generations WHERE delete_marker = 1; \
                 INSERT INTO objects(bucket_id, key, generation_id) \
                 SELECT bucket_id, key, id FROM generations;";
    rig.bridge.catalog.sql.inner.fixture_script(older).unwrap();
    assert_eq!(get(&rig, &signer, "k", &[]).await.body, b"one");
    rig.bridge.clock.advance_secs(86_400);
    let mut next = Some(velmora_bridge::replay::ReplayCursor::start(UnixMs(0)));
    while let Some(at) = next {
        next = rig
            .in_replay(rig.bridge.replay_step(at))
            .await
            .unwrap()
            .next;
    }

    assert_eq!(list(&rig, &signer, &[]).await.text(), before);
    let read = get(&rig, &signer, "k", &[("versionId", &marker)]).await;
    let deleted = "Fri, 15 Jan 2027 08:01:00 GMT";
    assert_eq!(read.header("last-modified"), Some(deleted));
}

#[tokio::test(flavor = "current_thread")]
async fn two_null_versions_are_tolerated() {
    let (rig, _, signer) = enabled_rig().await;
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"null one").await;
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"numbered").await;
    rig.bridge.catalog.sql.no_versioning.set(true);
    put(&rig, &signer, "k", b"null two").await;
    rig.bridge.catalog.sql.no_versioning.set(false);
    let got = get(&rig, &signer, "k", &[("versionId", "null")]).await;
    assert_eq!(got.body, b"null two");
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"null three").await;
    let nulls: Vec<_> = listed(&list(&rig, &signer, &[]).await)
        .into_iter()
        .filter(|(_, v, _, _)| v == "null")
        .collect();
    assert_eq!(nulls.len(), 1, "{nulls:?}");
    assert_eq!(
        get(&rig, &signer, "k", &[("versionId", "null")]).await.body,
        b"null three"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_complete_retry_answers_as_the_original() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, xml) = multipart(&rig, &signer, "mp", b"multipart body").await;
    let target = path(BUCKET, "mp");
    let query = [("uploadId", id.as_str())];
    let headers = [("content-type", "application/xml")];
    let complete = || {
        rig.call(
            &signer,
            Method::Post,
            &target,
            &query,
            &headers,
            xml.as_bytes(),
        )
    };
    let done = complete().await;
    done.expect(200);
    assert_eq!(done.header("x-amz-version-id"), None);
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    let again = complete().await;
    again.expect(200);
    assert_eq!(again.header("x-amz-version-id"), None);
}

#[tokio::test(flavor = "current_thread")]
async fn a_group_before_the_key_marker_is_not_listed_again() {
    let (rig, _, signer) = enabled_rig().await;
    for key in ["a/1", "a/2", "b/1"] {
        put(&rig, &signer, key, b"x").await;
    }
    let page = list(&rig, &signer, &[("delimiter", "/"), ("key-marker", "a/1")]).await;
    assert_eq!(page.values("Prefix"), ["", "b/"], "{}", page.text());
}

#[tokio::test(flavor = "current_thread")]
async fn a_named_marker_answers_with_its_time() {
    let (rig, _, signer) = enabled_rig().await;
    put(&rig, &signer, "k", b"x").await;
    let marker = version(&delete(&rig, &signer, "k", &[]).await);
    for method in [Method::Get, Method::Head] {
        let resp = rig
            .call(
                &signer,
                method,
                &path(BUCKET, "k"),
                &[("versionId", &marker)],
                &[],
                b"",
            )
            .await;
        assert_eq!(resp.status, 405);
        assert_eq!(resp.header("x-amz-delete-marker"), Some("true"));
        assert_eq!(resp.header("x-amz-version-id"), Some(marker.as_str()));
        assert!(resp
            .header("last-modified")
            .is_some_and(|d| d.ends_with(" GMT")));
    }
}

fn tombstones(rig: &Rig) -> usize {
    let prefix = rig.bridge.cfg.records.tombstone_prefix();
    rig.bridge
        .safety
        .keys()
        .iter()
        .filter(|k| k.starts_with(&prefix))
        .count()
}

fn enable_before_newest_id(rig: &Rig, bucket: &Bucket) {
    enable_before(rig, bucket, "UNION ALL SELECT max(id) FROM generations");
}

/// A DeleteObject without a condition reads the newest id with the status,
/// so the change has to land before its first write.
fn enable_before_tombstone(rig: &Rig, bucket: &Bucket) {
    enable_before(rig, bucket, "INSERT INTO key_floors");
}

fn enable_before(rig: &Rig, bucket: &Bucket, read: &'static str) {
    *rig.bridge.catalog.sql.before_matching.borrow_mut() = Some((
        read,
        0,
        format!(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
             VALUES ('{}', 'Enabled', 1);",
            bucket.id.as_str()
        ),
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn configuring_versioning_waits_for_its_switch() {
    use velmora_bridge::ports::SqlValue;
    let rig = rig_selected_without_versioning_puts();
    let (b, signer) = rig.standard(BUCKET).await;
    for status in ["Enabled", "Suspended"] {
        let resp = set_versioning(&rig, &signer, &doc(status)).await;
        assert_eq!(resp.code(), "NotImplemented", "{status}");
    }
    assert_eq!(rig.count("bucket_versioning"), 0);
    let resp = get_versioning(&rig, &signer).await;
    resp.expect(200);
    assert!(!resp.text().contains("<Status>"), "{}", resp.text());
    put(&rig, &signer, "k", b"one").await.expect(200);
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
             VALUES (?1, 'Enabled', 1)",
            &[SqlValue::Text(b.id.as_str().into())],
        )
        .await
        .unwrap();
    assert!(get_versioning(&rig, &signer)
        .await
        .text()
        .contains("<Status>Enabled</Status>"));
    let resp = delete(&rig, &signer, "k", &[]).await;
    resp.expect(204);
    assert_eq!(resp.header("x-amz-delete-marker"), Some("true"));
    get(&rig, &signer, "k", &[("versionId", "null")])
        .await
        .expect(200);
    let v = version(&put(&rig, &signer, "k", b"two").await);
    assert_ne!(v, "null");
    assert_eq!(listed(&list(&rig, &signer, &[]).await).len(), 3);
    let resp = set_versioning(&rig, &signer, &doc("Suspended")).await;
    assert_eq!(resp.code(), "NotImplemented");
}

#[tokio::test(flavor = "current_thread")]
async fn a_mixed_delete_objects_on_an_unversioned_bucket_deletes_plainly() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "a", b"a").await;
    put(&rig, &signer, "b", b"b").await;
    let resp = delete_objects(
        &rig,
        &signer,
        &delete_body(&[("a", Some("null")), ("b", None)]),
    )
    .await;
    resp.expect(200);
    assert!(resp.values("Code").is_empty(), "{}", resp.text());
    assert_eq!(resp.values("DeleteMarker"), Vec::<String>::new());
    for key in ["a", "b"] {
        assert_eq!(get(&rig, &signer, key, &[]).await.code(), "NoSuchKey");
    }
    assert_eq!(tombstones(&rig), 2);
    assert_eq!(rig.count("generations WHERE state = 'live'"), 0);
    assert_eq!(rig.count("bucket_versioning"), 0);
    assert_eq!(rig.live(&b, "b").await, None);
}

#[tokio::test(flavor = "current_thread")]
async fn an_older_replayed_tombstone_changes_nothing() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"one").await.expect(200);
    let before = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(before, [("k".into(), "null".into(), true, false)]);
    let old = velmora_bridge::recovery::id_after(UnixMs(1), None, [3; 8]);
    assert!(!rig
        .in_replay(rig.bridge.catalog.replay_tombstone(
            UnixMs(0),
            &b.id,
            "k",
            &old,
            rig.now(),
            rig.now()
        ))
        .await
        .unwrap());
    assert_eq!(listed(&list(&rig, &signer, &[]).await), before);
    assert_eq!(get(&rig, &signer, "k", &[]).await.body, b"one");
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    let v = version(&put(&rig, &signer, "k", b"two").await);
    let old = velmora_bridge::recovery::id_after(UnixMs(2), None, [4; 8]);
    assert!(!rig
        .in_replay(rig.bridge.catalog.replay_tombstone(
            UnixMs(0),
            &b.id,
            "k",
            &old,
            rig.now(),
            rig.now()
        ))
        .await
        .unwrap());
    let after = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(after.len(), 2, "{after:?}");
    assert!(after.iter().all(|(_, _, _, marker)| !marker));
    assert_eq!(version(&get(&rig, &signer, "k", &[]).await), v);
}

#[tokio::test(flavor = "current_thread")]
async fn a_listing_pages_over_two_null_entries() {
    let (rig, _, signer) = enabled_rig().await;
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    put(&rig, &signer, "k", b"null one").await;
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    let numbered = version(&put(&rig, &signer, "k", b"numbered").await);
    rig.bridge.catalog.sql.no_versioning.set(true);
    put(&rig, &signer, "k", b"null two").await;
    rig.bridge.catalog.sql.no_versioning.set(false);
    put(&rig, &signer, "k", b"numbered two").await;
    let whole = listed(&list(&rig, &signer, &[]).await);
    let nulls = whole.iter().filter(|(_, v, _, _)| v == "null").count();
    assert_eq!(nulls, 1, "{whole:?}");
    let mut paged = Vec::new();
    let mut query: Vec<(String, String)> = Vec::new();
    for _ in 0..10 {
        let mut q: Vec<(&str, &str)> = vec![("max-keys", "1")];
        q.extend(query.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let page = list(&rig, &signer, &q).await;
        page.expect(200);
        paged.extend(listed(&page));
        let key = page.values("NextKeyMarker");
        let version = page.values("NextVersionIdMarker");
        if page.values("IsTruncated") != ["true"] {
            break;
        }
        query = vec![
            ("key-marker".into(), key[0].clone()),
            ("version-id-marker".into(), version[0].clone()),
        ];
    }
    assert_eq!(paged, whole);
    assert!(whole.iter().all(|(_, v, _, _)| v != &numbered), "{whole:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn retiring_two_null_versions_collects_their_shared_extents() {
    use velmora_bridge::ports::SqlValue;
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    set_versioning(&rig, &signer, &doc("Suspended"))
        .await
        .expect(200);
    for (n, key) in ["put", "delete"].into_iter().enumerate() {
        put(&rig, &signer, key, b"shared bytes").await.expect(200);
        let (g1, _) = rig.live(&b, key).await.unwrap();
        let twin = velmora_bridge::recovery::id_after(UnixMs(1), None, [n as u8 + 1; 8]);
        let ids = [
            SqlValue::Text(twin.as_str().into()),
            SqlValue::Text(g1.id.as_str().into()),
        ];
        for sql in [
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, checksum_json, \
               content_json, user_meta_json, extent_count, created_at, retired_at, versioned, \
               delete_marker) \
             SELECT ?1, bucket_id, key, state, size, etag, checksum_json, content_json, \
               user_meta_json, extent_count, created_at, retired_at, 0, 0 \
             FROM generations WHERE id = ?2",
            "INSERT INTO generation_extents(generation_id, seq, extent_id, plain_offset) \
             SELECT ?1, seq, extent_id, plain_offset FROM generation_extents \
             WHERE generation_id = ?2",
        ] {
            rig.bridge
                .catalog
                .sql
                .inner
                .fixture_exec(sql, &ids)
                .await
                .unwrap();
        }
        let shared = format!(
            "(SELECT extent_id FROM generation_extents WHERE generation_id = '{}')",
            g1.id.as_str()
        );
        assert!(rig.count(&format!("outbox WHERE extent_id IN {shared}")) > 0);
        assert_eq!(rig.count(&format!("gc WHERE extent_id IN {shared}")), 0);
        if key == "put" {
            put(&rig, &signer, key, b"next").await.expect(200);
        } else {
            delete(&rig, &signer, key, &[("versionId", "null")])
                .await
                .expect(204);
        }
        assert_eq!(
            rig.count(&format!(
                "generations WHERE id IN ('{}', '{}') AND state = 'live'",
                g1.id.as_str(),
                twin.as_str()
            )),
            0,
            "{key}"
        );
        let extents = rig.count(&format!(
            "generation_extents WHERE generation_id = '{}'",
            g1.id.as_str()
        ));
        assert_eq!(
            rig.count(&format!("gc WHERE extent_id IN {shared}")),
            3 * extents,
            "{key}"
        );
        assert_eq!(
            rig.count(&format!(
                "outbox WHERE extent_id IN {shared} AND stage NOT IN ('done', 'cancelled')"
            )),
            0,
            "{key}"
        );
    }
}

fn tombstone_ids(rig: &Rig) -> Vec<GenerationId> {
    let prefix = format!("{}del/", rig.bridge.cfg.records.root());
    let mut ids: Vec<GenerationId> = rig
        .bridge
        .safety
        .keys()
        .iter()
        .filter_map(|k| k.strip_prefix(&prefix))
        .map(GenerationId::new)
        .collect();
    ids.sort();
    ids
}

async fn a_kept_record_replays_as_a_marker(rig: &Rig, signer: &Signer, b: &Bucket, key: &str) {
    let ids = tombstone_ids(rig);
    assert_eq!(ids.len(), 1, "the refused delete's record stays");
    let (live, _) = rig.live(b, key).await.unwrap();
    assert!(rig
        .in_replay(rig.bridge.catalog.replay_tombstone(
            UnixMs(0),
            &b.id,
            key,
            &ids[0],
            rig.now(),
            rig.now()
        ))
        .await
        .unwrap());
    let gone = get(rig, signer, key, &[]).await;
    assert_eq!(gone.code(), "NoSuchKey");
    assert_eq!(gone.header("x-amz-version-id"), Some(ids[0].as_str()));
    let kept = get(rig, signer, key, &[("versionId", "null")]).await;
    kept.expect(200);
    assert_eq!(rig.live(b, key).await, None);
    assert_eq!(
        rig.count(&format!(
            "generations WHERE id = '{}' AND state = 'live'",
            live.id.as_str()
        )),
        1
    );
    delete(rig, signer, key, &[("versionId", ids[0].as_str())])
        .await
        .expect(204);
    let back = get(rig, signer, key, &[]).await;
    back.expect(200);
    assert_eq!(back.body, kept.body);
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_unversioned_delete_keeps_its_record() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "k", b"one").await.expect(200);
    enable_before_tombstone(&rig, &b);
    let resp = delete(&rig, &signer, "k", &[]).await;
    assert_eq!(resp.code(), "SlowDown");
    assert_eq!(rig.count("bucket_versioning"), 1);
    get(&rig, &signer, "k", &[]).await.expect(200);
    a_kept_record_replays_as_a_marker(&rig, &signer, &b, "k").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_conditional_delete_keeps_its_record() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    let etag = put(&rig, &signer, "k", b"one")
        .await
        .header("etag")
        .unwrap()
        .to_owned();
    enable_before_newest_id(&rig, &b);
    let resp = rig
        .call(
            &signer,
            Method::Delete,
            &path(BUCKET, "k"),
            &[],
            &[("if-match", &etag)],
            b"",
        )
        .await;
    assert_eq!(resp.code(), "NotImplemented");
    assert_eq!(rig.count("bucket_versioning"), 1);
    get(&rig, &signer, "k", &[]).await.expect(200);
    a_kept_record_replays_as_a_marker(&rig, &signer, &b, "k").await;
}

#[tokio::test(flavor = "current_thread")]
async fn delete_objects_takes_no_etag_beside_versions() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    let etag = put(&rig, &signer, "k", b"one")
        .await
        .header("etag")
        .unwrap()
        .to_owned();
    let held = format!("<Object><Key>k</Key><ETag>{etag}</ETag></Object>");
    let objects = [
        format!("<Object><Key>k</Key><VersionId>null</VersionId><ETag>{etag}</ETag></Object>"),
        format!("<Object><Key>a</Key><VersionId>null</VersionId></Object>{held}"),
    ];
    for objects in &objects {
        let body = format!("<Delete>{objects}</Delete>");
        let resp = delete_objects(&rig, &signer, body.as_bytes()).await;
        assert_eq!((resp.status, resp.code()), (501, "NotImplemented".into()));
    }
    let body = format!("<Delete>{held}</Delete>");

    enable_before_newest_id(&rig, &b);
    let resp = delete_objects(&rig, &signer, body.as_bytes()).await;
    resp.expect(200);
    assert_eq!(resp.values("Code"), ["NotImplemented"], "{}", resp.text());
    assert_eq!(rig.count("bucket_versioning"), 1);
    get(&rig, &signer, "k", &[]).await.expect(200);

    let resp = delete_objects(&rig, &signer, body.as_bytes()).await;
    assert_eq!((resp.status, resp.code()), (501, "NotImplemented".into()));
    assert_eq!(get(&rig, &signer, "k", &[]).await.body, b"one");
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_unversioned_delete_objects_keeps_its_records() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "a", b"one").await;
    enable_before(&rig, &b, "LEFT JOIN key_floors f ON f.bucket_id");
    let resp = delete_objects(&rig, &signer, &delete_body(&[("a", None)])).await;
    resp.expect(200);
    assert_eq!(rig.count("bucket_versioning"), 1, "{}", resp.text());
    assert_eq!(resp.values("Code"), ["SlowDown"], "{}", resp.text());
    get(&rig, &signer, "a", &[]).await.expect(200);
    a_kept_record_replays_as_a_marker(&rig, &signer, &b, "a").await;
}

#[tokio::test(flavor = "current_thread")]
async fn replaying_the_same_records_twice_lists_the_same() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "k", b"one").await.expect(200);
    put(&rig, &signer, "j", b"jay").await.expect(200);
    enable_before_tombstone(&rig, &b);
    assert_eq!(delete(&rig, &signer, "k", &[]).await.code(), "SlowDown");
    let j_marker = delete(&rig, &signer, "j", &[]).await;
    j_marker.expect(204);
    let j_marker = j_marker.header("x-amz-version-id").unwrap().to_owned();
    put(&rig, &signer, "j", b"jay two").await.expect(200);
    let ids = tombstone_ids(&rig);
    assert_eq!(ids.len(), 2, "{ids:?}");
    let mut records: Vec<(String, GenerationId)> = ids
        .into_iter()
        .map(|id| {
            let key = if id.as_str() == j_marker { "j" } else { "k" };
            (key.to_owned(), id)
        })
        .collect();
    records.push((
        "k".into(),
        velmora_bridge::recovery::id_after(UnixMs(1), None, [3; 8]),
    ));
    records.sort_by(|a, b| a.1.cmp(&b.1));
    let mut listings = Vec::new();
    for _ in 0..2 {
        for (key, id) in &records {
            rig.in_replay(rig.bridge.catalog.replay_tombstone(
                UnixMs(0),
                &b.id,
                key,
                id,
                rig.now(),
                rig.now(),
            ))
            .await
            .unwrap();
        }
        listings.push(listed(&list(&rig, &signer, &[]).await));
    }
    assert_eq!(listings[0], listings[1]);
    let markers: Vec<_> = listings[0].iter().filter(|e| e.3).collect();
    assert_eq!(markers.len(), 2, "{:?}", listings[0]);
    assert_eq!(get(&rig, &signer, "j", &[]).await.body, b"jay two");
}

#[tokio::test(flavor = "current_thread")]
async fn a_replayed_marker_put_meanwhile_is_refused_in_the_batch() {
    let (rig, b, signer) = enabled_rig().await;
    let v = version(&put(&rig, &signer, "k", b"one").await);
    let marker = velmora_bridge::recovery::id_after(rig.now().plus_ms(5), None, [9; 8]);
    *rig.bridge.catalog.sql.before_matching.borrow_mut() = Some((
        "SELECT max(id) FROM generations WHERE bucket_id",
        0,
        format!(
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, checksum_json, \
               content_json, user_meta_json, extent_count, created_at, retired_at, versioned, \
               delete_marker) \
             VALUES ('{m}', '{b}', 'k', 'deleted', 0, '', NULL, '{{}}', '{{}}', 0, 1, 1, 1, 1); \
             DELETE FROM objects WHERE bucket_id = '{b}' AND key = 'k';",
            m = marker.as_str(),
            b = b.id.as_str()
        ),
    ));
    assert!(!rig
        .in_replay(rig.bridge.catalog.replay_tombstone(
            UnixMs(0),
            &b.id,
            "k",
            &marker,
            rig.now(),
            rig.now()
        ))
        .await
        .unwrap());
    assert!(rig.bridge.catalog.sql.before_matching.borrow().is_none());
    let entries = listed(&list(&rig, &signer, &[]).await);
    assert_eq!(
        entries,
        [
            ("k".into(), marker.as_str().to_owned(), true, true),
            ("k".into(), v.clone(), false, false),
        ]
    );
    assert_eq!(
        get(&rig, &signer, "k", &[("versionId", &v)]).await.body,
        b"one"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_of_the_current_source_names_its_version() {
    async fn copy(rig: &Rig, signer: &Signer, from: &str) -> Resp {
        let source = format!("/{BUCKET}/{from}");
        let resp = rig
            .call(
                signer,
                Method::Put,
                &path(BUCKET, "dst"),
                &[],
                &[("x-amz-copy-source", source.as_str())],
                b"",
            )
            .await;
        resp.expect(200);
        resp
    }
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    put(&rig, &signer, "old", b"before").await;
    assert_eq!(
        copy(&rig, &signer, "old")
            .await
            .header("x-amz-copy-source-version-id"),
        None
    );
    set_versioning(&rig, &signer, &doc("Enabled"))
        .await
        .expect(200);
    assert_eq!(
        copy(&rig, &signer, "old")
            .await
            .header("x-amz-copy-source-version-id"),
        Some("null")
    );
    let v = version(&put(&rig, &signer, "src", b"bytes").await);
    assert_eq!(
        copy(&rig, &signer, "src")
            .await
            .header("x-amz-copy-source-version-id"),
        Some(v.as_str())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_version_entry_names_its_version() {
    let (rig, _, signer) = enabled_rig().await;
    put(&rig, &signer, "k", b"x").await;
    let resp = delete_objects(
        &rig,
        &signer,
        &delete_body(&[("k", Some("not-a-version")), ("j", None)]),
    )
    .await;
    resp.expect(200);
    let text = resp.text();
    assert!(
        text.contains(
            "<Error><Key>k</Key><VersionId>not-a-version</VersionId>\
             <Code>InvalidArgument</Code>"
        ),
        "{text}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_nul_in_a_listing_bound_names_no_key() {
    let (rig, _, signer) = enabled_rig().await;
    put(&rig, &signer, "a", b"x").await;
    put(&rig, &signer, "b", b"y").await;
    // Echoed in the document, a NUL needs `encoding-type=url`.
    let plain = rig
        .call(
            &signer,
            Method::Get,
            &format!("/{BUCKET}"),
            &[("versions", ""), ("prefix", "a\0b")],
            &[],
            b"",
        )
        .await;
    assert_eq!(plain.status, 400, "{}", plain.text());
    assert_eq!(plain.code(), "InvalidArgument");
    let url = ("encoding-type", "url");
    assert!(listed(&list(&rig, &signer, &[("prefix", "a\0b"), url]).await).is_empty());
    let keys = |resp: &Resp| -> Vec<String> { listed(resp).into_iter().map(|e| e.0).collect() };
    let page = list(&rig, &signer, &[("key-marker", "a\0"), url]).await;
    assert_eq!(keys(&page), ["b"]);
    let page = list(
        &rig,
        &signer,
        &[("key-marker", "a\0"), ("version-id-marker", "null"), url],
    )
    .await;
    assert_eq!(keys(&page), ["b"]);
    let page = list(
        &rig,
        &signer,
        &[("key-marker", "a\0/x"), ("delimiter", "/"), url],
    )
    .await;
    assert_eq!(keys(&page), ["b"]);
}

#[tokio::test(flavor = "current_thread")]
async fn an_overloaded_version_scan_answers_slow_down() {
    let (rig, _, signer) = enabled_rig().await;
    put(&rig, &signer, "k", b"x").await;
    rig.bridge
        .catalog
        .sql
        .overload_matching
        .set(Some("ORDER BY key, id DESC LIMIT"));
    let resp = rig
        .call(
            &signer,
            Method::Get,
            &format!("/{BUCKET}"),
            &[("versions", "")],
            &[],
            b"",
        )
        .await;
    assert!(rig.bridge.catalog.sql.overload_matching.get().is_none());
    assert_eq!(resp.status, 503, "{}", resp.text());
    assert_eq!(resp.code(), "SlowDown");
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_write_below_a_removed_marker_does_not_keep_the_bucket() {
    let (rig, bucket, signer) = enabled_rig().await;
    let stalled = velmora_bridge::recovery::id_after(rig.now(), None, [1; 8]);
    rig.bridge
        .catalog
        .raise_floor(&bucket.id, "k", &stalled, true)
        .await
        .unwrap();
    assert!(rig.bridge.catalog.bucket_in_use(&bucket.id).await.unwrap());
    let marker = version(&delete(&rig, &signer, "k", &[]).await);
    assert!(marker.as_str() > stalled.as_str());
    delete(&rig, &signer, "k", &[("versionId", &marker)])
        .await
        .expect(204);
    assert!(!rig.bridge.catalog.bucket_in_use(&bucket.id).await.unwrap());
    let gone = rig.bridge.catalog.delete_bucket(&bucket).await.unwrap();
    assert!(matches!(gone, Guard::Applied(())));
}
