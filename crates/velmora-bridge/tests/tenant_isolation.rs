//! The isolation rule of the S3 path: a key acts only on buckets whose
//! `owner` is the key's `principal`, whatever grant rows say.
//!
//! Tenant A's key holds a forged `rw` grant row on tenant B's bucket (the
//! admin route refuses such a grant, so a row like it can only be stale
//! or written around the API). Every S3 route refuses it with the
//! standard `403 AccessDenied`, whose body names nothing of B, and leaves
//! B's data as it was. A key without any grant on B's bucket still gets
//! exactly the `NoSuchBucket` of a bucket that does not exist. Rows that
//! hold the same value in both columns (production's `admin` rows, and
//! every other rig in these tests) behave as before; the rule costs no
//! catalogue round trip.

mod service_support;

use base64::Engine as _;
use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::*;

const TENANT_A: &str = "t_aaaaaaaaaaaaaaaa";
const TENANT_B: &str = "t_bbbbbbbbbbbbbbbb";
const A_BUCKET: &str = "tenant-a-files";
const B_BUCKET: &str = "tenant-b-files";
const A_KEY: &str = "AKIDTENANTA000000001";
const B_KEY: &str = "AKIDTENANTB000000001";
/// Tenant A's second key: no grant on B's bucket at all.
const A_PLAIN_KEY: &str = "AKIDTENANTA000000002";
const SECRET_OBJECT: &str = "secret/plan.txt";
const SECRET_BODY: &[u8] = b"tenant b only";
const TOKEN: &str = "admin-token-fixture-admin-token-fixture";

struct World {
    rig: Rig,
    a_bucket: Bucket,
    b_bucket: Bucket,
    a: Signer,
    b: Signer,
    a_plain: Signer,
    /// An open upload of B in B's bucket, with one part.
    b_upload: String,
}

/// Two tenants, each with a bucket and a key; A's key also holds a
/// forged `rw` grant row on B's bucket. B stores one object and opens
/// one multipart upload.
async fn world() -> World {
    let rig = rig_selected();
    let a_bucket = rig.bucket_owned(A_BUCKET, true, TENANT_A).await;
    let b_bucket = rig.bucket_owned(B_BUCKET, true, TENANT_B).await;
    let a = rig
        .key_of(A_KEY, secret(), KeyStatus::Active, TENANT_A)
        .await;
    let b = rig
        .key_of(B_KEY, secret(), KeyStatus::Active, TENANT_B)
        .await;
    let a_plain = rig
        .key_of(A_PLAIN_KEY, secret(), KeyStatus::Active, TENANT_A)
        .await;
    rig.grant(A_KEY, &a_bucket, Perm::Rw).await;
    rig.grant(A_PLAIN_KEY, &a_bucket, Perm::Rw).await;
    rig.grant(B_KEY, &b_bucket, Perm::Rw).await;
    // The forged row: `put_grant` is the unconditional catalogue upsert.
    rig.grant(A_KEY, &b_bucket, Perm::Rw).await;

    rig.put(&b, B_BUCKET, SECRET_OBJECT, SECRET_BODY)
        .await
        .expect(200);
    let b_upload = create_upload(&rig, &b, B_BUCKET, "b-upload").await;
    upload_part(&rig, &b, B_BUCKET, "b-upload", &b_upload, 1, b"part one")
        .await
        .expect(200);
    World {
        rig,
        a_bucket,
        b_bucket,
        a,
        b,
        a_plain,
        b_upload,
    }
}

async fn create_upload(rig: &Rig, signer: &Signer, bucket: &str, key: &str) -> String {
    let created = rig
        .call(
            signer,
            Method::Post,
            &path(bucket, key),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    created.expect(200);
    created.values("UploadId").remove(0)
}

async fn upload_part(
    rig: &Rig,
    signer: &Signer,
    bucket: &str,
    key: &str,
    id: &str,
    n: u16,
    body: &[u8],
) -> Resp {
    let n = n.to_string();
    rig.call(
        signer,
        Method::Put,
        &path(bucket, key),
        &[("partNumber", &n), ("uploadId", id)],
        &[],
        body,
    )
    .await
}

async fn complete_upload(
    rig: &Rig,
    signer: &Signer,
    bucket: &str,
    key: &str,
    id: &str,
    etags: &[&str],
) -> Resp {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (i, etag) in etags.iter().enumerate() {
        xml.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{etag}</ETag></Part>",
            i + 1
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    rig.call(
        signer,
        Method::Post,
        &path(bucket, key),
        &[("uploadId", id)],
        &[("content-type", "application/xml")],
        xml.as_bytes(),
    )
    .await
}

fn delete_xml(keys: &[&str]) -> (String, String) {
    let mut xml = String::from("<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    for key in keys {
        xml.push_str(&format!("<Object><Key>{key}</Key></Object>"));
    }
    xml.push_str("</Delete>");
    let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(xml.as_bytes()).0);
    (xml, md5)
}

fn copy_source(bucket: &str, key: &str) -> String {
    format!("/{bucket}/{}", uri_encode(key, true))
}

/// The standard refusal, and nothing in it (body or headers) that names
/// B's bucket, B's tenant or B's object.
#[track_caller]
fn refused(resp: &Resp, what: &str) {
    assert_eq!(resp.status, 403, "{what}: {}", resp.text());
    if !resp.body.is_empty() {
        assert_eq!(resp.code(), "AccessDenied", "{what}: {}", resp.text());
        assert_eq!(resp.message(), "Access Denied", "{what}");
    }
    let mut seen = resp.text();
    for (name, value) in &resp.headers {
        seen.push_str(name);
        seen.push_str(value);
    }
    for leak in [B_BUCKET, TENANT_B, SECRET_OBJECT, "b-upload", B_KEY] {
        assert!(!seen.contains(leak), "{what} names {leak}: {seen}");
    }
}

/// B's object, B's upload and the catalogue rows of B's bucket are as
/// `world` left them.
async fn b_untouched(w: &World) {
    let got = w
        .rig
        .call(
            &w.b,
            Method::Get,
            &path(B_BUCKET, SECRET_OBJECT),
            &[],
            &[],
            b"",
        )
        .await;
    got.expect(200);
    assert_eq!(got.body, SECRET_BODY);
    let listed = w
        .rig
        .call(
            &w.b,
            Method::Get,
            &format!("/{B_BUCKET}"),
            &[("list-type", "2")],
            &[],
            b"",
        )
        .await;
    listed.expect(200);
    assert_eq!(listed.values("Key"), [SECRET_OBJECT]);
    let parts = w
        .rig
        .call(
            &w.b,
            Method::Get,
            &path(B_BUCKET, "b-upload"),
            &[("uploadId", &w.b_upload)],
            &[],
            b"",
        )
        .await;
    parts.expect(200);
    assert_eq!(parts.values("PartNumber"), ["1"]);
    let rows = w
        .rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT COUNT(*) FROM generations WHERE bucket_id = ?1",
            &[SqlValue::Text(w.b_bucket.id.as_str().to_string())],
        )
        .await
        .unwrap();
    assert_eq!(
        rows[0],
        vec![SqlValue::Int(1)],
        "B has exactly its one object"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn object_reads_and_writes_across_owners_are_access_denied() {
    let w = world().await;
    let (rig, a) = (&w.rig, &w.a);
    let object = path(B_BUCKET, SECRET_OBJECT);

    refused(
        &rig.call(a, Method::Get, &object, &[], &[], b"").await,
        "GetObject",
    );
    refused(
        &rig.call(a, Method::Get, &object, &[], &[("range", "bytes=0-3")], b"")
            .await,
        "ranged GetObject",
    );
    refused(&rig.head(a, B_BUCKET, SECRET_OBJECT).await, "HeadObject");
    refused(
        &rig.put(a, B_BUCKET, SECRET_OBJECT, b"overwritten").await,
        "PutObject over B's object",
    );
    refused(
        &rig.put(a, B_BUCKET, "planted", b"planted").await,
        "PutObject of a new key",
    );
    refused(
        &rig.call(a, Method::Delete, &object, &[], &[], b"").await,
        "DeleteObject",
    );
    let (xml, md5) = delete_xml(&[SECRET_OBJECT]);
    refused(
        &rig.call(
            a,
            Method::Post,
            &format!("/{B_BUCKET}"),
            &[("delete", "")],
            &[("content-md5", &md5)],
            xml.as_bytes(),
        )
        .await,
        "DeleteObjects",
    );
    b_untouched(&w).await;
}

#[tokio::test(flavor = "current_thread")]
async fn bucket_calls_and_listings_across_owners_are_access_denied() {
    let w = world().await;
    let (rig, a) = (&w.rig, &w.a);
    let bucket = format!("/{B_BUCKET}");

    refused(
        &rig.call(a, Method::Get, &bucket, &[("list-type", "2")], &[], b"")
            .await,
        "ListObjectsV2",
    );
    refused(
        &rig.call(a, Method::Get, &bucket, &[], &[], b"").await,
        "ListObjects (V1)",
    );
    refused(
        &rig.call(a, Method::Head, &bucket, &[], &[], b"").await,
        "HeadBucket",
    );
    refused(
        &rig.call(a, Method::Get, &bucket, &[("location", "")], &[], b"")
            .await,
        "GetBucketLocation",
    );
    refused(
        &rig.call(a, Method::Put, &bucket, &[], &[], b"").await,
        "CreateBucket (signed)",
    );
    refused(
        &rig.call(a, Method::Delete, &bucket, &[], &[], b"").await,
        "DeleteBucket (signed)",
    );
    b_untouched(&w).await;
}

#[tokio::test(flavor = "current_thread")]
async fn multipart_across_owners_is_access_denied() {
    let w = world().await;
    let (rig, a) = (&w.rig, &w.a);
    let upload = path(B_BUCKET, "b-upload");

    refused(
        &rig.call(
            a,
            Method::Post,
            &path(B_BUCKET, "mine"),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await,
        "CreateMultipartUpload",
    );
    refused(
        &upload_part(
            rig,
            a,
            B_BUCKET,
            "b-upload",
            &w.b_upload,
            2,
            b"planted part",
        )
        .await,
        "UploadPart into B's upload",
    );
    refused(
        &upload_part(
            rig,
            a,
            B_BUCKET,
            "b-upload",
            &w.b_upload,
            1,
            b"replaced part",
        )
        .await,
        "UploadPart over B's part",
    );
    refused(
        &complete_upload(rig, a, B_BUCKET, "b-upload", &w.b_upload, &["\"0\""]).await,
        "CompleteMultipartUpload",
    );
    refused(
        &rig.call(
            a,
            Method::Delete,
            &upload,
            &[("uploadId", &w.b_upload)],
            &[],
            b"",
        )
        .await,
        "AbortMultipartUpload",
    );
    refused(
        &rig.call(
            a,
            Method::Get,
            &upload,
            &[("uploadId", &w.b_upload)],
            &[],
            b"",
        )
        .await,
        "ListParts",
    );
    refused(
        &rig.call(
            a,
            Method::Get,
            &format!("/{B_BUCKET}"),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await,
        "ListMultipartUploads",
    );
    b_untouched(&w).await;
}

#[tokio::test(flavor = "current_thread")]
async fn copies_never_read_a_source_of_another_owner() {
    let w = world().await;
    let (rig, a) = (&w.rig, &w.a);
    let source = copy_source(B_BUCKET, SECRET_OBJECT);

    // Inside B's bucket: the addressed bucket is B's.
    refused(
        &rig.call(
            a,
            Method::Put,
            &path(B_BUCKET, "copied"),
            &[],
            &[("x-amz-copy-source", &source)],
            b"",
        )
        .await,
        "CopyObject within B's bucket",
    );
    // Into A's bucket from B's: a source in another bucket is refused
    // for every key before any lookup (`501`, as for an `admin` key), so
    // the answer is the same whether the bucket exists, and nothing of
    // it is read.
    let cross = rig
        .call(
            a,
            Method::Put,
            &path(A_BUCKET, "copied"),
            &[],
            &[("x-amz-copy-source", &source)],
            b"",
        )
        .await;
    cross.expect_error(501, "NotImplemented");
    let absent = rig
        .call(
            a,
            Method::Put,
            &path(A_BUCKET, "copied"),
            &[],
            &[(
                "x-amz-copy-source",
                &copy_source("no-such-bucket", SECRET_OBJECT),
            )],
            b"",
        )
        .await;
    assert_eq!(
        (cross.status, cross.body.clone()),
        (absent.status, absent.body)
    );
    assert!(rig.live(&w.a_bucket, "copied").await.is_none());

    // UploadPartCopy: into B's upload, and into A's own upload from B.
    refused(
        &rig.call(
            a,
            Method::Put,
            &path(B_BUCKET, "b-upload"),
            &[("partNumber", "2"), ("uploadId", &w.b_upload)],
            &[("x-amz-copy-source", &source)],
            b"",
        )
        .await,
        "UploadPartCopy into B's upload",
    );
    let own = create_upload(rig, a, A_BUCKET, "a-upload").await;
    rig.call(
        a,
        Method::Put,
        &path(A_BUCKET, "a-upload"),
        &[("partNumber", "1"), ("uploadId", &own)],
        &[("x-amz-copy-source", &source)],
        b"",
    )
    .await
    .expect_error(501, "NotImplemented");
    b_untouched(&w).await;
}

#[tokio::test(flavor = "current_thread")]
async fn presigned_requests_across_owners_are_access_denied() {
    let w = world().await;
    let (rig, a) = (&w.rig, &w.a);
    let now = rig.now();
    let object = path(B_BUCKET, SECRET_OBJECT);

    refused(&rig.send(presign(a, now, &object)).await, "presigned GET");
    refused(
        &rig.send(presign_request(a, now, Method::Head, &object, &[], HOST))
            .await,
        "presigned HEAD",
    );
    let mut put = presign_request(a, now, Method::Put, &object, &[], HOST);
    put.body = b"overwritten".to_vec();
    put.set_header("content-length", "11");
    refused(&rig.send(put).await, "presigned PUT");
    let mut part = presign_request(
        a,
        now,
        Method::Put,
        &path(B_BUCKET, "b-upload"),
        &[("partNumber", "1"), ("uploadId", &w.b_upload)],
        HOST,
    );
    part.body = b"replaced".to_vec();
    part.set_header("content-length", "8");
    refused(&rig.send(part).await, "presigned UploadPart");
    b_untouched(&w).await;

    // The same presigned URLs signed by B's own key work: the refusal is
    // the owner rule, not the presigned form.
    rig.send(presign(&w.b, now, &object)).await.expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn list_buckets_shows_only_buckets_of_the_keys_owner() {
    let w = world().await;
    let rig = &w.rig;
    let listed = rig.call(&w.a, Method::Get, "/", &[], &[], b"").await;
    listed.expect(200);
    assert_eq!(listed.values("Name"), [A_BUCKET]);
    assert!(!listed.text().contains(B_BUCKET));
    let listed = rig.call(&w.b, Method::Get, "/", &[], &[], b"").await;
    listed.expect(200);
    assert_eq!(listed.values("Name"), [B_BUCKET]);
}

#[tokio::test(flavor = "current_thread")]
async fn without_a_grant_another_owners_bucket_does_not_exist() {
    let w = world().await;
    let (rig, plain) = (&w.rig, &w.a_plain);
    for bucket in [B_BUCKET, "no-such-bucket"] {
        let object = path(bucket, SECRET_OBJECT);
        let answers = [
            rig.call(plain, Method::Get, &object, &[], &[], b"").await,
            rig.put(plain, bucket, SECRET_OBJECT, b"x").await,
            rig.call(
                plain,
                Method::Get,
                &format!("/{bucket}"),
                &[("list-type", "2")],
                &[],
                b"",
            )
            .await,
            rig.call(plain, Method::Post, &object, &[("uploads", "")], &[], b"")
                .await,
            rig.send(presign(plain, rig.now(), &object)).await,
        ];
        for got in answers {
            got.expect_error(404, "NoSuchBucket");
            assert!(!got.text().contains(TENANT_B));
        }
    }
    // Byte for byte the answer of a bucket that does not exist.
    let b = rig
        .call(plain, Method::Get, &path(B_BUCKET, "k"), &[], &[], b"")
        .await;
    let none = rig
        .call(
            plain,
            Method::Get,
            &path("no-such-bucket", "k"),
            &[],
            &[],
            b"",
        )
        .await;
    assert_eq!(
        (b.status, &b.headers, &b.body),
        (none.status, &none.headers, &none.body)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_tenant_key_works_in_full_on_its_own_bucket() {
    let w = world().await;
    let (rig, a) = (&w.rig, &w.a);
    rig.put(a, A_BUCKET, "doc", b"hello").await.expect(200);
    let got = rig
        .call(a, Method::Get, &path(A_BUCKET, "doc"), &[], &[], b"")
        .await;
    got.expect(200);
    assert_eq!(got.body, b"hello");
    rig.head(a, A_BUCKET, "doc").await.expect(200);
    rig.send(presign(a, rig.now(), &path(A_BUCKET, "doc")))
        .await
        .expect(200);
    rig.call(
        a,
        Method::Put,
        &path(A_BUCKET, "doc-copy"),
        &[],
        &[("x-amz-copy-source", &copy_source(A_BUCKET, "doc"))],
        b"",
    )
    .await
    .expect(200);
    let id = create_upload(rig, a, A_BUCKET, "big").await;
    let sent = upload_part(rig, a, A_BUCKET, "big", &id, 1, b"part").await;
    sent.expect(200);
    let etag = sent.header("etag").unwrap().to_owned();
    complete_upload(rig, a, A_BUCKET, "big", &id, &[&etag])
        .await
        .expect(200);
    let listed = rig
        .call(
            a,
            Method::Get,
            &format!("/{A_BUCKET}"),
            &[("list-type", "2")],
            &[],
            b"",
        )
        .await;
    listed.expect(200);
    assert_eq!(listed.values("Key"), ["big", "doc", "doc-copy"]);
}

/// The rule reads only what every request already reads: a request
/// costs the same catalogue round trips with tenant rows as with legacy
/// rows, and a refusal costs no more than an answer.
#[tokio::test(flavor = "current_thread")]
async fn the_rule_adds_no_catalogue_round_trip() {
    let w = world().await;
    let rig = &w.rig;
    let legacy_bucket = rig.bucket("legacy-files", true).await;
    let legacy = rig
        .key("AKIDLEGACY0000000001", secret(), KeyStatus::Active)
        .await;
    rig.grant("AKIDLEGACY0000000001", &legacy_bucket, Perm::Rw)
        .await;
    rig.put(&legacy, "legacy-files", "doc", b"hello")
        .await
        .expect(200);
    rig.put(&w.a, A_BUCKET, "doc", b"hello").await.expect(200);

    let trips = |req: Req| async move {
        let before = rig.round_trips();
        let resp = rig.send(req).await;
        (resp.status, rig.round_trips() - before)
    };
    let now = rig.now();
    let head = |s: &Signer, bucket: &str| {
        s.sign(
            now,
            Method::Head,
            &format!("/{bucket}"),
            &[],
            &[],
            Vec::new(),
        )
    };
    let get = |s: &Signer, bucket: &str| {
        s.sign(now, Method::Get, &path(bucket, "doc"), &[], &[], Vec::new())
    };

    // HeadBucket is authentication alone: the key row, the bucket row
    // and the grant row, one read each.
    assert_eq!(trips(head(&legacy, "legacy-files")).await, (200, 3));
    assert_eq!(trips(head(&w.a, A_BUCKET)).await, (200, 3));
    assert_eq!(trips(head(&w.a, B_BUCKET)).await, (403, 3));

    let (status, legacy_get) = trips(get(&legacy, "legacy-files")).await;
    assert_eq!(status, 200);
    assert_eq!(trips(get(&w.a, A_BUCKET)).await, (200, legacy_get));
    // Refused at authentication: nothing past the three reads.
    assert_eq!(trips(get(&w.a, B_BUCKET)).await, (403, 3));

    // Multipart authenticates on its own path, with the same three reads
    // (and the restore check once authorized).
    let create = |s: &Signer, bucket: &str| {
        s.sign(
            now,
            Method::Post,
            &path(bucket, "up"),
            &[("uploads", "")],
            &[],
            Vec::new(),
        )
    };
    let (status, legacy_create) = trips(create(&legacy, "legacy-files")).await;
    assert_eq!(status, 200);
    assert_eq!(trips(create(&w.a, A_BUCKET)).await, (200, legacy_create));
    assert_eq!(trips(create(&w.a, B_BUCKET)).await, (403, 3));

    // ListBuckets: one read after authentication, for either kind of row.
    let root = |s: &Signer| s.sign(now, Method::Get, "/", &[], &[], Vec::new());
    let (status, legacy_root) = trips(root(&legacy)).await;
    assert_eq!(status, 200);
    assert_eq!(trips(root(&w.a)).await, (200, legacy_root));
}

// ---------------------------------------------------------------------------
// The admin routes never write a grant across owners
// ---------------------------------------------------------------------------

async fn admin(rig: &Rig, method: Method, target: &str, body: Value) -> Resp {
    let body = body.to_string().into_bytes();
    rig.send(Req {
        method,
        target: target.to_string(),
        headers: vec![
            ("authorization".to_string(), format!("Bearer {TOKEN}")),
            ("content-type".to_string(), "application/json".to_string()),
            ("content-length".to_string(), body.len().to_string()),
        ],
        body,
    })
    .await
}

async fn grant_rows(rig: &Rig, akid: &str) -> Vec<Row> {
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT b.name, g.perm FROM grants g JOIN buckets b ON b.id = g.bucket_id \
             WHERE g.access_key_id = ?1 ORDER BY b.name",
            &[SqlValue::Text(akid.to_string())],
        )
        .await
        .unwrap()
}

fn row(name: &str, perm: &str) -> Row {
    vec![
        SqlValue::Text(name.to_string()),
        SqlValue::Text(perm.to_string()),
    ]
}

#[tokio::test(flavor = "current_thread")]
async fn admin_grant_route_refuses_a_grant_across_owners() {
    let w = world().await;
    let rig = &w.rig;
    let legacy_bucket = rig.bucket("legacy-files", true).await;
    rig.key("AKIDLEGACY0000000001", secret(), KeyStatus::Active)
        .await;

    // An `admin` key on a tenant's bucket, and a tenant's key on another
    // tenant's or on an `admin` bucket: all refused, nothing written.
    for (akid, bucket) in [
        ("AKIDLEGACY0000000001", A_BUCKET),
        (A_PLAIN_KEY, B_BUCKET),
        (A_PLAIN_KEY, "legacy-files"),
        (B_KEY, A_BUCKET),
    ] {
        let before = grant_rows(rig, akid).await;
        for perm in ["ro", "rw"] {
            let resp = admin(
                rig,
                Method::Post,
                &format!("/_admin/keys/{akid}/grants"),
                json!({ "bucket": bucket, "perm": perm }),
            )
            .await;
            assert_eq!(resp.status, 409, "{akid} on {bucket}: {}", resp.text());
            let v: Value = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(v["error"], "CrossOwnerGrantRefused");
        }
        assert_eq!(grant_rows(rig, akid).await, before, "{akid} on {bucket}");
    }

    // A grant row that already crosses owners (the forged one) is not
    // reported as a narrowing, and is not widened or rewritten.
    let resp = admin(
        rig,
        Method::Post,
        &format!("/_admin/keys/{A_KEY}/grants"),
        json!({ "bucket": B_BUCKET, "perm": "ro" }),
    )
    .await;
    assert_eq!(resp.status, 409, "{}", resp.text());
    let v: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["error"], "CrossOwnerGrantRefused");

    // Within one owner the route works as before: legacy and tenant.
    for (akid, bucket) in [("AKIDLEGACY0000000001", "legacy-files"), (B_KEY, B_BUCKET)] {
        let resp = admin(
            rig,
            Method::Post,
            &format!("/_admin/keys/{akid}/grants"),
            json!({ "bucket": bucket, "perm": "rw" }),
        )
        .await;
        assert_eq!(resp.status, 200, "{akid} on {bucket}: {}", resp.text());
    }
    assert_eq!(
        grant_rows(rig, "AKIDLEGACY0000000001").await,
        [row("legacy-files", "rw")]
    );
    // An unknown key and an unknown bucket still say which is missing.
    let resp = admin(
        rig,
        Method::Post,
        "/_admin/keys/AKIDNOSUCHKEY0000001/grants",
        json!({ "bucket": "legacy-files", "perm": "rw" }),
    )
    .await;
    assert_eq!(resp.status, 404, "{}", resp.text());
    let _ = legacy_bucket;
}

#[tokio::test(flavor = "current_thread")]
async fn admin_key_minting_refuses_a_bucket_of_another_owner() {
    let w = world().await;
    let rig = &w.rig;
    rig.bucket("legacy-files", true).await;
    let keys_before = rig.count("access_keys");
    let grants_before = rig.count("grants");
    for buckets in [vec![A_BUCKET], vec!["legacy-files", B_BUCKET]] {
        let resp = admin(
            rig,
            Method::Post,
            "/_admin/keys",
            json!({ "buckets": buckets, "perm": "rw" }),
        )
        .await;
        assert_eq!(resp.status, 409, "{buckets:?}: {}", resp.text());
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"], "CrossOwnerGrantRefused");
        assert!(v.get("secret").is_none());
    }
    assert_eq!(rig.count("access_keys"), keys_before);
    assert_eq!(rig.count("grants"), grants_before);
    // An `admin` bucket alone mints as before.
    let resp = admin(
        rig,
        Method::Post,
        "/_admin/keys",
        json!({ "buckets": ["legacy-files"], "perm": "rw" }),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
}
