mod intent_support;
mod service_support;

use std::cell::Cell;
use std::rc::Rc;

use base64::Engine as _;
use intent_support::*;
use service_support::*;
use velmora::rng::SystemRng;
use velmora_bridge::config::{BridgeConfig, GcMode, Maintenance, FULL_GC_GRACE_MS};
use velmora_bridge::crypto::{open_manifest, seal_manifest};
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::recovery::{read_tombstone_record, TombstoneRecord};
use velmora_bridge::replay::{ReplayCursor, ReplayLimits};
use velmora_bridge::testkit::StoredBlob;
use velmora_bridge::*;

const OTHER: &str = "attic";
const FROM: &str = "a/src";
const TO: &str = "b/dst";

fn small(seed: u8) -> Vec<u8> {
    pattern(seed, 700)
}

fn tick(rig: &Rig) {
    rig.bridge.clock.advance_ms(1000);
}

async fn put_at(rig: &Rig, signer: &Signer, bucket: &str, key: &str, body: &[u8]) {
    rig.put(signer, bucket, key, body).await.expect(200);
    tick(rig);
}

/// Copies `key` onto itself with other metadata: the bytes and the ETag
/// stay, the object does not.
async fn retitle(rig: &Rig, signer: &Signer, bucket: &str, key: &str) {
    let source = format!("/{bucket}/{}", uri_encode(key, true));
    let headers = [
        ("x-amz-copy-source", source.as_str()),
        ("x-amz-metadata-directive", "REPLACE"),
        ("x-amz-meta-title", "changed"),
    ];
    rig.call(signer, Method::Put, &path(bucket, key), &[], &headers, b"")
        .await
        .expect(200);
    tick(rig);
}

async fn remove(rig: &Rig, signer: &Signer, bucket: &str, key: &str) {
    rig.call(signer, Method::Delete, &path(bucket, key), &[], &[], b"")
        .await
        .expect(204);
    tick(rig);
}

async fn generation(rig: &Rig, signer: &Signer, bucket: &str, key: &str) -> String {
    let head = rig.head(signer, bucket, key).await;
    let name = head.expect(200).header("x-kofra-generation");
    name.expect("a HEAD names its generation").to_owned()
}

async fn begin(rig: &Rig, signer: &Signer, bucket: &str, key: &str) -> String {
    let query = [("uploads", "")];
    let resp = rig
        .call(signer, Method::Post, &path(bucket, key), &query, &[], b"")
        .await;
    resp.expect(200).values("UploadId").remove(0)
}

async fn finish(rig: &Rig, signer: &Signer, bucket: &str, key: &str, id: &str, body: &[u8]) {
    let query = [("partNumber", "1"), ("uploadId", id)];
    let part = rig
        .call(signer, Method::Put, &path(bucket, key), &query, &[], body)
        .await;
    let etag = part.expect(200).header("etag").unwrap().replace('"', "");
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part>\
         </CompleteMultipartUpload>"
    );
    let query = [("uploadId", id)];
    let path = path(bucket, key);
    rig.call(signer, Method::Post, &path, &query, &[], xml.as_bytes())
        .await
        .expect(200);
    tick(rig);
}

async fn copied_to(rig: &Rig, signer: &Signer, bucket: &str, key: &str, body: &[u8]) -> String {
    let id = begin(rig, signer, bucket, key).await;
    finish(rig, signer, bucket, key, &id, body).await;
    id
}

fn held(key: &str, generation: &str) -> String {
    format!("<Object><Key>{key}</Key><Generation>{generation}</Generation></Object>")
}

fn moved(key: &str, generation: &str, (bucket, to, upload): (&str, &str, &str)) -> String {
    format!(
        "<Object><Key>{key}</Key><Generation>{generation}</Generation><WhileCopied>\
         <Bucket>{bucket}</Bucket><Key>{to}</Key><UploadId>{upload}</UploadId></WhileCopied></Object>"
    )
}

fn delete_req(rig: &Rig, signer: &Signer, bucket: &str, objects: &str) -> Req {
    let xml = format!("<Delete>{objects}</Delete>");
    let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(xml.as_bytes()).0);
    signer.sign(
        rig.now(),
        Method::Post,
        &format!("/{bucket}"),
        &[("delete", "")],
        &[("content-md5", &md5)],
        xml.into_bytes(),
    )
}

async fn delete(rig: &Rig, signer: &Signer, objects: &str) -> Resp {
    rig.send(delete_req(rig, signer, BUCKET, objects)).await
}

/// `Deleted`, or the code the one key of the request was reported with.
fn outcome(resp: &Resp) -> String {
    resp.expect(200);
    match resp.values("Code").pop() {
        Some(code) => code,
        None => {
            assert!(resp.text().contains("<Deleted>"), "{}", resp.text());
            "Deleted".into()
        }
    }
}

/// All that a delete could leave behind. A refused one leaves nothing.
fn footprint(rig: &Rig) -> (Vec<i64>, Vec<String>, Vec<String>) {
    let tables = ["generations", "objects", "key_floors", "extents", "gc"];
    let records = keys_under(rig, "m/");
    (
        tables.iter().map(|t| rig.count(t)).collect(),
        records,
        live(rig),
    )
}

fn live(rig: &Rig) -> Vec<String> {
    column(
        rig,
        "SELECT bucket_id || '/' || key || '=' || generation_id FROM objects ORDER BY 1",
    )
}

fn is_live(rig: &Rig, generation: &str) -> bool {
    live(rig)
        .iter()
        .any(|o| o.ends_with(&format!("={generation}")))
}

fn unrecorded(rig: &Rig) -> i64 {
    number(
        rig,
        "SELECT COUNT(*) FROM key_floors WHERE unpublished <> 0",
    )
}

/// How many records of a delete apply in a replay, and how many are void.
async fn tombstones(rig: &Rig) -> [usize; 2] {
    let mut found = [0; 2];
    for key in keys_under(rig, "m/del/") {
        let record = read_tombstone_record(&rig.bridge.safety.inner, &rig.bridge.kek, &key);
        match record.await.unwrap().unwrap() {
            TombstoneRecord::Applies(_) => found[0] += 1,
            TombstoneRecord::Void => found[1] += 1,
            TombstoneRecord::Held(_) => {}
        }
    }
    found
}

/// Loses the catalogue and rebuilds it from the recovery records.
async fn rebuild(rig: &Rig) {
    for table in [
        "generation_extents",
        "outbox",
        "key_floors",
        "verifications",
        "articles",
        "upload_parts",
        "uploads",
        "gc",
        "objects",
        "extents",
        "generations",
        "grants",
        "access_keys",
        "buckets",
    ] {
        sql(rig, &format!("DELETE FROM {table};"));
    }
    replay(rig).await;
    rig.key(AKID, secret(), KeyStatus::Active).await;
    for name in [BUCKET, OTHER] {
        if let Some(bucket) = rig.bridge.catalog.bucket_by_name(name).await.unwrap() {
            rig.grant(AKID, &bucket, Perm::Rw).await;
        }
    }
}

async fn replay(rig: &Rig) {
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    while let Some(at) = cursor {
        let step = rig.bridge.replay_step_within(at, ReplayLimits::default());
        let mut step = rig.in_replay(step).await.unwrap();
        assert!(step.unreadable.is_empty(), "{step:?}");
        cursor = step.next.take();
    }
}

struct Scene {
    rig: Rig,
    signer: Signer,
    source: String,
    upload: String,
}

/// `FROM` was copied to `TO` of the bucket `to` through a multipart upload.
async fn copied(to: &str) -> Scene {
    copied_in(small_config(), to).await
}

async fn copied_in(cfg: BridgeConfig, to: &str) -> Scene {
    let rig = rig_with_selected(NoNntp, cfg);
    let (_, signer) = rig.standard(BUCKET).await;
    let other = rig.bucket(OTHER, true).await;
    rig.grant(AKID, &other, Perm::Rw).await;
    put_at(&rig, &signer, BUCKET, FROM, &small(1)).await;
    let source = generation(&rig, &signer, BUCKET, FROM).await;
    let upload = copied_to(&rig, &signer, to, TO, &small(1)).await;
    Scene {
        rig,
        signer,
        source,
        upload,
    }
}

impl Scene {
    fn entry(&self, to: &str) -> String {
        moved(FROM, &self.source, (to, TO, &self.upload))
    }

    async fn delete(&self, to: &str) -> Resp {
        delete(&self.rig, &self.signer, &self.entry(to)).await
    }

    fn kept(&self) -> bool {
        is_live(&self.rig, &self.source)
    }
}

/// What an `ETag` cannot see, and why a console names generations: both
/// deletes below are answered as they always were, and a file is lost.
#[tokio::test(flavor = "current_thread")]
async fn an_etag_tells_neither_a_rewrite_nor_a_lost_copy() {
    let rig = small_rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let etag = md5_etag(&small(1)).replace('"', "&quot;");
    let entry = format!("<Object><Key>{FROM}</Key><ETag>{etag}</ETag></Object>");
    put_at(&rig, &signer, BUCKET, FROM, &small(1)).await;
    put_at(&rig, &signer, BUCKET, FROM, &small(1)).await;
    assert_eq!(outcome(&delete(&rig, &signer, &entry).await), "Deleted");

    put_at(&rig, &signer, BUCKET, FROM, &small(1)).await;
    copied_to(&rig, &signer, BUCKET, TO, &small(1)).await;
    remove(&rig, &signer, BUCKET, TO).await;
    assert_eq!(outcome(&delete(&rig, &signer, &entry).await), "Deleted");
    assert!(live(&rig).is_empty(), "neither the file nor its copy");
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_names_the_generation_it_answers_for() {
    let rig = small_rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let mut seen = Vec::new();
    for change in 0..3 {
        match change {
            0 | 1 => put_at(&rig, &signer, BUCKET, "k", &small(1)).await,
            _ => retitle(&rig, &signer, BUCKET, "k").await,
        }
        let name = generation(&rig, &signer, BUCKET, "k").await;
        assert!(is_live(&rig, &name), "change {change}");
        let etag = md5_etag(&small(1));
        for (method, headers, status) in [
            (Method::Get, vec![], 200),
            (Method::Head, vec![], 200),
            (Method::Get, vec![("range", "bytes=0-9")], 206),
            (Method::Head, vec![("range", "bytes=0-9")], 200),
            (Method::Get, vec![("if-none-match", etag.as_str())], 304),
            (Method::Head, vec![("if-none-match", etag.as_str())], 304),
        ] {
            let what = format!("{method:?} {status} after {change}");
            let path = path(BUCKET, "k");
            let read = rig.call(&signer, method, &path, &[], &headers, b"").await;
            let named = read.expect(status).header("x-kofra-generation");
            assert_eq!(named, Some(name.as_str()), "{what}");
            assert_eq!(read.header("etag"), Some(etag.as_str()), "{what}");
            // Once, and under no name of ours.
            let with_id = read.headers.iter().filter(|(_, v)| v.contains(&name));
            assert_eq!(with_id.count(), 1, "{what}");
            for (header, _) in &read.headers {
                assert!(!header.contains("velmora"), "{what}: {header}");
            }
        }
        assert!(!seen.contains(&name), "change {change} kept the generation");
        seen.push(name);
    }
    let gone = get(&rig, &signer, "none").await;
    assert_eq!(gone.expect(404).header("x-kofra-generation"), None);

    // Where no delete can be held to it, no generation is offered.
    rig.bridge.catalog.sql.no_versioning.set(true);
    let read = get(&rig, &signer, "k").await;
    assert_eq!(read.expect(200).header("x-kofra-generation"), None);
}

#[tokio::test(flavor = "current_thread")]
async fn a_delete_takes_only_the_generation_it_names() {
    let rig = small_rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let keys = ["live", "same-bytes", "same-bytes-headers", "recreated"];
    let mut objects = String::new();
    for key in keys {
        put_at(&rig, &signer, BUCKET, key, &small(1)).await;
        objects.push_str(&held(key, &generation(&rig, &signer, BUCKET, key).await));
    }
    objects.push_str(&held("none", "g_00000000000000000000000000000"));
    put_at(&rig, &signer, BUCKET, "same-bytes", &small(1)).await;
    retitle(&rig, &signer, BUCKET, "same-bytes-headers").await;
    remove(&rig, &signer, BUCKET, "recreated").await;
    put_at(&rig, &signer, BUCKET, "recreated", &small(1)).await;

    let resp = delete(&rig, &signer, &objects).await;
    assert_eq!(
        resp.expect(200).text(),
        "<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Deleted><Key>live</Key></Deleted>\
         <Error><Key>same-bytes</Key><Code>PreconditionFailed</Code>\
         <Message>At least one of the preconditions you specified did not hold.</Message></Error>\
         <Error><Key>same-bytes-headers</Key><Code>PreconditionFailed</Code>\
         <Message>At least one of the preconditions you specified did not hold.</Message></Error>\
         <Error><Key>recreated</Key><Code>PreconditionFailed</Code>\
         <Message>At least one of the preconditions you specified did not hold.</Message></Error>\
         <Error><Key>none</Key><Code>NoSuchKey</Code>\
         <Message>The specified key does not exist.</Message></Error></DeleteResult>"
    );
    let left = column(&rig, "SELECT key FROM objects ORDER BY key");
    assert_eq!(left, ["recreated", "same-bytes", "same-bytes-headers"]);

    // Sent again, nothing of it applies and nothing is left behind.
    let before = footprint(&rig);
    let again = delete(&rig, &signer, &objects).await;
    assert_eq!(again.values("Code")[0], "NoSuchKey");
    assert_eq!(again.values("Code").len(), 5);
    assert_eq!(footprint(&rig), before);
    rebuild(&rig).await;
    assert_eq!(live(&rig), before.2);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Replaced,
    ReplacedBySameBytes,
    Retitled,
    Deleted,
    Recopied,
}

const CHANGES: [Change; 5] = [
    Change::Replaced,
    Change::ReplacedBySameBytes,
    Change::Retitled,
    Change::Deleted,
    Change::Recopied,
];

async fn change(s: &Scene, bucket: &str, key: &str, change: Change) {
    let (rig, signer) = (&s.rig, &s.signer);
    match change {
        Change::Replaced => put_at(rig, signer, bucket, key, &small(9)).await,
        Change::ReplacedBySameBytes => put_at(rig, signer, bucket, key, &small(1)).await,
        Change::Retitled => retitle(rig, signer, bucket, key).await,
        Change::Deleted => remove(rig, signer, bucket, key).await,
        Change::Recopied => {
            copied_to(rig, signer, bucket, key, &small(1)).await;
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_move_deletes_its_source_only_while_its_own_copy_is_there() {
    for to in [BUCKET, OTHER] {
        let s = copied(to).await;
        assert_eq!(outcome(&s.delete(to).await), "Deleted");
        assert!(!s.kept());
        assert_eq!(unrecorded(&s.rig), 0);
        let after = live(&s.rig);
        assert_eq!(after.len(), 1, "the copy is what is left");
        assert_eq!(outcome(&s.delete(to).await), "NoSuchKey");
        rebuild(&s.rig).await;
        assert_eq!(live(&s.rig), after);

        for what in CHANGES {
            let s = copied(to).await;
            change(&s, to, TO, what).await;
            let before = footprint(&s.rig);
            let answer = s.delete(to).await;
            assert_eq!(outcome(&answer), "DestinationChanged", "{to} {what:?}");
            assert_eq!(footprint(&s.rig), before, "{to} {what:?}");
            // The destination is judged first, whatever became of the source.
            remove(&s.rig, &s.signer, BUCKET, FROM).await;
            assert_eq!(outcome(&s.delete(to).await), "DestinationChanged");
        }
        for what in CHANGES {
            let s = copied(to).await;
            change(&s, BUCKET, FROM, what).await;
            let before = footprint(&s.rig);
            let expected = match what {
                Change::Deleted => "NoSuchKey",
                _ => "PreconditionFailed",
            };
            assert_eq!(outcome(&s.delete(to).await), expected, "{to} {what:?}");
            assert_eq!(footprint(&s.rig), before, "{to} {what:?}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn only_the_completed_upload_of_that_very_key_counts_as_the_copy() {
    let s = copied(BUCKET).await;
    let (rig, signer) = (&s.rig, &s.signer);
    let open = begin(rig, signer, BUCKET, "open").await;
    let aborted = begin(rig, signer, BUCKET, TO).await;
    rig.call(
        signer,
        Method::Delete,
        &path(BUCKET, TO),
        &[("uploadId", &aborted)],
        &[],
        b"",
    )
    .await
    .expect(204);
    put_at(rig, signer, BUCKET, "open", &small(1)).await;
    let elsewhere = copied_to(rig, signer, OTHER, TO, &small(1)).await;
    let before = footprint(rig);
    let unknown = "0123456789abcdef0123456789abcdef".to_string();
    for (bucket, key, upload) in [
        (BUCKET, "open", &open),
        (BUCKET, TO, &aborted),
        (BUCKET, TO, &unknown),
        (BUCKET, TO, &elsewhere),
        (OTHER, TO, &s.upload),
        (BUCKET, "open", &s.upload),
        (BUCKET, "none", &s.upload),
    ] {
        let resp = delete(rig, signer, &moved(FROM, &s.source, (bucket, key, upload))).await;
        let what = format!("{bucket} {key} {upload}");
        assert_eq!(outcome(&resp), "DestinationChanged", "{what}");
        assert_eq!(footprint(rig), before, "{what}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_destination_out_of_reach_tells_nothing() {
    let s = copied(OTHER).await;
    let (rig, signer) = (&s.rig, &s.signer);
    let foreign = rig.bucket_owned("foreign", true, "someone-else").await;
    let owner = rig
        .key_of("AKFOREIGN", secret(), KeyStatus::Active, "someone-else")
        .await;
    rig.grant(&owner.akid, &foreign, Perm::Rw).await;
    let theirs = copied_to(rig, &owner, "foreign", TO, &small(1)).await;
    let attic = rig.bridge.catalog.bucket_by_name(OTHER).await.unwrap();
    let revoke = |bucket: &Bucket| {
        let id = bucket.id.as_str();
        sql(
            rig,
            &format!("DELETE FROM grants WHERE access_key_id = '{AKID}' AND bucket_id = '{id}';"),
        );
    };
    revoke(attic.as_ref().unwrap());
    let before = footprint(rig);
    let mut answers = Vec::new();
    for (bucket, upload) in [
        (OTHER, &s.upload),
        ("foreign", &theirs),
        ("no-such-bucket", &s.upload),
        ("No Bucket Name", &s.upload),
    ] {
        let resp = delete(rig, signer, &moved(FROM, &s.source, (bucket, TO, upload))).await;
        assert_eq!(outcome(&resp), "AccessDenied", "{bucket}");
        assert!(!resp.text().contains(bucket), "{}", resp.text());
        answers.push(resp.text());
        assert_eq!(footprint(rig), before, "{bucket}");
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    // Nor is another key of the request held up by it.
    put_at(rig, signer, BUCKET, "k", &small(2)).await;
    let own = held("k", &generation(rig, signer, BUCKET, "k").await);
    let resp = delete(rig, signer, &format!("{}{own}", s.entry(OTHER))).await;
    assert_eq!(resp.values("Code"), ["AccessDenied"]);
    get(rig, signer, "k").await.expect(404);

    // To read the destination is enough; to read the source is not.
    rig.grant(AKID, &attic.unwrap(), Perm::Ro).await;
    let reader = rig.key("AKREADER", secret(), KeyStatus::Active).await;
    let vault = rig.bridge.catalog.bucket_by_name(BUCKET).await.unwrap();
    rig.grant(&reader.akid, &vault.unwrap(), Perm::Ro).await;
    delete(rig, &reader, &s.entry(OTHER))
        .await
        .expect_error(403, "AccessDenied");
    assert!(s.kept());
    assert_eq!(outcome(&s.delete(OTHER).await), "Deleted");
}

#[tokio::test(flavor = "current_thread")]
async fn a_condition_that_cannot_be_honoured_deletes_nothing() {
    let s = copied(BUCKET).await;
    let (rig, signer) = (&s.rig, &s.signer);
    put_at(rig, signer, BUCKET, "plain", &small(3)).await;
    let to = generation(rig, signer, BUCKET, TO).await;
    let before = footprint(rig);
    let (g, id) = (&s.source, &s.upload);
    let copy = |inner: &str| {
        format!(
            "<Object><Key>{FROM}</Key><Generation>{g}</Generation>\
             <WhileCopied>{inner}</WhileCopied></Object>"
        )
    };
    let field = |extra: &str| {
        format!("<Object><Key>{FROM}</Key><Generation>{g}</Generation>{extra}</Object>")
    };
    let in_order = format!("<Bucket>{BUCKET}</Bucket><Key>{TO}</Key><UploadId>{id}</UploadId>");
    let malformed = [
        held(FROM, ""),
        held(FROM, "*"),
        held(FROM, "g_1"),
        held(FROM, &g.to_uppercase()),
        held(FROM, &format!("{g} ")),
        field(&format!("<Generation>{g}</Generation>")),
        format!("<Object><Key>{FROM}</Key><WhileCopied>{in_order}</WhileCopied></Object>"),
        copy(""),
        copy(&format!("<Bucket>{BUCKET}</Bucket><Key>{TO}</Key>")),
        copy(&format!(
            "<Key>{TO}</Key><Bucket>{BUCKET}</Bucket><UploadId>{id}</UploadId>"
        )),
        copy(&format!("{in_order}<Size>1</Size>")),
        copy(&format!(
            "<Bucket></Bucket><Key>{TO}</Key><UploadId>{id}</UploadId>"
        )),
        copy(&format!(
            "<Bucket>{BUCKET}</Bucket><Key>{TO}</Key><UploadId>{id}0</UploadId>"
        )),
        copy(&format!(
            "<Bucket>{BUCKET}</Bucket><Key>{TO}<a>b</a></Key><UploadId>{id}</UploadId>"
        )),
        // The copy a move leaves is never the object it deletes.
        moved(TO, &to, (BUCKET, TO, id)),
    ];
    let unsupported = [
        field("<ETag>*</ETag>"),
        field("<VersionId>null</VersionId>"),
        format!("{}<Object><Key>{FROM}</Key></Object>", s.entry(BUCKET)),
        format!("{}{}", s.entry(BUCKET), held(FROM, g)),
        format!("{}{}", held(FROM, g), held(FROM, &to)),
        format!(
            "{}<Object><Key>x</Key><VersionId>null</VersionId></Object>",
            s.entry(BUCKET)
        ),
    ];
    for (entries, status) in [(&malformed[..], 400), (&unsupported[..], 501)] {
        for entry in entries {
            let objects = format!("<Object><Key>plain</Key></Object>{entry}");
            let resp = delete(rig, signer, &objects).await;
            assert_eq!(resp.status, status, "{entry}: {}", resp.text());
            assert_eq!(footprint(rig), before, "{entry}");
        }
    }

    rig.bridge.catalog.sql.no_versioning.set(true);
    for entry in [held(FROM, g), s.entry(BUCKET)] {
        let objects = format!("<Object><Key>plain</Key></Object>{entry}");
        delete(rig, signer, &objects)
            .await
            .expect_error(501, "NotImplemented");
        assert_eq!(footprint(rig), before, "a catalogue without generations");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn versioning_on_either_side_refuses_the_delete() {
    for versioned in [BUCKET, OTHER] {
        for during in [false, true] {
            let s = copied(OTHER).await;
            let (rig, signer) = (&s.rig, &s.signer);
            let bucket = rig.bridge.catalog.bucket_by_name(versioned).await.unwrap();
            let configure = format!(
                "INSERT INTO bucket_versioning (bucket_id, status, updated_at_ms) \
                 VALUES ('{}', 'Enabled', 1);",
                bucket.unwrap().id
            );
            if during {
                let delete = start(rig, delete_req(rig, signer, BUCKET, &s.entry(OTHER)));
                rig.bridge.catalog.sql.before_matching.replace(Some((
                    "DELETE FROM objects",
                    0,
                    configure,
                )));
                let answer = delete.await;
                assert_eq!(outcome(&answer), "NotImplemented", "{versioned}");
            } else {
                sql(rig, &configure);
                s.delete(OTHER).await.expect_error(501, "NotImplemented");
            }
            assert!(s.kept(), "{versioned}");
            assert_eq!(tombstones(rig).await[0], 0, "{versioned}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_change_at_any_point_of_a_move_never_loses_the_file() {
    for (to, key) in [(BUCKET, FROM), (BUCKET, TO), (OTHER, TO)] {
        let bucket = if key == FROM { BUCKET } else { to };
        for what in [
            Change::ReplacedBySameBytes,
            Change::Retitled,
            Change::Deleted,
        ] {
            let (mut refused, mut stops) = (0, 0);
            for n in 0.. {
                let s = copied(to).await;
                let rig = &s.rig;
                let request = start(rig, delete_req(rig, &s.signer, BUCKET, &s.entry(to)));
                let Ran::Stalled(request) = run_until(rig, request, n, Trip::Stall).await else {
                    rig.trip().disarm();
                    break;
                };
                stops += 1;
                let standing = s.kept();
                // Once the source is gone there is none left to copy.
                if what != Change::Retitled || key == TO || standing {
                    change(&s, bucket, key, what).await;
                }
                rig.trip().disarm();
                let answer = outcome(&request.await);

                let at = format!("{to}/{key} {what:?} at call {n}: {answer}");
                let expected = match (key, what) {
                    (TO, _) => "DestinationChanged",
                    (_, Change::Deleted) => "NoSuchKey",
                    _ => "PreconditionFailed",
                };
                // A change that came before the delete refuses it.
                let expected = if standing { expected } else { "Deleted" };
                assert_eq!(answer, expected, "{at}");
                refused += usize::from(standing);
                if key == TO {
                    assert_eq!(s.kept(), standing, "{at}");
                } else if what == Change::ReplacedBySameBytes || answer != "Deleted" {
                    let gone = what == Change::Deleted;
                    let status = if gone { 404 } else { 200 };
                    get(rig, &s.signer, FROM).await.expect(status);
                }
                assert_eq!(unrecorded(rig), 0, "{at}");
                let before = live(rig);
                rebuild(rig).await;
                assert_eq!(live(rig), before, "{at}: rebuilt");
            }
            assert!(refused > 2 && stops > 4, "{refused} of {stops} refused");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    Gone,
    Failed,
    Unanswered,
}

/// Runs the delete of `s` until its call `n` breaks. `None`: it made
/// fewer calls. Otherwise the answer, if one was given.
async fn crash(s: &Scene, n: u64, crash: Crash) -> Option<Option<String>> {
    let rig = &s.rig;
    let request = start(rig, delete_req(rig, &s.signer, BUCKET, &s.entry(OTHER)));
    let trip = match crash {
        Crash::Gone => Trip::Stall,
        Crash::Failed => Trip::Fail,
        Crash::Unanswered => Trip::Lost,
    };
    let ran = run_until(rig, request, n, trip).await;
    let tripped = rig.trip().tripped();
    let answer = match ran {
        Ran::Stalled(request) => {
            drop(request);
            None
        }
        Ran::Done(resp) if resp.status == 200 => Some(outcome(&resp)),
        Ran::Done(resp) => Some(resp.code()),
    };
    rig.trip().disarm();
    tripped.then_some(answer)
}

#[tokio::test(flavor = "current_thread")]
async fn a_rebuild_after_a_crash_deletes_nothing_the_catalogue_kept() {
    for how in [Crash::Gone, Crash::Failed, Crash::Unanswered] {
        for refused in [false, true] {
            let (mut stops, mut deleted) = (0, 0);
            for n in 0.. {
                let s = copied(OTHER).await;
                if refused {
                    change(&s, OTHER, TO, Change::Deleted).await;
                }
                let Some(answer) = crash(&s, n, how).await else {
                    break;
                };
                stops += 1;
                let what = format!("{how:?} at call {n}, refused: {refused}, {answer:?}");
                let kept = s.kept();
                assert!(kept || !refused, "{what}");
                deleted += usize::from(!kept);
                rebuild(&s.rig).await;
                if kept {
                    assert!(s.kept(), "{what}: the rebuild deleted the source");
                }
                if answer.as_deref() == Some("Deleted") {
                    assert!(!kept && !s.kept(), "{what}: the delete was undone");
                }
            }
            assert!(stops > 2, "{how:?}: {stops} calls");
            assert_eq!(deleted > 0, !refused, "{how:?}: {deleted} of {stops}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_delete_sent_again_after_a_crash_is_on_record() {
    for how in [Crash::Gone, Crash::Failed, Crash::Unanswered] {
        let mut unrecorded_seen = 0;
        for n in 0.. {
            let s = copied(OTHER).await;
            let Some(answer) = crash(&s, n, how).await else {
                break;
            };
            unrecorded_seen += unrecorded(&s.rig);
            tick(&s.rig);
            let again = outcome(&s.delete(OTHER).await);
            let what = format!("{how:?} at call {n}: {answer:?}, then {again}");
            assert!(matches!(again.as_str(), "Deleted" | "NoSuchKey"), "{what}");
            assert!(!s.kept(), "{what}");
            assert_eq!(unrecorded(&s.rig), 0, "{what}");
            let before = live(&s.rig);
            rebuild(&s.rig).await;
            assert_eq!(live(&s.rig), before, "{what}: rebuilt");
        }
        // One failure is made good by the request itself.
        assert_eq!(unrecorded_seen > 0, how == Crash::Gone, "{how:?}");
    }
}

/// The answer of a move is lost, or it is interrupted, and the copy is
/// changed before it is sent again: `DestinationChanged` whether the first
/// one deleted the source or not. It deletes nothing, and a delete that
/// was applied is on record by then.
async fn a_changed_copy_says_nothing_of(how: Crash) {
    for rebuilt in [false, true] {
        for what in [Change::ReplacedBySameBytes, Change::Deleted] {
            let (mut kept_seen, mut gone_seen, mut owed_seen) = (0, 0, 0);
            for n in 0.. {
                let s = copied(OTHER).await;
                let rig = &s.rig;
                let Some(first) = crash(&s, n, how).await else {
                    break;
                };
                owed_seen += unrecorded(rig);
                if rebuilt {
                    rebuild(rig).await;
                }
                tick(rig);
                change(&s, OTHER, TO, what).await;
                let kept = s.kept();
                let before = live(rig);
                let at = format!("{how:?} at {n}, rebuilt: {rebuilt}, {what:?}, first {first:?}");
                assert_eq!(
                    outcome(&s.delete(OTHER).await),
                    "DestinationChanged",
                    "{at}"
                );
                assert_eq!(live(rig), before, "{at}");
                assert_eq!(unrecorded(rig), 0, "{at}");
                let status = if kept { 200 } else { 404 };
                let source = get(rig, &s.signer, FROM).await;
                source.expect(status);
                assert!(!kept || source.body == small(1), "{at}: the source");
                *(if kept { &mut kept_seen } else { &mut gone_seen }) += 1;
                rebuild(rig).await;
                assert_eq!(live(rig), before, "{at}: rebuilt after the retry");
            }
            let at = format!("{how:?}, rebuilt: {rebuilt}, {what:?}");
            assert!(
                kept_seen > 0 && gone_seen > 0,
                "{at}: {kept_seen}, {gone_seen}"
            );
            assert_eq!(owed_seen > 0, how == Crash::Gone, "{at}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_changed_copy_says_nothing_of_a_delete_that_was_interrupted() {
    a_changed_copy_says_nothing_of(Crash::Gone).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_changed_copy_says_nothing_of_a_delete_that_failed() {
    a_changed_copy_says_nothing_of(Crash::Failed).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_changed_copy_says_nothing_of_a_delete_that_was_not_answered() {
    a_changed_copy_says_nothing_of(Crash::Unanswered).await;
}

/// R2 takes one put a second of a name, and a held record is replaced at once.
#[tokio::test(flavor = "current_thread")]
async fn a_store_that_paces_its_puts_costs_a_wait_and_no_answer() {
    let mut s = copied(OTHER).await;
    let bridge = Rc::get_mut(&mut s.rig.bridge).expect("no request in flight");
    let (clock, waited) = (bridge.clock.clone(), Rc::new(Cell::new(0)));
    let waits = (clock.clone(), waited.clone());
    let budget = ByteBudget::new(bridge.cfg.inflight_budget_bytes);
    bridge.budget = budget.with_sleeper(Rc::new(move |ms| {
        waits.0.advance_ms(i64::from(ms));
        waits.1.set(waits.1.get() + ms);
        Box::pin(async {})
    }));
    s.rig.bridge.safety.pace_puts_on(&clock);
    assert_eq!(outcome(&s.delete(OTHER).await), "Deleted");
    assert!(waited.get() >= 1000 && waited.get() < 3000, "{waited:?}");
    assert_eq!(unrecorded(&s.rig), 0);
    let before = live(&s.rig);
    rebuild(&s.rig).await;
    assert_eq!(live(&s.rig), before);
    assert!(!s.kept());
}

#[tokio::test(flavor = "current_thread")]
async fn a_rebuild_under_a_running_move_is_never_answered_as_deleted() {
    let mut stops = 0;
    for n in 0.. {
        let s = copied(OTHER).await;
        let rig = &s.rig;
        let request = start(rig, delete_req(rig, &s.signer, BUCKET, &s.entry(OTHER)));
        let Ran::Stalled(request) = run_until(rig, request, n, Trip::Stall).await else {
            rig.trip().disarm();
            break;
        };
        stops += 1;
        rebuild(rig).await;
        let kept = s.kept();
        rig.trip().disarm();
        let resp = request.await;
        let deleted = resp.status == 200 && outcome(&resp) == "Deleted";
        assert!(!deleted || !kept, "call {n}: {}", resp.text());
        assert_eq!(s.kept(), kept, "call {n}");
    }
    assert!(stops > 4, "{stops} calls");
}

async fn source_bytes(s: &Scene, what: &str) {
    let read = get(&s.rig, &s.signer, FROM).await;
    assert_eq!(read.status, 200, "{what}: {}", read.text());
    assert!(read.body == small(1), "{what}: other bytes");
}

/// The rebuild gives the source back, the request goes on, and only then
/// is the copy lost. The source is the last one, also for a rebuild after
/// it, whatever became of what that request still stored.
async fn a_late_record_is_void(ends: &[Option<Trip>], copy_replaced: bool) {
    let mut late = 0;
    for how in ends {
        for n in 0.. {
            let mut steps = 0;
            for m in 0.. {
                let s = copied(OTHER).await;
                let rig = &s.rig;
                let request = start(rig, delete_req(rig, &s.signer, BUCKET, &s.entry(OTHER)));
                let Ran::Stalled(request) = run_until(rig, request, n, Trip::Stall).await else {
                    break;
                };
                let committed = !s.kept();
                rebuild(rig).await;
                let what = format!("stalled at {n}, then {how:?} at {m}, replaced {copy_replaced}");
                rig.trip().release();
                match how {
                    None => drop(request.await),
                    Some(how) => match run_until(rig, request, m, *how).await {
                        Ran::Stalled(request) => drop(request),
                        Ran::Done(_) => {}
                    },
                }
                let interrupted = how.is_some() && rig.trip().tripped();
                rig.trip().disarm();
                steps += 1;
                if s.kept() {
                    late += usize::from(committed);
                    tick(rig);
                    let again = outcome(&s.delete(OTHER).await);
                    assert_eq!(again, "DestinationChanged", "{what}");
                    source_bytes(&s, &what).await;
                    if copy_replaced {
                        put_at(rig, &s.signer, OTHER, TO, &small(9)).await;
                    } else {
                        remove(rig, &s.signer, OTHER, TO).await;
                    }
                    source_bytes(&s, &what).await;
                    let before = live(rig);
                    rebuild(rig).await;
                    source_bytes(&s, &format!("{what}, rebuilt again")).await;
                    assert_eq!(live(rig), before, "{what}");
                }
                if !interrupted {
                    break;
                }
            }
            assert!(n < 40 && steps < 40, "stall {n}: {steps} steps");
            if steps == 0 {
                break;
            }
        }
    }
    assert!(late > 0, "no delete was overtaken by a rebuild");
}

#[tokio::test(flavor = "current_thread")]
async fn a_move_overtaken_by_a_rebuild_never_costs_the_last_copy_once_the_copy_is_removed() {
    a_late_record_is_void(&[None], false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_move_overtaken_by_a_rebuild_never_costs_the_last_copy_once_the_copy_is_replaced() {
    a_late_record_is_void(&[None], true).await;
}

/// A record that is withdrawn after the fact is not enough: here the
/// request ends, or its store does, at every call after the rebuild.
#[tokio::test(flavor = "current_thread")]
async fn a_move_interrupted_after_a_rebuild_never_costs_the_last_copy() {
    let ends = [Trip::Stall, Trip::Fail, Trip::Lost].map(Some);
    a_late_record_is_void(&ends, false).await;
}

/// The rebuild made the record void before the batch ran, and the batch
/// holds in the new catalogue as well: the delete gets a record of its own.
#[tokio::test(flavor = "current_thread")]
async fn a_delete_that_outlives_a_rebuild_is_on_record() {
    let mut replaced = 0;
    for n in 0.. {
        let s = copied(OTHER).await;
        let rig = &s.rig;
        let entry = held(FROM, &s.source);
        let request = start(rig, delete_req(rig, &s.signer, BUCKET, &entry));
        let Ran::Stalled(request) = run_until(rig, request, n, Trip::Stall).await else {
            break;
        };
        rebuild(rig).await;
        rig.trip().disarm();
        let mut answer = outcome(&request.await);
        if answer == "InternalError" {
            assert!(s.kept(), "call {n}");
            tick(rig);
            answer = outcome(&delete(rig, &s.signer, &entry).await);
        }
        assert!(
            matches!(answer.as_str(), "Deleted" | "NoSuchKey"),
            "call {n}: {answer}"
        );
        assert!(!s.kept() && unrecorded(rig) == 0, "call {n}: {answer}");
        let [applies, void] = tombstones(rig).await;
        assert_eq!(applies, 1, "call {n}");
        replaced += void;
        rebuild(rig).await;
        assert!(!s.kept(), "call {n}: the delete was undone");
    }
    assert!(replaced > 0, "no record was void before its batch");
}

#[tokio::test(flavor = "current_thread")]
async fn a_retry_beside_the_stalled_request_records_one_delete() {
    for n in 0.. {
        let s = copied(OTHER).await;
        let rig = &s.rig;
        let first = start(rig, delete_req(rig, &s.signer, BUCKET, &s.entry(OTHER)));
        let Ran::Stalled(first) = run_until(rig, first, n, Trip::Stall).await else {
            break;
        };
        let second = outcome(&s.delete(OTHER).await);
        rig.trip().disarm();
        let first = outcome(&first.await);
        for answer in [&first, &second] {
            let done = matches!(answer.as_str(), "Deleted" | "NoSuchKey");
            assert!(done, "call {n}: {first}, {second}");
        }
        assert_eq!(unrecorded(rig), 0, "call {n}");
        assert_eq!(tombstones(rig).await[0], 1, "call {n}");
        rebuild(rig).await;
        assert!(!s.kept(), "call {n}: the delete was undone");
    }
}

/// A restored database can hold the delete and lack its record: a replay
/// into it completes the record and does not bring the source back.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_into_a_catalogue_that_holds_the_delete_records_it() {
    let mut owed = 0;
    for n in 0.. {
        let s = copied(OTHER).await;
        let rig = &s.rig;
        if crash(&s, n, Crash::Gone).await.is_none() {
            break;
        }
        let (kept, marked) = (s.kept(), unrecorded(rig));
        owed += marked;
        replay(rig).await;
        assert_eq!((s.kept(), unrecorded(rig)), (kept, 0), "call {n}");
        rebuild(rig).await;
        assert_eq!(s.kept(), kept, "call {n}: rebuilt");
    }
    assert!(owed > 0, "no crash between the batch and the record");
}

/// A drill's Worker: production's bucket and a catalogue of its own.
fn drill_on(rig: &Rig) -> Rig {
    let mut cfg = small_config();
    cfg.maintenance = Maintenance::Restore;
    cfg.safety_read_only = true;
    let mut drill = rig_with_selected(NoNntp, cfg);
    let bridge = Rc::get_mut(&mut drill.bridge).expect("no request in flight");
    bridge.safety.inner = rig.bridge.safety.inner.same_bucket();
    drill
}

fn bucket_of(rig: &Rig) -> Vec<(String, StoredBlob)> {
    let safety = &rig.bridge.safety;
    let keys = safety.keys().into_iter();
    keys.map(|key| (key.clone(), safety.stored(&key).unwrap()))
        .collect()
}

/// The backup is from before the move, so its catalogue has the source and
/// knows no delete. Whatever it reads, the move beside it goes on as if
/// there had been no drill.
#[tokio::test(flavor = "current_thread")]
async fn a_drill_beside_a_paused_move_writes_nothing() {
    let (mut wrote, mut pending) = (Vec::new(), 0);
    for n in 0.. {
        let s = copied(OTHER).await;
        let rig = &s.rig;
        let drill = drill_on(rig);
        replay(&drill).await;
        assert!(is_live(&drill, &s.source), "the backup has the source");
        let request = start(rig, delete_req(rig, &s.signer, BUCKET, &s.entry(OTHER)));
        let Ran::Stalled(request) = run_until(rig, request, n, Trip::Stall).await else {
            assert!(n > 8, "{n} calls");
            break;
        };
        let (records, before) = (tombstones(rig).await, bucket_of(rig));
        let is_held = keys_under(rig, "m/del/").len() > records.iter().sum::<usize>();
        pending += usize::from(is_held);
        replay(&drill).await;
        let puts = drill.bridge.safety.puts.borrow().len();
        if puts > 0 || bucket_of(rig) != before {
            wrote.push(n);
        }
        assert_eq!(is_live(&drill, &s.source), records[0] == 0, "call {n}");
        rig.trip().disarm();
        assert_eq!(outcome(&request.await), "Deleted", "call {n}");
        assert_eq!(unrecorded(rig), 0, "call {n}");
        if wrote.is_empty() {
            assert_eq!(tombstones(rig).await, [1, 0], "call {n}");
        }
        rebuild(rig).await;
        assert!(!s.kept(), "call {n}: the delete was undone");
        let to = path(OTHER, TO);
        let read = rig.call(&s.signer, Method::Get, &to, &[], &[], b"");
        let copy = read.await;
        assert!(copy.status == 200 && copy.body == small(1), "call {n}");
    }
    assert!(pending > 0, "no drill met a held record");
    assert!(wrote.is_empty(), "a drill wrote at calls {wrote:?}");
}

/// The backup is from after the batch and before the record: the drill's
/// catalogue holds the delete, and it is still not the drill's to record.
#[tokio::test(flavor = "current_thread")]
async fn a_drill_on_a_backup_that_holds_the_delete_writes_nothing() {
    let (mut wrote, mut owed) = (Vec::new(), 0);
    for n in 0.. {
        let mut s = copied(OTHER).await;
        if crash(&s, n, Crash::Gone).await.is_none() {
            break;
        }
        let (kept, marked) = (s.kept(), unrecorded(&s.rig));
        owed += marked;
        let before = bucket_of(&s.rig);
        set_drill(&mut s.rig, true);
        replay(&s.rig).await;
        if bucket_of(&s.rig) != before {
            wrote.push(n);
            continue;
        }
        // Only a tombstone that is stored takes the mark away.
        let [recorded, _] = tombstones(&s.rig).await;
        let left = if recorded == 0 { marked } else { 0 };
        assert_eq!((s.kept(), unrecorded(&s.rig)), (kept, left), "call {n}");
        set_drill(&mut s.rig, false);
        tick(&s.rig);
        let again = outcome(&s.delete(OTHER).await);
        assert!(matches!(again.as_str(), "Deleted" | "NoSuchKey"), "{again}");
        assert_eq!(unrecorded(&s.rig), 0, "call {n}");
        rebuild(&s.rig).await;
        assert!(!s.kept(), "call {n}: the delete was undone");
    }
    assert!(owed > 0, "no crash between the batch and the record");
    assert!(wrote.is_empty(), "a drill wrote at calls {wrote:?}");
}

fn set_drill(rig: &mut Rig, on: bool) {
    let bridge = Rc::get_mut(&mut rig.bridge).expect("no request in flight");
    bridge.cfg.safety_read_only = on;
    bridge.cfg.maintenance = if on {
        Maintenance::Restore
    } else {
        Maintenance::Off
    };
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

async fn collect(rig: &Rig) {
    for _ in 0..4 {
        let done = rig.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await;
        assert_eq!(done, JobOutcome::Ack);
    }
}

/// What a rebuild can bring back is readable, however long the request
/// that ended after its batch is not sent again. A twin shares the bytes
/// and is deleted on record: it must not take them along.
async fn an_owed_record_keeps_its_bytes(mode: GcMode, twin: bool) {
    let mut owed = 0;
    for wait in [1000, DAY_MS, FULL_GC_GRACE_MS + DAY_MS] {
        for n in 0.. {
            let mut cfg = small_config();
            cfg.gc_mode = mode;
            let s = copied_in(cfg, OTHER).await;
            let rig = &s.rig;
            if twin {
                let source = format!("/{BUCKET}/{}", uri_encode(FROM, true));
                let headers = [("x-amz-copy-source", source.as_str())];
                let path = path(BUCKET, "twin");
                rig.call(&s.signer, Method::Put, &path, &[], &headers, b"")
                    .await
                    .expect(200);
                tick(rig);
            }
            if crash(&s, n, Crash::Gone).await.is_none() {
                break;
            }
            let what = format!("{mode:?} {wait} ms after a crash at call {n}, twin {twin}");
            let gone = !s.kept();
            let marked = unrecorded(rig) > 0;
            owed += usize::from(gone && marked);
            if twin {
                remove(rig, &s.signer, BUCKET, "twin").await;
            }
            rig.bridge.clock.advance_ms(wait);
            collect(rig).await;
            rebuild(rig).await;
            if s.kept() {
                source_bytes(&s, &what).await;
            } else {
                assert!(gone, "{what}: the rebuild deleted the source");
            }
        }
    }
    assert!(
        owed > 0,
        "{mode:?}: no crash between the batch and the record"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_crash_before_the_record_keeps_the_bytes_with_gc_off() {
    an_owed_record_keeps_its_bytes(GcMode::Off, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_crash_before_the_record_keeps_the_bytes_from_disposable_gc() {
    an_owed_record_keeps_its_bytes(GcMode::Disposable, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_crash_before_the_record_keeps_shared_bytes_from_disposable_gc() {
    an_owed_record_keeps_its_bytes(GcMode::Disposable, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_crash_before_the_record_keeps_the_bytes_from_full_gc() {
    an_owed_record_keeps_its_bytes(GcMode::Full, false).await;
}

/// The hold ends with the record: the same request, sent again, lets the
/// bytes go, and no rebuild lists what they were.
#[tokio::test(flavor = "current_thread")]
async fn a_retry_after_a_crash_lets_the_bytes_go() {
    for (mode, wait) in [
        (GcMode::Disposable, DAY_MS),
        (GcMode::Full, FULL_GC_GRACE_MS + DAY_MS),
    ] {
        let mut owed = 0;
        for n in 0.. {
            let mut cfg = small_config();
            cfg.gc_mode = mode;
            let s = copied_in(cfg, OTHER).await;
            let rig = &s.rig;
            let bucket = rig.bridge.catalog.bucket_by_name(BUCKET).await.unwrap();
            let extents = rig.live(&bucket.unwrap(), FROM).await.unwrap().1;
            if crash(&s, n, Crash::Gone).await.is_none() {
                break;
            }
            owed += usize::from(!s.kept() && unrecorded(rig) > 0);
            collect(rig).await;
            tick(rig);
            let again = outcome(&s.delete(OTHER).await);
            let what = format!("{mode:?} crash at call {n}, then {again}");
            assert!(matches!(again.as_str(), "Deleted" | "NoSuchKey"), "{what}");
            assert_eq!(unrecorded(rig), 0, "{what}");
            rig.bridge.clock.advance_ms(wait);
            collect(rig).await;
            for x in &extents {
                let held = rig.bridge.safety.contains(&x.id.safety_key());
                assert!(!held, "{what}: the bytes stay");
            }
            rebuild(rig).await;
            assert!(!s.kept(), "{what}: listed again");
            let at = path(OTHER, TO);
            let copy = rig.call(&s.signer, Method::Get, &at, &[], &[], b"");
            let copy = copy.await;
            assert!(copy.expect(200).body == small(1), "{what}: the copy");
        }
        assert!(owed > 0, "{mode:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_rebuilt_catalogue_does_not_vouch_for_a_copy() {
    let s = copied(OTHER).await;
    rebuild(&s.rig).await;
    let before = footprint(&s.rig);
    assert_eq!(outcome(&s.delete(OTHER).await), "DestinationChanged");
    assert_eq!(footprint(&s.rig), before);
    // The source keeps its name, so a delete held to it alone goes on.
    let resp = delete(&s.rig, &s.signer, &held(FROM, &s.source)).await;
    assert_eq!(outcome(&resp), "Deleted");
}

#[tokio::test(flavor = "current_thread")]
async fn two_moves_that_vouch_for_each_other_leave_one_file() {
    let mut both_orders = [0; 2];
    for seed in 0..24 {
        let rig = small_rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        let a = copied_to(&rig, &signer, BUCKET, "a", &small(1)).await;
        let b = copied_to(&rig, &signer, BUCKET, "b", &small(1)).await;
        let of = |key: &'static str| generation(&rig, &signer, BUCKET, key);
        let (ga, gb) = (of("a").await, of("b").await);
        let first = delete_req(&rig, &signer, BUCKET, &moved("a", &ga, (BUCKET, "b", &b)));
        let second = delete_req(&rig, &signer, BUCKET, &moved("b", &gb, (BUCKET, "a", &a)));
        rig.trip().jitter(seed);
        let (first, second) = tokio::join!(rig.send(first), rig.send(second));
        let answers = [outcome(&first), outcome(&second)];
        let winner = answers.iter().position(|a| a == "Deleted");
        let winner = winner.unwrap_or_else(|| panic!("seed {seed}: {answers:?}"));
        assert_eq!(answers[1 - winner], "DestinationChanged", "seed {seed}");
        both_orders[winner] += 1;
        assert_eq!(live(&rig).len(), 1, "seed {seed}");
        let before = live(&rig);
        rebuild(&rig).await;
        assert_eq!(live(&rig), before, "seed {seed}");
    }
    assert!(both_orders.iter().all(|n| *n > 0), "{both_orders:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn an_empty_file_moves_through_one_empty_part() {
    let rig = small_rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    put_at(&rig, &signer, BUCKET, FROM, b"").await;
    let source = generation(&rig, &signer, BUCKET, FROM).await;
    let upload = copied_to(&rig, &signer, BUCKET, TO, b"").await;
    let copy = get(&rig, &signer, TO).await;
    assert_eq!(copy.expect(200).header("content-length"), Some("0"));
    let entry = moved(FROM, &source, (BUCKET, TO, &upload));
    assert_eq!(outcome(&delete(&rig, &signer, &entry).await), "Deleted");
    let before = live(&rig);
    rebuild(&rig).await;
    assert_eq!(live(&rig), before);
}

/// Not one that storage mints: the console names it to have nothing deleted.
const NO_GENERATION: &str = "g_00000000000000000000000000000";
const PROBE: &str = "upload-check-3f2b8c1e-5d47-4a90-9c6e-0b7a1f2d4e58";

/// Sends what the console (kofra-web 5b39608, `confirmStored`) sends to ask
/// whether the file of an upload is in its place, header by header.
async fn confirm(s: &Scene) -> Resp {
    let xml = format!(
        "<Delete><Quiet>false</Quiet>{}</Delete>",
        moved(PROBE, NO_GENERATION, (BUCKET, TO, &s.upload))
    );
    let checksum = base64::engine::general_purpose::STANDARD.encode(sha256(xml.as_bytes()));
    let headers = [
        ("content-type", "application/xml"),
        ("x-amz-checksum-sha256", checksum.as_str()),
    ];
    let (rig, target) = (&s.rig, format!("/{BUCKET}"));
    let body = xml.into_bytes();
    let query = [("delete", "")];
    let req = s
        .signer
        .sign(rig.now(), Method::Post, &target, &query, &headers, body);
    rig.send(req).await
}

/// The bytes and the generation of `key`, as a client reads them.
async fn read(s: &Scene, key: &str) -> Option<(Vec<u8>, String)> {
    let resp = get(&s.rig, &s.signer, key).await;
    let generation = resp.header("x-kofra-generation").map(str::to_owned);
    (resp.status == 200).then(|| (resp.body.clone(), generation.unwrap()))
}

/// Asks twice, and nothing may change by it.
async fn confirmed(s: &Scene, what: &str) -> String {
    let all = || async { (read(s, FROM).await, read(s, TO).await, read(s, PROBE).await) };
    let (before, files) = (footprint(&s.rig), all().await);
    let answer = outcome(&confirm(s).await);
    assert_eq!(outcome(&confirm(s).await), answer, "{what}: asked again");
    assert!(all().await == files, "{what}: a file changed, {answer}");
    assert_eq!(footprint(&s.rig), before, "{what}: {answer}");
    assert_eq!(unrecorded(&s.rig), 0, "{what}: {answer}");
    answer
}

#[tokio::test(flavor = "current_thread")]
async fn an_upload_is_confirmed_only_while_its_own_file_is_in_place() {
    let s = copied(BUCKET).await;
    let stored = read(&s, TO).await.expect("the upload stored its file");
    assert_eq!(stored.0, small(1));
    assert_eq!(confirmed(&s, "intact").await, "NoSuchKey");
    rebuild(&s.rig).await;
    // The file is there, but a rebuilt catalogue does not know the upload.
    assert_eq!(confirmed(&s, "rebuilt").await, "DestinationChanged");
    assert_eq!(read(&s, TO).await, Some(stored));

    for what in CHANGES {
        let s = copied(BUCKET).await;
        let (bytes, generation) = read(&s, TO).await.unwrap();
        change(&s, BUCKET, TO, what).await;
        let now = read(&s, TO).await;
        assert_eq!(now.is_none(), what == Change::Deleted, "{what:?}");
        if let Some((other, id)) = &now {
            assert_eq!(*other != bytes, what == Change::Replaced, "{what:?}");
            assert_ne!(*id, generation, "{what:?}");
        }
        let at = format!("{what:?}");
        assert_eq!(confirmed(&s, &at).await, "DestinationChanged", "{at}");
        rebuild(&s.rig).await;
        assert_eq!(read(&s, TO).await, now, "{at}: rebuilt");
    }
}

/// A file at the key of the question, under the very id it names, brought
/// into the catalogue by a rebuild from its recovery record.
async fn collided() -> Scene {
    let mut s = copied(BUCKET).await;
    let rig = &s.rig;
    put_at(rig, &s.signer, BUCKET, PROBE, &small(7)).await;
    let minted = generation(rig, &s.signer, BUCKET, PROBE).await;
    let layout = &rig.bridge.cfg.records;
    let name = |id: &str| layout.generation_key(&GenerationId::parse(id).unwrap());
    let (safety, kek) = (&rig.bridge.safety.inner, &rig.bridge.kek);
    let blob = safety.stored(&name(&minted)).unwrap();
    let plain = open_manifest(kek, &name(&minted), &blob.bytes).unwrap();
    let mut record: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    record["generation"]["id"] = NO_GENERATION.into();
    let plain = serde_json::to_vec(&record).unwrap();
    let sealed = seal_manifest(kek, &name(NO_GENERATION), &plain, &mut SystemRng).unwrap();
    let cipher_sha256 = sha256(&sealed);
    let meta = BlobMeta {
        bucket: &blob.bucket,
        extent: &blob.extent,
        cipher_sha256: &cipher_sha256,
    };
    safety.lose(&name(&minted));
    safety
        .put(&name(NO_GENERATION), sealed, &meta)
        .await
        .unwrap();
    rebuild(rig).await;
    s.upload = copied_to(rig, &s.signer, BUCKET, TO, &small(1)).await;
    let file = (small(7), NO_GENERATION.to_owned());
    assert_eq!(read(&s, PROBE).await, Some(file));
    s
}

#[tokio::test(flavor = "current_thread")]
async fn asking_for_an_upload_never_deletes_a_file_even_under_the_id_it_names() {
    let file = Some((small(7), NO_GENERATION.to_owned()));
    let s = collided().await;
    assert_eq!(confirmed(&s, "intact").await, "PreconditionFailed");
    for entry in [held(PROBE, NO_GENERATION), held(FROM, NO_GENERATION)] {
        let answer = delete(&s.rig, &s.signer, &entry).await;
        assert_eq!(outcome(&answer), "PreconditionFailed", "{entry}");
    }
    rebuild(&s.rig).await;
    assert_eq!(read(&s, PROBE).await, file, "rebuilt");
    assert_eq!(confirmed(&s, "rebuilt").await, "DestinationChanged");

    // The copy is judged first, also here.
    for what in CHANGES {
        let s = collided().await;
        change(&s, BUCKET, TO, what).await;
        let answer = confirmed(&s, &format!("{what:?}")).await;
        assert_eq!(answer, "DestinationChanged", "{what:?}");
        assert_eq!(read(&s, PROBE).await, file, "{what:?}");
    }

    // A delete by the key alone takes such a file as any other.
    remove(&s.rig, &s.signer, BUCKET, PROBE).await;
    assert_eq!(read(&s, PROBE).await, None);
    rebuild(&s.rig).await;
    assert_eq!(read(&s, PROBE).await, None);

    // The key taken by an ordinary file.
    let s = copied(BUCKET).await;
    put_at(&s.rig, &s.signer, BUCKET, PROBE, &small(7)).await;
    assert_eq!(confirmed(&s, "taken").await, "PreconditionFailed");
}

/// The write fence and every condition a delete can carry, in buckets
/// without versioning: whichever call the fence overtakes, the delete is in
/// the look that follows it, or it is refused and the file stays.
#[tokio::test(flavor = "current_thread")]
async fn every_conditional_delete_is_in_the_look_under_a_fence_or_refused() {
    for kind in ["If-Match", "ETag", "Generation", "WhileCopied"] {
        let (mut in_look, mut refused) = (0, 0);
        for n in 0.. {
            let s = copied(OTHER).await;
            let (rig, signer) = (&s.rig, &s.signer);
            let etag = md5_etag(&small(1));
            let quoted = etag.replace('"', "&quot;");
            let request = match kind {
                "If-Match" => {
                    let (path, headers) = (path(BUCKET, FROM), [("if-match", etag.as_str())]);
                    signer.sign(rig.now(), Method::Delete, &path, &[], &headers, Vec::new())
                }
                "ETag" => {
                    let entry = format!("<Object><Key>{FROM}</Key><ETag>{quoted}</ETag></Object>");
                    delete_req(rig, signer, BUCKET, &entry)
                }
                "Generation" => delete_req(rig, signer, BUCKET, &held(FROM, &s.source)),
                _ => delete_req(rig, signer, BUCKET, &s.entry(OTHER)),
            };
            let ran = run_until(rig, start(rig, request), n, Trip::Stall).await;
            rig.trip().disarm();
            let Ran::Stalled(request) = ran else {
                break;
            };
            let fence = rig.bridge.raise_write_fence().await.unwrap().unwrap();
            let look = s.kept();
            let resp = request.await;
            let what = format!("{kind}, call {n}: {} {}", resp.status, resp.text());
            assert_eq!(s.kept(), look, "{what}");
            let failed = resp.status >= 300 || !resp.values("Code").is_empty();
            assert_eq!(failed, look, "{what}");
            assert!(rig.bridge.lift_write_fence(fence).await.unwrap(), "{what}");
            if look {
                refused += 1;
                source_bytes(&s, &what).await;
            } else {
                in_look += 1;
            }
        }
        assert!(refused > 0, "{kind}: none was refused");
        // Only these go on after their batch, to store their tombstone.
        let records_after = matches!(kind, "Generation" | "WhileCopied");
        assert_eq!(in_look > 0, records_after, "{kind}: {in_look}");
    }
}
