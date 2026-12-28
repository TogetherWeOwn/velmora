//! Issue #498, on made-up data: a restore that is cut short once, at any call
//! of the catalogue or the safety store, and then sent again.

mod segmented_support;
mod service_support;

use std::rc::Rc;

use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::config::Maintenance;
use velmora_bridge::crypto::open_manifest;
use velmora_bridge::recovery::{write_article_plan, GenerationManifest, Layout};
use velmora_bridge::tenancy::{create_tenant, disable_management_token};
use velmora_bridge::testkit::TestSql;
use velmora_bridge::*;

const TOKEN: &str = "admin-token-fixture-admin-token-fixture";
const OWNER: &str = "AKVLOWNER00000000001";
const READER: &str = "AKVLREADER0000000001";
const REVOKED: &str = "AKVLREVOKED000000001";
const MEMBER: &str = "AKVLMEMBER0000000001";
const KEYS: [&str; 4] = [OWNER, READER, REVOKED, MEMBER];
/// `vault` has versioning, `shelf` has none, and `moved` changes its owner.
const BUCKETS: [&str; 3] = ["vault", "shelf", "moved"];
const SLICE: usize = 4096;

/// Children come before their parents.
const TABLES: [&str; 21] = [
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
    "bucket_versioning",
    "buckets",
    "tenants",
    "mgmt_tokens_disabled",
    "meta",
    "write_intents",
    "restore_state",
    "rollback_stamp",
];

/// What a restore gives back as it was. The other tables and columns hold
/// when a row changed, or work that the replay queues again. A delete marker
/// gets the time of the replay, so its time is left out here.
const GIVEN_BACK: [(&str, &str); 9] = [
    ("buckets", "*"),
    ("bucket_versioning", "*"),
    ("objects", "*"),
    ("generation_extents", "*"),
    ("access_keys", "*"),
    ("grants", "*"),
    ("tenants", "*"),
    ("mgmt_tokens_disabled", "*"),
    (
        "generations",
        "id, bucket_id, key, state, size, etag, checksum_json, content_json, user_meta_json, \
         extent_count, CASE delete_marker WHEN 1 THEN NULL ELSE created_at END, versioned, \
         delete_marker",
    ),
];

#[track_caller]
fn assert_same(now: &str, before: &str, when: &str) {
    if now != before {
        let only = |a: &str, b: &str| -> Vec<String> {
            let new = a.lines().filter(|l| !b.lines().any(|m| m == *l));
            new.map(str::to_owned).collect()
        };
        panic!(
            "{when}\n now: {:#?}\n before: {:#?}",
            only(now, before),
            only(before, now)
        );
    }
}

struct World {
    rig: Rig,
    since: UnixMs,
}

impl World {
    async fn new(read_ahead: bool) -> World {
        let mut cfg = config(Vec::new());
        cfg.slice_bytes = SLICE as u64;
        cfg.max_extent_bytes = SLICE as u64;
        cfg.replay_read_ahead = read_ahead;
        cfg.packed_plans = read_ahead;
        let rig = rig_with_selected(NoNntp, cfg);
        let mut buckets = Vec::new();
        for name in BUCKETS {
            buckets.push(rig.bucket(name, true).await);
        }
        for key in KEYS {
            rig.key(key, secret(), KeyStatus::Active).await;
        }
        for (key, bucket, perm) in [
            (OWNER, 0, Perm::Rw),
            (OWNER, 1, Perm::Rw),
            (READER, 0, Perm::Ro),
            (REVOKED, 1, Perm::Rw),
            (MEMBER, 2, Perm::Rw),
        ] {
            rig.grant(key, &buckets[bucket], perm).await;
        }
        let mut w = World {
            rig,
            since: UnixMs(0),
        };
        let on = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        w.call(OWNER, Method::Put, "/vault", &[("versioning", "")], &[], on)
            .await
            .expect(200);

        w.put(OWNER, "/vault/plan.txt", b"plan one").await;
        w.put(OWNER, "/vault/gone.txt", b"gone").await;
        w.put(OWNER, "/shelf/old.txt", b"old").await;
        w.put(OWNER, "/shelf/note.txt", b"note one").await;
        w.put(OWNER, "/shelf/trash.txt", b"trash").await;
        w.put(MEMBER, "/moved/doc.txt", b"member").await;
        w.rig.bridge.clock.advance_ms(1_000);
        for t in TABLES {
            w.sql(&format!("CREATE TABLE bak_{t} AS SELECT * FROM {t};"));
        }
        w.since = w.rig.now();

        w.put(OWNER, "/vault/plan.txt", b"plan two").await;
        w.delete("/vault/gone.txt").await;
        w.put(OWNER, "/shelf/note.txt", b"note two").await;
        w.delete("/shelf/trash.txt").await;
        w.put(OWNER, "/shelf/new.txt", b"new").await;
        w.put(OWNER, "/shelf/planned.txt", b"planned").await;
        w.record_plan("planned.txt").await;
        w.put(OWNER, "/shelf/large.bin", &pattern(3, 2 * SLICE + 100))
            .await;
        w.split_record("large.bin").await;
        let from = [("x-amz-copy-source", "/shelf/large.bin")];
        w.call(OWNER, Method::Put, "/shelf/copy.bin", &[], &from, b"")
            .await
            .expect(200);
        w.change_tenants_and_keys().await;
        w
    }

    async fn change_tenants_and_keys(&self) {
        let b = &self.rig.bridge;
        for name in ["ws-member", "ws-other"] {
            let made = create_tenant(&b.catalog, &b.safety, &b.kek, name, None, self.rig.now());
            let TenantCreate::Created(tenant) = made.await.unwrap() else {
                panic!("{name} is new");
            };
            if name == "ws-member" {
                let moved = json!({ "buckets": ["moved"], "keys": [MEMBER] });
                let target = format!("/tenants/{}/assign", tenant.id);
                self.admin(Method::Post, &target, &moved).await.expect(200);
            }
        }
        let (token, now) = ("3".repeat(64), self.rig.now());
        disable_management_token(
            &b.catalog, &b.safety, &b.kek, &token, "standard", "rotated", now,
        )
        .await
        .unwrap();
        self.admin(Method::Delete, &format!("/keys/{REVOKED}"), &json!({}))
            .await
            .expect(204);
    }

    async fn call(
        &self,
        key: &str,
        method: Method,
        target: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Resp {
        let signer = Signer::new(key, secret());
        self.rig
            .call(&signer, method, target, query, headers, body)
            .await
    }

    async fn put(&self, key: &str, target: &str, body: &[u8]) {
        self.rig.bridge.clock.advance_ms(1_000);
        let headers = [("content-type", "text/plain"), ("x-amz-meta-from", target)];
        self.call(key, Method::Put, target, &[], &headers, body)
            .await
            .expect(200);
    }

    async fn delete(&self, target: &str) {
        self.rig.bridge.clock.advance_ms(1_000);
        self.call(OWNER, Method::Delete, target, &[], &[], b"")
            .await
            .expect(204);
    }

    async fn admin(&self, method: Method, target: &str, body: &Value) -> Resp {
        let body = body.to_string().into_bytes();
        let headers = [
            ("authorization", format!("Bearer {TOKEN}")),
            ("content-type", "application/json".to_owned()),
            ("content-length", body.len().to_string()),
        ];
        self.rig
            .send(Req {
                method,
                target: format!("/_admin{target}"),
                headers: headers.map(|(k, v)| (k.to_owned(), v)).to_vec(),
                body,
            })
            .await
    }

    async fn live(&self, key: &str) -> (Bucket, GenerationRow, Vec<ExtentRow>) {
        let found = self.rig.bridge.catalog.bucket_by_name("shelf").await;
        let bucket = found.unwrap().unwrap();
        let (generation, extents) = self.rig.live(&bucket, key).await.unwrap();
        (bucket, generation, extents)
    }

    /// Writes the plan record that posting writes before its first article.
    async fn record_plan(&self, key: &str) {
        let (_, _, extents) = self.live(key).await;
        let extent = &extents[0];
        let spans = velmora_bridge::articles::article_spans(extent.cipher_size);
        let plan: Vec<ArticleRow> = (0u32..)
            .zip(&spans)
            .map(|(idx, span)| ArticleRow {
                extent_id: extent.id.clone(),
                idx,
                message_id: format!("{idx}k7q2m9x4v1z8c3b6n5j0h2g4f6d8s1a3@example.invalid"),
                newsgroup: "alt.binaries.test".into(),
                headers: format!("Subject: s{idx}\r\n").into_bytes(),
                cipher_offset: span.start,
                cipher_len: span.len,
                payload_sha256: [idx as u8; 32],
                yenc_name: None,
                state: ArticleState::Planned,
                provider_id: None,
                posted_at: None,
                reposted_at: None,
            })
            .collect();
        let b = &self.rig.bridge;
        let written =
            write_article_plan(&b.safety, &b.kek, &Layout::flat(), extent, &plan, None).await;
        assert!(written.unwrap());
    }

    /// Stores a record again in the form a very large object has.
    async fn split_record(&self, key: &str) {
        let (bucket, live, extents) = self.live(key).await;
        assert_eq!(extents.len(), 3);
        let b = &self.rig.bridge;
        let name = Layout::flat().generation_key(&live.id);
        let sealed = b.safety.stored(&name).unwrap().bytes;
        let plain = open_manifest(&b.kek, &name, &sealed).unwrap();
        let record: GenerationManifest = serde_json::from_slice(&plain).unwrap();
        let set = segmented_support::set_id(b.clock.now().0, 1);
        let split = segmented_support::seal(&b.kek, &Layout::flat(), &name, &record, &set, 2);
        let head = (split.head_key, split.head_sealed);
        assert!(b.safety.lose(&name));
        for (name, bytes) in split.segments.into_iter().chain([head]) {
            let meta = BlobMeta {
                bucket: &bucket.id,
                extent: &ExtentId::new("x_0"),
                cipher_sha256: &sha256(&bytes),
            };
            b.safety.inner.put(&name, bytes, &meta).await.unwrap();
        }
    }

    /// Loses the protected copy of each file. Answers the extents and the
    /// generations.
    async fn lose_copies(&self, keys: &[&str]) -> Vec<(String, String)> {
        let mut lost = Vec::new();
        for key in keys {
            let (_, generation, extents) = self.live(key).await;
            let [extent] = &extents[..] else {
                panic!("{key} has one extent");
            };
            assert!(self.rig.bridge.safety.lose(&extent.id.safety_key()));
            lost.push((
                extent.id.as_str().to_owned(),
                generation.id.as_str().to_owned(),
            ));
        }
        lost
    }

    fn sql(&self, script: &str) {
        let db = &self.rig.bridge.catalog.sql.inner;
        db.fixture_script(script).unwrap();
    }

    fn rows(&self, table: &str, columns: &str) -> String {
        let sql = format!("SELECT {columns} FROM {table} ORDER BY 1, 2");
        let db = &self.rig.bridge.catalog.sql.inner;
        let rows = db.fixture_query_now(&sql, &[]).unwrap();
        rows.iter().map(|r| format!("{table}|{r:?}\n")).collect()
    }

    fn given_back(&self) -> String {
        GIVEN_BACK
            .map(|(t, columns)| self.rows(t, columns))
            .concat()
    }

    /// Every row, but for the numbers that count attempts.
    fn catalogue(&self) -> String {
        let columns = |table| match table {
            "outbox" => {
                "extent_id, generation_id, stage, attempts, next_at, lease_token, lease_owner, \
                 lease_until, cursor, last_error, updated_at, sent_at"
            }
            "gc" => "extent_id, action, due_at, done_at",
            "restore_state" => {
                "id, state, since_ms, finished_at, reached_phase, reached_after, reached_extent"
            }
            _ => "*",
        };
        TABLES.map(|t| self.rows(t, columns(t))).concat()
    }

    fn maintenance(&mut self, mode: Maintenance) {
        let bridge = Rc::get_mut(&mut self.rig.bridge).expect("no request is running");
        bridge.cfg.maintenance = mode;
    }

    /// The runbook's steps before a replay, onto the older catalogue.
    fn bring_back(&mut self) {
        for t in TABLES {
            self.sql(&format!("DELETE FROM {t};"));
        }
        for t in TABLES.iter().rev() {
            let db = &self.rig.bridge.catalog.sql.inner;
            let sqlite = format!("INSERT OR IGNORE INTO {t} SELECT * FROM bak_{t};");
            let pg = format!("INSERT INTO {t} SELECT * FROM bak_{t} ON CONFLICT DO NOTHING;");
            db.fixture_script(db.fixture(&sqlite, &pg)).unwrap();
        }
        arm_restore_fixture(&self.rig);
        for key in self.rig.bridge.cache.keys() {
            self.rig.bridge.cache.lose(&key);
        }
        self.maintenance(Maintenance::Restore);
    }

    /// Whether the catalogue takes writes again.
    fn open(&self) -> bool {
        self.rows("restore_state", "id, state").contains("complete")
    }

    /// Sends a failed call again, as `ops/catalog-replay.sh` does. `whole` is
    /// the catalogue that writes may come back on.
    async fn replay(&self, whole: Option<&str>) -> Value {
        let mut found = json!({});
        let mut request = json!({ "since_ms": self.since.0, "margin_ms": 0 });
        let mut failed = 0;
        loop {
            let answer = self.admin(Method::Post, "/restore", &request).await;
            if answer.status >= 500 {
                failed += 1;
                assert_eq!(failed, 1, "one call was cut short: {}", answer.text());
                if self.open() {
                    let whole = whole.expect("the uncut replay has no failed call");
                    assert_same(&self.catalogue(), whole, "open before its end");
                }
                continue;
            }
            answer.expect(200);
            let mut step: Value = serde_json::from_slice(&answer.body).unwrap();
            for list in [
                "damaged_unpublished",
                "held_missing",
                "other_bucket",
                "twins",
                "unpublishable",
                "unreadable",
            ] {
                let items = step[list].as_array().unwrap();
                if !items.is_empty() {
                    assert_eq!(found[list], Value::Null, "{list} is listed once");
                    found[list] = step[list].take();
                }
            }
            if step["next"].is_null() {
                if step["damaged"] != json!([]) {
                    found["damaged"] = step["damaged"].take();
                }
                assert!(self.open());
                return found;
            }
            request = json!({ "cursor": step["next"] });
        }
    }

    /// What each key may do in each bucket.
    async fn access(&self) -> String {
        let mut out = String::new();
        for key in KEYS {
            let mut may = Vec::new();
            for bucket in BUCKETS {
                let list = format!("/{bucket}");
                let read = self.call(key, Method::Get, &list, &[], &[], b"").await;
                // Tells whether the key may write, and stores nothing.
                let wrong_md5 = [("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")];
                let probe = path(bucket, "probe");
                let write = self.call(key, Method::Put, &probe, &[], &wrong_md5, b"x");
                let codes = [read.code(), write.await.code()];
                may.push(match [codes[0].as_str(), codes[1].as_str()] {
                    ["", "BadDigest"] => format!("{bucket} rw"),
                    ["", "AccessDenied"] => format!("{bucket} ro"),
                    ["AccessDenied", "AccessDenied"] => format!("{bucket} denied"),
                    ["NoSuchBucket", "NoSuchBucket"] => format!("{bucket} none"),
                    ["InvalidAccessKeyId", "InvalidAccessKeyId"] => format!("{bucket} refused"),
                    other => format!("{bucket} {other:?}"),
                });
            }
            out += &format!("{key}: {}\n", may.join(", "));
        }
        out
    }

    /// Every version a client can list, and all that a read of it answers.
    async fn versions(&self) -> String {
        let mut out = String::new();
        for (key, bucket) in [(OWNER, "vault"), (OWNER, "shelf"), (MEMBER, "moved")] {
            let list = format!("/{bucket}");
            let list = self.call(key, Method::Get, &list, &[("versions", "")], &[], b"");
            let list = list.await;
            list.expect(200);
            let (names, ids) = (list.values("Key"), list.values("VersionId"));
            assert_eq!(names.len(), ids.len());
            for (name, id) in names.iter().zip(&ids) {
                let target = path(bucket, name);
                let current = self.call(key, Method::Get, &target, &[], &[], b"").await;
                let named = [("versionId", id.as_str())];
                let named = self.call(key, Method::Get, &target, &named, &[], b"").await;
                for mut read in [current, named] {
                    assert_eq!(read.stream_error, None);
                    if read.header("x-amz-delete-marker").is_some() {
                        read.headers.retain(|(name, _)| name != "last-modified");
                    }
                    let kept = [
                        "content-type",
                        "content-length",
                        "etag",
                        "last-modified",
                        "x-amz-delete-marker",
                        "x-amz-meta-from",
                        "x-amz-version-id",
                    ]
                    .map(|h| read.header(h).unwrap_or("-").to_owned());
                    let bytes = if read.status == 200 {
                        hex(&sha256(&read.body))
                    } else {
                        read.code()
                    };
                    out += &format!("{target} {id} {} {bytes} {kept:?}\n", read.status);
                }
            }
            out += &format!("{bucket} latest {:?}\n", list.values("IsLatest"));
        }
        out
    }

    /// Cuts the restore short at each call in turn: `Fail` before the call has
    /// an effect, `Lost` after it, when only its answer is missing.
    async fn cut_short_everywhere(&mut self, whole: &str, found: &Value, calls: u64) {
        let records = self.rig.bridge.safety.keys();
        let at = self.rig.now();
        // Each call of PostgreSQL is a round trip, so it takes some of the cuts.
        let step = if TestSql::postgres_selected() { 23 } else { 1 };
        for trip in [Trip::Fail, Trip::Lost] {
            for cut in (0..calls).step_by(step) {
                self.bring_back();
                self.rig.bridge.clock.set(at);
                self.rig.trip().arm(cut, trip);
                let again = self.replay(Some(whole)).await;
                assert!(self.rig.trip().tripped(), "{trip:?} at call {cut}");
                assert_same(&self.catalogue(), whole, &format!("{trip:?} at call {cut}"));
                assert_eq!(&again, found, "{trip:?} at call {cut}");
                assert_eq!(self.rig.bridge.safety.keys(), records);
            }
        }
    }

    /// Answers the catalogue, what the replay reported, and the calls it made.
    async fn restore_uncut(&mut self) -> (String, Value, u64) {
        self.bring_back();
        let before = self.rig.trip().calls();
        let found = self.replay(None).await;
        let calls = self.rig.trip().calls() - before;
        assert!(calls > 50, "{calls}");
        (self.catalogue(), found, calls)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_restore_cut_short_anywhere_gives_everything_back() {
    for read_ahead in [false, true] {
        let mut w = World::new(read_ahead).await;
        let access = w.access().await;
        assert_eq!(
            access,
            format!(
                "\
{OWNER}: vault rw, shelf rw, moved none
{READER}: vault ro, shelf none, moved none
{REVOKED}: vault refused, shelf refused, moved refused
{MEMBER}: vault denied, shelf denied, moved rw
"
            )
        );
        let versions = w.versions().await;
        // Three versions and a marker in `vault`, six files, one moved file.
        // Three of the reads answer that the file is deleted.
        assert_eq!(versions.lines().count(), 2 * (4 + 6 + 1) + 3, "{versions}");
        assert_eq!(versions.matches(" 200 ").count(), 2 * (3 + 6 + 1) - 1);
        let rows = w.given_back();

        let (whole, found, calls) = w.restore_uncut().await;
        assert_eq!(found, json!({}));
        w.cut_short_everywhere(&whole, &found, calls).await;

        assert_same(&w.given_back(), &rows, "after the restore");
        w.maintenance(Maintenance::Off);
        assert_eq!(w.access().await, access);
        assert_same(&w.versions().await, &versions, "after the restore");
        w.put(OWNER, "/shelf/after.txt", b"after").await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_restore_cut_short_anywhere_names_each_lost_copy() {
    for read_ahead in [false, true] {
        let mut w = World::new(read_ahead).await;
        let lost = w
            .lose_copies(&["old.txt", "note.txt", "new.txt", "planned.txt"])
            .await;
        let [old, note, new, _] = &lost[..] else {
            unreachable!()
        };

        let (whole, found, calls) = w.restore_uncut().await;
        assert_eq!(
            found,
            json!({
                "held_missing": [old.0],
                "damaged_unpublished": [{ "id": note.1, "bucket": "shelf", "key": "note.txt" }],
                "damaged": [new.1],
            })
        );
        w.cut_short_everywhere(&whole, &found, calls).await;

        w.maintenance(Maintenance::Off);
        let note = w.call(OWNER, Method::Get, "/shelf/note.txt", &[], &[], b"");
        assert_eq!(note.await.expect(200).body, b"note one");
        for key in ["old.txt", "new.txt", "planned.txt"] {
            let target = path("shelf", key);
            let read = w.call(OWNER, Method::Get, &target, &[], &[], b"").await;
            assert_eq!(read.status, 503, "{key}");
        }
    }
}
