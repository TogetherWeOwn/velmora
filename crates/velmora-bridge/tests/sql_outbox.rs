//! `SqlCatalog` outbox leases, article plans, verification counting,
//! release and GC rows over the selected catalogue backend.
//!
//! Objects are published through the multipart path, so the rows under
//! test are the ones the catalogue itself writes. Every statement goes
//! through [`Probe`], which refuses more than 100 bound parameters.

use std::cell::{Cell, RefCell};

use velmora_bridge::jobs::RESEND_SECS;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{PublishUnrecorded, RusqliteSql, TestSql};
use velmora_bridge::*;

const T0: UnixMs = UnixMs(1_762_992_000_123);
const LEASE_MS: i64 = 600_000;
const HOUR_MS: i64 = 3_600_000;

/// The backbones that count toward a release in these tests.
fn bbs() -> Vec<String> {
    ["bb", "bb-a", "bb-b", "bb1", "bb2"]
        .map(String::from)
        .to_vec()
}

/// The database, and every statement the catalogue ran on it.
struct Probe(TestSql, RefCell<Vec<(String, Vec<SqlValue>)>>);

impl Probe {
    fn log(&self, sql: &str, params: &[SqlValue]) {
        self.1.borrow_mut().push((sql.to_string(), params.to_vec()));
    }
}

fn check_params(params: &[SqlValue]) {
    assert!(params.len() <= 100, "statement binds {}", params.len());
}

impl Sql for Probe {
    fn dialect(&self) -> Dialect {
        self.0.dialect()
    }
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        check_params(params);
        self.log(sql, params);
        self.0.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        check_params(params);
        self.log(sql, params);
        self.0.exec(sql, params).await
    }
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        stmts.iter().for_each(|(_, p)| check_params(p));
        stmts.iter().for_each(|(sql, p)| self.log(sql, p));
        self.0.batch(stmts).await
    }
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

struct Fx {
    cat: SqlCatalog<Probe>,
    seed: Cell<u8>,
    bucket: BucketId,
    real_bucket: BucketId,
}

/// A published single-extent object.
struct Obj {
    extent: ExtentId,
    generation: GenerationId,
}

impl Fx {
    async fn new() -> Fx {
        Fx::on(TestSql::with_schema().unwrap()).await
    }

    /// The fixture on the database `db`, which has its schema.
    async fn on(db: TestSql) -> Fx {
        let fx = Fx {
            cat: SqlCatalog::new(Probe(db, RefCell::new(Vec::new()))),
            seed: Cell::new(1),
            bucket: BucketId::mint([0xb1; 8]),
            real_bucket: BucketId::mint([0xb2; 8]),
        };
        for (id, name, disposable) in [(&fx.bucket, "scratch", 1), (&fx.real_bucket, "real", 0)] {
            fx.run(
                "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, \
                 created_at) VALUES (?1, ?2, 'owner', ?4, 1, ?3, 0)",
                &[
                    text(id.as_str()),
                    text(name),
                    SqlValue::Int(disposable),
                    SqlValue::Blob(vec![7]),
                ],
            )
            .await;
        }
        fx
    }

    fn next(&self) -> u8 {
        let n = self.seed.get();
        self.seed.set(n + 1);
        n
    }

    async fn run(&self, sql: &str, params: &[SqlValue]) -> u64 {
        self.cat.sql.0.fixture_exec(sql, params).await.unwrap()
    }

    async fn count(&self, sql: &str) -> i64 {
        match self.cat.sql.0.fixture_query(sql, &[]).await.unwrap()[0][0] {
            SqlValue::Int(n) => n,
            ref other => panic!("not an integer: {other:?}"),
        }
    }

    /// Every row of the tables a job writes, for "nothing changed" checks.
    async fn dump(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for sql in [
            "SELECT * FROM outbox ORDER BY extent_id",
            "SELECT * FROM articles ORDER BY extent_id, idx",
            "SELECT * FROM verifications ORDER BY extent_id, backbone, verified_at",
            "SELECT id, safety_state, article_count, plan_rev, last_verified_at, \
             release_evidence, released_at, wrapped_file_key FROM extents ORDER BY id",
        ] {
            out.extend(self.cat.sql.0.fixture_query(sql, &[]).await.unwrap());
        }
        out
    }

    /// One outbox column of an object's row, as text.
    async fn outbox(&self, o: &Obj, column: &str) -> String {
        let sql = format!("SELECT CAST({column} AS TEXT) FROM outbox WHERE extent_id = ?1");
        let rows = self
            .cat
            .sql
            .0
            .fixture_query(&sql, &[text(o.extent.as_str())])
            .await
            .unwrap();
        match &rows[0][0] {
            SqlValue::Text(s) => s.clone(),
            SqlValue::Null => "NULL".into(),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// One column of an object's extent row, as text.
    async fn extent(&self, o: &Obj, column: &str) -> String {
        let db = &self.cat.sql.0;
        let column = match column {
            "hex(plan)" => db.fixture(column, "upper(encode(plan, 'hex'))"),
            "hex(parity)" => db.fixture(column, "upper(encode(parity, 'hex'))"),
            column => column,
        };
        let sql = format!("SELECT {column} FROM extents WHERE id = ?1");
        let rows = self
            .cat
            .sql
            .0
            .fixture_query(&sql, &[text(o.extent.as_str())])
            .await
            .unwrap();
        match &rows[0][0] {
            SqlValue::Text(s) => s.clone(),
            SqlValue::Int(n) => n.to_string(),
            SqlValue::Null => "NULL".into(),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Publishes a one-part object under `key` through the multipart path.
    async fn publish(&self, bucket: &BucketId, key: &str) -> Obj {
        let n = self.next();
        let id = UploadId::mint([n; 16]);
        self.cat
            .create_upload(&UploadRow {
                id: id.clone(),
                bucket_id: bucket.clone(),
                key: key.into(),
                content_json: "{}".into(),
                user_meta_json: "{}".into(),
                state: UploadState::Open,
                revision: 0,
                completed_generation_id: None,
                complete_digest: None,
                result_etag: None,
                result_checksum_json: None,
                sha256_composite: false,
                initiated_at: T0,
            })
            .await
            .unwrap();
        let t = UploadTarget {
            bucket,
            key,
            id: &id,
        };
        let extent = ExtentRow {
            id: ExtentId::mint([n; 13]),
            bucket_id: bucket.clone(),
            generation_id: None,
            state: ExtentState::Staged,
            seq: None,
            plain_offset: None,
            plain_size: 1000,
            cipher_size: 1064,
            media_header: vec![n; 48],
            key_mode: 1,
            wrapped_file_key: Some(vec![n; 73]),
            plain_md5: [n; 16],
            plain_sha256: [n; 32],
            cipher_sha256: [n; 32],
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: T0,
        };
        let part = UploadPartRow {
            upload_id: id.clone(),
            part_number: 1,
            extent_id: extent.id.clone(),
            size: 1000,
            etag: "\"p\"".into(),
            uploaded_at: T0,
            checksum_sha256: None,
        };
        assert_eq!(
            self.cat
                .put_upload_part(&t, &part, &extent, T0)
                .await
                .unwrap(),
            Guard::Applied(())
        );
        let generation = GenerationRow {
            id: GenerationId::mint(T0, [n; 8]),
            bucket_id: bucket.clone(),
            key: key.into(),
            state: GenerationState::Live,
            size: 1000,
            etag: "\"e-1\"".into(),
            checksum_json: None,
            content_json: "{}".into(),
            user_meta_json: "{}".into(),
            extent_count: 1,
            created_at: T0,
            retired_at: None,
        };
        let c = CompleteUpload {
            headers_sent: false,
            generation: generation.clone(),
            placements: vec![ExtentPlacement {
                extent_id: extent.id.clone(),
                seq: 0,
                plain_offset: 0,
            }],
            now: T0,
        };
        assert_eq!(
            self.cat.publish_upload(&t, 1, &[n; 32], &c).await.unwrap(),
            Guard::Applied(())
        );
        Obj {
            extent: extent.id,
            generation: generation.id,
        }
    }

    async fn claim(&self, o: &Obj, stage: OutboxStage, now: UnixMs) -> Option<Lease> {
        self.cat
            .claim(&o.extent, &o.generation, stage, "job", now)
            .await
            .unwrap()
    }

    /// A plan of `n` articles whose message-ids start with `tag`.
    fn plan(&self, o: &Obj, tag: &str, n: u32) -> Vec<ArticleRow> {
        (0..n)
            .map(|idx| ArticleRow {
                extent_id: o.extent.clone(),
                idx,
                message_id: format!("{tag}-{idx}@example.invalid"),
                newsgroup: "alt.binaries.test".into(),
                headers: format!("Subject: {tag}-{idx}\r\n").into_bytes(),
                cipher_offset: u64::from(idx) * 100,
                cipher_len: 100,
                payload_sha256: [idx as u8; 32],
                // Both forms: a standalone article and an older
                // multi-part one, which has no name of its own.
                yenc_name: (idx % 2 == 0).then(|| format!("{idx}name")),
                state: ArticleState::Planned,
                provider_id: None,
                posted_at: None,
                reposted_at: None,
            })
            .collect()
    }

    /// Claims, plans `n` articles, marks them posted and advances to
    /// verify (due at once). Returns the verify lease.
    async fn posted(&self, o: &Obj, n: u32, now: UnixMs) -> Lease {
        let post = self.claim(o, OutboxStage::Post, now).await.unwrap();
        let plan = self.plan(o, o.extent.as_str(), n);
        self.cat.plan_articles(&post, &plan).await.unwrap().unwrap();
        for idx in 0..n {
            assert!(self.cat.mark_posted(&post, idx, "p1", now).await.unwrap());
        }
        assert!(self
            .cat
            .advance(&post, OutboxStage::Verify, now, now)
            .await
            .unwrap());
        self.claim(o, OutboxStage::Verify, now).await.unwrap()
    }

    #[allow(clippy::too_many_arguments)] // a test shorthand, one argument per column
    async fn verify(
        &self,
        l: &Lease,
        backbone: &str,
        provider: &str,
        at: UnixMs,
        ok: u32,
        total: u32,
        result: VerifyResult,
    ) -> bool {
        let v = VerificationRow {
            extent_id: l.extent.clone(),
            backbone: backbone.into(),
            provider_id: provider.into(),
            verified_at: at,
            plan_rev: 1,
            articles_ok: ok,
            articles_total: total,
            result,
            kind: VerifyKind::Body,
        };
        self.cat.record_verification(l, &v).await.unwrap().held()
    }

    /// A complete pass of `kind` over the extent's two articles.
    async fn pass(&self, l: &Lease, backbone: &str, at: UnixMs, kind: VerifyKind) -> bool {
        let v = VerificationRow {
            extent_id: l.extent.clone(),
            backbone: backbone.into(),
            provider_id: format!("p-{backbone}"),
            verified_at: at,
            plan_rev: 1,
            articles_ok: 2,
            articles_total: 2,
            result: VerifyResult::Ok,
            kind,
        };
        self.cat.record_verification(l, &v).await.unwrap().held()
    }

    /// A complete full read of an extent of `n` articles.
    async fn body_pass_of(&self, l: &Lease, backbone: &str, at: UnixMs, n: u32) -> bool {
        self.verify(l, backbone, "p1", at, n, n, VerifyResult::Ok)
            .await
    }

    /// A two-article extent claimed for release at `T0`.
    async fn at_release(&self, key: &str) -> (Obj, Lease) {
        let o = self.publish(&self.bucket, key).await;
        let l = self.posted(&o, 2, T0).await;
        assert!(self
            .cat
            .advance(&l, OutboxStage::Release, T0, T0)
            .await
            .unwrap());
        let r = self.claim(&o, OutboxStage::Release, T0).await.unwrap();
        (o, r)
    }

    /// Backbones that count, in order.
    async fn counting(&self, o: &Obj) -> Vec<String> {
        let all = self.cat.backbone_status(&o.extent).await.unwrap();
        all.into_iter()
            .filter(|b| b.counts)
            .map(|b| b.backbone)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Claim
// ---------------------------------------------------------------------------

#[tokio::test]
async fn claim_takes_a_due_row_once_and_tokens_only_grow() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;

    // Wrong stage, wrong generation, terminal stage: nothing.
    assert!(fx.claim(&o, OutboxStage::Verify, T0).await.is_none());
    let other = GenerationId::mint(T0, [0xaa; 8]);
    let wrong = fx
        .cat
        .claim(&o.extent, &other, OutboxStage::Post, "job", T0)
        .await
        .unwrap();
    assert!(wrong.is_none());
    assert!(fx.claim(&o, OutboxStage::Done, T0).await.is_none());
    assert_eq!(fx.outbox(&o, "lease_token").await, "0");

    let a = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    assert_eq!((a.token, a.attempts, a.cursor), (1, 1, 0));
    assert_eq!(a.stage, OutboxStage::Post);
    assert_eq!(
        fx.outbox(&o, "lease_until").await,
        (T0.0 + LEASE_MS).to_string()
    );
    // Duplicate delivery while leased, up to and including the expiry instant.
    assert!(fx.claim(&o, OutboxStage::Post, T0).await.is_none());
    assert!(fx
        .claim(&o, OutboxStage::Post, T0.plus_ms(LEASE_MS))
        .await
        .is_none());
    // A renewal moves the expiry.
    assert!(fx.cat.renew(&a, T0.plus_ms(LEASE_MS)).await.unwrap());
    assert!(fx
        .claim(&o, OutboxStage::Post, T0.plus_ms(LEASE_MS + 1))
        .await
        .is_none());
    let b = fx
        .claim(&o, OutboxStage::Post, T0.plus_ms(2 * LEASE_MS + 1))
        .await
        .unwrap();
    assert_eq!((b.token, b.attempts), (2, 2));
}

#[tokio::test]
async fn next_at_backoff_is_respected() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let a = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let retry_at = T0.plus_secs(120);
    assert!(fx
        .cat
        .fail(&a, FailClass::NntpError, retry_at, T0.plus_ms(10))
        .await
        .unwrap());
    assert_eq!(fx.outbox(&o, "last_error").await, "nntp-error");
    // Giving the lease up spends it at once, before anyone else claims.
    let before = fx.dump().await;
    assert!(!fx.cat.set_cursor(&a, 7, T0).await.unwrap());
    assert!(!fx.cat.mark_posted(&a, 0, "p1", T0).await.unwrap());
    assert!(!fx
        .cat
        .advance(&a, OutboxStage::Verify, T0, T0)
        .await
        .unwrap());
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.outbox(&o, "lease_until").await, "NULL");

    // The lease is free, but the row is not due: no claim, not in `due`.
    let early = retry_at.plus_ms(-1);
    assert!(fx.claim(&o, OutboxStage::Post, early).await.is_none());
    assert!(fx
        .cat
        .due(early, Resend::after(RESEND_SECS), 100)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(fx.outbox(&o, "attempts").await, "1");

    assert_eq!(
        fx.cat
            .due(retry_at, Resend::after(RESEND_SECS), 100)
            .await
            .unwrap(),
        vec![DueRow {
            extent_id: o.extent.clone(),
            generation_id: o.generation.clone(),
            stage: OutboxStage::Post
        }]
    );
    let b = fx.claim(&o, OutboxStage::Post, retry_at).await.unwrap();
    assert_eq!(b.attempts, 2);
    assert!(b.token > a.token);
    // The lease that failed is dead, even though no one else had claimed yet.
    assert!(!fx.cat.renew(&a, retry_at).await.unwrap());

    // `defer` (no permit) backs off without consuming the attempt.
    let later = retry_at.plus_secs(30);
    assert!(fx.cat.defer(&b, later, retry_at).await.unwrap());
    assert_eq!(fx.outbox(&o, "attempts").await, "1");
    assert!(!fx.cat.fail(&b, FailClass::Internal, T0, T0).await.unwrap());
    assert!(!fx.cat.renew(&b, retry_at).await.unwrap());
    assert!(fx
        .claim(&o, OutboxStage::Post, later.plus_ms(-1))
        .await
        .is_none());
    let c = fx.claim(&o, OutboxStage::Post, later).await.unwrap();
    assert_eq!(c.attempts, 2);
    assert!(c.token > b.token);
}

#[tokio::test]
async fn advance_restarts_attempts_and_cursor_and_carries_next_at() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let a = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    assert!(fx.cat.set_cursor(&a, 3, T0).await.unwrap());
    let verify_at = T0.plus_secs(30);
    assert!(fx
        .cat
        .advance(&a, OutboxStage::Verify, verify_at, T0)
        .await
        .unwrap());
    // The old lease is spent; the new stage is not due yet.
    assert!(!fx
        .cat
        .advance(&a, OutboxStage::Verify, T0, T0)
        .await
        .unwrap());
    assert!(fx.claim(&o, OutboxStage::Post, verify_at).await.is_none());
    assert!(fx.claim(&o, OutboxStage::Verify, T0).await.is_none());
    let v = fx.claim(&o, OutboxStage::Verify, verify_at).await.unwrap();
    assert_eq!((v.attempts, v.cursor), (1, 0));
    assert!(v.token > a.token);
    // The cursor survives a re-claim within the stage.
    assert!(fx.cat.set_cursor(&v, 2, verify_at).await.unwrap());
    assert!(fx.cat.defer(&v, verify_at, verify_at).await.unwrap());
    let v2 = fx.claim(&o, OutboxStage::Verify, verify_at).await.unwrap();
    assert_eq!((v2.attempts, v2.cursor), (1, 2));
}

// ---------------------------------------------------------------------------
// Fencing
// ---------------------------------------------------------------------------

/// The lease expires while its holder is stuck in a POST; another job
/// takes the row over. Nothing the old holder does afterwards is written.
#[tokio::test]
async fn stale_lease_is_fenced() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let stale = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let plan = fx.plan(&o, "first", 3);
    let stored = fx.cat.plan_articles(&stale, &plan).await.unwrap().unwrap();
    assert_eq!(stored.len(), 3);
    assert!(fx.cat.mark_posted(&stale, 0, "p1", T0).await.unwrap());

    let t1 = T0.plus_ms(LEASE_MS + 1);
    let owner = fx.claim(&o, OutboxStage::Post, t1).await.unwrap();
    assert!(owner.token > stale.token);
    let before = fx.dump().await;

    let c = &fx.cat;
    assert!(!c.renew(&stale, t1).await.unwrap());
    assert!(!c.mark_posted(&stale, 1, "p1", t1).await.unwrap());
    assert!(!c.set_cursor(&stale, 9, t1).await.unwrap());
    assert_eq!(
        c.plan_articles(&stale, &fx.plan(&o, "other", 2))
            .await
            .unwrap(),
        None
    );
    assert!(
        !fx.verify(&stale, "bb", "p1", t1, 3, 3, VerifyResult::Ok)
            .await
    );
    assert!(!c
        .advance(&stale, OutboxStage::Verify, t1, t1)
        .await
        .unwrap());
    assert!(!c.fail(&stale, FailClass::Internal, t1, t1).await.unwrap());
    assert!(!c.defer(&stale, t1, t1).await.unwrap());
    assert!(!c.finish_release(&stale, t1).await.unwrap());
    assert_eq!(fx.dump().await, before, "a stale lease wrote something");

    // The owner is unaffected and finishes the stage.
    assert!(c.mark_posted(&owner, 1, "p1", t1).await.unwrap());
    assert!(c.mark_posted(&owner, 2, "p1", t1).await.unwrap());
    assert!(c
        .advance(&owner, OutboxStage::Verify, t1, t1)
        .await
        .unwrap());

    // Same in the later stages: a stale verify or release lease records
    // no verification and cannot start or finish a release.
    let stale_v = fx.claim(&o, OutboxStage::Verify, t1).await.unwrap();
    let t2 = t1.plus_ms(LEASE_MS + 1);
    let v = fx.claim(&o, OutboxStage::Verify, t2).await.unwrap();
    assert!(
        !fx.verify(&stale_v, "bb", "p1", t2, 3, 3, VerifyResult::Ok)
            .await
    );
    assert!(fx.verify(&v, "bb", "p1", t2, 3, 3, VerifyResult::Ok).await);
    assert!(c.advance(&v, OutboxStage::Release, t2, t2).await.unwrap());
    let stale_r = fx.claim(&o, OutboxStage::Release, t2).await.unwrap();
    let t3 = t2.plus_ms(LEASE_MS + 1);
    let r = fx.claim(&o, OutboxStage::Release, t3).await.unwrap();
    assert!(fx.verify(&r, "bb", "p1", t3, 3, 3, VerifyResult::Ok).await);
    let before = fx.dump().await;
    assert_eq!(
        c.begin_release(&stale_r, 1, &bbs(), "[]", t3)
            .await
            .unwrap(),
        Guard::Lost
    );
    assert!(!c.finish_release(&stale_r, t3).await.unwrap());
    assert_eq!(
        fx.dump().await,
        before,
        "a stale release lease wrote something"
    );
    assert_eq!(
        c.begin_release(&r, 1, &bbs(), "[]", t3).await.unwrap(),
        Guard::Applied(())
    );
    // The owner began; the stale lease still cannot finish for it.
    let before = fx.dump().await;
    assert!(!c.finish_release(&stale_r, t3).await.unwrap());
    assert_eq!(fx.dump().await, before);
    assert!(c.finish_release(&r, t3).await.unwrap());
}

/// The object is overwritten while a job holds the lease. The cancelled
/// row stays cancelled: the job's completion writes nothing.
#[tokio::test]
async fn cancellation_beats_stale_completion() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let plan = fx.plan(&o, "m", 2);
    fx.cat.plan_articles(&lease, &plan).await.unwrap().unwrap();

    // Overwrite: the first generation is retired and its row cancelled.
    let newer = fx.publish(&fx.bucket, "k").await;
    assert_eq!(fx.outbox(&o, "stage").await, "cancelled");
    let before = fx.dump().await;

    let c = &fx.cat;
    assert!(!c.mark_posted(&lease, 0, "p1", T0).await.unwrap());
    assert!(!c
        .advance(&lease, OutboxStage::Verify, T0, T0)
        .await
        .unwrap());
    assert!(!c.fail(&lease, FailClass::NntpError, T0, T0).await.unwrap());
    assert!(!c.renew(&lease, T0).await.unwrap());
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.outbox(&o, "stage").await, "cancelled");

    // A redelivered job for the cancelled extent claims nothing, at any
    // stage and any time; the dispatcher does not list it.
    let late = T0.plus_ms(10 * LEASE_MS);
    for stage in OutboxStage::ALL {
        assert!(fx.claim(&o, *stage, late).await.is_none());
    }
    let due = fx
        .cat
        .due(late, Resend::after(RESEND_SECS), 100)
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].extent_id, newer.extent);
}

// ---------------------------------------------------------------------------
// Article plan
// ---------------------------------------------------------------------------

/// Two jobs plan the same extent with different message-ids. The first
/// stored plan is the plan; the second job gets it back and must post it.
#[tokio::test]
async fn concurrent_plan_articles_loser_reloads_winner() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let first = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let winner = fx.plan(&o, "winner", 3);
    let stored = fx
        .cat
        .plan_articles(&first, &winner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, winner);

    // The first job dies; a second one built its own plan before looking.
    let t1 = T0.plus_ms(LEASE_MS + 1);
    let second = fx.claim(&o, OutboxStage::Post, t1).await.unwrap();
    let loser = fx.plan(&o, "loser", 5);
    let got = fx
        .cat
        .plan_articles(&second, &loser)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, winner, "the loser must post the winner's message-ids");
    assert_eq!(fx.cat.articles(&o.extent).await.unwrap(), winner);
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 3);
    assert_eq!(
        fx.count("SELECT article_count * 10 + plan_rev FROM extents WHERE article_count = 3")
            .await,
        31
    );

    // Posted state survives a later re-plan attempt.
    assert!(fx.cat.mark_posted(&second, 1, "p9", t1).await.unwrap());
    let again = fx
        .cat
        .plan_articles(&second, &loser)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again[1].state, ArticleState::Posted);
    assert_eq!(again[1].provider_id.as_deref(), Some("p9"));
    assert_eq!(again[1].posted_at, Some(t1));
    assert_eq!(again[0].state, ArticleState::Planned);
    assert_eq!(again[1].message_id, winner[1].message_id);
}

#[tokio::test]
async fn plan_articles_is_all_or_nothing_and_chunk_free() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let other = fx.publish(&fx.bucket, "other").await;
    let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();

    // Shape errors: empty, a gap in idx, a row of another extent.
    let mut gap = fx.plan(&o, "g", 3);
    gap[2].idx = 5;
    let mut foreign = fx.plan(&o, "f", 2);
    foreign[1].extent_id = other.extent.clone();
    for bad in [vec![], gap, foreign] {
        assert!(matches!(
            fx.cat.plan_articles(&lease, &bad).await,
            Err(BridgeError::Invalid(_))
        ));
    }
    // A message-id collision in the last row rolls the whole plan back.
    let mut dup = fx.plan(&o, "d", 3);
    dup[2].message_id = dup[0].message_id.clone();
    assert!(matches!(
        fx.cat.plan_articles(&lease, &dup).await,
        Err(BridgeError::Sql(_))
    ));
    // So does a yEnc name the schema refuses (empty, too long, or not
    // lowercase alphanumeric).
    for name in ["", "Upper", "has space", &"x".repeat(65)] {
        let mut named = fx.plan(&o, "n", 3);
        named[2].yenc_name = Some(name.to_string());
        assert!(
            matches!(
                fx.cat.plan_articles(&lease, &named).await,
                Err(BridgeError::Sql(_))
            ),
            "{name:?}"
        );
    }
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM extents WHERE article_count IS NOT NULL")
            .await,
        0
    );

    // A plan far larger than one 100-parameter statement could carry.
    let big = fx.plan(&o, "big", 64);
    let stored = fx.cat.plan_articles(&lease, &big).await.unwrap().unwrap();
    assert_eq!(stored, big);
}

// ---------------------------------------------------------------------------
// Verification counting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn newer_failure_cancels_pass() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 3, T0).await;
    assert!(
        fx.verify(&l, "bb-a", "p1", T0, 3, 3, VerifyResult::Ok)
            .await
    );
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);
    assert_eq!(
        fx.count("SELECT last_verified_at FROM extents WHERE article_count = 3")
            .await,
        T0.0
    );

    // Old ok + newer missing on the same backbone: not counted.
    let t1 = T0.plus_secs(60);
    assert!(
        fx.verify(&l, "bb-a", "p1", t1, 2, 3, VerifyResult::Missing)
            .await
    );
    assert!(fx.counting(&o).await.is_empty());
    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    assert_eq!(status.len(), 1, "one row per backbone: the latest");
    assert_eq!(
        (status[0].result, status[0].verified_at, status[0].counts),
        (VerifyResult::Missing, t1, false)
    );
    // Health keeps the newest full pass; a failure does not move it.
    assert_eq!(
        fx.count("SELECT last_verified_at FROM extents WHERE article_count = 3")
            .await,
        T0.0
    );

    // Each other failure kind hides the pass too; a newer pass restores it.
    for (i, result) in [VerifyResult::Corrupt, VerifyResult::Error]
        .iter()
        .enumerate()
    {
        let t = t1.plus_secs(60 * (i as u32 + 1));
        assert!(
            fx.verify(&l, "bb-a", "p1", t.plus_ms(-1), 3, 3, VerifyResult::Ok)
                .await
        );
        assert_eq!(fx.counting(&o).await, vec!["bb-a"]);
        assert!(fx.verify(&l, "bb-a", "p1", t, 3, 3, *result).await);
        assert!(fx.counting(&o).await.is_empty());
    }
}

#[tokio::test]
async fn partial_ok_does_not_count() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 3, T0).await;
    // `ok` must mean every article of the stored plan: neither fewer ok
    // than total, nor a total that is not the plan's count, in either direction.
    for (i, (ok, total)) in [(2, 3), (2, 2), (4, 4), (0, 0)].into_iter().enumerate() {
        let at = T0.plus_ms(i as i64);
        assert!(
            fx.verify(&l, "bb-a", "p1", at, ok, total, VerifyResult::Ok)
                .await
        );
        assert!(fx.counting(&o).await.is_empty(), "{ok}/{total} counted");
    }
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM extents WHERE last_verified_at IS NOT NULL")
            .await,
        0
    );
    // A row for another plan revision is not about the current plan.
    let v = VerificationRow {
        extent_id: o.extent.clone(),
        backbone: "bb-b".into(),
        provider_id: "p2".into(),
        verified_at: T0,
        plan_rev: 2,
        articles_ok: 3,
        articles_total: 3,
        result: VerifyResult::Ok,
        kind: VerifyKind::Body,
    };
    assert!(fx.cat.record_verification(&l, &v).await.unwrap().held());
    assert!(fx
        .cat
        .backbone_status(&o.extent)
        .await
        .unwrap()
        .iter()
        .all(|b| b.backbone != "bb-b"));

    assert!(
        fx.verify(&l, "bb-a", "p1", T0.plus_ms(9), 3, 3, VerifyResult::Ok)
            .await
    );
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);

    // A verification for another extent is refused outright.
    let other = fx.publish(&fx.bucket, "other").await;
    let v = VerificationRow {
        extent_id: other.extent.clone(),
        plan_rev: 1,
        ..v
    };
    assert!(matches!(
        fx.cat.record_verification(&l, &v).await,
        Err(BridgeError::Invalid(_))
    ));
}

#[tokio::test]
async fn same_backbone_counts_once() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    assert!(
        fx.verify(&l, "bb-a", "p1", T0, 2, 2, VerifyResult::Ok)
            .await
    );
    assert!(
        fx.verify(&l, "bb-a", "p2", T0.plus_ms(1), 2, 2, VerifyResult::Ok)
            .await
    );
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);

    // Two providers, one backbone: not enough for a two-backbone release.
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, T0).await.unwrap();
    assert!(
        fx.verify(&r, "bb-a", "p1", T0.plus_ms(2), 2, 2, VerifyResult::Ok)
            .await
    );
    assert!(
        fx.verify(&r, "bb-a", "p2", T0.plus_ms(3), 2, 2, VerifyResult::Ok)
            .await
    );
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &bbs(), "[]", T0.plus_ms(4))
            .await
            .unwrap(),
        Guard::Lost
    );
    // The newer provider on that backbone failing hides the older pass.
    assert!(
        fx.verify(&r, "bb-a", "p2", T0.plus_ms(5), 1, 2, VerifyResult::Missing)
            .await
    );
    assert!(fx.counting(&o).await.is_empty());
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[]", T0.plus_ms(6))
            .await
            .unwrap(),
        Guard::Lost
    );

    // A second backbone and a fresh pass on the first: two count.
    assert!(
        fx.verify(&r, "bb-a", "p1", T0.plus_ms(7), 2, 2, VerifyResult::Ok)
            .await
    );
    assert!(
        fx.verify(&r, "bb-b", "p3", T0.plus_ms(7), 2, 2, VerifyResult::Ok)
            .await
    );
    assert_eq!(fx.counting(&o).await, vec!["bb-a", "bb-b"]);
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &bbs(), "[]", T0.plus_ms(8))
            .await
            .unwrap(),
        Guard::Applied(())
    );
}

// ---------------------------------------------------------------------------
// Release
// ---------------------------------------------------------------------------

#[tokio::test]
async fn release_needs_fresh_evidence() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    assert!(
        fx.verify(&l, "bb-a", "p1", T0, 2, 2, VerifyResult::Ok)
            .await
    );
    // Only a release lease may release.
    assert!(matches!(
        fx.cat.begin_release(&l, 1, &bbs(), "[]", T0).await,
        Err(BridgeError::Invalid(_))
    ));
    let week = T0.plus_ms(7 * 24 * HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, week, T0)
        .await
        .unwrap());
    assert!(fx
        .claim(&o, OutboxStage::Release, week.plus_ms(-1))
        .await
        .is_none());
    let r = fx.claim(&o, OutboxStage::Release, week).await.unwrap();

    // The verify-stage pass still counts for status, but it is a week old:
    // it does not authorize unpinning the safety copy.
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);
    let before = fx.dump().await;
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[\"old\"]", week)
            .await
            .unwrap(),
        Guard::Lost
    );
    assert!(
        !fx.cat.finish_release(&r, week).await.unwrap(),
        "never began"
    );
    assert_eq!(fx.dump().await, before);
    // Zero required backbones is never a valid release.
    assert!(matches!(
        fx.cat.begin_release(&r, 0, &bbs(), "[]", week).await,
        Err(BridgeError::Invalid(_))
    ));

    // Re-verified in this job: the release may begin.
    let now = week.plus_secs(20);
    assert!(
        fx.verify(&r, "bb-a", "p1", now, 2, 2, VerifyResult::Ok)
            .await
    );
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &bbs(), "[]", now)
            .await
            .unwrap(),
        Guard::Lost,
        "one backbone is not two"
    );
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[{\"backbone\":\"bb-a\"}]", now)
            .await
            .unwrap(),
        Guard::Applied(())
    );
    let je = fx
        .cat
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(je.extent.safety_state, SafetyState::Releasing);
    assert_eq!(
        je.extent.release_evidence.as_deref(),
        Some("[{\"backbone\":\"bb-a\"}]")
    );
    assert_eq!(je.extent.released_at, None);
    assert_eq!(fx.outbox(&o, "stage").await, "release");

    // A crash after the blob delete is re-driven: begin again, then finish.
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[{\"backbone\":\"bb-a\"}]", now)
            .await
            .unwrap(),
        Guard::Applied(())
    );
    let done_at = now.plus_ms(5);
    assert!(fx.cat.finish_release(&r, done_at).await.unwrap());
    let je = fx
        .cat
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(je.extent.safety_state, SafetyState::Released);
    assert_eq!(je.extent.released_at, Some(done_at));
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.outbox(&o, "lease_until").await, "NULL");
    // Done is final.
    assert!(!fx.cat.finish_release(&r, done_at).await.unwrap());
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[]", done_at)
            .await
            .unwrap(),
        Guard::Lost
    );
    assert!(fx
        .cat
        .due(done_at.plus_ms(HOUR_MS), Resend::after(RESEND_SECS), 100)
        .await
        .unwrap()
        .is_empty());
}

fn labels(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// `STAT` passes are never the full check: on however many backbones,
/// they release nothing until one backbone has a `BODY` pass.
#[tokio::test]
async fn release_refuses_stat_passes_alone() {
    let fx = Fx::new().await;
    let (o, r) = fx.at_release("k").await;
    let counting = labels(&["bb-a", "bb-b"]);
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    assert!(fx.pass(&r, "bb-b", T0.plus_ms(1), VerifyKind::Stat).await);
    // Both rows are complete passes of their kind.
    assert_eq!(fx.counting(&o).await, vec!["bb-a", "bb-b"]);
    let before = fx.dump().await;
    for required in [1, 2] {
        assert_eq!(
            fx.cat
                .begin_release(&r, required, &counting, "[]", T0.plus_ms(2))
                .await
                .unwrap(),
            Guard::Lost,
            "required = {required}"
        );
    }
    assert_eq!(fx.dump().await, before);

    // One of the two read in full: the rule holds.
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(3), VerifyKind::Body).await);
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &counting, "[]", T0.plus_ms(4))
            .await
            .unwrap(),
        Guard::Applied(())
    );
}

/// A pass on a backbone that does not count toward a release is nothing:
/// neither the full check nor one of the copies.
#[tokio::test]
async fn release_refuses_a_backbone_that_does_not_count() {
    let fx = Fx::new().await;
    let (_, r) = fx.at_release("k").await;
    // The full check sits on the backbone that does not count.
    assert!(fx.pass(&r, "short", T0.plus_ms(1), VerifyKind::Body).await);
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    let before = fx.dump().await;
    for (required, counting) in [(2, labels(&["bb-a", "bb-b"])), (1, labels(&["bb-a"]))] {
        assert_eq!(
            fx.cat
                .begin_release(&r, required, &counting, "[]", T0.plus_ms(2))
                .await
                .unwrap(),
            Guard::Lost,
            "required = {required}"
        );
    }
    assert_eq!(fx.dump().await, before);
    // A `BODY` pass on one that counts, and the other is still not a
    // second copy.
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(3), VerifyKind::Body).await);
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &labels(&["bb-a", "bb-b"]), "[]", T0.plus_ms(4))
            .await
            .unwrap(),
        Guard::Lost
    );
    // No list of backbones that count: nothing counts.
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &[], "[]", T0.plus_ms(4))
            .await
            .unwrap(),
        Guard::Lost
    );
}

/// Both checks on one backbone are one copy.
#[tokio::test]
async fn release_refuses_both_checks_on_one_backbone() {
    let fx = Fx::new().await;
    let (o, r) = fx.at_release("k").await;
    let counting = labels(&["bb-a", "bb-b"]);
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Body).await);
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(2), VerifyKind::Stat).await);
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &counting, "[]", T0.plus_ms(3))
            .await
            .unwrap(),
        Guard::Lost
    );
    // The latest row speaks for its backbone, and it is the `STAT` one.
    // The `BODY` pass before it stays the full check on record, so where
    // one backbone is enough the rule holds.
    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    assert_eq!(status[0].kind, VerifyKind::Stat);
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &counting, "[]", T0.plus_ms(3))
            .await
            .unwrap(),
        Guard::Applied(())
    );
}

/// The backbones with the full check on record, with the time of it.
async fn on_record(fx: &Fx, o: &Obj) -> Vec<(String, UnixMs)> {
    let mut rows = fx.cat.body_checks(&o.extent).await.unwrap();
    rows.retain(|b| b.counts);
    for b in &rows {
        assert!(b.counts && b.kind == VerifyKind::Body && b.result == VerifyResult::Ok);
        assert_eq!((b.articles_ok, b.articles_total), (2, 2));
    }
    rows.into_iter()
        .map(|b| (b.backbone, b.verified_at))
        .collect()
}

/// The release rule: the full `BODY` check from verify, on record, and a
/// `STAT` pass under the release claim from every backbone that is to
/// count, the one read in full among them.
#[tokio::test]
async fn release_takes_fresh_stat_passes_with_the_body_pass_on_record() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b"]);
    // The verify stage, before the release claim.
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Body).await);
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Stat).await);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    let lost = |at: UnixMs| {
        let (cat, r, counting) = (&fx.cat, &r, &counting);
        async move { cat.begin_release(r, 2, counting, "[]", at).await.unwrap() == Guard::Lost }
    };
    assert!(lost(later).await, "passes from before the claim");
    assert!(
        fx.pass(&r, "bb-b", later.plus_ms(1), VerifyKind::Stat)
            .await
    );
    assert!(lost(later.plus_ms(2)).await, "one backbone asked");
    assert!(
        fx.pass(&r, "bb-a", later.plus_ms(3), VerifyKind::Stat)
            .await
    );
    // The `STAT` pass did not hide the full check of an hour before.
    assert_eq!(on_record(&fx, &o).await, [("bb-a".to_string(), T0)]);
    assert!(!lost(later.plus_ms(4)).await);
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
}

/// The full check counts only on a backbone that answered under this
/// claim: with it on a backbone that was not asked, or that now lacks an
/// article, fresh `STAT` passes on two others release nothing.
#[tokio::test]
async fn release_refuses_stat_passes_without_the_backbone_read_in_full() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b", "bb-c"]);
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Body).await);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    let begin = |at: UnixMs| {
        let (cat, r, counting) = (&fx.cat, &r, &counting);
        async move { cat.begin_release(r, 2, counting, "[]", at).await.unwrap() }
    };
    for backbone in ["bb-b", "bb-c"] {
        assert!(
            fx.pass(&r, backbone, later.plus_ms(1), VerifyKind::Stat)
                .await
        );
    }
    assert_eq!(begin(later.plus_ms(2)).await, Guard::Lost, "not asked");
    // It lacks an article now: the full check on record is cancelled.
    let missing = VerifyResult::Missing;
    assert!(
        fx.verify(&r, "bb-a", "p-bb-a", later.plus_ms(3), 1, 2, missing)
            .await
    );
    assert_eq!(on_record(&fx, &o).await, []);
    assert_eq!(begin(later.plus_ms(4)).await, Guard::Lost, "missing");
    // A `STAT` pass after the failure does not bring the full check back.
    assert!(
        fx.pass(&r, "bb-a", later.plus_ms(5), VerifyKind::Stat)
            .await
    );
    assert_eq!(on_record(&fx, &o).await, []);
    assert_eq!(begin(later.plus_ms(6)).await, Guard::Lost, "cancelled");
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    // Read in full again: released.
    let again = later.plus_ms(7);
    assert!(fx.pass(&r, "bb-a", again, VerifyKind::Body).await);
    assert_eq!(on_record(&fx, &o).await, [("bb-a".to_string(), again)]);
    assert_eq!(begin(later.plus_ms(8)).await, Guard::Applied(()));
}

/// A backbone whose last full read failed holds no copy, whatever it
/// answers to `STAT` afterwards: with three backbones, its `STAT` pass
/// and the full check of another are one copy, not two.
#[tokio::test]
async fn release_refuses_a_stat_pass_where_the_full_read_failed() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b", "bb-c"]);
    let corrupt = VerifyResult::Corrupt;
    assert!(fx.verify(&l, "bb-a", "p-bb-a", T0, 1, 2, corrupt).await);
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Body).await);
    assert!(fx.pass(&l, "bb-c", T0, VerifyKind::Stat).await);
    assert_eq!(on_record(&fx, &o).await, [("bb-b".to_string(), T0)]);
    let checks = fx.cat.body_checks(&o.extent).await.unwrap();
    let checks: Vec<_> = checks
        .iter()
        .map(|b| (&*b.backbone, b.result, b.counts))
        .collect();
    let ok = VerifyResult::Ok;
    assert_eq!(checks, [("bb-a", corrupt, false), ("bb-b", ok, true)]);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    let begin = |at: UnixMs| {
        let (cat, r, counting) = (&fx.cat, &r, &counting);
        async move { cat.begin_release(r, 2, counting, "[]", at).await.unwrap() }
    };
    // The third backbone is not heard from: one copy.
    for backbone in ["bb-a", "bb-b"] {
        assert!(
            fx.pass(&r, backbone, later.plus_ms(1), VerifyKind::Stat)
                .await
        );
    }
    assert_eq!(begin(later.plus_ms(2)).await, Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    // Read in full and found whole: it holds a copy again.
    assert!(
        fx.pass(&r, "bb-a", later.plus_ms(3), VerifyKind::Body)
            .await
    );
    assert_eq!(begin(later.plus_ms(4)).await, Guard::Applied(()));
}

/// A failed `STAT` check cancels the full check on record as a failed
/// `BODY` check does, and a `STAT` pass after it does not bring it back.
#[tokio::test]
async fn a_failed_stat_check_cancels_the_full_check_on_record() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b"]);
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Body).await);
    assert_eq!(on_record(&fx, &o).await, [("bb-a".to_string(), T0)]);
    let v = VerificationRow {
        extent_id: l.extent.clone(),
        backbone: "bb-a".into(),
        provider_id: "p-bb-a".into(),
        verified_at: T0.plus_ms(1),
        plan_rev: 1,
        articles_ok: 0,
        articles_total: 2,
        result: VerifyResult::Missing,
        kind: VerifyKind::Stat,
    };
    assert!(fx.cat.record_verification(&l, &v).await.unwrap().held());
    assert_eq!(on_record(&fx, &o).await, []);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        assert!(
            fx.pass(&r, backbone, later.plus_ms(1), VerifyKind::Stat)
                .await
        );
    }
    assert_eq!(on_record(&fx, &o).await, []);
    let at = later.plus_ms(2);
    let got = fx.cat.begin_release(&r, 2, &counting, "[]", at).await;
    assert_eq!(got.unwrap(), Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
}

/// No release on `STAT` alone for a plan that was never read in full: the
/// full check of an earlier plan revision is not on record for this one.
#[tokio::test]
async fn release_refuses_a_plan_that_was_never_read_in_full() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b"]);
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Body).await);
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Stat).await);
    assert_eq!(on_record(&fx, &o).await, [("bb-a".to_string(), T0)]);
    // A full read of the old plan that failed says nothing about the new
    // one: it does not keep that backbone out further down.
    let corrupt = VerifyResult::Corrupt;
    let at = T0.plus_ms(1);
    assert!(fx.verify(&l, "bb-a", "p-bb-a", at, 1, 2, corrupt).await);
    // The plan changes: the same number of articles, a new revision.
    fx.run(
        "UPDATE extents SET plan_rev = 2 WHERE id = ?1",
        &[text(o.extent.as_str())],
    )
    .await;
    assert_eq!(on_record(&fx, &o).await, []);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    let new_plan = |backbone: &str, at: UnixMs, kind| VerificationRow {
        extent_id: o.extent.clone(),
        backbone: backbone.into(),
        provider_id: format!("p-{backbone}"),
        verified_at: at,
        plan_rev: 2,
        articles_ok: 2,
        articles_total: 2,
        result: VerifyResult::Ok,
        kind,
    };
    for backbone in ["bb-a", "bb-b"] {
        let row = new_plan(backbone, later.plus_ms(1), VerifyKind::Stat);
        assert!(fx.cat.record_verification(&r, &row).await.unwrap().held());
    }
    assert_eq!(fx.counting(&o).await, vec!["bb-a", "bb-b"]);
    let before = fx.dump().await;
    for required in [1, 2] {
        assert_eq!(
            fx.cat
                .begin_release(&r, required, &counting, "[]", later.plus_ms(2))
                .await
                .unwrap(),
            Guard::Lost,
            "required = {required}"
        );
    }
    assert_eq!(fx.dump().await, before);

    // The new plan read in full: on record, and the release goes through.
    let row = new_plan("bb-b", later.plus_ms(3), VerifyKind::Body);
    assert!(fx.cat.record_verification(&r, &row).await.unwrap().held());
    assert_eq!(
        on_record(&fx, &o).await,
        [("bb-b".to_string(), later.plus_ms(3))]
    );
    assert_eq!(
        fx.cat
            .begin_release(&r, 2, &counting, "[]", later.plus_ms(4))
            .await
            .unwrap(),
        Guard::Applied(())
    );
}

/// A `BODY` pass that a later `BODY` check contradicts is not on record,
/// and an incomplete one never was.
#[tokio::test]
async fn the_full_check_on_record_is_the_latest_body_check() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    assert_eq!(on_record(&fx, &o).await, []);
    let corrupt = VerifyResult::Corrupt;
    // One of two articles, recorded as `ok`: not a complete pass.
    assert!(fx.verify(&l, "bb-a", "p", T0, 1, 2, VerifyResult::Ok).await);
    assert_eq!(on_record(&fx, &o).await, []);
    assert!(fx.pass(&l, "bb-a", T0.plus_ms(1), VerifyKind::Body).await);
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(1), VerifyKind::Body).await);
    assert!(fx.pass(&l, "bb-a", T0.plus_ms(2), VerifyKind::Body).await);
    assert_eq!(
        on_record(&fx, &o).await,
        [
            ("bb-a".to_string(), T0.plus_ms(2)),
            ("bb-b".to_string(), T0.plus_ms(1))
        ]
    );
    assert!(
        fx.verify(&l, "bb-b", "p", T0.plus_ms(3), 1, 2, corrupt)
            .await
    );
    assert_eq!(
        on_record(&fx, &o).await,
        [("bb-a".to_string(), T0.plus_ms(2))]
    );
}

/// What the column means for rows and Workers from before it, and what
/// a `STAT` pass leaves alone.
#[tokio::test]
async fn verification_kind_defaults_to_body_and_stat_is_not_a_read() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    // A Worker from before the column names no kind.
    fx.run(
        "INSERT INTO verifications(extent_id, backbone, provider_id, verified_at, plan_rev, \
           articles_ok, articles_total, result) VALUES (?1, 'bb-a', 'p1', ?2, 1, 2, 2, 'ok')",
        &[text(o.extent.as_str()), SqlValue::Int(T0.0)],
    )
    .await;
    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    assert_eq!((status[0].kind, status[0].counts), (VerifyKind::Body, true));
    // Only the two kinds exist.
    let bad = fx
        .cat
        .sql
        .0
        .fixture_exec("UPDATE verifications SET kind = 'head'", &[])
        .await;
    assert!(bad.is_err());

    // A `STAT` pass read nothing: the extent's last read stays where it was.
    assert_eq!(fx.extent(&o, "last_verified_at").await, "NULL");
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(1), VerifyKind::Stat).await);
    assert_eq!(fx.extent(&o, "last_verified_at").await, "NULL");
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(2), VerifyKind::Body).await);
    assert_eq!(
        fx.extent(&o, "last_verified_at").await,
        T0.plus_ms(2).0.to_string()
    );
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(3), VerifyKind::Stat).await);
    assert_eq!(
        fx.extent(&o, "last_verified_at").await,
        T0.plus_ms(2).0.to_string()
    );

    // Two results in one millisecond: the kind is that of the row kept.
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(3), VerifyKind::Body).await);
    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    let b = status.iter().find(|b| b.backbone == "bb-b").unwrap();
    assert_eq!((b.kind, b.verified_at), (VerifyKind::Body, T0.plus_ms(3)));
}

/// How many rows of a backbone a reader from before `kind` takes for a
/// complete read-back: its test names no kind.
async fn read_backs_before_kind(fx: &Fx, o: &Obj, backbone: &str) -> String {
    let rows = fx
        .cat
        .sql
        .0
        .fixture_query(
            "SELECT CAST(COUNT(*) AS TEXT) FROM verifications v \
               JOIN extents e ON e.id = v.extent_id \
              WHERE v.extent_id = ?1 AND v.backbone = ?2 AND v.result = 'ok' \
                AND v.articles_ok = v.articles_total \
                AND v.articles_total = COALESCE(e.article_count, -1)",
            &[text(o.extent.as_str()), text(backbone)],
        )
        .await
        .unwrap();
    match &rows[0][0] {
        SqlValue::Text(s) => s.clone(),
        other => panic!("unexpected {other:?}"),
    }
}

/// A Worker from before `kind` (after a rollback, say) takes a row with
/// `articles_ok = articles_total` for a full read-back. A `STAT` pass is
/// stored so that it never is one to that reader, and still reads as a
/// complete pass of its kind to this one.
#[tokio::test]
async fn a_stat_pass_is_no_read_back_to_a_reader_from_before_kind() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    assert!(fx.pass(&l, "bb-a", T0.plus_ms(1), VerifyKind::Body).await);
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(1), VerifyKind::Stat).await);
    assert_eq!(read_backs_before_kind(&fx, &o, "bb-a").await, "1");
    assert_eq!(read_backs_before_kind(&fx, &o, "bb-b").await, "0");

    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    let seen: Vec<_> = status
        .iter()
        .map(|b| (b.backbone.as_str(), b.kind, b.articles_ok, b.counts))
        .collect();
    assert_eq!(
        seen,
        [
            ("bb-a", VerifyKind::Body, 2, true),
            ("bb-b", VerifyKind::Stat, 2, true)
        ]
    );

    // A second result in the same millisecond moves the tally with the kind.
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(1), VerifyKind::Body).await);
    assert_eq!(read_backs_before_kind(&fx, &o, "bb-b").await, "1");
    // A `STAT` pass in the millisecond of a `BODY` pass leaves it as it
    // is: the full check stays on record.
    assert!(fx.pass(&l, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    assert_eq!(read_backs_before_kind(&fx, &o, "bb-a").await, "1");
    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    assert!(status.iter().all(|b| b.counts && b.articles_ok == 2));
    assert!(status.iter().all(|b| b.kind == VerifyKind::Body));
    assert_eq!(on_record(&fx, &o).await.len(), 2);
    // A failure in that millisecond still replaces it.
    let missing = VerifyResult::Missing;
    assert!(
        fx.verify(&l, "bb-a", "p", T0.plus_ms(1), 1, 2, missing)
            .await
    );
    assert_eq!(on_record(&fx, &o).await.len(), 1);
}

#[tokio::test]
async fn release_refuses_a_retired_generation_and_a_missing_safety_copy() {
    let fx = Fx::new().await;
    // An evicted safety copy (`deleted`) cannot be "released".
    let o = fx.publish(&fx.bucket, "evicted").await;
    let l = fx.posted(&o, 1, T0).await;
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, T0).await.unwrap();
    assert!(
        fx.verify(&r, "bb-a", "p1", T0, 1, 1, VerifyResult::Ok)
            .await
    );
    fx.run("UPDATE extents SET safety_state = 'deleted'", &[])
        .await;
    assert_eq!(
        fx.cat.begin_release(&r, 1, &bbs(), "[]", T0).await.unwrap(),
        Guard::Lost
    );

    // A generation retired without its row being cancelled (defence in
    // depth: the publication batch cancels it) is not released either.
    let o = fx.publish(&fx.bucket, "retired").await;
    let l = fx.posted(&o, 1, T0).await;
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, T0).await.unwrap();
    assert!(
        fx.verify(&r, "bb-a", "p1", T0, 1, 1, VerifyResult::Ok)
            .await
    );
    fx.run(
        "UPDATE generations SET state = 'deleted' WHERE id = ?1",
        &[text(o.generation.as_str())],
    )
    .await;
    assert_eq!(
        fx.cat.begin_release(&r, 1, &bbs(), "[]", T0).await.unwrap(),
        Guard::Lost
    );
    let je = fx
        .cat
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(je.generation_state, GenerationState::Deleted);
    assert_eq!(je.extent.safety_state, SafetyState::Held);
}

// ---------------------------------------------------------------------------
// Job reads and dispatcher
// ---------------------------------------------------------------------------

#[tokio::test]
async fn job_extent_joins_extent_bucket_and_generation() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.real_bucket, "k").await;
    let je = fx
        .cat
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(je.extent.id, o.extent);
    assert_eq!(je.extent.generation_id, Some(o.generation.clone()));
    assert_eq!(je.extent.state, ExtentState::Committed);
    assert_eq!((je.extent.seq, je.extent.plain_offset), (Some(0), Some(0)));
    assert_eq!((je.extent.plain_size, je.extent.cipher_size), (1000, 1064));
    assert_eq!(je.extent.media_header.len(), 48);
    assert_eq!(je.extent.wrapped_file_key.as_ref().map(Vec::len), Some(73));
    assert_eq!(je.extent.article_count, None);
    assert_eq!(je.bucket.id, fx.real_bucket);
    assert_eq!(
        (je.bucket.name.as_str(), je.bucket.disposable),
        ("real", false)
    );
    assert_eq!(je.generation_state, GenerationState::Live);

    // The job names both ids: a mismatch is no row.
    let other = GenerationId::mint(T0, [0xaa; 8]);
    assert!(fx
        .cat
        .job_extent(&o.extent, &other)
        .await
        .unwrap()
        .is_none());
    assert!(fx.cat.articles(&o.extent).await.unwrap().is_empty());
}

#[tokio::test]
async fn dispatcher_reads_are_bounded_and_bury_only_exhausted_rows() {
    let fx = Fx::new().await;
    let mut objs = Vec::new();
    for i in 0..5 {
        objs.push(fx.publish(&fx.bucket, &format!("k{i}")).await);
    }
    assert_eq!(
        fx.cat
            .due(T0, Resend::after(RESEND_SECS), 100)
            .await
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        fx.cat
            .due(T0, Resend::after(RESEND_SECS), 2)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(fx
        .cat
        .due(T0.plus_ms(-1), Resend::after(RESEND_SECS), 100)
        .await
        .unwrap()
        .is_empty());

    // Leased rows are not re-sent until the lease expires.
    let held = fx.claim(&objs[0], OutboxStage::Post, T0).await.unwrap();
    assert_eq!(
        fx.cat
            .due(T0, Resend::after(RESEND_SECS), 100)
            .await
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        fx.cat
            .due(T0.plus_ms(LEASE_MS + 1), Resend::after(RESEND_SECS), 100)
            .await
            .unwrap()
            .len(),
        5
    );

    // Bury: strictly more than the cap, and never a row a job holds.
    let o1 = text(objs[1].extent.as_str());
    fx.run(
        "UPDATE outbox SET attempts = 51 WHERE extent_id = ?1",
        &[o1],
    )
    .await;
    let o2 = text(objs[2].extent.as_str());
    fx.run(
        "UPDATE outbox SET attempts = 50 WHERE extent_id = ?1",
        &[o2],
    )
    .await;
    let o0 = text(objs[0].extent.as_str());
    fx.run(
        "UPDATE outbox SET attempts = 99 WHERE extent_id = ?1",
        &[o0],
    )
    .await;
    assert_eq!(fx.cat.bury_exhausted(50, T0).await.unwrap(), 1);
    assert_eq!(fx.outbox(&objs[1], "stage").await, "dead");
    assert_eq!(fx.outbox(&objs[2], "stage").await, "post");
    assert_eq!(fx.outbox(&objs[0], "stage").await, "post");
    assert!(fx.cat.renew(&held, T0).await.unwrap());
    assert_eq!(fx.cat.bury_exhausted(50, T0).await.unwrap(), 0);
    // Dead rows are neither due nor claimable.
    assert!(fx.claim(&objs[1], OutboxStage::Post, T0).await.is_none());
    assert_eq!(
        fx.cat
            .due(T0.plus_ms(LEASE_MS + 1), Resend::after(RESEND_SECS), 100)
            .await
            .unwrap()
            .len(),
        4
    );

    let stats = fx.cat.outbox_stats().await.unwrap();
    assert_eq!(
        stats.by_stage,
        vec![(OutboxStage::Post, 4), (OutboxStage::Dead, 1)]
    );
    assert_eq!(stats.dead, 1);
    assert_eq!(stats.last_dispatch_at, None);
    fx.cat.record_dispatch(T0).await.unwrap();
    fx.cat.record_dispatch(T0.plus_secs(300)).await.unwrap();
    let stats = fx.cat.outbox_stats().await.unwrap();
    assert_eq!(stats.last_dispatch_at, Some(T0.plus_secs(300)));
}

// ---------------------------------------------------------------------------
// GC rows
// ---------------------------------------------------------------------------

async fn gc_rows(fx: &Fx, now: UnixMs, disposable_only: bool) -> Vec<GcRow> {
    fx.cat.gc_due(now, 50, disposable_only).await.unwrap()
}

#[tokio::test]
async fn gc_disposable_skips_real_buckets() {
    let fx = Fx::new().await;
    // An overwrite in each bucket retires one generation each.
    let scratch_old = fx.publish(&fx.bucket, "k").await;
    fx.publish(&fx.bucket, "k").await;
    let real_old = fx.publish(&fx.real_bucket, "k").await;
    fx.publish(&fx.real_bucket, "k").await;

    let all = gc_rows(&fx, T0, false).await;
    assert_eq!(all.len(), 4, "cache and safety deletes are due at once");
    let disposable = gc_rows(&fx, T0, true).await;
    assert_eq!(disposable.len(), 2);
    assert!(disposable.iter().all(|r| r.extent_id == scratch_old.extent));
    assert!(disposable.iter().all(|r| r.done_at.is_none()));
    // The key shred is due a day later, and only then.
    let day = T0.plus_ms(24 * HOUR_MS);
    assert_eq!(gc_rows(&fx, day.plus_ms(-1), true).await.len(), 2);
    let later = gc_rows(&fx, day, true).await;
    assert_eq!(later.len(), 3);
    assert_eq!(later[2].action, GcAction::ShredKey);
    assert_eq!(gc_rows(&fx, day, true).await[..1].len(), 1);
    assert_eq!(fx.cat.gc_due(day, 1, true).await.unwrap().len(), 1);
    assert!(gc_rows(&fx, day, false)
        .await
        .iter()
        .any(|r| r.extent_id == real_old.extent));
}

#[tokio::test]
async fn gc_runs_each_action_once_and_records_it() {
    let fx = Fx::new().await;
    let old = fx.publish(&fx.bucket, "k").await;
    let lease = fx.claim(&old, OutboxStage::Post, T0).await.unwrap();
    let plan = fx.plan(&old, "m", 2);
    fx.cat.plan_articles(&lease, &plan).await.unwrap().unwrap();
    let live = fx.publish(&fx.bucket, "k").await;
    let day = T0.plus_ms(24 * HOUR_MS);

    let rows = gc_rows(&fx, day, true).await;
    assert_eq!(rows.len(), 3);
    for row in &rows {
        let step = fx.cat.gc_begin(row, day).await.unwrap();
        match row.action {
            GcAction::DeleteCache => assert_eq!(
                step,
                GcStep::DeleteBlob {
                    store: BlobStoreKind::Cache,
                    key: old.extent.cache_key()
                }
            ),
            GcAction::DeleteSafety => assert_eq!(
                step,
                GcStep::DeleteBlob {
                    store: BlobStoreKind::Safety,
                    key: old.extent.safety_key()
                }
            ),
            // Catalogue-only: applied and closed by `gc_begin` itself.
            _ => assert_eq!(step, GcStep::Done),
        }
    }
    // Blob rows stay open until the caller reports the delete.
    assert_eq!(gc_rows(&fx, day, true).await.len(), 2);
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM extents WHERE safety_state = 'deleted'")
            .await,
        0
    );
    for row in rows.iter().filter(|r| r.action != GcAction::ShredKey) {
        fx.cat.gc_done(row.id, day).await.unwrap();
        fx.cat.gc_done(row.id, day.plus_ms(9)).await.unwrap();
    }
    assert!(gc_rows(&fx, day.plus_ms(HOUR_MS), true).await.is_empty());
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM gc WHERE done_at IS NULL")
            .await,
        0
    );
    assert_eq!(
        fx.count(&format!(
            "SELECT COUNT(*) FROM gc WHERE done_at = {}",
            day.0
        ))
        .await,
        3
    );

    // The retired extent lost its key and its safety copy; the live one
    // kept both.
    let retired = fx
        .cat
        .job_extent(&old.extent, &old.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retired.extent.wrapped_file_key, None);
    assert_eq!(retired.extent.safety_state, SafetyState::Deleted);
    let kept = fx
        .cat
        .job_extent(&live.extent, &live.generation)
        .await
        .unwrap()
        .unwrap();
    assert!(kept.extent.wrapped_file_key.is_some());
    assert_eq!(kept.extent.safety_state, SafetyState::Held);

    // `drop_articles_meta` removes the retired extent's article rows.
    fx.run(
        "INSERT INTO gc(extent_id, action, due_at) VALUES (?1, 'drop_articles_meta', 0)",
        &[text(old.extent.as_str())],
    )
    .await;
    let rows = gc_rows(&fx, day, true).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(fx.cat.gc_begin(&rows[0], day).await.unwrap(), GcStep::Done);
    assert!(fx.cat.articles(&old.extent).await.unwrap().is_empty());
}

/// A GC row must never act on an extent that is in service, whatever put
/// the row there.
#[tokio::test]
async fn gc_refuses_an_extent_in_service() {
    let fx = Fx::new().await;
    let live = fx.publish(&fx.bucket, "k").await;
    let lease = fx.claim(&live, OutboxStage::Post, T0).await.unwrap();
    let plan = fx.plan(&live, "m", 2);
    fx.cat.plan_articles(&lease, &plan).await.unwrap().unwrap();
    for action in GcAction::ALL {
        fx.run(
            "INSERT INTO gc(extent_id, action, due_at) VALUES (?1, ?2, 0)",
            &[text(live.extent.as_str()), text(action.as_str())],
        )
        .await;
    }
    let before = fx.dump().await;
    let rows = gc_rows(&fx, T0, true).await;
    assert_eq!(rows.len(), 4);
    for row in &rows {
        assert_eq!(fx.cat.gc_begin(row, T0).await.unwrap(), GcStep::Skipped);
    }
    assert_eq!(fx.dump().await, before, "GC touched a live extent");
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM gc WHERE done_at IS NOT NULL")
            .await,
        0
    );
    // Refused rows step aside for an hour instead of blocking the window.
    assert!(gc_rows(&fx, T0.plus_ms(HOUR_MS - 1), true).await.is_empty());
    assert_eq!(gc_rows(&fx, T0.plus_ms(HOUR_MS), true).await.len(), 4);

    // The current part of an open upload is in service too.
    let id = UploadId::mint([0xc1; 16]);
    fx.run(
        "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, \
         initiated_at) VALUES (?1, ?2, 'open-key', '{}', '{}', 'open', 0)",
        &[text(id.as_str()), text(fx.bucket.as_str())],
    )
    .await;
    fx.run(
        "INSERT INTO extents(id, bucket_id, state, plain_size, cipher_size, media_header, \
         wrapped_file_key, plain_md5, plain_sha256, cipher_sha256, safety_state, created_at) \
         VALUES ('x_part', ?1, 'staged', 1, 1, ?2, ?3, ?2, ?2, ?2, 'held', 0)",
        &[
            text(fx.bucket.as_str()),
            SqlValue::Blob(vec![0]),
            SqlValue::Blob(vec![1]),
        ],
    )
    .await;
    fx.run(
        "INSERT INTO upload_parts(upload_id, part_number, extent_id, size, etag, uploaded_at) \
         VALUES (?1, 1, 'x_part', 1, 'e', 0)",
        &[text(id.as_str())],
    )
    .await;
    fx.run(
        "INSERT INTO gc(extent_id, action, due_at) VALUES ('x_part', 'shred_key', 0)",
        &[],
    )
    .await;
    let row = gc_rows(&fx, T0, true).await.pop().unwrap();
    assert_eq!(row.extent_id.as_str(), "x_part");
    assert_eq!(fx.cat.gc_begin(&row, T0).await.unwrap(), GcStep::Skipped);
    assert_eq!(
        fx.count(
            "SELECT COUNT(*) FROM extents WHERE id = 'x_part' AND wrapped_file_key IS NOT NULL"
        )
        .await,
        1
    );
    // Once the upload is aborted the same row goes through.
    fx.run(
        "UPDATE uploads SET state = 'aborted' WHERE id = ?1",
        &[text(id.as_str())],
    )
    .await;
    assert_eq!(fx.cat.gc_begin(&row, T0).await.unwrap(), GcStep::Done);
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM extents WHERE id = 'x_part' AND wrapped_file_key IS NULL")
            .await,
        1
    );
}

// ---------------------------------------------------------------------------
// Review regressions
// ---------------------------------------------------------------------------

/// What the catalogue holds of an extent's checks: backbone, time, kind,
/// result and the lease token each was recorded under.
async fn stored(fx: &Fx, o: &Obj) -> Vec<(String, UnixMs, String, String, Option<u64>)> {
    let rows = fx
        .cat
        .sql
        .0
        .fixture_query(
            "SELECT backbone, verified_at, kind, result, lease_token FROM verifications \
             WHERE extent_id = ?1 ORDER BY backbone, verified_at",
            &[text(o.extent.as_str())],
        )
        .await
        .unwrap();
    let text_of = |v: &SqlValue| match v {
        SqlValue::Text(t) => t.clone(),
        other => panic!("unexpected {other:?}"),
    };
    let int_of = |v: &SqlValue| match v {
        SqlValue::Int(n) => Some(*n),
        SqlValue::Null => None,
        other => panic!("unexpected {other:?}"),
    };
    rows.iter()
        .map(|r| {
            (
                text_of(&r[0]),
                UnixMs(int_of(&r[1]).unwrap()),
                text_of(&r[2]),
                text_of(&r[3]),
                int_of(&r[4]).map(|t| u64::try_from(t).unwrap()),
            )
        })
        .collect()
}

/// Review regression: a claim made in the millisecond in which an
/// earlier claim recorded a pass and gave the row up does not count that
/// pass. By its time the pass is of this claim; by its lease token it is
/// not, and the token decides. For the verify job that releases and for
/// a release job alike.
#[tokio::test]
async fn a_pass_of_an_earlier_claim_in_the_same_millisecond_is_not_presence() {
    let fx = Fx::new().await;
    let counting = labels(&["bb-a", "bb-b"]);

    // A verify job reads bb-a in full and is put off, all at T0; the
    // next one is claimed at T0 and asks bb-b.
    let o = fx.publish(&fx.bucket, "v").await;
    let first = fx.posted(&o, 2, T0).await;
    assert!(fx.pass(&first, "bb-a", T0, VerifyKind::Body).await);
    assert!(fx.cat.defer_at(&first, 8, T0, T0).await.unwrap());
    let l = fx.claim(&o, OutboxStage::Verify, T0).await.unwrap();
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Stat).await);
    assert_eq!(fx.counting(&o).await, ["bb-a", "bb-b"]);
    let before = fx.dump().await;
    let released = fx.cat.release_at_verify(&l, 2, &counting, "[]", T0, None);
    assert_eq!(released.await.unwrap(), Guard::Lost);
    assert_eq!(
        fx.dump().await,
        before,
        "one backbone asked under this claim"
    );
    // Asked under this claim, bb-a counts, with the full read of the
    // earlier claim on record.
    let t1 = T0.plus_ms(1);
    assert!(fx.pass(&l, "bb-a", t1, VerifyKind::Stat).await);
    let released = fx.cat.release_at_verify(&l, 2, &counting, "[]", t1, None);
    assert_eq!(released.await.unwrap(), Guard::Applied(()));

    // A release job asks bb-a and is put off, at t1; the next one is
    // claimed at t1 and asks bb-b.
    let o = fx.publish(&fx.bucket, "r").await;
    let v = fx.posted(&o, 2, T0).await;
    assert!(fx.pass(&v, "bb-a", T0, VerifyKind::Body).await);
    assert!(fx
        .cat
        .advance(&v, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let first = fx.claim(&o, OutboxStage::Release, t1).await.unwrap();
    assert!(fx.pass(&first, "bb-a", t1, VerifyKind::Stat).await);
    assert!(fx.cat.defer(&first, t1, t1).await.unwrap());
    let r = fx.claim(&o, OutboxStage::Release, t1).await.unwrap();
    assert!(fx.pass(&r, "bb-b", t1, VerifyKind::Stat).await);
    let before = fx.dump().await;
    let begun = fx.cat.begin_release(&r, 2, &counting, "[]", t1).await;
    assert_eq!(begun.unwrap(), Guard::Lost);
    assert_eq!(
        fx.dump().await,
        before,
        "one backbone asked under this claim"
    );
    let t2 = t1.plus_ms(1);
    assert!(fx.pass(&r, "bb-a", t2, VerifyKind::Stat).await);
    let begun = fx.cat.begin_release(&r, 2, &counting, "[]", t2).await;
    assert_eq!(begun.unwrap(), Guard::Applied(()));
}

/// Review regression: two results of one backbone in one millisecond,
/// on the real table. A `stat` pass where a `body` pass is stays out,
/// and the catalogue says so ([`VerifyRecord::Kept`]): no time is
/// compared to tell. A failure takes the place of a pass, with the token
/// of its own claim; nothing takes the place of a failure; a pass of an
/// earlier claim stays that claim's.
#[tokio::test]
async fn a_result_the_catalogue_does_not_keep_is_reported_as_kept() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let check = |backbone: &str, kind, result, ok| VerificationRow {
        extent_id: o.extent.clone(),
        backbone: backbone.into(),
        provider_id: "p1".into(),
        verified_at: T0,
        plan_rev: 1,
        articles_ok: ok,
        articles_total: 2,
        result,
        kind,
    };
    let pass = |backbone: &str, kind| check(backbone, kind, VerifyResult::Ok, 2);
    let record = |l: &Lease, row: VerificationRow| {
        let (cat, l) = (&fx.cat, l.clone());
        async move { cat.record_verification(&l, &row).await.unwrap() }
    };
    let at = |backbone: &str, kind: &str, result: &str, token: u64| {
        (
            backbone.to_string(),
            T0,
            kind.to_string(),
            result.to_string(),
            Some(token),
        )
    };

    // The full read, then a `STAT` pass in its millisecond.
    let body = pass("bb-a", VerifyKind::Body);
    assert_eq!(record(&l, body.clone()).await, VerifyRecord::Stored);
    let stat = pass("bb-a", VerifyKind::Stat);
    assert_eq!(record(&l, stat.clone()).await, VerifyRecord::Kept);
    assert_eq!(stored(&fx, &o).await, [at("bb-a", "body", "ok", l.token)]);
    // A failure in that millisecond takes its place; nothing takes the
    // place of the failure.
    let lost = check("bb-a", VerifyKind::Stat, VerifyResult::Missing, 1);
    assert_eq!(record(&l, lost).await, VerifyRecord::Stored);
    assert_eq!(record(&l, body).await, VerifyRecord::Kept);
    assert_eq!(
        stored(&fx, &o).await,
        [at("bb-a", "stat", "missing", l.token)]
    );

    // A pass of an earlier claim at the instant of the next claim.
    assert_eq!(
        record(&l, pass("bb-b", VerifyKind::Body)).await,
        VerifyRecord::Stored
    );
    assert!(fx.cat.defer_at(&l, 8, T0, T0).await.unwrap());
    let next = fx.claim(&o, OutboxStage::Verify, T0).await.unwrap();
    assert_eq!(record(&next, stat.clone()).await, VerifyRecord::Kept);
    let b_stat = pass("bb-b", VerifyKind::Stat);
    assert_eq!(record(&next, b_stat.clone()).await, VerifyRecord::Kept);
    assert_eq!(stored(&fx, &o).await[1], at("bb-b", "body", "ok", l.token));
    // A full read of this claim in that millisecond replaces it, and is
    // this claim's.
    let b_body = pass("bb-b", VerifyKind::Body);
    assert_eq!(record(&next, b_body).await, VerifyRecord::Stored);
    assert_eq!(
        stored(&fx, &o).await[1],
        at("bb-b", "body", "ok", next.token)
    );
    // A lease that is over writes nothing.
    assert_eq!(record(&l, b_stat).await, VerifyRecord::Fenced);
}

/// Evidence for a release is what this claim recorded: a pass from the
/// verify stage does not count however recent it is, and neither does a
/// row stamped after `now`.
#[tokio::test]
async fn release_evidence_must_come_from_this_claim() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    assert!(
        fx.verify(&l, "bb-a", "p1", T0, 2, 2, VerifyResult::Ok)
            .await
    );
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    // Claimed one millisecond after the verify-stage pass.
    let t1 = T0.plus_ms(1);
    let r = fx.claim(&o, OutboxStage::Release, t1).await.unwrap();
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);
    assert_eq!(
        fx.cat.begin_release(&r, 1, &bbs(), "[]", t1).await.unwrap(),
        Guard::Lost
    );
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[]", t1.plus_ms(9 * 60_000))
            .await
            .unwrap(),
        Guard::Lost
    );

    // A pass stamped ahead of the clock is not evidence yet.
    let t2 = t1.plus_secs(60);
    assert!(
        fx.verify(&r, "bb-a", "p1", t2.plus_secs(5), 2, 2, VerifyResult::Ok)
            .await
    );
    assert_eq!(
        fx.cat.begin_release(&r, 1, &bbs(), "[]", t2).await.unwrap(),
        Guard::Lost
    );

    // Renewing and moving the cursor do not move the claim time: a pass
    // recorded under this claim before them still counts after them.
    let other = fx.publish(&fx.bucket, "other").await;
    let l = fx.posted(&other, 1, T0).await;
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let r = fx.claim(&other, OutboxStage::Release, t1).await.unwrap();
    assert!(
        fx.verify(&r, "bb-a", "p1", t1, 1, 1, VerifyResult::Ok)
            .await
    );
    assert!(fx.cat.set_cursor(&r, 1, t2).await.unwrap());
    assert!(fx.cat.renew(&r, t2).await.unwrap());
    assert_eq!(
        fx.cat.begin_release(&r, 1, &bbs(), "[]", t2).await.unwrap(),
        Guard::Applied(())
    );
}

/// A verify job may release what it has just checked, in one write:
/// the guard is the one of a release job. Only passes recorded under
/// the claim of the lease count, so a pass from an earlier verify job
/// is not presence, and a lease that is stale or expired authorizes
/// nothing. The two steps of a release job stay closed to it.
#[tokio::test]
async fn a_verify_lease_releases_on_its_own_claim_only() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let counting = labels(&["bb-a", "bb-b"]);
    // A first verify job reads one backbone in full and is put off.
    let first = fx.posted(&o, 2, T0).await;
    assert!(fx.pass(&first, "bb-a", T0, VerifyKind::Body).await);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx.cat.defer_at(&first, 8, later, T0).await.unwrap());
    let l = fx.claim(&o, OutboxStage::Verify, later).await.unwrap();
    let release = |l: &Lease, at: UnixMs| {
        let (cat, l, counting) = (&fx.cat, l.clone(), &counting);
        async move {
            cat.release_at_verify(&l, 2, counting, "[\"e\"]", at, None)
                .await
        }
    };

    // The job that resumes asks the second backbone only.
    assert!(
        fx.pass(&l, "bb-b", later.plus_ms(1), VerifyKind::Stat)
            .await
    );
    assert_eq!(fx.counting(&o).await, ["bb-a", "bb-b"]);
    let before = fx.dump().await;
    assert_eq!(release(&l, later.plus_ms(2)).await.unwrap(), Guard::Lost);
    assert_eq!(fx.dump().await, before, "a pass from an earlier claim");

    // It asks the first one too: presence on both under this claim,
    // and the full check of the earlier job on record.
    assert!(
        fx.pass(&l, "bb-a", later.plus_ms(3), VerifyKind::Stat)
            .await
    );
    assert_eq!(on_record(&fx, &o).await, [("bb-a".to_string(), T0)]);
    let before = fx.dump().await;
    // Not for a lease that is over, nor past the end of this one.
    let at = later.plus_ms(4);
    assert_eq!(release(&first, at).await.unwrap(), Guard::Lost);
    let expired = later.plus_ms(LEASE_MS + 1);
    assert_eq!(release(&l, expired).await.unwrap(), Guard::Lost);
    // Not without a required backbone, and not by the steps of a
    // release job: those take a release lease, and this step takes none.
    let none = fx.cat.release_at_verify(&l, 0, &counting, "[]", at, None);
    assert!(matches!(none.await, Err(BridgeError::Invalid(_))));
    let begun = fx.cat.begin_release(&l, 2, &counting, "[]", at).await;
    assert!(matches!(begun, Err(BridgeError::Invalid(_))));
    let begun = fx.cat.begin_release_light(&l, 2, &counting, "[]", at, true);
    assert!(matches!(begun.await, Err(BridgeError::Invalid(_))));
    assert!(!fx.cat.finish_release(&l, at).await.unwrap());
    let as_release = Lease {
        stage: OutboxStage::Release,
        ..l.clone()
    };
    assert!(matches!(
        release(&as_release, at).await,
        Err(BridgeError::Invalid(_))
    ));
    assert_eq!(fx.dump().await, before);
    // Not a copy that is `releasing`: a verify job begins no release,
    // so such a copy is one a release job has to finish.
    let state = "UPDATE extents SET safety_state = ?2, evict_seq = evict_seq + 1 WHERE id = ?1";
    let id = text(o.extent.as_str());
    assert_eq!(fx.run(state, &[id.clone(), text("releasing")]).await, 1);
    let before = fx.dump().await;
    assert_eq!(release(&l, at).await.unwrap(), Guard::Lost);
    assert_eq!(fx.dump().await, before, "a copy found releasing");
    assert_eq!(fx.run(state, &[id, text("held")]).await, 1);

    assert_eq!(release(&l, at).await.unwrap(), Guard::Applied(()));
    let je = fx.cat.job_extent(&o.extent, &o.generation).await;
    let je = je.unwrap().unwrap();
    assert_eq!(je.extent.safety_state, SafetyState::Released);
    assert_eq!(je.extent.released_at, Some(at));
    assert_eq!(je.extent.release_evidence.as_deref(), Some("[\"e\"]"));
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.outbox(&o, "updated_at").await, at.0.to_string());
    assert_eq!(fx.outbox(&o, "lease_until").await, "NULL");
    // Done is final.
    let before = fx.dump().await;
    assert_eq!(release(&l, at).await.unwrap(), Guard::Lost);
    assert_eq!(fx.dump().await, before);
}

/// The one write of a verify job leaves the extent and its outbox row
/// as the two steps of a release job leave them, column for column:
/// whatever reads a released extent reads the same of both.
#[tokio::test]
async fn a_release_by_a_verify_job_leaves_the_rows_of_a_release_job() {
    let fx = Fx::new().await;
    let at = T0.plus_secs(30);
    // Both rows have a history at verify: a round that got as far as
    // the second backbone and failed, then the job that passes.
    async fn again(fx: &Fx, o: &Obj, l: Lease) -> Lease {
        assert!(fx.cat.set_cursor(&l, 8, T0).await.unwrap());
        let failed = fx.cat.fail(&l, FailClass::MissingPending, T0, T0);
        assert!(failed.await.unwrap());
        assert_eq!(fx.outbox(o, "last_error").await, "missing-pending");
        fx.claim(o, OutboxStage::Verify, T0).await.unwrap()
    }
    // By a release job, in its two steps.
    let two = fx.publish(&fx.bucket, "two").await;
    let l = fx.posted(&two, 1, T0).await;
    let l = again(&fx, &two, l).await;
    assert_eq!(l.cursor, 8);
    assert!(fx.body_pass_of(&l, "bb-a", T0, 1).await);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let r = fx.claim(&two, OutboxStage::Release, T0).await.unwrap();
    assert!(fx.body_pass_of(&r, "bb-a", at, 1).await);
    // By a verify job, in one.
    let one = fx.publish(&fx.bucket, "one").await;
    let v = fx.posted(&one, 1, T0).await;
    let v = again(&fx, &one, v).await;
    assert!(fx.body_pass_of(&v, "bb-a", at, 1).await);

    // All but the fence, which counts writes: one here, two there.
    let extent_columns = "safety_state, released_at, release_evidence, hot_safety_bytes, \
                          cipher_size, last_read_at, created_at, plan_rev, article_count, \
                          last_verified_at";
    // All but `attempts`, which counts the claims of the stage that
    // ended the row: the release stage's there, the verify stage's here.
    let outbox_columns = "stage, next_at, lease_owner, lease_until, cursor, last_error, \
                          updated_at, sent_at";
    let rows = |o: &Obj| {
        let (sql, id) = (&fx.cat.sql.0, text(o.extent.as_str()));
        async move {
            let extent = format!("SELECT {extent_columns} FROM extents WHERE id = ?1");
            let outbox = format!("SELECT {outbox_columns} FROM outbox WHERE extent_id = ?1");
            let mut rows = sql
                .fixture_query(&extent, std::slice::from_ref(&id))
                .await
                .unwrap();
            rows.extend(sql.fixture_query(&outbox, &[id]).await.unwrap());
            rows
        }
    };
    // Before, the extents are the same, and the row of the verify job
    // still has what its rounds left on it.
    let (before_one, before_two) = (rows(&one).await, rows(&two).await);
    assert_eq!(before_one[0], before_two[0]);
    assert_ne!(before_one[1], before_two[1]);
    assert_eq!(fx.outbox(&one, "cursor").await, "8");
    let seq_one = fx.extent(&one, "evict_seq").await;
    let seq_two = fx.extent(&two, "evict_seq").await;

    let begun = fx.cat.begin_release(&r, 1, &bbs(), "[\"e\"]", at).await;
    assert_eq!(begun.unwrap(), Guard::Applied(()));
    assert!(fx.cat.finish_release(&r, at).await.unwrap());
    let counting = bbs();
    let released = fx
        .cat
        .release_at_verify(&v, 1, &counting, "[\"e\"]", at, None);
    assert_eq!(released.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&one, "safety_state").await, "released");
    assert_eq!(fx.extent(&one, "hot_safety_bytes = cipher_size").await, "1");
    assert_eq!(fx.outbox(&one, "stage").await, "done");
    assert_eq!(rows(&one).await, rows(&two).await, "after");
    // Nothing of the verify rounds stays on a row that is done.
    assert_eq!(fx.outbox(&one, "cursor").await, "0");
    assert_eq!(fx.outbox(&one, "last_error").await, "NULL");
    // The eviction fence moved under both, so a list of evictable
    // extents taken before either release is refused after it.
    assert_ne!(fx.extent(&one, "evict_seq").await, seq_one);
    assert_ne!(fx.extent(&two, "evict_seq").await, seq_two);
    // And both are counted as a release (migration 0025).
    let counted = "SELECT releases_total FROM usage_global WHERE id = 1";
    assert_eq!(fx.count(counted).await, 2);
}

/// The same guard under the light check: a verify lease releases an
/// extent outside the sample on the size passes of its own claim, and
/// not when the release asks for a full check that is not on record.
#[tokio::test]
async fn a_verify_lease_releases_under_the_light_guard() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let counting = labels(&["bb-a", "bb-b"]);
    let l = fx.posted(&o, 2, T0).await;
    let at = T0.plus_ms(5);
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Size).await);
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Size).await);
    let before = fx.dump().await;
    let cat = &fx.cat;
    // In the sample, or under the full rule: the full check is needed.
    let sampled = cat.release_at_verify(&l, 2, &counting, "[]", at, Some(true));
    assert_eq!(sampled.await.unwrap(), Guard::Lost);
    let full = cat.release_at_verify(&l, 2, &counting, "[]", at, None);
    assert_eq!(full.await.unwrap(), Guard::Lost);
    assert_eq!(fx.dump().await, before);
    let light = cat.release_at_verify(&l, 2, &counting, "[]", at, Some(false));
    assert_eq!(light.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert_eq!(fx.outbox(&o, "stage").await, "done");
}

/// An expired lease that nobody has taken over yet may be taken over at
/// any moment, so it authorizes neither step of a release.
#[tokio::test]
async fn expired_release_lease_cannot_release() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 1, T0).await;
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, T0, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, T0).await.unwrap();
    assert!(
        fx.verify(&r, "bb-a", "p1", T0, 1, 1, VerifyResult::Ok)
            .await
    );
    let expired = T0.plus_ms(LEASE_MS + 1);
    let before = fx.dump().await;
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[]", expired)
            .await
            .unwrap(),
        Guard::Lost
    );
    assert_eq!(fx.dump().await, before);
    // Begun in time, but the delete outlived the lease: not finished.
    let last = T0.plus_ms(LEASE_MS);
    assert_eq!(
        fx.cat
            .begin_release(&r, 1, &bbs(), "[]", last)
            .await
            .unwrap(),
        Guard::Applied(())
    );
    let before = fx.dump().await;
    assert!(!fx.cat.finish_release(&r, expired).await.unwrap());
    assert_eq!(fx.dump().await, before);
    assert!(fx.cat.finish_release(&r, last).await.unwrap());
}

/// Two results for one backbone in the same millisecond: the failure
/// stands, whichever arrived first.
#[tokio::test]
async fn same_instant_failure_is_not_overwritten() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    assert!(
        fx.verify(&l, "bb-a", "p1", T0, 1, 2, VerifyResult::Missing)
            .await
    );
    assert!(
        fx.verify(&l, "bb-a", "p2", T0, 2, 2, VerifyResult::Ok)
            .await
    );
    assert!(fx.counting(&o).await.is_empty());
    assert!(
        fx.verify(&l, "bb-b", "p1", T0, 2, 2, VerifyResult::Ok)
            .await
    );
    assert!(
        fx.verify(&l, "bb-b", "p2", T0, 0, 2, VerifyResult::Corrupt)
            .await
    );
    assert!(fx.counting(&o).await.is_empty());
    assert_eq!(fx.count("SELECT COUNT(*) FROM verifications").await, 2);
}

/// `gc_begin` acts on the stored row, not on the caller's copy of it.
#[tokio::test]
async fn gc_trusts_the_stored_row_only() {
    let fx = Fx::new().await;
    let old = fx.publish(&fx.bucket, "k").await;
    fx.publish(&fx.bucket, "k").await;
    let rows = gc_rows(&fx, T0, true).await;
    let cache = rows
        .iter()
        .find(|r| r.action == GcAction::DeleteCache)
        .unwrap();

    // A copy that names another action or extent is refused.
    let forged = GcRow {
        action: GcAction::ShredKey,
        ..cache.clone()
    };
    assert_eq!(fx.cat.gc_begin(&forged, T0).await.unwrap(), GcStep::Skipped);
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM extents WHERE wrapped_file_key IS NULL")
            .await,
        0
    );
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM gc WHERE done_at IS NOT NULL")
            .await,
        0
    );
    assert_eq!(gc_rows(&fx, T0, true).await.len(), 2, "nothing postponed");

    // Closing a cache delete does not record a safety delete.
    assert!(matches!(
        fx.cat.gc_begin(cache, T0).await.unwrap(),
        GcStep::DeleteBlob { .. }
    ));
    fx.cat.gc_done(cache.id, T0).await.unwrap();
    assert_eq!(
        fx.count("SELECT COUNT(*) FROM extents WHERE safety_state = 'deleted'")
            .await,
        0
    );
    // A closed row is not handed out again.
    assert_eq!(fx.cat.gc_begin(cache, T0).await.unwrap(), GcStep::Skipped);
    let job = fx
        .cat
        .job_extent(&old.extent, &old.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.extent.safety_state, SafetyState::Held);
}

/// What the verify and release jobs rely on: the cursor (backbone index
/// * 8 + retries used) survives `fail` and `defer` within a stage and is
/// zero after `advance`; backbone labels come back exactly as recorded;
/// a job may advance straight to a terminal stage.
#[tokio::test]
async fn cursor_and_labels_behave_as_the_jobs_expect() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let v = fx.posted(&o, 1, T0).await;

    // Backbone 1, second missing retry; then the job fails with a wait.
    assert!(fx.cat.set_cursor(&v, 8 + 2, T0).await.unwrap());
    let t1 = T0.plus_secs(30);
    assert!(fx
        .cat
        .fail(&v, FailClass::MissingPending, t1, T0)
        .await
        .unwrap());
    let v = fx.claim(&o, OutboxStage::Verify, t1).await.unwrap();
    assert_eq!((v.cursor, v.attempts), (10, 2));
    // The resume point of the next backbone, and the row given back
    // without spending an attempt.
    assert!(fx.cat.set_cursor(&v, 2 * 8, t1).await.unwrap());
    assert!(fx.cat.defer(&v, t1, t1).await.unwrap());
    let v = fx.claim(&o, OutboxStage::Verify, t1).await.unwrap();
    assert_eq!((v.cursor, v.attempts), (16, 2));

    assert!(
        fx.verify(&v, "bb-a", "p1", t1, 1, 1, VerifyResult::Ok)
            .await
    );
    assert!(
        fx.verify(&v, "bb-b", "p2", t1, 1, 1, VerifyResult::Ok)
            .await
    );
    let labels: Vec<String> = fx
        .cat
        .backbone_status(&o.extent)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.backbone)
        .collect();
    assert_eq!(labels, vec!["bb-a", "bb-b"]);

    // Advance without clearing the cursor first: the next stage starts at 0.
    assert!(fx
        .cat
        .advance(&v, OutboxStage::Release, t1, t1)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, t1).await.unwrap();
    assert_eq!((r.cursor, r.attempts), (0, 1));
    // Back to verify (a backbone lost the extent): again from 0.
    assert!(fx.cat.set_cursor(&r, 5, t1).await.unwrap());
    assert!(fx
        .cat
        .advance(&r, OutboxStage::Verify, t1, t1)
        .await
        .unwrap());
    let v = fx.claim(&o, OutboxStage::Verify, t1).await.unwrap();
    assert_eq!((v.cursor, v.attempts), (0, 1));

    // Straight to a terminal stage: final, and the safety copy is untouched.
    assert!(fx.cat.advance(&v, OutboxStage::Done, t1, t1).await.unwrap());
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    for stage in OutboxStage::ALL {
        assert!(fx.claim(&o, *stage, t1.plus_secs(3600)).await.is_none());
    }
    let job = fx
        .cat
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.extent.safety_state, SafetyState::Held);
}

// ---------------------------------------------------------------------------
// Re-drive
// ---------------------------------------------------------------------------

impl Fx {
    /// Publishes an object, verifies it on `bb1` only and parks its outbox
    /// row at `done` with the safety copy still held: what a deployment
    /// with one backbone leaves behind.
    async fn done_on_one_backbone(&self, key: &str) -> Obj {
        let o = self.publish(&self.bucket, key).await;
        let lease = self.posted(&o, 2, T0).await;
        assert!(
            self.verify(&lease, "bb1", "p1", T0, 2, 2, VerifyResult::Ok)
                .await
        );
        assert!(self
            .cat
            .advance(&lease, OutboxStage::Done, T0, T0)
            .await
            .unwrap());
        o
    }

    async fn redrive(&self, backbones: &[&str], required: u32, limit: u32, now: UnixMs) -> u64 {
        let labels: Vec<String> = backbones.iter().map(|b| b.to_string()).collect();
        self.cat
            .redrive_underverified(&labels, required, limit, now)
            .await
            .unwrap()
    }
}

/// A `done` extent whose safety copy is held and that counts on fewer
/// backbones than required goes back to verify, as a fresh obligation.
#[tokio::test]
async fn redrive_requeues_underverified_done_extents() {
    let fx = Fx::new().await;
    let o = fx.done_on_one_backbone("k").await;
    let later = T0.plus_ms(HOUR_MS);
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert!(fx
        .cat
        .due(later, Resend::after(RESEND_SECS), 100)
        .await
        .unwrap()
        .is_empty());

    // Enough backbones count: nothing to do.
    assert_eq!(fx.redrive(&["bb1", "bb2"], 1, 100, later).await, 0);
    // A backbone that is no longer configured does not count.
    assert_eq!(fx.redrive(&["bb2"], 1, 100, later).await, 1);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    assert_eq!(fx.outbox(&o, "attempts").await, "0");
    assert_eq!(fx.outbox(&o, "cursor").await, "0");
    assert_eq!(fx.outbox(&o, "lease_until").await, "NULL");
    assert_eq!(fx.outbox(&o, "next_at").await, later.0.to_string());
    assert_eq!(
        fx.cat
            .due(later, Resend::after(RESEND_SECS), 100)
            .await
            .unwrap()
            .len(),
        1
    );
    // Moved once: the row is no longer `done`.
    assert_eq!(fx.redrive(&["bb2"], 1, 100, later).await, 0);

    // The verify job can claim it, and the earlier evidence is kept.
    let lease = fx.claim(&o, OutboxStage::Verify, later).await.unwrap();
    assert_eq!(fx.counting(&o).await, ["bb1"]);
    assert!(
        fx.verify(&lease, "bb2", "p2", later, 2, 2, VerifyResult::Ok)
            .await
    );
    assert_eq!(fx.counting(&o).await, ["bb1", "bb2"]);
}

/// The second backbone arrives: two are required, one counts.
#[tokio::test]
async fn redrive_is_bounded_per_run() {
    let fx = Fx::new().await;
    let mut objs = Vec::new();
    for i in 0..5 {
        objs.push(fx.done_on_one_backbone(&format!("k{i}")).await);
    }
    let later = T0.plus_ms(HOUR_MS);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 2);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 2);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 1);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 0);
    for o in &objs {
        assert_eq!(fx.outbox(o, "stage").await, "verify");
    }
}

/// The scan rotates: extents that need nothing do not hide later ones.
#[tokio::test(flavor = "current_thread")]
async fn redrive_window_moves_past_extents_that_need_nothing() {
    let fx = Fx::new().await;
    let mut objs = Vec::new();
    for i in 0..5 {
        objs.push(fx.done_on_one_backbone(&format!("k{i}")).await);
    }
    let later = T0.plus_ms(HOUR_MS);
    // One backbone is enough: nothing moves, but the window advances.
    assert_eq!(fx.redrive(&["bb1"], 1, 2, later).await, 0);
    assert_eq!(fx.redrive(&["bb1"], 1, 2, later).await, 0);
    // A second backbone is now required: the runs cover all five, the
    // last three first and then, from the start again, the other two.
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 1);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 2);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 2);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 0);
    for o in &objs {
        assert_eq!(fx.outbox(o, "stage").await, "verify");
    }
}

/// Rows that are not an open obligation stay where they are.
#[tokio::test]
async fn redrive_leaves_everything_else_alone() {
    let fx = Fx::new().await;
    let later = T0.plus_ms(HOUR_MS);

    // Safety copy already released.
    let released = fx.done_on_one_backbone("released").await;
    fx.run(
        "UPDATE extents SET safety_state = 'released' WHERE id = ?1",
        &[text(released.extent.as_str())],
    )
    .await;
    // Generation deleted.
    let deleted = fx.done_on_one_backbone("deleted").await;
    fx.run(
        "UPDATE generations SET state = 'deleted' WHERE id = ?1",
        &[text(deleted.generation.as_str())],
    )
    .await;
    // Not finished: still at post, and at verify.
    let posting = fx.publish(&fx.bucket, "posting").await;
    let verifying = fx.publish(&fx.bucket, "verifying").await;
    fx.posted(&verifying, 2, T0).await;
    // Buried.
    let dead = fx.done_on_one_backbone("dead").await;
    fx.run(
        "UPDATE outbox SET stage = 'dead' WHERE extent_id = ?1",
        &[text(dead.extent.as_str())],
    )
    .await;

    let before = fx.dump().await;
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 100, later).await, 0);
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.outbox(&posting, "stage").await, "post");
    assert_eq!(fx.outbox(&released, "stage").await, "done");
    assert_eq!(fx.outbox(&deleted, "stage").await, "done");
}

fn poster(id: &str, max_conns: u32) -> ProviderConfig {
    let json = format!(
        "{{\"id\":\"{id}\",\"host\":\"news.example.invalid\",\"port\":563,\"tls\":true,\
         \"user\":\"u\",\"pass\":\"p\",\"backbone\":\"bb\",\"post\":true,\"read\":true,\
         \"max_conns\":{max_conns}}}"
    );
    serde_json::from_str(&json).unwrap()
}

/// The stamp of a repost is written as a whole under a live lease and
/// not at all under a stale one, changes nothing else of the rows, and
/// never moves back.
#[tokio::test]
async fn mark_reposted_many_is_fenced_and_never_moves_back() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let stale = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let plan = fx.plan(&o, "first", 4);
    fx.cat.plan_articles(&stale, &plan).await.unwrap().unwrap();
    let c = &fx.cat;
    let all = [(0, "p1"), (1, "p1"), (2, "p1"), (3, "p1")];
    assert!(c.mark_posted_many(&stale, &all, T0).await.unwrap());
    let posted = c.articles(&o.extent).await.unwrap();
    assert!(posted.iter().all(|a| a.reposted_at.is_none()));
    assert!(posted.iter().all(|a| a.last_posted_at() == Some(T0)));

    let at = T0.plus_ms(50);
    assert!(c.mark_reposted_many(&stale, &[1, 3], at).await.unwrap());
    let rows = c.articles(&o.extent).await.unwrap();
    let stamps: Vec<_> = rows.iter().map(|a| a.reposted_at).collect();
    assert_eq!(stamps, [None, Some(at), None, Some(at)]);
    assert_eq!(rows[1].last_posted_at(), Some(at));
    // Only the stamp changed.
    let mut cleared = rows.clone();
    cleared.iter_mut().for_each(|a| a.reposted_at = None);
    assert_eq!(cleared, posted);
    // An older stamp does not replace a newer one; a newer one does.
    assert!(c.mark_reposted_many(&stale, &[1], T0).await.unwrap());
    assert_eq!(c.articles(&o.extent).await.unwrap(), rows);
    let later = T0.plus_ms(70);
    assert!(c.mark_reposted_many(&stale, &[3], later).await.unwrap());
    let rows = c.articles(&o.extent).await.unwrap();
    assert_eq!(rows[3].reposted_at, Some(later));
    // Nothing to write: still an answer about the lease.
    assert!(c.mark_reposted_many(&stale, &[], at).await.unwrap());

    let t1 = T0.plus_ms(LEASE_MS + 1);
    let _owner = fx.claim(&o, OutboxStage::Post, t1).await.unwrap();
    let before = fx.dump().await;
    assert!(!c.mark_reposted_many(&stale, &[0, 2], t1).await.unwrap());
    assert!(!c.mark_reposted_many(&stale, &[], t1).await.unwrap());
    assert_eq!(fx.dump().await, before);
    assert_eq!(c.articles(&o.extent).await.unwrap(), rows);
}

/// A batch of posted articles is written as a whole under a live lease
/// and not at all under a stale one.
#[tokio::test]
async fn mark_posted_many_is_fenced_and_all_or_nothing() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let stale = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let plan = fx.plan(&o, "first", 5);
    fx.cat.plan_articles(&stale, &plan).await.unwrap().unwrap();

    let c = &fx.cat;
    let at = T0.plus_ms(5);
    assert!(c
        .mark_posted_many(&stale, &[(0, "p1"), (3, "p2")], at)
        .await
        .unwrap());
    let rows = c.articles(&o.extent).await.unwrap();
    let seen: Vec<_> = rows
        .iter()
        .map(|a| (a.state, a.provider_id.as_deref(), a.posted_at))
        .collect();
    let planned = (ArticleState::Planned, None, None);
    assert_eq!(
        seen,
        [
            (ArticleState::Posted, Some("p1"), Some(at)),
            planned,
            planned,
            (ArticleState::Posted, Some("p2"), Some(at)),
            planned,
        ]
    );
    // Nothing to write: still an answer about the lease.
    assert!(c.mark_posted_many(&stale, &[], at).await.unwrap());

    let t1 = T0.plus_ms(LEASE_MS + 1);
    let owner = fx.claim(&o, OutboxStage::Post, t1).await.unwrap();
    let before = fx.dump().await;
    assert!(!c
        .mark_posted_many(&stale, &[(1, "p1"), (2, "p1"), (4, "p1")], t1)
        .await
        .unwrap());
    assert!(!c.mark_posted_many(&stale, &[], t1).await.unwrap());
    assert_eq!(fx.dump().await, before);
    assert_eq!(c.articles(&o.extent).await.unwrap(), rows);

    // The owner writes the rest in one go.
    assert!(c
        .mark_posted_many(&owner, &[(1, "p1"), (2, "p1"), (4, "p1")], t1)
        .await
        .unwrap());
    let rows = c.articles(&o.extent).await.unwrap();
    assert!(rows.iter().all(|a| a.state == ArticleState::Posted));
}

/// One round trip renews the lease and every permit; each answer stands
/// for itself.
#[tokio::test]
async fn renew_all_renews_the_lease_and_each_permit_on_its_own() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let c = &fx.cat;
    let p = poster("p1", 3);
    c.seed_permits(core::slice::from_ref(&p)).await.unwrap();
    let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let mut permits = Vec::new();
    for _ in 0..2 {
        let got = c.acquire_permit(&p, PermitClass::Background, "h", T0).await;
        permits.push(got.unwrap().unwrap());
    }

    let t1 = T0.plus_secs(20);
    assert_eq!(
        c.renew_all(&lease, &permits, t1).await.unwrap(),
        (true, vec![true, true])
    );
    assert_eq!(
        fx.outbox(&o, "lease_until").await,
        t1.plus_ms(LEASE_MS).0.to_string()
    );
    let until = fx
        .count("SELECT MIN(lease_until) FROM provider_permits WHERE token > 0 AND lease_until > 0")
        .await;
    assert_eq!(until, t1.plus_secs(PERMIT_SECS).0);
    // No permits: the lease alone.
    assert_eq!(c.renew_all(&lease, &[], t1).await.unwrap(), (true, vec![]));

    // One slot is given back and taken by someone else.
    c.release_permit(&permits[0]).await.unwrap();
    let other = c.acquire_permit(&p, PermitClass::Background, "o", t1).await;
    assert_eq!(other.unwrap().unwrap().slot, permits[0].slot);
    assert_eq!(
        c.renew_all(&lease, &permits, t1).await.unwrap(),
        (true, vec![false, true])
    );

    // The lease is taken over: the old holder learns it, and its live
    // permit is still its own.
    let t2 = t1.plus_ms(LEASE_MS + 1);
    assert!(c
        .renew_permit(&permits[1], t1.plus_secs(PERMIT_SECS))
        .await
        .unwrap());
    let t_claim = t1.plus_ms(LEASE_MS + 1);
    let owner = fx.claim(&o, OutboxStage::Post, t_claim).await.unwrap();
    let live = [permits[1].clone()];
    let before = fx.outbox(&o, "lease_until").await;
    let (held, slots) = c.renew_all(&lease, &live, t2).await.unwrap();
    assert!(!held);
    // That permit ran out long ago: an expired slot is never extended.
    assert_eq!(slots, vec![false]);
    assert_eq!(fx.outbox(&o, "lease_until").await, before);
    assert_eq!(fx.outbox(&o, "lease_token").await, owner.token.to_string());
}

// ---------------------------------------------------------------------------
// The dispatcher's mark of a sent row
// ---------------------------------------------------------------------------

const RESEND_MS: i64 = RESEND_SECS as i64 * 1000;

impl Fx {
    async fn due_ids(&self, now: UnixMs) -> Vec<ExtentId> {
        let rows = self
            .cat
            .due(now, Resend::after(RESEND_SECS), 100)
            .await
            .unwrap();
        rows.into_iter().map(|r| r.extent_id).collect()
    }

    async fn mark(&self, objs: &[&Obj], now: UnixMs) -> u64 {
        let ids: Vec<ExtentId> = objs.iter().map(|o| o.extent.clone()).collect();
        self.cat.mark_sent(&ids, now).await.unwrap()
    }

    /// The query plans of the statements the catalogue runs in `f`.
    async fn plans_of(&self, f: impl std::future::Future<Output = ()>) -> Vec<String> {
        self.cat.sql.1.borrow_mut().clear();
        f.await;
        let ran = std::mem::take(&mut *self.cat.sql.1.borrow_mut());
        let mut plans = Vec::new();
        for (sql, params) in ran {
            let explain = format!("EXPLAIN QUERY PLAN {sql}");
            let rows = self
                .cat
                .sql
                .0
                .fixture_query(&explain, &params)
                .await
                .unwrap();
            let lines: Vec<String> = rows
                .into_iter()
                .map(|row| match &row[3] {
                    SqlValue::Text(detail) => detail.clone(),
                    other => panic!("unexpected {other:?}"),
                })
                .collect();
            plans.push(lines.join("\n"));
        }
        plans
    }
}

#[tokio::test]
async fn a_marked_row_is_not_due_again_until_the_resend_timeout() {
    let fx = Fx::new().await;
    let a = fx.publish(&fx.bucket, "a").await;
    let b = fx.publish(&fx.bucket, "b").await;
    assert_eq!(fx.due_ids(T0).await.len(), 2);

    // One row written per marked row, and only `sent_at` changes.
    assert_eq!(fx.mark(&[&a], T0).await, 1);
    assert_eq!(fx.outbox(&a, "sent_at").await, T0.0.to_string());
    assert_eq!(fx.outbox(&a, "lease_token").await, "0");
    assert_eq!(fx.outbox(&a, "attempts").await, "0");
    assert_eq!(fx.due_ids(T0).await, std::slice::from_ref(&b.extent));
    let just_before = T0.plus_ms(RESEND_MS - 1);
    assert_eq!(
        fx.due_ids(just_before).await,
        std::slice::from_ref(&b.extent)
    );
    // The message is taken for lost: the row is due again.
    assert_eq!(fx.due_ids(T0.plus_ms(RESEND_MS)).await.len(), 2);

    // The mark gates no claim.
    assert!(fx.claim(&a, OutboxStage::Post, T0).await.is_some());
}

/// A hand-over that sends its own job marks the row in the write that
/// moves it, with the time the row is due: the row is not due to the
/// dispatcher until the resend timeout after that time. A refused send
/// takes exactly that mark back.
#[tokio::test]
async fn a_hand_over_marks_the_row_and_a_refused_send_unmarks_it() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let due = T0.plus_secs(30);
    fx.cat.sql.1.borrow_mut().clear();
    assert!(fx
        .cat
        .advance(&lease, OutboxStage::Verify, due, T0)
        .await
        .unwrap());
    // One statement, as for a hand-over without the mark.
    assert_eq!(fx.cat.sql.1.borrow().len(), 1);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    assert_eq!(fx.outbox(&o, "sent_at").await, due.0.to_string());
    // A spent lease marks nothing.
    assert!(!fx
        .cat
        .advance(&lease, OutboxStage::Release, due.plus_secs(9), T0)
        .await
        .unwrap());
    assert_eq!(fx.outbox(&o, "sent_at").await, due.0.to_string());

    assert_eq!(fx.due_ids(due).await, []);
    assert_eq!(fx.due_ids(due.plus_ms(RESEND_MS - 1)).await, []);
    assert_eq!(
        fx.due_ids(due.plus_ms(RESEND_MS)).await,
        std::slice::from_ref(&o.extent)
    );

    // Another mark (a dispatcher run sent the row since) is not taken
    // back, nor is the mark of a row that is not named.
    let ids = std::slice::from_ref(&o.extent);
    let jobs = &velmora_bridge::testkit::post_jobs([o.extent.clone()], &o.generation)[..];
    let other = [Job::Gc { v: 1 }];
    assert_eq!(fx.cat.unmark_sent(jobs, due.plus_ms(1)).await.unwrap(), 0);
    assert_eq!(fx.cat.unmark_sent(&[], due).await.unwrap(), 0);
    assert_eq!(fx.cat.unmark_sent(&other, due).await.unwrap(), 0);
    assert_eq!(fx.outbox(&o, "sent_at").await, due.0.to_string());
    let before = fx.outbox(&o, "lease_token").await;
    assert_eq!(fx.cat.unmark_sent(jobs, due).await.unwrap(), 1);
    assert_eq!(fx.outbox(&o, "sent_at").await, "NULL");
    assert_eq!(fx.outbox(&o, "lease_token").await, before);
    assert_eq!(fx.due_ids(due).await, ids);

    // A row that moves to an end stage keeps no mark.
    let lease = fx.claim(&o, OutboxStage::Verify, due).await.unwrap();
    let later = due.plus_secs(60);
    assert!(fx
        .cat
        .advance(&lease, OutboxStage::Release, later, due)
        .await
        .unwrap());
    assert_eq!(fx.outbox(&o, "sent_at").await, later.0.to_string());
    let lease = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    assert!(fx
        .cat
        .advance(&lease, OutboxStage::Done, later, later)
        .await
        .unwrap());
    assert_eq!(fx.outbox(&o, "sent_at").await, "NULL");
}

/// A mark never outlives the stage it was written for: a claim clears
/// it, and so does every write that brings a row back to work, so a row
/// that is revived or sent round again is due at once.
#[tokio::test]
async fn a_mark_does_not_outlive_its_stage() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let due = T0.plus_secs(30);
    assert!(fx
        .cat
        .advance(&lease, OutboxStage::Verify, due, T0)
        .await
        .unwrap());
    assert_eq!(fx.outbox(&o, "sent_at").await, due.0.to_string());
    // The job arrives: its claim clears the mark, so a job that dies is
    // made up for when its lease is over.
    assert!(fx.claim(&o, OutboxStage::Verify, due).await.is_some());
    assert_eq!(fx.outbox(&o, "sent_at").await, "NULL");

    // An overwrite cancels the row of the object it replaces: the mark
    // goes with it.
    let p = fx.publish(&fx.bucket, "gone").await;
    let lease = fx.claim(&p, OutboxStage::Post, T0).await.unwrap();
    assert!(fx
        .cat
        .advance(&lease, OutboxStage::Verify, due, T0)
        .await
        .unwrap());
    fx.publish(&fx.bucket, "gone").await;
    assert_eq!(fx.outbox(&p, "stage").await, "cancelled");
    assert_eq!(fx.outbox(&p, "sent_at").await, "NULL");
}

/// Each stage is left alone for the wait of its kind of queue: `post`
/// for one, `verify` and `release` for the other.
#[tokio::test]
async fn the_resend_wait_is_per_kind_of_queue() {
    let fx = Fx::new().await;
    let post = fx.publish(&fx.bucket, "post").await;
    let verify = fx.publish(&fx.bucket, "verify").await;
    let release = fx.publish(&fx.bucket, "release").await;
    for (o, stage) in [(&verify, "verify"), (&release, "release")] {
        let sql = "UPDATE outbox SET stage = ?2 WHERE extent_id = ?1";
        let params = [
            SqlValue::Text(o.extent.as_str().into()),
            SqlValue::Text(stage.into()),
        ];
        // At least one: the usage-counter trigger adds its own row.
        assert!(fx.cat.sql.0.fixture_exec(sql, &params).await.unwrap() >= 1);
    }
    assert_eq!(fx.mark(&[&post, &verify, &release], T0).await, 3);
    let due = |now: UnixMs, post_secs: u32, verify_secs: u32| {
        let resend = Resend {
            post_secs,
            verify_secs,
        };
        let cat = &fx.cat;
        async move {
            let rows = cat.due(now, resend, 100).await.unwrap();
            let mut stages: Vec<&str> = rows.iter().map(|r| r.stage.as_str()).collect();
            stages.sort_unstable();
            stages
        }
    };
    let now = T0.plus_ms(2 * RESEND_MS);
    assert_eq!(due(now, 7200, 7201).await, ["post"]);
    assert_eq!(due(now, 7201, 7200).await, ["release", "verify"]);
    assert_eq!(due(now, 7201, 7201).await, [""; 0]);
    assert_eq!(due(now, 7200, 7200).await.len(), 3);
    // The mark gates no claim, however long the wait.
    assert!(fx.claim(&post, OutboxStage::Post, now).await.is_some());
}

#[tokio::test]
async fn a_claim_clears_the_mark() {
    let fx = Fx::new().await;
    let a = fx.publish(&fx.bucket, "a").await;
    assert_eq!(fx.mark(&[&a], T0).await, 1);
    assert!(fx.due_ids(T0).await.is_empty());

    // The job the dispatcher sent claims the row and dies. Once its
    // lease is over the row is due at once, not after the timeout.
    assert!(fx.claim(&a, OutboxStage::Post, T0).await.is_some());
    assert_eq!(fx.outbox(&a, "sent_at").await, "NULL");
    assert!(fx.due_ids(T0.plus_ms(LEASE_MS)).await.is_empty());
    assert_eq!(fx.due_ids(T0.plus_ms(LEASE_MS + 1)).await.len(), 1);
}

#[tokio::test]
async fn a_later_due_time_outdates_the_mark() {
    let fx = Fx::new().await;
    let a = fx.publish(&fx.bucket, "a").await;
    assert_eq!(fx.mark(&[&a], T0).await, 1);
    // Moved on without a claim (as a re-drive does): due again at its
    // new time, which is after the mark.
    let later = T0.plus_ms(1000);
    fx.run("UPDATE outbox SET next_at = ?1", &[SqlValue::Int(later.0)])
        .await;
    assert!(fx.due_ids(T0).await.is_empty());
    assert_eq!(fx.due_ids(later).await.len(), 1);
}

#[tokio::test]
async fn only_a_due_row_that_no_job_holds_is_marked() {
    let fx = Fx::new().await;
    let held = fx.publish(&fx.bucket, "held").await;
    let early = fx.publish(&fx.bucket, "early").await;
    let done = fx.publish(&fx.bucket, "done").await;
    let due = fx.publish(&fx.bucket, "due").await;

    // Claimed between the dispatcher's read and its mark.
    assert!(fx.claim(&held, OutboxStage::Post, T0).await.is_some());
    let later = SqlValue::Int(T0.0 + 1);
    let id = text(early.extent.as_str());
    fx.run(
        "UPDATE outbox SET next_at = ?1 WHERE extent_id = ?2",
        &[later, id],
    )
    .await;
    let id = text(done.extent.as_str());
    fx.run(
        "UPDATE outbox SET stage = 'done' WHERE extent_id = ?1",
        &[id],
    )
    .await;

    assert_eq!(fx.mark(&[&held, &early, &done, &due], T0).await, 1);
    for (o, sent_at) in [(&held, "NULL"), (&early, "NULL"), (&done, "NULL")] {
        assert_eq!(fx.outbox(o, "sent_at").await, sent_at);
    }
    assert_eq!(fx.outbox(&due, "sent_at").await, T0.0.to_string());
    // An id the catalogue does not know, and no id at all.
    let unknown = [ExtentId::mint([0xee; 13])];
    assert_eq!(fx.cat.mark_sent(&unknown, T0).await.unwrap(), 0);
    assert_eq!(fx.cat.mark_sent(&[], T0).await.unwrap(), 0);
}

/// A long backlog of post rows does not keep the dispatcher from
/// sending the verify and release rows that are due: each stage has a
/// third of a run to itself, and what a stage leaves goes to the oldest
/// rows of the others.
#[tokio::test]
async fn every_stage_gets_its_share_of_a_dispatcher_run() {
    let fx = Fx::new().await;
    let mut objs = Vec::new();
    for i in 0..9 {
        objs.push(fx.publish(&fx.bucket, &format!("k{i}")).await);
    }
    // Six post rows, the oldest; then two verify rows and a release row.
    for (i, o) in objs.iter().enumerate() {
        let (stage, next_at) = match i {
            0..=5 => ("post", T0.0 - 1_000 + i as i64),
            6 | 7 => ("verify", T0.0 - 10 + i as i64),
            _ => ("release", T0.0),
        };
        fx.run(
            "UPDATE outbox SET stage = ?2, next_at = ?3 WHERE extent_id = ?1",
            &[text(o.extent.as_str()), text(stage), SqlValue::Int(next_at)],
        )
        .await;
    }
    let ids = |range: std::ops::Range<usize>| -> Vec<ExtentId> {
        objs[range].iter().map(|o| o.extent.clone()).collect()
    };
    let due = |limit: u32| {
        let cat = &fx.cat;
        async move {
            let rows = cat
                .due(T0, Resend::after(RESEND_SECS), limit)
                .await
                .unwrap();
            rows.into_iter().map(|r| r.extent_id).collect::<Vec<_>>()
        }
    };

    // Two each; the release stage has one, so the slot it leaves goes
    // to the oldest row not yet taken, a post row. Oldest first.
    let mut want = ids(0..3);
    want.extend(ids(6..9));
    assert_eq!(due(6).await, want);
    // Room for all: all, oldest first.
    assert_eq!(due(100).await, ids(0..9));
    // Fewer slots than stages: still no more than the limit.
    assert_eq!(due(2).await.len(), 2);
    assert_eq!(due(1).await, ids(0..1));

    // With only post rows due, they take the whole run.
    fx.run(
        "UPDATE outbox SET next_at = ?1 WHERE stage <> 'post'",
        &[SqlValue::Int(T0.0 + 1)],
    )
    .await;
    assert_eq!(due(6).await, ids(0..6));
    assert_eq!(due(4).await, ids(0..4));
}

/// The dispatcher's two statements over the outbox use an index: the
/// read walks the due rows only (never the rows that are due later, a
/// day of releases in waiting), and the mark finds each row by its id.
#[tokio::test]
async fn the_dispatcher_statements_use_an_index() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: asserts SQLite EXPLAIN QUERY PLAN output.
    }
    let fx = Fx::new().await;
    let a = fx.publish(&fx.bucket, "a").await;
    let plans = fx
        .plans_of(async {
            assert_eq!(fx.due_ids(T0).await.len(), 1);
            assert_eq!(fx.mark(&[&a], T0).await, 1);
        })
        .await;
    // One statement per stage, then the mark.
    let [post, verify, release, mark] = &plans[..] else {
        panic!("four statements: {plans:?}");
    };
    for due in [post, verify, release] {
        assert!(
            due.contains("SEARCH outbox USING INDEX outbox_due (stage=? AND next_at<?)"),
            "{due}"
        );
        // In the order of the index: the statement stops at its limit
        // and sorts nothing.
        assert!(!due.contains("TEMP B-TREE"), "{due}");
    }
    assert!(
        mark.contains("SEARCH outbox USING INDEX sqlite_autoindex_outbox_1 (extent_id=?)"),
        "{mark}"
    );
    for plan in &plans {
        assert!(!plan.contains("SCAN outbox"), "{plan}");
    }
}

// ---------------------------------------------------------------------------
// Packed article plans
// ---------------------------------------------------------------------------

/// A size that the engine cuts into two articles.
const TWO_ARTICLES: u64 = 1_000_000;

impl Fx {
    /// A new seeded plan for the object's extent, as `TWO_ARTICLES` bytes.
    fn seeded(&self, o: &Obj, fill: u8) -> (Vec<u8>, Vec<ArticleRow>) {
        velmora_bridge::plan::plan_seeded(
            &mut velmora::rng::SystemRng,
            T0.0 / 1000,
            &["alt.binaries.test"],
            &o.extent,
            TWO_ARTICLES,
            |span| Some([fill ^ (span.start as u8); 32]),
        )
        .unwrap()
    }

    /// An object whose extent has `TWO_ARTICLES` bytes of ciphertext.
    async fn two_articles(&self, key: &str) -> Obj {
        let o = self.publish(&self.bucket, key).await;
        let sql = "UPDATE extents SET cipher_size = ?2 WHERE id = ?1";
        let size = SqlValue::Int(TWO_ARTICLES as i64);
        // At least one: the usage-counter trigger adds its own row.
        assert!(self.run(sql, &[text(o.extent.as_str()), size]).await >= 1);
        o
    }

    /// The one article the engine cuts a published extent into, as a
    /// row plan whose message-id starts with `tag`.
    fn whole(&self, o: &Obj, tag: &str) -> Vec<ArticleRow> {
        let mut plan = self.plan(o, tag, 1);
        plan[0].cipher_len = 1064;
        plan
    }
}

#[tokio::test]
async fn a_packed_plan_is_stored_once_and_posted_as_a_whole() {
    let fx = Fx::new().await;
    let o = fx.two_articles("k").await;
    let post = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let (blob, rows) = fx.seeded(&o, 1);
    assert_eq!(rows.len(), 2);

    // Refused before a write: not this extent's size, or not a plan.
    let before = fx.dump().await;
    assert!(fx.cat.plan_packed(&post, 1064, &blob, None).await.is_err());
    assert!(fx
        .cat
        .plan_packed(&post, TWO_ARTICLES, &blob[..9], None)
        .await
        .is_err());
    assert_eq!(fx.dump().await, before);
    // Fenced: nothing is stored.
    let stale = Lease {
        token: post.token + 1,
        ..post.clone()
    };
    let none = fx
        .cat
        .plan_packed(&stale, TWO_ARTICLES, &blob, None)
        .await
        .unwrap();
    assert_eq!(none, None);
    assert_eq!(fx.extent(&o, "plan IS NULL").await, "1");
    assert_eq!(fx.extent(&o, "article_count").await, "NULL");

    let stored = fx
        .cat
        .plan_packed(&post, TWO_ARTICLES, &blob, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.packed.as_deref(), Some(&blob[..]));
    assert_eq!(stored.rows, rows);
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
    assert_eq!(fx.extent(&o, "article_count").await, "2");
    assert_eq!(fx.extent(&o, "plan_rev").await, "1");
    // The first plan stands, against a packed one and against rows.
    let (other, _) = fx.seeded(&o, 2);
    assert_ne!(other, blob);
    let again = fx
        .cat
        .plan_packed(&post, TWO_ARTICLES, &other, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again, stored);
    let as_rows = fx.plan(&o, "late", 2);
    let again = fx
        .cat
        .plan_articles(&post, &as_rows)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again, rows);
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
    assert_eq!(fx.cat.stored_plan(&o.extent).await.unwrap(), stored);

    // Fewer than every article: refused, and the plan is not posted.
    let before = fx.dump().await;
    for part in [
        &[(0, "p1")][..],
        &[(1, "p1"), (1, "p2")],
        &[(0, "p1"), (2, "p1")],
    ] {
        // An error, not `false`: the lease is held, and a caller that
        // heard `false` would drop the job as fenced.
        let refused = fx.cat.mark_posted_many(&post, part, T0.plus_secs(1)).await;
        assert!(
            matches!(refused, Err(BridgeError::Invalid(_))),
            "{part:?} {refused:?}"
        );
        assert_eq!(fx.extent(&o, "posted_at").await, "NULL", "{part:?}");
        // One article alone neither.
        assert!(!fx
            .cat
            .mark_posted(&post, part[0].0, "p1", T0.plus_secs(1))
            .await
            .unwrap());
    }
    assert_eq!(fx.dump().await, before);
    let planned = fx.cat.articles(&o.extent).await.unwrap();
    assert!(planned.iter().all(|a| a.state == ArticleState::Planned));
    assert!(planned.iter().all(|a| a.posted_at.is_none()));
    // A stale lease posts nothing.
    let all = [(1, "p1"), (0, "p2")];
    assert!(!fx
        .cat
        .mark_posted_many(&stale, &all, T0.plus_secs(2))
        .await
        .unwrap());
    assert_eq!(fx.extent(&o, "posted_at").await, "NULL");

    let t = T0.plus_secs(5);
    assert!(fx.cat.mark_posted_many(&post, &all, t).await.unwrap());
    assert_eq!(fx.extent(&o, "posted_at").await, t.0.to_string());
    let posted = fx.cat.articles(&o.extent).await.unwrap();
    assert_eq!(posted.len(), 2);
    for (a, planned) in posted.iter().zip(&rows) {
        assert_eq!((a.state, a.posted_at), (ArticleState::Posted, Some(t)));
        assert_eq!(a.reposted_at, None);
        assert_eq!(
            (&a.message_id, &a.headers),
            (&planned.message_id, &planned.headers)
        );
    }
    // The first posting time stands.
    assert!(fx
        .cat
        .mark_posted_many(&post, &all, T0.plus_secs(9))
        .await
        .unwrap());
    assert_eq!(fx.extent(&o, "posted_at").await, t.0.to_string());

    // One repost stamp for the plan; it never moves back.
    let r = T0.plus_secs(20);
    assert!(!fx.cat.mark_reposted_many(&stale, &[1], r).await.unwrap());
    assert_eq!(fx.extent(&o, "reposted_at").await, "NULL");
    assert!(fx.cat.mark_reposted_many(&post, &[1], r).await.unwrap());
    assert!(fx
        .cat
        .mark_reposted_many(&post, &[0], T0.plus_secs(10))
        .await
        .unwrap());
    assert_eq!(fx.extent(&o, "reposted_at").await, r.0.to_string());
    let reposted = fx.cat.articles(&o.extent).await.unwrap();
    assert!(reposted.iter().all(|a| a.reposted_at == Some(r)));
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
}

#[tokio::test]
async fn pack_plans_packs_only_a_plan_that_is_posted_in_full() {
    let fx = Fx::new().await;
    // a: posted and reposted; b: posted, but not in the engine's cuts;
    // c: planned only; d: no plan at all.
    let a = fx.publish(&fx.bucket, "a").await;
    let b = fx.publish(&fx.bucket, "b").await;
    let c = fx.publish(&fx.bucket, "c").await;
    let _d = fx.publish(&fx.bucket, "d").await;
    let t = T0.plus_secs(3);
    let r = T0.plus_secs(40);

    let la = fx.claim(&a, OutboxStage::Post, T0).await.unwrap();
    let plan_a = fx.whole(&a, "a");
    fx.cat.plan_articles(&la, &plan_a).await.unwrap().unwrap();
    assert!(fx.cat.mark_posted_many(&la, &[(0, "p1")], t).await.unwrap());
    assert!(fx.cat.mark_reposted_many(&la, &[0], r).await.unwrap());
    let lb = fx.claim(&b, OutboxStage::Post, T0).await.unwrap();
    fx.cat
        .plan_articles(&lb, &fx.plan(&b, "b", 3))
        .await
        .unwrap()
        .unwrap();
    let all = [(0, "p1"), (1, "p1"), (2, "p1")];
    assert!(fx.cat.mark_posted_many(&lb, &all, t).await.unwrap());
    let lc = fx.claim(&c, OutboxStage::Post, T0).await.unwrap();
    fx.cat
        .plan_articles(&lc, &fx.whole(&c, "c"))
        .await
        .unwrap()
        .unwrap();
    let before_a = fx.cat.articles(&a.extent).await.unwrap();
    let before_b = fx.cat.articles(&b.extent).await.unwrap();

    let report = fx.cat.pack_plans(10).await.unwrap();
    assert_eq!((report.looked, report.packed, report.end), (3, 1, true));
    assert_eq!(fx.extent(&a, "plan IS NOT NULL").await, "1");
    assert_eq!(fx.extent(&a, "posted_at").await, t.0.to_string());
    assert_eq!(fx.extent(&a, "reposted_at").await, r.0.to_string());
    let mut want = before_a.clone();
    want[0].provider_id = None; // not kept: nothing reads it
    assert_eq!(fx.cat.articles(&a.extent).await.unwrap(), want);
    assert_eq!(fx.extent(&b, "plan IS NULL").await, "1");
    assert_eq!(fx.cat.articles(&b.extent).await.unwrap(), before_b);
    assert_eq!(fx.extent(&c, "plan IS NULL").await, "1");
    assert_eq!(fx.extent(&c, "posted_at").await, "NULL");
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 3 + 1);

    // c is posted: the next pass packs it. One extent at a time, the
    // pass walks on and starts over at the end.
    assert!(fx.cat.mark_posted_many(&lc, &[(0, "p2")], r).await.unwrap());
    let mut seen = Vec::new();
    for _ in 0..3 {
        let step = fx.cat.pack_plans(1).await.unwrap();
        seen.push((step.looked, step.packed, step.end));
    }
    seen.sort_unstable();
    assert_eq!(seen, [(0, 0, true), (1, 0, false), (1, 1, false)]);
    assert_eq!(fx.extent(&c, "posted_at").await, r.0.to_string());
    assert_eq!(fx.extent(&c, "reposted_at").await, "NULL");
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 3);
    // Nothing more to do, however often it runs.
    let before = fx.dump().await;
    for _ in 0..3 {
        assert_eq!(fx.cat.pack_plans(10).await.unwrap().packed, 0);
    }
    assert_eq!(fx.dump().await, before);

    // The packed plans go on through the pipeline as the rows did.
    assert!(fx
        .cat
        .advance(&la, OutboxStage::Verify, r, r)
        .await
        .unwrap());
    let va = fx.claim(&a, OutboxStage::Verify, r).await.unwrap();
    let ok = VerifyResult::Ok;
    assert!(fx.verify(&va, "bb-a", "p1", r, 1, 1, ok).await);
    assert_eq!(fx.extent(&a, "last_verified_at").await, r.0.to_string());
}

#[tokio::test]
async fn defer_at_moves_the_cursor_and_frees_the_lease_in_one_write() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let v = fx.posted(&o, 1, T0).await;
    assert_eq!((v.cursor, v.attempts), (0, 1));

    let later = T0.plus_secs(30);
    assert!(fx.cat.defer_at(&v, 8, later, T0).await.unwrap());
    assert_eq!(fx.outbox(&o, "cursor").await, "8");
    assert_eq!(fx.outbox(&o, "next_at").await, later.0.to_string());
    assert_eq!(fx.outbox(&o, "attempts").await, "0", "no attempt is spent");
    assert_eq!(fx.outbox(&o, "lease_owner").await, "NULL");
    // The lease is gone with it: the same call again writes nothing.
    assert!(!fx.cat.defer_at(&v, 16, T0, T0).await.unwrap());
    assert!(!fx.cat.set_cursor(&v, 16, T0).await.unwrap());
    assert_eq!(fx.outbox(&o, "cursor").await, "8");

    assert!(
        fx.claim(&o, OutboxStage::Verify, T0).await.is_none(),
        "not due"
    );
    let next = fx.claim(&o, OutboxStage::Verify, later).await.unwrap();
    assert_eq!((next.cursor, next.attempts), (8, 1));
    assert!(next.token > v.token);
}

impl Fx {
    /// Stores a packed plan for the object's extent and files a
    /// `drop_articles_meta` row for it.
    async fn packed_and_to_drop(&self, o: &Obj) {
        let lease = self.claim(o, OutboxStage::Post, T0).await.unwrap();
        let (blob, _) = velmora_bridge::plan::plan_seeded(
            &mut velmora::rng::SystemRng,
            T0.0 / 1000,
            &["alt.binaries.test"],
            &o.extent,
            1064,
            |_| Some([7; 32]),
        )
        .unwrap();
        let stored = self
            .cat
            .plan_packed(&lease, 1064, &blob, None)
            .await
            .unwrap();
        assert!(stored.is_some());
        self.run(
            "INSERT INTO gc(extent_id, action, due_at) VALUES (?1, 'drop_articles_meta', 0)",
            &[text(o.extent.as_str())],
        )
        .await;
    }
}

/// `drop_articles_meta` takes a packed plan as it takes article rows,
/// and as little from an extent in service.
#[tokio::test]
async fn gc_drops_a_packed_plan_with_the_article_metadata() {
    let fx = Fx::new().await;
    // `old` is planned before its key is written again.
    let old = fx.publish(&fx.bucket, "k").await;
    fx.packed_and_to_drop(&old).await;
    let live = fx.publish(&fx.bucket, "k").await;
    fx.packed_and_to_drop(&live).await;
    let day = T0.plus_ms(24 * HOUR_MS);
    let rows = gc_rows(&fx, day, true).await;
    let drop = |o: &Obj| {
        let of = |r: &&GcRow| r.extent_id == o.extent && r.action == GcAction::DropArticlesMeta;
        rows.iter().find(of).cloned().unwrap()
    };
    assert_eq!(
        fx.cat.gc_begin(&drop(&old), day).await.unwrap(),
        GcStep::Done
    );
    assert_eq!(fx.extent(&old, "plan IS NULL").await, "1");
    assert!(fx.cat.articles(&old.extent).await.unwrap().is_empty());
    // An extent in service keeps its plan.
    assert_eq!(
        fx.cat.gc_begin(&drop(&live), day).await.unwrap(),
        GcStep::Skipped
    );
    assert_eq!(fx.extent(&live, "plan IS NULL").await, "0");
    assert_eq!(fx.cat.articles(&live.extent).await.unwrap().len(), 1);
    // The schema keeps it too, whatever statement asks. The raw fixture
    // session preserves the SQLSTATE that the production port redacts.
    let db = &fx.cat.sql.0;
    match db {
        #[cfg(feature = "testkit-pg")]
        TestSql::Postgres(pg) => {
            let err = pg
                .client()
                .await
                .unwrap()
                .execute(
                    "UPDATE extents SET plan = NULL WHERE id = $1",
                    &[&live.extent.as_str()],
                )
                .await
                .expect_err("PostgreSQL trigger must refuse removing the live plan");
            assert_eq!(err.code().map(|code| code.code()), Some("VL001"));
        }
        TestSql::Sqlite(_) => {
            let err = db
                .fixture_exec(
                    "UPDATE extents SET plan = NULL WHERE id = ?1",
                    &[text(live.extent.as_str())],
                )
                .await
                .unwrap_err();
            assert!(err.to_string().contains("extent is in service"), "{err}");
        }
    }
    assert_eq!(fx.extent(&live, "plan IS NULL").await, "0");
}

/// A replay keeps a packed plan that reads, whatever its form, and
/// writes no row beside it. One that does not read gives way to the
/// plan of the record, in the form the replay stores (packed, or the
/// explicit form when it stores rows); with no plan in the record it
/// stays, and its extent is named.
#[tokio::test]
async fn a_replay_replaces_only_a_packed_plan_that_cannot_be_read() {
    use velmora_bridge::plan::{expand, pack_explicit};
    use velmora_bridge::replay::ReplayExtent;
    let fx = Fx::new().await;
    let bucket = fx.cat.bucket_by_name("scratch").await.unwrap().unwrap();
    let set_plan = "UPDATE extents SET plan = ?2, article_count = 1, plan_rev = 1, \
                    posted_at = 77 WHERE id = ?1";
    let no_plan = vec![0xff_u8; 3];
    // Each extent with the plan of its record, and a stored value.
    let mut extents = Vec::new();
    for (key, stored) in [("kept", 0), ("packed", 1), ("rows", 1), ("none", 1)] {
        let o = fx.publish(&fx.bucket, key).await;
        let (_, mut extent_rows) = fx.cat.live_object(&fx.bucket, key).await.unwrap().unwrap();
        let rows = fx.whole(&o, key);
        let explicit = pack_explicit(&o.extent, 1064, &rows).unwrap();
        let value = match stored {
            0 => explicit.clone(),
            _ => no_plan.clone(),
        };
        let params = [text(o.extent.as_str()), SqlValue::Blob(value)];
        assert_eq!(fx.run(set_plan, &params).await, 1);
        extents.push((o, extent_rows.remove(0), rows, explicit));
    }
    // "kept": the record has another plan of the same extent.
    let other = fx.whole(&extents[0].0, "other");
    let replay: Vec<ReplayExtent> = vec![
        ReplayExtent {
            row: extents[0].1.clone(),
            packed: Some(pack_explicit(&extents[0].0.extent, 1064, &other).unwrap()),
            plan: Some(other),
            parity: None,
            safety_present: true,
        },
        ReplayExtent {
            row: extents[1].1.clone(),
            plan: Some(extents[1].2.clone()),
            packed: Some(extents[1].3.clone()),
            parity: None,
            safety_present: true,
        },
        ReplayExtent {
            row: extents[2].1.clone(),
            plan: Some(extents[2].2.clone()),
            packed: None,
            parity: None,
            safety_present: true,
        },
        ReplayExtent {
            row: extents[3].1.clone(),
            plan: None,
            packed: None,
            parity: None,
            safety_present: true,
        },
    ];
    for x in &replay[1..] {
        assert!(fx.cat.stored_plan(&x.row.id).await.is_err());
    }
    let stranded = fx
        .cat
        .replay_extents(&bucket, &replay, T0.plus_secs(9))
        .await
        .unwrap();
    assert_eq!(stranded, vec![extents[3].0.extent.clone()]);
    // No row beside a plan, in either form of the replay.
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
    for (o, _, rows, explicit) in &extents[..3] {
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        assert_eq!(stored.packed.as_deref(), Some(&explicit[..]));
        assert!(velmora_bridge::plan::same_plan(&stored.rows, rows));
        assert!(expand(&o.extent, 1064, explicit, None, None).is_ok());
        // The stamps of the row stand.
        assert_eq!(fx.extent(o, "posted_at").await, "77");
        assert_eq!(fx.extent(o, "article_count").await, "1");
    }
    let stored = fx.extent(&extents[3].0, "hex(plan)").await;
    assert_eq!(stored, "FFFFFF");
    // Again: nothing left to do, the same extent is named.
    let before = fx.dump().await;
    let again = fx
        .cat
        .replay_extents(&bucket, &replay, T0.plus_secs(10))
        .await
        .unwrap();
    assert_eq!(again, stranded);
    assert_eq!(fx.dump().await, before);
}

/// One article alone is never marked posted on a packed plan: a row
/// left beside it is a copy that nothing reads, and stays as it is.
#[tokio::test]
async fn mark_posted_leaves_a_row_beside_a_packed_plan() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let rows = fx.whole(&o, "k");
    fx.cat.plan_articles(&lease, &rows).await.unwrap().unwrap();
    let blob = velmora_bridge::plan::pack_explicit(&o.extent, 1064, &rows).unwrap();
    let params = [text(o.extent.as_str()), SqlValue::Blob(blob)];
    let set_plan = "UPDATE extents SET plan = ?2 WHERE id = ?1";
    assert_eq!(fx.run(set_plan, &params).await, 1);
    let posted = "SELECT COUNT(*) FROM articles WHERE state = 'posted'";
    assert!(!fx
        .cat
        .mark_posted(&lease, 0, "p1", T0.plus_secs(1))
        .await
        .unwrap());
    assert_eq!(fx.count(posted).await, 0);
    // Without the plan beside it, the same call marks the row.
    let o2 = fx.publish(&fx.bucket, "k2").await;
    let lease2 = fx.claim(&o2, OutboxStage::Post, T0).await.unwrap();
    let rows2 = fx.whole(&o2, "k2");
    fx.cat
        .plan_articles(&lease2, &rows2)
        .await
        .unwrap()
        .unwrap();
    assert!(fx
        .cat
        .mark_posted(&lease2, 0, "p1", T0.plus_secs(1))
        .await
        .unwrap());
    assert_eq!(fx.count(posted).await, 1);
}

/// Rows left beside a packed plan are a copy of it and go; a plan that
/// cannot be read is passed over and does not stop the step; a plan of
/// which only some rows are posted waits.
#[tokio::test]
async fn pack_plans_drops_stray_rows_and_passes_what_it_cannot_pack() {
    let fx = Fx::new().await;
    let t = T0.plus_secs(3);
    let posted_rows = async |key: &str| {
        let o = fx.publish(&fx.bucket, key).await;
        let lease = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
        let rows = fx.whole(&o, key);
        fx.cat.plan_articles(&lease, &rows).await.unwrap().unwrap();
        let one = [(0, "p1")];
        assert!(fx.cat.mark_posted_many(&lease, &one, t).await.unwrap());
        (o, rows)
    };
    let set_plan = "UPDATE extents SET plan = ?2 WHERE id = ?1";
    // a: its rows, and beside them the same plan packed.
    let (a, rows_a) = posted_rows("a").await;
    let blob = velmora_bridge::plan::pack_explicit(&a.extent, 1064, &rows_a).unwrap();
    let params = [text(a.extent.as_str()), SqlValue::Blob(blob.clone())];
    assert_eq!(fx.run(set_plan, &params).await, 1);
    // b: its rows, and beside them a value that is no plan.
    let (b, _) = posted_rows("b").await;
    let params = [text(b.extent.as_str()), SqlValue::Blob(vec![0xff; 3])];
    assert_eq!(fx.run(set_plan, &params).await, 1);
    assert!(fx.cat.stored_plan(&b.extent).await.is_err());
    // c: two rows, one of them posted.
    let c = fx.two_articles("c").await;
    let lc = fx.claim(&c, OutboxStage::Post, T0).await.unwrap();
    let (_, rows_c) = fx.seeded(&c, 1);
    fx.cat.plan_articles(&lc, &rows_c).await.unwrap().unwrap();
    let one = [(1, "p1")];
    assert!(fx.cat.mark_posted_many(&lc, &one, t).await.unwrap());
    // d: posted rows, as before.
    let (d, _) = posted_rows("d").await;

    let rows_of = async |o: &Obj| {
        let sql = format!(
            "SELECT COUNT(*) FROM articles WHERE extent_id = '{}'",
            o.extent.as_str()
        );
        fx.count(&sql).await
    };
    let report = fx.cat.pack_plans(10).await.unwrap();
    assert_eq!((report.looked, report.packed, report.end), (4, 1, true));
    assert_eq!(rows_of(&a).await, 0);
    let stored = fx.cat.stored_plan(&a.extent).await.unwrap();
    assert_eq!(stored.packed.as_deref(), Some(&blob[..]));
    assert!(velmora_bridge::plan::same_plan(&stored.rows, &rows_a));
    assert_eq!(rows_of(&b).await, 1, "what cannot be read is not touched");
    assert_eq!(rows_of(&c).await, 2);
    assert_eq!(fx.extent(&c, "plan IS NULL").await, "1");
    assert_eq!(rows_of(&d).await, 0);
    assert_eq!(fx.extent(&d, "plan IS NOT NULL").await, "1");

    // The other row of c is posted: the next pass packs it.
    let other = [(0, "p2")];
    assert!(fx.cat.mark_posted_many(&lc, &other, t).await.unwrap());
    let report = fx.cat.pack_plans(10).await.unwrap();
    assert_eq!((report.looked, report.packed), (2, 1));
    assert_eq!(rows_of(&c).await, 0);
    let packed_c = fx.cat.articles(&c.extent).await.unwrap();
    assert!(velmora_bridge::plan::same_plan(&packed_c, &rows_c));
    assert!(packed_c.iter().all(|x| x.state == ArticleState::Posted));
}

// ---------------------------------------------------------------------------
// The light check (`VERIFY_MODE=light`)
// ---------------------------------------------------------------------------

impl Fx {
    /// A row of `kind` over the extent's two articles, `ok` of them good.
    async fn check(
        &self,
        l: &Lease,
        backbone: &str,
        at: UnixMs,
        kind: VerifyKind,
        (ok, result): (u32, VerifyResult),
    ) -> bool {
        let v = VerificationRow {
            extent_id: l.extent.clone(),
            backbone: backbone.into(),
            provider_id: format!("p-{backbone}"),
            verified_at: at,
            plan_rev: 1,
            articles_ok: ok,
            articles_total: 2,
            result,
            kind,
        };
        self.cat.record_verification(l, &v).await.unwrap().held()
    }

    /// `kind` and `mode` of every row of an extent, oldest first.
    async fn kinds(&self, o: &Obj) -> Vec<(String, String)> {
        let rows = self
            .cat
            .sql
            .0
            .fixture_query(
                "SELECT kind, COALESCE(mode, 'NULL') FROM verifications WHERE extent_id = ?1 \
                 ORDER BY verified_at, backbone",
                &[text(o.extent.as_str())],
            )
            .await
            .unwrap();
        let cell = |v: &SqlValue| match v {
            SqlValue::Text(t) => t.clone(),
            other => panic!("not text: {other:?}"),
        };
        rows.iter().map(|r| (cell(&r[0]), cell(&r[1]))).collect()
    }
}

/// The four kinds are two values of `kind` and the `mode` column: a
/// Worker from before the column reads a sampled read as the full read
/// it is and a size pass as the presence check it also is.
#[tokio::test]
async fn the_mode_column_tells_the_kinds_apart() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let kinds = [
        VerifyKind::Body,
        VerifyKind::Stat,
        VerifyKind::Size,
        VerifyKind::Sampled,
    ];
    for (i, kind) in kinds.into_iter().enumerate() {
        let (name, at) = (format!("bb-{i}"), T0.plus_ms(i as i64));
        assert!(fx.pass(&l, &name, at, kind).await);
    }
    let stored = fx.kinds(&o).await;
    let want = [
        ("body", "NULL"),
        ("stat", "NULL"),
        ("stat", "size"),
        ("body", "sampled"),
    ];
    let want: Vec<_> = want
        .iter()
        .map(|(k, m)| (k.to_string(), m.to_string()))
        .collect();
    assert_eq!(stored, want);
    // Read back as written.
    let status = fx.cat.backbone_status(&o.extent).await.unwrap();
    let read: Vec<VerifyKind> = status.iter().map(|s| s.kind).collect();
    assert_eq!(read, kinds);
    // Only a full read moves the extent's last read.
    assert_eq!(
        fx.extent(&o, "last_verified_at").await,
        T0.plus_ms(3).0.to_string()
    );
    // The full checks on record: the plain one and the sampled one.
    let full = fx.cat.body_checks(&o.extent).await.unwrap();
    let full: Vec<_> = full
        .iter()
        .map(|b| (&*b.backbone, b.kind, b.counts))
        .collect();
    assert_eq!(
        full,
        [
            ("bb-0", VerifyKind::Body, true),
            ("bb-3", VerifyKind::Sampled, true)
        ]
    );
    // The column has no CHECK (adding one would read every row of the
    // table): a mode this version does not know is read as what `kind`
    // says.
    assert_eq!(
        VerifyKind::from_columns("stat", Some("later")),
        Some(VerifyKind::Stat)
    );
    assert_eq!(
        VerifyKind::from_columns("body", Some("later")),
        Some(VerifyKind::Body)
    );
    assert_eq!(VerifyKind::from_columns("head", None), None);

    // Two results in one millisecond: kind and mode are those of the
    // row kept.
    assert!(
        fx.pass(&l, "bb-2", T0.plus_ms(2), VerifyKind::Sampled)
            .await
    );
    assert_eq!(fx.kinds(&o).await[2], ("body".into(), "sampled".into()));
    // A full read is not replaced by a presence check of that instant.
    assert!(fx.pass(&l, "bb-2", T0.plus_ms(2), VerifyKind::Size).await);
    assert_eq!(fx.kinds(&o).await[2], ("body".into(), "sampled".into()));
    assert!(fx.pass(&l, "bb-1", T0.plus_ms(1), VerifyKind::Size).await);
    assert_eq!(fx.kinds(&o).await[1], ("stat".into(), "size".into()));
}

/// The light guard: passes of any kind on enough backbones that count,
/// recorded under this claim, release an extent that was never read in
/// full. The guard of `body` refuses the same rows.
#[tokio::test]
async fn the_light_guard_releases_without_a_full_check() {
    let fx = Fx::new().await;
    let (o, r) = fx.at_release("k").await;
    let counting = labels(&["bb-a", "bb-b"]);
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    let at = T0.plus_ms(2);
    let before = fx.dump().await;
    // One backbone is not two.
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", at, false);
    assert_eq!(light.await.unwrap(), Guard::Lost);
    assert!(fx.pass(&r, "bb-c", T0.plus_ms(1), VerifyKind::Stat).await);
    // Nor is a backbone that does not count a second one.
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", at, false);
    assert_eq!(light.await.unwrap(), Guard::Lost);
    assert!(fx.pass(&r, "bb-b", T0.plus_ms(1), VerifyKind::Size).await);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert_ne!(fx.dump().await, before);

    // No backbone was read in full: `body` refuses.
    let body = fx.cat.begin_release(&r, 2, &counting, "[]", at);
    assert_eq!(body.await.unwrap(), Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    // Zero backbones never release.
    let light = fx
        .cat
        .begin_release_light(&r, 0, &counting, "[]", at, false);
    assert!(matches!(light.await, Err(BridgeError::Invalid(_))));
    assert_eq!(fx.extent(&o, "safety_state").await, "held");

    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[\"light\"]", at, false);
    assert_eq!(light.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
    assert_eq!(fx.extent(&o, "release_evidence").await, "[\"light\"]");
}

/// The light guard keeps the rest of the release guard: the lease, the
/// evidence from this claim, and the latest row of each backbone.
#[tokio::test]
async fn the_light_guard_keeps_the_lease_and_the_fresh_evidence() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b"]);
    // Passes from verify, before the release claim.
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Size).await);
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Size).await);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    let begin = |lease: &Lease, at: UnixMs| {
        let (cat, counting, lease) = (&fx.cat, &counting, lease.clone());
        async move {
            cat.begin_release_light(&lease, 2, counting, "[]", at, false)
                .await
                .unwrap()
        }
    };
    // Nothing recorded under this claim.
    assert_eq!(begin(&r, later.plus_ms(1)).await, Guard::Lost);
    assert!(
        fx.pass(&r, "bb-a", later.plus_ms(1), VerifyKind::Stat)
            .await
    );
    assert!(
        fx.pass(&r, "bb-b", later.plus_ms(1), VerifyKind::Stat)
            .await
    );
    // A lease that is not this one, and one that has run out.
    let mut stale = r.clone();
    stale.token -= 1;
    assert_eq!(begin(&stale, later.plus_ms(2)).await, Guard::Lost);
    let expired = later.plus_ms(LEASE_MS + 1);
    assert_eq!(begin(&r, expired).await, Guard::Lost);
    // A newer failure on one backbone cancels its pass.
    let missing = (1, VerifyResult::Missing);
    assert!(
        fx.check(&r, "bb-b", later.plus_ms(3), VerifyKind::Stat, missing)
            .await
    );
    assert_eq!(begin(&r, later.plus_ms(4)).await, Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert!(
        fx.pass(&r, "bb-b", later.plus_ms(5), VerifyKind::Stat)
            .await
    );
    assert_eq!(begin(&r, later.plus_ms(6)).await, Guard::Applied(()));
}

/// A size that did not fit is a failed check of the bytes: the backbone
/// holds no copy for either guard, whatever it answers afterwards, until
/// a full read of it passes.
#[tokio::test]
async fn a_wrong_size_holds_the_backbone_until_it_is_read_in_full() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b"]);
    let wrong = (1, VerifyResult::Corrupt);
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Size).await);
    assert!(fx.check(&l, "bb-b", T0, VerifyKind::Size, wrong).await);
    let checks = fx.cat.body_checks(&o.extent).await.unwrap();
    let checks: Vec<_> = checks
        .iter()
        .map(|b| (&*b.backbone, b.kind, b.result, b.counts))
        .collect();
    assert_eq!(
        checks,
        [("bb-b", VerifyKind::Size, VerifyResult::Corrupt, false)]
    );
    // A later size that fits is not a read of the bytes.
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(1), VerifyKind::Size).await);
    assert_eq!(fx.cat.body_checks(&o.extent).await.unwrap().len(), 1);

    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        assert!(
            fx.pass(&r, backbone, later.plus_ms(1), VerifyKind::Stat)
                .await
        );
    }
    let at = later.plus_ms(2);
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", at, false);
    assert_eq!(light.await.unwrap(), Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    // The other backbone alone is one copy.
    let light = fx
        .cat
        .begin_release_light(&r, 1, &counting, "[]", at, false);
    assert_eq!(light.await.unwrap(), Guard::Applied(()));

    // A second extent: the same, then read in full.
    let o = fx.publish(&fx.bucket, "k2").await;
    let l = fx.posted(&o, 2, T0).await;
    assert!(fx.pass(&l, "bb-a", T0, VerifyKind::Size).await);
    assert!(fx.check(&l, "bb-b", T0, VerifyKind::Size, wrong).await);
    assert!(fx.pass(&l, "bb-b", T0.plus_ms(1), VerifyKind::Body).await);
    let checks = fx.cat.body_checks(&o.extent).await.unwrap();
    let checks: Vec<_> = checks
        .iter()
        .map(|b| (&*b.backbone, b.kind, b.counts))
        .collect();
    assert_eq!(checks, [("bb-b", VerifyKind::Body, true)]);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        assert!(
            fx.pass(&r, backbone, later.plus_ms(1), VerifyKind::Stat)
                .await
        );
    }
    // Both guards: the full read of `bb-b` is also the full check.
    let body = fx.cat.begin_release(&r, 2, &counting, "[]", at);
    assert_eq!(body.await.unwrap(), Guard::Applied(()));
}

/// A failed full read holds its backbone under the light guard as under
/// the other one, and a sampled read is a full read to both.
#[tokio::test]
async fn the_light_guard_refuses_a_backbone_whose_full_read_failed() {
    let fx = Fx::new().await;
    let o = fx.publish(&fx.bucket, "k").await;
    let l = fx.posted(&o, 2, T0).await;
    let counting = labels(&["bb-a", "bb-b"]);
    let corrupt = (1, VerifyResult::Corrupt);
    assert!(fx.check(&l, "bb-a", T0, VerifyKind::Sampled, corrupt).await);
    assert!(fx.pass(&l, "bb-b", T0, VerifyKind::Stat).await);
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        assert!(
            fx.pass(&r, backbone, later.plus_ms(1), VerifyKind::Stat)
                .await
        );
    }
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", later.plus_ms(2), false);
    assert_eq!(light.await.unwrap(), Guard::Lost);
    // Read in full again, as a sampled read: it holds a copy, and that
    // read is the full check on record for the guard of `body` too.
    assert!(
        fx.pass(&r, "bb-a", later.plus_ms(3), VerifyKind::Sampled)
            .await
    );
    let body = fx
        .cat
        .begin_release(&r, 2, &counting, "[]", later.plus_ms(4));
    assert_eq!(body.await.unwrap(), Guard::Applied(()));
}

/// The light guard reads the escalations itself: one raised after the
/// job read them (while it asked the providers) still holds the extent.
/// A backbone under full reads counts only with its own full read.
#[tokio::test]
async fn the_light_guard_reads_the_escalations_itself() {
    let fx = Fx::new().await;
    let (o, r) = fx.at_release("k").await;
    let counting = labels(&["bb-a", "bb-b"]);
    let stored = UnixMs(fx.extent(&o, "created_at").await.parse().unwrap());
    let raise = |backbone: &str, until: UnixMs| VerifyEscalation {
        backbone: backbone.to_string(),
        until,
        raised_at: stored,
        extent_id: ExtentId::mint([7; 13]),
        result: VerifyResult::Corrupt,
    };
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    assert!(fx.pass(&r, "bb-b", T0.plus_ms(1), VerifyKind::Size).await);
    // It ends after the extent was stored, so the extent is under it,
    // whether or not it still runs when the release does.
    let raised = raise("bb-b", stored.plus_ms(1));
    fx.cat.escalate_verify(&raised, 1).await.unwrap();
    let late = T0.plus_secs(7 * 86_400);
    for at in [T0.plus_ms(2), late] {
        let light = fx
            .cat
            .begin_release_light(&r, 2, &counting, "[]", at, false);
        assert_eq!(light.await.unwrap(), Guard::Lost);
    }
    // The full read of another backbone does not stand in for it.
    assert!(
        fx.pass(&r, "bb-a", T0.plus_ms(3), VerifyKind::Sampled)
            .await
    );
    for need_full in [false, true] {
        let light = fx
            .cat
            .begin_release_light(&r, 2, &counting, "[]", T0.plus_ms(4), need_full);
        assert_eq!(light.await.unwrap(), Guard::Lost);
    }
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    // Its own full read does.
    assert!(
        fx.pass(&r, "bb-b", T0.plus_ms(3), VerifyKind::Sampled)
            .await
    );
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", T0.plus_ms(4), false);
    assert_eq!(light.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");

    // One that had ended when the extent was stored, and one on a
    // backbone that does not count, say nothing.
    let fx = Fx::new().await;
    let (o, r) = fx.at_release("k").await;
    let stored = UnixMs(fx.extent(&o, "created_at").await.parse().unwrap());
    fx.cat
        .escalate_verify(&raise("bb-b", stored), 1)
        .await
        .unwrap();
    let far = raise("bb-c", stored.plus_secs(86_400));
    fx.cat.escalate_verify(&far, 1).await.unwrap();
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    assert!(fx.pass(&r, "bb-b", T0.plus_ms(1), VerifyKind::Size).await);
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", T0.plus_ms(2), false);
    assert_eq!(light.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
}

/// With a third backbone that counts: an extent under an escalation is
/// released only with a full check on record, also when the backbone
/// under full reads is not one of those that hold it and the job had
/// read the escalations before this one was raised. The full read of
/// another backbone is that check; the backbone under full reads still
/// does not count.
#[tokio::test]
async fn the_light_guard_asks_for_a_full_check_under_an_escalation() {
    let fx = Fx::new().await;
    let (o, r) = fx.at_release("k").await;
    let counting = labels(&["bb-a", "bb-b", "bb-c"]);
    let stored = UnixMs(fx.extent(&o, "created_at").await.parse().unwrap());
    assert!(fx.pass(&r, "bb-a", T0.plus_ms(1), VerifyKind::Stat).await);
    assert!(fx.pass(&r, "bb-b", T0.plus_ms(1), VerifyKind::Size).await);
    let raised = VerifyEscalation {
        backbone: "bb-c".to_string(),
        until: stored.plus_secs(3_600),
        raised_at: stored,
        extent_id: ExtentId::mint([7; 13]),
        result: VerifyResult::Corrupt,
    };
    fx.cat.escalate_verify(&raised, 1).await.unwrap();
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", T0.plus_ms(2), false);
    assert_eq!(light.await.unwrap(), Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");

    // A `STAT` pass of the backbone under full reads adds nothing.
    assert!(fx.pass(&r, "bb-c", T0.plus_ms(3), VerifyKind::Stat).await);
    let light = fx
        .cat
        .begin_release_light(&r, 3, &counting, "[]", T0.plus_ms(4), false);
    assert_eq!(light.await.unwrap(), Guard::Lost);

    assert!(
        fx.pass(&r, "bb-a", T0.plus_ms(5), VerifyKind::Sampled)
            .await
    );
    let light = fx
        .cat
        .begin_release_light(&r, 3, &counting, "[]", T0.plus_ms(6), false);
    assert_eq!(light.await.unwrap(), Guard::Lost);
    let light = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", T0.plus_ms(6), false);
    assert_eq!(light.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
}

/// The backbones read in full for a while: one row per backbone, the
/// later end wins, and a row whose time is over is not listed. An
/// extent raises a backbone once for a plan.
#[tokio::test]
async fn verify_escalations_keep_the_later_end() {
    let fx = Fx::new().await;
    let raise = |backbone: &str, extent: u8, from: UnixMs, secs: u32, result| VerifyEscalation {
        backbone: backbone.to_string(),
        until: from.plus_secs(secs),
        raised_at: from,
        extent_id: ExtentId::mint([extent; 13]),
        result,
    };
    let raised = |extent: u8, backbone: &'static str, plan_rev: u32| {
        let id = ExtentId::mint([extent; 13]);
        let cat = &fx.cat;
        async move { cat.verify_raised(&id, backbone, plan_rev).await.unwrap() }
    };
    assert_eq!(fx.cat.verify_escalations(T0).await.unwrap(), []);
    assert!(!raised(7, "bb-b", 1).await);
    let first = raise("bb-b", 7, T0, 3_600, VerifyResult::Corrupt);
    fx.cat.escalate_verify(&first, 1).await.unwrap();
    assert!(raised(7, "bb-b", 1).await);
    assert!(!raised(7, "bb-a", 1).await);
    assert!(!raised(7, "bb-b", 2).await);
    let other = raise("bb-a", 7, T0, 600, VerifyResult::Missing);
    fx.cat.escalate_verify(&other, 1).await.unwrap();
    assert_eq!(
        fx.cat.verify_escalations(T0).await.unwrap(),
        [other.clone(), first.clone()]
    );
    // An earlier end changes nothing, though the extent has raised.
    let shorter = raise("bb-b", 8, T0.plus_ms(1), 60, VerifyResult::Missing);
    fx.cat.escalate_verify(&shorter, 1).await.unwrap();
    assert!(raised(8, "bb-b", 1).await);
    assert_eq!(
        fx.cat.verify_escalations(T0).await.unwrap(),
        [other.clone(), first.clone()]
    );
    // Nor does a later one from an extent that has raised the backbone
    // for this plan, whoever wrote the row last: the same failure found
    // again is not a reason to read everything in full for longer.
    for extent in [7, 8] {
        let again = raise(
            "bb-b",
            extent,
            T0.plus_secs(1_800),
            3_600,
            VerifyResult::Corrupt,
        );
        fx.cat.escalate_verify(&again, 1).await.unwrap();
    }
    assert_eq!(
        fx.cat.verify_escalations(T0).await.unwrap(),
        [other, first.clone()]
    );
    // A later one from another extent replaces the row.
    let longer = raise("bb-b", 9, T0.plus_secs(1_800), 3_600, VerifyResult::Missing);
    fx.cat.escalate_verify(&longer, 1).await.unwrap();
    // The first backbone's time is over; the end itself is not inside.
    let now = T0.plus_secs(600);
    let until = longer.until;
    assert_eq!(fx.cat.verify_escalations(now).await.unwrap(), [longer]);
    assert_eq!(fx.cat.verify_escalations(until).await.unwrap(), []);
    // Nor once the escalation has ended. A new plan of the extent is
    // new bytes, and raises it again.
    let same = raise("bb-b", 9, until, 60, VerifyResult::Corrupt);
    fx.cat.escalate_verify(&same, 1).await.unwrap();
    assert_eq!(fx.cat.verify_escalations(until).await.unwrap(), []);
    fx.cat.escalate_verify(&same, 2).await.unwrap();
    assert_eq!(fx.cat.verify_escalations(until).await.unwrap(), [same]);
    let notes = fx.count("SELECT COUNT(*) FROM verify_raises").await;
    assert_eq!(notes, 5);
    let rows = fx.count("SELECT COUNT(*) FROM verify_escalations").await;
    assert_eq!(rows, 2);
}

// ---------------------------------------------------------------------------
// The bury reads the exhausted rows, not the queue
// ---------------------------------------------------------------------------

/// The bury as it was before the `outbox_exhausted` index: the text the
/// previous release runs, kept here to measure against.
const BURY_BEFORE_THE_INDEX: &str = "UPDATE outbox SET stage = 'dead', updated_at = ?2 \
     WHERE stage IN ('post', 'verify', 'release') AND attempts > ?1 \
       AND (lease_until IS NULL OR lease_until < ?2)";

/// A queue of `waiting` rows at a working stage with attempts to spare,
/// plus six rows around the limit: three to bury (one per working
/// stage), one leased, one finished, and one exactly at the limit.
fn queue_of(waiting: u32) -> RusqliteSql {
    let db = RusqliteSql::with_schema().unwrap();
    db.with_conn(|c| {
        // The rows stand alone: no extent behind them is needed to
        // measure a statement that touches the outbox only.
        c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        c.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
             INSERT INTO outbox(extent_id, generation_id, stage, attempts, next_at, updated_at) \
             SELECT printf('x_%08d', i), 'g', \
                    CASE i % 3 WHEN 0 THEN 'post' WHEN 1 THEN 'verify' ELSE 'release' END, \
                    i % 50, i, 0 FROM n",
            rusqlite::params![waiting],
        )
        .unwrap();
        c.execute_batch(
            "INSERT INTO outbox(extent_id, generation_id, stage, attempts, next_at, updated_at, \
                                lease_until) VALUES \
               ('y_post', 'g', 'post', 51, 0, 0, NULL), \
               ('y_verify', 'g', 'verify', 60, 0, 0, NULL), \
               ('y_release', 'g', 'release', 99, 0, 0, 5), \
               ('y_leased', 'g', 'post', 99, 0, 0, 2000000000000), \
               ('y_done', 'g', 'done', 99, 0, 0, NULL), \
               ('y_at_limit', 'g', 'post', 50, 0, 0, NULL);",
        )
        .unwrap();
    });
    db
}

/// Runs a bury and returns (rows moved to `dead`, VM steps it took, its plan).
fn bury_cost(db: &RusqliteSql, sql: &str) -> (usize, i32, String) {
    db.with_conn(|c| {
        let plan: Vec<String> = c
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(rusqlite::params![50, 1000], |row| row.get::<_, String>(3))
            .unwrap()
            .map(|detail| detail.unwrap())
            .collect();
        let mut stmt = c.prepare(sql).unwrap();
        let moved = stmt.execute(rusqlite::params![50, 1000]).unwrap();
        let steps = stmt.get_status(rusqlite::StatementStatus::VmStep);
        (moved, steps, plan.join("\n"))
    })
}

#[test]
fn a_bury_reads_the_exhausted_rows_and_not_the_queue() {
    let (small, large) = (queue_of(300), queue_of(30_000));
    let (moved_small, steps_small, plan) = bury_cost(&small, velmora_bridge::sql::BURY_EXHAUSTED);
    let (moved_large, steps_large, plan_large) =
        bury_cost(&large, velmora_bridge::sql::BURY_EXHAUSTED);
    assert_eq!(plan, "SCAN outbox USING INDEX outbox_exhausted");
    assert_eq!(plan_large, plan);
    assert_eq!((moved_small, moved_large), (3, 3));
    // A hundred times the queue, and not one step more.
    assert_eq!(steps_small, steps_large);
    // The index holds the rows out of attempts at a working stage and
    // nothing else: four entries before the bury (the leased one stays),
    // one after, whatever waits.
    for db in [&small, &large] {
        let left: i64 = db.with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM outbox INDEXED BY outbox_exhausted \
                 WHERE attempts > 50 AND stage IN ('post', 'verify', 'release')",
                [],
                |row| row.get(0),
            )
            .unwrap()
        });
        assert_eq!(left, 1);
    }

    // What it replaces walked the queue: its cost grows with the rows waiting.
    let (old_small, old_large) = (queue_of(300), queue_of(30_000));
    let (moved, before_small, _) = bury_cost(&old_small, BURY_BEFORE_THE_INDEX);
    let (_, before_large, _) = bury_cost(&old_large, BURY_BEFORE_THE_INDEX);
    assert_eq!(moved, 3);
    assert!(
        before_large > 50 * before_small,
        "{before_small} {before_large}"
    );
    assert!(
        before_large > 100 * steps_large,
        "{before_large} {steps_large}"
    );
}

#[test]
fn the_bury_and_its_index_spell_the_same_limit() {
    // A partial index answers a statement only when both spell the
    // condition alike. (That the jobs' limit is not below the index's
    // is checked where the statement is written, when it is compiled.)
    let spelled = format!(
        "attempts > {} AND stage IN ('post', 'verify', 'release')",
        velmora_bridge::sql::EXHAUSTED_INDEX_ATTEMPTS
    );
    assert!(velmora_bridge::sql::BURY_EXHAUSTED.contains(&spelled));
    assert!(velmora_bridge::testkit::MIGRATION_0021.contains(&spelled));
}

#[tokio::test]
async fn a_bury_below_the_index_limit_still_buries_every_row_over_it() {
    let fx = Fx::new().await;
    let a = fx.publish(&fx.bucket, "a").await;
    let b = fx.publish(&fx.bucket, "b").await;
    fx.run(
        "UPDATE outbox SET attempts = 7 WHERE extent_id = ?1",
        &[text(a.extent.as_str())],
    )
    .await;
    fx.run(
        "UPDATE outbox SET attempts = 5 WHERE extent_id = ?1",
        &[text(b.extent.as_str())],
    )
    .await;
    assert_eq!(fx.cat.bury_exhausted(5, T0).await.unwrap(), 1);
    assert_eq!(fx.outbox(&a, "stage").await, "dead");
    assert_eq!(fx.outbox(&b, "stage").await, "post");
    // And a limit above the index's leaves the rows between the two.
    let c = fx.publish(&fx.bucket, "c").await;
    fx.run(
        "UPDATE outbox SET attempts = 60 WHERE extent_id = ?1",
        &[text(c.extent.as_str())],
    )
    .await;
    assert_eq!(fx.cat.bury_exhausted(60, T0).await.unwrap(), 0);
    assert_eq!(fx.cat.bury_exhausted(59, T0).await.unwrap(), 1);
    assert_eq!(fx.outbox(&c, "stage").await, "dead");
}

/// The re-drive and the bury on the schema the next release leaves
/// (`extents_held` and `extents_pinned` dropped): the window of held
/// extents is read from `extents_safety` alone, in id order, and both
/// do what they did.
/// A window counts the releasing extents as well as the held ones, so a
/// run reads at most `limit` entries of the pinned set however many
/// releasing extents follow the cursor, and the next run starts after
/// them.
#[tokio::test(flavor = "current_thread")]
async fn redrive_window_steps_over_releasing_extents() {
    let fx = Fx::new().await;
    let mut objs = Vec::new();
    for i in 0..5 {
        objs.push(fx.done_on_one_backbone(&format!("k{i}")).await);
    }
    objs.sort_by(|a, b| a.extent.as_str().cmp(b.extent.as_str()));
    for o in &objs[..3] {
        fx.run(
            "UPDATE extents SET safety_state = 'releasing' WHERE id = ?1",
            &[text(o.extent.as_str())],
        )
        .await;
    }
    let later = T0.plus_ms(HOUR_MS);
    // Windows of two: [r, r], [r, h], [h] (short: the cursor resets).
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 0);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 1);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 1);
    for o in &objs[..3] {
        assert_eq!(fx.outbox(o, "stage").await, "done");
    }
    for o in &objs[3..] {
        assert_eq!(fx.outbox(o, "stage").await, "verify");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn redrive_and_bury_run_from_the_indexes_that_remain() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: applies SQLite index migration and compares query plans.
    }
    let fx = Fx::new().await;
    fx.cat
        .sql
        .0
        .sqlite()
        .apply(velmora_bridge::testkit::NEXT_DROP_SUPERSEDED_INDEXES)
        .unwrap();
    let mut objs = Vec::new();
    for i in 0..5 {
        objs.push(fx.done_on_one_backbone(&format!("k{i}")).await);
    }
    let later = T0.plus_ms(HOUR_MS);
    let plans = fx
        .plans_of(async {
            assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 2);
        })
        .await;
    let all = plans.join("\n");
    assert!(
        all.contains("SEARCH extents USING COVERING INDEX extents_safety (id>?)"),
        "{all}"
    );
    for step in all.lines() {
        assert!(!step.starts_with("SCAN e"), "{all}");
        assert!(!step.contains("TEMP B-TREE"), "{all}");
        // `outbox_due` would walk every `done` row: the outbox rows are
        // found by key from the window.
        assert!(!step.contains("outbox_due"), "{all}");
    }
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 2);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 1);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 2, later).await, 0);
    for o in &objs {
        assert_eq!(fx.outbox(o, "stage").await, "verify");
    }
    fx.run(
        "UPDATE outbox SET attempts = 51 WHERE extent_id = ?1",
        &[text(objs[0].extent.as_str())],
    )
    .await;
    assert_eq!(fx.cat.bury_exhausted(50, later).await.unwrap(), 1);
    assert_eq!(fx.outbox(&objs[0], "stage").await, "dead");
}

// ---------------------------------------------------------------------------
// Parity addendum
// ---------------------------------------------------------------------------

impl Fx {
    /// A new addendum beside the packed plan `plan` of the object's
    /// extent: one parity article, whose shard has the digest `hash`.
    fn addendum(&self, o: &Obj, plan: &[u8], hash: u8) -> Vec<u8> {
        let rows: Vec<(u16, [u8; 32])> = velmora_bridge::parity::new_rows(2)
            .into_iter()
            .map(|row| (row, [hash; 32]))
            .collect();
        assert_eq!(rows.len(), 1);
        velmora_bridge::parity::build(
            &mut velmora::rng::SystemRng,
            T0.0 / 1000,
            &["alt.binaries.test"],
            &o.extent,
            TWO_ARTICLES,
            plan,
            &rows,
        )
        .unwrap()
    }

    /// How many statements the catalogue has run.
    fn statements(&self) -> usize {
        self.cat.sql.1.borrow().len()
    }
}

/// The addendum goes on the extent's row with the plan, in the one
/// statement that stores the plan, and the first one stands. The plan is
/// then posted only with its parity articles.
#[tokio::test]
async fn a_parity_addendum_is_stored_with_its_plan_and_posted_with_it() {
    let fx = Fx::new().await;
    let o = fx.two_articles("k").await;
    let post = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
    let (blob, rows) = fx.seeded(&o, 1);
    let addendum = fx.addendum(&o, &blob, 7);

    // Refused before a write: an addendum of another plan, or cut short.
    let (other, _) = fx.seeded(&o, 2);
    let before = fx.dump().await;
    for bad in [&fx.addendum(&o, &other, 7)[..], &addendum[..40], &[]] {
        let refused = fx
            .cat
            .plan_packed(&post, TWO_ARTICLES, &blob, Some(bad))
            .await;
        assert!(
            matches!(refused, Err(BridgeError::Invalid(_))),
            "{refused:?}"
        );
    }
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.extent(&o, "plan IS NULL").await, "1");

    let at = fx.statements();
    let stored = fx
        .cat
        .plan_packed(&post, TWO_ARTICLES, &blob, Some(&addendum))
        .await
        .unwrap()
        .unwrap();
    // One statement wrote both; the other reads the plan back.
    let ran = fx.cat.sql.1.borrow()[at..].to_vec();
    let writes: Vec<_> = ran
        .iter()
        .filter(|(sql, _)| sql.contains("UPDATE"))
        .collect();
    assert_eq!(writes.len(), 1, "{ran:?}");
    assert!(writes[0].0.contains("plan = ?3") && writes[0].0.contains("parity = ?5"));
    assert_eq!(stored.packed.as_deref(), Some(&blob[..]));
    assert_eq!(stored.parity.as_deref(), Some(&addendum[..]));
    assert_eq!(stored.rows, rows);
    assert_eq!(fx.extent(&o, "hex(parity)").await, hex_upper(&addendum));
    assert_eq!(fx.extent(&o, "parity_count").await, "1");
    assert_eq!(fx.extent(&o, "article_count").await, "2");
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
    // Readers of the data articles see the data articles.
    assert_eq!(fx.cat.articles(&o.extent).await.unwrap(), rows);
    assert_eq!(fx.cat.stored_plan(&o.extent).await.unwrap(), stored);
    let job = fx
        .cat
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (job.extent.article_count, job.parity_count),
        (Some(2), Some(1))
    );
    let parity = stored
        .parity_plan(&o.extent, TWO_ARTICLES)
        .unwrap()
        .unwrap();
    assert_eq!(parity.articles.len(), 1);
    assert_eq!(parity.articles[0].idx, 2);
    assert_eq!(parity.articles[0].cipher_offset, TWO_ARTICLES);
    assert_eq!(parity.articles[0].payload_sha256, [7; 32]);
    assert_eq!(parity.articles[0].state, ArticleState::Planned);

    // The first plan stands with its addendum: against another
    // addendum, against none, and against another plan with its own.
    let late = fx.addendum(&o, &blob, 8);
    assert_ne!(late, addendum);
    let other_addendum = fx.addendum(&o, &other, 7);
    for (plan, with) in [
        (&blob, Some(&late[..])),
        (&blob, None),
        (&other, Some(&other_addendum[..])),
    ] {
        let again = fx
            .cat
            .plan_packed(&post, TWO_ARTICLES, plan, with)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, stored);
    }
    assert_eq!(fx.extent(&o, "hex(parity)").await, hex_upper(&addendum));

    // The data articles alone are not the whole plan.
    let before = fx.dump().await;
    for part in [
        &[(0, "p1"), (1, "p1")][..],
        &[(0, "p1"), (2, "p2")],
        &[(0, "p1"), (1, "p1"), (3, "p2")],
        &[(0, "p1"), (1, "p1"), (1, "p2")],
    ] {
        let refused = fx.cat.mark_posted_many(&post, part, T0.plus_secs(1)).await;
        assert!(
            matches!(refused, Err(BridgeError::Invalid(_))),
            "{part:?} {refused:?}"
        );
    }
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.extent(&o, "posted_at").await, "NULL");
    let t = T0.plus_secs(5);
    let all = [(2, "p2"), (0, "p1"), (1, "p1")];
    assert!(fx.cat.mark_posted_many(&post, &all, t).await.unwrap());
    assert_eq!(fx.extent(&o, "posted_at").await, t.0.to_string());
    // The parity articles have the state and the stamps of the plan.
    let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
    let parity = stored
        .parity_plan(&o.extent, TWO_ARTICLES)
        .unwrap()
        .unwrap();
    let a = &parity.articles[0];
    assert_eq!((a.state, a.posted_at), (ArticleState::Posted, Some(t)));
    // A repost of the parity article stamps the plan like any other.
    let r = T0.plus_secs(20);
    assert!(fx.cat.mark_reposted_many(&post, &[2], r).await.unwrap());
    assert_eq!(fx.extent(&o, "reposted_at").await, r.0.to_string());
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
}

/// `drop_articles_meta` takes the addendum with the packed plan it is
/// beside.
#[tokio::test]
async fn gc_drops_the_parity_addendum_with_its_plan() {
    let fx = Fx::new().await;
    // `old` is planned before its key is written again.
    let old = fx.two_articles("k").await;
    let post = fx.claim(&old, OutboxStage::Post, T0).await.unwrap();
    let (blob, _) = fx.seeded(&old, 1);
    let addendum = fx.addendum(&old, &blob, 7);
    let stored = fx
        .cat
        .plan_packed(&post, TWO_ARTICLES, &blob, Some(&addendum))
        .await
        .unwrap();
    assert!(stored.is_some());
    assert_eq!(fx.extent(&old, "parity_count").await, "1");
    fx.run(
        "INSERT INTO gc(extent_id, action, due_at) VALUES (?1, 'drop_articles_meta', 0)",
        &[text(old.extent.as_str())],
    )
    .await;
    let _live = fx.publish(&fx.bucket, "k").await;
    let day = T0.plus_ms(24 * HOUR_MS);
    let rows = gc_rows(&fx, day, true).await;
    let of = |r: &&GcRow| r.extent_id == old.extent && r.action == GcAction::DropArticlesMeta;
    let drop = rows.iter().find(of).cloned().unwrap();
    assert_eq!(fx.cat.gc_begin(&drop, day).await.unwrap(), GcStep::Done);
    assert_eq!(fx.extent(&old, "plan IS NULL").await, "1");
    assert_eq!(fx.extent(&old, "parity IS NULL").await, "1");
    assert_eq!(fx.extent(&old, "parity_count").await, "NULL");
    assert!(fx.cat.articles(&old.extent).await.unwrap().is_empty());
}

/// A replay that replaces a packed plan that cannot be read leaves no
/// addendum of another plan beside the new one: the record's addendum
/// goes in when it is one of the new plan, else the row's own when that
/// is one, else none. Where the addendum is not the one the row had,
/// the passes on record go and the claim in flight ends; where it is,
/// both stay.
#[tokio::test]
async fn a_replay_keeps_no_addendum_of_another_plan() {
    use velmora_bridge::replay::ReplayExtent;
    let fx = Fx::new().await;
    let bucket = fx.cat.bucket_by_name("scratch").await.unwrap().unwrap();
    let keys = ["stale", "own", "record"];
    let mut replay = Vec::new();
    let mut made = Vec::new();
    for key in keys {
        let o = fx.two_articles(key).await;
        let (_, mut extent_rows) = fx.cat.live_object(&fx.bucket, key).await.unwrap().unwrap();
        let (blob, rows) = fx.seeded(&o, 1);
        let addendum = fx.addendum(&o, &blob, 7);
        // On the row: a plan that does not read, and an addendum of
        // another plan ("stale", "record") or of the record's ("own").
        let on_row = match key {
            "own" => fx.addendum(&o, &blob, 8),
            _ => fx.addendum(&o, &fx.seeded(&o, 2).0, 8),
        };
        let set_plan = "UPDATE extents SET plan = ?3, article_count = 2, parity = ?2, \
                        parity_count = 1 WHERE id = ?1";
        let params = [
            text(o.extent.as_str()),
            SqlValue::Blob(on_row.clone()),
            SqlValue::Blob(vec![255; 3]),
        ];
        assert_eq!(fx.run(set_plan, &params).await, 1);
        // A job holds the row, and a pass of three articles is on record.
        let l = fx.claim(&o, OutboxStage::Post, T0).await.unwrap();
        fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
        replay.push(ReplayExtent {
            row: extent_rows.remove(0),
            packed: Some(blob.clone()),
            plan: Some(rows),
            parity: (key == "record").then(|| addendum.clone()),
            safety_present: true,
        });
        made.push((o, blob, addendum, on_row, l));
    }
    let stranded = fx
        .cat
        .replay_extents(&bucket, &replay, T0.plus_secs(9))
        .await
        .unwrap();
    assert!(stranded.is_empty(), "{stranded:?}");
    for ((o, blob, addendum, on_row, l), key) in made.iter().zip(keys) {
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        assert_eq!(stored.packed.as_deref(), Some(&blob[..]), "{key}");
        let kept = key == "own";
        let sql = "SELECT COUNT(*) FROM verifications WHERE extent_id = ?1";
        let passes = fx
            .cat
            .sql
            .0
            .fixture_query(sql, &[text(o.extent.as_str())])
            .await;
        assert_eq!(
            passes.unwrap()[0][0],
            SqlValue::Int(i64::from(kept)),
            "{key}"
        );
        assert_eq!(
            fx.cat.renew(l, T0.plus_secs(10)).await.unwrap(),
            kept,
            "{key}"
        );
        let want = match key {
            "stale" => None,
            "own" => Some(&on_row[..]),
            _ => Some(&addendum[..]),
        };
        assert_eq!(stored.parity.as_deref(), want, "{key}");
        let count = fx.extent(o, "parity_count").await;
        assert_eq!(count, want.map_or("NULL", |_| "1"), "{key}");
        // What is left expands beside the plan, or there is none.
        let parity = stored.parity_plan(&o.extent, TWO_ARTICLES).unwrap();
        assert_eq!(parity.is_some(), want.is_some(), "{key}");
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Without an addendum the two columns stay NULL and the plan is posted
/// as before. With one, the same statements run and the same number of
/// rows is written: parity costs no row and no statement.
#[tokio::test]
async fn parity_writes_no_more_rows_and_no_more_statements() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: asserts SQLite preupdate-hook billing counts.
    }
    let fx = Fx::new().await;
    let plain = fx.two_articles("plain").await;
    let with = fx.two_articles("with").await;
    fx.cat.sql.0.sqlite().meter_writes().unwrap();
    let mut cost = Vec::new();
    let mut texts = Vec::new();
    // Two providers took articles of each plan.
    for (o, parity) in [(&plain, false), (&with, true)] {
        let post = fx.claim(o, OutboxStage::Post, T0).await.unwrap();
        let (blob, _) = fx.seeded(o, 1);
        let addendum = parity.then(|| fx.addendum(o, &blob, 7));
        let all: &[(u32, &str)] = match parity {
            true => &[(0, "p1"), (1, "p1"), (2, "p2")],
            false => &[(0, "p1"), (1, "p2")],
        };
        let (rows, at) = (fx.cat.sql.0.sqlite().writes(), fx.statements());
        fx.cat
            .plan_packed(&post, TWO_ARTICLES, &blob, addendum.as_deref())
            .await
            .unwrap()
            .unwrap();
        assert!(fx
            .cat
            .mark_posted_many(&post, all, T0.plus_secs(1))
            .await
            .unwrap());
        let wrote = fx.cat.sql.0.sqlite().writes().since(&rows);
        cost.push((wrote.billed(), wrote.writing_statements));
        let ran = &fx.cat.sql.1.borrow()[at..];
        texts.push(ran.iter().map(|(sql, _)| sql.clone()).collect::<Vec<_>>());
    }
    assert_eq!(cost[0], cost[1], "{cost:?}");
    assert!(cost[0].0 > 0);
    assert_eq!(texts[0], texts[1]);
    assert_eq!(fx.extent(&plain, "parity IS NULL").await, "1");
    assert_eq!(fx.extent(&plain, "parity_count").await, "NULL");
    assert_eq!(fx.extent(&plain, "article_count").await, "2");
    assert_eq!(fx.extent(&with, "parity_count").await, "1");
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
    let job = fx
        .cat
        .job_extent(&plain.extent, &plain.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.parity_count, None);
    let stored = fx.cat.stored_plan(&plain.extent).await.unwrap();
    assert_eq!(stored.parity, None);
    assert_eq!(
        stored.parity_plan(&plain.extent, TWO_ARTICLES).unwrap(),
        None
    );
}

/// A replay restores the addendum of the record with the packed plan it
/// is beside, and only there: one that does not read, or that comes with
/// a plan of rows, is left out, and the plan is restored without it.
#[tokio::test]
async fn a_replay_restores_an_addendum_only_beside_its_packed_plan() {
    use velmora_bridge::replay::ReplayExtent;
    let fx = Fx::new().await;
    let bucket = fx.cat.bucket_by_name("scratch").await.unwrap().unwrap();
    let mut replay = Vec::new();
    let mut made = Vec::new();
    for key in ["whole", "cut", "other", "rows", "unreadable"] {
        let o = fx.two_articles(key).await;
        let (_, mut extent_rows) = fx.cat.live_object(&fx.bucket, key).await.unwrap().unwrap();
        let (blob, rows) = fx.seeded(&o, 1);
        let addendum = fx.addendum(&o, &blob, 7);
        let parity = match key {
            "cut" => addendum[..addendum.len() - 1].to_vec(),
            "other" => fx.addendum(&o, &fx.seeded(&o, 2).0, 7),
            _ => addendum.clone(),
        };
        if key == "unreadable" {
            let set_plan = "UPDATE extents SET plan = ?2, article_count = 2 WHERE id = ?1";
            assert_eq!(
                fx.run(
                    set_plan,
                    &[text(o.extent.as_str()), SqlValue::Blob(vec![255; 3])]
                )
                .await,
                1
            );
        }
        replay.push(ReplayExtent {
            row: extent_rows.remove(0),
            packed: (key != "rows").then(|| blob.clone()),
            plan: Some(rows),
            parity: Some(parity),
            safety_present: true,
        });
        made.push((o, blob, addendum));
    }
    let stranded = fx
        .cat
        .replay_extents(&bucket, &replay, T0.plus_secs(9))
        .await
        .unwrap();
    assert!(stranded.is_empty(), "{stranded:?}");
    for ((o, blob, addendum), key) in
        made.iter()
            .zip(["whole", "cut", "other", "rows", "unreadable"])
    {
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        assert_eq!(stored.rows.len(), 2, "{key}");
        match key {
            "whole" | "unreadable" => {
                assert_eq!(stored.packed.as_deref(), Some(&blob[..]), "{key}");
                assert_eq!(stored.parity.as_deref(), Some(&addendum[..]), "{key}");
                assert_eq!(fx.extent(o, "parity_count").await, "1", "{key}");
                let parity = stored.parity_plan(&o.extent, TWO_ARTICLES).unwrap();
                assert_eq!(parity.unwrap().articles.len(), 1, "{key}");
            }
            _ => {
                assert_eq!(stored.packed.is_some(), key != "rows", "{key}");
                assert_eq!(stored.parity, None, "{key}");
                assert_eq!(fx.extent(o, "parity IS NULL").await, "1", "{key}");
                assert_eq!(fx.extent(o, "parity_count").await, "NULL", "{key}");
            }
        }
    }
    // Again: nothing changes.
    let before = fx.dump().await;
    fx.cat
        .replay_extents(&bucket, &replay, T0.plus_secs(10))
        .await
        .unwrap();
    assert_eq!(fx.dump().await, before);
}

/// The migration runs on a catalogue that has plans, and leaves each as
/// it is: no parity, read and posted as before.
#[tokio::test]
async fn the_parity_migration_applies_to_a_catalogue_with_plans() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: replays historical SQLite migration.
    }
    use velmora_bridge::testkit::*;
    let db = RusqliteSql::open_in_memory().unwrap();
    for script in [
        MIGRATION_0001,
        MIGRATION_0002,
        MIGRATION_0003,
        MIGRATION_0004,
        MIGRATION_0005,
        MIGRATION_0006,
        MIGRATION_0007,
        MIGRATION_0008,
        MIGRATION_0009,
        MIGRATION_0010,
        MIGRATION_0011,
        MIGRATION_0012,
        MIGRATION_0013,
        MIGRATION_0014,
        MIGRATION_0015,
        MIGRATION_0016,
        MIGRATION_0017,
        MIGRATION_0018,
        MIGRATION_0019,
        MIGRATION_0020,
        MIGRATION_0021,
        MIGRATION_MULTIPART_SHA256,
        MIGRATION_BUCKET_VERSIONING,
        MIGRATION_GENERATIONS_VERSIONS_INDEX,
    ] {
        db.apply(script).unwrap();
    }
    let fx = Fx::on(TestSql::Sqlite(Box::new(db))).await;
    // A packed plan, and two extents without a plan.
    let packed = fx.two_articles("packed").await;
    let rows = fx.publish(&fx.bucket, "rows").await;
    let _bare = fx.publish(&fx.bucket, "bare").await;
    let (blob, planned) = fx.seeded(&packed, 1);
    let set_plan = "UPDATE extents SET plan = ?2, article_count = 2, plan_rev = 1 WHERE id = ?1";
    let params = [text(packed.extent.as_str()), SqlValue::Blob(blob.clone())];
    assert_eq!(fx.run(set_plan, &params).await, 1);
    let columns = "id, state, cipher_size, article_count, plan_rev, hex(plan), posted_at";
    let extents = format!("SELECT {columns} FROM extents ORDER BY id");
    let before = fx.cat.sql.0.fixture_query(&extents, &[]).await.unwrap();
    assert_eq!(before.len(), 3);

    fx.cat.sql.0.sqlite().apply(MIGRATION_0022).unwrap();

    assert_eq!(
        fx.cat.sql.0.fixture_query(&extents, &[]).await.unwrap(),
        before
    );
    let with = "SELECT COUNT(*) FROM extents WHERE parity IS NOT NULL OR parity_count IS NOT NULL";
    assert_eq!(fx.count(with).await, 0);
    let stored = fx.cat.stored_plan(&packed.extent).await.unwrap();
    assert_eq!(stored.packed.as_deref(), Some(&blob[..]));
    assert_eq!((&stored.rows, &stored.parity), (&planned, &None));
    // A plan of rows is stored and read as before.
    let lease = fx.claim(&rows, OutboxStage::Post, T0).await.unwrap();
    let one = fx.whole(&rows, "rows");
    fx.cat.plan_articles(&lease, &one).await.unwrap().unwrap();
    let stored = fx.cat.stored_plan(&rows.extent).await.unwrap();
    assert_eq!((stored.packed, stored.parity), (None, None));
    assert_eq!(stored.rows.len(), 1);
    // The plan is posted by its data articles, as before.
    let post = fx.claim(&packed, OutboxStage::Post, T0).await.unwrap();
    let job = fx
        .cat
        .job_extent(&packed.extent, &packed.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (job.extent.article_count, job.parity_count),
        (Some(2), None)
    );
    let all = [(0, "p1"), (1, "p1")];
    let t = T0.plus_secs(1);
    assert!(fx.cat.mark_posted_many(&post, &all, t).await.unwrap());
    assert_eq!(fx.extent(&packed, "posted_at").await, t.0.to_string());
}

impl Fx {
    /// A `TWO_ARTICLES` extent whose packed plan is posted, with one
    /// parity article when `parity`, claimed for verify at `T0`.
    async fn posted_packed(&self, key: &str, parity: bool) -> (Obj, Lease) {
        let o = self.two_articles(key).await;
        let post = self.claim(&o, OutboxStage::Post, T0).await.unwrap();
        let (blob, _) = self.seeded(&o, 1);
        let addendum = parity.then(|| self.addendum(&o, &blob, 7));
        let all: &[(u32, &str)] = match parity {
            true => &[(0, "p1"), (1, "p1"), (2, "p1")],
            false => &[(0, "p1"), (1, "p1")],
        };
        self.cat
            .plan_packed(&post, TWO_ARTICLES, &blob, addendum.as_deref())
            .await
            .unwrap()
            .unwrap();
        assert!(self.cat.mark_posted_many(&post, all, T0).await.unwrap());
        assert!(self
            .cat
            .advance(&post, OutboxStage::Verify, T0, T0)
            .await
            .unwrap());
        let l = self.claim(&o, OutboxStage::Verify, T0).await.unwrap();
        (o, l)
    }

    /// A pass of `kind` that found `n` articles of `n`.
    async fn pass_of(&self, l: &Lease, backbone: &str, at: UnixMs, kind: VerifyKind, n: u32) {
        let v = VerificationRow {
            extent_id: l.extent.clone(),
            backbone: backbone.into(),
            provider_id: format!("p-{backbone}"),
            verified_at: at,
            plan_rev: 1,
            articles_ok: n,
            articles_total: n,
            result: VerifyResult::Ok,
            kind,
        };
        assert!(self.cat.record_verification(l, &v).await.unwrap().held());
    }
}

/// A plan with a parity addendum is its data articles and its parity
/// articles. A pass over the data articles alone, as a version from
/// before parity records it, is not a complete pass: it counts for no
/// backbone, is no full check on record, and does not stamp the extent.
#[tokio::test]
async fn a_pass_without_the_parity_articles_is_not_a_complete_pass() {
    let fx = Fx::new().await;
    let (o, l) = fx.posted_packed("k", true).await;
    let verified = "SELECT COUNT(*) FROM extents WHERE last_verified_at IS NOT NULL";
    let counts_for_the_object = || async {
        let status = fx
            .cat
            .object_status(&fx.bucket, "k")
            .await
            .unwrap()
            .unwrap();
        let backbones = &status.extents[0].backbones;
        backbones.iter().filter(|b| b.counts).count()
    };

    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 2).await;
    assert!(fx.counting(&o).await.is_empty());
    assert!(fx.cat.body_checks(&o.extent).await.unwrap()[0]
        .counts
        .eq(&false));
    assert_eq!(fx.count(verified).await, 0);
    assert_eq!(counts_for_the_object().await, 0);
    fx.pass_of(&l, "bb-b", T0, VerifyKind::Stat, 2).await;
    assert!(fx.counting(&o).await.is_empty());

    fx.pass_of(&l, "bb-a", T0.plus_ms(1), VerifyKind::Body, 3)
        .await;
    assert_eq!(fx.counting(&o).await, vec!["bb-a"]);
    assert!(fx.cat.body_checks(&o.extent).await.unwrap()[0].counts);
    assert_eq!(fx.count(verified).await, 1);
    assert_eq!(counts_for_the_object().await, 1);
    fx.pass_of(&l, "bb-b", T0.plus_ms(1), VerifyKind::Stat, 3)
        .await;
    assert_eq!(fx.counting(&o).await, vec!["bb-a", "bb-b"]);
}

/// The guard of the release counts the parity articles: neither the full
/// check on record nor a fresh pass is one when it left them out.
#[tokio::test]
async fn release_refuses_passes_without_the_parity_articles() {
    let fx = Fx::new().await;
    let (o, l) = fx.posted_packed("k", true).await;
    let counting = labels(&["bb-a", "bb-b"]);
    // Verified by a version from before parity: the data articles only.
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 2).await;
    fx.pass_of(&l, "bb-b", T0, VerifyKind::Stat, 2).await;
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    let lost = |at: UnixMs| {
        let (cat, r, counting) = (&fx.cat, &r, &counting);
        async move { cat.begin_release(r, 2, counting, "[]", at).await.unwrap() == Guard::Lost }
    };

    // Fresh passes over the data articles only.
    fx.pass_of(&r, "bb-a", later.plus_ms(1), VerifyKind::Stat, 2)
        .await;
    fx.pass_of(&r, "bb-b", later.plus_ms(1), VerifyKind::Stat, 2)
        .await;
    assert!(lost(later.plus_ms(2)).await, "nothing counted the parity");
    // Fresh passes over every article, on a full check of the data only.
    fx.pass_of(&r, "bb-a", later.plus_ms(3), VerifyKind::Stat, 3)
        .await;
    fx.pass_of(&r, "bb-b", later.plus_ms(3), VerifyKind::Stat, 3)
        .await;
    assert!(lost(later.plus_ms(4)).await, "no full check of the parity");
    // The full check of every article, and one backbone asked for less.
    fx.pass_of(&r, "bb-a", later.plus_ms(5), VerifyKind::Body, 3)
        .await;
    fx.pass_of(&r, "bb-b", later.plus_ms(5), VerifyKind::Stat, 2)
        .await;
    assert!(lost(later.plus_ms(6)).await, "one backbone without parity");
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert_eq!(fx.extent(&o, "release_evidence").await, "NULL");

    fx.pass_of(&r, "bb-b", later.plus_ms(7), VerifyKind::Stat, 3)
        .await;
    assert!(!lost(later.plus_ms(8)).await);
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
}

/// Verify and release of a plan with parity run the same statements and
/// write the same number of rows as of a plan without: a parity article
/// costs no row.
#[tokio::test]
async fn parity_costs_no_row_at_verify_and_release() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: asserts SQLite preupdate-hook billing counts.
    }
    let fx = Fx::new().await;
    // The first release of an hour also opens the hour's row of the usage
    // counters, once. `first` pays for that, and is not compared.
    let first = fx.posted_packed("first", false).await;
    let plain = fx.posted_packed("plain", false).await;
    let with = fx.posted_packed("with", true).await;
    let counting = labels(&["bb-a", "bb-b"]);
    fx.cat.sql.0.sqlite().meter_writes().unwrap();
    let mut cost = Vec::new();
    let mut texts = Vec::new();
    for ((o, l), n) in [(&first, 2), (&plain, 2), (&with, 3)] {
        let (rows, at) = (fx.cat.sql.0.sqlite().writes(), fx.statements());
        fx.pass_of(l, "bb-a", T0, VerifyKind::Body, n).await;
        fx.pass_of(l, "bb-b", T0, VerifyKind::Stat, n).await;
        fx.cat.backbone_status(&o.extent).await.unwrap();
        fx.cat.body_checks(&o.extent).await.unwrap();
        let later = T0.plus_ms(HOUR_MS);
        assert!(fx
            .cat
            .advance(l, OutboxStage::Release, later, T0)
            .await
            .unwrap());
        let r = fx.claim(o, OutboxStage::Release, later).await.unwrap();
        fx.pass_of(&r, "bb-a", later.plus_ms(1), VerifyKind::Stat, n)
            .await;
        fx.pass_of(&r, "bb-b", later.plus_ms(1), VerifyKind::Stat, n)
            .await;
        let begun = fx
            .cat
            .begin_release(&r, 2, &counting, "[]", later.plus_ms(2));
        assert_eq!(begun.await.unwrap(), Guard::Applied(()));
        assert!(fx.cat.finish_release(&r, later.plus_ms(2)).await.unwrap());
        assert_eq!(fx.extent(o, "safety_state").await, "released");
        let wrote = fx.cat.sql.0.sqlite().writes().since(&rows);
        cost.push((wrote.billed(), wrote.writing_statements));
        let ran = &fx.cat.sql.1.borrow()[at..];
        texts.push(ran.iter().map(|(sql, _)| sql.clone()).collect::<Vec<_>>());
    }
    assert_eq!(cost[1], cost[2], "{cost:?}");
    assert!(cost[1].0 > 0);
    assert_eq!(texts[1], texts[2]);
    assert_eq!(fx.count("SELECT COUNT(*) FROM articles").await, 0);
}

/// A `done` extent with parity whose passes left the parity articles
/// out counts on no backbone: it goes back to verify.
#[tokio::test]
async fn redrive_requeues_an_extent_verified_without_its_parity() {
    let fx = Fx::new().await;
    let mut made = Vec::new();
    for (key, n) in [("whole", 3), ("data", 2)] {
        let (o, l) = fx.posted_packed(key, true).await;
        fx.pass_of(&l, "bb1", T0, VerifyKind::Body, n).await;
        fx.pass_of(&l, "bb2", T0, VerifyKind::Stat, n).await;
        assert!(fx.cat.advance(&l, OutboxStage::Done, T0, T0).await.unwrap());
        made.push(o);
    }
    let later = T0.plus_ms(HOUR_MS);
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 100, later).await, 1);
    assert_eq!(fx.outbox(&made[0], "stage").await, "done");
    assert_eq!(fx.outbox(&made[1], "stage").await, "verify");
    assert_eq!(fx.redrive(&["bb1", "bb2"], 2, 100, later).await, 0);
}

/// A replay puts the addendum of the record back where the one on the
/// row cannot be read beside its plan, or is not the one the row
/// counts, and drops the passes on record with it. Where the record has
/// none that reads, the row stays as it is: its jobs fail, and it is
/// never taken for an extent without parity.
#[tokio::test]
async fn a_replay_restores_an_addendum_that_cannot_be_read() {
    use velmora_bridge::replay::ReplayExtent;
    let fx = Fx::new().await;
    let bucket = fx.cat.bucket_by_name("scratch").await.unwrap().unwrap();
    let keys = [
        "sound",
        "damaged",
        "miscounted",
        "gone",
        "no record",
        "bad record",
    ];
    let mut replay = Vec::new();
    let mut made = Vec::new();
    for key in keys {
        let (o, l) = fx.posted_packed(key, true).await;
        fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
        let (_, mut extent_rows) = fx.cat.live_object(&fx.bucket, key).await.unwrap().unwrap();
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        let (blob, addendum) = (stored.packed.unwrap(), stored.parity.unwrap());
        let mut cut = addendum.clone();
        cut.truncate(40);
        let id = text(o.extent.as_str());
        let changed = match key {
            "sound" => 1,
            "miscounted" => {
                let sql = "UPDATE extents SET parity_count = 5 WHERE id = ?1";
                fx.run(sql, &[id]).await
            }
            "gone" => {
                let sql = "UPDATE extents SET parity = NULL WHERE id = ?1";
                fx.run(sql, &[id]).await
            }
            _ => {
                let sql = "UPDATE extents SET parity = ?2 WHERE id = ?1";
                fx.run(sql, &[id, SqlValue::Blob(cut.clone())]).await
            }
        };
        assert_eq!(changed, 1);
        replay.push(ReplayExtent {
            row: extent_rows.remove(0),
            packed: Some(blob),
            plan: Some(stored.rows),
            parity: match key {
                "no record" => None,
                "bad record" => Some(cut),
                _ => Some(addendum.clone()),
            },
            safety_present: true,
        });
        made.push((o, addendum));
    }
    for (o, _) in &made[1..] {
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        let read = stored.parity_plan(&o.extent, TWO_ARTICLES);
        let count = fx.extent(o, "parity_count").await;
        assert!(read.is_err() || count != "1" || stored.parity.is_none());
    }
    let left = async |o: &Obj| {
        (
            fx.extent(o, "hex(parity)").await,
            fx.extent(o, "parity_count").await,
        )
    };
    let unrestored = [left(&made[4].0).await, left(&made[5].0).await];

    let stranded = fx
        .cat
        .replay_extents(&bucket, &replay, T0.plus_secs(9))
        .await
        .unwrap();
    assert!(stranded.is_empty(), "{stranded:?}");
    let passes = async |o: &Obj| {
        let sql = "SELECT COUNT(*) FROM verifications WHERE extent_id = ?1";
        let rows = fx
            .cat
            .sql
            .0
            .fixture_query(sql, &[text(o.extent.as_str())])
            .await;
        rows.unwrap()[0][0].clone()
    };
    for ((o, addendum), key) in made.iter().zip(keys) {
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        match key {
            "no record" | "bad record" => {
                // As it was, and no job takes it.
                assert!(stored.parity_plan(&o.extent, TWO_ARTICLES).is_err());
                assert!(unrestored.contains(&left(o).await), "{key}");
                assert_eq!(passes(o).await, SqlValue::Int(1), "{key}");
            }
            _ => {
                assert_eq!(stored.parity.as_deref(), Some(&addendum[..]), "{key}");
                assert_eq!(fx.extent(o, "parity_count").await, "1", "{key}");
                let parity = stored.parity_plan(&o.extent, TWO_ARTICLES).unwrap();
                assert_eq!(parity.unwrap().articles.len(), 1, "{key}");
                // A sound row is not written, and keeps its passes.
                let kept = i64::from(key == "sound");
                assert_eq!(passes(o).await, SqlValue::Int(kept), "{key}");
            }
        }
        assert_eq!(fx.extent(o, "posted_at IS NOT NULL").await, "1", "{key}");
    }
    // Again: nothing changes.
    let before = fx.dump().await;
    fx.cat
        .replay_extents(&bucket, &replay, T0.plus_secs(10))
        .await
        .unwrap();
    assert_eq!(fx.dump().await, before);
}

/// A backbone whose full read of every article failed is not cleared by
/// a later full read of the data articles alone, as a version from
/// before parity records it: that read saw no parity article. `STAT`
/// answers release nothing there until every article is read in full.
#[tokio::test]
async fn a_read_of_the_data_alone_does_not_clear_a_failed_full_read() {
    let fx = Fx::new().await;
    let (o, l) = fx.posted_packed("k", true).await;
    let counting = labels(&["bb-a", "bb-b"]);
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
    let failed = VerificationRow {
        extent_id: l.extent.clone(),
        backbone: "bb-b".into(),
        provider_id: "p-bb-b".into(),
        verified_at: T0,
        plan_rev: 1,
        articles_ok: 2,
        articles_total: 3,
        result: VerifyResult::Corrupt,
        kind: VerifyKind::Body,
    };
    assert!(fx
        .cat
        .record_verification(&l, &failed)
        .await
        .unwrap()
        .held());
    fx.pass_of(&l, "bb-b", T0.plus_ms(1), VerifyKind::Body, 2)
        .await;
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        fx.pass_of(&r, backbone, later.plus_ms(1), VerifyKind::Stat, 3)
            .await;
    }
    let at = later.plus_ms(2);
    let guard = fx.cat.begin_release(&r, 2, &counting, "[]", at).await;
    assert_eq!(guard.unwrap(), Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");

    // Read in full, parity included: the backbone holds a copy again.
    fx.pass_of(&r, "bb-b", later.plus_ms(3), VerifyKind::Body, 3)
        .await;
    let at = later.plus_ms(4);
    let guard = fx.cat.begin_release(&r, 2, &counting, "[]", at).await;
    assert_eq!(guard.unwrap(), Guard::Applied(()));
}

/// The light guard counts a pass only over every article, the parity
/// articles included: `STAT` answers for the data articles alone release
/// nothing, with or without the full check asked for. A full check is on
/// record, so the short answer is all that stands in the way.
#[tokio::test]
async fn the_light_guard_refuses_passes_over_the_data_alone() {
    let fx = Fx::new().await;
    let (o, l) = fx.posted_packed("k", true).await;
    let counting = labels(&["bb-a", "bb-b"]);
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    // Two data articles and one parity article; `bb-b` answers for two.
    fx.pass_of(&r, "bb-a", later.plus_ms(1), VerifyKind::Stat, 3)
        .await;
    fx.pass_of(&r, "bb-b", later.plus_ms(1), VerifyKind::Stat, 2)
        .await;
    let before = fx.dump().await;
    for need_full in [false, true] {
        let guard = fx
            .cat
            .begin_release_light(&r, 2, &counting, "[]", later.plus_ms(2), need_full);
        assert_eq!(guard.await.unwrap(), Guard::Lost, "{need_full}");
    }
    assert_eq!(fx.dump().await, before, "a refused release wrote something");

    // Every article on both: released, the full check asked for too.
    fx.pass_of(&r, "bb-b", later.plus_ms(3), VerifyKind::Stat, 3)
        .await;
    let guard = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", later.plus_ms(4), true);
    assert_eq!(guard.await.unwrap(), Guard::Applied(()));
}

/// Under the light guard too, a backbone whose latest full read saw the
/// data articles alone (a pass, as a version from before parity records
/// it) holds no copy: fresh `STAT` answers for every article release
/// nothing there until every article is read in full.
#[tokio::test]
async fn the_light_guard_refuses_a_full_read_of_the_data_alone() {
    let fx = Fx::new().await;
    let (o, l) = fx.posted_packed("k", true).await;
    let counting = labels(&["bb-a", "bb-b"]);
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
    fx.pass_of(&l, "bb-b", T0, VerifyKind::Body, 2).await;
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        fx.pass_of(&r, backbone, later.plus_ms(1), VerifyKind::Stat, 3)
            .await;
    }
    let before = fx.dump().await;
    for need_full in [false, true] {
        let guard = fx
            .cat
            .begin_release_light(&r, 2, &counting, "[]", later.plus_ms(2), need_full);
        assert_eq!(guard.await.unwrap(), Guard::Lost, "{need_full}");
    }
    assert_eq!(fx.dump().await, before, "a refused release wrote something");
    assert_eq!(fx.extent(&o, "safety_state").await, "held");

    // Read in full, parity included: the backbone holds a copy again.
    fx.pass_of(&r, "bb-b", later.plus_ms(3), VerifyKind::Body, 3)
        .await;
    fx.pass_of(&r, "bb-b", later.plus_ms(4), VerifyKind::Stat, 3)
        .await;
    let guard = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", later.plus_ms(5), false);
    assert_eq!(guard.await.unwrap(), Guard::Applied(()));
}

/// A parity count that is no number is damage of one row: the replay
/// goes on, and puts the addendum of the record back with its count.
#[tokio::test]
async fn a_replay_survives_a_parity_count_that_is_no_number() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: stores non-integer values in an SQLite INTEGER column.
    }
    use velmora_bridge::replay::ReplayExtent;
    let fx = Fx::new().await;
    let bucket = fx.cat.bucket_by_name("scratch").await.unwrap().unwrap();
    let mut replay = Vec::new();
    let mut made = Vec::new();
    for key in ["damaged", "fraction", "tiny", "huge", "none", "sound"] {
        let (o, l) = fx.posted_packed(key, true).await;
        // A full read on record: it speaks for the addendum of now.
        fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
        let (_, mut extent_rows) = fx.cat.live_object(&fx.bucket, key).await.unwrap().unwrap();
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        replay.push(ReplayExtent {
            row: extent_rows.remove(0),
            packed: stored.packed,
            plan: Some(stored.rows),
            parity: stored.parity,
            safety_present: true,
        });
        made.push(o);
    }
    let sql = "UPDATE extents SET parity_count = 'x' WHERE id = ?1";
    assert_eq!(fx.run(sql, &[text(made[0].extent.as_str())]).await, 1);
    assert_eq!(fx.extent(&made[0], "typeof(parity_count)").await, "text");
    // Nor is a fraction a count: the column takes one as it is.
    let sql = "UPDATE extents SET parity_count = 1.5 WHERE id = ?1";
    assert_eq!(fx.run(sql, &[text(made[1].extent.as_str())]).await, 1);
    assert_eq!(fx.extent(&made[1], "typeof(parity_count)").await, "real");
    // A fraction at the edge of what a number is.
    let sql = "UPDATE extents SET parity_count = 5e-324 WHERE id = ?1";
    assert_eq!(fx.run(sql, &[text(made[2].extent.as_str())]).await, 1);
    assert_eq!(fx.extent(&made[2], "typeof(parity_count)").await, "real");
    // A whole number that is no count, and that not every catalogue
    // connection can carry as a number.
    let sql = "UPDATE extents SET parity_count = 9007199254740993 WHERE id = ?1";
    assert_eq!(fx.run(sql, &[text(made[3].extent.as_str())]).await, 1);
    assert_eq!(fx.extent(&made[3], "typeof(parity_count)").await, "integer");
    // No count beside an addendum.
    let sql = "UPDATE extents SET parity_count = NULL WHERE id = ?1";
    assert_eq!(fx.run(sql, &[text(made[4].extent.as_str())]).await, 1);

    let stranded = fx
        .cat
        .replay_extents(&bucket, &replay, T0.plus_secs(9))
        .await
        .unwrap();
    assert!(stranded.is_empty(), "{stranded:?}");
    for (i, o) in made.iter().enumerate() {
        assert_eq!(fx.extent(o, "typeof(parity_count)").await, "integer");
        assert_eq!(fx.extent(o, "parity_count").await, "1");
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        let parity = stored.parity_plan(&o.extent, TWO_ARTICLES).unwrap();
        assert_eq!(parity.unwrap().articles.len(), 1);
        // A row whose addendum was written again lost its passes: none
        // speaks for parity articles it did not read. The sound row,
        // the last, keeps its own.
        let sql = "SELECT COUNT(*) FROM verifications WHERE extent_id = ?1";
        let passes = fx
            .cat
            .sql
            .0
            .fixture_query(sql, &[text(o.extent.as_str())])
            .await
            .unwrap();
        let kept = i64::from(i + 1 == made.len());
        assert_eq!(passes[0][0], SqlValue::Int(kept), "row {i}");
    }
}

/// A replay that writes another addendum on an extent ends every claim
/// on it in the same batch. A job that read the plan before the replay
/// asked the backbones for the articles of the old addendum: what it
/// found is not recorded, and it releases nothing. The row is free at
/// once for a job that reads the plan as it is now.
#[tokio::test]
async fn a_replay_that_replaces_an_addendum_ends_the_claims_in_flight() {
    use velmora_bridge::replay::ReplayExtent;
    let fx = Fx::new().await;
    let bucket = fx.cat.bucket_by_name("scratch").await.unwrap().unwrap();
    let counting = labels(&["bb-a", "bb-b"]);
    let later = T0.plus_ms(HOUR_MS);
    // The addendum on the row is damaged, the record has the sound one.
    let replace = async |o: &Obj, key: &str, at: UnixMs| {
        let (_, mut extent_rows) = fx.cat.live_object(&fx.bucket, key).await.unwrap().unwrap();
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        let (blob, addendum) = (stored.packed.unwrap(), stored.parity.unwrap());
        let mut cut = addendum.clone();
        cut.truncate(40);
        let sql = "UPDATE extents SET parity = ?2 WHERE id = ?1";
        let id = text(o.extent.as_str());
        assert_eq!(fx.run(sql, &[id, SqlValue::Blob(cut)]).await, 1);
        let replay = [ReplayExtent {
            row: extent_rows.remove(0),
            packed: Some(blob),
            plan: Some(stored.rows),
            parity: Some(addendum.clone()),
            safety_present: true,
        }];
        let stranded = fx.cat.replay_extents(&bucket, &replay, at).await.unwrap();
        assert!(stranded.is_empty());
        let stored = fx.cat.stored_plan(&o.extent).await.unwrap();
        assert_eq!(stored.parity, Some(addendum));
        // Again: the claim taken since is not ended a second time.
        replay
    };
    let passes = async |o: &Obj| {
        let sql = "SELECT COUNT(*) FROM verifications WHERE extent_id = ?1";
        let rows = fx
            .cat
            .sql
            .0
            .fixture_query(sql, &[text(o.extent.as_str())])
            .await;
        rows.unwrap()[0][0].clone()
    };
    let pass = |l: &Lease, backbone: &str, at: UnixMs, kind: VerifyKind| VerificationRow {
        extent_id: l.extent.clone(),
        backbone: backbone.into(),
        provider_id: format!("p-{backbone}"),
        verified_at: at,
        plan_rev: 1,
        articles_ok: 3,
        articles_total: 3,
        result: VerifyResult::Ok,
        kind,
    };

    // A verify job in flight: its full read is of the old addendum.
    let (o, l) = fx.posted_packed("verify", true).await;
    // It had passed the first backbone: its resume point says so.
    assert!(fx.cat.set_cursor(&l, 8, T0).await.unwrap());
    let replay = replace(&o, "verify", T0.plus_secs(1)).await;
    let read = pass(&l, "bb-a", T0.plus_secs(2), VerifyKind::Body);
    assert!(!fx.cat.record_verification(&l, &read).await.unwrap().held());
    assert!(!fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    assert_eq!(passes(&o).await, SqlValue::Int(0));
    assert_eq!(fx.extent(&o, "last_verified_at").await, "NULL");
    // The row is where it was and free: the next job has it at once.
    let again = fx.claim(&o, OutboxStage::Verify, T0.plus_secs(2)).await;
    let again = again.expect("the row is free");
    assert_ne!(again.token, l.token);
    // It starts at the first backbone: the pass it had there is gone.
    assert_eq!(again.cursor, 0);
    // A second replay of the same record changes nothing: the claim
    // taken since stands.
    let at = T0.plus_secs(3);
    fx.cat.replay_extents(&bucket, &replay, at).await.unwrap();
    let read = pass(&again, "bb-a", at, VerifyKind::Body);
    assert!(fx
        .cat
        .record_verification(&again, &read)
        .await
        .unwrap()
        .held());

    // A release job in flight, under the light check and outside the
    // sample: its `STAT` answers are for the old addendum.
    let (o, l) = fx.posted_packed("release", true).await;
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Stat, 3).await;
    fx.pass_of(&l, "bb-b", T0, VerifyKind::Stat, 3).await;
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    replace(&o, "release", later.plus_ms(1)).await;
    for backbone in ["bb-a", "bb-b"] {
        let found = pass(&r, backbone, later.plus_ms(2), VerifyKind::Stat);
        assert!(!fx.cat.record_verification(&r, &found).await.unwrap().held());
    }
    let begun = fx
        .cat
        .begin_release_light(&r, 2, &counting, "[]", later.plus_ms(3), false)
        .await
        .unwrap();
    assert_eq!(begun, Guard::Lost);
    assert_eq!(passes(&o).await, SqlValue::Int(0));
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert_eq!(fx.extent(&o, "release_evidence").await, "NULL");

    // A release decided and not yet finished: the last step is refused.
    let (o, l) = fx.posted_packed("finish", true).await;
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
    fx.pass_of(&l, "bb-b", T0, VerifyKind::Stat, 3).await;
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let r = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    fx.pass_of(&r, "bb-a", later.plus_ms(1), VerifyKind::Stat, 3)
        .await;
    fx.pass_of(&r, "bb-b", later.plus_ms(1), VerifyKind::Stat, 3)
        .await;
    let at = later.plus_ms(2);
    let begun = fx
        .cat
        .begin_release(&r, 2, &counting, "[]", at)
        .await
        .unwrap();
    assert_eq!(begun, Guard::Applied(()));
    replace(&o, "finish", later.plus_ms(3)).await;
    assert!(!fx.cat.finish_release(&r, later.plus_ms(4)).await.unwrap());
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
    assert_eq!(fx.extent(&o, "released_at").await, "NULL");
}

/// A release that was decided and not finished is withdrawn under the
/// release lease, which is kept: the extent is `held` again without
/// evidence, and the same job decides again. A lease that no longer
/// holds the row, or has run out, withdraws nothing.
#[tokio::test]
async fn a_release_decision_is_withdrawn_only_under_its_lease() {
    let fx = Fx::new().await;
    let (o, l) = fx.posted_packed("k", true).await;
    let counting = labels(&["bb-a", "bb-b"]);
    fx.pass_of(&l, "bb-a", T0, VerifyKind::Body, 3).await;
    fx.pass_of(&l, "bb-b", T0, VerifyKind::Stat, 3).await;
    let later = T0.plus_ms(HOUR_MS);
    assert!(fx
        .cat
        .advance(&l, OutboxStage::Release, later, T0)
        .await
        .unwrap());
    let died = fx.claim(&o, OutboxStage::Release, later).await.unwrap();
    for backbone in ["bb-a", "bb-b"] {
        let at = later.plus_ms(1);
        fx.pass_of(&died, backbone, at, VerifyKind::Stat, 3).await;
    }
    let at = later.plus_ms(2);
    let begun = fx.cat.begin_release(&died, 2, &counting, "[1]", at).await;
    assert_eq!(begun.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "safety_state").await, "releasing");
    let seq = fx.extent(&o, "evict_seq").await;

    // The next job takes the row over once the lease has run out.
    let next = later.plus_ms(LEASE_MS + 1);
    let r = fx.claim(&o, OutboxStage::Release, next).await.unwrap();
    let before = fx.dump().await;
    assert!(!fx.cat.reopen_release(&died, next).await.unwrap());
    let expired = next.plus_ms(LEASE_MS + 1);
    assert!(!fx.cat.reopen_release(&r, expired).await.unwrap());
    assert_eq!(fx.dump().await, before);

    assert!(fx.cat.reopen_release(&r, next).await.unwrap());
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert_eq!(fx.extent(&o, "release_evidence").await, "NULL");
    assert_eq!(fx.extent(&o, "released_at").await, "NULL");
    assert_ne!(fx.extent(&o, "evict_seq").await, seq);
    // Again: nothing to withdraw, and nothing changes.
    let before = fx.dump().await;
    assert!(fx.cat.reopen_release(&r, next).await.unwrap());
    assert_eq!(fx.dump().await, before);

    // The passes of the job that died are from before this claim: they
    // release nothing. The lease was kept, so this job records its own.
    let lost = fx
        .cat
        .begin_release(&r, 2, &counting, "[2]", next.plus_ms(1));
    assert_eq!(lost.await.unwrap(), Guard::Lost);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    for backbone in ["bb-a", "bb-b"] {
        let at = next.plus_ms(2);
        fx.pass_of(&r, backbone, at, VerifyKind::Stat, 3).await;
    }
    let begun = fx
        .cat
        .begin_release(&r, 2, &counting, "[2]", next.plus_ms(3));
    assert_eq!(begun.await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.extent(&o, "release_evidence").await, "[2]");
    assert!(fx.cat.finish_release(&r, next.plus_ms(4)).await.unwrap());
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
}
