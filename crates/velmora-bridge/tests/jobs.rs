mod nntp_support;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use nntp_support::{DeadPort, MemCatalog, TcpConnector, PASS, USER};
use sha2::Digest as _;
use velmora::rng::SystemRng;
use velmora_bridge::config::{Environment, GcMode, Maintenance};
use velmora_bridge::crypto::{seal_extent, unwrap_bdk, wrap_bdk, DataKey};
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::jobs::{
    resend_secs, DISPATCH_BATCH, DISPATCH_BATCHES, DISPATCH_LIMIT, GC_BATCH, MAX_ATTEMPTS,
    QUEUE_RETENTION_MAX_SECS, RESEND_MAX_SECS, RESEND_SECS, RESEND_SLACK_SECS,
};
use velmora_bridge::recovery::{
    article_key, read_article_plan, write_article_plan, Layout, Unpublished,
};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{
    FakeJobs, FixedClock, MemBlobStore, PublishUnrecorded, TestKek, TestSql,
};
use velmora_bridge::*;
use velmora_test_nntp::{ServerConfig, TestNntpServer, UserConfig};

const T0: UnixMs = UnixMs(1_800_000_000_000);
const BUDGET: u64 = 48 * 1024 * 1024;
const VERIFY_DELAY_SECS: u32 = 30;

struct Shared {
    db: Rc<TestSql>,
    calls: Rc<Cell<u32>>,
    no_marks: Rc<Cell<bool>>,
}

impl Shared {
    fn new(db: &Rc<TestSql>) -> Shared {
        Shared {
            db: Rc::clone(db),
            calls: Rc::default(),
            no_marks: Rc::default(),
        }
    }
    fn count(&self) {
        self.calls.set(self.calls.get() + 1);
    }
}

impl Sql for Shared {
    fn dialect(&self) -> Dialect {
        self.db.dialect()
    }
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.count();
        self.db.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.count();
        if self.no_marks.get() && sql.contains("SET sent_at = ?1") {
            return Err(BridgeError::Sql("mark failed".to_string()));
        }
        self.db.exec(sql, params).await
    }
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.count();
        self.db.batch(stmts).await
    }
}

struct SharedClock(Rc<FixedClock>);

impl Clock for SharedClock {
    fn now(&self) -> UnixMs {
        self.0.now()
    }
}

struct GuardedBlob {
    inner: MemBlobStore,
    forbid: Rc<Cell<bool>>,
    broken: RefCell<Option<String>>,
    no_put: RefCell<Option<String>>,
    calls: Cell<u32>,
}

impl GuardedBlob {
    fn check(&self) {
        assert!(!self.forbid.get(), "blob store touched");
    }
    fn check_unless_stamp(&self, key: &str) {
        if !velmora_bridge::stamp::is_stamp_key(key) {
            self.check();
        }
    }
    fn check_put(&self, key: &str) -> Result<()> {
        self.calls.set(self.calls.get() + 1);
        self.check_unless_stamp(key);
        match self.no_put.borrow().as_deref() {
            Some(p) if key.starts_with(p) => Err(BridgeError::Blob("put failed".to_string())),
            _ => Ok(()),
        }
    }
}

impl BlobStore for GuardedBlob {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.check_put(key)?;
        self.inner.put(key, bytes, meta).await
    }
    async fn put_new(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<bool> {
        self.check_put(key)?;
        self.inner.put_new(key, bytes, meta).await
    }
    async fn tag(&self, key: &str) -> Result<Option<String>> {
        self.check();
        self.inner.tag(key).await
    }
    async fn put_over(
        &self,
        key: &str,
        bytes: Vec<u8>,
        meta: &BlobMeta<'_>,
        seen: &str,
    ) -> Result<bool> {
        self.check_put(key)?;
        self.inner.put_over(key, bytes, meta, seen).await
    }
    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        self.check();
        self.inner.get(key, span).await
    }
    async fn head(&self, key: &str) -> Result<Option<u64>> {
        self.check();
        self.inner.head(key).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.check();
        if self.broken.borrow().as_deref() == Some(key) {
            return Err(BridgeError::Blob("delete failed".to_string()));
        }
        self.inner.delete(key).await
    }
    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.check();
        self.inner.delete_record(refused).await
    }
    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.calls.set(self.calls.get() + 1);
        self.check_unless_stamp(prefix);
        self.inner.list(prefix, start_after, limit).await
    }
}

struct Connector {
    inner: TcpConnector,
    forbid: Rc<Cell<bool>>,
    thief: SqlCatalog<Shared>,
    clock: Rc<FixedClock>,
    target: RefCell<Option<(ExtentId, GenerationId, OutboxStage)>>,
    stolen: RefCell<Option<Lease>>,
}

impl NntpConnector for Connector {
    type Session = <TcpConnector as NntpConnector>::Session;

    async fn connect(&self, p: &ProviderConfig, permit: &Permit) -> Result<Self::Session> {
        assert!(!self.forbid.get(), "NNTP connection opened");
        let target = self.target.borrow_mut().take();
        if let Some((extent, generation, stage)) = target {
            self.clock.advance_secs(601);
            let lease = self
                .thief
                .claim(&extent, &generation, stage, "thief", self.clock.now())
                .await?
                .expect("an expired lease can be claimed");
            *self.stolen.borrow_mut() = Some(lease);
        }
        self.inner.connect(p, permit).await
    }
}

type TestBridge =
    Bridge<SqlCatalog<Shared>, GuardedBlob, Connector, FakeJobs, TestKek, SharedClock>;

struct Fx {
    bridge: TestBridge,
    sql: Rc<TestSql>,
    clock: Rc<FixedClock>,
    server: TestNntpServer,
    forbid_io: Rc<Cell<bool>>,
    seed: Cell<u32>,
}

struct Obj {
    extent: ExtentId,
    generation: GenerationId,
    plain: Vec<u8>,
}

impl Obj {
    fn job(&self, stage: OutboxStage) -> Job {
        Job::Extent {
            v: JOB_VERSION,
            extent: self.extent.clone(),
            generation: self.generation.clone(),
            stage,
        }
    }
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_string())
}

impl Fx {
    async fn new() -> Fx {
        Fx::with(GcMode::Disposable, Maintenance::Off).await
    }

    async fn with(gc_mode: GcMode, maintenance: Maintenance) -> Fx {
        let mut config = ServerConfig::for_test();
        config.articles = Vec::new();
        config.missing_ids.clear();
        config.users.insert(
            USER.to_string(),
            UserConfig {
                password: PASS.to_string(),
                max_connections: 2,
            },
        );
        let server = TestNntpServer::spawn(config).await;
        let providers = vec![ProviderConfig {
            id: "p0".to_string(),
            host: server.addr().ip().to_string(),
            hosts: Vec::new(),
            host_select: Default::default(),
            port: server.addr().port(),
            tls: false,
            user: USER.to_string(),
            pass: PASS.to_string(),
            backbone: "bb0".to_string(),
            post: true,
            read: true,
            max_conns: 2,
            max_ips: None,
            drill_conns: 0,
            priority: 0,
            retention_days: None,
            pool: None,
            pool_max_conns: None,
            proxies: Vec::new(),
            enabled: true,
            release: true,
        }];
        let cfg = BridgeConfig {
            admin_read_token: None,
            admin_host: None,
            metrics_sample: 10,
            environment: Environment::Dev,
            s3_host: "s3.test".to_string(),
            s3_hosts: Vec::new(),
            region: "auto".to_string(),
            max_extent_bytes: 16 * 1024 * 1024,
            max_put_bytes: 16 * 1024 * 1024,
            max_object_bytes: velmora_bridge::config::MAX_OBJECT_BYTES_LIMIT,
            slice_bytes: 8 * 1024 * 1024,
            multipart_slice_bytes: 8 * 1024 * 1024,
            max_object_extents: 10_000,
            intent_sweep: false,
            gc_orphans: false,
            defer_part_stamps: false,
            records: velmora_bridge::recovery::Layout::flat(),
            replay_read_ahead: false,
            safety_read_only: false,
            packed_plans: false,
            parity: false,
            required_backbones: 1,
            safety_min_age_secs: 0,
            release_at_verify: false,
            verify_delay_secs: VERIFY_DELAY_SECS,
            post_sockets: 4,
            post_batch_size: 1,
            cold_sockets: 4,
            propagation_grace_secs: 21_600,
            newsgroups: vec!["alt.binaries.test".to_string()],
            kek_active: 1,
            inflight_budget_bytes: BUDGET,
            job_budget_bytes: BUDGET,
            gc_mode,
            hot_cap_bytes: velmora_bridge::config::DEFAULT_HOT_CAP_BYTES,
            hot_ctl: Default::default(),
            maintenance,
            server_side_copy: false,
            get_fanout_bytes: None,
            grant_refusal_reasons: false,
            catalogue_id: "main".to_string(),
            dev_trust_http: false,
            verify: Default::default(),
            scrub: Default::default(),
            eviction_paused: false,
            cold_fill: velmora_bridge::config::ColdFill::Always,
            providers,
            admin_token: Secret::new("admin-token-fixture-admin-token-fixture".to_string()),
        };
        let sql = Rc::new(TestSql::with_schema().unwrap());
        let clock = Rc::new(FixedClock::new(T0));
        let forbid_io = Rc::new(Cell::new(false));
        let blob = || GuardedBlob {
            inner: MemBlobStore::new(),
            forbid: Rc::clone(&forbid_io),
            broken: RefCell::new(None),
            no_put: RefCell::new(None),
            calls: Cell::new(0),
        };
        let bridge = Bridge {
            catalog: SqlCatalog::new(Shared::new(&sql)),
            safety: blob(),
            cache: blob(),
            nntp: Connector {
                inner: TcpConnector::default(),
                forbid: Rc::clone(&forbid_io),
                thief: SqlCatalog::new(Shared::new(&sql)),
                clock: Rc::clone(&clock),
                target: RefCell::new(None),
                stolen: RefCell::new(None),
            },
            jobs: FakeJobs::new(),
            kek: TestKek::new(),
            clock: SharedClock(Rc::clone(&clock)),
            budget: ByteBudget::new(BUDGET),
            cfg,
        };
        bridge
            .catalog
            .set_evict_rule_seen(&bridge.rule_fingerprint())
            .await
            .unwrap();
        Fx {
            bridge,
            sql,
            clock,
            server,
            forbid_io,
            seed: Cell::new(1),
        }
    }

    fn next<const N: usize>(&self) -> [u8; N] {
        let n = self.seed.get();
        self.seed.set(n + 1);
        let mut id = [n as u8; N];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    }

    async fn bucket(&self, name: &str, disposable: bool) -> Bucket {
        let id = BucketId::mint(self.next());
        let bdk = DataKey::generate(&mut SystemRng).unwrap();
        let (kek_version, wrapped) = wrap_bdk(&self.bridge.kek, &id, &bdk, &mut SystemRng).unwrap();
        let bucket = Bucket {
            id,
            name: name.to_string(),
            owner: "owner".to_string(),
            bdk_wrapped: wrapped.to_vec(),
            kek_version,
            disposable,
            created_at: T0,
        };
        let created = self.bridge.catalog.create_bucket(&bucket).await.unwrap();
        assert_eq!(created, Guard::Applied(()));
        bucket
    }

    async fn put(&self, bucket: &Bucket, key: &str, plain: &[u8]) -> Obj {
        let n: [u8; 13] = self.next();
        let now = self.clock.now();
        let bdk = unwrap_bdk(
            &self.bridge.kek,
            bucket.kek_version,
            &bucket.id,
            &bucket.bdk_wrapped,
        )
        .unwrap();
        let extent_id = ExtentId::mint(n);
        let sealed = seal_extent(&bdk, &bucket.id, &extent_id, plain, &mut SystemRng).unwrap();
        let generation = GenerationRow {
            id: GenerationId::mint(now, n[..8].try_into().unwrap()),
            bucket_id: bucket.id.clone(),
            key: key.to_string(),
            state: GenerationState::Live,
            size: plain.len() as u64,
            etag: "\"etag\"".to_string(),
            checksum_json: None,
            content_json: "{}".to_string(),
            user_meta_json: "{}".to_string(),
            extent_count: 1,
            created_at: now,
            retired_at: None,
        };
        let extent = ExtentRow {
            id: extent_id.clone(),
            bucket_id: bucket.id.clone(),
            generation_id: Some(generation.id.clone()),
            state: ExtentState::Committed,
            seq: Some(0),
            plain_offset: Some(0),
            plain_size: plain.len() as u64,
            cipher_size: sealed.ciphertext.len() as u64,
            media_header: sealed.media_header.to_vec(),
            key_mode: 1,
            wrapped_file_key: Some(sealed.wrapped_file_key.to_vec()),
            plain_md5: sealed.plain_md5,
            plain_sha256: sealed.plain_sha256,
            cipher_sha256: sealed.cipher_sha256,
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: now,
        };
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &extent_id,
            cipher_sha256: &sealed.cipher_sha256,
        };
        self.bridge
            .safety
            .put(&extent_id.safety_key(), sealed.ciphertext.clone(), &meta)
            .await
            .unwrap();
        self.bridge
            .cache
            .put(&extent_id.cache_key(), sealed.ciphertext.clone(), &meta)
            .await
            .unwrap();
        self.bridge
            .catalog
            .publish(&CommitGeneration {
                generation: generation.clone(),
                extents: vec![extent],
                now,
            })
            .await
            .unwrap();
        Obj {
            extent: extent_id,
            generation: generation.id,
            plain: plain.to_vec(),
        }
    }

    async fn scalar(&self, sql: &str, params: &[SqlValue]) -> String {
        let rows = self.sql.fixture_query(sql, params).await.unwrap();
        match rows.first().and_then(|r| r.first()) {
            Some(SqlValue::Text(s)) => s.clone(),
            Some(SqlValue::Int(n)) => n.to_string(),
            Some(SqlValue::Null) | None => "NULL".to_string(),
            Some(other) => panic!("unexpected {other:?}"),
        }
    }

    async fn outbox(&self, o: &Obj, column: &str) -> String {
        let sql = format!("SELECT {column} FROM outbox WHERE extent_id = ?1");
        self.scalar(&sql, &[text(o.extent.as_str())]).await
    }

    async fn extent(&self, o: &Obj, column: &str) -> String {
        let sql = format!("SELECT {column} FROM extents WHERE id = ?1");
        self.scalar(&sql, &[text(o.extent.as_str())]).await
    }

    async fn gc_done(&self, o: &Obj) -> String {
        let sql = "SELECT COUNT(*) FROM gc WHERE extent_id = ?1 AND done_at IS NOT NULL";
        self.scalar(sql, &[text(o.extent.as_str())]).await
    }

    async fn dump(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for sql in [
            "SELECT * FROM outbox ORDER BY extent_id",
            "SELECT * FROM articles ORDER BY extent_id, idx",
            "SELECT * FROM verifications ORDER BY extent_id, backbone, verified_at",
            "SELECT id, safety_state, article_count, plan_rev, release_evidence, released_at \
             FROM extents ORDER BY id",
            "SELECT * FROM gc ORDER BY id",
        ] {
            out.extend(self.sql.fixture_query(sql, &[]).await.unwrap());
        }
        out
    }

    async fn unmark(&self) {
        let sql = "UPDATE outbox SET sent_at = NULL";
        self.sql.fixture_exec(sql, &[]).await.unwrap();
    }

    fn has_safety(&self, o: &Obj) -> bool {
        self.bridge.safety.inner.contains(&o.extent.safety_key())
    }

    fn has_cache(&self, o: &Obj) -> bool {
        self.bridge.cache.inner.contains(&o.extent.cache_key())
    }

    async fn pump(&self) -> u32 {
        let mut queue: Vec<(UnixMs, Job)> = Vec::new();
        let mut runs = 0;
        loop {
            let now = self.clock.now();
            for sent in self.bridge.jobs.take() {
                queue.push((now.plus_secs(sent.delay_secs), sent.job));
            }
            if queue.is_empty() {
                return runs;
            }
            queue.sort_by_key(|(due, _)| *due);
            let (due, job) = queue.remove(0);
            if due > self.clock.now() {
                self.clock.set(due);
            }
            runs += 1;
            assert!(runs < 200, "the queue does not drain");
            if let JobOutcome::Retry { delay_secs } = self.bridge.run_job(&job).await {
                queue.push((self.clock.now().plus_secs(delay_secs), job));
            }
        }
    }
}

fn plaintext() -> Vec<u8> {
    nntp_support::marked_plaintext(2 * 1024 * 1024 + 4321)
}

#[tokio::test]
async fn post_verify_release_over_fake_nntp() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "a/big.bin", &plaintext()).await;
    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert!(fx.has_safety(&o));
    let seeded = BlobMeta {
        bucket: &bucket.id,
        extent: &o.extent,
        cipher_sha256: &sha2::Sha256::digest(b"record").into(),
    };
    let record = b"record".to_vec();
    fx.bridge
        .safety
        .put("m/g_seeded", record, &seeded)
        .await
        .unwrap();

    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    let runs = fx.pump().await;

    assert_eq!(runs, 4);
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.outbox(&o, "last_error").await, "NULL");
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert_eq!(fx.extent(&o, "article_count").await, "3");
    assert_ne!(fx.extent(&o, "release_evidence").await, "NULL");
    assert_eq!(fx.server.posted_count().await, 3);
    let posted = "SELECT COUNT(*) FROM articles WHERE state = 'posted'";
    assert_eq!(fx.scalar(posted, &[]).await, "3");

    assert!(fx.has_safety(&o));
    assert_eq!(
        fx.extent(&o, "hot_safety_bytes").await,
        fx.extent(&o, "cipher_size").await
    );
    assert!(fx.has_cache(&o));
    assert_eq!(
        fx.bridge.safety.inner.keys(),
        [
            article_key(&o.extent),
            "m/g_seeded".to_string(),
            o.extent.safety_key()
        ]
    );
    let status = fx.bridge.catalog.backbone_status(&o.extent).await.unwrap();
    assert_eq!(status.len(), 1);
    assert!(status[0].counts && status[0].articles_ok == 3);

    assert_eq!(fx.bridge.budget.in_use(), 0);
    assert!(fx.bridge.budget.peak() >= o.plain.len() as u64);
    assert_eq!(fx.bridge.nntp.inner.live(), 0);
    assert!(fx.bridge.nntp.inner.peak() <= 2);
    let held = "SELECT COUNT(*) FROM provider_permits WHERE holder IS NOT NULL";
    assert_eq!(fx.scalar(held, &[]).await, "0");
}

#[tokio::test]
async fn no_post_before_the_article_plan_record() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "a/big.bin", &plaintext()).await;
    *fx.bridge.safety.no_put.borrow_mut() = Some("m/art/".to_string());

    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    assert_eq!(fx.server.posted_count().await, 0);
    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert!(!fx.bridge.safety.inner.contains(&article_key(&o.extent)));
    assert_eq!(fx.extent(&o, "article_count").await, "3");
    let planned = fx.bridge.catalog.articles(&o.extent).await.unwrap();

    *fx.bridge.safety.no_put.borrow_mut() = None;
    fx.make_due(&o).await;
    assert_eq!(
        fx.bridge.run_job(&o.job(OutboxStage::Post)).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.server.posted_count().await, 3);
    let record = read_article_plan(&fx.bridge.safety, &fx.bridge.kek, &o.extent)
        .await
        .unwrap()
        .record
        .expect("the record exists");
    assert_eq!(fx.extent(&o, "plan_rev").await, "1");
    assert_eq!(record.plan_rev, 1);
    let rows = record.rows(ArticleState::Planned).unwrap();
    assert_eq!(rows.len(), 3);
    for (row, was) in rows.iter().zip(&planned) {
        assert_eq!(
            (
                &row.message_id,
                row.cipher_offset,
                row.cipher_len,
                row.payload_sha256
            ),
            (
                &was.message_id,
                was.cipher_offset,
                was.cipher_len,
                was.payload_sha256
            )
        );
    }

    let name = article_key(&o.extent);
    assert!(fx.bridge.safety.inner.corrupt(&name, |b| b[8] ^= 1));
    let broken = read_article_plan(&fx.bridge.safety, &fx.bridge.kek, &o.extent)
        .await
        .unwrap();
    assert!(broken.record.is_none());
    assert_eq!(broken.unreadable, std::slice::from_ref(&name));
    let (_, extents) = fx
        .bridge
        .catalog
        .live_object(&bucket.id, "a/big.bin")
        .await
        .unwrap()
        .unwrap();
    let seen = fx.bridge.safety.tag(&name).await.unwrap();
    let written = write_article_plan(
        &fx.bridge.safety,
        &fx.bridge.kek,
        &Layout::flat(),
        &extents[0],
        &planned,
        seen.as_deref(),
    )
    .await
    .unwrap();
    assert!(written);
    let again = read_article_plan(&fx.bridge.safety, &fx.bridge.kek, &o.extent)
        .await
        .unwrap()
        .record
        .unwrap();
    assert_eq!(again.rows(ArticleState::Planned).unwrap().len(), 3);
}

impl Fx {
    async fn make_due(&self, o: &Obj) {
        let sql = "UPDATE outbox SET next_at = 0, lease_until = NULL WHERE extent_id = ?1";
        self.sql
            .fixture_exec(sql, &[text(o.extent.as_str())])
            .await
            .unwrap();
    }

    async fn uses(&self) -> u64 {
        let load = self.bridge.catalog.provider_load(self.clock.now());
        load.await.unwrap().iter().map(|l| l.uses).sum()
    }

    async fn health(&self, column: &str) -> String {
        let sql = format!("SELECT {column} FROM provider_health WHERE provider_id = 'p0'");
        self.scalar(&sql, &[]).await
    }
}

#[tokio::test]
async fn provider_cooldown_on_the_sql_catalogue() {
    let mut fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "a/cool.bin", &plaintext()).await;
    let dead = DeadPort::reserve();
    let port = core::mem::replace(&mut fx.bridge.cfg.providers[0].port, dead.port());

    for run in 0..3 {
        fx.make_due(&o).await;
        let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
        assert!(matches!(outcome, JobOutcome::Retry { .. }));
        if run < 2 {
            assert_eq!(fx.health("cooldown_until").await, "0");
            fx.clock.advance_secs(3600);
        }
    }
    assert_eq!(fx.outbox(&o, "attempts").await, "3");
    let until = fx.clock.now().plus_secs(60);
    assert_eq!(fx.health("cooldown_until").await, until.0.to_string());
    assert_eq!(fx.health("cooldowns").await, "1");

    let before = fx.uses().await;
    fx.clock.advance_secs(20);
    fx.make_due(&o).await;
    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    assert_eq!(outcome, JobOutcome::Retry { delay_secs: 40 });
    assert_eq!(fx.outbox(&o, "attempts").await, "3");
    assert_eq!(fx.outbox(&o, "next_at").await, until.0.to_string());
    assert_eq!(fx.uses().await, before);

    fx.bridge.cfg.providers[0].port = port;
    fx.clock.set(until);
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.health("failures").await, "0");
    assert_eq!(fx.health("cooldowns").await, "0");
    assert_eq!(fx.health("cooldown_until").await, "0");
    drop(dead);
}

#[tokio::test]
async fn pool_limit_on_the_sql_catalogue() {
    let mut fx = Fx::new().await;
    let mut twin = fx.bridge.cfg.providers[0].clone();
    twin.id = "p1".to_string();
    twin.post = false;
    fx.bridge.cfg.providers.push(twin);
    for p in &mut fx.bridge.cfg.providers {
        p.pool = Some("bundle".to_string());
        p.pool_max_conns = Some(2);
    }
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "a/pool.bin", &plaintext()).await;

    let twin = &fx.bridge.cfg.providers[1];
    let catalog = &fx.bridge.catalog;
    let permit = catalog.acquire_permit(twin, PermitClass::Background, "other", fx.clock.now());
    let permit = permit.await.unwrap().expect("the pool's background slot");

    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }));
    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert_eq!(fx.outbox(&o, "attempts").await, "0");
    assert_eq!(fx.outbox(&o, "last_error").await, "NULL");
    assert_eq!(fx.server.posted_count().await, 0);
    assert_eq!(fx.bridge.nntp.inner.connects(), 0);

    catalog.release_permit(&permit).await.unwrap();
    fx.make_due(&o).await;
    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    assert_eq!(outcome, JobOutcome::Ack);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    assert_eq!(fx.server.posted_count().await, 3);
    let pooled = "SELECT COUNT(*) FROM provider_permits WHERE pool = 'bundle'";
    assert_ne!(fx.scalar(pooled, &[]).await, "0");
}

/// `q` only renews, `later` ms after the lease of `p` ended. The renewal of
/// `p` arrives after it, with a time 1 ms before that end. Does it succeed?
async fn late_renewal(
    c: &impl Catalog,
    [p, q]: &[ProviderConfig; 2],
    [first, second]: [PermitClass; 2],
    later: i64,
) -> bool {
    let ends = T0.plus_secs(first.permit_secs());
    let a = c.acquire_permit(p, first, "a", T0).await;
    let b = c.acquire_permit(q, second, "b", ends.plus_ms(-2)).await;
    let (a, b) = (a.unwrap().unwrap(), b.unwrap().unwrap());
    assert!(c.renew_permit(&b, ends.plus_ms(later)).await.unwrap());
    let renewed = c.renew_permit(&a, ends.plus_ms(-1)).await.unwrap();
    for permit in [&a, &b] {
        c.release_permit(permit).await.unwrap();
    }
    renewed
}

#[tokio::test]
async fn both_catalogues_refuse_a_renewal_after_a_later_one_in_its_pool() {
    use PermitClass::{Background, Read};
    let fx = Fx::new().await;
    let memory = MemCatalog::default();
    let pair = |pool: Option<&str>| {
        ["p", "q"].map(|id| ProviderConfig {
            id: id.to_string(),
            pool: pool.map(str::to_string),
            pool_max_conns: pool.map(|_| 3),
            ..fx.bridge.cfg.providers[0].clone()
        })
    };
    let (shared, apart) = (pair(Some("bundle")), pair(None));
    for classes in [
        [Read, Read],
        [Read, Background],
        [Background, Read],
        [Background, Background],
    ] {
        for (providers, later, renews) in
            [(&shared, 0, true), (&shared, 1, false), (&apart, 1, true)]
        {
            let sql = late_renewal(&fx.bridge.catalog, providers, classes, later).await;
            let memory = late_renewal(&memory, providers, classes, later).await;
            let pool = &providers[0].pool;
            assert_eq!(
                [sql, memory],
                [renews; 2],
                "{classes:?}, {later} ms after the end, pool {pool:?}"
            );
        }
    }
}

#[tokio::test]
async fn duplicate_and_stale_jobs_are_noops() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    let post = o.job(OutboxStage::Post);

    assert_eq!(fx.bridge.run_job(&post).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    fx.bridge.jobs.take();
    let before = fx.dump().await;
    let connects = fx.bridge.nntp.inner.connects();

    fx.forbid_io.set(true);
    let other = Obj {
        extent: ExtentId::mint([0xee; 13]),
        generation: GenerationId::mint(T0, [0xee; 8]),
        plain: Vec::new(),
    };
    let stale = [
        post.clone(),
        o.job(OutboxStage::Verify),
        o.job(OutboxStage::Release),
        o.job(OutboxStage::Done),
        o.job(OutboxStage::Dead),
        o.job(OutboxStage::Cancelled),
        other.job(OutboxStage::Post),
        Job::Extent {
            v: JOB_VERSION,
            extent: o.extent.clone(),
            generation: other.generation.clone(),
            stage: OutboxStage::Verify,
        },
        Job::Extent {
            v: JOB_VERSION + 1,
            extent: o.extent.clone(),
            generation: o.generation.clone(),
            stage: OutboxStage::Verify,
        },
        Job::Gc { v: JOB_VERSION + 1 },
    ];
    for job in &stale {
        assert_eq!(fx.bridge.run_job(job).await, JobOutcome::Ack, "{job:?}");
    }
    assert_eq!(
        fx.dump().await,
        before,
        "a no-op job wrote to the catalogue"
    );
    assert!(fx.bridge.jobs.sent().is_empty());
    assert_eq!(fx.bridge.nntp.inner.connects(), connects);
    assert_eq!(fx.server.posted_count().await, 3);

    fx.forbid_io.set(false);
    fx.clock.advance_secs(VERIFY_DELAY_SECS);
    let verify = o.job(OutboxStage::Verify);
    let (a, b) =
        futures_util::future::join(fx.bridge.run_job(&verify), fx.bridge.run_job(&verify)).await;
    assert_eq!((a, b), (JobOutcome::Ack, JobOutcome::Ack));
    assert_eq!(fx.outbox(&o, "stage").await, "release");
    let verifications = "SELECT COUNT(*) FROM verifications";
    assert_eq!(fx.scalar(verifications, &[]).await, "1");
}

#[tokio::test]
async fn stale_lease_is_fenced() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;

    *fx.bridge.nntp.target.borrow_mut() =
        Some((o.extent.clone(), o.generation.clone(), OutboxStage::Post));
    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    assert_eq!(outcome, JobOutcome::Ack, "a fenced job stops and acks");
    let thief = fx.bridge.nntp.stolen.borrow_mut().take().expect("stolen");

    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert_eq!(fx.outbox(&o, "lease_owner").await, "thief");
    assert_eq!(fx.outbox(&o, "lease_token").await, thief.token.to_string());
    assert_eq!(fx.outbox(&o, "attempts").await, "2");
    assert_eq!(fx.outbox(&o, "last_error").await, "NULL");
    let posted = "SELECT COUNT(*) FROM articles WHERE state = 'posted'";
    assert_eq!(fx.scalar(posted, &[]).await, "0");
    assert!(fx.has_safety(&o));
    assert!(
        fx.bridge.jobs.sent().is_empty(),
        "a fenced job must not announce the next stage"
    );
    assert_eq!(fx.bridge.budget.in_use(), 0);
    assert_eq!(fx.bridge.nntp.inner.live(), 0);

    let now = fx.clock.now();
    assert!(fx.bridge.catalog.renew(&thief, now).await.unwrap());
    let row = fx
        .bridge
        .catalog
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fx.bridge.post_stage(&thief, &row).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    assert_eq!(fx.server.posted_count().await, 3);
}

#[tokio::test]
async fn job_waits_for_memory_without_spending_an_attempt() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;

    let all = fx.bridge.budget.try_charge(BUDGET).expect("empty budget");
    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    let JobOutcome::Retry { delay_secs } = outcome else {
        panic!("expected a retry, got {outcome:?}");
    };
    assert!((15..=60).contains(&delay_secs));
    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert_eq!(fx.outbox(&o, "attempts").await, "0");
    assert_eq!(fx.outbox(&o, "lease_until").await, "NULL");
    assert_eq!(fx.bridge.nntp.inner.connects(), 0);

    drop(all);
    fx.clock.advance_secs(delay_secs);
    assert_eq!(
        fx.bridge.run_job(&o.job(OutboxStage::Post)).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
}

#[tokio::test]
async fn job_charges_against_the_job_limit() {
    const MIB: u64 = 1024 * 1024;
    let mut fx = Fx::new().await;
    fx.bridge.cfg.job_budget_bytes = BUDGET / 2 * 3;
    fx.bridge.budget = ByteBudget::new(BUDGET).with_job_capacity(BUDGET / 2 * 3);
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;

    let others = fx
        .bridge
        .budget
        .try_charge_job(BUDGET / 2 * 3 - MIB)
        .unwrap();
    let outcome = fx.bridge.run_job(&o.job(OutboxStage::Post)).await;
    let JobOutcome::Retry { delay_secs } = outcome else {
        panic!("expected a retry, got {outcome:?}");
    };
    assert_eq!(fx.outbox(&o, "attempts").await, "0");
    assert_eq!(fx.bridge.nntp.inner.connects(), 0);
    drop(others);

    fx.bridge.budget = ByteBudget::new(BUDGET).with_job_capacity(BUDGET / 2 * 3);
    let others = fx.bridge.budget.try_charge_job(BUDGET - 2 * MIB).unwrap();
    let request = fx.bridge.budget.try_charge(4 * MIB).unwrap();
    let held = others.bytes() + request.bytes();
    assert_eq!(fx.bridge.budget.peak(), held);
    assert!(held > BUDGET);
    fx.clock.advance_secs(delay_secs);
    assert_eq!(
        fx.bridge.run_job(&o.job(OutboxStage::Post)).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    assert!(fx.bridge.budget.peak() > held);
    assert_eq!(fx.bridge.budget.in_use(), held);
}

#[tokio::test]
async fn restore_maintenance_stops_jobs_and_dispatch() {
    let fx = Fx::with(GcMode::Disposable, Maintenance::Restore).await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"one").await;
    fx.put(&bucket, "k", b"two").await;
    let before = fx.dump().await;

    fx.forbid_io.set(true);
    assert_eq!(
        fx.bridge.run_job(&o.job(OutboxStage::Post)).await,
        JobOutcome::Ack
    );
    assert_eq!(
        fx.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert_eq!(
        fx.bridge.dispatch().await.unwrap(),
        DispatchReport::default()
    );
    assert_eq!(fx.dump().await, before);
    assert!(fx.bridge.jobs.sent().is_empty());
    let stats = fx.bridge.catalog.outbox_stats().await.unwrap();
    assert_eq!(stats.last_dispatch_at, None);
}

#[tokio::test]
async fn dispatch_recovers_lost_notification() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "a/lost.bin", &plaintext()).await;

    fx.bridge.jobs.drop_next(1);
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    assert_eq!(fx.bridge.jobs.dropped(), 1);
    assert_eq!(fx.pump().await, 0);
    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert_eq!(fx.outbox(&o, "attempts").await, "0");

    fx.clock.advance_secs(300);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.enqueued, 1);
    assert!(report.permits_seeded);
    assert_eq!(fx.bridge.jobs.sent()[0].job, o.job(OutboxStage::Post));
    let stats = fx.bridge.catalog.outbox_stats().await.unwrap();
    assert_eq!(stats.last_dispatch_at, Some(fx.clock.now()));

    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.extent(&o, "safety_state").await, "released");

    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!((report.enqueued, report.gc_enqueued), (0, false));
    assert!(fx.bridge.jobs.sent().is_empty());
}

#[tokio::test]
async fn dispatch_recovers_a_message_lost_between_stages() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;

    fx.bridge.jobs.drop_next(1);
    assert_eq!(
        fx.bridge.run_job(&o.job(OutboxStage::Post)).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.bridge.jobs.dropped(), 1);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");

    assert_eq!(fx.bridge.dispatch().await.unwrap().enqueued, 0);
    let due = UnixMs(fx.outbox(&o, "next_at").await.parse().unwrap());
    assert_eq!(fx.outbox(&o, "sent_at").await, due.0.to_string());
    fx.clock.set(due.plus_secs(RESEND_SECS).plus_ms(-1));
    assert_eq!(fx.bridge.dispatch().await.unwrap().enqueued, 0);
    fx.clock.set(due.plus_secs(RESEND_SECS));
    assert_eq!(fx.bridge.dispatch().await.unwrap().enqueued, 1);
    assert_eq!(fx.bridge.jobs.sent()[0].job, o.job(OutboxStage::Verify));
    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
}

#[tokio::test]
async fn dispatch_is_bounded() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let total = DISPATCH_LIMIT as usize + 30;
    let mut objects = Vec::new();
    for i in 0..total {
        objects.push(fx.put(&bucket, &format!("k{i}"), b"tiny").await);
    }

    let spent = &objects[0];
    fx.sql
        .fixture_exec(
            "UPDATE outbox SET attempts = ?2 WHERE extent_id = ?1",
            &[
                text(spent.extent.as_str()),
                SqlValue::Int(i64::from(MAX_ATTEMPTS) + 1),
            ],
        )
        .await
        .unwrap();
    let running = &objects[1];
    let now = fx.clock.now();
    let lease = fx
        .bridge
        .catalog
        .claim(
            &running.extent,
            &running.generation,
            OutboxStage::Post,
            "w",
            now,
        )
        .await
        .unwrap();
    assert!(lease.is_some());

    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.enqueued, DISPATCH_LIMIT);
    assert_eq!(report.buried, 1);
    let sent = fx.bridge.jobs.take();
    assert_eq!(sent.len(), DISPATCH_LIMIT as usize, "the limit, no more");
    assert_eq!(fx.outbox(spent, "stage").await, "dead");
    for skipped in [spent, running] {
        assert!(sent.iter().all(|s| s.job != skipped.job(OutboxStage::Post)));
    }
    let leased = "SELECT COUNT(*) FROM outbox WHERE lease_until IS NOT NULL";
    assert_eq!(fx.scalar(leased, &[]).await, "1");
    let tried = "SELECT COUNT(*) FROM outbox WHERE attempts > 0 AND stage = 'post'";
    assert_eq!(fx.scalar(tried, &[]).await, "1");
    assert_eq!(fx.bridge.dispatch().await.unwrap().enqueued, 28);
    let rest = fx.bridge.jobs.take();
    assert!(rest.iter().all(|r| sent.iter().all(|s| s.job != r.job)));
    assert_eq!(fx.bridge.dispatch().await.unwrap().enqueued, 0);

    let stats = fx.bridge.catalog.outbox_stats().await.unwrap();
    assert_eq!(stats.dead, 1);
}

#[tokio::test]
async fn dispatch_reports_the_backbones_under_full_reads() {
    use velmora_bridge::config::VerifyMode;
    let mut fx = Fx::new().await;
    let now = fx.clock.now();
    for (backbone, secs) in [("bb0", 3_600), ("gone", 3_600), ("bb0", 60)] {
        let raised = VerifyEscalation {
            backbone: backbone.to_string(),
            until: now.plus_secs(secs),
            raised_at: now,
            extent_id: ExtentId::mint([9; 13]),
            result: VerifyResult::Corrupt,
        };
        fx.bridge.catalog.escalate_verify(&raised, 1).await.unwrap();
    }
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.verify_escalated, Vec::<String>::new());

    fx.bridge.cfg.verify.mode = VerifyMode::Light;
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.verify_escalated, ["bb0"]);
    fx.clock.advance_secs(3_601);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.verify_escalated, Vec::<String>::new());
}

#[tokio::test]
async fn dispatch_does_no_blob_or_nntp_io() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    fx.put(&bucket, "k", b"one").await;
    let o = fx.put(&bucket, "k", b"two").await;
    let before = fx.dump().await;
    let slots = "SELECT COUNT(*) FROM provider_permits";
    assert_eq!(fx.scalar(slots, &[]).await, "0");

    fx.forbid_io.set(true);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(
        report,
        DispatchReport {
            enqueued: 1,
            gc_enqueued: true,
            evict_enqueued: false,
            hot_ctl: None,
            buried: 0,
            permits_seeded: true,
            redriven: 0,
            redrive_failed: false,
            evict_failed: false,
            rolled_back: false,
            write_fence: false,
            stamp_failed: false,
            sweeps_enqueued: 0,
            sweep_failed: false,
            release_paused: false,
            mark_failed: false,
            plans_packed: 0,
            pack_failed: false,
            resend_post_secs: RESEND_SECS,
            resend_verify_secs: RESEND_SECS,
            verify_escalated: Vec::new(),
            recount_rows: 0,
            recount_drift: None,
            recount_failed: false,
            scrub_enqueued: false,
            scrub_failed: false,
        }
    );
    let sent: Vec<Job> = fx.bridge.jobs.take().into_iter().map(|s| s.job).collect();
    assert_eq!(
        sent,
        vec![o.job(OutboxStage::Post), Job::Gc { v: JOB_VERSION }]
    );
    assert_eq!(fx.outbox(&o, "sent_at").await, fx.clock.now().0.to_string());
    fx.unmark().await;
    assert_eq!(
        fx.dump().await,
        before,
        "the dispatcher only reads, sends and marks what it sent"
    );
    assert_eq!(fx.scalar(slots, &[]).await, "2", "one slot per connection");
    assert_eq!(fx.bridge.budget.peak(), 0);
}

#[tokio::test]
async fn gc_off_deletes_nothing() {
    let fx = Fx::with(GcMode::Off, Maintenance::Off).await;
    let bucket = fx.bucket("scratch", true).await;
    let old = fx.put(&bucket, "k", b"one").await;
    fx.put(&bucket, "k", b"two").await;
    let before = fx.dump().await;
    let due = fx
        .bridge
        .catalog
        .gc_due(fx.clock.now(), 50, true)
        .await
        .unwrap();
    assert_eq!(due.len(), 2, "the overwrite queued GC rows");

    let report = fx.bridge.dispatch().await.unwrap();
    assert!(!report.gc_enqueued);
    assert!(fx
        .bridge
        .jobs
        .take()
        .iter()
        .all(|s| s.job != Job::Gc { v: JOB_VERSION }));

    fx.unmark().await;

    fx.forbid_io.set(true);
    assert_eq!(
        fx.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.dump().await, before);
    assert!(fx.has_safety(&old) && fx.has_cache(&old));
    assert!(fx.bridge.jobs.sent().is_empty());
}

#[tokio::test]
async fn gc_disposable_skips_real_buckets() {
    let fx = Fx::new().await;
    let scratch = fx.bucket("scratch", true).await;
    let real = fx.bucket("real", false).await;
    let scratch_old = fx.put(&scratch, "k", b"one").await;
    let scratch_new = fx.put(&scratch, "k", b"two").await;
    let real_old = fx.put(&real, "k", b"one").await;
    let real_new = fx.put(&real, "k", b"two").await;
    let untouched = fx.put(&scratch, "other", b"three").await;

    assert!(fx.bridge.dispatch().await.unwrap().gc_enqueued);
    fx.bridge.jobs.take();
    assert_eq!(
        fx.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );

    assert!(!fx.has_safety(&scratch_old) && !fx.has_cache(&scratch_old));
    for kept in [&scratch_new, &real_old, &real_new, &untouched] {
        assert!(fx.has_safety(kept) && fx.has_cache(kept));
    }
    assert_eq!(fx.extent(&scratch_old, "safety_state").await, "deleted");
    assert_eq!(fx.extent(&real_old, "safety_state").await, "held");
    assert_eq!(fx.gc_done(&scratch_old).await, "2");
    assert_eq!(fx.gc_done(&real_old).await, "0");

    assert_eq!(
        fx.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert!(fx.has_safety(&real_old) && fx.has_cache(&real_old));
    assert_eq!(fx.gc_done(&real_old).await, "0");
    assert!(!fx.bridge.dispatch().await.unwrap().gc_enqueued);
}

#[tokio::test]
async fn gc_job_caps_actions() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let mut old = Vec::new();
    for i in 0..30 {
        let key = format!("k{i}");
        old.push(fx.put(&bucket, &key, b"one").await);
        fx.put(&bucket, &key, b"two").await;
    }
    let done = "SELECT COUNT(*) FROM gc WHERE done_at IS NOT NULL";
    let blobs = |fx: &Fx| {
        old.iter()
            .map(|o| usize::from(fx.has_safety(o)) + usize::from(fx.has_cache(o)))
            .sum::<usize>()
    };
    assert_eq!(blobs(&fx), 60);

    assert_eq!(
        fx.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.scalar(done, &[]).await, GC_BATCH.to_string());
    assert_eq!(blobs(&fx), 60 - GC_BATCH as usize);
    let sent = fx.bridge.jobs.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].job, Job::Gc { v: JOB_VERSION });

    assert_eq!(
        fx.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert_eq!(fx.scalar(done, &[]).await, "60");
    assert_eq!(blobs(&fx), 0);
    assert!(
        fx.bridge.jobs.sent().is_empty(),
        "nothing left: no re-enqueue"
    );
    assert_eq!(fx.bridge.safety.inner.keys().len(), 30);
    assert_eq!(fx.bridge.cache.inner.keys().len(), 30);
}

#[tokio::test]
async fn gc_failing_row_does_not_block_the_batch() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let mut old = Vec::new();
    for i in 0..3 {
        let key = format!("k{i}");
        old.push(fx.put(&bucket, &key, b"one").await);
        fx.put(&bucket, &key, b"two").await;
    }
    let open = "SELECT COUNT(*) FROM gc WHERE done_at IS NULL AND action LIKE 'delete_%'";
    assert_eq!(fx.scalar(open, &[]).await, "6");
    let stuck = old[0].extent.cache_key();
    *fx.bridge.cache.broken.borrow_mut() = Some(stuck.clone());

    let gc = Job::Gc { v: JOB_VERSION };
    assert!(matches!(
        fx.bridge.run_job(&gc).await,
        JobOutcome::Retry { .. }
    ));
    assert_eq!(fx.scalar(open, &[]).await, "1");
    assert!(fx.has_cache(&old[0]) && !fx.has_safety(&old[0]));
    for o in &old[1..] {
        assert!(!fx.has_cache(o) && !fx.has_safety(o));
    }

    *fx.bridge.cache.broken.borrow_mut() = None;
    assert_eq!(fx.bridge.run_job(&gc).await, JobOutcome::Ack);
    assert_eq!(fx.scalar(open, &[]).await, "0");
    assert!(!fx.has_cache(&old[0]));
}

#[tokio::test]
async fn dispatch_redrives_done_extents_when_a_backbone_is_added() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.required_backbones = 2;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert!(fx.has_safety(&o));

    fx.clock.advance_secs(300);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!((report.redriven, report.enqueued), (0, 0));
    assert!(report.release_paused);
    assert!(fx.bridge.cfg.release_paused().is_some());
    assert_eq!(fx.outbox(&o, "stage").await, "done");

    let mut config = ServerConfig::for_test();
    config.articles = Vec::new();
    config.missing_ids.clear();
    config.users.insert(
        USER.to_string(),
        UserConfig {
            password: PASS.to_string(),
            max_connections: 2,
        },
    );
    let second = TestNntpServer::spawn(config).await;
    let peer = |server: &TestNntpServer| {
        let addr = server.addr();
        nntp_support::nntp_config(
            &addr.ip().to_string(),
            addr.port(),
            "otheruser",
            "otherpass",
        )
    };
    let mut src = nntp_support::dial(&peer(&fx.server)).await.unwrap();
    let mut dst = nntp_support::dial(&peer(&second)).await.unwrap();
    for row in fx.bridge.catalog.articles(&o.extent).await.unwrap() {
        let mut article = Vec::new();
        src.article_to(&row.message_id, &mut article).await.unwrap();
        dst.post_article(&row.message_id, &article).await.unwrap();
    }
    src.quit().await;
    dst.quit().await;
    let mut p1 = fx.bridge.cfg.providers[0].clone();
    p1.id = "p1".to_string();
    p1.port = second.addr().port();
    p1.backbone = "bb1".to_string();
    p1.post = false;
    fx.bridge.cfg.providers.push(p1);

    fx.bridge.cfg.providers[1].release = false;
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!((report.redriven, report.enqueued), (0, 0));
    assert!(report.release_paused);
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    fx.bridge.cfg.providers[1].release = true;
    fx.bridge
        .catalog
        .set_evict_rule_seen(&fx.bridge.rule_fingerprint())
        .await
        .unwrap();

    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!((report.redriven, report.enqueued), (1, 1));
    assert!(!report.release_paused);
    let sent: Vec<Job> = fx.bridge.jobs.sent().into_iter().map(|s| s.job).collect();
    assert!(sent.contains(&o.job(OutboxStage::Verify)), "{sent:?}");
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert!(fx.has_safety(&o));
    let status = fx.bridge.catalog.backbone_status(&o.extent).await.unwrap();
    assert_eq!(status.iter().filter(|s| s.counts).count(), 2);
    let kinds: Vec<_> = status
        .iter()
        .map(|s| (s.backbone.as_str(), s.kind))
        .collect();
    assert!(kinds.contains(&("bb1", VerifyKind::Stat)), "{kinds:?}");
    let full = fx.bridge.catalog.body_checks(&o.extent).await.unwrap();
    let full: Vec<_> = full.iter().filter(|b| b.counts).collect();
    assert_eq!(full.len(), 1, "{kinds:?}");
    assert_eq!(full[0].kind, VerifyKind::Body);
    assert_eq!(fx.server.posted_count().await, 3);

    fx.clock.advance_secs(300);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!((report.redriven, report.enqueued), (0, 0));
}

async fn empty_server() -> TestNntpServer {
    let mut config = ServerConfig::for_test();
    config.articles = Vec::new();
    config.missing_ids.clear();
    config.users.insert(
        USER.to_string(),
        UserConfig {
            password: PASS.to_string(),
            max_connections: 2,
        },
    );
    TestNntpServer::spawn(config).await
}

#[tokio::test]
async fn release_with_a_backbone_that_never_has_the_extent() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.required_backbones = 2;
    let mut p1 = fx.bridge.cfg.providers[0].clone();
    p1.id = "p1".to_string();
    p1.backbone = "bb1".to_string();
    p1.post = false;
    let third = empty_server().await;
    let mut p2 = p1.clone();
    p2.id = "p2".to_string();
    p2.backbone = "bb2".to_string();
    p2.port = third.addr().port();
    fx.bridge.cfg.providers.extend([p1, p2]);
    fx.bridge
        .catalog
        .set_evict_rule_seen(&fx.bridge.rule_fingerprint())
        .await
        .unwrap();

    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    let runs = fx.pump().await;
    assert!(runs <= 12, "{runs} deliveries");

    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert!(fx.has_safety(&o));
    let evidence = fx.extent(&o, "release_evidence").await;
    let evidence: serde_json::Value = serde_json::from_str(&evidence).unwrap();
    let evidence: Vec<_> = evidence
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["backbone"].as_str().unwrap(), e["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(
        evidence,
        [("bb0", "stat"), ("bb1", "stat"), ("bb0", "body")]
    );
    let status = fx.bridge.catalog.backbone_status(&o.extent).await.unwrap();
    let of = |b: &str| status.iter().find(|s| s.backbone == b).unwrap();
    assert!(of("bb0").counts && of("bb1").counts);
    assert!(!of("bb2").counts);
    assert_eq!(of("bb2").result, VerifyResult::Missing);
    assert_eq!(third.posted_count().await, 0);

    fx.clock.advance_secs(300);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!((report.redriven, report.enqueued), (0, 0));
    assert_eq!(fx.pump().await, 0);
    assert_eq!(fx.outbox(&o, "stage").await, "done");
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_survives_a_failed_redrive() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    fx.make_due(&o).await;
    fx.sql.fixture_script("DROP TABLE scan_cursors").unwrap();

    let report = fx.bridge.dispatch().await.unwrap();
    assert!(report.redrive_failed);
    assert_eq!((report.redriven, report.enqueued), (0, 1));
    assert_eq!(fx.bridge.jobs.sent()[0].job, o.job(OutboxStage::Post));
}

impl Fx {
    async fn cancelled_under_a_copy(&self, bucket: &Bucket, from: &str, key: &str, o: &Obj) {
        let cat = &self.bridge.catalog;
        let (source, _) = cat.live_object(&bucket.id, from).await.unwrap().unwrap();
        let now = self.clock.now();
        let generation = GenerationRow {
            id: recovery::id_after(now, Some(&source.id), self.next()),
            key: key.to_owned(),
            created_at: now,
            ..source.clone()
        };
        let copy = CopyGeneration {
            generation,
            source: source.id,
            source_key: from.to_owned(),
            now,
        };
        assert_eq!(cat.publish_copy(&copy).await.unwrap(), Guard::Applied(()));
        cat.delete_now(&bucket.id, from, now).await.unwrap();
        assert_eq!(self.outbox(o, "stage").await, "post");
        let sql = "UPDATE outbox SET stage = 'cancelled' WHERE extent_id = ?1";
        self.sql
            .fixture_exec(sql, &[text(o.extent.as_str())])
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_revives_a_cancelled_posting_under_a_live_copy() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    fx.cancelled_under_a_copy(&bucket, "k", "copy", &o).await;

    let report = fx.bridge.dispatch().await.unwrap();
    assert!(!report.redrive_failed);
    assert_eq!((report.redriven, report.enqueued), (1, 1));
    assert_eq!(fx.outbox(&o, "stage").await, "post");
    assert_eq!(fx.bridge.jobs.sent()[0].job, o.job(OutboxStage::Post));

    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.redriven, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn dispatch_survives_a_failed_revival() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    fx.cancelled_under_a_copy(&bucket, "k", "copy", &o).await;
    let due = fx.put(&bucket, "due", &plaintext()).await;
    fx.make_due(&due).await;
    fx.sql
        .fixture_script(fx.sql.fixture(
            "CREATE TRIGGER no_revive BEFORE UPDATE OF stage ON outbox \
         WHEN OLD.stage = 'cancelled' BEGIN SELECT RAISE(ABORT, 'down'); END",
            "CREATE FUNCTION refuse_revival() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'fixture revival refused' USING ERRCODE = 'VL001'; END $$; \
         CREATE TRIGGER no_revive BEFORE UPDATE OF stage ON outbox FOR EACH ROW \
         WHEN (OLD.stage = 'cancelled') EXECUTE FUNCTION refuse_revival();",
        ))
        .unwrap();

    let report = fx.bridge.dispatch().await.unwrap();
    assert!(report.redrive_failed);
    assert_eq!(report.enqueued, 1);
    assert_eq!(fx.bridge.jobs.sent()[0].job, due.job(OutboxStage::Post));
    assert_eq!(fx.outbox(&o, "stage").await, "cancelled");
}

const DAY_SECS: u32 = 86_400;
const TICK_SECS: u32 = 300;
const SUBREQUEST_LIMIT: u32 = 1000;
const QUEUES_MOST: u32 = 16;

impl Fx {
    async fn pump_to(&self, queue: &mut Vec<(UnixMs, Job)>, until: UnixMs) -> u32 {
        let mut runs = 0;
        loop {
            let now = self.clock.now();
            for sent in self.bridge.jobs.take() {
                queue.push((now.plus_secs(sent.delay_secs), sent.job));
            }
            queue.sort_by_key(|(due, _)| *due);
            if queue.first().is_none_or(|(due, _)| *due > until) {
                if until > self.clock.now() {
                    self.clock.set(until);
                }
                return runs;
            }
            let (due, job) = queue.remove(0);
            if due > self.clock.now() {
                self.clock.set(due);
            }
            runs += 1;
            assert!(runs < 2000, "the queue does not drain");
            if let JobOutcome::Retry { delay_secs } = self.bridge.run_job(&job).await {
                queue.push((self.clock.now().plus_secs(delay_secs), job));
            }
        }
    }

    /// The calls to other services made so far, as the platform counts
    /// them for one invocation: catalogue calls, blob store calls, and
    /// for every queue call one per queue it may reach.
    fn calls(&self) -> u32 {
        let blobs = self.bridge.safety.calls.get() + self.bridge.cache.calls.get();
        self.bridge.catalog.sql.calls.get() + blobs + self.bridge.jobs.calls() * QUEUES_MOST
    }

    async fn tick(&self) -> (Vec<Job>, u32) {
        let before = self.calls();
        let report = self.bridge.dispatch().await.unwrap();
        let calls = self.calls() - before;
        let jobs: Vec<Job> = self
            .bridge
            .jobs
            .take()
            .into_iter()
            .map(|sent| sent.job)
            .filter(|job| matches!(job, Job::Extent { .. }))
            .collect();
        assert_eq!(report.enqueued as usize, jobs.len());
        assert!(!report.mark_failed);
        (jobs, calls)
    }

    async fn count(&self, sql: &str) -> usize {
        self.scalar(sql, &[]).await.parse().unwrap()
    }
}

impl Obj {
    fn wake(&self, stage: OutboxStage, at: UnixMs) -> Job {
        Job::Wake {
            v: JOB_VERSION,
            extent: self.extent.clone(),
            generation: self.generation.clone(),
            stage,
            at,
            additional_extents: Vec::new(),
        }
    }
}

#[tokio::test]
async fn release_wakes_itself_after_the_minimum_age() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.safety_min_age_secs = DAY_SECS;
    let bucket = fx.bucket("scratch", true).await;
    let mut objects = Vec::new();
    for i in 0..20 {
        let o = fx.put(&bucket, &format!("k{i}"), b"tiny").await;
        fx.bridge
            .jobs
            .send(&o.job(OutboxStage::Post), 0)
            .await
            .unwrap();
        objects.push(o);
    }
    let n = objects.len();
    let due = T0.plus_secs(DAY_SECS);
    let verified = T0.plus_secs(VERIFY_DELAY_SECS);
    let released = "SELECT COUNT(*) FROM extents WHERE safety_state != 'held'";
    let waiting = format!(
        "SELECT COUNT(*) FROM outbox WHERE stage = 'release' AND next_at = {}",
        due.0
    );

    let mut queue = Vec::new();
    assert_eq!(fx.pump_to(&mut queue, verified).await as usize, 2 * n);
    assert_eq!(fx.count(&waiting).await, n);
    let first_hop = verified.plus_secs(MAX_QUEUE_DELAY_SECS);
    assert_eq!(queue.len(), n);
    for o in &objects {
        let wake = (first_hop, o.wake(OutboxStage::Release, due));
        assert!(queue.contains(&wake), "{queue:?}");
    }
    let attempts = "SELECT SUM(attempts) FROM outbox";
    let claims = fx.scalar(attempts, &[]).await;

    let sql_calls = fx.bridge.catalog.sql.calls.get();
    assert_eq!(fx.pump_to(&mut queue, due.plus_ms(-1)).await as usize, n);
    assert_eq!(fx.bridge.catalog.sql.calls.get(), sql_calls);
    assert_eq!(fx.scalar(attempts, &[]).await, claims);
    assert_eq!(queue.len(), n);
    for o in &objects {
        let wake = (due, o.wake(OutboxStage::Release, due));
        assert!(queue.contains(&wake), "{queue:?}");
    }
    for o in &objects {
        let early = fx.bridge.run_job(&o.job(OutboxStage::Release)).await;
        assert_eq!(early, JobOutcome::Ack);
    }
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(fx.count(released).await, 0);
    assert_eq!(fx.count(&waiting).await, n);

    assert_eq!(fx.pump_to(&mut queue, due).await as usize, n);
    assert!(queue.is_empty());
    for o in &objects {
        assert_eq!(fx.outbox(o, "stage").await, "done");
        assert_eq!(fx.extent(o, "safety_state").await, "released");
        assert_eq!(fx.extent(o, "released_at").await, due.0.to_string());
    }
    let marked = "SELECT COUNT(*) FROM outbox WHERE sent_at IS NOT NULL";
    assert_eq!(fx.count(marked).await, 0);
    assert_eq!(fx.tick().await.0, []);

    let before = fx.dump().await;
    for o in &objects {
        for job in [
            o.job(OutboxStage::Release),
            o.wake(OutboxStage::Release, due),
        ] {
            assert_eq!(fx.bridge.run_job(&job).await, JobOutcome::Ack);
        }
    }
    assert_eq!(fx.dump().await, before);
    assert!(fx.bridge.jobs.take().is_empty());
}

#[tokio::test]
async fn a_wake_up_cannot_release_early() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.safety_min_age_secs = DAY_SECS;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    let mut queue = Vec::new();
    fx.pump_to(&mut queue, T0.plus_secs(VERIFY_DELAY_SECS))
        .await;
    assert_eq!(fx.outbox(&o, "stage").await, "release");
    let before = fx.dump().await;

    let lying = o.wake(OutboxStage::Release, T0);
    assert_eq!(fx.bridge.run_job(&lying).await, JobOutcome::Ack);
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.extent(&o, "safety_state").await, "held");
    assert!(fx.bridge.jobs.take().is_empty());

    let far = o.wake(OutboxStage::Release, T0.plus_secs(30 * DAY_SECS));
    assert_eq!(fx.bridge.run_job(&far).await, JobOutcome::Ack);
    let sent = fx.bridge.jobs.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (&sent[0].job, sent[0].delay_secs),
        (&far, MAX_QUEUE_DELAY_SECS)
    );
    let mut other = far.clone();
    if let Job::Wake { v, .. } = &mut other {
        *v = JOB_VERSION + 1;
    }
    assert_eq!(fx.bridge.run_job(&other).await, JobOutcome::Ack);
    assert!(fx.bridge.jobs.take().is_empty());
    assert_eq!(fx.dump().await, before);
}

#[tokio::test]
async fn an_early_verify_envelope_is_forwarded_whole() {
    let fx = Fx::new().await;
    let wake = Job::Wake {
        v: JOB_VERSION,
        extent: ExtentId::mint([1; 13]),
        generation: GenerationId::mint(T0, [2; 8]),
        stage: OutboxStage::Verify,
        at: T0.plus_secs(30),
        additional_extents: vec![ExtentId::mint([3; 13])],
    };
    let calls = fx.bridge.catalog.sql.calls.get();
    assert_eq!(fx.bridge.run_job(&wake).await, JobOutcome::Ack);
    assert_eq!(fx.bridge.catalog.sql.calls.get(), calls);
    let sent = fx.bridge.jobs.take();
    assert_eq!(sent.len(), 1);
    assert_eq!((&sent[0].job, sent[0].delay_secs), (&wake, 30));
}

#[tokio::test]
async fn a_slow_group_member_flushes_its_verify_wake_before_retry() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let first = fx.put(&bucket, "slow", b"fixture").await;
    let wake = Job::Wake {
        v: JOB_VERSION,
        extent: first.extent.clone(),
        generation: first.generation.clone(),
        stage: OutboxStage::Post,
        at: T0,
        additional_extents: vec![ExtentId::mint([3; 13])],
    };
    let attempts = Cell::new(0);
    let outcome = fx
        .bridge
        .deliver_job(&wake, T0, |job, wakes| {
            let fx = &fx;
            let attempts = &attempts;
            async move {
                attempts.set(attempts.get() + 1);
                let outcome = fx.bridge.run_attempt(&job, wakes.as_deref()).await;
                fx.clock
                    .advance_ms(velmora_bridge::jobtable::JOB_GROUP_START_MS);
                outcome
            }
        })
        .await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }));
    assert_eq!(attempts.get(), 1);
    assert_eq!(fx.outbox(&first, "stage").await, "verify");
    let sent = fx.bridge.jobs.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].job, first.job(OutboxStage::Verify));
    assert_eq!(sent[0].delay_secs, 0);
}

#[tokio::test]
async fn dispatch_keeps_pace_with_5000_due_releases() {
    const EXTENTS: usize = 5000;
    let mut fx = Fx::new().await;
    fx.bridge.cfg.safety_min_age_secs = DAY_SECS;
    let bucket = fx.bucket("scratch", true).await;
    for i in 0..EXTENTS {
        fx.put(&bucket, &format!("k{i}"), b"tiny").await;
    }
    let due = T0.plus_secs(DAY_SECS);
    fx.sql
        .fixture_exec(
            "UPDATE outbox SET stage = 'release', next_at = ?1",
            &[SqlValue::Int(due.0)],
        )
        .await
        .unwrap();

    fx.clock.set(due.plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);

    fx.clock.set(due);
    let mut per_tick = Vec::new();
    let mut most_calls = 0;
    let mut seen = std::collections::HashSet::new();
    loop {
        let (jobs, calls) = fx.tick().await;
        most_calls = most_calls.max(calls);
        for job in &jobs {
            let Job::Extent { extent, stage, .. } = job else {
                unreachable!()
            };
            assert_eq!(*stage, OutboxStage::Release);
            assert!(seen.insert(extent.clone()), "{extent:?} sent twice");
        }
        per_tick.push(jobs.len());
        if jobs.is_empty() {
            break;
        }
        fx.clock.advance_secs(TICK_SECS);
    }
    let limit = DISPATCH_LIMIT as usize;
    assert_eq!(per_tick, [limit, limit, EXTENTS - 2 * limit, 0]);
    assert_eq!(seen.len(), EXTENTS);
    let drained_after_secs = (per_tick.len() as u32 - 2) * TICK_SECS;
    assert_eq!(drained_after_secs, 600);
    let marked = "SELECT COUNT(*) FROM outbox WHERE sent_at IS NOT NULL";
    assert_eq!(fx.count(marked).await, EXTENTS);

    assert_eq!(DISPATCH_LIMIT, DISPATCH_BATCH * DISPATCH_BATCHES);
    assert!(most_calls >= DISPATCH_BATCHES * (1 + QUEUES_MOST));
    assert!(most_calls <= SUBREQUEST_LIMIT / 2, "{most_calls} calls");

    let per_day = u64::from(DISPATCH_LIMIT) * u64::from(DAY_SECS / TICK_SECS);
    assert_eq!(per_day, 576_000);
    assert!(per_day >= 2 * 225_000);
    println!(
        "release dispatch: {per_tick:?} jobs per run, {EXTENTS} extents sent within \
         {drained_after_secs} s of the first run, at most {most_calls} calls per run, \
         {per_day} extents per day"
    );

    fx.clock.set(due.plus_secs(RESEND_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(due.plus_secs(RESEND_SECS));
    assert_eq!(fx.tick().await.0.len(), limit);
    assert_eq!(fx.tick().await.0, []);
}

#[tokio::test]
async fn dispatch_sends_a_due_row_once() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let moved = fx.put(&bucket, "moved", b"tiny").await;
    let crashed = fx.put(&bucket, "crashed", b"tiny").await;
    let lost = fx.put(&bucket, "lost", b"tiny").await;
    let post = |o: &Obj| o.job(OutboxStage::Post);
    let at = |secs: u32| T0.plus_secs(secs);
    let mut every_job = Vec::new();

    let (jobs, _) = fx.tick().await;
    assert_eq!(jobs, [post(&moved), post(&crashed), post(&lost)]);
    every_job.extend(jobs);
    fx.clock.set(at(300));
    assert_eq!(fx.tick().await.0, []);

    fx.bridge.jobs.fail_after(Some(0));
    assert_eq!(fx.bridge.run_job(&post(&moved)).await, JobOutcome::Ack);
    fx.bridge.jobs.fail_after(None);
    assert_eq!(fx.outbox(&moved, "stage").await, "verify");
    assert_eq!(fx.outbox(&moved, "sent_at").await, "NULL");
    let claim = fx
        .bridge
        .catalog
        .claim(
            &crashed.extent,
            &crashed.generation,
            OutboxStage::Post,
            "w",
            at(300),
        )
        .await
        .unwrap();
    assert!(claim.is_some());

    fx.clock.set(at(600));
    let (jobs, _) = fx.tick().await;
    assert_eq!(jobs, [moved.job(OutboxStage::Verify)]);
    every_job.extend(jobs);
    fx.clock.set(at(300 + LEASE_SECS));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(at(300 + LEASE_SECS + 1));
    let (jobs, _) = fx.tick().await;
    assert_eq!(jobs, [post(&crashed)]);
    every_job.extend(jobs);
    fx.clock.set(at(RESEND_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(at(RESEND_SECS));
    let (jobs, _) = fx.tick().await;
    assert_eq!(jobs, [post(&lost)]);
    every_job.extend(jobs);

    for job in every_job.iter().chain(&every_job) {
        fx.bridge.jobs.send(job, 0).await.unwrap();
    }
    fx.pump().await;
    for o in [&moved, &crashed, &lost] {
        assert_eq!(fx.outbox(o, "stage").await, "done");
        assert_eq!(fx.extent(o, "safety_state").await, "released");
    }
    assert_eq!(fx.server.posted_count().await, 3, "one article each, once");
    let passes = "SELECT COUNT(*) FROM extents WHERE release_evidence IS NOT NULL";
    assert_eq!(fx.count(passes).await, 3);
    let before = fx.dump().await;
    for o in [&moved, &crashed, &lost] {
        for stage in [OutboxStage::Post, OutboxStage::Verify, OutboxStage::Release] {
            assert_eq!(fx.bridge.run_job(&o.job(stage)).await, JobOutcome::Ack);
        }
    }
    assert_eq!(fx.dump().await, before);
    assert_eq!(fx.tick().await.0, []);
}

fn post_backlog(fx: &Fx, post: Oldest) {
    fx.bridge.jobs.set_backlog(Backlog {
        post,
        verify: Oldest::Unknown,
    });
}

async fn count_outbox_writes(fx: &Fx) {
    fx.sql.fixture_script(fx.sql.fixture(
        "CREATE TABLE outbox_writes (n INTEGER NOT NULL); INSERT INTO outbox_writes VALUES (0); \
         CREATE TRIGGER outbox_written AFTER UPDATE ON outbox BEGIN UPDATE outbox_writes SET n = n + 1; END;",
        "CREATE TABLE outbox_writes (n BIGINT NOT NULL); INSERT INTO outbox_writes VALUES (0); \
         CREATE FUNCTION count_outbox_write() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN UPDATE outbox_writes SET n = n + 1; RETURN NULL; END $$; \
         CREATE TRIGGER outbox_written AFTER UPDATE ON outbox FOR EACH ROW EXECUTE FUNCTION count_outbox_write();",
    )).unwrap();
}

async fn outbox_writes(fx: &Fx) -> usize {
    fx.count("SELECT n FROM outbox_writes").await
}

async fn old_tick(fx: &Fx) -> Vec<Job> {
    let now = fx.clock.now();
    let fixed = Resend::after(RESEND_SECS);
    let catalog = &fx.bridge.catalog;
    let due = catalog.due(now, fixed, DISPATCH_LIMIT).await.unwrap();
    let ids: Vec<ExtentId> = due.iter().map(|row| row.extent_id.clone()).collect();
    catalog.mark_sent(&ids, now).await.unwrap();
    due.into_iter()
        .map(|row| Job::Extent {
            v: JOB_VERSION,
            extent: row.extent_id,
            generation: row.generation_id,
            stage: row.stage,
        })
        .collect()
}

#[test]
fn the_resend_wait_is_the_age_of_the_oldest_message_within_its_bounds() {
    let now = T0;
    let ago = |secs: u32| Oldest::At(now.plus_ms(-i64::from(secs) * 1000));
    assert_eq!(resend_secs(now, Oldest::Unknown), RESEND_SECS);
    assert_eq!(resend_secs(now, Oldest::Empty), RESEND_SECS);
    assert_eq!(resend_secs(now, ago(0)), RESEND_SECS);
    assert_eq!(
        resend_secs(now, ago(RESEND_SECS - RESEND_SLACK_SECS)),
        RESEND_SECS
    );
    assert_eq!(
        resend_secs(now, ago(RESEND_SECS - RESEND_SLACK_SECS + 1)),
        RESEND_SECS + 1
    );
    assert_eq!(
        resend_secs(now, ago(7 * 3600)),
        7 * 3600 + RESEND_SLACK_SECS
    );
    let part = Oldest::At(now.plus_ms(-7_200_001));
    assert_eq!(resend_secs(now, part), 7201 + RESEND_SLACK_SECS);
    assert_eq!(
        resend_secs(now, ago(RESEND_MAX_SECS - RESEND_SLACK_SECS)),
        RESEND_MAX_SECS
    );
    assert_eq!(resend_secs(now, ago(3 * DAY_SECS)), RESEND_MAX_SECS);
    assert_eq!(
        resend_secs(now, ago(QUEUE_RETENTION_MAX_SECS)),
        RESEND_MAX_SECS
    );
    assert_eq!(
        resend_secs(now, ago(QUEUE_RETENTION_MAX_SECS + 1)),
        RESEND_SECS
    );
    assert_eq!(resend_secs(now, ago(30 * DAY_SECS)), RESEND_SECS);
    let in_secs = UnixMs(now.0 / 1000);
    for at in [UnixMs(0), UnixMs(1), in_secs, UnixMs(i64::MIN), UnixMs(-1)] {
        assert_eq!(resend_secs(now, Oldest::At(at)), RESEND_SECS, "{at:?}");
    }
    for at in [now.plus_ms(1), now.plus_secs(DAY_SECS), UnixMs(i64::MAX)] {
        assert_eq!(resend_secs(now, Oldest::At(at)), RESEND_SECS, "{at:?}");
    }
    let far = resend_secs(UnixMs(i64::MAX), Oldest::At(UnixMs(i64::MIN)));
    assert_eq!(far, RESEND_SECS);
    const { assert!(RESEND_SLACK_SECS >= 2 * TICK_SECS) };
    const { assert!(RESEND_SECS < RESEND_MAX_SECS) };
}

#[tokio::test]
async fn a_slow_queue_gets_no_second_message() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let a = fx.put(&bucket, "a", b"tiny").await;
    let b = fx.put(&bucket, "b", b"tiny").await;
    let oldest = T0.plus_ms(-7_200_000);
    post_backlog(&fx, Oldest::At(oldest));
    let (jobs, _) = fx.tick().await;
    assert_eq!(jobs, [a.job(OutboxStage::Post), b.job(OutboxStage::Post)]);
    let report = fx.bridge.dispatch().await.unwrap();
    assert_eq!(report.resend_post_secs, 7200 + RESEND_SLACK_SECS);
    assert_eq!(report.resend_verify_secs, RESEND_SECS);
    let outbox = fx.dump().await;

    count_outbox_writes(&fx).await;
    let mut at = TICK_SECS;
    while at < RESEND_MAX_SECS {
        fx.clock.set(T0.plus_secs(at));
        assert_eq!(fx.tick().await.0, [], "sent again after {at} s");
        at += TICK_SECS;
    }
    assert_eq!(outbox_writes(&fx).await, 0);
    fx.clock.set(T0.plus_secs(RESEND_MAX_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(outbox_writes(&fx).await, 0);
    assert_eq!(fx.dump().await, outbox);
    assert_eq!(fx.outbox(&a, "sent_at").await, T0.0.to_string());
    fx.clock.set(T0.plus_secs(RESEND_MAX_SECS));
    assert_eq!(fx.tick().await.0.len(), 2);
    assert_eq!(outbox_writes(&fx).await, 2);

    for o in [&a, &b] {
        fx.bridge
            .jobs
            .send(&o.job(OutboxStage::Post), 0)
            .await
            .unwrap();
    }
    fx.pump().await;
    for o in [&a, &b] {
        assert_eq!(fx.outbox(o, "stage").await, "done");
    }
    assert_eq!(fx.server.posted_count().await, 2, "one article each, once");
}

#[tokio::test]
async fn a_lost_message_is_sent_again_within_the_bound() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    let post = o.job(OutboxStage::Post);
    let slack_ms = i64::from(RESEND_SLACK_SECS) * 1000;
    let at = |secs: u32| T0.plus_secs(secs);

    post_backlog(&fx, Oldest::At(T0.plus_ms(-3 * 3_600_000)));
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));

    fx.clock.set(at(7200));
    post_backlog(&fx, Oldest::At(T0));
    assert_eq!(fx.tick().await.0, []);
    post_backlog(&fx, Oldest::At(T0.plus_ms(slack_ms - 1)));
    assert_eq!(fx.tick().await.0, []);
    post_backlog(&fx, Oldest::At(T0.plus_ms(slack_ms)));
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));
    assert_eq!(fx.outbox(&o, "sent_at").await, at(7200).0.to_string());
    assert_eq!(fx.tick().await.0, []);

    post_backlog(&fx, Oldest::At(T0.plus_ms(-3 * 3_600_000)));
    fx.clock.set(at(7200 + RESEND_MAX_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(at(7200 + RESEND_MAX_SECS));
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));

    let third = fx.clock.now();
    post_backlog(&fx, Oldest::Empty);
    fx.clock.set(third.plus_secs(RESEND_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(third.plus_secs(RESEND_SECS));
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));

    for _ in 0..2 {
        fx.bridge.jobs.send(&post, 0).await.unwrap();
    }
    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.server.posted_count().await, 1);
}

#[tokio::test]
async fn each_kind_of_queue_has_its_own_wait() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let posting = fx.put(&bucket, "posting", b"tiny").await;
    let verifying = fx.put(&bucket, "verifying", b"tiny").await;
    fx.bridge.jobs.fail_after(Some(0));
    let posted = fx.bridge.run_job(&verifying.job(OutboxStage::Post)).await;
    fx.bridge.jobs.fail_after(None);
    assert_eq!(posted, JobOutcome::Ack);
    assert_eq!(fx.outbox(&verifying, "stage").await, "verify");
    let due = UnixMs(fx.outbox(&verifying, "next_at").await.parse().unwrap());
    fx.clock.set(due);
    fx.bridge.jobs.set_backlog(Backlog {
        post: Oldest::At(due.plus_ms(-5 * 3_600_000)),
        verify: Oldest::At(due.plus_ms(-1000)),
    });
    let (jobs, _) = fx.tick().await;
    let verify = verifying.job(OutboxStage::Verify);
    assert_eq!(jobs, [posting.job(OutboxStage::Post), verify.clone()]);

    fx.clock.set(due.plus_secs(RESEND_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(due.plus_secs(RESEND_SECS));
    fx.bridge.jobs.set_backlog(Backlog {
        post: Oldest::At(due.plus_ms(-5 * 3_600_000)),
        verify: Oldest::At(due.plus_secs(RESEND_SECS).plus_ms(-1000)),
    });
    assert_eq!(fx.tick().await.0, [verify]);
}

#[tokio::test]
async fn old_and_new_dispatchers_share_the_mark() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    let post = o.job(OutboxStage::Post);
    let at = |secs: u32| T0.plus_secs(secs);
    let behind = Oldest::At(T0.plus_ms(-2 * 3_600_000));
    let mut copies = 0;

    post_backlog(&fx, behind);
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));
    copies += 1;
    fx.clock.set(at(TICK_SECS));
    assert_eq!(old_tick(&fx).await, []);

    fx.clock.set(at(RESEND_SECS));
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(old_tick(&fx).await, std::slice::from_ref(&post));
    copies += 1;
    assert_eq!(
        fx.outbox(&o, "sent_at").await,
        at(RESEND_SECS).0.to_string()
    );
    fx.clock.set(at(2 * RESEND_SECS - 1));
    assert_eq!(fx.tick().await.0, []);

    fx.clock.set(at(2 * RESEND_SECS));
    post_backlog(&fx, Oldest::Unknown);
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));
    copies += 1;
    post_backlog(&fx, behind);
    fx.clock.set(at(3 * RESEND_SECS));
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(old_tick(&fx).await, std::slice::from_ref(&post));
    copies += 1;
    assert_eq!(fx.tick().await.0, []);

    let died_at = fx.clock.now();
    let catalog = &fx.bridge.catalog;
    let claim = catalog.claim(&o.extent, &o.generation, OutboxStage::Post, "w", died_at);
    assert!(claim.await.unwrap().is_some());
    assert_eq!(fx.outbox(&o, "sent_at").await, "NULL");
    fx.clock.set(died_at.plus_secs(LEASE_SECS));
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(old_tick(&fx).await, []);
    fx.clock.set(died_at.plus_secs(LEASE_SECS + 1));
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&post));
    copies += 1;

    assert_eq!(copies, 5);
    for _ in 0..copies {
        fx.bridge.jobs.send(&post, 0).await.unwrap();
    }
    fx.pump().await;
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert_eq!(fx.server.posted_count().await, 1);
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(old_tick(&fx).await, []);
}

#[tokio::test]
async fn a_resent_release_job_is_fenced() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.safety_min_age_secs = 60;
    let due = T0.plus_secs(60);
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    let mut queue = Vec::new();
    fx.pump_to(&mut queue, T0.plus_secs(VERIFY_DELAY_SECS))
        .await;
    assert_eq!(fx.outbox(&o, "stage").await, "release");
    let release = o.job(OutboxStage::Release);
    assert_eq!(queue, [(due, release.clone())]);
    fx.clock.set(due);

    let cat = &fx.bridge.catalog;
    let now = fx.clock.now();
    let first = cat
        .claim(&o.extent, &o.generation, OutboxStage::Release, "first", now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fx.tick().await.0, []);
    fx.clock.advance_secs(LEASE_SECS + 1);
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&release));
    assert_eq!(fx.bridge.run_job(&release).await, JobOutcome::Ack);
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    let evidence = fx.extent(&o, "release_evidence").await;
    let released_at = fx.extent(&o, "released_at").await;

    let later = fx.clock.now().plus_secs(1);
    assert!(!cat.renew(&first, later).await.unwrap());
    let counting = ["bb0".to_string()];
    let begun = cat.begin_release(&first, 1, &counting, "[]", later);
    assert_eq!(begun.await.unwrap(), Guard::Lost);
    assert!(!cat.finish_release(&first, later).await.unwrap());
    assert_eq!(fx.extent(&o, "release_evidence").await, evidence);
    assert_eq!(fx.extent(&o, "released_at").await, released_at);
    let before = fx.dump().await;
    assert_eq!(fx.pump_to(&mut queue, later).await, 1);
    assert_eq!(fx.dump().await, before);
}

#[tokio::test]
async fn a_wake_up_that_cannot_be_sent_on_is_retried() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    let before = fx.dump().await;
    let sql_calls = fx.bridge.catalog.sql.calls.get();

    fx.bridge.jobs.fail_after(Some(0));
    for (ahead, delay_secs) in [(90, 90), (30 * DAY_SECS, MAX_QUEUE_DELAY_SECS)] {
        let wake = o.wake(OutboxStage::Release, T0.plus_secs(ahead));
        let outcome = fx.bridge.run_job(&wake).await;
        assert_eq!(outcome, JobOutcome::Retry { delay_secs });
    }
    assert!(fx.bridge.jobs.take().is_empty());
    assert_eq!(fx.bridge.catalog.sql.calls.get(), sql_calls);
    assert_eq!(fx.dump().await, before);
}

#[tokio::test]
async fn a_dispatcher_run_ahead_of_the_wake_up_costs_nothing() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.safety_min_age_secs = DAY_SECS;
    let due = T0.plus_secs(DAY_SECS);
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    let mut queue = Vec::new();
    fx.pump_to(&mut queue, due.plus_ms(-1)).await;
    assert_eq!(queue, [(due, o.wake(OutboxStage::Release, due))]);

    assert_eq!(fx.outbox(&o, "sent_at").await, due.0.to_string());
    fx.clock.set(due);
    count_outbox_writes(&fx).await;
    assert_eq!(fx.tick().await.0, []);
    fx.clock.advance_secs(TICK_SECS);
    assert_eq!(fx.tick().await.0, []);
    assert_eq!(outbox_writes(&fx).await, 0);

    assert_eq!(fx.pump_to(&mut queue, fx.clock.now()).await, 1);
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.tick().await.0, []);
}

#[tokio::test]
async fn a_lost_wake_up_is_made_up_for_at_the_resend_timeout() {
    let mut fx = Fx::new().await;
    fx.bridge.cfg.safety_min_age_secs = DAY_SECS;
    let due = T0.plus_secs(DAY_SECS);
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    fx.bridge
        .jobs
        .send(&o.job(OutboxStage::Post), 0)
        .await
        .unwrap();
    let mut queue = Vec::new();
    fx.pump_to(&mut queue, due.plus_ms(-1)).await;
    assert_eq!(queue, [(due, o.wake(OutboxStage::Release, due))]);
    queue.clear();

    let release = o.job(OutboxStage::Release);
    fx.clock.set(due.plus_secs(RESEND_SECS).plus_ms(-1));
    assert_eq!(fx.tick().await.0, []);
    fx.clock.set(due.plus_secs(RESEND_SECS));
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&release));
    assert_eq!(fx.bridge.run_job(&release).await, JobOutcome::Ack);
    assert_eq!(fx.extent(&o, "safety_state").await, "released");
    assert_eq!(fx.outbox(&o, "stage").await, "done");
}

#[tokio::test]
async fn a_refused_hand_over_is_sent_by_the_next_dispatcher_run() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;

    fx.bridge.jobs.fail_after(Some(0));
    let post = o.job(OutboxStage::Post);
    assert_eq!(fx.bridge.run_job(&post).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&o, "stage").await, "verify");
    assert_eq!(fx.outbox(&o, "sent_at").await, "NULL");
    fx.bridge.jobs.fail_after(None);
    fx.clock
        .set(UnixMs(fx.outbox(&o, "next_at").await.parse().unwrap()));
    let verify = o.job(OutboxStage::Verify);
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&verify));

    fx.bridge.jobs.fail_after(Some(0));
    assert_eq!(fx.bridge.run_job(&verify).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&o, "stage").await, "release");
    assert_eq!(fx.outbox(&o, "sent_at").await, "NULL");
    fx.bridge.jobs.fail_after(None);
    fx.clock
        .set(UnixMs(fx.outbox(&o, "next_at").await.parse().unwrap()));
    let release = o.job(OutboxStage::Release);
    assert_eq!(fx.tick().await.0, std::slice::from_ref(&release));
    fx.clock.set(fx.clock.now().plus_ms(1));
    assert_eq!(fx.bridge.run_job(&release).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&o, "stage").await, "done");
    assert_eq!(fx.server.posted_count().await, 1);
}

#[tokio::test]
async fn a_refused_batch_leaves_the_rest_for_the_next_run() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let batch = DISPATCH_BATCH as usize;
    let total = 2 * batch + 50;
    for i in 0..total {
        fx.put(&bucket, &format!("k{i}"), b"tiny").await;
    }
    let marked = "SELECT COUNT(*) FROM outbox WHERE sent_at IS NOT NULL";

    fx.bridge.jobs.fail_after(Some(2));
    let failed = fx.bridge.dispatch().await;
    assert!(matches!(failed, Err(BridgeError::Queue(_))), "{failed:?}");
    let first: Vec<Job> = fx.bridge.jobs.take().into_iter().map(|s| s.job).collect();
    assert_eq!(first.len(), 2 * batch);
    assert_eq!(fx.count(marked).await, 2 * batch);
    let stats = fx.bridge.catalog.outbox_stats().await.unwrap();
    assert_eq!(stats.last_dispatch_at, None);
    let checked = "SELECT COUNT(*) FROM meta WHERE k = 'hot_checked_at'";
    assert_eq!(fx.count(checked).await, 1);

    fx.bridge.jobs.fail_after(None);
    let (rest, _) = fx.tick().await;
    assert_eq!(rest.len(), total - 2 * batch);
    assert!(rest.iter().all(|job| !first.contains(job)));
    let stats = fx.bridge.catalog.outbox_stats().await.unwrap();
    assert_eq!(stats.last_dispatch_at, Some(fx.clock.now()));
    assert_eq!(fx.tick().await.0, []);
}

#[tokio::test]
async fn dispatch_survives_a_failed_mark() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", b"tiny").await;
    fx.bridge.catalog.sql.no_marks.set(true);
    for _ in 0..2 {
        let report = fx.bridge.dispatch().await.unwrap();
        assert!(report.mark_failed);
        assert_eq!(report.enqueued, 1);
        assert_eq!(fx.bridge.jobs.take()[0].job, o.job(OutboxStage::Post));
    }
    let stats = fx.bridge.catalog.outbox_stats().await.unwrap();
    assert_eq!(stats.last_dispatch_at, Some(fx.clock.now()));
    fx.bridge.catalog.sql.no_marks.set(false);
    assert_eq!(fx.tick().await.0, [o.job(OutboxStage::Post)]);
    assert_eq!(fx.tick().await.0, []);
}

fn clock_sleeper(clock: &Rc<FixedClock>) -> velmora_bridge::ingress::Sleeper {
    let clock = Rc::clone(clock);
    Rc::new(move |ms| {
        clock.advance_ms(i64::from(ms));
        Box::pin(async {})
    })
}

async fn poll_until_charged<F: std::future::Future + Unpin>(job: &mut F, budget: &ByteBudget) {
    let charged = std::future::poll_fn(|cx| {
        assert!(
            std::pin::Pin::new(&mut *job).poll(cx).is_pending(),
            "the job ended"
        );
        if budget.in_use() > 0 {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), charged)
        .await
        .expect("the job never charged the budget");
}

#[tokio::test]
async fn a_job_dropped_mid_flight_gives_its_bytes_back() {
    let fx = Fx::new().await;
    let bucket = fx.bucket("scratch", true).await;
    let o = fx.put(&bucket, "k", &plaintext()).await;
    let job = o.job(OutboxStage::Post);

    let mut running = Box::pin(fx.bridge.run_job(&job));
    poll_until_charged(&mut running, &fx.bridge.budget).await;
    assert!(fx.bridge.budget.in_use() >= o.plain.len() as u64);
    drop(running);
    assert_eq!(fx.bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn an_abandoned_job_does_not_hold_the_budget_for_ever() {
    use velmora_bridge::ingress::CHARGE_WAIT_MS;
    use velmora_bridge::jobtable::{JobTable, JOB_MAX_AGE_MS};

    let mut fx = Fx::new().await;
    let room = plaintext().len() as u64 + 6 * 1024 * 1024;
    fx.bridge.budget = ByteBudget::new(room).with_sleeper(clock_sleeper(&fx.clock));
    let bucket = fx.bucket("scratch", true).await;
    let first = fx.put(&bucket, "first", &plaintext()).await;
    let second = fx.put(&bucket, "second", &plaintext()).await;
    let (first_job, second_job) = (first.job(OutboxStage::Post), second.job(OutboxStage::Post));

    let table = JobTable::new();
    let began = fx.clock.now();
    let mut abandoned = table.run(began, fx.bridge.run_job(&first_job));
    poll_until_charged(&mut abandoned, &fx.bridge.budget).await;
    std::mem::forget(abandoned);
    let held = fx.bridge.budget.in_use();
    assert!(held >= first.plain.len() as u64);

    for _ in 0..3 {
        let waited_from = fx.clock.now();
        let outcome = fx.bridge.run_job(&second_job).await;
        let JobOutcome::Retry { delay_secs } = outcome else {
            panic!("expected a job that is put off, got {outcome:?}");
        };
        assert!(fx.clock.now().0 - waited_from.0 >= i64::from(CHARGE_WAIT_MS));
        assert_eq!(fx.outbox(&second, "stage").await, "post");
        assert_eq!(fx.outbox(&second, "attempts").await, "0");
        assert_eq!(fx.outbox(&second, "last_error").await, "NULL");
        assert_eq!(fx.bridge.budget.in_use(), held);
        assert_eq!(fx.bridge.budget.waiting(), 0);
        fx.clock.advance_secs(delay_secs);
        assert_eq!(table.reap(fx.clock.now(), JOB_MAX_AGE_MS), 0);
    }
    assert_eq!(fx.bridge.budget.refused(), 3);

    fx.clock
        .advance_ms(began.0 + JOB_MAX_AGE_MS - fx.clock.now().0);
    let reaped = table.reap(fx.clock.now(), JOB_MAX_AGE_MS);
    assert_eq!(
        fx.bridge.budget.in_use(),
        0,
        "an abandoned job still holds the isolate's budget"
    );
    assert_eq!((reaped, table.len(), table.reaped()), (1, 0, 1));
    assert_eq!(fx.bridge.run_job(&second_job).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&second, "stage").await, "verify");
    assert_eq!(fx.bridge.budget.in_use(), 0);

    fx.clock.advance_secs(3600);
    assert_eq!(fx.bridge.run_job(&first_job).await, JobOutcome::Ack);
    assert_eq!(fx.outbox(&first, "stage").await, "verify");
    assert_eq!(fx.bridge.budget.in_use(), 0);
}
