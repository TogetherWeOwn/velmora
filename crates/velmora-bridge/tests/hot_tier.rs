mod nntp_support;
mod service_support;

use std::future::Future;
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;

use nntp_support::{TcpConnector, PASS, USER};
use service_support::*;
use velmora_bridge::config::{BridgeConfig, GcMode, Maintenance};
use velmora_bridge::jobs::{low_watermark, EVICT_BATCH, EVICT_CHECK_SECS};
use velmora_bridge::service::READ_STAMP_MS;
use velmora_bridge::sql::HOT_INDEX_ONLY;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::*;
use velmora_test_nntp::{ServerConfig, TestNntpServer, UserConfig};

const BUCKET: &str = "bkt-hot";
const LEN: usize = 40_000;
const WEEK_SECS: u32 = 604_800;

const EVICT: Job = Job::Evict {
    v: JOB_VERSION,
    remaining: 0,
};

fn resume(remaining: u64) -> Job {
    Job::Evict {
        v: JOB_VERSION,
        remaining,
    }
}

struct Hot {
    rig: Rig<TcpConnector>,
    #[allow(dead_code)]
    server: TestNntpServer,
    bucket: Bucket,
    signer: Signer,
}

async fn hot_with(tune: impl FnOnce(&mut BridgeConfig)) -> Hot {
    let mut server_cfg = ServerConfig::for_test();
    server_cfg.articles = Vec::new();
    server_cfg.missing_ids.clear();
    server_cfg.users.insert(
        USER.to_string(),
        UserConfig {
            password: PASS.to_string(),
            max_connections: 4,
        },
    );
    let server = TestNntpServer::spawn(server_cfg).await;
    let mut cfg = config(vec![ProviderConfig {
        id: "p0".to_string(),
        host: server.addr().ip().to_string(),
        hosts: Vec::new(),
        host_select: Default::default(),
        port: server.addr().port(),
        tls: false,
        user: USER.to_string(),
        pass: PASS.to_string(),
        backbone: "alpha".to_string(),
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
    }]);
    cfg.gc_mode = GcMode::Off;
    cfg.hot_cap_bytes = 0;
    tune(&mut cfg);
    let rig = rig_with_selected(TcpConnector::default(), cfg);
    rig.bridge
        .catalog
        .seed_permits(&rig.bridge.cfg.providers)
        .await
        .unwrap();
    rig.bridge
        .catalog
        .set_evict_rule_seen(&rig.bridge.rule_fingerprint())
        .await
        .unwrap();
    let (bucket, signer) = rig.standard(BUCKET).await;
    Hot {
        rig,
        server,
        bucket,
        signer,
    }
}

async fn hot() -> Hot {
    hot_with(|_| {}).await
}

impl Hot {
    fn bridge(&self) -> &TestBridge<TcpConnector> {
        &self.rig.bridge
    }

    fn enable_cold_wait(&mut self) {
        let bridge = Rc::get_mut(&mut self.rig.bridge).expect("no request in flight");
        bridge.budget = velmora_bridge::ingress::ByteBudget::new(bridge.cfg.inflight_budget_bytes)
            .with_sleeper(Rc::new(|ms| {
                Box::pin(tokio::time::sleep(std::time::Duration::from_millis(
                    u64::from(ms),
                )))
            }));
    }

    /// Sends what this isolate's GETs counted, as the next request would.
    async fn flush_counts(&self) {
        let counters = velmora_bridge::testkit::take_hot_counters();
        self.bridge()
            .catalog
            .hot_counters_add(&counters)
            .await
            .unwrap();
    }

    fn cfg_mut(&mut self) -> &mut BridgeConfig {
        &mut Rc::get_mut(&mut self.rig.bridge)
            .expect("no request in flight")
            .cfg
    }

    fn set_cap(&mut self, bytes: u64) {
        self.cfg_mut().hot_cap_bytes = bytes;
    }

    fn check_due(&self) {
        self.bridge()
            .catalog
            .sql
            .inner
            .fixture_script("DELETE FROM meta WHERE k = 'hot_checked_at'")
            .unwrap();
    }

    fn mark_released(&self, extent: &ExtentRow) {
        self.sql(
            "UPDATE extents SET safety_state = 'released', hot_safety_bytes = cipher_size, \
               last_read_at = created_at, evict_seq = evict_seq + 1, \
               release_evidence = '[{\"backbone\":\"alpha\",\"kind\":\"body\",\"plan_rev\":' || plan_rev || '}]' \
             WHERE id = ?1",
            extent,
        );
    }

    async fn uncounted_fill(&self, extent: &ExtentRow) {
        let bridge = self.bridge();
        let from = bridge.safety.stored(&extent.id.safety_key());
        let meta = BlobMeta {
            bucket: &self.bucket.id,
            extent: &extent.id,
            cipher_sha256: &extent.cipher_sha256,
        };
        let key = extent.id.cache_key();
        let bytes = from.expect("the safety copy is the source").bytes;
        bridge.cache.inner.put(&key, bytes, &meta).await.unwrap();
    }

    fn sent_evictions(&self) -> Vec<Job> {
        let sent = self.bridge().jobs.inner.take();
        let jobs = sent.into_iter().map(|s| s.job);
        jobs.filter(|job| matches!(job, Job::Evict { .. }))
            .collect()
    }

    fn body(key: &str) -> Vec<u8> {
        pattern(key.len() as u8 ^ key.as_bytes()[key.len() - 1], LEN)
    }

    async fn put(&self, key: &str) -> ExtentRow {
        self.rig
            .put(&self.signer, BUCKET, key, &Self::body(key))
            .await
            .expect(200);
        let (_, extents) = self.rig.live(&self.bucket, key).await.unwrap();
        assert_eq!(extents.len(), 1);
        extents.into_iter().next().unwrap()
    }

    fn discard_jobs(&self) {
        self.bridge().jobs.inner.take();
    }

    async fn pump_if(&self, wanted: impl Fn(&Job) -> bool) -> u32 {
        let clock = &self.bridge().clock;
        let mut queue: Vec<(UnixMs, Job)> = Vec::new();
        let mut runs = 0;
        loop {
            let now = clock.now();
            for sent in self.bridge().jobs.inner.take() {
                if wanted(&sent.job) {
                    queue.push((now.plus_secs(sent.delay_secs), sent.job));
                }
            }
            if queue.is_empty() {
                return runs;
            }
            queue.sort_by_key(|(due, _)| *due);
            let (due, job) = queue.remove(0);
            if due > clock.now() {
                clock.set(due);
            }
            runs += 1;
            assert!(runs < 500, "the queue does not drain");
            if let JobOutcome::Retry { delay_secs } = self.bridge().run_job(&job).await {
                queue.push((clock.now().plus_secs(delay_secs), job));
            }
        }
    }

    async fn pump(&self) -> u32 {
        self.pump_if(|_| true).await
    }

    async fn pump_until_held(&self) -> u32 {
        self.pump_if(|job| !matches!(job, Job::Wake { .. })).await
    }

    async fn released(&self, key: &str) -> ExtentRow {
        let extent = self.put(key).await;
        self.pump().await;
        assert_eq!(self.text(&extent, "safety_state"), "released");
        extent
    }

    async fn run(&self, job: &Job) {
        assert_eq!(self.bridge().run_job(job).await, JobOutcome::Ack);
    }

    async fn run_resumed(&self, remaining: u64) {
        let catalog = &self.bridge().catalog;
        catalog.hot_drain_set(remaining).await.unwrap();
        self.run(&resume(remaining)).await;
        assert!(!catalog.hot_drain_claim(remaining).await.unwrap());
    }

    async fn dispatch_and_evict(&self) -> (DispatchReport, u32) {
        self.check_due();
        let report = self.bridge().dispatch().await.unwrap();
        let runs = self.pump_if(|job| matches!(job, Job::Evict { .. })).await;
        (report, runs)
    }

    async fn get(&self, key: &str) -> Resp {
        self.rig
            .call(&self.signer, Method::Get, &path(BUCKET, key), &[], &[], b"")
            .await
    }

    async fn get_ok(&self, key: &str) {
        let resp = self.get(key).await;
        resp.expect(200);
        assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
        assert!(
            resp.body == Self::body(key),
            "GET {key} returned other bytes"
        );
    }

    fn column(&self, extent: &ExtentRow, column: &str) -> SqlValue {
        self.bridge()
            .catalog
            .sql
            .inner
            .fixture_query_now(
                &format!("SELECT {column} FROM extents WHERE id = ?1"),
                &[SqlValue::Text(extent.id.as_str().into())],
            )
            .unwrap()
            .remove(0)
            .remove(0)
    }

    fn num(&self, extent: &ExtentRow, column: &str) -> Option<i64> {
        match self.column(extent, column) {
            SqlValue::Int(n) => Some(n),
            SqlValue::Null => None,
            _ => panic!("expected nullable integer for {column}"),
        }
    }

    fn text(&self, extent: &ExtentRow, column: &str) -> String {
        let SqlValue::Text(value) = self.column(extent, column) else {
            panic!("expected text for {column}")
        };
        value
    }

    fn sql(&self, sql: &str, extent: &ExtentRow) {
        let rows = self
            .bridge()
            .catalog
            .sql
            .inner
            .fixture_query_now(
                &format!("{sql} RETURNING 1"),
                &[SqlValue::Text(extent.id.as_str().into())],
            )
            .unwrap();
        assert_eq!(rows.len(), 1, "{sql}");
    }

    fn has_safety(&self, extent: &ExtentRow) -> bool {
        self.bridge().safety.contains(&extent.id.safety_key())
    }

    fn has_cache(&self, extent: &ExtentRow) -> bool {
        self.bridge().cache.contains(&extent.id.cache_key())
    }

    async fn evictable(&self) -> u64 {
        self.bridge().catalog.evictable_bytes().await.unwrap()
    }

    async fn stats(&self) -> HotStats {
        self.bridge().catalog.hot_stats().await.unwrap()
    }

    fn as_candidate(&self, extent: &ExtentRow, safety_bytes: u64) -> EvictCandidate {
        let state = self.text(extent, "safety_state");
        EvictCandidate {
            extent: extent.id.clone(),
            safety_bytes,
            cache_bytes: self.num(extent, "hot_cache_bytes").unwrap() as u64,
            seq: self.num(extent, "evict_seq").unwrap() as u64,
            pinned: state == "held" || state == "releasing",
        }
    }

    async fn grants_safety(&self, extent: &ExtentRow) -> bool {
        let catalog = &self.bridge().catalog;
        let safety_bytes = extent.cipher_size;
        let honest = self.as_candidate(extent, safety_bytes);
        let wrong = EvictCandidate {
            pinned: false,
            ..honest.clone()
        };
        let mut granted = false;
        for x in [honest, wrong] {
            granted |= catalog.begin_evict(&x).await.unwrap() && !x.pinned;
        }
        granted
    }

    async fn admin_status(&self) -> serde_json::Value {
        let token = self.bridge().cfg.admin_token.expose().to_string();
        let resp = self
            .rig
            .send(Req {
                method: Method::Get,
                target: "/_admin/status".to_string(),
                headers: vec![("authorization".to_string(), format!("Bearer {token}"))],
                body: Vec::new(),
            })
            .await;
        resp.expect(200);
        serde_json::from_slice(&resp.body).unwrap()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn release_keeps_the_copy_and_makes_it_evictable() {
    let hot = hot_with(|cfg| cfg.hot_cap_bytes = u64::MAX / 4).await;
    let held = hot.put("held").await;
    hot.discard_jobs();
    let cipher = held.cipher_size;
    assert_eq!(
        hot.stats().await,
        HotStats {
            pinned_bytes: cipher,
            pinned_extents: 1,
            evictable_bytes: 0,
            evictable_extents: 0,
        }
    );

    hot.bridge().clock.advance_secs(60);
    let x = hot.released("released").await;

    assert!(hot.has_safety(&x));
    assert_eq!(hot.num(&x, "hot_safety_bytes"), Some(cipher as i64));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(0));
    assert_eq!(hot.num(&x, "last_read_at"), Some(x.created_at.0));
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("released").await;
    assert_eq!(hot.bridge().nntp.connects(), connects);

    assert_eq!(
        hot.stats().await,
        HotStats {
            pinned_bytes: cipher,
            pinned_extents: 1,
            evictable_bytes: cipher,
            evictable_extents: 1,
        }
    );
    assert_eq!(hot.num(&held, "hot_safety_bytes"), Some(0));
}

#[tokio::test(flavor = "current_thread")]
async fn over_the_cap_the_least_recently_read_go_down_to_the_low_watermark() {
    let mut hot = hot().await;
    assert_eq!(hot.bridge().cfg.gc_mode, GcMode::Off);
    let clock = |secs| hot.bridge().clock.advance_secs(secs);

    let pinned = hot.put("pinned").await;
    hot.discard_jobs();
    let cipher = pinned.cipher_size;

    let mut xs = Vec::new();
    for key in ["k0", "k1", "k2", "k3", "k4", "k5"] {
        clock(60);
        xs.push(hot.released(key).await);
    }
    clock(7200);
    hot.get_ok("k0").await;
    hot.get_ok("k1").await;
    assert_eq!(hot.num(&xs[0], "last_read_at"), Some(hot.rig.now().0));

    let manifest = BlobMeta {
        bucket: &hot.bucket.id,
        extent: &pinned.id,
        cipher_sha256: &pinned.cipher_sha256,
    };
    let stored = hot.bridge().safety.stored(&pinned.id.safety_key());
    let bytes = stored.unwrap().bytes;
    for store in [&hot.bridge().safety, &hot.bridge().cache] {
        store
            .put("m/manifest", bytes.clone(), &manifest)
            .await
            .unwrap();
    }

    assert_eq!(hot.evictable().await, 6 * cipher);
    hot.set_cap(5 * cipher);
    let low = low_watermark(5 * cipher);
    assert!(4 * cipher <= low && low < 5 * cipher);
    let extents = hot.rig.count("extents");

    let (report, runs) = hot.dispatch_and_evict().await;
    assert!(report.evict_enqueued);
    assert_eq!(runs, 1);

    let gone: Vec<bool> = xs.iter().map(|x| !hot.has_safety(x)).collect();
    assert_eq!(gone, [false, false, true, true, false, false]);
    assert_eq!(hot.evictable().await, 4 * cipher);
    for x in &xs[2..4] {
        assert_eq!(hot.num(x, "hot_safety_bytes"), Some(0));
        assert_eq!(hot.text(x, "safety_state"), "released");
    }
    assert_eq!(hot.rig.count("extents"), extents);
    assert_eq!(hot.rig.count("articles"), 6);
    assert!(hot.has_safety(&pinned));
    assert!(hot.bridge().safety.contains("m/manifest"));
    assert!(hot.bridge().cache.contains("m/manifest"));

    let status = hot.admin_status().await;
    assert_eq!(status["hot"]["pinned_bytes"], cipher);
    assert_eq!(status["hot"]["pinned_extents"], 1);
    assert_eq!(status["hot"]["evictable_bytes"], 4 * cipher);
    assert_eq!(status["hot"]["evictable_extents"], 4);
    assert_eq!(status["hot"]["cap_bytes"], 5 * cipher);
    assert_eq!(status["hot"]["low_watermark_bytes"], low);

    let (report, runs) = hot.dispatch_and_evict().await;
    assert!(!report.evict_enqueued);
    assert_eq!(runs, 0);
    assert_eq!(hot.evictable().await, 4 * cipher);

    hot.get_ok("k2").await;
    hot.get_ok("k4").await;
}

#[tokio::test(flavor = "current_thread")]
async fn nothing_is_evicted_at_or_under_the_cap() {
    let mut hot = hot().await;
    let mut xs = Vec::new();
    for key in ["a", "b", "c"] {
        hot.bridge().clock.advance_secs(60);
        xs.push(hot.released(key).await);
    }
    let cipher = xs[0].cipher_size;
    hot.set_cap(3 * cipher);

    let (report, runs) = hot.dispatch_and_evict().await;
    assert!(!report.evict_enqueued);
    assert_eq!(runs, 0);
    hot.run(&EVICT).await;
    assert!(xs.iter().all(|x| hot.has_safety(x)));
    assert_eq!(hot.evictable().await, 3 * cipher);
    assert!(hot.bridge().jobs.inner.take().is_empty());

    hot.set_cap(100 * cipher);
    hot.run_resumed(1).await;
    let kept: Vec<bool> = xs.iter().map(|x| hot.has_safety(x)).collect();
    assert_eq!(kept, [false, true, true]);
    assert_eq!(hot.evictable().await, 2 * cipher);
    assert!(hot.sent_evictions().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_step_delivered_twice_evicts_once() {
    let hot = hot_with(|cfg| cfg.hot_cap_bytes = u64::MAX / 4).await;
    let n = 2 * EVICT_BATCH as usize + 5;
    let mut xs = Vec::new();
    for i in 0..n {
        let x = hot.put(&format!("twice-{i:03}")).await;
        hot.mark_released(&x);
        xs.push(x);
    }
    hot.discard_jobs();
    let cipher = xs[0].cipher_size;
    let batch = u64::from(EVICT_BATCH);
    let left = |hot: &Hot| xs.iter().filter(|x| hot.has_safety(x)).count() as u64;

    let step = resume((batch + 2) * cipher);
    hot.run(&step).await;
    assert_eq!(left(&hot), n as u64);
    assert!(hot.sent_evictions().is_empty());

    let catalog = &hot.bridge().catalog;
    catalog.hot_drain_set((batch + 2) * cipher).await.unwrap();
    hot.run(&step).await;
    assert_eq!(left(&hot), n as u64 - batch);
    let next = hot.sent_evictions();
    assert_eq!(next, [resume(2 * cipher)]);

    hot.run(&step).await;
    assert_eq!(left(&hot), n as u64 - batch);
    hot.run(&next[0]).await;
    assert_eq!(left(&hot), n as u64 - batch - 2);
    for job in [&step, &next[0], &step] {
        hot.run(job).await;
    }
    assert_eq!(left(&hot), n as u64 - batch - 2);
    assert!(hot.sent_evictions().is_empty());
    assert_eq!(hot.evictable().await, left(&hot) * cipher);
}

#[tokio::test(flavor = "current_thread")]
async fn pinned_extents_are_never_evicted_however_far_over_the_cap() {
    let hot = hot_with(|cfg| cfg.safety_min_age_secs = WEEK_SECS).await;

    let unverified = hot.put("unverified").await;
    hot.discard_jobs();
    let young = hot.put("young").await;
    hot.pump_until_held().await;
    assert_eq!(hot.text(&young, "safety_state"), "held");
    assert_ne!(hot.num(&young, "last_verified_at"), None);
    let cipher = young.cipher_size;

    let untouched = |hot: &Hot| {
        assert!(hot.has_safety(&unverified));
        assert!(hot.has_safety(&young));
    };
    assert_eq!(hot.evictable().await, 0);
    assert_eq!(hot.stats().await.pinned_bytes, 2 * cipher);
    let (report, runs) = hot.dispatch_and_evict().await;
    assert!(!report.evict_enqueued);
    assert_eq!(runs, 0);
    hot.run(&EVICT).await;
    hot.run_resumed(10 * cipher).await;
    untouched(&hot);

    for state in ["held", "releasing"] {
        for x in [&unverified, &young] {
            hot.sql(
                &format!(
                    "UPDATE extents SET safety_state = '{state}', \
                       hot_safety_bytes = cipher_size WHERE id = ?1"
                ),
                x,
            );
        }
        let catalog = &hot.bridge().catalog;
        assert_eq!(hot.evictable().await, 0);
        assert!(catalog.evict_candidates(10).await.unwrap().is_empty());
        for x in [&unverified, &young] {
            let seq = hot.num(x, "evict_seq");
            assert!(!hot.grants_safety(x).await);
            assert_eq!(hot.num(x, "evict_seq"), seq);
        }
        hot.run(&EVICT).await;
        hot.run_resumed(10 * cipher).await;
        untouched(&hot);

        hot.uncounted_fill(&young).await;
        hot.sql(
            "UPDATE extents SET hot_cache_bytes = cipher_size WHERE id = ?1",
            &young,
        );
        assert_eq!(hot.evictable().await, cipher);
        assert_eq!(hot.stats().await.pinned_bytes, 2 * cipher);
        let listed = catalog.evict_candidates(10).await.unwrap();
        assert_eq!(listed, [hot.as_candidate(&young, cipher)]);
        assert!(listed[0].pinned);
        assert!(!hot.grants_safety(&young).await);
        hot.run(&EVICT).await;
        assert!(!hot.has_cache(&young));
        assert_eq!(hot.num(&young, "hot_cache_bytes"), Some(0));
        assert_eq!(hot.num(&young, "hot_safety_bytes"), Some(cipher as i64));
        assert_eq!(hot.evictable().await, 0);
        untouched(&hot);
        hot.get_ok("young").await;
    }
    for x in [&unverified, &young] {
        hot.sql(
            "UPDATE extents SET safety_state = 'held', hot_safety_bytes = 0 WHERE id = ?1",
            x,
        );
    }

    hot.bridge()
        .clock
        .advance_secs(WEEK_SECS + velmora_bridge::jobs::RESEND_SECS);
    hot.bridge().dispatch().await.unwrap();
    hot.pump_if(|job| matches!(job, Job::Extent { extent, .. } if *extent == young.id))
        .await;
    assert_eq!(hot.text(&young, "safety_state"), "released");
    assert!(hot.has_safety(&young));

    let (report, runs) = hot.dispatch_and_evict().await;
    assert!(report.evict_enqueued);
    assert_eq!(runs, 1);
    assert!(!hot.has_safety(&young));
    assert!(hot.has_safety(&unverified));
    assert_eq!(
        hot.stats().await,
        HotStats {
            pinned_bytes: cipher,
            pinned_extents: 1,
            evictable_bytes: 0,
            evictable_extents: 0,
        }
    );
}

const GIB: u64 = 1 << 30;

#[test]
fn adaptive_wiring_does_not_change_eviction_candidates_fences_or_watermark() {
    use sha2::{Digest, Sha256};
    let sql = include_str!("../src/sql/hot.rs");
    let jobs = include_str!("../src/jobs.rs");
    for (source, start, end, expected) in [
        (
            sql,
            "macro_rules! pinned {",
            "\n}\n",
            "4c5b000da5c92c69afca08faabf8b8488b9bbd86c1ad7be34ee94edbe5e5eae7",
        ),
        (
            sql,
            "macro_rules! evictable {",
            "\n}\n",
            "a041385a0d471640465da980882b67ad852a9f5d427990f230f38482929d5dee",
        ),
        (
            sql,
            "macro_rules! evictable_bytes {",
            "\n}\n",
            "6028f43c7e6f390bd32516aab1ed775d69d802b18165338aa5c4c1ab6276185f",
        ),
        (
            sql,
            "const CANDIDATES:",
            "\n);",
            "532917be75e3e85fc2a2c7ce9b3149f4e4d72102c63fe9a2fb8b86148853d356",
        ),
        (
            sql,
            "pub(super) async fn begin_evict",
            "\n}\n",
            "19a6f438a3eeb9cfc9de366fcdacff2f8122e469210fdd00e0667927234419f4",
        ),
        (
            sql,
            "pub(super) async fn finish_evict",
            "\n}\n",
            "c85022163c692ed8e95707f86c4246d8247f0f791149ac1037d2462e39452d79",
        ),
        (
            sql,
            "const BEGIN_EVICT_PINNED: &str =",
            "\n);",
            "69a904d3bf71d4033f71e88da9aa601210e47587168e6b3f6b0b268e8bed1ed6",
        ),
        (
            sql,
            "const BEGIN_EVICT_UNPINNED: &str =",
            "\n);",
            "1e819f30b0016b857a2dcf2d17e0d9aad79d1bbdf61c42d87e4f9818a49b906d",
        ),
        (
            sql,
            "const FINISH_EVICT_PINNED: &str =",
            "\";",
            "e979160ed886b4e606edf17a53719b267f3e8ee55ef4be090462fb67446b1118",
        ),
        (
            sql,
            "const FINISH_EVICT_UNPINNED: &str =",
            "\";",
            "9c92d308449b933f6dd533717c08b9af642c195fb17a3ce94153d598e692ace5",
        ),
        (
            jobs,
            "pub fn low_watermark",
            "\n}\n",
            "9d8badd84704be9fdc9780d660c8318a08b21febdc3a1812d1b3f8320c4c77c5",
        ),
    ] {
        let body = source
            .split_once(start)
            .unwrap()
            .1
            .split_once(end)
            .unwrap()
            .0;
        assert_eq!(hex(&Sha256::digest(body)), expected, "{start}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_and_shadow_keep_the_fixed_cap_in_the_check_and_first_batch() {
    use velmora_bridge::config::HotCtlMode;
    for mode in [HotCtlMode::Fixed, HotCtlMode::Shadow] {
        let hot = hot_with(|cfg| {
            cfg.hot_ctl.mode = mode;
            cfg.hot_cap_bytes = 100 * GIB;
        })
        .await;
        let x = hot.released("below-fixed-cap").await;
        hot.sql(
            "UPDATE extents SET hot_safety_bytes = 12884901888 WHERE id = ?1",
            &x,
        );
        hot.bridge()
            .catalog
            .hot_ctl_store(None, &[("hot_cap_target", (10 * GIB) as i64)])
            .await
            .unwrap();
        assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), 0);
        let (report, ran) = hot.dispatch_and_evict().await;
        assert!(!report.evict_enqueued);
        assert_eq!(ran, 0);
        assert!(hot.has_safety(&x));
        let status = hot.admin_status().await;
        assert_eq!(status["hot"]["cap_bytes"], 100 * GIB);
        if mode == HotCtlMode::Shadow {
            assert_eq!(report.hot_ctl.unwrap().target, 10 * GIB);
            assert_eq!(status["hot"]["ctl"]["mode"], "shadow");
        } else {
            assert!(report.hot_ctl.is_none());
            assert_eq!(status["hot"]["ctl"]["mode"], "fixed");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn adaptive_caps_fall_back_or_clamp_untrusted_targets() {
    use velmora_bridge::config::HotCtlMode;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
        cfg.hot_ctl.max_bytes = Some(150 * GIB);
    })
    .await;
    let status = hot.admin_status().await;
    assert_eq!(status["hot"]["cap_bytes"], 100 * GIB);
    assert_eq!(status["hot"]["ctl"]["cap_reason"], "fixed_fallback");
    for (value, expected, reason) in [
        (-1, 100 * GIB, "fixed_fallback"),
        (1, 10 * GIB, "clamped_min"),
        ((300 * GIB) as i64, 150 * GIB, "clamped_max"),
    ] {
        hot.bridge()
            .catalog
            .hot_ctl_store(None, &[("hot_cap_target", value)])
            .await
            .unwrap();
        let status = hot.admin_status().await;
        assert_eq!(status["hot"]["cap_bytes"], expected);
        assert_eq!(status["hot"]["ctl"]["cap_reason"], reason);
    }
    hot.cfg_mut().hot_ctl.max_bytes = None;
    hot.bridge()
        .catalog
        .hot_ctl_store(
            None,
            &[
                ("hot_cap_target", (2048 * GIB) as i64),
                ("hot_ctl_applied_cap", (2048 * GIB) as i64),
            ],
        )
        .await
        .unwrap();
    let status = hot.admin_status().await;
    assert_eq!(status["hot"]["cap_bytes"], 1024 * GIB);
    assert_eq!(status["hot"]["ctl"]["max"], "none");
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_adaptive_cap_does_not_evict_at_the_fixed_threshold() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 10 * GIB;
    })
    .await;
    let x = hot.released("cap-read-overloaded").await;
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 53687091200 WHERE id = ?1",
        &x,
    );
    let cat = &hot.bridge().catalog;
    cat.hot_ctl_store(
        None,
        &[
            ("hot_cap_target", (200 * GIB) as i64),
            ("hot_ctl_applied_cap", (200 * GIB) as i64),
        ],
    )
    .await
    .unwrap();
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), 0);
    *cat.sql.fail_matching.borrow_mut() = Some(("FROM meta WHERE k IN", 0));
    assert!(
        hot.bridge().evict_batch(0).await.is_err(),
        "retry instead of evicting at the fixed cap"
    );
    assert!(hot.has_safety(&x));
    hot.check_due();
    let dispatch = hot.bridge().dispatch().await.unwrap();
    assert!(dispatch.evict_failed);
    assert!(!dispatch.evict_enqueued);
}

#[tokio::test(flavor = "current_thread")]
async fn switching_from_shadow_starts_at_the_real_fixed_threshold() {
    use velmora_bridge::config::HotCtlMode;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Shadow;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    let x = hot.released("shadow-switch").await;
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 53687091200 WHERE id = ?1",
        &x,
    );
    hot.bridge()
        .catalog
        .hot_ctl_store(None, &[("hot_cap_target", (10 * GIB) as i64)])
        .await
        .unwrap();
    let (shadow, _) = hot.dispatch_and_evict().await;
    assert_eq!(shadow.hot_ctl.unwrap().target, 10 * GIB);
    hot.cfg_mut().hot_ctl.mode = HotCtlMode::Adaptive;
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 100 * GIB);
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), 0);
    hot.bridge().clock.advance_secs(3600);
    let (adaptive, _) = hot.dispatch_and_evict().await;
    let ctl = adaptive.hot_ctl.unwrap();
    assert_eq!(
        (ctl.cap_before, ctl.cap_after, ctl.step),
        (100 * GIB, 90 * GIB, "shrink")
    );
    assert!(hot.has_safety(&x));
}

#[tokio::test(flavor = "current_thread")]
async fn a_lower_maximum_is_enforced_on_the_first_drain_after_shadow() {
    use velmora_bridge::config::HotCtlMode;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Shadow;
        cfg.hot_cap_bytes = 100 * GIB;
        cfg.hot_ctl.max_bytes = Some(40 * GIB);
    })
    .await;
    let x = hot.released("bounded-shadow-switch").await;
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 53687091200 WHERE id = ?1",
        &x,
    );
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), 0);
    hot.cfg_mut().hot_ctl.mode = HotCtlMode::Adaptive;
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 40 * GIB);
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), 50 * GIB);
    assert!(!hot.has_safety(&x));
}

#[tokio::test(flavor = "current_thread")]
async fn resuming_adaptive_after_fixed_rate_limits_from_the_actual_fixed_cap() {
    use velmora_bridge::config::HotCtlMode;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    let mut applied = 100 * GIB;
    for _ in 0..(22 * 6) {
        hot.bridge().clock.advance_secs(3600);
        applied = hot.dispatch_and_evict().await.0.hot_ctl.unwrap().cap_after;
        if applied == 10 * GIB {
            break;
        }
    }
    assert_eq!(applied, 10 * GIB);

    hot.cfg_mut().hot_ctl.mode = HotCtlMode::Fixed;
    hot.bridge().clock.advance_secs(7201);
    assert!(hot.dispatch_and_evict().await.0.hot_ctl.is_none());
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 100 * GIB);

    hot.cfg_mut().hot_ctl.mode = HotCtlMode::Adaptive;
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 100 * GIB);
    let ctl = hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    assert_eq!((ctl.cap_before, ctl.cap_after), (100 * GIB, 90 * GIB));
    assert_eq!(ctl.step, "shrink");
}

#[tokio::test(flavor = "current_thread")]
async fn a_stale_controller_does_not_cut_an_applied_cap_above_the_fixed_cap() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    let x = hot.released("grown-cap-stale").await;
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 322122547200 WHERE id = ?1",
        &x,
    );
    let bridge = hot.bridge();
    bridge
        .catalog
        .hot_ctl_store(
            None,
            &[
                ("hot_cap_target", (400 * GIB) as i64),
                ("hot_ctl_applied_cap", (400 * GIB) as i64),
                ("hot_ctl_at", bridge.clock.now().0),
            ],
        )
        .await
        .unwrap();
    assert_eq!(bridge.evict_batch(0).await.unwrap(), 0);
    bridge.clock.advance_secs(80 * 60);
    assert_eq!(bridge.evict_batch(0).await.unwrap(), 0);
    bridge.clock.advance_secs(45 * 60);
    assert_eq!(bridge.evict_batch(0).await.unwrap(), 0);
    assert!(hot.has_safety(&x));
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 400 * GIB);
}

#[tokio::test(flavor = "current_thread")]
async fn unavailable_diagnostics_leave_the_admin_cap_accurate() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    let cat = &hot.bridge().catalog;
    cat.hot_ctl_store(None, &[("hot_cap_target", (10 * GIB) as i64)])
        .await
        .unwrap();
    *cat.sql.fail_matching.borrow_mut() = Some(("FROM meta WHERE k IN (?1,?2,?3,?4", 0));
    let status = hot.admin_status().await;
    assert_eq!(status["hot"]["cap_bytes"], 10 * GIB);
    assert_eq!(status["hot"]["ctl"]["reason"], "diagnostics_unavailable");
}

#[tokio::test(flavor = "current_thread")]
async fn status_preserves_the_cap_from_before_the_last_decision() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    hot.bridge().clock.advance_secs(3600);
    let (report, _) = hot.dispatch_and_evict().await;
    let ctl = report.hot_ctl.unwrap();
    assert_eq!((ctl.cap_before, ctl.cap_after), (100 * GIB, 90 * GIB));
    let status = hot.admin_status().await;
    assert_eq!(status["hot"]["cap_bytes"], 90 * GIB);
    assert_eq!(status["hot"]["ctl"]["cap_before"], 100 * GIB);
    assert_eq!(status["hot"]["ctl"]["cap_after"], 90 * GIB);
    assert_eq!(status["hot"]["ctl"]["target_before"], 100 * GIB);
    assert_eq!(status["hot"]["ctl"]["step"], "shrink");
}

#[tokio::test(flavor = "current_thread")]
async fn an_unchanged_target_does_not_rewrite_its_cap_rows() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 10 * GIB;
    })
    .await;
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    hot.bridge().clock.advance_secs(3600);
    hot.check_due();
    let bridge = hot.bridge();
    bridge
        .catalog
        .sql
        .stall_batch_key
        .set(Some("hot_cap_target"));
    let mut run = pin!(bridge.dispatch());
    let poll = std::future::poll_fn(|cx| {
        let poll = run.as_mut().poll(cx);
        if poll.is_ready() || bridge.catalog.sql.stall_batch_key.get().is_none() {
            Poll::Ready(poll)
        } else {
            Poll::Pending
        }
    })
    .await;
    let Poll::Ready(report) = poll else {
        panic!("unchanged cap was rewritten")
    };
    let ctl = report.unwrap().hot_ctl.unwrap();
    assert_eq!((ctl.target, ctl.step), (10 * GIB, "hold"));
    assert_eq!(ctl.at, Some(bridge.clock.now().0));
}

#[tokio::test(flavor = "current_thread")]
async fn an_applied_cap_remains_rate_limited_after_the_maximum_is_lowered() {
    use velmora_bridge::config::HotCtlMode;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    let (baseline, _) = hot.dispatch_and_evict().await;
    assert_eq!(baseline.hot_ctl.unwrap().target, 100 * GIB);
    hot.cfg_mut().hot_ctl.max_bytes = Some(70 * GIB);
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 100 * GIB);
    hot.bridge().clock.advance_secs(3600);
    let (stepped, _) = hot.dispatch_and_evict().await;
    let ctl = stepped.hot_ctl.unwrap();
    assert_eq!(
        (ctl.target, ctl.step, ctl.reason),
        (90 * GIB, "shrink", "max_lowered")
    );
    assert_eq!(hot.admin_status().await["hot"]["cap_bytes"], 90 * GIB);
    hot.bridge().clock.advance_secs(1800);
    let (too_soon, _) = hot.dispatch_and_evict().await;
    assert!(too_soon.hot_ctl.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn overlapping_controls_from_one_snapshot_apply_one_step() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    hot.bridge().clock.advance_secs(3600);
    hot.check_due();
    let bridge = hot.bridge();
    bridge
        .catalog
        .sql
        .stall_batch_key
        .set(Some("hot_cap_target"));
    let mut first = pin!(bridge.dispatch());
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            if bridge.catalog.sql.stall_batch_key.get().is_none() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("first controller reaches the metadata batch");
    let second = bridge.dispatch().await.unwrap().hot_ctl.unwrap();
    bridge.catalog.sql.selected_batch.release();
    assert!(first.await.unwrap().hot_ctl.is_none());
    assert_eq!((second.target, second.step), (90 * GIB, "shrink"));
    assert_eq!(
        bridge
            .catalog
            .hot_ctl_load(&["hot_cap_target"])
            .await
            .unwrap(),
        vec![Some((90 * GIB) as i64)]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_stale_hold_cannot_erase_a_competing_grows_cooldown() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    let x = hot.released("competing-control-ticks").await;
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 107374182400 WHERE id = ?1",
        &x,
    );
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    hot.bridge().clock.advance_secs(3600);
    hot.check_due();
    let bridge = hot.bridge();
    let cat = &bridge.catalog;
    let hits = hotctl::Counters {
        hit: 96 * GIB,
        ..hotctl::Counters::NONE
    };
    cat.hot_counters_add(&hits).await.unwrap();
    cat.sql
        .inner
        .fixture_exec(
            "INSERT INTO meta(k,v) VALUES ('hotg_first', 4294967296)",
            &[],
        )
        .await
        .unwrap();
    cat.sql.stall_batch_key.set(Some("hot_ctl_at"));
    let mut old = pin!(bridge.dispatch());
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(old.as_mut().poll(cx).is_pending());
            if cat.sql.stall_batch_key.get().is_none() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("old tick reached its metadata batch");
    assert_eq!(
        cat.hot_ctl_load(&["hot_ctl_grow_at"]).await.unwrap(),
        vec![Some(-1)]
    );

    cat.sql
        .inner
        .fixture_exec(
            "INSERT INTO meta(k,v) VALUES ('hotg_24h', 322122547200)",
            &[],
        )
        .await
        .unwrap();
    let grew = bridge.dispatch().await.unwrap().hot_ctl.unwrap();
    assert_eq!((grew.target, grew.step), (200 * GIB, "grow"));
    cat.sql.selected_batch.release();
    let stale = old.await.unwrap();
    assert_eq!(
        cat.hot_ctl_load(&["hot_cap_target", "hot_ctl_grow_at"])
            .await
            .unwrap(),
        vec![Some((200 * GIB) as i64), Some(bridge.clock.now().0)]
    );
    assert!(
        stale.hot_ctl.is_none(),
        "a lost state update is not a decision"
    );
}

/// Two dispatches read separate clocks, so the later one can read a little less.
#[tokio::test(flavor = "current_thread")]
async fn a_dispatch_whose_clock_is_a_moment_behind_does_not_decide_again() {
    use velmora_bridge::config::HotCtlMode;
    let hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    hot.bridge().clock.advance_secs(3600);
    let stepped = hot.dispatch_and_evict().await.0.hot_ctl.unwrap();
    assert_eq!((stepped.cap_after, stepped.step), (90 * GIB, "shrink"));
    let state = [
        "hot_cap_target",
        "hot_ctl_at",
        "hot_ctl_sample_at",
        "hot_ctl_shrink_at",
    ];
    let cat = &hot.bridge().catalog;
    let stored = cat.hot_ctl_load(&state).await.unwrap();

    hot.bridge().clock.advance_ms(-5);
    let again = hot.dispatch_and_evict().await.0.hot_ctl;
    assert_eq!(cat.hot_ctl_load(&state).await.unwrap(), stored);
    assert!(again.is_none(), "one decision an hour: {again:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn adaptive_ten_gib_minimum_drains_then_reads_back_byte_exact_from_fake_nntp() {
    use velmora_bridge::config::HotCtlMode;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Adaptive;
        cfg.hot_cap_bytes = 100 * GIB;
    })
    .await;
    hot.enable_cold_wait();
    let x = hot.released("p3-roundtrip").await;
    hot.get_ok("p3-roundtrip").await;
    let pinned = hot.put("p3-pinned").await;
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 12884901888 WHERE id = ?1",
        &x,
    );
    hot.bridge()
        .catalog
        .hot_ctl_store(None, &[("hot_cap_target", (10 * GIB) as i64)])
        .await
        .unwrap();
    let (report, ran) = hot.dispatch_and_evict().await;
    assert!(report.evict_enqueued);
    assert_eq!(ran, 1);
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(json["hot_ctl"]["mode"], "adaptive");
    assert_eq!(json["hot_ctl"]["target"], 10 * GIB);
    assert_eq!(json["hot_ctl"]["actual_evictable_bytes"], 12 * GIB);
    assert!(!hot.has_safety(&x) && !hot.has_cache(&x));
    assert!(hot.has_safety(&pinned));
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("p3-roundtrip").await;
    assert!(hot.bridge().nntp.connects() > connects);
    assert!(hot.has_cache(&x));
    hot.flush_counts().await;

    hot.bridge().clock.advance_secs(3600);
    let (measured, _) = hot.dispatch_and_evict().await;
    let line = measured.hot_ctl.unwrap().log_line().unwrap();
    assert_eq!(line.lines().count(), 1);
    let log: serde_json::Value = serde_json::from_str(&line).unwrap();
    let ctl = &log["hot_ctl"];
    assert_eq!(ctl["mode"], "adaptive");
    assert_eq!(ctl["cap_before"], 10 * GIB);
    assert_eq!(ctl["cap_after"], 10 * GIB);
    assert_eq!(ctl["step"], "hold");
    assert_eq!(ctl["reason"], "idle");
    assert_eq!(ctl["hit_floor_breached"], true);
    assert_eq!(ctl["input_rates"]["hit_bytes_day"], 0.0);
    assert_eq!(
        ctl["input_rates"]["miss_bytes_day"][0],
        24.0 * x.cipher_size as f64
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_evicted_extent_is_read_cold_and_the_cache_refill_is_evictable() {
    let hot = hot().await;
    let x = hot.released("cold").await;
    let cipher = x.cipher_size;

    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), cipher);
    assert!(!hot.has_safety(&x) && !hot.has_cache(&x));
    assert_eq!(hot.evictable().await, 0);

    hot.bridge().clock.advance_secs(120);
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("cold").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 1);
    assert!(hot.has_cache(&x) && !hot.has_safety(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher as i64));
    assert_eq!(hot.num(&x, "hot_safety_bytes"), Some(0));
    assert_eq!(hot.num(&x, "last_read_at"), Some(hot.rig.now().0));
    assert_eq!(hot.evictable().await, cipher);
    hot.get_ok("cold").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 1);

    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), cipher);
    assert!(!hot.has_cache(&x));
    assert_eq!(hot.evictable().await, 0);
    hot.get_ok("cold").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 2);
    assert_eq!(hot.evictable().await, cipher);
}

#[tokio::test(flavor = "current_thread")]
async fn hot_shape_counts_only_evictable_bytes_and_separates_never_read() {
    let hot = hot().await;
    let cat = &hot.bridge().catalog;
    assert_eq!(cat.hot_shape().await.unwrap(), HotShape::default());
    let stamped = hot.released("stamped").await;
    let never_read = hot.released("never-read").await;
    let pinned = hot.put("hold").await;
    assert!(hot.has_safety(&pinned));
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = cipher_size WHERE id = ?1",
        &pinned,
    );
    hot.sql(
        "UPDATE extents SET last_read_at = NULL WHERE id = ?1",
        &never_read,
    );
    assert_eq!(
        cat.hot_shape().await.unwrap(),
        HotShape {
            evictable_bytes: stamped.cipher_size + never_read.cipher_size,
            never_read_bytes: never_read.cipher_size,
            oldest_read_at: hot.num(&stamped, "last_read_at").map(UnixMs),
        }
    );
}

/// Count meta-row writes on either backend. SQLite uses its committed-write
/// meter. The PostgreSQL fixture's row trigger advances a sequence, so a
/// subsequent rollback cannot hide that a statement wrote a row.
struct MetaWrites<'a>(&'a TestSql);

impl<'a> MetaWrites<'a> {
    fn start(db: &'a TestSql) -> Self {
        if db.dialect() == Dialect::Sqlite {
            db.sqlite().meter_writes().unwrap();
        } else {
            db.fixture_script(
                "CREATE SEQUENCE hot_meta_writes; \
                 CREATE FUNCTION count_hot_meta_write() RETURNS trigger LANGUAGE plpgsql AS $$ \
                     BEGIN PERFORM nextval('hot_meta_writes'); RETURN NULL; END $$; \
                 CREATE TRIGGER count_hot_meta_write AFTER INSERT OR UPDATE OR DELETE ON meta \
                     FOR EACH ROW EXECUTE FUNCTION count_hot_meta_write()",
            )
            .unwrap();
        }
        Self(db)
    }

    async fn count(&self) -> u64 {
        if self.0.dialect() == Dialect::Sqlite {
            return self.0.sqlite().writes().table("meta");
        }
        let rows = self
            .0
            .fixture_query(
                "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM hot_meta_writes",
                &[],
            )
            .await
            .unwrap();
        let [SqlValue::Int(n)] = rows[0].as_slice() else {
            panic!("expected one integer meta-write count");
        };
        u64::try_from(*n).unwrap()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn meta_write_meter_preserves_postgres_rollback_counts() {
    let db = TestSql::with_schema().unwrap();
    let writes = MetaWrites::start(&db);
    assert_eq!(writes.count().await, 0);
    let result = db
        .fixture_batch(vec![
            (
                "INSERT INTO meta(k, v) VALUES ('meter_rollback', 1)",
                vec![],
            ),
            ("INSERT INTO tx_guard(ok) VALUES (0)", vec![]),
        ])
        .await;
    assert!(
        matches!(result, Err(BridgeError::GuardFailed)),
        "{result:?}"
    );
    assert!(db
        .fixture_query("SELECT v FROM meta WHERE k = 'meter_rollback'", &[])
        .await
        .unwrap()
        .is_empty());
    let expected = u64::from(db.dialect() == Dialect::Postgres);
    assert_eq!(writes.count().await, expected, "rollback write count");
}

#[tokio::test(flavor = "current_thread")]
async fn customer_cold_fill_records_reuse_before_stamping_and_writes_no_meta_on_the_read() {
    let mut hot =
        hot_with(|cfg| cfg.hot_ctl.mode = velmora_bridge::config::HotCtlMode::Shadow).await;
    hot.enable_cold_wait();
    let x = hot.released("signal").await;
    hot.bridge().evict_batch(0).await.unwrap();
    hot.bridge().clock.advance_secs(2 * 3600);
    let cat = &hot.bridge().catalog;
    let writes = MetaWrites::start(&cat.sql.inner);
    hot.get_ok("signal").await;
    assert_eq!(writes.count().await, 0);
    hot.flush_counts().await;
    assert_eq!(
        cat.hot_ctl_load(&["hotg_3h", "hotg_1h"]).await.unwrap(),
        vec![Some(x.cipher_size as i64), None]
    );
    assert_eq!(writes.count().await, 1);
    hot.get_ok("signal").await;
    hot.flush_counts().await;
    assert_eq!(writes.count().await, 1);
    assert_eq!(
        cat.hot_ctl_load(&["hotg_3h", "hotg_1h"]).await.unwrap(),
        vec![Some(x.cipher_size as i64), None]
    );

    hot.bridge().evict_batch(0).await.unwrap();
    let before = writes.count().await;
    assert!(matches!(
        hot.bridge().fetch_cold(&x).await.unwrap(),
        velmora_bridge::fetch::ColdFetch::Filled(_)
    ));
    assert_eq!(writes.count().await, before);
}

#[tokio::test(flavor = "current_thread")]
async fn served_r2_hits_flush_in_background_even_when_the_next_request_is_not_a_hit() {
    use std::cell::RefCell;
    use velmora_bridge::hotctl::HIT_KEY;
    let hot = hot_with(|cfg| cfg.hot_ctl.mode = velmora_bridge::config::HotCtlMode::Shadow).await;
    let x = hot.released("warm").await;
    let tasks = Rc::new(RefCell::new(Vec::new()));
    let spawner: velmora_bridge::ingress::Spawner = {
        let tasks = Rc::clone(&tasks);
        Rc::new(move |task| tasks.borrow_mut().push(task))
    };
    let cat = &hot.bridge().catalog;
    let writes = MetaWrites::start(&cat.sql.inner);
    let get = |key: &'static str| {
        let (hot, spawner) = (&hot, &spawner);
        async move {
            let req = hot
                .signer
                .sign(
                    hot.rig.now(),
                    Method::Get,
                    &path(BUCKET, key),
                    &[],
                    &[],
                    Vec::new(),
                )
                .into_request();
            Rc::clone(&hot.rig.bridge)
                .handle_observed_with_background(
                    req,
                    &mut Default::default(),
                    Some(Rc::clone(spawner)),
                )
                .await
        }
    };
    drop(get("warm").await);
    assert!(tasks.borrow().is_empty());
    Resp::collect(get("warm").await).await.expect(200);
    assert_eq!(writes.count().await, 0);
    let task = tasks.borrow_mut().pop().expect("first flush queued");
    task.await;
    assert_eq!(writes.count().await, 1);
    hot.bridge().clock.advance_secs(899);
    Resp::collect(get("warm").await).await.expect(200);
    assert!(tasks.borrow().is_empty());
    hot.bridge().clock.advance_secs(1);
    Resp::collect(get("not-found").await).await.expect(404);
    let task = tasks.borrow_mut().pop().expect("next flush queued");
    task.await;
    assert_eq!(writes.count().await, 2);
    assert_eq!(
        cat.hot_ctl_load(&[HIT_KEY]).await.unwrap(),
        vec![Some(2 * x.cipher_size as i64)]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_large_drain_runs_in_bounded_steps() {
    let hot = hot().await;
    let n = EVICT_BATCH as usize + 10;
    let mut xs = Vec::new();
    for i in 0..n {
        let x = hot.put(&format!("bulk-{i:03}")).await;
        hot.mark_released(&x);
        xs.push(x);
    }
    hot.discard_jobs();
    let cipher = xs[0].cipher_size;
    assert_eq!(hot.evictable().await, n as u64 * cipher);

    hot.run(&EVICT).await;
    let left = xs.iter().filter(|x| hot.has_safety(x)).count();
    assert_eq!(left, 10);
    assert_eq!(hot.evictable().await, 10 * cipher);
    let sent = hot.sent_evictions();
    assert_eq!(sent, [resume(10 * cipher)]);
    hot.bridge()
        .catalog
        .sql
        .fail_matching
        .replace(Some(("SUM(", 0)));
    assert!(matches!(
        hot.bridge().run_job(&EVICT).await,
        JobOutcome::Retry { .. }
    ));
    hot.run(&sent[0]).await;
    hot.bridge().catalog.sql.fail_matching.replace(None);
    assert!(hot.sent_evictions().is_empty());
    assert!(xs.iter().all(|x| !hot.has_safety(x)));
    assert_eq!(hot.evictable().await, 0);
    assert_eq!(hot.rig.count("extents"), n as i64);
}

#[tokio::test(flavor = "current_thread")]
async fn two_eviction_jobs_cannot_both_take_an_extent() {
    let hot = hot().await;
    let x = hot.released("raced").await;
    let cipher = x.cipher_size;
    let catalog = &hot.bridge().catalog;

    let listed = catalog.evict_candidates(10).await.unwrap();
    assert_eq!(listed, [hot.as_candidate(&x, cipher)]);
    assert!(catalog.begin_evict(&listed[0]).await.unwrap());
    assert!(!catalog.begin_evict(&listed[0]).await.unwrap());

    assert_eq!(hot.evictable().await, cipher);
    let again = catalog.evict_candidates(10).await.unwrap();
    assert_eq!(again[0].seq, listed[0].seq + 1);

    assert!(catalog.finish_evict(&listed[0]).await.unwrap());
    assert!(!catalog.finish_evict(&listed[0]).await.unwrap());
    assert!(!catalog.begin_evict(&listed[0]).await.unwrap());
    assert_eq!(hot.num(&x, "hot_safety_bytes"), Some(0));
    assert_eq!(hot.evictable().await, 0);
    assert!(catalog.evict_candidates(10).await.unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_release_racing_an_eviction_never_loses_the_pinned_copy() {
    let hot = hot().await;
    let x = hot.put("racing").await;
    let cipher = x.cipher_size;
    let catalog = &hot.bridge().catalog;
    let job = |stage| Job::Extent {
        v: JOB_VERSION,
        extent: x.id.clone(),
        generation: x.generation_id.clone().unwrap(),
        stage,
    };

    let attempt = || hot.grants_safety(&x);
    hot.discard_jobs();
    for stage in [OutboxStage::Post, OutboxStage::Verify] {
        hot.run(&EVICT).await;
        assert!(!attempt().await);
        hot.bridge().clock.advance_secs(60);
        hot.run(&job(stage)).await;
        assert!(hot.has_safety(&x), "after {stage}");
    }
    assert_eq!(hot.text(&x, "safety_state"), "held");
    hot.run(&EVICT).await;
    assert!(!attempt().await);

    hot.sql(
        "UPDATE extents SET safety_state = 'releasing' WHERE id = ?1",
        &x,
    );
    hot.run(&EVICT).await;
    assert!(!attempt().await);
    assert!(hot.has_safety(&x));
    hot.sql("UPDATE extents SET safety_state = 'held' WHERE id = ?1", &x);

    let stale = hot.as_candidate(&x, cipher);
    hot.discard_jobs();
    hot.bridge().clock.advance_secs(1);
    hot.run(&job(OutboxStage::Release)).await;
    assert_eq!(hot.text(&x, "safety_state"), "released");
    assert!(hot.has_safety(&x));
    for pinned in [true, false] {
        let stale = EvictCandidate {
            pinned,
            ..stale.clone()
        };
        assert!(!catalog.begin_evict(&stale).await.unwrap());
    }
    assert!(hot.has_safety(&x));

    hot.run(&EVICT).await;
    assert!(!hot.has_safety(&x));
    hot.get_ok("racing").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_cache_fill_during_an_eviction_stays_counted() {
    let hot = hot().await;
    let x = hot.released("refilled").await;
    let cipher = x.cipher_size;
    let catalog = &hot.bridge().catalog;

    let listed = catalog.evict_candidates(10).await.unwrap();
    assert!(catalog.begin_evict(&listed[0]).await.unwrap());
    hot.bridge()
        .safety
        .delete(&x.id.safety_key())
        .await
        .unwrap();
    hot.get_ok("refilled").await;
    assert!(hot.has_cache(&x));

    assert!(!catalog.finish_evict(&listed[0]).await.unwrap());
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher as i64));
    assert!(hot.evictable().await >= cipher);

    hot.run(&EVICT).await;
    assert!(!hot.has_cache(&x));
    assert_eq!(hot.evictable().await, 0);
    assert_eq!(hot.num(&x, "hot_safety_bytes"), Some(0));
}

#[tokio::test(flavor = "current_thread")]
async fn last_read_is_written_at_most_once_an_hour() {
    let hot = hot_with(|cfg| cfg.hot_cap_bytes = u64::MAX / 4).await;
    let x = hot.released("read").await;
    let clock = &hot.bridge().clock;
    let stamp = |hot: &Hot| hot.num(&x, "last_read_at").unwrap();
    let minutes = |n: u32| clock.advance_secs(n * 60);

    let uploaded = x.created_at.0;
    assert_eq!(stamp(&hot), uploaded);
    clock.set(UnixMs(uploaded));

    minutes(10);
    hot.get_ok("read").await;
    let first = hot.rig.now().0;
    assert_eq!(stamp(&hot), first);

    minutes(10);
    hot.get_ok("read").await;
    minutes(49);
    hot.get_ok("read").await;
    assert_eq!(stamp(&hot), first, "stamped twice within the hour");

    minutes(1);
    hot.get_ok("read").await;
    let first = first + READ_STAMP_MS;
    assert_eq!(stamp(&hot), first);

    for _ in 0..5 {
        minutes(11);
        hot.get_ok("read").await;
        assert_eq!(stamp(&hot), first);
    }
    minutes(5);
    hot.get_ok("read").await;
    assert_eq!(stamp(&hot), first + READ_STAMP_MS);

    let catalog = &hot.bridge().catalog;
    let now = hot.rig.now().plus_secs(1800);
    let kept = catalog
        .touch_read(&x.id, now, READ_STAMP_MS, false)
        .await
        .unwrap();
    assert_eq!(kept.0, first + READ_STAMP_MS);
    assert_eq!(stamp(&hot), first + READ_STAMP_MS);
    let later = now.plus_secs(1800);
    let kept = catalog.touch_read(&x.id, later, READ_STAMP_MS, false).await;
    assert_eq!(kept.unwrap(), later);
    assert_eq!(stamp(&hot), later.0);
}

#[tokio::test(flavor = "current_thread")]
async fn garbage_collection_and_admin_evict_end_the_count() {
    let hot = hot_with(|cfg| {
        cfg.gc_mode = GcMode::Disposable;
        cfg.hot_cap_bytes = u64::MAX / 4;
    })
    .await;
    let token = hot.bridge().cfg.admin_token.expose().to_string();

    let a = hot.released("admin").await;
    assert_eq!(hot.evictable().await, a.cipher_size);
    let resp = hot
        .rig
        .send(Req {
            method: Method::Post,
            target: format!("/_admin/evict/{BUCKET}/admin?include_safety=1"),
            headers: vec![("authorization".to_string(), format!("Bearer {token}"))],
            body: Vec::new(),
        })
        .await;
    resp.expect(200);
    assert!(!hot.has_safety(&a));
    assert_eq!(hot.evictable().await, 0);

    let catalog = &hot.bridge().catalog;
    let seq = catalog.hot_seq(&a.id).await.unwrap();
    hot.get_ok("admin").await;
    assert!(hot.has_cache(&a));
    assert!(!catalog.hot_forget(&a.id, seq, true, true).await.unwrap());
    assert_eq!(hot.evictable().await, a.cipher_size);
    let seq = catalog.hot_seq(&a.id).await.unwrap();
    hot.bridge().cache.delete(&a.id.cache_key()).await.unwrap();
    assert!(catalog.hot_forget(&a.id, seq, false, true).await.unwrap());
    assert!(!catalog.hot_forget(&a.id, seq, false, true).await.unwrap());
    assert_eq!(hot.evictable().await, 0);

    let b = hot.released("deleted").await;
    assert_eq!(hot.evictable().await, b.cipher_size);
    hot.rig
        .call(
            &hot.signer,
            Method::Delete,
            &path(BUCKET, "deleted"),
            &[],
            &[],
            b"",
        )
        .await
        .expect(204);
    hot.bridge().clock.advance_secs(40 * 86_400);
    hot.run(&Job::Gc { v: JOB_VERSION }).await;
    assert!(!hot.has_safety(&b));
    assert_eq!(hot.num(&b, "hot_safety_bytes"), Some(0));
    assert_eq!(hot.evictable().await, 0);
    assert_eq!(hot.stats().await, HotStats::default());
}

#[tokio::test(flavor = "current_thread")]
async fn periodic_statements_read_only_their_index() {
    if velmora_bridge::testkit::TestSql::postgres_selected() {
        return;
    }
    let hot = hot().await;
    let plans = || -> Vec<(&str, &str, String)> {
        HOT_INDEX_ONLY
            .iter()
            .map(|(sql, index)| {
                let plan: Vec<String> = hot.bridge().catalog.sql.with_conn(|c| {
                    let sql = format!("EXPLAIN QUERY PLAN {}", sql.replace("?1", "10"));
                    let mut stmt = c.prepare(&sql).unwrap();
                    let rows = stmt.query_map((), |r| r.get::<_, String>(3)).unwrap();
                    rows.map(|r| r.unwrap()).collect()
                });
                (*sql, *index, plan.join(" | "))
            })
            .collect()
    };
    for (sql, index, plan) in plans() {
        let named = format!("USING COVERING INDEX {index}");
        let replaced = "USING COVERING INDEX extents_pinned";
        assert!(
            plan.contains(&named) || (index == "extents_safety" && plan.contains(replaced)),
            "{sql}\n{plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"), "{sql}\n{plan}");
    }
    let sql = &hot.bridge().catalog.sql;
    sql.apply(velmora_bridge::testkit::NEXT_DROP_SUPERSEDED_INDEXES)
        .unwrap();
    for (sql, index, plan) in plans() {
        assert!(
            plan.contains(&format!("USING COVERING INDEX {index}")),
            "{sql}\n{plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"), "{sql}\n{plan}");
    }
}

const COUNT_FILL: &str = "SET hot_cache_bytes = cipher_size, last_read_at";

#[tokio::test(flavor = "current_thread")]
async fn a_cache_fill_is_never_written_uncounted() {
    let hot = hot().await;
    let x = hot.released("filled").await;
    let cipher = x.cipher_size as i64;
    let sql = &hot.bridge().catalog.sql;
    let evict = || async {
        hot.run(&EVICT).await;
        assert!(!hot.has_cache(&x) && !hot.has_safety(&x));
        assert_eq!(hot.evictable().await, 0);
    };
    evict().await;

    sql.fail_matching.replace(Some((COUNT_FILL, 0)));
    hot.get("filled")
        .await
        .expect_error(503, "ServiceUnavailable");
    assert!(!hot.has_cache(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(0));

    sql.fail_matching.replace(Some((COUNT_FILL, 1)));
    hot.get_ok("filled").await;
    assert_eq!(sql.fail_matching.take(), Some((COUNT_FILL, 0)));
    assert!(hot.has_cache(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher));
    evict().await;

    let bridge = hot.rig.bridge.clone();
    let cache = &hot.bridge().cache;
    cache.before_put_async.replace(Some(Box::new(move |_| {
        Box::pin(async move {
            let cache_bytes = bridge.cfg.hot_cap_bytes + cipher as u64;
            assert_eq!(bridge.evict_batch(0).await.unwrap(), cache_bytes);
        })
    })));
    hot.get_ok("filled").await;
    assert!(cache.before_put_async.borrow().is_none());
    assert!(hot.has_cache(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher));
    evict().await;

    hot.bridge().cache.fail_put.set(true);
    hot.get("filled")
        .await
        .expect_error(503, "ServiceUnavailable");
    hot.bridge().cache.fail_put.set(false);
    assert!(!hot.has_cache(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher));
    evict().await;
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(0));
    hot.get_ok("filled").await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_uncounted_cache_blob_is_evicted_or_counted_again() {
    let hot = hot().await;
    let clock = &hot.bridge().clock;

    let both = hot.released("both").await;
    let cipher = both.cipher_size;
    hot.uncounted_fill(&both).await;
    assert_eq!(hot.num(&both, "hot_cache_bytes"), Some(0));
    assert_eq!(hot.evictable().await, cipher);
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), cipher);
    assert!(!hot.has_cache(&both) && !hot.has_safety(&both));

    let stray = hot.released("stray").await;
    hot.uncounted_fill(&stray).await;
    let catalog = &hot.bridge().catalog;
    let now = hot.rig.now();
    catalog.record_cache_fill(&stray.id, now).await.unwrap();
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 0 WHERE id = ?1",
        &stray,
    );
    assert!(hot.has_safety(&stray));
    assert_eq!(hot.evictable().await, cipher);
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), cipher);
    assert!(!hot.has_cache(&stray) && !hot.has_safety(&stray));

    let alone = hot.released("alone").await;
    hot.uncounted_fill(&alone).await;
    let safety = &hot.bridge().safety;
    safety.delete(&alone.id.safety_key()).await.unwrap();
    hot.sql(
        "UPDATE extents SET hot_safety_bytes = 0 WHERE id = ?1",
        &alone,
    );
    assert_eq!(hot.evictable().await, 0);
    hot.run(&EVICT).await;
    assert!(hot.has_cache(&alone));

    let seq = hot.num(&alone, "evict_seq").unwrap();
    clock.advance_ms(READ_STAMP_MS);
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("alone").await;
    assert!(hot.bridge().nntp.connects() > connects);
    assert_eq!(hot.num(&alone, "hot_cache_bytes"), Some(cipher as i64));
    assert_eq!(hot.num(&alone, "last_read_at"), Some(hot.rig.now().0));
    assert_eq!(hot.num(&alone, "evict_seq"), Some(seq + 2));
    assert_eq!(hot.evictable().await, cipher);
    clock.advance_ms(READ_STAMP_MS);
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("alone").await;
    assert_eq!(hot.bridge().nntp.connects(), connects);
    assert_eq!(hot.num(&alone, "evict_seq"), Some(seq + 2));

    hot.run(&EVICT).await;
    assert!(!hot.has_cache(&alone));
    assert_eq!(hot.evictable().await, 0);

    let warm = hot.released("warm").await;
    clock.advance_ms(READ_STAMP_MS);
    hot.get_ok("warm").await;
    assert_eq!(hot.num(&warm, "last_read_at"), Some(hot.rig.now().0));
    assert_eq!(hot.num(&warm, "hot_cache_bytes"), Some(0));

    hot.uncounted_fill(&warm).await;
    let catalog = &hot.bridge().catalog;
    let now = hot.rig.now().plus_secs(60);
    let stamp = catalog.touch_read(&warm.id, now, READ_STAMP_MS, false);
    assert_eq!(stamp.await.unwrap(), hot.rig.now());
    assert_eq!(hot.num(&warm, "hot_cache_bytes"), Some(0));
    let stamp = catalog.touch_read(&warm.id, now, READ_STAMP_MS, true);
    assert_eq!(stamp.await.unwrap(), now);
    assert_eq!(hot.num(&warm, "hot_cache_bytes"), Some(cipher as i64));
    assert_eq!(hot.evictable().await, 2 * cipher);
}

async fn three(hot: &Hot) -> Vec<ExtentRow> {
    let mut xs = Vec::new();
    for key in ["e0", "e1", "e2"] {
        hot.bridge().clock.advance_secs(60);
        xs.push(hot.released(key).await);
    }
    xs
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_delete_is_retried_and_does_not_hold_up_the_rest() {
    let hot = hot().await;
    let xs = three(&hot).await;
    let cipher = xs[0].cipher_size;
    let safety = &hot.bridge().safety;

    safety.fail_delete.replace(Some(xs[0].id.safety_key()));
    let outcome = hot.bridge().run_job(&EVICT).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    assert!(hot.has_safety(&xs[0]));
    assert_eq!(hot.num(&xs[0], "hot_safety_bytes"), Some(cipher as i64));
    assert!(!hot.has_safety(&xs[1]) && !hot.has_safety(&xs[2]));
    assert_eq!(hot.evictable().await, cipher);
    assert!(hot.sent_evictions().is_empty());

    safety.fail_delete.replace(None);
    hot.run(&EVICT).await;
    assert!(!hot.has_safety(&xs[0]));
    assert_eq!(hot.evictable().await, 0);
    for key in ["e0", "e1", "e2"] {
        hot.get_ok(key).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_drain_stops_when_an_extent_changes_under_it() {
    let hot = hot().await;
    let xs = three(&hot).await;
    let cipher = xs[0].cipher_size;

    let bridge = hot.rig.bridge.clone();
    let filled = xs[0].id.clone();
    hot.bridge()
        .safety
        .before_delete_async
        .replace(Some(Box::new(move |key| {
            Box::pin(async move {
                assert_eq!(key, filled.safety_key());
                let now = bridge.clock.now();
                bridge
                    .catalog
                    .record_cache_fill(&filled, now)
                    .await
                    .unwrap();
            })
        })));
    hot.uncounted_fill(&xs[0]).await;
    hot.run(&EVICT).await;

    assert_eq!(hot.num(&xs[0], "hot_cache_bytes"), Some(cipher as i64));
    assert!(hot.has_safety(&xs[1]) && hot.has_safety(&xs[2]));
    assert!(hot.sent_evictions().is_empty());
    assert_eq!(hot.evictable().await, 4 * cipher);

    let (report, runs) = hot.dispatch_and_evict().await;
    assert!(report.evict_enqueued);
    assert_eq!(runs, 1);
    assert_eq!(hot.evictable().await, 0);
    assert!(xs.iter().all(|x| !hot.has_safety(x) && !hot.has_cache(x)));
}

#[tokio::test(flavor = "current_thread")]
async fn two_drains_at_once_do_not_evict_past_the_low_watermark() {
    let mut hot = hot().await;
    let mut xs = three(&hot).await;
    hot.bridge().clock.advance_secs(60);
    xs.push(hot.released("e3").await);
    let cipher = xs[0].cipher_size;
    hot.set_cap(3 * cipher);
    assert!(low_watermark(3 * cipher) < 3 * cipher);
    assert!(low_watermark(3 * cipher) >= 2 * cipher);

    let bridge = hot.rig.bridge.clone();
    hot.bridge()
        .safety
        .before_delete_async
        .replace(Some(Box::new(move |_| {
            Box::pin(async move {
                let outcome = bridge.run_job(&EVICT).await;
                assert_eq!(outcome, JobOutcome::Ack);
            })
        })));
    hot.run(&EVICT).await;

    let gone: Vec<bool> = xs.iter().map(|x| !hot.has_safety(x)).collect();
    assert_eq!(gone, [true, true, false, false]);
    assert_eq!(hot.evictable().await, 2 * cipher);
    for x in &xs {
        let left = if hot.has_safety(x) { cipher as i64 } else { 0 };
        assert_eq!(hot.num(x, "hot_safety_bytes"), Some(left));
    }
    assert!(hot.sent_evictions().is_empty());
    for key in ["e0", "e1", "e2", "e3"] {
        hot.get_ok(key).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn nothing_is_evicted_during_a_restore() {
    let mut hot = hot().await;
    let xs = three(&hot).await;
    let cipher = xs[0].cipher_size;
    hot.cfg_mut().maintenance = Maintenance::Restore;

    let catalog = &hot.bridge().catalog;
    catalog.hot_drain_set(3 * cipher).await.unwrap();
    for job in [EVICT, resume(3 * cipher)] {
        hot.run(&job).await;
        assert!(xs.iter().all(|x| hot.has_safety(x)));
        assert_eq!(hot.evictable().await, 3 * cipher);
        assert!(hot.sent_evictions().is_empty());
    }
    assert!(catalog.hot_drain_claim(3 * cipher).await.unwrap());

    hot.cfg_mut().maintenance = Maintenance::Off;
    hot.run(&EVICT).await;
    assert_eq!(hot.evictable().await, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn the_dispatcher_totals_the_tier_at_most_every_half_hour() {
    async fn dispatch(hot: &Hot) -> (bool, Vec<Job>) {
        let report = hot.bridge().dispatch().await.unwrap();
        assert!(!report.evict_failed);
        (report.evict_enqueued, hot.sent_evictions())
    }
    let mut hot = hot_with(|cfg| cfg.hot_cap_bytes = u64::MAX / 4).await;
    three(&hot).await;

    assert_eq!(dispatch(&hot).await, (false, vec![]));
    hot.set_cap(0);
    let clock = |secs| hot.bridge().clock.advance_secs(secs);
    let sql = &hot.bridge().catalog.sql;
    sql.fail_matching.replace(Some(("SUM(", 0)));
    for _ in 0..3 {
        clock(EVICT_CHECK_SECS / 3 - 1);
        assert_eq!(dispatch(&hot).await, (false, vec![]));
    }
    sql.fail_matching.replace(None);

    clock(3);
    assert_eq!(dispatch(&hot).await, (true, vec![EVICT]));
    clock(60);
    assert_eq!(dispatch(&hot).await, (false, vec![]));
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_check_does_not_abort_the_dispatcher() {
    let hot = hot().await;
    three(&hot).await;
    let sql = &hot.bridge().catalog.sql;
    let last_dispatch = || async {
        let stats = hot.bridge().catalog.outbox_stats().await.unwrap();
        stats.last_dispatch_at
    };

    hot.bridge().clock.advance_secs(60);
    sql.fail_matching.replace(Some(("SUM(", 0)));
    let report = hot.bridge().dispatch().await.unwrap();
    sql.fail_matching.replace(None);
    assert!(report.evict_failed && !report.evict_enqueued);
    assert_eq!(last_dispatch().await, Some(hot.rig.now()));
    assert!(hot.sent_evictions().is_empty());

    hot.bridge().clock.advance_secs(60);
    hot.bridge().jobs.fail.set(true);
    let report = hot.bridge().dispatch().await.unwrap();
    hot.bridge().jobs.fail.set(false);
    assert!(report.evict_failed && !report.evict_enqueued);
    assert_eq!(last_dispatch().await, Some(hot.rig.now()));

    hot.bridge().clock.advance_secs(60);
    let report = hot.bridge().dispatch().await.unwrap();
    assert!(!report.evict_failed && report.evict_enqueued);
    assert_eq!(hot.sent_evictions(), [EVICT]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_fill_racing_the_collection_of_its_cache_blob_stays_counted() {
    let hot = hot_with(|cfg| {
        cfg.gc_mode = GcMode::Disposable;
        cfg.hot_cap_bytes = u64::MAX / 4;
    })
    .await;
    let x = hot.released("collected").await;
    let cipher = x.cipher_size as i64;
    let bridge = hot.bridge();
    let catalog = &bridge.catalog;

    hot.uncounted_fill(&x).await;
    catalog
        .record_cache_fill(&x.id, hot.rig.now())
        .await
        .unwrap();
    let target = path(BUCKET, "collected");
    let delete = hot
        .rig
        .call(&hot.signer, Method::Delete, &target, &[], &[], b"");
    delete.await.expect(204);
    bridge.clock.advance_secs(40 * 86_400);
    let now = hot.rig.now();
    let due = catalog.gc_due(now, 10, true).await.unwrap();
    let row = due.iter().find(|r| r.action == GcAction::DeleteCache);
    let row = row.expect("a cache delete is due");
    assert_eq!(row.extent_id, x.id);

    let step = catalog.gc_begin(row, now).await.unwrap();
    assert!(matches!(step, GcStep::DeleteBlob { .. }), "{step:?}");
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(0));
    assert!(hot.has_cache(&x));

    let seq = hot.num(&x, "evict_seq");
    catalog.record_cache_fill(&x.id, now).await.unwrap();
    assert_ne!(hot.num(&x, "evict_seq"), seq);
    bridge.cache.delete(&x.id.cache_key()).await.unwrap();
    hot.uncounted_fill(&x).await;
    catalog.gc_done(row.id, now).await.unwrap();
    assert!(hot.has_cache(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher));

    hot.run(&Job::Gc { v: JOB_VERSION }).await;
    assert!(!hot.has_safety(&x));
    assert_eq!(hot.num(&x, "hot_safety_bytes"), Some(0));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher));
    catalog.hot_drain_set(1).await.unwrap();
    assert_eq!(bridge.evict_batch(1).await.unwrap(), cipher as u64);
    assert!(!hot.has_cache(&x));
    assert_eq!(hot.stats().await, HotStats::default());
}

fn sets_safety_state(clause: &str) -> bool {
    clause.match_indices("safety_state").any(|(at, column)| {
        let preceded_by_identifier = clause[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        !preceded_by_identifier && clause[at + column.len()..].trim_start().starts_with('=')
    })
}

#[test]
fn safety_state_scanner_recognizes_assignment_with_or_without_whitespace() {
    for clause in [
        "UPDATE extents SET safety_state = 'held'",
        "UPDATE extents SET safety_state='held'",
        "UPDATE extents SET safety_state\t\n= 'held'",
    ] {
        assert!(sets_safety_state(clause), "missed assignment: {clause}");
    }
    assert!(!sets_safety_state(
        "UPDATE extents SET old_safety_state = 'held'"
    ));
    assert!(!sets_safety_state(
        "UPDATE extents SET state = safety_state"
    ));
}

#[test]
fn every_safety_state_change_bumps_the_fence() {
    fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&src, &mut files);
    assert!(files.len() > 10);

    let mut checked = 0;
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let flat = flat.replace("\\ ", "").replace("\", \"", "");
        for (at, _) in flat.match_indices("UPDATE extents") {
            let rest = &flat[at..];
            let set = &rest[..rest.find(" WHERE ").unwrap_or(rest.len())];
            if !sets_safety_state(set) {
                continue;
            }
            checked += 1;
            assert!(
                set.contains("evict_seq = evict_seq + 1"),
                "{}: sets safety_state without bumping evict_seq:\n{set}",
                file.display()
            );
        }
        for (at, _) in flat.match_indices("INSERT INTO extents") {
            let rest = &flat[at..(at + 900).min(flat.len())];
            assert!(!rest.contains("'released'"), "{}", file.display());
        }
    }
    assert!(checked >= 4, "only {checked} statements found");
}

#[tokio::test(flavor = "current_thread")]
async fn a_listing_does_not_survive_a_state_change() {
    use SafetyState::*;
    let hot = hot().await;
    let x = hot.released("fenced").await;
    let cipher = x.cipher_size;
    let catalog = &hot.bridge().catalog;

    let mut from = Released;
    for to in [Held, Releasing, Held, Released, Deleted, Held] {
        let listed = hot.as_candidate(&x, cipher);
        let wrong = EvictCandidate {
            pinned: !listed.pinned,
            ..listed.clone()
        };
        let moved = catalog.set_safety_state(&x.id, from, to).await.unwrap();
        assert!(moved, "{from:?} -> {to:?}");
        for stale in [listed, wrong] {
            assert!(
                !catalog.begin_evict(&stale).await.unwrap(),
                "{from:?} -> {to:?}: {stale:?}"
            );
        }
        from = to;
    }
    assert!(hot.has_safety(&x));

    assert_eq!(hot.evictable().await, 0);
    hot.run(&EVICT).await;
    hot.run_resumed(cipher).await;
    assert!(hot.has_safety(&x));
}

#[tokio::test(flavor = "current_thread")]
async fn the_migration_applies_to_a_catalogue_with_extents() {
    use velmora_bridge::testkit::*;
    let db = RusqliteSql::open_in_memory().unwrap();
    for script in [MIGRATION_0001, MIGRATION_0002, MIGRATION_0003] {
        db.apply(script).unwrap();
    }
    db.with_conn(|c| {
        c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        let states = ["held", "releasing", "released", "deleted"];
        for (i, state) in states.into_iter().enumerate() {
            c.execute(
                "INSERT INTO extents (id, bucket_id, state, plain_size, cipher_size, \
                   media_header, plain_md5, plain_sha256, cipher_sha256, safety_state, \
                   created_at) \
                 VALUES (?1, 'b', 'committed', 100, ?2, x'00', x'00', x'00', x'00', ?3, ?4)",
                (
                    format!("x_{i}"),
                    1000 * (i as i64 + 1),
                    state,
                    5000 + i as i64,
                ),
            )
            .unwrap();
        }
    });
    db.apply(MIGRATION_0004).unwrap();
    db.apply(MIGRATION_0020).unwrap();

    let new_columns: Vec<(i64, i64, Option<i64>, i64)> = db.with_conn(|c| {
        let mut stmt = c
            .prepare(
                "SELECT hot_safety_bytes, hot_cache_bytes, last_read_at, evict_seq \
                 FROM extents ORDER BY id",
            )
            .unwrap();
        let rows = stmt.query_map((), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)));
        rows.unwrap().map(|r| r.unwrap()).collect()
    });
    assert_eq!(new_columns, [(0, 0, None, 0); 4]);

    let catalog = velmora_bridge::sql::SqlCatalog::new(db);
    assert_eq!(
        catalog.hot_stats().await.unwrap(),
        HotStats {
            pinned_bytes: 1000 + 2000,
            pinned_extents: 2,
            evictable_bytes: 0,
            evictable_extents: 0,
        }
    );
    assert!(catalog.evict_candidates(10).await.unwrap().is_empty());

    let old = ExtentId::new("x_2".to_string());
    catalog.record_cache_fill(&old, UnixMs(9000)).await.unwrap();
    let listed = catalog.evict_candidates(10).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].cache_bytes, listed[0].pinned), (3000, false));
    assert!(catalog.begin_evict(&listed[0]).await.unwrap());
    assert!(catalog.finish_evict(&listed[0]).await.unwrap());
    assert_eq!(catalog.evictable_bytes().await.unwrap(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn admin_evict_of_a_held_extent_ends_its_counts() {
    let hot = hot_with(|cfg| {
        cfg.safety_min_age_secs = WEEK_SECS;
        cfg.hot_cap_bytes = u64::MAX / 4;
    })
    .await;
    let x = hot.put("young").await;
    hot.pump_until_held().await;
    assert_eq!(hot.text(&x, "safety_state"), "held");
    hot.uncounted_fill(&x).await;
    let catalog = &hot.bridge().catalog;
    catalog
        .record_cache_fill(&x.id, hot.rig.now())
        .await
        .unwrap();
    assert_eq!(hot.evictable().await, x.cipher_size);

    let token = hot.bridge().cfg.admin_token.expose().to_string();
    let evict = Req {
        method: Method::Post,
        target: format!("/_admin/evict/{BUCKET}/young?include_safety=1"),
        headers: vec![("authorization".to_string(), format!("Bearer {token}"))],
        body: Vec::new(),
    };
    let resp = hot.rig.send(evict).await;
    resp.expect(200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["safety_deleted"], 1);
    assert!(!hot.has_safety(&x) && !hot.has_cache(&x));
    assert_eq!(hot.text(&x, "safety_state"), "deleted");
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(0));
    assert_eq!(hot.stats().await, HotStats::default());
    hot.get_ok("young").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_pinned_extent_is_never_granted_as_unpinned() {
    let hot = hot_with(|cfg| cfg.hot_cap_bytes = u64::MAX / 4).await;
    let x = hot.put("probe").await;
    let catalog = &hot.bridge().catalog;
    let now = hot.rig.now();
    hot.uncounted_fill(&x).await;
    catalog.record_cache_fill(&x.id, now).await.unwrap();
    assert_eq!(hot.text(&x, "safety_state"), "held");

    let wrong = EvictCandidate {
        pinned: false,
        ..hot.as_candidate(&x, 0)
    };
    let seq = hot.num(&x, "evict_seq");
    assert!(!catalog.begin_evict(&wrong).await.unwrap());
    assert_eq!(hot.num(&x, "evict_seq"), seq);
    let right = hot.as_candidate(&x, 0);
    assert!(right.pinned);
    assert!(catalog.begin_evict(&right).await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_one_time_cold_read_is_served_verified_without_an_r2_write_and_a_reread_fills() {
    let hot = hot_with(|cfg| cfg.cold_fill = velmora_bridge::config::ColdFill::Reread).await;
    let x = hot.released("once").await;
    let cipher = x.cipher_size;
    assert_eq!(hot.bridge().evict_batch(0).await.unwrap(), cipher);
    assert!(!hot.has_safety(&x) && !hot.has_cache(&x));

    hot.bridge().clock.advance_secs(
        u32::try_from(velmora_bridge::config::COLD_FILL_REREAD_MS / 1000).unwrap() + 60,
    );
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("once").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 1);
    assert!(!hot.has_cache(&x) && !hot.has_safety(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(0));
    assert_eq!(hot.num(&x, "last_read_at"), Some(hot.rig.now().0));
    assert_eq!(hot.evictable().await, 0);

    hot.bridge().clock.advance_secs(120);
    hot.get_ok("once").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 2);
    assert!(hot.has_cache(&x));
    assert_eq!(hot.num(&x, "hot_cache_bytes"), Some(cipher as i64));
    assert_eq!(hot.evictable().await, cipher);
    hot.get_ok("once").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_never_read_cold_extent_is_not_cached_on_its_first_read() {
    let hot = hot_with(|cfg| cfg.cold_fill = velmora_bridge::config::ColdFill::Reread).await;
    let x = hot.released("fresh").await;
    hot.bridge().evict_batch(0).await.unwrap();
    hot.sql("UPDATE extents SET last_read_at = NULL WHERE id = ?1", &x);
    let connects = hot.bridge().nntp.connects();
    hot.get_ok("fresh").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 1);
    assert!(!hot.has_cache(&x));
    assert_eq!(hot.num(&x, "last_read_at"), Some(hot.rig.now().0));
}

#[tokio::test(flavor = "current_thread")]
async fn a_small_cold_extent_needs_a_real_read_before_promotion() {
    let hot = hot_with(|cfg| cfg.cold_fill = velmora_bridge::config::ColdFill::Reread).await;
    let extent = hot.released("small-released").await;
    hot.bridge().evict_batch(0).await.unwrap();
    hot.bridge().clock.advance_secs(1);
    assert!(hot.rig.now().0 - extent.created_at.0 < READ_STAMP_MS);
    assert_eq!(hot.num(&extent, "last_read_at"), Some(extent.created_at.0));

    let connects = hot.bridge().nntp.connects();
    hot.get_ok("small-released").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 1);
    assert!(!hot.has_cache(&extent) && !hot.has_safety(&extent));
    assert_eq!(hot.num(&extent, "last_read_at"), Some(hot.rig.now().0));

    hot.get_ok("small-released").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 2);
    assert!(hot.has_cache(&extent));
    hot.get_ok("small-released").await;
    assert_eq!(hot.bridge().nntp.connects(), connects + 2);
}

async fn stalled_admission(stalled: &'static str, exec: bool) -> (Hot, ExtentRow) {
    use std::time::Duration;
    use velmora_bridge::config::{ColdFill, COLD_FILL_REREAD_MS};
    use velmora_bridge::ingress::ByteBudget;
    let mut hot = hot_with(|cfg| cfg.cold_fill = ColdFill::Reread).await;
    let bridge = Rc::get_mut(&mut hot.rig.bridge).unwrap();
    let clock = bridge.clock.clone();
    bridge.budget =
        ByteBudget::new(bridge.cfg.inflight_budget_bytes).with_sleeper(Rc::new(move |ms| {
            let clock = clock.clone();
            let due = clock.now().0 + i64::from(ms);
            Box::pin(std::future::poll_fn(move |_| {
                if clock.now().0 >= due {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }))
        }));
    let x = hot.released("stall").await;
    hot.bridge().evict_batch(0).await.unwrap();
    hot.bridge()
        .clock
        .advance_secs(u32::try_from(COLD_FILL_REREAD_MS / 1000).unwrap() + 60);
    let cat = &hot.bridge().catalog;
    let armed = || {
        if exec {
            cat.sql.stall_exec_matching.get().is_some()
        } else {
            cat.sql.stall_query_matching.get().is_some()
        }
    };
    if exec {
        cat.sql.stall_exec_matching.set(Some(stalled));
    } else {
        cat.sql.stall_query_matching.set(Some((stalled, 0)));
    }
    let req = hot
        .signer
        .sign(
            hot.rig.now(),
            Method::Get,
            &path(BUCKET, "stall"),
            &[],
            &[],
            Vec::new(),
        )
        .into_request();
    let mut handle = pin!(Rc::clone(&hot.rig.bridge).handle(req));
    let early = tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            let response = handle.as_mut().poll(cx);
            if response.is_ready() || !armed() {
                Poll::Ready(response)
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("the GET reached the stalled statement");
    let resp = match early {
        Poll::Ready(resp) => Resp::collect(resp).await,
        Poll::Pending => {
            hot.bridge().clock.advance_ms(2_000);
            tokio::time::timeout(Duration::from_secs(5), async {
                Resp::collect(handle.await).await
            })
            .await
            .expect("the GET does not wait on the stalled statement")
        }
    };
    resp.expect(200);
    assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
    assert!(resp.body == Hot::body("stall"));
    (hot, x)
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_read_stamp_does_not_cost_a_verified_cold_read() {
    let (hot, x) = stalled_admission("UPDATE extents SET last_read_at = ?2", true).await;
    assert!(!hot.has_cache(&x));
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_admission_lookup_fills_as_before() {
    let (hot, x) = stalled_admission("SELECT last_read_at FROM extents WHERE id", false).await;
    assert!(hot.has_cache(&x));
}

#[tokio::test(flavor = "current_thread")]
async fn a_ranged_cold_read_without_a_fill_serves_the_authenticated_slice() {
    use velmora_bridge::config::{ColdFill, COLD_FILL_REREAD_MS};
    let hot = hot_with(|cfg| cfg.cold_fill = ColdFill::Reread).await;
    let body: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
    hot.rig
        .put(&hot.signer, BUCKET, "slice", &body)
        .await
        .expect(200);
    let (_, xs) = hot.rig.live(&hot.bucket, "slice").await.unwrap();
    assert_eq!(xs.len(), 1);
    let x = &xs[0];
    hot.pump().await;
    assert_eq!(hot.text(x, "safety_state"), "released");
    hot.bridge().evict_batch(0).await.unwrap();
    assert!(!hot.has_cache(x) && !hot.has_safety(x));
    hot.bridge()
        .clock
        .advance_secs(u32::try_from(COLD_FILL_REREAD_MS / 1000).unwrap() + 60);
    let (from, to) = (70_001usize, 150_000usize);
    let resp = hot
        .rig
        .call(
            &hot.signer,
            Method::Get,
            &path(BUCKET, "slice"),
            &[],
            &[("range", &format!("bytes={from}-{to}"))],
            b"",
        )
        .await;
    resp.expect(206);
    assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
    assert!(resp.body == body[from..=to]);
    assert!(!hot.has_cache(x) && !hot.has_safety(x));
}

#[tokio::test(flavor = "current_thread")]
async fn an_unfilled_cold_read_is_not_counted_as_an_r2_hit() {
    use std::cell::RefCell;
    use velmora_bridge::config::{ColdFill, HotCtlMode, COLD_FILL_REREAD_MS};
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = HotCtlMode::Shadow;
        cfg.cold_fill = ColdFill::Reread;
    })
    .await;
    hot.enable_cold_wait();
    let x = hot.released("miss").await;
    hot.bridge().evict_batch(0).await.unwrap();
    hot.bridge()
        .clock
        .advance_secs(u32::try_from(COLD_FILL_REREAD_MS / 1000).unwrap() + 60);
    let tasks = Rc::new(RefCell::new(Vec::new()));
    let spawner: velmora_bridge::ingress::Spawner = {
        let tasks = Rc::clone(&tasks);
        Rc::new(move |task| tasks.borrow_mut().push(task))
    };
    let req = hot
        .signer
        .sign(
            hot.rig.now(),
            Method::Get,
            &path(BUCKET, "miss"),
            &[],
            &[],
            Vec::new(),
        )
        .into_request();
    let resp = Resp::collect(
        Rc::clone(&hot.rig.bridge)
            .handle_observed_with_background(req, &mut Default::default(), Some(spawner))
            .await,
    )
    .await;
    resp.expect(200);
    assert!(resp.body == Hot::body("miss"));
    assert!(!hot.has_cache(&x));
    assert!(tasks.borrow().is_empty(), "no R2 hit to flush");
    hot.flush_counts().await;
    assert_eq!(
        hot.bridge()
            .catalog
            .hot_ctl_load(&["hotg_48h"])
            .await
            .unwrap(),
        vec![Some(x.cipher_size as i64)]
    );
}

/// The hot-tier counter write: the one statement a counted miss makes,
/// with the hits, on a request after its GET.
const COUNT_MISS: &str = "INSERT INTO meta(k, v) VALUES";

/// How the catalogue takes hot-tier counter writes while a GET runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MissCount {
    Works,
    /// Never answers one.
    Hangs,
}

#[derive(Clone, Copy, Debug)]
struct ColdAsk {
    fills: bool,
    read_ahead: bool,
    range: Option<(usize, usize)>,
    lost_extent: Option<usize>,
    slow_put: bool,
    /// Extents of the object.
    parts: usize,
    late: Late,
    wall: Wall,
}

/// How late the GET's timers fire.
#[derive(Clone, Copy, Debug)]
enum Late {
    /// Each by this many ms.
    Every(i64),
    /// By 0, 1 and so on up to this many ms, one timer after another.
    UpTo(i64),
}

impl Late {
    fn most(self) -> i64 {
        match self {
            Self::Every(ms) | Self::UpTo(ms) => ms,
        }
    }
}

/// What the bridge's wall clock does while time moves.
#[derive(Clone, Copy, Debug)]
enum Wall {
    /// Keeps step with the timers.
    Ticks,
    /// Keeps step, and moves by `by` ms once `at` ms have passed.
    Moves { at: i64, by: i64 },
    /// As `Moves`, again in every `every` ms.
    Repeats { at: i64, by: i64, every: i64 },
    /// Stands still.
    Stands,
}

#[derive(Debug, PartialEq, Eq)]
struct ColdGot {
    status: u16,
    body_len: usize,
    broke_off: bool,
    r2_gets: u64,
    r2_puts: usize,
    cached: Vec<bool>,
    stamped: Vec<bool>,
}

struct ColdRun {
    got: ColdGot,
    /// Bytes in the miss buckets once the isolate sent what it counted.
    counted: u64,
    /// Bytes of the extents read cold.
    read: u64,
    /// What the GET waited for counter writes, by the timers.
    waited_ms: i64,
}

/// One GET of a released object that R2 does not hold. Time moves 1 ms
/// at a time, only while a counter write hangs and for 11.6 of the 12 s a
/// fill may take while a slow PUT is held. The timers follow their own
/// clock; `ask.wall` says what the wall does.
async fn cold_get(mode: config::HotCtlMode, misses: MissCount, ask: ColdAsk) -> ColdRun {
    use config::{ColdFill, COLD_FILL_REREAD_MS};
    use velmora_bridge::ingress::ByteBudget;
    use velmora_bridge::testkit::FixedClock;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = mode;
        cfg.max_extent_bytes = (LEN / ask.parts) as u64;
        cfg.slice_bytes = cfg.max_extent_bytes;
        if !ask.fills {
            cfg.cold_fill = ColdFill::Reread;
        }
    })
    .await;
    let bridge = Rc::get_mut(&mut hot.rig.bridge).unwrap();
    let timer = FixedClock::new(bridge.clock.now());
    let clock = timer.clone();
    let timers = std::cell::Cell::new(0);
    let mut budget =
        ByteBudget::new(bridge.cfg.inflight_budget_bytes).with_sleeper(Rc::new(move |ms| {
            let clock = clock.clone();
            let late = match ask.late {
                Late::Every(late) => late,
                Late::UpTo(most) => timers.replace(timers.get() + 1) % (most + 1),
            };
            let due = clock.now().plus_ms(i64::from(ms) + late);
            Box::pin(async move {
                if ms < 500 || cold_get_backoff(ms) {
                    return tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                while clock.now() < due {
                    tokio::task::yield_now().await;
                }
            })
        }));
    if ask.read_ahead {
        budget = budget.with_spawner(Rc::new(|task| {
            tokio::task::spawn_local(task);
        }));
    }
    bridge.budget = budget;

    let body = Hot::body("cold");
    hot.rig
        .put(&hot.signer, BUCKET, "cold", &body)
        .await
        .expect(200);
    let (_, xs) = hot.rig.live(&hot.bucket, "cold").await.unwrap();
    assert_eq!(xs.len(), ask.parts);
    hot.pump().await;
    // Adaptive mode keeps at least its minimum; the GET starts from none.
    let ctl = std::mem::replace(&mut hot.cfg_mut().hot_ctl.mode, config::HotCtlMode::Fixed);
    let held = |hot: &Hot| xs.iter().any(|x| hot.has_cache(x) || hot.has_safety(x));
    for _ in 0..ask.parts {
        if !held(&hot) {
            break;
        }
        hot.bridge().evict_batch(0).await.unwrap();
    }
    assert!(!held(&hot));
    hot.cfg_mut().hot_ctl.mode = ctl;
    if !ask.fills {
        let reread_secs = u32::try_from(COLD_FILL_REREAD_MS / 1000).unwrap();
        hot.bridge().clock.advance_secs(reread_secs + 60);
    }
    let cat = &hot.bridge().catalog;
    if let Some(lost) = ask.lost_extent {
        for row in cat.stored_plan(&xs[lost].id).await.unwrap().rows {
            hot.server.hide(&row.message_id).await;
        }
    }
    if misses == MissCount::Hangs {
        cat.sql.hang_exec_matching.set(Some(COUNT_MISS));
    }

    let (cache, safety) = (&hot.bridge().cache, &hot.bridge().safety);
    if ask.slow_put {
        *cache.hold_put_prefix.borrow_mut() = Some(xs[0].id.cache_key());
    }
    let r2_gets = || cache.gets_under("") + safety.gets_under("");
    let r2_puts = || cache.puts.borrow().len() + safety.puts.borrow().len();
    let before = (r2_gets(), r2_puts());
    let stamps: Vec<_> = xs.iter().map(|x| hot.num(x, "last_read_at")).collect();
    let (from, to) = ask.range.unwrap_or((0, LEN - 1));
    let range = format!("bytes={from}-{to}");
    let headers: &[(&str, &str)] = match ask.range {
        Some(_) => &[("range", &range)],
        None => &[],
    };
    let cold_path = path(BUCKET, "cold");
    let asked = hot
        .rig
        .call(&hot.signer, Method::Get, &cold_path, &[], headers, b"");
    let mut waited_ms = 0;
    let resp = {
        let wall = &hot.bridge().clock;
        let mut moved = 0;
        let mut tick = || {
            timer.advance_ms(1);
            moved += 1;
            match ask.wall {
                Wall::Ticks => wall.advance_ms(1),
                Wall::Moves { at, by } => wall.advance_ms(if at == moved { 1 + by } else { 1 }),
                Wall::Repeats { at, by, every } => {
                    let due = (moved - 1) % every + 1 == at;
                    wall.advance_ms(if due { 1 + by } else { 1 });
                }
                Wall::Stands => {}
            }
        };
        let hang = async {
            let mut put_ms = 0;
            loop {
                if cache.held.get() && put_ms < 11_600 {
                    tick();
                    put_ms += 1;
                } else if cache.held.get() {
                    *cache.hold_put_prefix.borrow_mut() = None;
                }
                if cat.sql.hanging_execs.get() > 0 {
                    tick();
                    waited_ms += 1;
                }
                tokio::task::yield_now().await;
            }
        };
        // The GET sees each step of the clock before the next.
        tokio::select! {
            biased;
            resp = asked => resp,
            () = hang => unreachable!(),
        }
    };
    if resp.status < 300 {
        assert!(body[from..=to].starts_with(&resp.body), "other bytes");
    }
    assert_eq!(hot.bridge().nntp.live(), 0);
    assert_eq!(hot.bridge().budget.in_use(), 0);
    assert_eq!(
        cat.sql.hanging_execs.get(),
        0,
        "a GET sends no counter write"
    );
    cat.sql.hang_exec_matching.set(None);
    let got = ColdGot {
        status: resp.status,
        body_len: resp.body.len(),
        broke_off: resp.stream_error.is_some(),
        r2_gets: r2_gets() - before.0,
        r2_puts: r2_puts() - before.1,
        cached: xs.iter().map(|x| hot.has_cache(x)).collect(),
        stamped: xs
            .iter()
            .zip(stamps)
            .map(|(x, before)| hot.num(x, "last_read_at") != before)
            .collect(),
    };
    hot.flush_counts().await;
    let misses = cat.hot_ctl_load(&hotctl::MISS_KEYS).await.unwrap();
    ColdRun {
        counted: misses.into_iter().flatten().sum::<i64>() as u64,
        read: xs
            .iter()
            .zip(&got.stamped)
            .filter_map(|(x, read)| read.then_some(x.cipher_size))
            .sum(),
        got,
        waited_ms,
    }
}

/// Whole bodies read ahead or pulled, a fill held for 11.6 of its 12 s,
/// ranges and lost extents: a GET in shadow mode serves what fixed mode
/// serves, waits for no counter write, and counts each cold read once.
async fn cold_gets_match_fixed_mode(fills: bool) {
    use config::HotCtlMode::{Fixed, Shadow};
    let whole = ColdAsk {
        fills,
        read_ahead: true,
        range: None,
        lost_extent: None,
        slow_put: false,
        parts: 4,
        late: Late::Every(0),
        wall: Wall::Ticks,
    };
    let within = |from, to| ColdAsk {
        range: Some((from, to)),
        ..whole
    };
    let losing = |extent| ColdAsk {
        lost_extent: Some(extent),
        ..whole
    };
    let pulled = ColdAsk {
        read_ahead: false,
        ..whole
    };
    let slow_put = ColdAsk {
        slow_put: fills,
        ..whole
    };
    let local = tokio::task::LocalSet::new();
    for (ask, status, sent) in [
        (whole, 200, Some(LEN)),
        (pulled, 200, Some(LEN)),
        (slow_put, 200, Some(LEN)),
        (within(12_345, 17_000), 206, Some(4_656)),
        (within(5_000, 34_999), 206, Some(30_000)),
        (losing(0), 503, None),
        (losing(2), 200, Some(LEN / 2)),
    ] {
        let fixed = local
            .run_until(cold_get(Fixed, MissCount::Works, ask))
            .await;
        assert_eq!(fixed.got.status, status, "{ask:?}");
        if let Some(sent) = sent {
            assert_eq!(fixed.got.body_len, sent, "{ask:?}");
        }
        assert_eq!(fixed.got.broke_off, ask.lost_extent == Some(2), "{ask:?}");
        assert_eq!(fixed.counted, 0);
        for misses in [MissCount::Works, MissCount::Hangs] {
            let run = local.run_until(cold_get(Shadow, misses, ask)).await;
            assert_eq!(run.got, fixed.got, "{misses:?} {ask:?}");
            assert_eq!(run.waited_ms, 0, "{misses:?} {ask:?}");
            assert_eq!(run.counted, run.read, "{misses:?} {ask:?}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_filled_cold_get_in_shadow_mode_serves_as_in_fixed_mode() {
    cold_gets_match_fixed_mode(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_unfilled_cold_get_in_shadow_mode_serves_as_in_fixed_mode() {
    cold_gets_match_fixed_mode(false).await;
}

/// Bodies of `parts` extents with timers `late` and the wall doing `wall`,
/// with counter writes taken or never answered: the body waits at most
/// 500 ms and one timer's lateness for its counts, serves fixed mode's
/// bytes and counts every cold read once.
async fn counts_never_hold_the_body(fills: bool, cases: &[(usize, Late, Wall)]) {
    use config::HotCtlMode::{Fixed, Shadow};
    let local = tokio::task::LocalSet::new();
    let mut fixed = std::collections::HashMap::new();
    let mut wrong = Vec::new();
    for read_ahead in [false, true] {
        for &(parts, late, wall) in cases {
            let ask = ColdAsk {
                fills,
                read_ahead,
                range: None,
                lost_extent: None,
                slow_put: false,
                parts,
                late,
                wall,
            };
            if let std::collections::hash_map::Entry::Vacant(slot) =
                fixed.entry((parts, read_ahead))
            {
                let run = local
                    .run_until(cold_get(Fixed, MissCount::Works, ask))
                    .await;
                slot.insert(run.got);
            }
            for misses in [MissCount::Works, MissCount::Hangs] {
                let run = local.run_until(cold_get(Shadow, misses, ask)).await;
                assert_eq!(run.got, fixed[&(parts, read_ahead)], "{misses:?} {ask:?}");
                if run.waited_ms > 500 + late.most() || run.counted != run.read {
                    wrong.push(format!(
                        "{misses:?} {ask:?}: waited {} ms, counted {} of {} bytes",
                        run.waited_ms, run.counted, run.read
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Many quick reads, every timer late, the wall still, stepping back or
/// ticking.
async fn late_timers_never_add_up(fills: bool) {
    let back = Wall::Moves { at: 3, by: -2 };
    let cases = [
        (64, Late::Every(2), Wall::Stands),
        (16, Late::UpTo(7), back),
        (16, Late::Every(7), Wall::Ticks),
    ];
    counts_never_hold_the_body(fills, &cases).await;
}

#[tokio::test(flavor = "current_thread")]
async fn late_timers_never_add_up_on_a_filled_cold_get() {
    late_timers_never_add_up(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn late_timers_never_add_up_on_an_unfilled_cold_get() {
    late_timers_never_add_up(false).await;
}

/// The wall steps back or ahead again and again, once, or stands, with
/// every timer late.
async fn wall_steps_never_add_up(fills: bool) {
    let walls = [
        Wall::Repeats {
            at: 60,
            by: -10,
            every: 70,
        },
        Wall::Repeats {
            at: 5,
            by: -3,
            every: 9,
        },
        Wall::Repeats {
            at: 30,
            by: -20,
            every: 40,
        },
        Wall::Repeats {
            at: 50,
            by: 40,
            every: 100,
        },
        Wall::Moves { at: 60, by: -10 },
        Wall::Moves { at: 120, by: 300 },
        Wall::Stands,
        Wall::Ticks,
    ];
    let cases: Vec<_> = [Late::Every(7), Late::UpTo(7)]
        .into_iter()
        .flat_map(|late| walls.map(|wall| (8, late, wall)))
        .chain([(4, Late::Every(7), Wall::Moves { at: 60, by: -10 })])
        .collect();
    counts_never_hold_the_body(fills, &cases).await;
}

#[tokio::test(flavor = "current_thread")]
async fn wall_steps_never_add_up_on_a_filled_cold_get() {
    wall_steps_never_add_up(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn wall_steps_never_add_up_on_an_unfilled_cold_get() {
    wall_steps_never_add_up(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_counter_write_holds_no_get_and_its_miss_reaches_the_controller() {
    use std::cell::RefCell;
    let mut hot = hot_with(|cfg| {
        cfg.hot_ctl.mode = config::HotCtlMode::Shadow;
        cfg.hot_ctl.min_reads = 0;
    })
    .await;
    hot.enable_cold_wait();
    let x = hot.released("lost").await;
    hot.bridge().evict_batch(0).await.unwrap();
    hot.set_cap(100 * GIB);
    let (baseline, _) = hot.dispatch_and_evict().await;
    assert_eq!(baseline.hot_ctl.unwrap().reason, "hold_err");

    let cat = &hot.bridge().catalog;
    cat.sql.hang_exec_matching.set(Some(COUNT_MISS));
    hot.get_ok("lost").await;
    assert_eq!(cat.sql.hanging_execs.get(), 0);
    cat.sql.hang_exec_matching.set(None);

    let tasks = Rc::new(RefCell::new(Vec::new()));
    let spawner: velmora_bridge::ingress::Spawner = {
        let tasks = Rc::clone(&tasks);
        Rc::new(move |task| tasks.borrow_mut().push(task))
    };
    for _ in 0..2 {
        let req = hot
            .signer
            .sign(
                hot.rig.now(),
                Method::Get,
                &path(BUCKET, "lost"),
                &[],
                &[],
                Vec::new(),
            )
            .into_request();
        let resp = Rc::clone(&hot.rig.bridge)
            .handle_observed_with_background(
                req,
                &mut Default::default(),
                Some(Rc::clone(&spawner)),
            )
            .await;
        Resp::collect(resp).await.expect(200);
        let task = tasks.borrow_mut().pop().expect("a flush is queued");
        task.await;
        hot.bridge().clock.advance_secs(1800);
    }
    // The fixture read it within the hour: its miss is a reuse, not a first read.
    let bytes = Some(x.cipher_size as i64);
    let mut misses = vec![None; hotctl::MISS_KEYS.len()];
    misses[0] = bytes;
    assert_eq!(cat.hot_ctl_load(&[hotctl::HIT_KEY]).await.unwrap(), [bytes]);
    assert_eq!(cat.hot_ctl_load(&hotctl::MISS_KEYS).await.unwrap(), misses);
    let (hour, _) = hot.dispatch_and_evict().await;
    let ctl = hour.hot_ctl.unwrap();
    assert_eq!(
        (ctl.reason, ctl.step, ctl.target),
        ("hold", "hold", 100 * GIB)
    );
}

#[cfg(feature = "testkit-pg")]
mod open_counts {
    use futures_util::future::LocalBoxFuture;

    use super::*;

    /// Permits held in memory, as production's Durable Object holds them.
    #[derive(Default)]
    struct MemoryPermits {
        held: std::cell::RefCell<Vec<ports::Permit>>,
        issued: std::cell::Cell<u64>,
    }

    impl gate::PermitGate for MemoryPermits {
        fn active(&self) -> bool {
            true
        }
        fn acquire<'a>(
            &'a self,
            p: &'a ProviderConfig,
            class: ports::PermitClass,
            _: &'a str,
        ) -> LocalBoxFuture<'a, Result<Option<ports::Permit>>> {
            let mut held = self.held.borrow_mut();
            let taken = |slot: &u32| held.iter().any(|h| h.provider == p.id && h.slot == *slot);
            let permit = (0..p.max_conns).find(|slot| !taken(slot)).map(|slot| {
                self.issued.set(self.issued.get() + 1);
                ports::Permit {
                    provider: p.id.clone(),
                    slot,
                    token: self.issued.get(),
                    class,
                }
            });
            held.extend(permit.clone());
            Box::pin(async { Ok(permit) })
        }
        fn renew<'a>(
            &'a self,
            permits: &'a [ports::Permit],
        ) -> LocalBoxFuture<'a, Result<Vec<bool>>> {
            Box::pin(async { Ok(vec![true; permits.len()]) })
        }
        fn release<'a>(&'a self, permit: &'a ports::Permit) -> LocalBoxFuture<'a, Result<()>> {
            self.forget(permit);
            Box::pin(async { Ok(()) })
        }
        fn forget(&self, permit: &ports::Permit) {
            self.held.borrow_mut().retain(|h| h.token != permit.token);
        }
        fn load(&self) -> LocalBoxFuture<'_, Result<Vec<gate::GateLoad>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn hint(&self, _: UnixMs) -> Vec<gate::GateLoad> {
            Vec::new()
        }
        fn unowned(&self) -> bool {
            false
        }
        fn sweep<'a>(&'a self, _: &'a [String]) -> LocalBoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// Keeps every counter transaction open after its first row, until a row in
    /// `count_gate` lets it end: by its COMMIT, or by an error if `fails`. The
    /// sequence shows from outside that one is open.
    const HOLD_COUNTS: &str = "CREATE SEQUENCE counts_open; \
    CREATE TABLE count_gate (fails boolean NOT NULL); \
    CREATE FUNCTION hold_count() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
        PERFORM nextval('counts_open'); \
        WHILE NOT EXISTS (SELECT FROM count_gate) LOOP PERFORM pg_sleep(0.01); END LOOP; \
        IF (SELECT fails FROM count_gate) THEN RAISE EXCEPTION 'count refused'; END IF; \
        RETURN NULL; END $$; \
    CREATE TRIGGER hold_count AFTER INSERT OR UPDATE ON meta FOR EACH ROW \
        WHEN (NEW.k LIKE 'hotc%' OR NEW.k LIKE 'hotg%') EXECUTE FUNCTION hold_count()";

    /// Objects of four extents each with no copy in R2, and for `gone` none
    /// on Usenet either. With `gated`, permits come from memory.
    pub(super) async fn evicted(
        mut hot: Hot,
        gated: bool,
        keys: &[&'static str],
    ) -> (Hot, std::collections::HashMap<&'static str, Vec<ExtentRow>>) {
        if gated {
            let bridge = Rc::try_unwrap(hot.rig.bridge).ok().unwrap();
            let gate = Rc::new(MemoryPermits::default());
            hot.rig.bridge = Rc::new(Bridge {
                catalog: sql::SqlCatalog::with_gate(bridge.catalog.sql, gate),
                ..bridge
            });
        }
        hot.enable_cold_wait();
        let mut extents = std::collections::HashMap::new();
        for &key in keys {
            let body = Hot::body(key);
            let put = hot.rig.put(&hot.signer, BUCKET, key, &body);
            put.await.expect(200);
            extents.insert(key, hot.rig.live(&hot.bucket, key).await.unwrap().1);
        }
        hot.pump().await;
        while extents
            .values()
            .flatten()
            .any(|x| hot.has_cache(x) || hot.has_safety(x))
        {
            hot.bridge().evict_batch(0).await.unwrap();
        }
        for x in &extents["gone"] {
            for row in hot.bridge().catalog.stored_plan(&x.id).await.unwrap().rows {
                hot.server.hide(&row.message_id).await;
            }
        }
        (hot, extents)
    }

    pub(super) async fn writer_lock_holders(db: &TestSql) -> Vec<Row> {
        let held = format!(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
             AND (classid::bigint << 32) | objid::bigint = '{}'::bigint",
            db.postgres_lock_key().unwrap()
        );
        db.fixture_query(&held, &[]).await.unwrap()
    }

    /// Cold GETs while an earlier request's counter transaction stays open in
    /// PostgreSQL. They end before it does, so no time limit is involved: each
    /// serves its bytes, or its own error. The counts then land, or are lost
    /// and reported, in full.
    async fn cold_gets_beside_an_open_count(fills: bool, gated: bool, fails: bool) {
        if !TestSql::postgres_selected() {
            return;
        }
        let hot = hot_with(|cfg| {
            cfg.hot_ctl.mode = config::HotCtlMode::Shadow;
            cfg.max_extent_bytes = (LEN / 4) as u64;
            cfg.slice_bytes = cfg.max_extent_bytes;
            if !fills {
                cfg.cold_fill = config::ColdFill::Reread;
            }
        })
        .await;
        velmora_bridge::trace::log_alerts(|line| ALERTS.with_borrow_mut(|a| a.push(line.into())));
        let keys = ["day", "fortnight", "slow", "gone", "fixed"];
        let (hot, extents) = evicted(hot, gated, &keys).await;
        let cat = &hot.bridge().catalog;
        // Two ages of reuse: the open transaction has two statements.
        hot.bridge().clock.advance_secs(90_000);
        hot.get_ok("day").await;
        hot.bridge().clock.advance_secs(WEEK_SECS);
        hot.get_ok("fortnight").await;
        let size = |key: &str| {
            extents[key]
                .iter()
                .map(|x| x.cipher_size as i64)
                .sum::<i64>()
        };

        let db = &cat.sql.inner;
        db.fixture_script(HOLD_COUNTS).unwrap();
        let flush: Rc<std::cell::RefCell<Option<tokio::task::JoinHandle<()>>>> = Rc::default();
        let spawner: velmora_bridge::ingress::Spawner = {
            let flush = Rc::clone(&flush);
            Rc::new(move |task| {
                let last = flush.borrow_mut().replace(tokio::task::spawn_local(task));
                assert!(last.is_none(), "one flush is due");
            })
        };
        let get = |key: &'static str, background| {
            let req = hot
                .signer
                .sign(
                    hot.rig.now(),
                    Method::Get,
                    &path(BUCKET, key),
                    &[],
                    &[],
                    Vec::new(),
                )
                .into_request();
            let bridge = Rc::clone(&hot.rig.bridge);
            async move {
                let mut seen = Default::default();
                let resp = bridge.handle_observed_with_background(req, &mut seen, background);
                Resp::collect(resp.await).await
            }
        };
        get("nothing", Some(spawner)).await.expect(404);
        let flush = flush.borrow_mut().take().expect("a flush is due");
        let open = "SELECT count(*) FROM counts_open WHERE is_called";
        while db.fixture_query(open, &[]).await.unwrap() != [[SqlValue::Int(1)]] {
            assert!(!flush.is_finished(), "the counts are held open");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let started = hot.bridge().clock.now().0;
        let slow = get("slow", None).await;
        let gone = get("gone", None).await;
        assert!(!flush.is_finished(), "the GETs ended before the counts");
        slow.expect(200);
        assert!(slow.stream_error.is_none(), "{:?}", slow.stream_error);
        assert!(slow.body == Hot::body("slow"), "other bytes");
        assert_eq!(extents["slow"].iter().all(|x| hot.has_cache(x)), fills);
        let mut stamps = extents["slow"].iter().map(|x| hot.num(x, "last_read_at"));
        assert!(
            stamps.all(|at| at.is_some_and(|at| at >= started)),
            "a read lost its stamp"
        );
        gone.expect(503);
        let counts = cat.hot_ctl_load(&hotctl::MISS_KEYS).await.unwrap();
        assert!(counts.iter().all(Option::is_none), "nothing is committed");

        db.fixture_script(&format!("INSERT INTO count_gate VALUES ({fails})"))
            .unwrap();
        if fails {
            // The first report of the doubt fails as the counts did.
            let sql = format!("{open} AND last_value > 1");
            while db.fixture_query(&sql, &[]).await.unwrap() != [[SqlValue::Int(1)]] {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            db.fixture_script("UPDATE count_gate SET fails = false")
                .unwrap();
        }
        flush.await.unwrap();
        let landed = |key| (!fails).then(|| size(key));
        let keys = ["hotg_48h", "hotg_14d", hotctl::UNSURE_KEY];
        assert_eq!(
            cat.hot_ctl_load(&keys).await.unwrap(),
            [landed("day"), landed("fortnight"), fails.then_some(1)]
        );
        assert_eq!(unsure_alerts(), usize::from(fails));
        let held = writer_lock_holders(db).await;
        assert_eq!(held, [[SqlValue::Int(0)]], "the writer lock is free");

        hot.flush_counts().await;
        let cat = &hot.bridge().catalog;
        let read: i64 = size("slow") + landed("fortnight").unwrap_or(0);
        assert_eq!(cat.hot_ctl_load(&["hotg_14d"]).await.unwrap(), [Some(read)]);

        let mut hot = hot;
        hot.cfg_mut().hot_ctl.mode = config::HotCtlMode::Fixed;
        hot.get_ok("fixed").await;
        assert_eq!(
            velmora_bridge::testkit::take_hot_counters(),
            hotctl::Counters::NONE
        );
    }

    macro_rules! beside_an_open_count {
    ($($name:ident: $fills:literal, $gated:literal, $fails:literal;)*) => {$(
        #[tokio::test(flavor = "current_thread")]
        async fn $name() {
            tokio::task::LocalSet::new()
                .run_until(cold_gets_beside_an_open_count($fills, $gated, $fails))
                .await;
        }
    )*};
}

    beside_an_open_count! {
        an_open_count_fails_no_filled_get_with_gate_permits: true, true, false;
        an_open_count_fails_no_direct_get_with_gate_permits: false, true, false;
        an_open_count_fails_no_filled_get_with_catalogue_permits: true, false, false;
        an_open_count_fails_no_direct_get_with_catalogue_permits: false, false, false;
        a_refused_count_fails_no_filled_get_and_is_reported: true, true, true;
        a_refused_count_fails_no_direct_get_and_is_reported: false, false, true;
        a_refused_count_fails_no_filled_get_with_catalogue_permits: true, false, true;
        a_refused_count_fails_no_direct_get_with_gate_permits: false, true, true;
    }
}

#[cfg(feature = "testkit-pg")]
mod open_write {
    use super::open_counts::{evicted, writer_lock_holders};
    use super::*;

    /// The catalogue write that stays open while the GETs run.
    #[derive(Clone, Copy, PartialEq)]
    enum Open {
        /// The eviction cursor, under the writer lock.
        Cursor,
        /// The renewal of a drill permit of an account in another pool.
        Renewal,
        /// The renewal of a read permit of the GETs' own account, which has no
        /// pool. It is late: on their clock, that permit has expired.
        LateRenewal,
    }

    /// Keeps the write open until a row in `write_gate` lets it commit.
    const HOLD_WRITE: &str = "CREATE SEQUENCE write_open; CREATE TABLE write_gate (); \
        CREATE FUNCTION hold_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
            PERFORM nextval('write_open'); \
            WHILE NOT EXISTS (SELECT FROM write_gate) LOOP PERFORM pg_sleep(0.01); END LOOP; \
            RETURN NULL; END $$; \
        CREATE TRIGGER hold_write AFTER INSERT OR UPDATE ON scan_cursors FOR EACH ROW \
            WHEN (NEW.k = 'evict') EXECUTE FUNCTION hold_write(); \
        CREATE TRIGGER hold_write AFTER UPDATE ON provider_permits FOR EACH ROW \
            WHEN (NEW.holder = 'other' AND NEW.lease_until > OLD.lease_until) \
            EXECUTE FUNCTION hold_write()";

    /// Cold GETs while a catalogue write that they do not need is open. They end
    /// before it does, so no time limit is involved: each serves its bytes, or
    /// its own error, and everything it records is there.
    async fn cold_gets_beside_an_open_write(
        open: Open,
        fills: bool,
        gated: bool,
        pool: Option<&str>,
    ) {
        if !TestSql::postgres_selected() {
            return;
        }
        let hot = hot_with(|cfg| {
            cfg.max_extent_bytes = (LEN / 4) as u64;
            cfg.slice_bytes = cfg.max_extent_bytes;
            if !fills {
                cfg.cold_fill = config::ColdFill::Reread;
            }
            for p in &mut cfg.providers {
                p.pool = pool.map(Into::into);
                p.pool_max_conns = pool.map(|_| p.max_conns);
            }
        })
        .await;
        let keys = ["slow", "gone", "left", "repair"];
        let (hot, extents) = evicted(hot, gated, &keys).await;
        let cat = &hot.bridge().catalog;
        let strike = ProviderFault::SessionFailed;
        cat.provider_failed("p0", strike, hot.rig.now())
            .await
            .unwrap();

        let db = &cat.sql.inner;
        for x in &extents["repair"] {
            // Its fill is stored as its safety copy.
            let unproven = "UPDATE extents SET release_evidence = NULL WHERE id = ?1";
            let id = [SqlValue::Text(x.id.as_str().into())];
            db.fixture_exec(unproven, &id).await.unwrap();
        }
        let mut account = hot.bridge().cfg.providers[0].clone();
        let class = match open {
            Open::LateRenewal => ports::PermitClass::Read,
            _ => {
                (account.id, account.pool) = ("other".into(), Some("elsewhere".into()));
                account.drill_conns = 1;
                ports::PermitClass::Drill
            }
        };
        let permit = cat.acquire_permit(&account, class, "other", hot.rig.now());
        let permit = permit.await.unwrap().unwrap();
        db.fixture_script(HOLD_WRITE).unwrap();
        // The renewal has read its clock just before the permit expires.
        let life = i64::from(ports::READ_PERMIT_SECS) * 1000;
        let read_at = hot.rig.now().plus_ms(life - 1);
        hot.bridge().clock.advance_ms(life + 1);
        let write = {
            let (bridge, permit) = (Rc::clone(&hot.rig.bridge), permit.clone());
            tokio::task::spawn_local(async move {
                let cat = &bridge.catalog;
                match open {
                    Open::Cursor => cat
                        .set_evict_cursor(&EvictCursor::Start)
                        .await
                        .map(|()| true),
                    Open::Renewal | Open::LateRenewal => cat.renew_permit(&permit, read_at).await,
                }
            })
        };
        let is_open = "SELECT count(*) FROM write_open WHERE is_called";
        while db.fixture_query(is_open, &[]).await.unwrap() != [[SqlValue::Int(1)]] {
            assert!(!write.is_finished(), "the write is held open");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let started = hot.rig.now().0;
        // Each call outlasts a renewal, so a read renews its slot before the next.
        let nntp = &hot.bridge().nntp;
        nntp.slow(
            &hot.bridge().clock,
            i64::from(ports::READ_RENEW_SECS) * 1000,
        );
        hot.get_ok("slow").await;
        hot.get_ok("repair").await;
        hot.get("gone")
            .await
            .expect_error(503, "ServiceUnavailable");
        for (key, cached, repaired) in [("slow", fills, false), ("repair", false, true)] {
            for x in &extents[key] {
                let bytes = |stored| Some(if stored { x.cipher_size as i64 } else { 0 });
                let stamped = hot.num(x, "last_read_at") >= Some(started);
                assert!(repaired || stamped, "{key}: no stamp");
                assert_eq!(hot.num(x, "hot_cache_bytes"), bytes(cached), "{key}");
                assert_eq!(hot.num(x, "hot_safety_bytes"), bytes(repaired), "{key}");
                assert_eq!((hot.has_cache(x), hot.has_safety(x)), (cached, repaired));
            }
        }
        let left = [
            "SELECT count(*) FROM provider_permits WHERE lease_until > 0 AND holder <> 'other'",
            "SELECT count(*) FROM provider_health WHERE failures > 0",
        ];
        for sql in left {
            let rows = db.fixture_query(sql, &[]).await.unwrap();
            assert_eq!(rows, [[SqlValue::Int(0)]], "{sql}");
        }

        // A client that hangs up after the headers leaves its slots to expire.
        let call = hot.signer.sign(
            hot.rig.now(),
            Method::Get,
            &path(BUCKET, "left"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&hot.rig.bridge).handle(call.into_request()).await;
        assert_eq!(resp.status, 200);
        drop(resp);
        hot.bridge().clock.advance_secs(ports::READ_PERMIT_SECS + 1);
        hot.get_ok("left").await;

        assert!(!write.is_finished(), "the GETs ended before the write");
        db.fixture_script("INSERT INTO write_gate DEFAULT VALUES")
            .unwrap();
        assert!(write.await.unwrap().unwrap(), "the write is kept");
        if open == Open::Cursor {
            assert_eq!(cat.evict_cursor().await.unwrap(), EvictCursor::Start);
        }
        cat.release_permit(&permit).await.unwrap();
        assert_eq!(writer_lock_holders(db).await, [[SqlValue::Int(0)]]);
    }

    macro_rules! beside_an_open_write {
        ($($name:ident: $open:ident, $fills:literal, $gated:literal, $pool:expr;)*) => {$(
            #[tokio::test(flavor = "current_thread")]
            async fn $name() {
                tokio::task::LocalSet::new()
                    .run_until(cold_gets_beside_an_open_write(Open::$open, $fills, $gated, $pool))
                    .await;
            }
        )*};
    }

    beside_an_open_write! {
        an_open_write_fails_no_filled_get_with_gate_permits: Cursor, true, true, Some("bundle");
        an_open_write_fails_no_direct_get_with_gate_permits: Cursor, false, true, Some("bundle");
        an_open_write_fails_no_filled_get_with_catalogue_permits: Cursor, true, false, Some("bundle");
        an_open_write_fails_no_direct_get_with_catalogue_permits: Cursor, false, false, Some("bundle");
        an_open_permit_write_fails_no_filled_get_with_gate_permits: Renewal, true, true, Some("bundle");
        an_open_permit_write_fails_no_direct_get_with_gate_permits: Renewal, false, true, Some("bundle");
        an_open_permit_write_fails_no_filled_get_with_catalogue_permits: Renewal, true, false, Some("bundle");
        an_open_permit_write_fails_no_direct_get_with_catalogue_permits: Renewal, false, false, Some("bundle");
        an_open_late_renewal_fails_no_filled_get_beside_a_free_slot: LateRenewal, true, false, None;
        an_open_late_renewal_fails_no_direct_get_beside_a_free_slot: LateRenewal, false, false, None;
        an_open_write_fails_no_filled_get_with_unpooled_catalogue_permits: Cursor, true, false, None;
        an_open_write_fails_no_direct_get_with_unpooled_catalogue_permits: Cursor, false, false, None;
    }
}

thread_local! {
    static ALERTS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn alerts(prefix: &str) -> usize {
    ALERTS.with_borrow(|lines| lines.iter().filter(|l| l.starts_with(prefix)).count())
}

fn unsure_alerts() -> usize {
    alerts("hot-counters-unsure")
}

/// What a counter flush does when it reaches the catalogue.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Flush {
    Lands,
    FailsBeforeCommit,
    LosesItsReply,
}

/// A shadow controller at #505's bounds, a baseline taken, and an object
/// whose only extent was evicted. Other isolates count 200 MB an hour
/// (`other`), so a lost cold read decides between hold and shrink.
struct Counted {
    hot: Hot,
    extent: ExtentRow,
    tasks: Rc<std::cell::RefCell<Vec<futures_util::future::LocalBoxFuture<'static, ()>>>>,
    spawner: velmora_bridge::ingress::Spawner,
    /// Waits of a second or more outside a GET: they move the clock at once.
    slept: Rc<std::cell::RefCell<Vec<u32>>>,
    in_get: Rc<std::cell::Cell<bool>>,
}

impl Counted {
    async fn new() -> Self {
        let mut hot = hot_with(|cfg| {
            cfg.hot_ctl.mode = config::HotCtlMode::Shadow;
            cfg.hot_ctl.min_reads = 200;
            cfg.hot_ctl.max_bytes = Some(100 * GIB);
            cfg.inflight_budget_bytes = 48 << 20;
        })
        .await;
        let slept = Rc::new(std::cell::RefCell::new(Vec::new()));
        let in_get = Rc::new(std::cell::Cell::new(false));
        {
            let bridge = Rc::get_mut(&mut hot.rig.bridge).unwrap();
            let (clock, slept, in_get) =
                (bridge.clock.clone(), Rc::clone(&slept), Rc::clone(&in_get));
            bridge.budget =
                velmora_bridge::ingress::ByteBudget::new(bridge.cfg.inflight_budget_bytes)
                    .with_sleeper(Rc::new(move |ms| {
                        let (clock, slept) = (clock.clone(), Rc::clone(&slept));
                        let real = ms < 1_000 || in_get.get();
                        Box::pin(async move {
                            if real {
                                let ms = std::time::Duration::from_millis(u64::from(ms));
                                return tokio::time::sleep(ms).await;
                            }
                            slept.borrow_mut().push(ms);
                            clock.advance_ms(i64::from(ms));
                            tokio::task::yield_now().await;
                        })
                    }));
        }
        velmora_bridge::trace::log_alerts(|line| ALERTS.with_borrow_mut(|a| a.push(line.into())));
        let extent = hot.released("counted").await;
        hot.bridge().evict_batch(0).await.unwrap();
        hot.set_cap(100 * GIB);
        let (baseline, _) = hot.dispatch_and_evict().await;
        assert_eq!(baseline.hot_ctl.unwrap().reason, "hold_err");
        let tasks = Rc::new(std::cell::RefCell::new(Vec::new()));
        let spawner: velmora_bridge::ingress::Spawner = {
            let tasks = Rc::clone(&tasks);
            Rc::new(move |task| tasks.borrow_mut().push(task))
        };
        Self {
            hot,
            extent,
            tasks,
            spawner,
            slept,
            in_get,
        }
    }

    async fn cold_read(&self) {
        self.in_get.set(true);
        self.hot.get_ok("counted").await;
        self.in_get.set(false);
    }

    async fn other(&self) {
        let mut other = hotctl::Counters {
            hit: 194_000_000,
            ..hotctl::Counters::NONE
        };
        other.miss[0] = 6_000_000;
        let cat = &self.hot.bridge().catalog;
        cat.hot_counters_add(&other).await.unwrap();
    }

    /// One GET as the Worker serves it: the bytes, and the flush it left
    /// to run after the response, if any.
    async fn get(&self) -> Option<futures_util::future::LocalBoxFuture<'static, ()>> {
        self.in_get.set(true);
        let hot = &self.hot;
        let req = hot
            .signer
            .sign(
                hot.rig.now(),
                Method::Get,
                &path(BUCKET, "counted"),
                &[],
                &[],
                Vec::new(),
            )
            .into_request();
        let resp = Rc::clone(&hot.rig.bridge)
            .handle_observed_with_background(
                req,
                &mut Default::default(),
                Some(Rc::clone(&self.spawner)),
            )
            .await;
        let resp = Resp::collect(resp).await;
        self.in_get.set(false);
        resp.expect(200);
        assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
        assert!(
            resp.body == Hot::body("counted"),
            "GET returned other bytes"
        );
        let mut tasks = self.tasks.borrow_mut();
        assert!(tasks.len() <= 1, "one flush per GET");
        tasks.pop()
    }

    async fn run(&self, flush: futures_util::future::LocalBoxFuture<'static, ()>, how: Flush) {
        let sql = &self.hot.bridge().catalog.sql;
        match how {
            Flush::Lands => {}
            Flush::FailsBeforeCommit => sql.fail_batches.set(1),
            Flush::LosesItsReply => sql.lose_batch_matching.set(Some(COUNT_MISS)),
        }
        flush.await;
        assert_eq!(sql.fail_batches.get(), 0);
        assert_eq!(sql.lose_batch_matching.get(), None);
    }

    /// A cold read, then two GETs of it half an hour apart. Each request
    /// first sends what is due: the first only the miss, the second only
    /// the hit. `first` is what happens to the first.
    async fn hour(&self, first: Flush) -> (Vec<Option<i64>>, Vec<Option<i64>>) {
        self.other().await;
        self.cold_read().await;
        let clock = &self.hot.bridge().clock;
        for how in [first, Flush::Lands] {
            let flush = self.get().await.expect("a flush is queued");
            self.run(flush, how).await;
            clock.advance_secs(1800);
        }
        self.stored().await
    }

    async fn stored(&self) -> (Vec<Option<i64>>, Vec<Option<i64>>) {
        let cat = &self.hot.bridge().catalog;
        (
            cat.hot_ctl_load(&[hotctl::HIT_KEY]).await.unwrap(),
            cat.hot_ctl_load(&hotctl::MISS_KEYS).await.unwrap(),
        )
    }

    async fn decide(&self) -> (&'static str, &'static str, u64) {
        let (hour, _) = self.hot.dispatch_and_evict().await;
        let ctl = hour.hot_ctl.unwrap();
        (ctl.reason, ctl.step, ctl.target)
    }

    /// The other isolates' `hours` and these GETs' `hits` and `misses`.
    fn counted(&self, hours: i64, hits: i64, misses: i64) -> (Vec<Option<i64>>, Vec<Option<i64>>) {
        let bytes = self.extent.cipher_size as i64;
        let mut miss = vec![None; hotctl::MISS_KEYS.len()];
        miss[0] = Some(hours * 6_000_000 + misses * bytes);
        (vec![Some(hours * 194_000_000 + hits * bytes)], miss)
    }
}

/// A first flush that lands, fails or may have landed, then an hour with
/// every count. A failed flush is not sent again, and none lands twice.
async fn first_flush_then_a_full_hour(first: Flush) {
    let mut run = Counted::new().await;
    let lost = i64::from(first == Flush::FailsBeforeCommit);
    assert_eq!(run.hour(first).await, run.counted(1, 1, 1 - lost));
    let reason = if first == Flush::Lands {
        "hold"
    } else {
        "hold_unsure"
    };
    assert_eq!(run.decide().await, (reason, "hold", 100 * GIB));
    assert_eq!(unsure_alerts(), usize::from(first != Flush::Lands));

    run.hot.set_cap(0);
    run.hot.bridge().evict_batch(0).await.unwrap();
    run.hot.set_cap(100 * GIB);
    assert_eq!(run.hour(Flush::Lands).await, run.counted(2, 3, 2 - lost));
    assert_eq!(run.decide().await, ("hold", "hold", 100 * GIB));
}

#[tokio::test(flavor = "current_thread")]
async fn counted_hours_hold_at_the_505_bounds() {
    first_flush_then_a_full_hour(Flush::Lands).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_flush_that_failed_skips_its_sample_instead_of_shrinking() {
    first_flush_then_a_full_hour(Flush::FailsBeforeCommit).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_flush_that_lost_its_reply_skips_its_sample() {
    first_flush_then_a_full_hour(Flush::LosesItsReply).await;
}

#[tokio::test(flavor = "current_thread")]
async fn overlapping_flushes_keep_their_own_outcomes() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let clock = &run.hot.bridge().clock;
    let first = run.get().await.expect("a flush is queued");
    clock.advance_secs(1800);
    let second = run.get().await.expect("a flush is queued");
    clock.advance_secs(1800);
    let sql = &run.hot.bridge().catalog.sql;
    sql.fail_batches.set(1);
    let ((), ()) = tokio::join!(first, async {
        tokio::task::yield_now().await;
        second.await
    });
    assert_eq!(sql.fail_batches.get(), 0);
    assert_eq!(run.stored().await, run.counted(1, 1, 0));
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
    assert_eq!(unsure_alerts(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_doubt_that_cannot_be_written_goes_with_the_next_request() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let first = run.get().await.expect("a flush is queued");
    // The flush and every write of its doubt fail.
    sql.fail_batches.set(6);
    first.await;
    sql.fail_batches.set(0);
    // A second later, not fifteen minutes: the doubt goes with this GET.
    run.hot.bridge().clock.advance_secs(1);
    let next = run.get().await.expect("the doubt is sent at once");
    next.await;
    run.hot.bridge().clock.advance_secs(3600);
    assert_eq!(run.stored().await, run.counted(1, 1, 0));
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
    assert_eq!(unsure_alerts(), 1);
}

/// The flush fails, and so do the first `failures - 1` writes of its
/// doubt, and this isolate gets no more requests. Another records a hit.
async fn a_doubt_with_no_later_request(failures: u32) -> Counted {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let first = run.get().await.expect("a flush is queued");
    sql.fail_batches.set(failures);
    first.await;
    assert_eq!(sql.fail_batches.get(), 0);
    assert_eq!(unsure_alerts(), 1);
    let hit = hotctl::Counters {
        hit: run.extent.cipher_size,
        ..hotctl::Counters::NONE
    };
    run.hot
        .bridge()
        .catalog
        .hot_counters_add(&hit)
        .await
        .unwrap();
    // The hour is an hour, however long the report took.
    let slept: u32 = run.slept.borrow().iter().sum();
    run.hot.bridge().clock.advance_secs(3600 - slept / 1000);
    assert_eq!(run.stored().await, run.counted(1, 1, 0));
    run
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_flush_with_no_later_request_holds() {
    let run = a_doubt_with_no_later_request(1).await;
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
    assert_eq!(*run.slept.borrow(), [] as [u32; 0]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_report_with_no_later_request_still_holds() {
    let mut run = a_doubt_with_no_later_request(2).await;
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
    assert_eq!(*run.slept.borrow(), [1_000]);
    assert_eq!(alerts("hot-counters-doubt-unsent"), 0);

    // The next hour has every count again and decides from it alone.
    run.hot.set_cap(0);
    run.hot.bridge().evict_batch(0).await.unwrap();
    run.hot.set_cap(100 * GIB);
    assert_eq!(run.hour(Flush::Lands).await, run.counted(2, 3, 1));
    assert_eq!(run.decide().await, ("hold", "hold", 100 * GIB));
}

#[tokio::test(flavor = "current_thread")]
async fn a_report_that_loses_its_reply_is_written_again_without_credit() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let first = run.get().await.expect("a flush is queued");
    sql.fail_batches.set(1);
    sql.lose_batch_matching.set(Some(COUNT_MISS));
    first.await;
    assert_eq!(sql.lose_batch_matching.get(), None);
    run.hot.bridge().clock.advance_secs(3600);
    assert_eq!(run.stored().await, run.counted(1, 0, 0));
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
    assert_eq!(*run.slept.borrow(), [1_000]);
}

#[tokio::test(flavor = "current_thread")]
async fn overlapping_failures_share_one_bounded_report() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let clock = &run.hot.bridge().clock;
    let first = run.get().await.expect("a flush is queued");
    clock.advance_secs(1800);
    let second = run.get().await.expect("a flush is queued");
    let sql = &run.hot.bridge().catalog.sql;
    // Both flushes and the first doubt fail.
    sql.fail_batches.set(3);
    let ((), ()) = tokio::join!(first, second);
    assert_eq!(sql.fail_batches.get(), 0);
    assert_eq!(unsure_alerts(), 2);
    assert_eq!(*run.slept.borrow(), [1_000]);
    clock.advance_secs(1800);
    assert_eq!(run.stored().await, run.counted(1, 0, 0));
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
}

#[tokio::test(flavor = "current_thread")]
async fn a_sustained_outage_stops_reporting_and_the_next_request_reports() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let first = run.get().await.expect("a flush is queued");
    sql.fail_batches.set(u32::MAX);
    first.await;
    // The flush, then its doubt five times over 15 s, and no more.
    assert_eq!(u32::MAX - sql.fail_batches.get(), 6);
    assert_eq!(*run.slept.borrow(), [1_000, 2_000, 4_000, 8_000]);
    assert_eq!(alerts("hot-counters-doubt-unsent"), 1);
    // The hour passes with the catalogue unable to write: nothing decided.
    run.hot.bridge().clock.advance_secs(3600);
    assert_eq!(run.decide().await, ("hold_err", "hold", 100 * GIB));

    // Back again. The next request on this isolate carries the doubt.
    sql.fail_batches.set(0);
    let next = run.get().await.expect("the doubt is sent at once");
    next.await;
    run.hot.bridge().clock.advance_secs(3600);
    assert_eq!(run.stored().await, run.counted(1, 1, 0));
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
}

#[tokio::test(flavor = "current_thread")]
async fn a_report_after_the_hour_skips_the_hour_it_lands_in() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let first = run.get().await.expect("a flush is queued");
    sql.fail_batches.set(6);
    first.await;
    let clock = &run.hot.bridge().clock;
    clock.advance_secs(3600);
    // The doubt has not landed: this hour decides from what reached it.
    assert_eq!(run.decide().await, ("shrink", "shrink", 90 * GIB));
    let next = run.get().await.expect("the doubt is sent at once");
    next.await;
    run.other().await;
    clock.advance_secs(3600);
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 90 * GIB));
}

/// Where a flush's background task stops while its isolate lives on.
#[derive(Clone, Copy, Debug)]
enum Cancel {
    RetrySleep,
    DoubtWrite,
    CountsWrite,
    /// Never polled again, and never dropped either.
    StalledDoubtWrite,
}

/// A flush's task is dropped at `at`, and the catalogue is well again.
/// Half an hour later a flush fails (`later`), and half an hour after that
/// one lands. However the first ended, the hour must not shrink.
async fn a_cancelled_flush_then(at: Cancel, later: Flush) {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let mut first = run.get().await.expect("a flush is queued");
    match at {
        Cancel::RetrySleep => sql.fail_batches.set(2),
        Cancel::DoubtWrite | Cancel::StalledDoubtWrite => {
            sql.fail_batches.set(1);
            sql.stall_batch_key.set(Some(hotctl::UNSURE_KEY));
        }
        Cancel::CountsWrite => sql.stall_batch_key.set(Some(hotctl::MISS_KEYS[0])),
    }
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending(), "{at:?}");
    assert_eq!(sql.stall_batch_key.get(), None, "{at:?}");
    match at {
        Cancel::StalledDoubtWrite => std::mem::forget(first),
        _ => drop(first),
    }
    sql.selected_batch.release();
    sql.fail_batches.set(0);

    let clock = &run.hot.bridge().clock;
    clock.advance_secs(1800);
    let next = run.get().await.expect("a flush is queued");
    run.run(next, later).await;
    clock.advance_secs(1800);
    let last = run.get().await.expect("a flush is queued");
    run.run(last, Flush::Lands).await;
    assert_eq!(run.stored().await.1, run.counted(1, 0, 0).1, "{at:?}");
    assert_eq!(
        run.decide().await,
        ("hold_unsure", "hold", 100 * GIB),
        "{at:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_report_dropped_in_its_wait_lets_a_later_failure_report() {
    a_cancelled_flush_then(Cancel::RetrySleep, Flush::FailsBeforeCommit).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_report_dropped_in_its_write_lets_a_later_failure_report() {
    a_cancelled_flush_then(Cancel::DoubtWrite, Flush::FailsBeforeCommit).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_report_dropped_before_it_landed_is_sent_by_the_next_request() {
    a_cancelled_flush_then(Cancel::RetrySleep, Flush::Lands).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_report_stalled_in_its_write_is_sent_by_the_next_request() {
    a_cancelled_flush_then(Cancel::StalledDoubtWrite, Flush::Lands).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_flush_dropped_in_its_write_is_reported_by_the_next_request() {
    a_cancelled_flush_then(Cancel::CountsWrite, Flush::Lands).await;
}

/// A counts write is suspended, never dropped, while the isolate serves
/// on. The next due flush carries its doubt; when it lands an hour late,
/// it is credited once and the hour it lands in is skipped too.
#[tokio::test(flavor = "current_thread")]
async fn a_flush_that_answers_an_hour_late_skips_both_hours() {
    let run = Counted::new().await;
    run.other().await;
    run.cold_read().await;
    let sql = &run.hot.bridge().catalog.sql;
    let mut first = run.get().await.expect("a flush is queued");
    sql.stall_batch_key.set(Some(hotctl::MISS_KEYS[0]));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sql.stall_batch_key.get(), None);
    sql.selected_batch.release();
    let clock = &run.hot.bridge().clock;
    for _ in 0..2 {
        clock.advance_secs(1800);
        let next = run.get().await.expect("a flush is queued");
        run.run(next, Flush::Lands).await;
    }
    assert_eq!(run.stored().await.1, run.counted(1, 0, 0).1);
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));

    run.other().await;
    first.await;
    clock.advance_secs(3600);
    assert_eq!(run.stored().await, run.counted(2, 2, 1));
    assert_eq!(run.decide().await, ("hold_unsure", "hold", 100 * GIB));
    assert_eq!(alerts("hot-counters-late"), 1);
}

mod sweep {
    use super::*;
    use velmora_bridge::jobs::EVICT_WINDOW;

    #[derive(Debug, PartialEq)]
    struct Sweep {
        continuation: JobOutcome,
        replay: JobOutcome,
        protected: bool,
        rule_seen: bool,
    }

    const FINISHED: Sweep = Sweep {
        continuation: JobOutcome::Ack,
        replay: JobOutcome::Ack,
        protected: true,
        rule_seen: true,
    };

    fn next_eviction(rig: &Rig) -> Job {
        let mut jobs = rig
            .bridge
            .jobs
            .inner
            .take()
            .into_iter()
            .map(|sent| sent.job)
            .filter(|job| matches!(job, Job::Evict { .. }));
        let next = jobs.next().expect("expected an eviction job");
        assert!(jobs.next().is_none());
        next
    }

    async fn sweep(read_boundary: bool) -> Sweep {
        let provider = serde_json::from_value(serde_json::json!({
            "id": "p", "backbone": "new", "host": "fixture.invalid",
            "port": 563, "tls": true, "user": "fixture", "pass": "fixture",
            "post": true, "read": true, "max_conns": 2
        }))
        .unwrap();
        let mut cfg = config(vec![provider]);
        cfg.max_extent_bytes = 1;
        cfg.slice_bytes = 1;
        let rig = rig_with_selected(NoNntp, cfg);
        let (bucket, signer) = rig.standard("sweep").await;
        let bridge = &rig.bridge;
        let catalog = &bridge.catalog;
        let data = vec![7; EVICT_WINDOW as usize + 1];
        rig.put(&signer, "sweep", "object", &data).await.expect(200);
        let (_, extents) = rig.live(&bucket, "object").await.unwrap();
        let (tail, first) = extents.split_last().unwrap();
        assert_eq!(first.len(), EVICT_WINDOW as usize);

        // Migration 0004 leaves earlier releases unstamped. A cold fill that
        // needs protection counts its safety copy without stamping a cache read.
        let release = r#"UPDATE extents SET safety_state = 'released',
            evict_seq = evict_seq + 1, released_at = created_at,
            release_evidence = '[{"backbone":"old","kind":"body","plan_rev":0}]'"#;
        catalog.sql.inner.fixture_script(release).unwrap();
        for extent in first {
            catalog.safety_copy_written(&extent.id).await.unwrap();
        }
        if read_boundary {
            rig.call(
                &signer,
                Method::Get,
                &path("sweep", "object"),
                &[],
                &[("range", "bytes=0-0")],
                b"",
            )
            .await
            .expect(206);
        }

        // Only the newest extent still needs its cache fill copied to safety.
        bridge.clock.advance_secs(1);
        let key = tail.id.safety_key();
        let cipher = bridge.safety.stored(&key).unwrap().bytes;
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &tail.id,
            cipher_sha256: &tail.cipher_sha256,
        };
        bridge
            .cache
            .put(&tail.id.cache_key(), cipher.clone(), &meta)
            .await
            .unwrap();
        catalog
            .record_cache_fill(&tail.id, rig.now())
            .await
            .unwrap();
        assert!(bridge.safety.lose(&key));
        let unread = EVICT_WINDOW - u32::from(read_boundary);
        assert_eq!(
            catalog.hot_shape().await.unwrap().never_read_bytes,
            u64::from(unread) * tail.cipher_size
        );

        if !read_boundary {
            let mut ids: Vec<_> = first.iter().map(|x| x.id.as_str()).collect();
            ids.sort_unstable();
            let last = ids.pop().unwrap();
            let cursor = EvictCursor::AfterUnread(ids.pop().unwrap().to_owned());
            for scrub in [false, true] {
                let rule = EvictRule {
                    counting: vec!["new".into()],
                    required: 1,
                    mode: bridge.cfg.verify.mode,
                    scrub,
                };
                let page = catalog.evict_window(&cursor, 3, 3, &rule).await.unwrap();
                let kept: Vec<_> = page
                    .unproven
                    .iter()
                    .map(|x| x.row.extent.as_str())
                    .collect();
                assert_eq!(kept, [last, tail.id.as_str()]);
                assert!(!page.more);
            }
        }

        assert!(bridge.dispatch().await.unwrap().evict_enqueued);
        assert_eq!(bridge.run_job(&next_eviction(&rig)).await, JobOutcome::Ack);
        assert!(!bridge.safety.contains(&key));
        assert!(bridge.cache.contains(&tail.id.cache_key()));
        assert_eq!(catalog.evict_rule_seen().await.unwrap(), None);

        let job = next_eviction(&rig);
        let continuation = bridge.run_job(&job).await;
        if let JobOutcome::Retry { delay_secs } = continuation {
            bridge.clock.advance_secs(delay_secs);
        }
        let replay = bridge.run_job(&job).await;
        Sweep {
            continuation,
            replay,
            protected: bridge
                .safety
                .stored(&key)
                .is_some_and(|blob| blob.bytes == cipher),
            rule_seen: catalog.evict_rule_seen().await.unwrap() == Some(bridge.rule_fingerprint()),
        }
    }

    #[tokio::test]
    async fn sweep_protects_the_next_fill_after_a_read_extent() {
        assert_eq!(sweep(true).await, FINISHED);
    }

    #[tokio::test]
    async fn sweep_protects_the_next_fill_after_a_full_window_of_unread_extents() {
        assert_eq!(sweep(false).await, FINISHED);
    }
}
