//! A scrub repair on a network that only takes reads: `alpha` and `beta`
//! count toward the release and no provider posts to either. Every article
//! enters through `relay`, which counts for nothing, and reaches the two
//! when the test carries it there.

use super::*;

const VARS: [(&str, &str); 18] = [
    ("ENVIRONMENT", "dev"),
    ("S3_HOST", "s3.example.test"),
    ("S3_REGION", "auto"),
    ("MAX_EXTENT_BYTES", "16777216"),
    ("REQUIRED_BACKBONES", "2"),
    ("SAFETY_MIN_AGE_SECS", "0"),
    ("VERIFY_DELAY_SECS", "30"),
    ("VERIFY_MODE", "light"),
    ("VERIFY_SAMPLE_PERCENT", "0"),
    ("NEWSGROUPS", "alt.binaries.test"),
    ("VELMORA_KEK_ACTIVE", "1"),
    (
        "VELMORA_KEK_1",
        "ERERERERERERERERERERERERERERERERERERERERERE=",
    ),
    ("INFLIGHT_BUDGET_BYTES", "50331648"),
    ("GC_MODE", "off"),
    ("MAINTENANCE", "off"),
    ("SERVER_SIDE_COPY", "off"),
    ("ADMIN_TOKEN", "admin-token-fixture-admin-token-fixture"),
    ("NNTP_PROVIDERS", RELAY_VAR),
];
const RELAY_VAR: &str = r#"[{"id":"relay","host":"127.0.0.1","port":11119,"tls":false,"user":"u","pass":"p","backbone":"relay","post":true,"read":true,"max_conns":2}]"#;

/// The settings the Worker reads from `VARS` and `set`.
fn settings(set: &[(&str, &str)]) -> velmora_bridge::config::BridgeConfig {
    let vars = |name: &str| {
        let pairs = set.iter().chain(&VARS);
        let mut found = pairs.filter(|(k, _)| *k == name);
        found.next().map(|(_, v)| (*v).to_owned())
    };
    velmora_bridge::config::BridgeConfig::from_vars(vars).unwrap()
}

struct Relayed {
    w: World,
    relay: TestNntpServer,
}

async fn relayed(set: &[(&str, &str)]) -> Relayed {
    let relay = server().await;
    let read = settings(set);
    let w = world_with(|cfg| {
        for p in &mut cfg.providers {
            p.post = false;
        }
        let mut feed = provider("relay", "relay", &relay);
        feed.read = false;
        feed.release = false;
        cfg.providers.push(feed);
        cfg.packed_plans = true;
        cfg.verify = read.verify;
        cfg.scrub = read.scrub;
        cfg.scrub.on = true;
        cfg.scrub.age_sample_per_week = 0;
    })
    .await;
    Relayed { w, relay }
}

impl Relayed {
    /// Every article the relay took reaches the network `to`.
    async fn carry(&self, to: usize) {
        for id in self.relay.posted_ids().await {
            let id = id.trim_matches(['<', '>']);
            if self.w.servers[to].is_stored(id).await {
                continue;
            }
            let addr = self.relay.addr();
            let from = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
            let mut src = dial(&from).await.unwrap();
            let mut article = Vec::new();
            src.article_to(id, &mut article).await.unwrap();
            src.quit().await;
            let mut dst = self.w.client(to).await;
            dst.post_article(id, &article).await.unwrap();
            dst.quit().await;
        }
    }

    async fn released(&self, key: &str, seed: u8) -> Obj {
        let plain = pattern(seed, PLAIN);
        self.w
            .rig
            .put(&self.w.signer, BUCKET, key, &plain)
            .await
            .expect(200);
        let (generation, extents) = self.w.rig.live(&self.w.bucket, key).await.unwrap();
        let o = Obj {
            extent: extents[0].id.clone(),
            generation: generation.id,
            plain,
        };
        self.w.run(&o, OutboxStage::Post).await;
        self.carry(0).await;
        self.carry(1).await;
        self.w.drive(&o).await;
        assert_eq!(self.w.safety_state(&o).await, "released");
        self.w.align_clocks(&o).await;
        o
    }

    /// `beta` loses the first article of each object. The scrub sees it
    /// twice and pins the extents again.
    async fn lost_on_beta(&self, keys: &[(&str, u8)]) -> Vec<Obj> {
        let mut objs = Vec::new();
        for (key, seed) in keys {
            objs.push(self.released(key, *seed).await);
        }
        self.w.advance_secs(31 * DAY_SECS);
        for o in &objs {
            self.w.hide(1, o, 0).await;
        }
        let n = u32::try_from(keys.len()).unwrap();
        assert_eq!(self.w.scrub().await.suspect, n);
        self.w.advance_secs(3600);
        assert_eq!(self.w.scrub().await.repaired, n);
        for o in &objs {
            assert_eq!(self.w.safety_state(o).await, "held");
        }
        objs
    }

    async fn outbox(&self, o: &Obj, column: &str) -> String {
        let sql = format!("SELECT {column} FROM outbox WHERE extent_id = ?1");
        self.w.scalar(&sql, &o.extent).await
    }

    /// The scrub, the dispatcher and then the row's job run when the row
    /// is next due and free. The stage the row is in afterwards.
    async fn step(&self, o: &Obj) -> String {
        self.due(o).await;
        self.w.scrub().await;
        self.job(o).await
    }

    async fn due(&self, o: &Obj) {
        let clock = &self.w.bridge().clock;
        for column in ["next_at", "COALESCE(lease_until, 0) + 1"] {
            let due: i64 = self.outbox(o, column).await.parse().unwrap();
            clock.set(clock.now().max(UnixMs(due)));
        }
    }

    async fn job(&self, o: &Obj) -> String {
        self.w.bridge().dispatch().await.unwrap();
        let stage = self.w.stage(o).await;
        if stage != "done" && stage != "dead" {
            self.w.run(o, OutboxStage::parse(&stage).unwrap()).await;
        }
        self.w.stage(o).await
    }

    /// How the full reads of `beta` for the plan `rev` ended, the scrub's
    /// own finding left out.
    async fn reads_on_beta(&self, o: &Obj, rev: u32) -> Vec<String> {
        let sql = "SELECT result FROM verifications WHERE extent_id = ?1 AND plan_rev = ?2 \
                   AND backbone = 'beta' AND kind = 'body' AND provider_id <> 'scrub' \
                   ORDER BY verified_at";
        let params = [
            SqlValue::Text(o.extent.as_str().into()),
            SqlValue::Int(rev.into()),
        ];
        let catalogue = &self.w.bridge().catalog.sql.inner;
        let rows = catalogue.fixture_query(sql, &params).await.unwrap();
        rows.into_iter()
            .map(|row| match &row[..] {
                [SqlValue::Text(result)] => result.clone(),
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_loss_nobody_can_post_is_read_again_until_the_row_is_dead() {
    let r = relayed(&[]).await;
    let [o] = &r.lost_on_beta(&[("a", 201)]).await[..] else {
        panic!("one object");
    };
    assert!(alerts()
        .iter()
        .any(|a| a.starts_with("scrub-unpostable ") && a.contains("lacking=[beta]")));
    let posted = r.relay.posted_ids().await;
    let (mut before, mut resets, mut runs) = (0, 0, 0);
    while r.step(o).await != "dead" {
        runs += 1;
        assert!(runs < 100, "the row neither ended nor died");
        let cursor: u32 = r.outbox(o, "cursor").await.parse().unwrap();
        resets += u32::from(cursor == 0 && before != 0);
        before = cursor;
        assert_eq!(r.outbox(o, "last_error").await, "missing-pending");
    }
    let attempts: u32 = r.outbox(o, "attempts").await.parse().unwrap();
    assert!(attempts > velmora_bridge::jobs::MAX_ATTEMPTS, "{attempts}");
    assert!(resets > 1, "every round starts from the first network");
    let read = r.reads_on_beta(o, 1).await;
    assert_eq!(read.len(), usize::try_from(resets).unwrap());
    assert!(read.iter().all(|result| result == "missing"), "{read:?}");

    assert_eq!(r.relay.posted_ids().await, posted, "nothing was posted");
    assert_eq!(r.w.safety_state(o).await, "held");
    assert_eq!(r.w.result(o).await, "stalled");
    assert!(r.w.has_safety(o));
    r.w.advance_secs(31 * DAY_SECS);
    assert_eq!(r.step(o).await, "dead", "and nothing takes it up again");
}

#[tokio::test(flavor = "current_thread")]
async fn a_loss_nobody_can_post_is_repaired_with_a_fresh_plan() {
    let r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let [o] = &r.lost_on_beta(&[("a", 202)]).await[..] else {
        panic!("one object");
    };
    let lost = r.w.plan(o).await;
    let mut stage = String::new();
    for _ in 0..100 {
        stage = r.step(o).await;
        if stage == "done" || stage == "dead" {
            break;
        }
        assert!(r.w.has_safety(o), "the copy stays until the release");
        r.carry(0).await;
        r.carry(1).await;
    }
    assert_eq!(stage, "done", "the repair must end in a release");
    assert_eq!(r.w.safety_state(o).await, "released");
    let plan = r.w.plan(o).await;
    for row in &plan {
        assert!(lost.iter().all(|a| a.message_id != row.message_id));
        for server in &r.w.servers {
            assert!(server.is_stored(&row.message_id).await);
        }
    }
    r.w.bridge().safety.inner.lose(&o.extent.safety_key());
    r.w.bridge().cache.inner.lose(&o.extent.cache_key());
    r.w.read_back("a", o).await;
}
