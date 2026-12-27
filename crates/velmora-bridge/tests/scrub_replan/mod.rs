//! A scrub repair on a network that only takes reads: `alpha` and `beta`
//! count toward the release and no provider posts to either. Every article
//! enters through `relay`, which counts for nothing, and reaches the two
//! when the test carries it there.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use velmora_bridge::recovery::{record_name, Layout, RecordKind};
use velmora_bridge::replay::ReplayCursor;

use super::*;

mod holds;
mod offsite;
mod records;
mod restores;

/// Recovery records by name.
type Records = BTreeMap<String, Vec<u8>>;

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

fn ids(rows: &[ArticleRow]) -> Vec<String> {
    rows.iter().map(|row| row.message_id.clone()).collect()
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

    async fn uploaded(&self, key: &str, seed: u8) -> Obj {
        let plain = pattern(seed, PLAIN);
        self.w
            .rig
            .put(&self.w.signer, BUCKET, key, &plain)
            .await
            .expect(200);
        let (generation, extents) = self.w.rig.live(&self.w.bucket, key).await.unwrap();
        Obj {
            extent: extents[0].id.clone(),
            generation: generation.id,
            plain,
        }
    }

    async fn release(&self, o: &Obj) {
        self.w.run(o, OutboxStage::Post).await;
        self.carry(0).await;
        self.carry(1).await;
        self.w.drive(o).await;
        assert_eq!(self.w.safety_state(o).await, "released");
        self.w.align_clocks(o).await;
    }

    /// `beta` loses the first article of each object. The scrub sees it
    /// twice and pins the extents again.
    async fn lost_on_beta(&self, keys: &[(&str, u8)]) -> Vec<Obj> {
        let mut objs = Vec::new();
        for (key, seed) in keys {
            let o = self.uploaded(key, *seed).await;
            self.release(&o).await;
            objs.push(o);
        }
        self.lose_on_beta(&objs).await;
        objs
    }

    async fn lose_on_beta(&self, objs: &[Obj]) {
        self.w.advance_secs(31 * DAY_SECS);
        for o in objs {
            self.w.hide(1, o, 0).await;
        }
        let n = u32::try_from(objs.len()).unwrap();
        assert_eq!(self.w.scrub().await.suspect, n);
        self.w.advance_secs(3600);
        assert_eq!(self.w.scrub().await.repaired, n);
        for o in objs {
            assert_eq!(self.w.safety_state(o).await, "held");
        }
    }

    /// `lost_on_beta`, and every repair ran out of attempts.
    async fn dead(&self, keys: &[(&str, u8)]) -> Vec<Obj> {
        let objs = self.lost_on_beta(keys).await;
        for o in &objs {
            assert_eq!(self.finish(o, &[0, 1]).await, "dead");
            assert_eq!(self.w.result(o).await, "stalled");
        }
        objs
    }

    /// The switches as a deploy with `set` leaves them.
    fn switch(&mut self, set: &[(&str, &str)]) {
        let read = settings(set).scrub;
        let scrub = &mut cfg_mut(&mut self.w).scrub;
        (scrub.replan, scrub.replan_recovery) = (read.replan, read.replan_recovery);
    }

    #[expect(clippy::disallowed_types)]
    async fn target(&self, o: &Obj) -> Value {
        let catalogue = &self.w.bridge().catalog;
        let job = catalogue.job_extent(&o.extent, &o.generation).await;
        json!({
            "extent": o.extent.as_str(),
            "generation": o.generation.as_str(),
            "plan_rev": 1,
            "cipher_sha256": hex(&job.unwrap().unwrap().extent.cipher_sha256),
        })
    }

    /// `target` for an undo of the plan that is live now, as an operator
    /// takes it from what `inspect` answers.
    #[expect(clippy::disallowed_types)]
    async fn live(&self, o: &Obj) -> Value {
        let mut target = self.target(o).await;
        let said = self.answer("inspect", std::slice::from_ref(&target)).await;
        let row = &said.1["rows"][0];
        assert_eq!(row["step"], "live", "{row}");
        assert!(row["live_at"].is_i64(), "{row}");
        target["live_at"] = row["live_at"].clone();
        target
    }

    /// What `/_admin/replan` answers: the outcome of each row, or the code
    /// of the refusal.
    #[expect(clippy::disallowed_methods, clippy::disallowed_types)]
    async fn admin(&self, action: &str, extents: &[Value]) -> Vec<String> {
        let (status, said) = self.answer(action, extents).await;
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        match status {
            200 => {
                let rows = said["rows"].as_array().unwrap();
                rows.iter().map(|row| text(&row["outcome"])).collect()
            }
            status => vec![format!("{status} {}", text(&said["error"]))],
        }
    }

    #[expect(clippy::disallowed_types)]
    async fn answer(&self, action: &str, extents: &[Value]) -> (u16, Value) {
        let token = self.w.bridge().cfg.admin_token.expose().to_string();
        let body = json!({ "action": action, "extents": extents }).to_string();
        let sent = self.w.rig.send(Req {
            method: Method::Post,
            target: "/_admin/replan".to_owned(),
            headers: vec![
                ("authorization".to_owned(), format!("Bearer {token}")),
                ("content-length".to_owned(), body.len().to_string()),
            ],
            body: body.into_bytes(),
        });
        let answer = sent.await;
        let said = serde_json::from_slice(&answer.body).unwrap();
        (answer.status, said)
    }

    /// Every row of the catalogue about `o` that a repair may change.
    async fn rows(&self, o: &Obj) -> String {
        let id = o.extent.as_str();
        let mut found = String::new();
        for sql in [
            format!("SELECT * FROM outbox WHERE extent_id = '{id}'"),
            format!(
                "SELECT plan_rev, article_count, plan, parity, parity_count, posted_at, \
                        reposted_at, safety_state, released_at FROM extents WHERE id = '{id}'"
            ),
            format!("SELECT * FROM scan_cursors WHERE k LIKE 'replan:{id}:%' ORDER BY k"),
        ] {
            let catalogue = &self.w.bridge().catalog.sql.inner;
            let rows = catalogue.fixture_query(&sql, &[]).await.unwrap();
            found.push_str(&format!("{rows:?}\n"));
        }
        found
    }

    async fn plan_rev(&self, o: &Obj) -> String {
        let sql = "SELECT plan_rev FROM extents WHERE id = ?1";
        self.w.scalar(sql, &o.extent).await
    }

    fn change(&self, sql: &str) {
        let catalogue = &self.w.bridge().catalog.sql.inner;
        catalogue.fixture_script(sql).unwrap();
    }

    /// Runs the row until its repair ended, and `to` get what is posted
    /// after every job. The stage it ended in.
    async fn finish(&self, o: &Obj, to: &[usize]) -> String {
        for _ in 0..100 {
            let stage = self.step(o).await;
            if stage == "done" || stage == "dead" {
                return stage;
            }
            assert!(self.w.has_safety(o), "the copy stays until the release");
            for network in to {
                self.carry(*network).await;
            }
        }
        panic!("the row neither ended nor died");
    }

    /// The object reads back without its copies in the blob stores.
    async fn reads_from_the_networks(&self, key: &str, o: &Obj) {
        let safety = o.extent.safety_key();
        let copy = self.w.bridge().safety.stored(&safety);
        self.w.bridge().safety.inner.lose(&safety);
        self.w.bridge().cache.inner.lose(&o.extent.cache_key());
        self.w.read_back(key, o).await;
        if let Some(copy) = copy {
            put_safety_copy(&self.w, o, key, copy.bytes).await;
        }
    }

    /// Runs the row until the fresh plan is its plan and on record.
    async fn replaced(&self, o: &Obj) {
        while self.plan_rev(o).await == "1" || self.w.stage(o).await != "verify" {
            let stage = self.step(o).await;
            assert!(stage == "verify" || stage == "post", "{stage}");
            self.carry(0).await;
            self.carry(1).await;
        }
    }

    /// The networks have the articles `kept` again and none has `lost`.
    async fn serve(&self, kept: &[String], lost: &[String]) {
        for server in &self.w.servers {
            for id in kept {
                server.unhide(id).await;
            }
            for id in lost {
                server.hide(id).await;
            }
        }
    }

    /// Stores the plan record of an upload under `stored` in the other
    /// layout too, as a change of the setting between two `post` jobs does.
    async fn recorded_twice(&mut self, o: &Obj, stored: &Layout) {
        let other = Layout::all().into_iter().find(|l| l != stored);
        cfg_mut(&mut self.w).records = other.unwrap();
        self.w.run(o, OutboxStage::Post).await;
        self.change("UPDATE outbox SET stage = 'post', next_at = 0, lease_until = NULL");
        cfg_mut(&mut self.w).records = stored.clone();
    }

    /// The article plan a catalogue rebuilt from the recovery records has.
    async fn rebuilt_plan(&self, o: &Obj) -> Vec<String> {
        let other = self.rebuilt(&self.records()).await;
        ids(&other.bridge.catalog.articles(&o.extent).await.unwrap())
    }

    /// The recovery records of the safety store.
    fn records(&self) -> Records {
        let safety = &self.w.bridge().safety;
        let names = safety.keys().into_iter().filter(|n| n.starts_with("m/"));
        names
            .map(|n| (n.clone(), safety.stored(&n).unwrap().bytes))
            .collect()
    }

    /// An empty catalogue after a replay of `records`, with no other blob
    /// in its stores.
    async fn rebuilt(&self, records: &Records) -> ScrubRig {
        let ours = self.w.bridge();
        let other = rig_with_selected(TcpConnector::default(), ours.cfg.clone());
        other.bridge.clock.set(ours.clock.now());
        for (name, bytes) in records {
            let meta = BlobMeta {
                bucket: &BucketId::new("-"),
                extent: &ExtentId::new("restored"),
                cipher_sha256: &Sha256::digest(bytes).into(),
            };
            let stored = other.bridge.safety.inner.put(name, bytes.clone(), &meta);
            stored.await.unwrap();
        }
        let mut next = Some(ReplayCursor::start(UnixMs(0)));
        while let Some(at) = next {
            next = other
                .in_replay(other.bridge.replay_step(at))
                .await
                .unwrap()
                .next;
        }
        other
    }

    /// The plan of `o` in a catalogue rebuilt from `records`, and whether
    /// `a` reads back through it from the networks alone.
    async fn restored(&self, records: &Records, o: &Obj) -> (Vec<String>, bool) {
        let other = self.rebuilt(records).await;
        let catalogue = &other.bridge.catalog;
        let plan = ids(&catalogue.articles(&o.extent).await.unwrap());
        let providers = &other.bridge.cfg.providers;
        catalogue.seed_permits(providers).await.unwrap();
        let signer = other.key(AKID, secret(), KeyStatus::Active).await;
        other.grant(AKID, &self.w.bucket, Perm::Rw).await;
        let object = path(BUCKET, "a");
        let got = other.call(&signer, Method::Get, &object, &[], &[], b"");
        let got = got.await;
        let read = got.status == 200;
        assert!(!read || got.body == o.plain, "other bytes than the upload");
        (plan, read)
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

/// With `parity` at the upload and at the repair, and the settings `set`.
async fn repaired_with_a_fresh_plan(parity: [bool; 2], set: &[(&str, &str)]) {
    let set = [&[("SCRUB_REPLAN", "on")], set].concat();
    let mut r = relayed(&set).await;
    cfg_mut(&mut r.w).parity = parity[0];
    let [o] = &r.lost_on_beta(&[("a", 202)]).await[..] else {
        panic!("one object");
    };
    cfg_mut(&mut r.w).parity = parity[1];
    let lost = ids(&r.w.all_articles(o).await);
    let posted = r.relay.posted_count().await;

    assert_eq!(
        r.finish(o, &[0, 1]).await,
        "done",
        "the repair must end in a release"
    );
    assert_eq!(r.w.safety_state(o).await, "released");
    let plan = ids(&r.w.all_articles(o).await);
    assert_eq!(plan.len() > r.w.plan(o).await.len(), parity[0] || parity[1]);
    for id in &plan {
        assert!(!lost.contains(id), "no network has seen the message-id");
        for server in &r.w.servers {
            assert!(server.is_stored(id).await);
        }
    }
    assert_eq!(r.relay.posted_count().await, posted + plan.len());
    assert_eq!(r.rebuilt_plan(o).await, ids(&r.w.plan(o).await));
    r.reads_from_the_networks("a", o).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_loss_nobody_can_post_is_repaired_with_a_fresh_plan() {
    repaired_with_a_fresh_plan([false, false], &[]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_fresh_plan_has_repair_data_when_uploads_do_or_the_old_plan_did() {
    repaired_with_a_fresh_plan([false, true], &[]).await;
    repaired_with_a_fresh_plan([true, true], &[]).await;
    repaired_with_a_fresh_plan([true, false], &[]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_fresh_plan_is_released_where_the_release_needs_a_full_read() {
    for set in [("VERIFY_MODE", "body"), ("VERIFY_SAMPLE_PERCENT", "100")] {
        repaired_with_a_fresh_plan([false, false], &[set]).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dead_rows_are_repaired_one_and_then_a_few_as_an_operator_names_them() {
    let mut r = relayed(&[]).await;
    let objs = r.dead(&[("a", 203), ("b", 204), ("c", 205)]).await;
    let mut targets = Vec::new();
    let mut before = Vec::new();
    for o in &objs {
        targets.push(r.target(o).await);
        before.push(r.rows(o).await);
    }
    let posted = r.relay.posted_count().await;

    r.switch(&[("SCRUB_REPLAN", "on")]);
    r.w.advance_secs(31 * DAY_SECS);
    for o in &objs {
        assert_eq!(r.step(o).await, "dead", "no switch takes a dead row up");
    }
    assert_eq!(r.admin("inspect", &targets).await, ["ready"; 3]);
    assert_eq!(
        r.admin("arm", &targets[..1]).await,
        ["409 ReplanRecoveryOff"]
    );
    r.switch(&[("SCRUB_REPLAN_RECOVERY", "1")]);
    for wrong in [&targets[..2], &[]] {
        assert_eq!(r.admin("arm", wrong).await, ["400 InvalidArgument"]);
    }
    for (o, before) in objs.iter().zip(&before) {
        assert_eq!(&r.rows(o).await, before, "nothing was changed");
    }

    assert_eq!(r.admin("arm", &targets[..1]).await, ["armed"]);
    let armed = r.rows(&objs[0]).await;
    assert_eq!(r.admin("arm", &targets[..1]).await, ["running"]);
    assert_eq!(r.rows(&objs[0]).await, armed, "a second call does nothing");
    assert_eq!(r.finish(&objs[0], &[0, 1]).await, "done");
    for at in [1, 2] {
        assert_eq!(r.rows(&objs[at]).await, before[at], "nobody named it");
    }

    r.switch(&[("SCRUB_REPLAN_RECOVERY", "2")]);
    assert_eq!(r.admin("arm", &targets[1..]).await, ["armed"; 2]);
    let mut fresh = 0;
    for (o, key) in objs.iter().zip(["a", "b", "c"]) {
        let stage = r.w.stage(o).await;
        assert!(stage == "done" || r.finish(o, &[0, 1]).await == "done");
        assert_eq!(r.w.safety_state(o).await, "released");
        fresh += r.w.plan(o).await.len();
        r.reads_from_the_networks(key, o).await;
    }
    assert_eq!(r.relay.posted_count().await, posted + fresh);
    assert_eq!(r.admin("inspect", &targets).await, ["replaced"; 3]);
    let done = r.rows(&objs[0]).await;
    assert_eq!(r.admin("arm", &targets[..1]).await, ["replaced"]);
    assert_eq!(r.rows(&objs[0]).await, done);
}

#[expect(clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn a_dead_row_is_armed_only_as_the_operator_saw_it_and_with_its_copy() {
    let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let [o] = &r.dead(&[("a", 206)]).await[..] else {
        panic!("one object");
    };
    let target = r.target(o).await;
    let posted = r.relay.posted_count().await;
    let refused = async |r: &Relayed, target: &Value, outcome: &str| {
        let before = r.rows(o).await;
        for action in ["inspect", "arm"] {
            let said = r.admin(action, std::slice::from_ref(target)).await;
            assert_eq!(said, [outcome], "{action}");
        }
        assert_eq!(r.rows(o).await, before, "{outcome}: nothing was changed");
    };

    for (field, other, outcome) in [
        ("extent", json!(o.generation.as_str()), "unknown-extent"),
        ("generation", json!(o.extent.as_str()), "another-generation"),
        ("cipher_sha256", json!("00".repeat(32)), "another-digest"),
        ("plan_rev", json!(0), "another-plan"),
        ("plan_rev", json!(2), "another-plan"),
    ] {
        let mut stale = target.clone();
        stale[field] = other;
        refused(&r, &stale, outcome).await;
    }

    let id = o.extent.as_str();
    let outbox = |set: &str| format!("UPDATE outbox SET {set} WHERE extent_id = '{id}'");
    let extent = |set: &str| format!("UPDATE extents SET {set} WHERE id = '{id}'");
    let beta = |set: &str, then: &str| {
        format!("UPDATE verifications SET {set} WHERE extent_id = '{id}' AND {then}")
    };
    let generation = |state: &str| {
        let g = o.generation.as_str();
        format!("UPDATE generations SET state = '{state}' WHERE id = '{g}'")
    };
    for (outcome, change, back) in [
        (
            "not-dead",
            outbox("stage = 'verify'"),
            outbox("stage = 'dead'"),
        ),
        (
            "another-error",
            outbox("last_error = 'blob-error'"),
            outbox("last_error = 'missing-pending'"),
        ),
        (
            "not-in-service",
            generation("superseded"),
            generation("live"),
        ),
        (
            "not-held",
            extent("safety_state = 'released'"),
            extent("safety_state = 'held'"),
        ),
        (
            "not-a-scrub-repair",
            extent("scrub_result = 'ok'"),
            extent("scrub_result = 'stalled'"),
        ),
        (
            "corrupt",
            beta("result = 'corrupt'", "result = 'missing'"),
            beta("result = 'missing'", "result = 'corrupt'"),
        ),
        (
            "no-unpostable-loss",
            beta("result = 'error'", "result = 'missing'"),
            beta("result = 'missing'", "result = 'error'"),
        ),
        (
            "record-unreadable",
            format!("INSERT INTO scan_cursors(k, v) VALUES ('replan:{id}:1', '{{}}')"),
            format!("DELETE FROM scan_cursors WHERE k = 'replan:{id}:1'"),
        ),
    ] {
        r.change(&change);
        refused(&r, &target, outcome).await;
        r.change(&back);
    }

    cfg_mut(&mut r.w).providers[1].post = true;
    refused(&r, &target, "no-unpostable-loss").await;
    cfg_mut(&mut r.w).providers[1].post = false;
    cfg_mut(&mut r.w).providers[2].post = false;
    refused(&r, &target, "no-provider-posts").await;
    cfg_mut(&mut r.w).providers[2].post = true;

    let name = o.extent.safety_key();
    let copy = r.w.bridge().safety.stored(&name).unwrap().bytes;
    assert!(r.w.bridge().safety.corrupt(&name, |b| b.truncate(9)));
    refused(&r, &target, "no-safety-copy").await;
    r.w.bridge().safety.lose(&name);
    refused(&r, &target, "no-safety-copy").await;
    put_safety_copy(&r.w, o, "a", copy).await;

    assert_eq!(r.relay.posted_count().await, posted);
    assert_eq!(r.admin("arm", &[target]).await, ["armed"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_row_that_changes_under_an_operators_call_is_left_alone() {
    let r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let [o] = &r.dead(&[("a", 237)]).await[..] else {
        panic!("one object");
    };
    let (id, g) = (o.extent.as_str(), o.generation.as_str());
    let extent = |set: &str| format!("UPDATE extents SET {set} WHERE id = '{id}'");
    let generation =
        |state: &str| format!("UPDATE generations SET state = '{state}' WHERE id = '{g}'");
    let lease = |until: &str| format!("UPDATE outbox SET lease_until = {until}");
    let target = [r.target(o).await];
    for action in ["arm", "undo"] {
        let mut call = target.clone();
        if action == "undo" {
            assert_eq!(r.admin("arm", &target).await, ["armed"]);
            r.replaced(o).await;
            call = [r.live(o).await];
        }
        for (change, back) in [
            (
                extent("safety_state = 'released'"),
                extent("safety_state = 'held'"),
            ),
            (
                extent("scrub_result = 'ok'"),
                extent("scrub_result = 'repairing'"),
            ),
            (generation("superseded"), generation("live")),
            (lease("9000000000000000"), lease("NULL")),
        ] {
            let before = r.rows(o).await;
            let row = ("UPDATE outbox SET stage = ?3", 0, change.clone());
            r.w.bridge().catalog.sql.before_matching.replace(Some(row));
            assert_eq!(r.admin(action, &call).await, ["changed"], "{change}");
            r.change(&back);
            assert_eq!(r.rows(o).await, before, "{action}: {change}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn nothing_is_posted_until_the_copy_is_back_and_has_its_bytes() {
    for lost in [true, false] {
        let r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
        let [o] = &r.dead(&[("a", 207)]).await[..] else {
            panic!("one object");
        };
        let target = [r.target(o).await];
        let (posted, plan) = (r.relay.posted_count().await, r.w.plan(o).await);
        assert_eq!(r.admin("arm", &target).await, ["armed"]);
        let name = o.extent.safety_key();
        match lost {
            true => assert!(r.w.bridge().safety.lose(&name)),
            false => assert!(r.w.bridge().safety.corrupt(&name, |b| b[5] ^= 1)),
        }
        for _ in 0..3 {
            r.due(o).await;
            assert_eq!(r.job(o).await, "verify");
            assert_eq!(r.outbox(o, "last_error").await, "blob-error");
        }
        assert_eq!(r.relay.posted_count().await, posted);
        assert_eq!(r.w.plan(o).await, plan);

        assert_eq!(r.finish(o, &[0, 1]).await, "done", "the scrub wrote it");
        r.reads_from_the_networks("a", o).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_fresh_plan_that_a_network_lacks_is_never_the_extents_plan() {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let [o] = &r.lost_on_beta(&[("a", 208)]).await[..] else {
        panic!("one object");
    };
    let (posted, plan) = (r.relay.posted_count().await, r.w.plan(o).await);
    assert_eq!(r.finish(o, &[0]).await, "dead", "bounded by the attempts");
    assert_eq!(r.w.plan(o).await, plan);
    assert_eq!(r.w.safety_state(o).await, "held");
    let sent = r.relay.posted_count().await;
    assert_eq!(sent, posted + plan.len(), "each article is sent once");
    assert_eq!(r.rebuilt_plan(o).await, ids(&plan));
    r.reads_from_the_networks("a", o).await;

    r.switch(&[("SCRUB_REPLAN_RECOVERY", "1")]);
    let target = r.target(o).await;
    assert_eq!(r.admin("arm", &[target]).await, ["armed"]);
    assert_eq!(r.finish(o, &[0, 1]).await, "done");
    assert_eq!(r.relay.posted_count().await, sent, "the same articles");
    assert_ne!(ids(&r.w.plan(o).await), ids(&plan));
}

#[tokio::test(flavor = "current_thread")]
async fn an_article_the_posting_provider_took_and_lost_is_sent_again() {
    let r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let [o] = &r.lost_on_beta(&[("a", 209)]).await[..] else {
        panic!("one object");
    };
    let posted = r.relay.posted_count().await;
    r.relay.discard_next_posts(1).await;
    assert_eq!(r.finish(o, &[0, 1]).await, "done");
    let plan = ids(&r.w.plan(o).await);
    assert_eq!(r.relay.posted_count().await, posted + plan.len());
    let sent = nntp_support::post_starts().len();
    assert_eq!(sent, posted + plan.len() + 1, "only the lost one twice");
}

/// Polls `call` until it ended or `held` says it waits. Whether it ended.
async fn ended<F: Future>(mut call: Pin<&mut F>, held: impl Fn() -> bool) -> bool {
    std::future::poll_fn(|cx| match call.as_mut().poll(cx) {
        std::task::Poll::Ready(_) => std::task::Poll::Ready(true),
        std::task::Poll::Pending if held() => std::task::Poll::Ready(false),
        std::task::Poll::Pending => std::task::Poll::Pending,
    })
    .await
}

/// Polls the job of the row until it ends or comes to the call `trip`
/// waits for, where its Worker is gone. Whether the job ended.
async fn run_until_cut(r: &Relayed, o: &Obj, after: u64, trip: Trip) -> bool {
    let wire = r.w.rig.trip().clone();
    let stage = OutboxStage::parse(&r.w.stage(o).await).unwrap();
    let mut job = Box::pin(r.w.run(o, stage));
    wire.arm(after, trip);
    let ended = ended(job.as_mut(), || wire.tripped()).await;
    drop(job);
    let cut = wire.tripped();
    wire.disarm();
    ended && !cut
}

#[tokio::test(flavor = "current_thread")]
async fn a_repair_cut_off_at_any_call_goes_on_with_the_same_articles() {
    let [flat, tenant] = Layout::all();
    for (trip, stored, now) in [(Trip::Stall, &flat, &tenant), (Trip::Lost, &tenant, &flat)] {
        let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
        cfg_mut(&mut r.w).records = stored.clone();
        let [o] = &r.lost_on_beta(&[("a", 210)]).await[..] else {
            panic!("one object");
        };
        cfg_mut(&mut r.w).records = now.clone();
        let (posted, old) = (r.relay.posted_count().await, r.w.plan(o).await);
        let started = nntp_support::post_starts().len();
        let (mut runs, mut cuts, mut after) = (0, 0, 0);
        loop {
            r.w.scrub().await;
            // The next Worker comes when the lease ran out. How many times
            // a row may be cut off is not what is asked here.
            r.change("UPDATE outbox SET attempts = 0");
            r.due(o).await;
            let ended = run_until_cut(&r, o, after, trip).await;
            (cuts, after) = match ended {
                true => (cuts, 0),
                false => (cuts + 1, after + 1),
            };
            runs += 1;
            assert!(runs < 1_000, "the repair does not end");
            r.carry(0).await;
            r.carry(1).await;
            let plan = r.w.plan(o).await;
            for first in Layout::all() {
                let said = r.recorded(o, &first);
                let behind = r.w.stage(o).await == "post" && said == ids(&old);
                assert!(behind || said == ids(&plan), "{trip:?} {cuts}: {first:?}");
            }
            if r.w.safety_state(o).await == "released" {
                break;
            }
            assert!(r.w.has_safety(o), "the copy stays until the release");
            if r.plan_rev(o).await == "1" {
                assert_eq!(plan, old);
            }
            for row in &plan {
                assert!(r.w.servers[0].is_stored(&row.message_id).await);
            }
        }
        assert!(cuts > 20, "{trip:?}: the job was cut off {cuts} times");
        let plan = ids(&r.w.plan(o).await);
        assert_eq!(r.plan_rev(o).await, "2");
        assert_eq!(r.relay.posted_count().await, posted + plan.len());
        let sent = nntp_support::post_starts().len() - started;
        assert_eq!(sent, plan.len(), "{trip:?}: each article is sent once");
        assert_eq!(r.rebuilt_plan(o).await, plan);
        r.reads_from_the_networks("a", o).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_job_that_lost_its_lease_puts_no_plan_on_record() {
    let r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let [o] = &r.lost_on_beta(&[("a", 211)]).await[..] else {
        panic!("one object");
    };
    let posted = r.relay.posted_count().await;
    let taken = "UPDATE outbox SET lease_token = lease_token + 1";
    let facts = "SELECT o.generation_id, o.stage, o.attempts";
    r.w.bridge()
        .catalog
        .sql
        .before_matching
        .replace(Some((facts, 1, taken.to_owned())));
    while r.w.bridge().catalog.sql.before_matching.borrow().is_some() {
        r.step(o).await;
    }
    assert_eq!(r.w.rig.count("scan_cursors WHERE k LIKE 'replan:%'"), 0);
    assert_eq!(r.relay.posted_count().await, posted);
    assert_eq!(r.finish(o, &[0, 1]).await, "done");
}

fn is_plan_record(name: &str) -> bool {
    record_name(name).is_some_and(|name| name.kind == RecordKind::ArticlePlan)
}

/// Runs `sql` just before the catalogue is asked to replace the plan.
fn change_at_swap(r: &Relayed, sql: &str) {
    let swap = ("UPDATE extents SET plan_rev = ?2", 0, sql.to_owned());
    r.w.bridge().catalog.sql.before_matching.replace(Some(swap));
}

#[tokio::test(flavor = "current_thread")]
async fn a_plan_is_replaced_only_while_all_it_was_proven_for_holds() {
    let r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let [o] = &r.lost_on_beta(&[("a", 212)]).await[..] else {
        panic!("one object");
    };
    let (id, g) = (o.extent.as_str(), o.generation.as_str());
    let old = ids(&r.w.plan(o).await);
    let outbox = |set: &str| format!("UPDATE outbox SET {set}");
    let extent = |set: &str| format!("UPDATE extents SET {set} WHERE id = '{id}'");
    let generation =
        |state: &str| format!("UPDATE generations SET state = '{state}' WHERE id = '{g}'");
    let read = |from: &str, to: &str| {
        format!(
            "UPDATE verifications SET result = '{to}' \
             WHERE result = '{from}' AND backbone = 'beta' AND plan_rev = 2"
        )
    };
    let record = |v: &str| format!("UPDATE scan_cursors SET v = {v} WHERE k = 'replan:{id}:1'");
    for (change, back) in [
        (outbox("lease_token = lease_token + 1"), String::new()),
        (outbox("lease_until = 1"), String::new()),
        (
            extent("safety_state = 'released'"),
            extent("safety_state = 'held'"),
        ),
        (
            extent("scrub_result = 'ok'"),
            extent("scrub_result = 'repairing'"),
        ),
        (extent("plan_rev = 7"), extent("plan_rev = 1")),
        (generation("superseded"), generation("live")),
        (read("ok", "missing"), read("missing", "ok")),
        (record("v || ' '"), record("TRIM(v)")),
    ] {
        change_at_swap(&r, &change);
        let mut runs = 0;
        while r.w.bridge().catalog.sql.before_matching.borrow().is_some() {
            runs += 1;
            assert!(runs < 100, "{change}: no plan comes to be replaced");
            r.change("UPDATE outbox SET attempts = 0");
            assert_eq!(r.step(o).await, "verify");
            r.carry(0).await;
            r.carry(1).await;
        }
        if !back.is_empty() {
            r.change(&back);
        }
        assert_eq!(ids(&r.w.plan(o).await), old, "{change}");
        assert_eq!(r.plan_rev(o).await, "1", "{change}");
        assert_eq!(r.recorded(o, &Layout::flat()), old, "{change}");
        assert!(r.w.has_safety(o));
    }
    assert_eq!(r.finish(o, &[0, 1]).await, "done");
    assert_eq!(r.plan_rev(o).await, "2");
}

#[tokio::test(flavor = "current_thread")]
async fn a_replaced_plan_is_put_back_while_the_copy_is_held() {
    let r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let [o] = &r.dead(&[("a", 213)]).await[..] else {
        panic!("one object");
    };
    let target = [r.target(o).await];
    let old = r.w.plan(o).await;
    assert_eq!(r.admin("undo", &target).await, ["not-replaced"]);
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    r.replaced(o).await;
    let fresh = ids(&r.w.plan(o).await);
    let posted = r.relay.posted_count().await;
    assert_eq!(r.rebuilt_plan(o).await, fresh);
    let undo = [r.live(o).await];

    let live = r.rows(o).await;
    assert_eq!(r.admin("undo", &target).await, ["another-activation"]);
    assert_eq!(r.rows(o).await, live, "it names no activation");
    let lease = |until: &str| format!("UPDATE outbox SET lease_until = {until}");
    r.change(&lease("9000000000000000"));
    let leased = r.rows(o).await;
    assert_eq!(r.admin("undo", &undo).await, ["leased"]);
    assert_eq!(r.rows(o).await, leased, "a job is at the row");
    r.change(&lease("NULL"));

    r.change("UPDATE outbox SET stage = 'dead', last_error = 'blob-error'");
    assert_eq!(r.admin("arm", &target).await, ["replaced"]);
    assert_eq!(r.admin("undo", &undo).await, ["undone"]);
    let undone = r.rows(o).await;
    assert_eq!(r.admin("undo", &undo).await, ["undone"]);
    assert_eq!(r.rows(o).await, undone, "a second call does nothing");
    assert_eq!(
        (r.w.plan(o).await, r.plan_rev(o).await),
        (old.clone(), "1".to_owned())
    );
    assert_eq!(r.w.stage(o).await, "dead");
    assert_eq!(r.w.safety_state(o).await, "held");
    assert_eq!(r.rebuilt_plan(o).await, ids(&old));
    r.reads_from_the_networks("a", o).await;

    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    assert_eq!(r.finish(o, &[0, 1]).await, "done");
    assert_eq!(ids(&r.w.plan(o).await), fresh, "the plan proven before");
    assert_eq!(r.relay.posted_count().await, posted, "nothing sent again");
    let done = r.rows(o).await;
    assert_eq!(r.admin("undo", &[r.live(o).await]).await, ["released"]);
    assert_eq!(r.rows(o).await, done);
}

#[tokio::test(flavor = "current_thread")]
async fn an_undo_sent_again_leaves_the_plan_that_went_live_since() {
    let r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let [o] = &r.dead(&[("a", 226)]).await[..] else {
        panic!("one object");
    };
    let target = [r.target(o).await];
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    r.replaced(o).await;
    let fresh = ids(&r.w.plan(o).await);
    let undo = [r.live(o).await];
    assert_eq!(r.admin("undo", &undo).await, ["undone"]);

    // Its answer was lost. Before it is sent again, another operator arms
    // the row, and its plan is proven and live again.
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    let armed = r.rows(o).await;
    assert_eq!(r.admin("undo", &undo).await, ["another-activation"]);
    assert_eq!(r.rows(o).await, armed, "the row is on its way again");
    r.replaced(o).await;
    let live = r.rows(o).await;
    let said = r.admin("undo", &undo).await;
    assert_eq!(r.rows(o).await, live, "{said:?} for the first activation");
    assert_eq!(said, ["another-activation"]);
    assert_eq!(r.rebuilt_plan(o).await, fresh);

    assert_eq!(r.admin("undo", &[r.live(o).await]).await, ["undone"]);
    assert_eq!(r.w.stage(o).await, "dead");
    assert_eq!(r.plan_rev(o).await, "1");
}

#[tokio::test(flavor = "current_thread")]
async fn what_an_operator_did_for_one_loss_does_not_count_for_the_next() {
    let r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let objs = r.dead(&[("a", 216)]).await;
    let o = &objs[0];
    let target = [r.target(o).await];
    let posted = r.relay.posted_count().await;
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    let lost = r.w.plan(o).await[0].message_id.clone();
    r.w.servers[1].unhide(&lost).await;
    assert_eq!(r.finish(o, &[]).await, "done", "beta has it again");
    assert_eq!(r.plan_rev(o).await, "1");

    r.w.align_clocks(o).await;
    r.lose_on_beta(&objs).await;
    assert_eq!(r.admin("arm", &target).await, ["not-dead"]);
    assert_eq!(r.finish(o, &[0, 1]).await, "dead", "nobody armed this one");
    assert_eq!(r.relay.posted_count().await, posted);
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    assert_eq!(r.finish(o, &[0, 1]).await, "done");
    assert_eq!(r.plan_rev(o).await, "2");

    r.w.align_clocks(o).await;
    r.lose_on_beta(&objs).await;
    let held = r.rows(o).await;
    assert_eq!(r.admin("undo", &[r.live(o).await]).await, ["released"]);
    assert_eq!(
        r.rows(o).await,
        held,
        "the plan before it lost an article too"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_repair_switched_off_halfway_leaves_the_plan_as_it_was() {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let [o] = &r.lost_on_beta(&[("a", 214)]).await[..] else {
        panic!("one object");
    };
    let (posted, old) = (r.relay.posted_count().await, r.w.plan(o).await);
    while r.relay.posted_count().await == posted {
        assert_eq!(r.step(o).await, "verify");
    }
    r.switch(&[]);
    let sent = r.relay.posted_count().await;
    assert_eq!(r.finish(o, &[0, 1]).await, "dead");
    assert_eq!(r.w.plan(o).await, old);
    assert_eq!(r.w.safety_state(o).await, "held");
    assert_eq!(r.relay.posted_count().await, sent);
}
