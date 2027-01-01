//! A call of a replay that goes on after its replay is over (issue #570).
//! `ops/catalog-replay.sh` sends a call that got no answer again while the
//! first can still be under way. Requests use the S3 interface or `/_admin`.
//! The `control` tests are about what has to stay as it is.

mod service_support;

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use serde_json::{json, Value};
use service_support::*;
use tokio::sync::Notify;
use tokio::task::{spawn_local, JoinHandle, LocalSet};
use velmora_bridge::config::Maintenance;
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::recovery::{write_article_plan, Layout, Unpublished};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{FixedClock, TestKek};
use velmora_bridge::*;

const BUCKET: &str = "vault";
const DOC: &[u8] = b"the bytes whose copy is held";

const PUBLISH: &str = "INSERT INTO generations(";
const FIRST_WRITE: &str = "";
const LIST_TOMBSTONES: &str = "list m/del/";
const FLOOR: &str = "INSERT INTO key_floors(bucket_id, key, floor_id, unpublished)";
const POINTER: &str = "DELETE FROM objects";
const BEGIN: &str = "DELETE FROM write_intents WHERE NOT";
const END: &str = "UPDATE restore_state SET state = 'complete'";

/// Holds one version of the Worker before the first write, or listing,
/// that contains a text.
#[derive(Default)]
struct Gate {
    text: Cell<Option<&'static str>>,
    waiting: Cell<bool>,
    moved: Notify,
}

impl Gate {
    fn hold(&self, text: &'static str) {
        self.text.set(Some(text));
    }

    async fn pass(&self, what: &str) {
        while self.text.get().is_some_and(|text| what.contains(text)) {
            self.waiting.set(true);
            self.moved.notified().await;
        }
    }

    async fn is_reached<V>(&self, name: &str, by: &JoinHandle<V>) {
        within(async {
            while !self.waiting.get() {
                assert!(!by.is_finished(), "{name} was answered before it was held");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    /// Lets it go on to the next write that contains `text`.
    async fn go_on_to<V>(&self, text: &'static str, name: &str, by: &JoinHandle<V>) {
        self.waiting.set(false);
        self.text.set(Some(text));
        self.moved.notify_waiters();
        self.is_reached(name, by).await;
    }

    fn open(&self) {
        self.text.set(None);
        self.moved.notify_waiters();
    }
}

async fn within<V>(work: impl Future<Output = V>) -> V {
    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .expect("the request did not get this far")
}

async fn local<V>(work: impl Future<Output = V>) -> V {
    LocalSet::new().run_until(work).await
}

struct OverSql {
    site: Rc<TestBridge<NoNntp>>,
    gate: Rc<Gate>,
}

impl OverSql {
    fn sql(&self) -> &FailSql {
        &self.site.catalog.sql
    }

    async fn pass(&self, stmts: &[(&'static str, Vec<SqlValue>)]) {
        let text: String = stmts.iter().map(|(sql, _)| *sql).collect();
        self.gate.pass(&text).await;
    }
}

impl Sql for OverSql {
    fn dialect(&self) -> Dialect {
        self.sql().dialect()
    }
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.sql().query(sql, params).await
    }
    async fn query_locking(
        &self,
        table: &'static str,
        names: &[&str],
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Vec<Row>> {
        self.gate.pass(sql).await;
        self.sql().query_locking(table, names, sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.gate.pass(sql).await;
        self.sql().exec(sql, params).await
    }
    async fn exec_locking(
        &self,
        table: &'static str,
        names: &[&str],
        sql: &str,
        params: &[SqlValue],
    ) -> Result<u64> {
        self.gate.pass(sql).await;
        self.sql().exec_locking(table, names, sql, params).await
    }
    async fn exec_unserialized(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.gate.pass(sql).await;
        self.sql().exec_unserialized(sql, params).await
    }
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.pass(&stmts).await;
        self.sql().batch(stmts).await
    }
    async fn batch_unserialized(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> Result<Vec<u64>> {
        self.pass(&stmts).await;
        self.sql().batch_unserialized(stmts).await
    }
}

struct OverBlobs {
    site: Rc<TestBridge<NoNntp>>,
    gate: Rc<Gate>,
    cache: bool,
}

impl OverBlobs {
    fn blobs(&self) -> &Blobs {
        if self.cache {
            &self.site.cache
        } else {
            &self.site.safety
        }
    }
}

impl BlobStore for OverBlobs {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.blobs().put(key, bytes, meta).await
    }
    async fn put_new(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<bool> {
        self.blobs().put_new(key, bytes, meta).await
    }
    async fn tag(&self, key: &str) -> Result<Option<String>> {
        self.blobs().tag(key).await
    }
    async fn put_over(
        &self,
        key: &str,
        bytes: Vec<u8>,
        meta: &BlobMeta<'_>,
        seen: &str,
    ) -> Result<bool> {
        self.blobs().put_over(key, bytes, meta, seen).await
    }
    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        self.blobs().get(key, span).await
    }
    async fn head(&self, key: &str) -> Result<Option<u64>> {
        self.blobs().head(key).await
    }
    async fn head_identity(&self, key: &str) -> Result<Option<BlobIdentity>> {
        self.blobs().head_identity(key).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.blobs().delete(key).await
    }
    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.blobs().delete_record(refused).await
    }
    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.gate.pass(&format!("list {prefix}")).await;
        self.blobs().list(prefix, start_after, limit).await
    }
}

type Version = Bridge<SqlCatalog<OverSql>, OverBlobs, NoNntp, Jobs, TestKek, FixedClock>;

/// A version of the Worker, or one invocation of it, over the catalogue
/// and the stores of a rig.
struct Worker {
    bridge: Rc<Version>,
    gate: Rc<Gate>,
}

fn deploy(rig: &Rig, maintenance: Maintenance, read_ahead: bool) -> Worker {
    let mut cfg = config(Vec::new());
    cfg.maintenance = maintenance;
    cfg.replay_read_ahead = read_ahead;
    let gate = Rc::new(Gate::default());
    let mut catalog = SqlCatalog::new(OverSql {
        site: Rc::clone(&rig.bridge),
        gate: Rc::clone(&gate),
    });
    catalog.enable_bucket_versioning().unwrap();
    let blobs = |cache| OverBlobs {
        site: Rc::clone(&rig.bridge),
        gate: Rc::clone(&gate),
        cache,
    };
    Worker {
        bridge: Rc::new(Bridge {
            catalog,
            safety: blobs(false),
            cache: blobs(true),
            nntp: NoNntp,
            jobs: Jobs::default(),
            kek: TestKek::new(),
            clock: rig.bridge.clock.clone(),
            budget: ByteBudget::new(cfg.inflight_budget_bytes),
            cfg,
        }),
        gate,
    }
}

fn admin_req(token: &str, method: Method, path: &str, body: &Value) -> Req {
    let body = match body {
        Value::Null => Vec::new(),
        body => body.to_string().into_bytes(),
    };
    let mut req = Req {
        method,
        target: format!("/_admin{path}"),
        headers: Vec::new(),
        body,
    };
    req.set_header("host", HOST);
    req.set_header("content-length", &req.body.len().to_string());
    req.set_header("authorization", &format!("Bearer {token}"));
    req
}

impl Worker {
    fn start(&self, req: Req) -> JoinHandle<Resp> {
        let bridge = Rc::clone(&self.bridge);
        spawn_local(async move { Resp::collect(bridge.handle(req.into_request()).await).await })
    }

    fn admin_start(&self, method: Method, path: &str, body: &Value) -> JoinHandle<Resp> {
        let token = self.bridge.cfg.admin_token.expose();
        self.start(admin_req(token, method, path, body))
    }

    async fn admin(&self, method: Method, path: &str, body: &Value) -> Resp {
        within(self.admin_start(method, path, body)).await.unwrap()
    }

    async fn status(&self) -> Value {
        json_of(
            self.admin(Method::Get, "/status", &Value::Null)
                .await
                .expect(200),
        )
    }

    async fn fence(&self) -> Option<i64> {
        let answer = self.admin(Method::Get, "/write-fence", &Value::Null).await;
        json_of(answer.expect(200))["fence"].as_i64()
    }

    async fn raise(&self) -> i64 {
        let body = json!({ "action": "raise" });
        let answer = self.admin(Method::Post, "/write-fence", &body).await;
        json_of(answer.expect(200))["fence"].as_i64().unwrap()
    }

    async fn lift(&self, fence: i64) -> Resp {
        let body = json!({ "action": "lift", "fence": fence });
        self.admin(Method::Post, "/write-fence", &body).await
    }

    /// Goes on with a replay from the call with this body to its end, as
    /// `ops/catalog-replay.sh` does.
    async fn replay_from(&self, body: Value) {
        self.try_replay_from(body).await.unwrap();
    }

    async fn try_replay_from(&self, mut body: Value) -> std::result::Result<Vec<String>, Resp> {
        let mut unreadable = Vec::new();
        loop {
            let answer = self.admin(Method::Post, "/restore", &body).await;
            if answer.status != 200 {
                return Err(answer);
            }
            let mut step = json_of(&answer);
            unreadable
                .extend(serde_json::from_value::<Vec<String>>(step["unreadable"].take()).unwrap());
            if step["next"].is_null() {
                return Ok(unreadable);
            }
            body = json!({ "cursor": step["next"] });
        }
    }
}

fn json_of(resp: &Resp) -> Value {
    serde_json::from_slice(&resp.body).unwrap()
}

#[track_caller]
fn expect_lifted(resp: &Resp, fence: i64) {
    assert_eq!(json_of(resp.expect(200)), json!({ "lifted": fence }));
}

/// The final query of the guide.
const FINAL_USES: &str = "SELECT g.key, g.id, COALESCE(p.generation_id = g.id, false) \
     FROM generation_extents ge \
     JOIN extents e ON e.id = ge.extent_id \
     JOIN generations g ON g.id = ge.generation_id AND g.state = 'live' \
     JOIN buckets b ON b.id = g.bucket_id \
     LEFT JOIN objects p ON p.bucket_id = g.bucket_id AND p.key = g.key \
    WHERE ge.extent_id = ?1 ORDER BY g.key, g.id, ge.seq";

fn rows(rig: &Rig, sql: &str, params: &[SqlValue]) -> Vec<Row> {
    let db = &rig.bridge.catalog.sql.inner;
    db.fixture_query_now(sql, params).unwrap()
}

/// The uses of an extent in live versions: the key, and whether the
/// version is the current one of the key.
fn uses(rig: &Rig, extent: &ExtentId) -> Vec<(String, bool)> {
    rows(rig, FINAL_USES, &[SqlValue::Text(extent.as_str().into())])
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(key), SqlValue::Text(_), SqlValue::Int(current)] => {
                (key.clone(), *current != 0)
            }
            other => panic!("not a use: {other:?}"),
        })
        .collect()
}

fn look(lines: &[(&str, bool)]) -> Vec<(String, bool)> {
    lines.iter().map(|(k, c)| ((*k).to_string(), *c)).collect()
}

fn records(rig: &Rig) -> Vec<String> {
    let mut keys = rig.bridge.safety.keys();
    keys.retain(|key| key.starts_with("m/"));
    keys.sort();
    keys
}

/// All that a replay writes: the references to the extents, what decides
/// which version of a key is seen, the floors, and the work of the jobs.
fn written(rig: &Rig) -> Vec<(&'static str, Vec<Row>)> {
    [
        ("generations", "id"),
        ("generation_extents", "generation_id, seq"),
        ("objects", "bucket_id, key"),
        ("key_floors", "bucket_id, key"),
        ("extents", "id"),
        ("articles", "extent_id, idx"),
        ("outbox", "extent_id"),
        ("gc", "id"),
        ("buckets", "id"),
        ("bucket_versioning", "bucket_id"),
    ]
    .map(|(table, order)| {
        let all = format!("SELECT * FROM {table} ORDER BY {order}");
        (table, rows(rig, &all, &[]))
    })
    .to_vec()
}

/// The tables that are not as they were.
fn changed(rig: &Rig, before: &[(&'static str, Vec<Row>)]) -> Vec<&'static str> {
    let now = written(rig);
    let pairs = now.iter().zip(before);
    pairs
        .filter(|(now, was)| now != was)
        .map(|((table, _), _)| *table)
        .collect()
}

/// A bucket and the object `doc`, after `before` other objects.
async fn site(before: usize, versioned: bool) -> (Rig, Bucket, Signer, ExtentId) {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    if versioned {
        let body = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        let on = [("versioning", "")];
        rig.call(&signer, Method::Put, &format!("/{BUCKET}"), &on, &[], body)
            .await
            .expect(200);
    }
    for n in 0..before {
        let key = format!("filler-{n:03}");
        rig.put(&signer, BUCKET, &key, key.as_bytes())
            .await
            .expect(200);
    }
    rig.put(&signer, BUCKET, "doc", DOC).await.expect(200);
    let (_, extents) = rig.live(&bucket, "doc").await.unwrap();
    let extent = extents[0].id.clone();
    assert_eq!(uses(&rig, &extent), look(&[("doc", true)]));
    // The records of what follows sort after all of these.
    rig.bridge.clock.advance_secs(1);
    (rig, bucket, signer, extent)
}

fn rotated() -> TestKek {
    TestKek::with_versions(2, &[(1, [0x11; 32]), (2, [0x22; 32])])
}

fn restore_with(rig: &Rig, kek: TestKek, read_ahead: bool) -> Worker {
    let mut worker = deploy(rig, Maintenance::Restore, read_ahead);
    Rc::get_mut(&mut worker.bridge).unwrap().kek = kek;
    worker
}

async fn refused_then_retried(rig: &Rig, signer: &Signer, refused: &Worker, retry: &Worker) {
    let start = json!({ "since_ms": 0 });
    let response = refused.try_replay_from(start.clone()).await.unwrap_err();
    let error = json_of(response.expect(409));
    assert_eq!(error["error"], "OperationAborted");
    assert!(
        error["message"].as_str().unwrap().contains("KEK"),
        "{error}"
    );
    assert_eq!(refused.status().await["replay_unfinished"], true);
    // The original Worker accepts the signature and has maintenance off.
    rig.put(signer, BUCKET, "probe", DOC)
        .await
        .expect_writes_refused();

    assert!(retry.try_replay_from(start).await.unwrap().is_empty());
    assert_eq!(retry.status().await["replay_unfinished"], false);
    rig.put(signer, BUCKET, "probe", DOC).await.expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn a_wrong_kek_keeps_writes_closed_across_pages_until_a_new_replay() {
    local(async {
        let (rig, _, signer, _) = site(50, false).await;
        let wrong = restore_with(&rig, TestKek::with_versions(1, &[(1, [0x33; 32])]), false);
        let retry = deploy(&rig, Maintenance::Restore, false);
        refused_then_retried(&rig, &signer, &wrong, &retry).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_missing_kek_version_stops_replay_even_after_a_page_opened() {
    local(async {
        let (mut rig, _, signer, _) = site(49, false).await;
        Rc::get_mut(&mut rig.bridge).unwrap().kek = rotated();
        rig.put(&signer, BUCKET, "new", DOC).await.expect(200);

        let old = deploy(&rig, Maintenance::Restore, false);
        let retry = restore_with(&rig, rotated(), false);
        refused_then_retried(&rig, &signer, &old, &retry).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_missing_kek_version_for_a_delete_stops_replay() {
    local(async {
        let (mut rig, _, signer, _) = site(0, false).await;
        Rc::get_mut(&mut rig.bridge).unwrap().kek = rotated();
        rig.call(&signer, Method::Delete, &path(BUCKET, "doc"), &[], &[], b"")
            .await
            .expect(204);
        let old = deploy(&rig, Maintenance::Restore, true);
        let retry = restore_with(&rig, rotated(), true);
        refused_then_retried(&rig, &signer, &old, &retry).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_missing_kek_version_for_an_article_plan_stops_replay() {
    local(async {
        let (rig, bucket, signer, _) = site(0, false).await;
        let (_, extents) = rig.live(&bucket, "doc").await.unwrap();
        let written = write_article_plan(
            &rig.bridge.safety,
            &rotated(),
            &Layout::flat(),
            &extents[0],
            &[],
            None,
        )
        .await
        .unwrap();
        assert!(written);
        let old = deploy(&rig, Maintenance::Restore, true);
        let retry = restore_with(&rig, rotated(), true);
        refused_then_retried(&rig, &signer, &old, &retry).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_wrong_kek_is_reported_when_tenant_records_come_first() {
    local(async {
        let (rig, _, signer, _) = site(0, false).await;
        let b = &rig.bridge;
        velmora_bridge::tenancy::create_tenant(
            &b.catalog,
            &b.safety,
            &b.kek,
            "ws_alpha",
            None,
            rig.now(),
        )
        .await
        .unwrap();
        let wrong = restore_with(&rig, TestKek::with_versions(1, &[(1, [0x33; 32])]), true);
        let retry = deploy(&rig, Maintenance::Restore, true);
        refused_then_retried(&rig, &signer, &wrong, &retry).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn damage_is_listed_whether_a_record_opens_before_or_after_it() {
    for bad_first_page in [false, true] {
        local(async {
            let (rig, _, _, _) = site(50, false).await;
            let worker = deploy(&rig, Maintenance::Restore, false);
            let names = records(&rig);
            let (first, last) = names.split_at(50);
            let torn = if bad_first_page { first } else { last };
            for name in torn {
                assert!(rig
                    .bridge
                    .safety
                    .corrupt(name, |bytes| *bytes.last_mut().unwrap() ^= 1));
            }
            let listed = worker
                .try_replay_from(json!({ "since_ms": 0 }))
                .await
                .unwrap();
            assert_eq!(listed, torn);
            assert_eq!(worker.status().await["replay_unfinished"], false);
        })
        .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_short_damaged_manifest_is_listed_when_the_delete_opens() {
    local(async {
        let (rig, _, signer, _) = site(0, false).await;
        let torn = records(&rig).pop().unwrap();
        rig.call(&signer, Method::Delete, &path(BUCKET, "doc"), &[], &[], b"")
            .await
            .expect(204);
        assert!(rig
            .bridge
            .safety
            .corrupt(&torn, |bytes| *bytes = b"not a sealed record".to_vec()));
        let worker = deploy(&rig, Maintenance::Restore, false);
        let listed = worker
            .try_replay_from(json!({ "since_ms": 0 }))
            .await
            .unwrap();
        assert_eq!(listed, [torn]);
        assert_eq!(worker.status().await["replay_unfinished"], false);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_without_records_finishes() {
    local(async {
        let rig = rig_selected();
        let worker = deploy(&rig, Maintenance::Restore, false);
        worker.replay_from(json!({ "since_ms": 0 })).await;
        assert_eq!(worker.status().await["replay_unfinished"], false);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_existing_tenant_proves_the_key_when_the_only_generation_is_damaged() {
    local(async {
        let (rig, _, signer, _) = site(0, false).await;
        let torn = records(&rig).pop().unwrap();
        assert!(rig
            .bridge
            .safety
            .corrupt(&torn, |bytes| *bytes.last_mut().unwrap() ^= 1));
        let b = &rig.bridge;
        velmora_bridge::tenancy::create_tenant(
            &b.catalog,
            &b.safety,
            &b.kek,
            "ws_alpha",
            None,
            rig.now(),
        )
        .await
        .unwrap();
        let worker = deploy(&rig, Maintenance::Restore, false);
        let listed = worker.try_replay_from(json!({ "since_ms": 0 })).await;
        let unfinished = worker.status().await["replay_unfinished"].clone();
        let put = rig.put(&signer, BUCKET, "probe", DOC).await;
        assert_eq!(listed.unwrap(), [torn]);
        assert_eq!(unfinished, false);
        put.expect(200);
    })
    .await;
}

fn forget_floors(rig: &Rig) {
    let db = &rig.bridge.catalog.sql.inner;
    db.fixture_script("DELETE FROM key_floors").unwrap();
}

fn copy_of_doc(rig: &Rig, signer: &Signer) -> Req {
    let source = path(BUCKET, "doc");
    signer.sign(
        rig.now(),
        Method::Put,
        &path(BUCKET, "late"),
        &[],
        &[("x-amz-copy-source", &source)],
        Vec::new(),
    )
}

/// How the call of the replay is made that is still under way later.
#[derive(Clone, Copy, Debug)]
struct Form {
    /// It goes on from a cursor. Otherwise it starts the replay, and the
    /// same body sent again starts another one.
    cursor: bool,
    read_ahead: bool,
}

const FORMS: [Form; 4] = [
    Form {
        cursor: false,
        read_ahead: false,
    },
    Form {
        cursor: false,
        read_ahead: true,
    },
    Form {
        cursor: true,
        read_ahead: false,
    },
    Form {
        cursor: true,
        read_ahead: true,
    },
];

/// What has happened when that call goes on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum When {
    /// The replay has ended and the write fence stands. The final look at
    /// the uses was taken.
    Fence,
    /// The same, and the fence was lifted with a `200`.
    Lifted,
    /// A newer replay is under way.
    Newer,
}

/// What has become of the recovery record that the call has read.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Record {
    /// It was taken back, or it was stored after the others had read the
    /// records: nobody else applies it before the look.
    Late,
    /// It stays, and the others have applied it. What the call has left
    /// is there already.
    Stays,
}

/// The rest of every scenario: `stopped` ends the replay from `body` on,
/// the way of `when` is gone, and only then `call` goes on. Answers with
/// what is wrong, if anything is.
async fn goes_on_late(
    rig: &Rig,
    extent: &ExtentId,
    stopped: &Worker,
    body: Value,
    slow: &Worker,
    call: JoinHandle<Resp>,
    (when, cursor, record): (When, bool, Record),
) -> Option<String> {
    let mut newer = None;
    if when == When::Newer {
        let since = json!({ "since_ms": 0 });
        let answer = stopped.admin(Method::Post, "/restore", &since).await;
        newer = Some(json!({ "cursor": json_of(answer.expect(200))["next"] }));
    } else {
        stopped.replay_from(body).await;
    }
    let unfinished = stopped.status().await["replay_unfinished"].clone();
    assert_eq!(unfinished, when == When::Newer);

    let mut fence = None;
    if when != When::Newer {
        fence = Some(stopped.raise().await);
    }
    let last_look = uses(rig, extent);
    if when == When::Lifted {
        expect_lifted(&stopped.lift(fence.unwrap()).await, fence.unwrap());
    }

    let before = written(rig);
    assert!(!call.is_finished());
    slow.gate.open();
    let told = within(call).await.unwrap();
    let wrote = changed(rig, &before);
    let after = uses(rig, extent);
    println!(
        "  wrote to {wrote:?}; look {last_look:?}, then {after:?}; the call was told {} {}",
        told.status,
        told.text()
    );

    if when == When::Fence {
        let fence = fence.unwrap();
        assert_eq!(stopped.fence().await, Some(fence));
        expect_lifted(&stopped.lift(fence).await, fence);
    }
    if !wrote.is_empty() {
        return Some(format!("the call wrote to {wrote:?}"));
    }
    assert_eq!(after, last_look);
    if record == Record::Stays {
        return None;
    }

    // The answer is that of a call that comes now: a replay that has ended
    // and is not in doubt has nothing left to do, and every other cursor
    // is refused.
    let answer = json_of(&told);
    if when == When::Lifted && cursor {
        assert_eq!(told.status, 200, "{answer}");
        assert_eq!(answer["next"], Value::Null, "{answer}");
        assert_eq!(answer["published"], 0, "{answer}");
        assert_eq!(answer["deleted"], 0, "{answer}");
    } else {
        assert_eq!(told.status, 409, "{answer}");
        assert_eq!(answer["error"], "OperationAborted", "{answer}");
    }

    // The newer replay goes on to its end as if nothing had been there.
    if let Some(body) = newer {
        stopped.replay_from(body).await;
        let fence = stopped.raise().await;
        println!("  after the newer replay: {:?}", uses(rig, extent));
        expect_lifted(&stopped.lift(fence).await, fence);
    }
    assert_eq!(stopped.status().await["replay_unfinished"], false);
    None
}

/// A CopyObject that was let in before the write stop has stored its
/// recovery record. A call of the replay reads the record. The copy is
/// refused and takes the record back, so no other call publishes it.
async fn late_publish(form: Form, when: When, record: Record) -> Option<String> {
    println!("copy, {form:?}, {when:?}, {record:?}");
    let (rig, _, signer, extent) = site(if form.cursor { 55 } else { 0 }, true).await;
    let known = records(&rig);
    let old = deploy(&rig, Maintenance::Off, false);
    old.gate.hold(PUBLISH);
    let copy = old.start(copy_of_doc(&rig, &signer));
    old.gate.is_reached("the copy", &copy).await;
    assert_eq!(records(&rig).len(), known.len() + 1);

    let stopped = deploy(&rig, Maintenance::Restore, form.read_ahead);
    let mut body = json!({ "since_ms": 0 });
    if form.cursor {
        let once = deploy(&rig, Maintenance::Restore, false);
        let answer = once.admin(Method::Post, "/restore", &body).await;
        let next = json_of(answer.expect(200))["next"].clone();
        assert_eq!(next["phase"], "manifests", "{next}");
        body = json!({ "cursor": next });
    }
    let slow = deploy(&rig, Maintenance::Restore, form.read_ahead);
    slow.gate.hold(PUBLISH);
    let call = slow.admin_start(Method::Post, "/restore", &body);
    slow.gate.is_reached("the call of the replay", &call).await;

    if record == Record::Stays {
        // The invocation is gone before it can take the record back.
        copy.abort();
        assert!(copy.await.unwrap_err().is_cancelled());
        assert_eq!(records(&rig).len(), known.len() + 1);
    } else {
        old.gate.open();
        within(copy).await.unwrap().expect_writes_refused();
        assert_eq!(records(&rig), known);
    }
    let at = (when, form.cursor, record);
    goes_on_late(&rig, &extent, &stopped, body, &slow, call, at).await
}

/// A DeleteObject from before the write stop stores its tombstone after
/// the replay has read them, and is refused. A slower call for the same
/// place reads it. `at` = where that call is held: before the listing,
/// before the floor of the key, or between the floor and the delete.
async fn late_delete(versioned: bool, at: &'static str, when: When) -> Option<String> {
    println!("delete, versioned={versioned}, held at {at:?}, {when:?}");
    let (rig, _, signer, extent) = site(0, versioned).await;
    let old = deploy(&rig, Maintenance::Off, false);
    old.gate.hold(FIRST_WRITE);
    let delete = signer.sign(
        rig.now(),
        Method::Delete,
        &path(BUCKET, "doc"),
        &[],
        &[],
        Vec::new(),
    );
    let delete = old.start(delete);
    old.gate.is_reached("the delete", &delete).await;
    let known = records(&rig);

    let stopped = deploy(&rig, Maintenance::Restore, false);
    let since = json!({ "since_ms": 0 });
    let answer = stopped.admin(Method::Post, "/restore", &since).await;
    let next = json_of(answer.expect(200))["next"].clone();
    assert_eq!(next["phase"], "tombstones", "{next}");
    let body = json!({ "cursor": next });
    let slow = deploy(&rig, Maintenance::Restore, false);
    slow.gate.hold(LIST_TOMBSTONES);
    let call = slow.admin_start(Method::Post, "/restore", &body);
    slow.gate.is_reached("the call of the replay", &call).await;
    let answer = stopped.admin(Method::Post, "/restore", &body).await;
    let next = json_of(answer.expect(200))["next"].clone();
    assert_eq!(next["phase"], "held", "{next}");

    old.gate.open();
    let answer = within(delete).await.unwrap();
    assert_eq!(answer.status, 503, "{}", answer.text());
    assert_eq!(records(&rig).len(), known.len() + 1);
    assert_eq!(uses(&rig, &extent), look(&[("doc", true)]));
    // As in a catalogue that was brought back to before the DELETE.
    forget_floors(&rig);
    if at != LIST_TOMBSTONES {
        slow.gate.go_on_to(at, "the call", &call).await;
    }

    let body = json!({ "cursor": next });
    let at = (when, true, Record::Late);
    goes_on_late(&rig, &extent, &stopped, body, &slow, call, at).await
}

/// A PUT over `doc` that was let in before the write stop has stored its
/// recovery record, and the blob of its data is lost. A call of the replay
/// finds the record damaged and is held before it raises the floor of the
/// key. The PUT is refused and takes the record back.
async fn late_floor(when: When) -> Option<String> {
    println!("damaged record, {when:?}");
    let (rig, _, signer, extent) = site(0, true).await;
    let known = records(&rig);
    let blobs = rig.bridge.safety.keys();
    let old = deploy(&rig, Maintenance::Off, false);
    old.gate.hold(PUBLISH);
    let headers = [("content-type", "text/plain")];
    let put = signer.sign(
        rig.now(),
        Method::Put,
        &path(BUCKET, "doc"),
        &[],
        &headers,
        b"other bytes".to_vec(),
    );
    let put = old.start(put);
    old.gate.is_reached("the PUT", &put).await;
    assert_eq!(records(&rig).len(), known.len() + 1);
    let data: Vec<String> = rig
        .bridge
        .safety
        .keys()
        .into_iter()
        .filter(|key| key.starts_with("x/") && !blobs.contains(key))
        .collect();
    assert_eq!(data.len(), 1, "{data:?}");
    assert!(rig.bridge.safety.lose(&data[0]));
    // As in a catalogue that was brought back to before the PUT.
    forget_floors(&rig);

    let stopped = deploy(&rig, Maintenance::Restore, false);
    let since = json!({ "since_ms": 0 });
    let slow = deploy(&rig, Maintenance::Restore, false);
    slow.gate.hold(FLOOR);
    let call = slow.admin_start(Method::Post, "/restore", &since);
    slow.gate.is_reached("the call of the replay", &call).await;

    old.gate.open();
    within(put).await.unwrap().expect_writes_refused();
    assert_eq!(records(&rig), known);
    let at = (when, false, Record::Late);
    goes_on_late(&rig, &extent, &stopped, since, &slow, call, at).await
}

#[track_caller]
fn none_wrong(found: Vec<(String, Option<String>)>) {
    let wrong: Vec<String> = found
        .into_iter()
        .filter_map(|(name, what)| what.map(|what| format!("{name}: {what}")))
        .collect();
    assert!(wrong.is_empty(), "\n  {}", wrong.join("\n  "));
}

async fn late_publishes(when: When) {
    let mut found = Vec::new();
    for form in FORMS {
        let name = format!("{form:?}, {when:?}");
        let wrong = local(late_publish(form, when, Record::Late)).await;
        found.push((name, wrong));
    }
    none_wrong(found);
}

async fn late_deletes(when: When) {
    let mut found = Vec::new();
    for versioned in [true, false] {
        for at in [LIST_TOMBSTONES, FLOOR, POINTER] {
            let name = format!("versioned={versioned}, held at {at:?}, {when:?}");
            found.push((name, local(late_delete(versioned, at, when)).await));
        }
    }
    none_wrong(found);
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_publishes_nothing_under_the_fence() {
    late_publishes(When::Fence).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_publishes_nothing_after_the_lift() {
    late_publishes(When::Lifted).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_publishes_nothing_beside_a_newer_replay() {
    late_publishes(When::Newer).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_deletes_nothing_under_the_fence() {
    late_deletes(When::Fence).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_deletes_nothing_after_the_lift() {
    late_deletes(When::Lifted).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_deletes_nothing_beside_a_newer_replay() {
    late_deletes(When::Newer).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_late_call_raises_no_floor_for_a_damaged_record() {
    let mut found = Vec::new();
    for when in [When::Fence, When::Lifted, When::Newer] {
        found.push((format!("{when:?}"), local(late_floor(when)).await));
    }
    none_wrong(found);
}

/// The same calls, answered before the replay goes on: they publish and
/// delete, the look finds what they did, and the lift is given for it.
#[tokio::test(flavor = "current_thread")]
async fn control_the_same_calls_in_time_are_in_the_look() {
    for form in FORMS {
        local(async {
            let (rig, _, signer, extent) = site(if form.cursor { 55 } else { 0 }, true).await;
            let old = deploy(&rig, Maintenance::Off, false);
            old.gate.hold(PUBLISH);
            let copy = old.start(copy_of_doc(&rig, &signer));
            old.gate.is_reached("the copy", &copy).await;

            let stopped = deploy(&rig, Maintenance::Restore, form.read_ahead);
            let mut body = json!({ "since_ms": 0 });
            if form.cursor {
                let once = deploy(&rig, Maintenance::Restore, false);
                let answer = once.admin(Method::Post, "/restore", &body).await;
                body = json!({ "cursor": json_of(answer.expect(200))["next"] });
            }
            let slow = deploy(&rig, Maintenance::Restore, form.read_ahead);
            slow.gate.hold(PUBLISH);
            let call = slow.admin_start(Method::Post, "/restore", &body);
            slow.gate.is_reached("the call of the replay", &call).await;
            old.gate.open();
            within(copy).await.unwrap().expect_writes_refused();

            slow.gate.open();
            let answer = within(call).await.unwrap();
            let answer = json_of(answer.expect(200));
            assert_eq!(answer["published"], 1, "{answer}");
            stopped
                .replay_from(json!({ "cursor": answer["next"] }))
                .await;
            let fence = stopped.raise().await;
            assert_eq!(uses(&rig, &extent), look(&[("doc", true), ("late", true)]));
            expect_lifted(&stopped.lift(fence).await, fence);
        })
        .await;
    }
    for versioned in [true, false] {
        local(async {
            let (rig, _, signer, extent) = site(0, versioned).await;
            let old = deploy(&rig, Maintenance::Off, false);
            old.gate.hold(FIRST_WRITE);
            let to = path(BUCKET, "doc");
            let delete = signer.sign(rig.now(), Method::Delete, &to, &[], &[], Vec::new());
            let delete = old.start(delete);
            old.gate.is_reached("the delete", &delete).await;
            let stopped = deploy(&rig, Maintenance::Restore, false);
            let since = json!({ "since_ms": 0 });
            let answer = stopped.admin(Method::Post, "/restore", &since).await;
            let body = json!({ "cursor": json_of(answer.expect(200))["next"] });
            old.gate.open();
            assert_eq!(within(delete).await.unwrap().status, 503);

            let answer = stopped.admin(Method::Post, "/restore", &body).await;
            let answer = json_of(answer.expect(200));
            assert_eq!(answer["deleted"], 1, "{answer}");
            stopped
                .replay_from(json!({ "cursor": answer["next"] }))
                .await;
            let fence = stopped.raise().await;
            let found = uses(&rig, &extent);
            let hidden = look(&[("doc", false)]);
            assert_eq!(found, if versioned { hidden } else { Vec::new() });
            expect_lifted(&stopped.lift(fence).await, fence);
        })
        .await;
    }
}

/// The same calls and just as late, but the copy ended without taking its
/// record back. The replay has published it, so the look has it, and the
/// late call finds nothing left to write.
#[tokio::test(flavor = "current_thread")]
async fn control_a_late_call_for_a_record_that_stayed_changes_nothing() {
    for when in [When::Fence, When::Lifted] {
        for form in FORMS {
            let wrong = local(late_publish(form, when, Record::Stays)).await;
            assert_eq!(wrong, None, "{form:?}, {when:?}");
        }
    }
}

/// Two calls for one place of a replay that is still under way: the
/// slower one goes on, does no harm and gets the answer that leads on.
#[tokio::test(flavor = "current_thread")]
async fn control_a_call_sent_twice_goes_on_while_its_replay_is_under_way() {
    for read_ahead in [false, true] {
        local(async {
            let (rig, _, signer, extent) = site(55, true).await;
            let old = deploy(&rig, Maintenance::Off, false);
            old.gate.hold(PUBLISH);
            let copy = old.start(copy_of_doc(&rig, &signer));
            old.gate.is_reached("the copy", &copy).await;
            // The invocation is gone. Its record stays.
            copy.abort();
            assert!(copy.await.unwrap_err().is_cancelled());

            let stopped = deploy(&rig, Maintenance::Restore, read_ahead);
            let once = deploy(&rig, Maintenance::Restore, false);
            let since = json!({ "since_ms": 0 });
            let answer = once.admin(Method::Post, "/restore", &since).await;
            let body = json!({ "cursor": json_of(answer.expect(200))["next"] });
            let slow = deploy(&rig, Maintenance::Restore, read_ahead);
            slow.gate.hold(PUBLISH);
            let call = slow.admin_start(Method::Post, "/restore", &body);
            slow.gate.is_reached("the call of the replay", &call).await;
            let first = stopped.admin(Method::Post, "/restore", &body).await;
            let first = json_of(first.expect(200));
            assert_eq!(first["published"], 1, "{first}");

            let before = written(&rig);
            slow.gate.open();
            let second = within(call).await.unwrap();
            let second = json_of(second.expect(200));
            assert_eq!(second["duplicate"], 1, "{second}");
            assert_eq!(second["next"], first["next"]);
            assert_eq!(changed(&rig, &before), Vec::<&str>::new());

            let status = stopped.status().await;
            assert_eq!(status["replay_unfinished"], true);
            stopped
                .replay_from(json!({ "cursor": second["next"] }))
                .await;
            assert_eq!(uses(&rig, &extent), look(&[("doc", true), ("late", true)]));
        })
        .await;
    }
}

/// The last call of a replay is sent twice, and the second one ends the
/// replay. A late or repeated call is told that it has ended, except under
/// a fence, which counts as a rollback here. None of them writes, moves
/// the end of the replay or takes the fence down.
#[tokio::test(flavor = "current_thread")]
async fn control_the_last_call_can_be_late_and_can_be_sent_again() {
    for (raise, lift) in [(false, false), (true, false), (true, true)] {
        local(async {
            let (rig, _, _, _) = site(0, true).await;
            let stopped = deploy(&rig, Maintenance::Restore, false);
            let mut body = json!({ "since_ms": 0 });
            loop {
                let answer = stopped.admin(Method::Post, "/restore", &body).await;
                let next = json_of(answer.expect(200))["next"].clone();
                body = json!({ "cursor": next });
                if next["phase"] == "held" {
                    break;
                }
            }
            let slow = deploy(&rig, Maintenance::Restore, false);
            slow.gate.hold(END);
            let call = slow.admin_start(Method::Post, "/restore", &body);
            slow.gate.is_reached("the last call", &call).await;
            stopped.replay_from(body.clone()).await;
            let state = "SELECT * FROM restore_state";
            let ended = rows(&rig, state, &[]);
            rig.bridge.clock.advance_secs(1);

            let mut fence = None;
            if raise {
                fence = Some(stopped.raise().await);
            }
            if lift {
                expect_lifted(&stopped.lift(fence.unwrap()).await, fence.unwrap());
                fence = None;
            }
            let before = written(&rig);
            slow.gate.open();
            let late = within(call).await.unwrap();
            let again = stopped.admin(Method::Post, "/restore", &body).await;
            for told in [late, again] {
                let answer = json_of(&told);
                if fence.is_some() {
                    assert_eq!(told.status, 409, "{answer}");
                } else {
                    assert_eq!(told.status, 200, "{answer}");
                    assert_eq!(answer["next"], Value::Null, "{answer}");
                }
            }
            assert_eq!(rows(&rig, state, &[]), ended);
            assert_eq!(changed(&rig, &before), Vec::<&str>::new());
            assert_eq!(stopped.fence().await, fence);
            if let Some(fence) = fence {
                expect_lifted(&stopped.lift(fence).await, fence);
            }
        })
        .await;
    }
}

/// A limit of the check, and no gap of the fence. A call that is held
/// before it starts its replay has none yet that could be over. Under a
/// fence its start ends the fence, and `lift` says so. After the lift the
/// catalogue says that a replay is not finished.
#[tokio::test(flavor = "current_thread")]
async fn control_a_replay_that_starts_late_is_never_under_a_lift() {
    for lifted in [false, true] {
        local(async {
            let (rig, _, _, _) = site(0, true).await;
            let stopped = deploy(&rig, Maintenance::Restore, false);
            let slow = deploy(&rig, Maintenance::Restore, false);
            slow.gate.hold(BEGIN);
            let since = json!({ "since_ms": 0 });
            let call = slow.admin_start(Method::Post, "/restore", &since);
            slow.gate.is_reached("the start of the replay", &call).await;
            let fence = stopped.raise().await;
            if lifted {
                expect_lifted(&stopped.lift(fence).await, fence);
            }
            slow.gate.open();
            within(call).await.unwrap().expect(200);
            assert_eq!(stopped.status().await["replay_unfinished"], true);
            let answer = stopped.lift(fence).await;
            assert_eq!(answer.status, 409, "{}", answer.text());
            assert_eq!(json_of(&answer)["error"], "WriteFenceLost");
        })
        .await;
    }
}

#[cfg(feature = "testkit-pg")]
mod postgres {
    use super::*;

    /// The key of the lock that holds a commit back in these tests.
    const HOLD: i64 = 570;

    async fn waits_for(client: &tokio_postgres::Client, key: i64) {
        within(async {
            loop {
                let waiting = client
                    .query_one(
                        "SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' \
                         AND NOT granted AND ((classid::bigint << 32) | objid::bigint) = $1",
                        &[&key],
                    )
                    .await
                    .unwrap();
                if waiting.get::<_, i64>(0) > 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
    }

    /// The end of the replay and the batch of a late call at once, in
    /// either order. The one with the writer lock is held before its
    /// commit. A late batch sees an end that commits first, and the end
    /// waits for a batch that has passed the check.
    async fn at_once(end_first: bool) {
        let (rig, _, signer, extent) = site(55, true).await;
        let sql = &rig.bridge.catalog.sql.inner;
        let Some(db) = sql.postgres() else { return };
        let writer = velmora_bridge::pg::queue_key(db.lock_key());
        let old = deploy(&rig, Maintenance::Off, false);
        old.gate.hold(PUBLISH);
        let copy = old.start(copy_of_doc(&rig, &signer));
        old.gate.is_reached("the copy", &copy).await;
        let stopped = deploy(&rig, Maintenance::Restore, false);
        let since = json!({ "since_ms": 0 });
        let answer = stopped.admin(Method::Post, "/restore", &since).await;
        let mut body = json!({ "cursor": json_of(answer.expect(200))["next"] });
        let slow = deploy(&rig, Maintenance::Restore, false);
        slow.gate.hold(PUBLISH);
        let call = slow.admin_start(Method::Post, "/restore", &body);
        slow.gate.is_reached("the call of the replay", &call).await;
        old.gate.open();
        within(copy).await.unwrap().expect_writes_refused();
        while body["cursor"]["phase"] != "held" {
            let answer = stopped.admin(Method::Post, "/restore", &body).await;
            body = json!({ "cursor": json_of(answer.expect(200))["next"] });
        }

        let (table, when) = if end_first {
            ("restore_state", "UPDATE")
        } else {
            ("generation_extents", "INSERT")
        };
        sql.fixture_script(&format!(
            "CREATE FUNCTION held_commit() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_advisory_xact_lock({HOLD}); RETURN NEW; END $$; \
             CREATE TRIGGER held_commit AFTER {when} ON {table} \
             FOR EACH ROW EXECUTE FUNCTION held_commit();"
        ))
        .unwrap();
        let holder = db.client().await.unwrap();
        holder
            .execute("SELECT pg_advisory_lock($1)", &[&HOLD])
            .await
            .unwrap();
        let mut ending = None;
        if end_first {
            ending = Some(stopped.admin_start(Method::Post, "/restore", &body));
        } else {
            slow.gate.open();
        }
        waits_for(&holder, HOLD).await;
        if end_first {
            slow.gate.open();
        } else {
            ending = Some(stopped.admin_start(Method::Post, "/restore", &body));
        }
        waits_for(&holder, writer).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!call.is_finished() && !ending.as_ref().unwrap().is_finished());
        assert_eq!(uses(&rig, &extent), look(&[("doc", true)]));
        holder
            .execute("SELECT pg_advisory_unlock($1)", &[&HOLD])
            .await
            .unwrap();
        let answer = within(ending.unwrap()).await.unwrap();
        assert_eq!(json_of(answer.expect(200))["next"], Value::Null);
        let told = within(call).await.unwrap();
        let told = json_of(told.expect(200));

        let fence = stopped.raise().await;
        let found = uses(&rig, &extent);
        println!("end_first={end_first}: look {found:?}; the late call was told {told}");
        expect_lifted(&stopped.lift(fence).await, fence);
        if end_first {
            assert_eq!(found, look(&[("doc", true)]));
            assert_eq!(told["published"], 0, "{told}");
            assert_eq!(told["next"], Value::Null, "{told}");
        } else {
            assert_eq!(found, look(&[("doc", true), ("late", true)]));
            assert_eq!(told["published"], 1, "{told}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_late_call_that_waits_for_the_end_publishes_nothing() {
        local(at_once(true)).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_the_end_waits_for_a_call_that_has_passed_the_check() {
        local(at_once(false)).await;
    }
}
