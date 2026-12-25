//! A write that was let in before the write stop, against the last look at
//! the uses of an extent (issue #570). Two versions of the Worker run over
//! one catalogue, as in a deploy: one from before the stop, which still has
//! requests under way, and one from after it.

mod service_support;

use std::cell::Cell;
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use base64::Engine as _;
use futures_util::stream::{self, StreamExt};
use serde_json::{json, Value};
use service_support::*;
use tokio::sync::{oneshot, Notify};
use tokio::task::{spawn_local, JoinHandle, LocalSet};
use velmora_bridge::config::Maintenance;
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::jobtable::JOB_MAX_AGE_MS;
use velmora_bridge::recovery::Unpublished;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::stamp::stamp_key;
use velmora_bridge::testkit::{FixedClock, TestKek};
use velmora_bridge::*;

const BUCKET: &str = "vault";
const DOC: &[u8] = b"the bytes whose copy is held";
const OTHER: &[u8] = b"other bytes";
const WAIT: Duration = Duration::from_secs(30);

/// Holds the writes of one version of the Worker before they are sent.
#[derive(Default)]
struct Gate {
    shut: Cell<bool>,
    skip: Cell<u32>,
    waiting: Cell<u32>,
    moved: Notify,
}

impl Gate {
    async fn pass(&self) {
        if self.shut.get() && self.skip.get() > 0 {
            self.skip.set(self.skip.get() - 1);
            return;
        }
        while self.shut.get() {
            self.waiting.set(self.waiting.get() + 1);
            self.moved.notified().await;
        }
    }

    async fn is_reached<V>(&self, name: &str, by: &JoinHandle<V>) {
        within(async {
            while self.waiting.get() == 0 {
                assert!(!by.is_finished(), "{name} was answered before a write");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    fn open(&self) {
        self.shut.set(false);
        self.waiting.set(0);
        self.moved.notify_waiters();
    }
}

async fn within<V>(work: impl Future<Output = V>) -> V {
    tokio::time::timeout(WAIT, work)
        .await
        .expect("the request did not get this far")
}

struct OverSql {
    site: Rc<TestBridge<NoNntp>>,
    gate: Rc<Gate>,
}

impl OverSql {
    fn sql(&self) -> &FailSql {
        &self.site.catalog.sql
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
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Vec<Row>> {
        self.gate.pass().await;
        self.sql().query_locking(table, sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.gate.pass().await;
        self.sql().exec(sql, params).await
    }
    async fn exec_locking(
        &self,
        table: &'static str,
        sql: &str,
        params: &[SqlValue],
    ) -> Result<u64> {
        self.gate.pass().await;
        self.sql().exec_locking(table, sql, params).await
    }
    async fn exec_unserialized(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.gate.pass().await;
        self.sql().exec_unserialized(sql, params).await
    }
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.gate.pass().await;
        self.sql().batch(stmts).await
    }
    async fn batch_unserialized(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> Result<Vec<u64>> {
        self.gate.pass().await;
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
        self.gate.pass().await;
        self.blobs().delete(key).await
    }
    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.blobs().delete_record(refused).await
    }
    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.blobs().list(prefix, start_after, limit).await
    }
}

type Version = Bridge<SqlCatalog<OverSql>, OverBlobs, NoNntp, Jobs, TestKek, FixedClock>;

/// Another version of the Worker over the catalogue and the stores of a
/// rig.
struct Worker {
    bridge: Rc<Version>,
    gate: Rc<Gate>,
}

fn deploy(rig: &Rig, maintenance: Maintenance) -> Worker {
    let mut cfg = config(Vec::new());
    cfg.maintenance = maintenance;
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

impl Worker {
    async fn send(&self, req: Req) -> Resp {
        Resp::collect(Rc::clone(&self.bridge).handle(req.into_request()).await).await
    }

    /// Sends `req` and lets it run on its own.
    fn start(&self, req: Req) -> JoinHandle<Resp> {
        let bridge = Rc::clone(&self.bridge);
        spawn_local(async move { Resp::collect(bridge.handle(req.into_request()).await).await })
    }

    fn sign(
        &self,
        signer: &Signer,
        method: Method,
        raw_path: &str,
        query: &[(&str, &str)],
        body: &[u8],
    ) -> Req {
        let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(body).0);
        let headers: &[(&str, &str)] = if query.contains(&("delete", "")) {
            &[("content-md5", &md5)]
        } else {
            &[]
        };
        signer.sign(
            self.bridge.clock.now(),
            method,
            raw_path,
            query,
            headers,
            body.to_vec(),
        )
    }

    async fn put(&self, signer: &Signer, key: &str, body: &[u8]) -> Resp {
        self.send(self.sign(signer, Method::Put, &path(BUCKET, key), &[], body))
            .await
    }

    async fn get(&self, signer: &Signer, key: &str) -> Resp {
        self.send(self.sign(signer, Method::Get, &path(BUCKET, key), &[], b""))
            .await
    }

    fn bearer(&self, method: Method, target: &str, body: Vec<u8>) -> Req {
        let mut req = Req {
            method,
            target: target.to_string(),
            headers: Vec::new(),
            body,
        };
        req.set_header("host", HOST);
        req.set_header("content-length", &req.body.len().to_string());
        let token = self.bridge.cfg.admin_token.expose();
        req.set_header("authorization", &format!("Bearer {token}"));
        req
    }

    async fn admin(&self, method: Method, path: &str, body: Value) -> Resp {
        let body = match body {
            Value::Null => Vec::new(),
            body => body.to_string().into_bytes(),
        };
        self.send(self.bearer(method, &format!("/_admin{path}"), body))
            .await
    }

    async fn status(&self) -> Value {
        json_of(
            self.admin(Method::Get, "/status", Value::Null)
                .await
                .expect(200),
        )
    }

    async fn fence(&self) -> Option<i64> {
        let answer = self.admin(Method::Get, "/write-fence", Value::Null).await;
        let answer = json_of(answer.expect(200));
        assert_eq!(answer["fence"], self.status().await["write_fence"]);
        answer["fence"].as_i64()
    }

    async fn raise(&self) -> i64 {
        let answer = self
            .admin(Method::Post, "/write-fence", json!({ "action": "raise" }))
            .await;
        json_of(answer.expect(200))["fence"]
            .as_i64()
            .expect("the mark of the fence")
    }

    async fn lift(&self, fence: i64) -> Resp {
        let body = json!({ "action": "lift", "fence": fence });
        self.admin(Method::Post, "/write-fence", body).await
    }

    async fn restore(&self) -> Value {
        self.restore_step(json!({ "since_ms": 0 })).await
    }

    async fn restore_step(&self, body: Value) -> Value {
        let answer = self.admin(Method::Post, "/restore", body).await;
        json_of(answer.expect(200))["next"].clone()
    }
}

fn json_of(resp: &Resp) -> Value {
    serde_json::from_slice(&resp.body).unwrap()
}

#[track_caller]
fn expect_code(resp: &Resp, status: u16, code: &str) {
    let answer = json_of(resp);
    assert_eq!(
        (resp.status, answer["error"].as_str()),
        (status, Some(code)),
        "{answer}"
    );
}

/// A CopyObject that is past the write gates of the Worker and waits for
/// the end of its body, which its client keeps open.
struct Delayed {
    end: oneshot::Sender<()>,
    answer: JoinHandle<Resp>,
}

impl Delayed {
    async fn copy(rig: &Rig, signer: &Signer, from: &str, to: &str) -> Self {
        let source = path(BUCKET, from);
        let req = signer.sign(
            rig.now(),
            Method::Put,
            &path(BUCKET, to),
            &[],
            &[("x-amz-copy-source", &source)],
            Vec::new(),
        );
        let (reached, is_reached) = oneshot::channel();
        let (end, ended) = oneshot::channel::<()>();
        let body = stream::once(async move {
            reached.send(()).unwrap();
            let _ = ended.await;
            Ok(Vec::new())
        });
        let mut request = req.into_request();
        request.body = Body::Stream {
            declared_len: None,
            stream: body.boxed_local(),
        };
        let bridge = Rc::clone(&rig.bridge);
        let answer = spawn_local(async move { Resp::collect(bridge.handle(request).await).await });
        within(is_reached).await.expect("the copy was answered");
        Delayed { end, answer }
    }

    async fn finish(self) -> Resp {
        self.end.send(()).unwrap();
        within(self.answer).await.unwrap()
    }
}

const FINAL_USES: &str = "SELECT g.key, g.id, COALESCE(p.generation_id = g.id, false) \
     FROM generation_extents ge \
     JOIN extents e ON e.id = ge.extent_id \
     JOIN generations g ON g.id = ge.generation_id AND g.state = 'live' \
     JOIN buckets b ON b.id = g.bucket_id \
     LEFT JOIN objects p ON p.bucket_id = g.bucket_id AND p.key = g.key \
    WHERE ge.extent_id = ?1 ORDER BY g.key, g.id, ge.seq";

/// The uses of an extent in live versions: the key, and whether the
/// version is the current one of the key.
fn uses(rig: &Rig, extent: &ExtentId) -> Vec<(String, bool)> {
    let params = [SqlValue::Text(extent.as_str().into())];
    rows(rig, FINAL_USES, &params)
        .into_iter()
        .map(|row| match row.as_slice() {
            [SqlValue::Text(key), SqlValue::Text(_), SqlValue::Int(current)] => {
                (key.clone(), *current != 0)
            }
            other => panic!("not a use: {other:?}"),
        })
        .collect()
}

fn rows(rig: &Rig, sql: &str, params: &[SqlValue]) -> Vec<Row> {
    let db = &rig.bridge.catalog.sql.inner;
    db.fixture_query_now(sql, params).unwrap()
}

/// Every reference to an extent and all that decides which version of a
/// key is seen.
fn seen(rig: &Rig) -> Vec<Vec<Row>> {
    [
        "SELECT * FROM generation_extents ORDER BY generation_id, seq",
        "SELECT * FROM generations ORDER BY id",
        "SELECT * FROM objects ORDER BY bucket_id, key",
        "SELECT * FROM bucket_versioning ORDER BY bucket_id",
        "SELECT id, name FROM buckets ORDER BY id",
    ]
    .map(|sql| rows(rig, sql, &[]))
    .to_vec()
}

fn records(rig: &Rig) -> Vec<String> {
    let mut keys = rig.bridge.safety.keys();
    keys.retain(|key| key.starts_with("m/"));
    keys.sort();
    keys
}

fn versioning(status: &str) -> Vec<u8> {
    format!("<VersioningConfiguration><Status>{status}</Status></VersioningConfiguration>")
        .into_bytes()
}

/// A bucket with versioning on, the object `doc` and its extent, and an
/// object `other` of other bytes.
async fn site() -> (Rig, Signer, ExtentId) {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let on = [("versioning", "")];
    let body = versioning("Enabled");
    rig.call(&signer, Method::Put, &format!("/{BUCKET}"), &on, &[], &body)
        .await
        .expect(200);
    rig.put(&signer, BUCKET, "doc", DOC).await.expect(200);
    rig.put(&signer, BUCKET, "other", OTHER).await.expect(200);
    let (_, extents) = rig.live(&bucket, "doc").await.unwrap();
    let extent = extents[0].id.clone();
    assert_eq!(uses(&rig, &extent), [("doc".to_string(), true)]);
    (rig, signer, extent)
}

/// What an operator can see of a catalogue that takes no writes: a new
/// write is refused, no write intent is open, and nothing changes for
/// 20 minutes.
async fn looks_quiet(rig: &Rig, stopped: &Worker, signer: &Signer) {
    let before = seen(rig);
    for _ in 0..4 {
        rig.bridge.clock.advance_secs(300);
        stopped
            .put(signer, "new", b"new")
            .await
            .expect_writes_refused();
        let status = stopped.status().await;
        assert_eq!(status["maintenance"], "restore");
        assert_eq!(status["write_intents"]["open_writes"], 0);
        assert_eq!(status["write_intents"]["waiting_writes"], 0);
        assert_eq!(seen(rig), before);
    }
}

async fn local<V>(work: impl Future<Output = V>) -> V {
    LocalSet::new().run_until(work).await
}

/// The reason for the fence. A new write is refused, no intent is open
/// and the catalogue is quiet for longer than a queue job can run. Then
/// a copy commits, and one more makes it a version no drill can read.
#[tokio::test(flavor = "current_thread")]
async fn a_quiet_catalogue_does_not_prove_that_earlier_writes_ended() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let over = Delayed::copy(&rig, &signer, "other", "late").await;

        let stopped = deploy(&rig, Maintenance::Restore);
        looks_quiet(&rig, &stopped, &signer).await;
        assert_eq!(uses(&rig, &extent), [("doc".to_string(), true)]);

        late.finish().await.expect(200);
        assert_eq!(
            uses(&rig, &extent),
            [("doc".to_string(), true), ("late".to_string(), true)]
        );
        over.finish().await.expect(200);
        assert_eq!(
            uses(&rig, &extent),
            [("doc".to_string(), true), ("late".to_string(), false)]
        );
        let current = stopped.get(&signer, "late").await;
        assert_eq!(current.expect(200).body, OTHER);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_from_before_the_fence_cannot_commit_after_the_last_look() {
    local(async {
        let (rig, signer, extent) = site().await;
        let first = Delayed::copy(&rig, &signer, "doc", "first").await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let over = Delayed::copy(&rig, &signer, "other", "late").await;
        let stopped = deploy(&rig, Maintenance::Restore);
        first.finish().await.expect(200);

        assert_eq!(stopped.fence().await, None);
        let fence = stopped.raise().await;
        let last_look = uses(&rig, &extent);
        assert_eq!(
            last_look,
            [("doc".to_string(), true), ("first".to_string(), true)]
        );
        let before = (seen(&rig), records(&rig));

        looks_quiet(&rig, &stopped, &signer).await;
        late.finish().await.expect_writes_refused();
        over.finish().await.expect_writes_refused();
        assert_eq!((seen(&rig), records(&rig)), before);
        assert_eq!(uses(&rig, &extent), last_look);
        assert_eq!(stopped.fence().await, Some(fence));
        let status = stopped.status().await;
        assert_eq!(status["catalogue_rolled_back"], false);
        assert_eq!(status["replay_unfinished"], false);

        stopped.lift(fence).await.expect(200);
        assert_eq!(stopped.fence().await, None);
        let open = deploy(&rig, Maintenance::Off);
        open.put(&signer, "after", b"after").await.expect(200);
        rig.bridge.raise_stamp().await.unwrap();
    })
    .await;
}

/// Requests that write references or change which version is seen, all
/// let in while writes were open and held before their first write.
async fn every_kind(rig: &Rig, worker: &Worker, signer: &Signer) -> Vec<(&'static str, Req)> {
    let old = rig.head(signer, BUCKET, "over").await;
    let version = old.header("x-amz-version-id").unwrap().to_string();
    let object = |key: &str| path(BUCKET, key);
    let created = rig
        .call(
            signer,
            Method::Post,
            &object("parts"),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    let upload = created.expect(200).values("UploadId").remove(0);
    let part = [("partNumber", "1"), ("uploadId", upload.as_str())];
    let part = rig
        .call(signer, Method::Put, &object("parts"), &part, &[], DOC)
        .await;
    let etag = part.expect(200).header("etag").unwrap().to_string();
    let complete = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part>\
         </CompleteMultipartUpload>"
    );
    let source = object("doc");
    let copy = signer.sign(
        rig.now(),
        Method::Put,
        &object("copied"),
        &[],
        &[("x-amz-copy-source", &source)],
        Vec::new(),
    );
    let whole = format!("/{BUCKET}");
    let batch: &[u8] = b"<Delete><Object><Key>other</Key></Object></Delete>";
    vec![
        (
            "PutObject",
            worker.sign(signer, Method::Put, &object("over"), &[], b"newer"),
        ),
        ("CopyObject", copy),
        (
            "CompleteMultipartUpload",
            worker.sign(
                signer,
                Method::Post,
                &object("parts"),
                &[("uploadId", &upload)],
                complete.as_bytes(),
            ),
        ),
        (
            "DeleteObject",
            worker.sign(signer, Method::Delete, &object("marked"), &[], b""),
        ),
        (
            "DeleteObject of a version",
            worker.sign(
                signer,
                Method::Delete,
                &object("over"),
                &[("versionId", &version)],
                b"",
            ),
        ),
        (
            "DeleteObjects",
            worker.sign(signer, Method::Post, &whole, &[("delete", "")], batch),
        ),
        (
            "PutBucketVersioning",
            worker.sign(
                signer,
                Method::Put,
                &whole,
                &[("versioning", "")],
                &versioning("Suspended"),
            ),
        ),
        (
            "DeleteBucket",
            worker.bearer(Method::Delete, "/empty", Vec::new()),
        ),
    ]
}

async fn held_kind(kind: usize, fenced: bool) {
    let (rig, signer, _) = site().await;
    rig.put(&signer, BUCKET, "over", b"older").await.expect(200);
    rig.put(&signer, BUCKET, "marked", b"kept")
        .await
        .expect(200);
    let empty = rig.bucket("empty", true).await;
    rig.grant(AKID, &empty, Perm::Rw).await;
    let old = deploy(&rig, Maintenance::Off);
    let (name, req) = every_kind(&rig, &old, &signer).await.remove(kind);

    old.gate.shut.set(true);
    let held = old.start(req);
    old.gate.is_reached(name, &held).await;
    let stopped = deploy(&rig, Maintenance::Restore);
    let fence = if fenced {
        Some(stopped.raise().await)
    } else {
        None
    };
    let before = seen(&rig);
    old.gate.open();
    let answer = within(held).await.unwrap();
    let refused = answer.status == 503 || !answer.values("Error").is_empty();
    assert_eq!(
        refused,
        fenced,
        "{name}: {} {}",
        answer.status,
        answer.text()
    );
    assert_eq!(seen(&rig) == before, fenced, "{name}");
    if let Some(fence) = fence {
        assert_eq!(stopped.fence().await, Some(fence), "{name}");
        stopped.lift(fence).await.expect(200);
        assert_eq!(seen(&rig), before, "{name}");
    }
}

const KINDS: usize = 8;

/// The control for the test after it: each of these writes, once let in,
/// commits under `MAINTENANCE=restore`.
#[tokio::test(flavor = "current_thread")]
async fn every_kind_of_write_commits_after_the_stop_without_a_fence() {
    for kind in 0..KINDS {
        local(held_kind(kind, false)).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn no_kind_of_write_commits_under_a_fence() {
    for kind in 0..KINDS {
        local(held_kind(kind, true)).await;
    }
}

/// Copies and the fence at the same time, in many orders. Each copy is
/// either in the look that follows the fence, or refused.
#[tokio::test(flavor = "current_thread")]
async fn a_copy_that_races_the_fence_is_in_the_last_look_or_refused() {
    let (mut answered, mut refused) = (0, 0);
    for seed in 1..=8u64 {
        let (a, r) = local(async {
            let (rig, signer, extent) = site().await;
            let mut copies = Vec::new();
            for n in 0..6 {
                let copy = Delayed::copy(&rig, &signer, "doc", &format!("copy-{n}")).await;
                copies.push(copy);
            }
            let stopped = deploy(&rig, Maintenance::Restore);
            rig.trip().jitter(seed);
            let mut answers = Vec::new();
            for copy in copies {
                copy.end.send(()).unwrap();
                answers.push(copy.answer);
            }
            for _ in 0..seed * 6 {
                tokio::task::yield_now().await;
            }
            if rig.bridge.catalog.sql.dialect() == Dialect::Postgres {
                tokio::time::sleep(Duration::from_millis(seed * 6)).await;
            }
            stopped.raise().await;
            let last_look = uses(&rig, &extent);
            let before = seen(&rig);
            let (mut answered, mut refused) = (0, 0);
            for (n, answer) in answers.into_iter().enumerate() {
                let answer = within(answer).await.unwrap();
                let found = last_look.contains(&(format!("copy-{n}"), true));
                if answer.status == 200 {
                    answered += 1;
                } else {
                    answer.expect_writes_refused();
                    refused += 1;
                }
                assert_eq!(answer.status == 200, found, "seed {seed}, copy {n}");
            }
            assert_eq!(seen(&rig), before);
            assert_eq!(uses(&rig, &extent), last_look);
            (answered, refused)
        })
        .await;
        answered += a;
        refused += r;
    }
    assert_eq!(answered + refused, 48);
    println!("copies in the last look: {answered}, refused: {refused}");
}

/// The write stop is lost, by a deploy without it. The fence still
/// holds: old and new writes are refused and no job runs.
#[tokio::test(flavor = "current_thread")]
async fn the_fence_holds_when_the_write_stop_is_lost() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let stopped = deploy(&rig, Maintenance::Restore);
        let fence = stopped.raise().await;
        let last_look = uses(&rig, &extent);
        let before = seen(&rig);

        let lost = deploy(&rig, Maintenance::Off);
        assert_eq!(lost.status().await["maintenance"], "off");
        lost.put(&signer, "new", b"new")
            .await
            .expect_writes_refused();
        let delete = lost.sign(&signer, Method::Delete, &path(BUCKET, "doc"), &[], b"");
        lost.send(delete).await.expect_writes_refused();
        late.finish().await.expect_writes_refused();
        assert_eq!(lost.get(&signer, "doc").await.expect(200).body, DOC);

        rig.bridge.clock.advance_secs(3600);
        let report = lost.bridge.dispatch().await.unwrap();
        assert!(!report.permits_seeded && !report.rolled_back && report.write_fence);
        assert!(lost.bridge.jobs.inner.sent().is_empty());
        let gc = Job::Gc { v: JOB_VERSION };
        assert_eq!(lost.bridge.run_job(&gc).await, JobOutcome::Ack);

        assert_eq!(seen(&rig), before);
        assert_eq!(uses(&rig, &extent), last_look);
        assert_eq!(lost.fence().await, Some(fence));
        lost.lift(fence).await.expect(200);
        lost.put(&signer, "new", b"new").await.expect(200);
        let report = lost.bridge.dispatch().await.unwrap();
        assert!(report.permits_seeded && !report.write_fence);
        assert!(!lost.bridge.jobs.inner.sent().is_empty());
    })
    .await;
}

/// A replay writes under a mark of its own and clears every mark at its
/// end. The fence is then gone, and its look at the uses with it.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_ends_the_fence_and_the_lift_says_so() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let stopped = deploy(&rig, Maintenance::Restore);
        let fence = stopped.raise().await;
        let last_look = uses(&rig, &extent);

        let mut next = stopped.restore().await;
        assert!(!next.is_null());
        assert_eq!(stopped.fence().await, None);
        assert_eq!(stopped.status().await["replay_unfinished"], true);
        expect_code(&stopped.lift(fence).await, 409, "WriteFenceLost");
        let raise = json!({ "action": "raise" });
        let answer = stopped.admin(Method::Post, "/write-fence", raise).await;
        expect_code(&answer, 409, "WriteFenceRefused");
        while !next.is_null() {
            next = stopped.restore_step(json!({ "cursor": next })).await;
        }
        assert_eq!(stopped.fence().await, None);
        expect_code(&stopped.lift(fence).await, 409, "WriteFenceLost");

        late.finish().await.expect(200);
        assert_ne!(uses(&rig, &extent), last_look);

        let second = stopped.raise().await;
        assert!(second > fence);
        expect_code(&stopped.lift(fence).await, 409, "WriteFenceLost");
        assert_eq!(stopped.fence().await, Some(second));
        stopped.lift(second).await.expect(200);
    })
    .await;
}

/// The way on after a lift that proves nothing: a new number, a new look
/// at the uses, and one `200` for the call that takes this fence down.
/// `held` is a copy from before the write stop that is still open.
async fn starts_over(
    rig: &Rig,
    operator: &Worker,
    extent: &ExtentId,
    lifted: i64,
    held: Delayed,
    expected: &[(String, bool)],
) {
    let second = operator.raise().await;
    assert!(second > lifted);
    expect_code(&operator.lift(lifted).await, 409, "WriteFenceLost");
    assert_eq!(operator.fence().await, Some(second));
    let look = uses(rig, extent);
    assert_eq!(look, expected);
    held.finish().await.expect_writes_refused();
    assert_eq!(operator.fence().await, Some(second));
    assert_eq!(uses(rig, extent), look);

    let answer = operator.lift(second).await;
    assert_eq!(json_of(answer.expect(200)), json!({ "lifted": second }));
    assert_eq!(uses(rig, extent), look);
    expect_code(&operator.lift(second).await, 409, "WriteFenceLost");
}

/// Someone else lifts the fence after the last look, and a copy from
/// before the write stop commits while new writes are still refused. The
/// number is right, but the fence did not stand until this call.
#[tokio::test(flavor = "current_thread")]
async fn a_lift_by_another_caller_is_no_proof_for_the_first() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let later = Delayed::copy(&rig, &signer, "doc", "later").await;
        let operator = deploy(&rig, Maintenance::Restore);
        let other = deploy(&rig, Maintenance::Restore);

        let fence = operator.raise().await;
        assert_eq!(uses(&rig, &extent), [("doc".to_string(), true)]);
        assert_eq!(operator.fence().await, Some(fence));

        other.lift(fence).await.expect(200);
        late.finish().await.expect(200);
        operator
            .put(&signer, "new", b"new")
            .await
            .expect_writes_refused();
        assert_eq!(operator.status().await["maintenance"], "restore");
        let now = [("doc".to_string(), true), ("late".to_string(), true)];
        assert_eq!(uses(&rig, &extent), now);

        expect_code(&operator.lift(fence).await, 409, "WriteFenceLost");
        assert_eq!(operator.fence().await, None);
        starts_over(&rig, &operator, &extent, fence, later, &now).await;
    })
    .await;
}

/// The lift was made and its answer was lost. A copy can commit from
/// then on, so the same call once more is no proof either.
#[tokio::test(flavor = "current_thread")]
async fn a_lift_whose_answer_was_lost_is_no_proof() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let later = Delayed::copy(&rig, &signer, "doc", "later").await;
        let operator = deploy(&rig, Maintenance::Restore);
        let fence = operator.raise().await;
        assert_eq!(uses(&rig, &extent), [("doc".to_string(), true)]);

        let sql = &rig.bridge.catalog.sql;
        sql.lose_batch_matching.set(Some("'write_fence'"));
        operator.lift(fence).await.expect(500);
        late.finish().await.expect(200);
        operator
            .put(&signer, "new", b"new")
            .await
            .expect_writes_refused();
        let now = [("doc".to_string(), true), ("late".to_string(), true)];
        assert_eq!(uses(&rig, &extent), now);

        expect_code(&operator.lift(fence).await, 409, "WriteFenceLost");
        starts_over(&rig, &operator, &extent, fence, later, &now).await;
    })
    .await;
}

/// The other half of an answer that was lost: the lift never got to the
/// catalogue. The fence stands, and the call that takes it down later
/// proves the time until then.
#[tokio::test(flavor = "current_thread")]
async fn a_lift_that_did_not_arrive_leaves_the_fence_standing() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let operator = deploy(&rig, Maintenance::Restore);
        let fence = operator.raise().await;
        let look = uses(&rig, &extent);

        rig.bridge.catalog.sql.fail_batches.set(1);
        operator.lift(fence).await.expect(500);
        assert_eq!(operator.fence().await, Some(fence));
        late.finish().await.expect_writes_refused();
        operator.lift(fence).await.expect(200);
        assert_eq!(uses(&rig, &extent), look);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn of_two_lifts_at_once_one_is_the_proof() {
    for _ in 0..8 {
        local(async {
            let (rig, _, _) = site().await;
            let callers = [(); 2].map(|()| deploy(&rig, Maintenance::Restore));
            let fence = callers[0].raise().await;
            let body = json!({ "action": "lift", "fence": fence }).to_string();
            let calls = callers.each_ref().map(|caller| {
                let body = body.clone().into_bytes();
                caller.start(caller.bearer(Method::Post, "/_admin/write-fence", body))
            });
            let mut answers = Vec::new();
            for call in calls {
                answers.push(within(call).await.unwrap().status);
            }
            answers.sort();
            assert_eq!(answers, [200, 409]);
        })
        .await;
    }
}

/// `raise` is the call that can be sent again when its answer was lost:
/// the number stays the same while the fence stands. Only that number
/// lifts it.
#[tokio::test(flavor = "current_thread")]
async fn a_raise_whose_answer_was_lost_can_be_sent_again() {
    local(async {
        let (rig, _, _) = site().await;
        let stopped = deploy(&rig, Maintenance::Restore);
        let raise = json!({ "action": "raise" });

        let sql = &rig.bridge.catalog.sql;
        sql.lose_batch_matching.set(Some("'write_fence'"));
        let answer = stopped.admin(Method::Post, "/write-fence", raise).await;
        answer.expect(500);
        let fence = stopped.raise().await;
        rig.bridge.clock.advance_secs(60);
        assert_eq!(stopped.raise().await, fence);
        assert_eq!(stopped.fence().await, Some(fence));

        for wrong in [fence - 1, fence + 1, -fence, 0, i64::MIN, i64::MAX] {
            expect_code(&stopped.lift(wrong).await, 409, "WriteFenceLost");
        }
        assert_eq!(stopped.fence().await, Some(fence));
        stopped.lift(fence).await.expect(200);
        expect_code(&stopped.lift(-fence).await, 409, "WriteFenceLost");

        // The mark is a new one, also within the same millisecond.
        rig.bridge.clock.set(UnixMs(fence));
        assert_eq!(stopped.raise().await, fence + 1);
    })
    .await;
}

/// A limit of the fence. A job from before the write stop looks at neither
/// the stop nor the fence again. It deletes a copy under the fence, also
/// later than `JOB_MAX_AGE_MS`, when the Worker forgets a job. No use and
/// no version changes.
#[tokio::test(flavor = "current_thread")]
async fn a_job_under_way_still_deletes_a_copy_under_the_fence() {
    local(async {
        let (rig, signer, extent) = site().await;
        let scratch = rig.bucket("scratch", true).await;
        rig.grant(AKID, &scratch, Perm::Rw).await;
        let gone = async |key: &str| {
            rig.put(&signer, "scratch", key, key.as_bytes())
                .await
                .expect(200);
            let (_, extents) = rig.live(&scratch, key).await.unwrap();
            let target = path("scratch", key);
            rig.call(&signer, Method::Delete, &target, &[], &[], b"")
                .await
                .expect(204);
            extents[0].id.safety_key()
        };
        let copy = gone("first").await;
        rig.bridge.clock.advance_secs(24 * 3600);
        let has = |key: &String| rig.bridge.safety.keys().contains(key);
        let gc = Job::Gc { v: JOB_VERSION };

        let old = deploy(&rig, Maintenance::Off);
        old.gate.shut.set(true);
        let (bridge, job) = (Rc::clone(&old.bridge), gc.clone());
        let held = spawn_local(async move { bridge.run_job(&job).await });
        old.gate.is_reached("the job", &held).await;

        let stopped = deploy(&rig, Maintenance::Restore);
        rig.bridge.clock.advance_ms(JOB_MAX_AGE_MS + 1);
        let fence = stopped.raise().await;
        let look = uses(&rig, &extent);
        let before = seen(&rig);
        assert!(has(&copy));
        old.gate.open();
        assert_eq!(within(held).await.unwrap(), JobOutcome::Ack);
        assert!(!has(&copy));

        assert_eq!(stopped.fence().await, Some(fence));
        assert_eq!(seen(&rig), before);
        assert_eq!(uses(&rig, &extent), look);
        stopped.lift(fence).await.expect(200);

        // The control: a job that starts under the fence deletes nothing,
        // also where the write stop was lost.
        let copy = gone("second").await;
        rig.bridge.clock.advance_secs(24 * 3600);
        let fence = stopped.raise().await;
        assert_eq!(old.bridge.run_job(&gc).await, JobOutcome::Ack);
        assert!(has(&copy));
        stopped.lift(fence).await.expect(200);
        assert_eq!(old.bridge.run_job(&gc).await, JobOutcome::Ack);
        assert!(!has(&copy));
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_fence_is_raised_only_over_a_stopped_and_sound_catalogue() {
    local(async {
        let raise = || json!({ "action": "raise" });
        let (rig, signer, _) = site().await;
        let open = deploy(&rig, Maintenance::Off);
        let answer = open.admin(Method::Post, "/write-fence", raise()).await;
        expect_code(&answer, 409, "NotInMaintenance");
        open.put(&signer, "new", b"new").await.expect(200);

        let stopped = deploy(&rig, Maintenance::Restore);
        for body in [json!({ "action": "lift" }), json!({ "action": "hold" })] {
            let answer = stopped.admin(Method::Post, "/write-fence", body).await;
            answer.expect(400);
        }
        let answer = stopped
            .admin(Method::Delete, "/write-fence", Value::Null)
            .await;
        answer.expect(405);
        assert_eq!(stopped.fence().await, None);

        // A stamp object ahead of the counter: a rollback.
        put_stamp(&rig, 9).await;
        let answer = stopped.admin(Method::Post, "/write-fence", raise()).await;
        expect_code(&answer, 409, "WriteFenceRefused");
        let status = stopped.status().await;
        assert_eq!(status["catalogue_rolled_back"], true);
        assert_eq!(status["replay_unfinished"], true);
        assert_eq!(status["write_fence"], Value::Null);
    })
    .await;
}

/// The database is brought back to a time when a fence stood. The mark
/// is there, but the catalogue lacks what was written since: the mark
/// stays and counts as the rollback it now is.
#[tokio::test(flavor = "current_thread")]
async fn a_fence_that_came_back_with_a_rollback_is_not_lifted() {
    local(async {
        let (rig, signer, _) = site().await;
        rig.bridge.raise_stamp().await.unwrap();
        let stopped = deploy(&rig, Maintenance::Restore);
        let fence = stopped.raise().await;
        put_stamp(&rig, 2).await;

        assert_eq!(stopped.fence().await, None);
        assert_eq!(stopped.status().await["catalogue_rolled_back"], true);
        expect_code(&stopped.lift(fence).await, 409, "WriteFenceLost");
        let lost = deploy(&rig, Maintenance::Off);
        lost.put(&signer, "new", b"new")
            .await
            .expect_writes_refused();
        let report = lost.bridge.dispatch().await.unwrap();
        assert!(report.rolled_back && !report.write_fence);
    })
    .await;
}

/// The mark of a lifted fence does not come back to life. A rollback
/// that is recorded with the same time is a rollback.
#[tokio::test(flavor = "current_thread")]
async fn a_rollback_is_not_taken_for_a_lifted_fence() {
    local(async {
        let (rig, _, _) = site().await;
        let stopped = deploy(&rig, Maintenance::Restore);
        let fence = stopped.raise().await;
        stopped.lift(fence).await.expect(200);
        let script = format!("UPDATE rollback_stamp SET rolled_back_at = {fence} WHERE id = 1;");
        let db = &rig.bridge.catalog.sql.inner;
        db.fixture_script(&script).unwrap();

        assert_eq!(stopped.fence().await, None);
        assert_eq!(stopped.status().await["catalogue_rolled_back"], true);
        expect_code(&stopped.lift(fence).await, 409, "WriteFenceLost");
        assert_eq!(stopped.status().await["catalogue_rolled_back"], true);
    })
    .await;
}

async fn put_stamp(rig: &Rig, counter: u64) {
    let body = rig.now().0.to_string().into_bytes();
    let meta = BlobMeta {
        bucket: &BucketId::new("-"),
        extent: &ExtentId::new("rollback-stamp"),
        cipher_sha256: &sha256(&body),
    };
    let key = stamp_key("main", counter);
    rig.bridge.safety.put(&key, body, &meta).await.unwrap();
}

/// The guard that the fence rests on is in every Worker since #91. A
/// request of an older version that is still under way obeys the mark
/// although that version knows no fence: this test needs no other code
/// than the guard and passes without the fence's route.
#[tokio::test(flavor = "current_thread")]
async fn a_worker_without_the_fence_obeys_its_mark() {
    local(async {
        let (rig, signer, extent) = site().await;
        let late = Delayed::copy(&rig, &signer, "doc", "late").await;
        let mark = rig.now().0;
        let script = format!(
            "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
             VALUES (1, 0, 'main', {mark}) \
             ON CONFLICT(id) DO UPDATE SET rolled_back_at = excluded.rolled_back_at;"
        );
        let db = &rig.bridge.catalog.sql.inner;
        db.fixture_script(&script).unwrap();
        let before = seen(&rig);
        late.finish().await.expect_writes_refused();
        assert_eq!(seen(&rig), before);
        assert_eq!(uses(&rig, &extent), [("doc".to_string(), true)]);
    })
    .await;
}

#[cfg(feature = "testkit-pg")]
mod postgres {
    use super::*;

    /// The key of the lock that holds a commit back in these tests.
    const HOLD: i64 = 570;

    /// As the operator guide gives it.
    const READ_FENCE: &str = "SELECT s.rolled_back_at AS fence \
         FROM rollback_stamp s JOIN meta m ON m.k = 'write_fence' AND m.v = s.rolled_back_at \
         WHERE s.id = 1 AND NOT EXISTS (SELECT 1 FROM restore_state WHERE state <> 'complete')";

    const USES: &str = "SELECT g.key FROM generation_extents ge \
         JOIN generations g ON g.id = ge.generation_id AND g.state = 'live' \
         WHERE ge.extent_id = $1 ORDER BY g.key, g.id";

    async fn client(rig: &Rig) -> tokio_postgres::Client {
        let db = rig.bridge.catalog.sql.inner.postgres().unwrap();
        db.client().await.unwrap()
    }

    /// The fence and the uses in one snapshot, as the guide has it.
    async fn last_look(rig: &Rig, extent: &ExtentId) -> (Option<i64>, Vec<String>) {
        let client = client(rig).await;
        client
            .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .unwrap();
        let fence = client.query_opt(READ_FENCE, &[]).await.unwrap();
        let uses = client.query(USES, &[&extent.as_str()]).await.unwrap();
        client.batch_execute("COMMIT").await.unwrap();
        (
            fence.map(|row| row.get(0)),
            uses.iter().map(|row| row.get(0)).collect(),
        )
    }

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

    /// A copy that has passed the guard and written its references, but
    /// has not committed: the fence waits for it, and the look finds it.
    #[tokio::test(flavor = "current_thread")]
    async fn the_fence_waits_for_a_commit_under_way() {
        local(async {
            let (rig, signer, extent) = site().await;
            let sql = &rig.bridge.catalog.sql.inner;
            let Some(db) = sql.postgres() else { return };
            let writer = db.lock_key();
            sql.fixture_script(&format!(
                "CREATE FUNCTION held_commit() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN PERFORM pg_advisory_xact_lock({HOLD}); RETURN NEW; END $$; \
                 CREATE TRIGGER held_commit AFTER INSERT ON generation_extents \
                 FOR EACH ROW EXECUTE FUNCTION held_commit();"
            ))
            .unwrap();
            let holder = client(&rig).await;
            holder
                .execute("SELECT pg_advisory_lock($1)", &[&HOLD])
                .await
                .unwrap();

            let late = Delayed::copy(&rig, &signer, "doc", "late").await;
            late.end.send(()).unwrap();
            waits_for(&holder, HOLD).await;
            assert_eq!(last_look(&rig, &extent).await.1, ["doc"]);

            let stopped = Rc::new(deploy(&rig, Maintenance::Restore));
            let raising = Rc::clone(&stopped);
            let raise = spawn_local(async move { raising.raise().await });
            waits_for(&holder, writer).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!raise.is_finished() && !late.answer.is_finished());

            holder
                .execute("SELECT pg_advisory_unlock($1)", &[&HOLD])
                .await
                .unwrap();
            let fence = within(raise).await.unwrap();
            let look = last_look(&rig, &extent).await;
            assert_eq!(look, (Some(fence), vec!["doc".into(), "late".into()]));
            within(late.answer).await.unwrap().expect(200);
            assert_eq!(last_look(&rig, &extent).await, look);
            stopped.lift(fence).await.expect(200);
            assert_eq!(last_look(&rig, &extent).await.0, None);
        })
        .await;
    }

    /// The limit of the fence, and the control for the test above: a
    /// transaction that does not take the writer lock, as SQL sent by
    /// hand, has passed the guard before the mark and commits after the
    /// look. No write of the Worker to these tables is such a one.
    #[tokio::test(flavor = "current_thread")]
    async fn sql_without_the_writer_lock_is_not_covered() {
        local(async {
            let (rig, _, extent) = site().await;
            if rig.bridge.catalog.sql.inner.postgres().is_none() {
                return;
            }
            let by_hand = client(&rig).await;
            by_hand
                .batch_execute(
                    "BEGIN; \
                     INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
                       (SELECT 1 FROM rollback_stamp WHERE id = 1 AND rolled_back_at IS NOT NULL); \
                     INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
                       user_meta_json, extent_count, created_at) \
                     SELECT 'zz-by-hand', bucket_id, 'by-hand', 'live', size, etag, content_json, \
                       user_meta_json, extent_count, created_at \
                       FROM generations WHERE key = 'doc'; \
                     INSERT INTO generation_extents(generation_id, seq, extent_id, plain_offset) \
                     SELECT 'zz-by-hand', ge.seq, ge.extent_id, ge.plain_offset \
                       FROM generation_extents ge JOIN generations g ON g.id = ge.generation_id \
                      WHERE g.key = 'doc'",
                )
                .await
                .unwrap();
            let stopped = deploy(&rig, Maintenance::Restore);
            let fence = stopped.raise().await;
            let look = last_look(&rig, &extent).await;
            assert_eq!(look, (Some(fence), vec!["doc".into()]));
            by_hand.batch_execute("COMMIT").await.unwrap();
            assert_eq!(
                last_look(&rig, &extent).await,
                (Some(fence), vec!["by-hand".into(), "doc".into()])
            );
        })
        .await;
    }
}

// ---- rehearsal probe: conditional deletes (#589) against the write fence (#598) ----
/// kind 0 = DeleteObject with If-Match, 1 = DeleteObjects with an ETag, 2 = DeleteObjects without.
async fn probe(kind: usize, passes: u32, fenced: bool) -> Option<(u16, Vec<String>, bool)> {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let etag = rig.put(&signer, BUCKET, "doc", DOC).await.expect(200).header("etag").unwrap().to_owned();
    let old = deploy(&rig, Maintenance::Off);
    let quoted = etag.replace('"', "&quot;");
    let whole = format!("/{BUCKET}");
    let req = match kind {
        0 => signer.sign(rig.now(), Method::Delete, &path(BUCKET, "doc"), &[], &[("if-match", &etag)], Vec::new()),
        1 => old.sign(&signer, Method::Post, &whole, &[("delete", "")],
            format!("<Delete><Object><Key>doc</Key><ETag>{quoted}</ETag></Object></Delete>").as_bytes()),
        _ => old.sign(&signer, Method::Post, &whole, &[("delete", "")], b"<Delete><Object><Key>doc</Key></Object></Delete>"),
    };
    old.gate.skip.set(passes);
    old.gate.shut.set(true);
    let held = old.start(req);
    let reached = within(async {
        loop {
            if old.gate.waiting.get() > 0 { return true; }
            if held.is_finished() { return false; }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }).await;
    if !reached { old.gate.open(); return None; }
    let stopped = deploy(&rig, Maintenance::Restore);
    let fence = if fenced { Some(stopped.raise().await) } else { None };
    let before = seen(&rig);
    old.gate.open();
    let answer = within(held).await.unwrap();
    let same = seen(&rig) == before;
    if let Some(fence) = fence {
        assert_eq!(stopped.fence().await, Some(fence));
        stopped.lift(fence).await.expect(200);
        assert_eq!(seen(&rig) == before, same);
        let open = deploy(&rig, Maintenance::Off);
        assert_eq!(open.get(&signer, "doc").await.expect(200).body, DOC);
    }
    Some((answer.status, answer.values("Code"), same))
}

#[tokio::test(flavor = "current_thread")]
async fn rehearsal_conditional_deletes_under_the_fence() {
    for kind in 0..3 {
        for fenced in [false, true] {
            let mut stops = 0;
            for passes in 0.. {
                let Some((status, codes, same)) = local(probe(kind, passes, fenced)).await else { break };
                stops += 1;
                println!("PROBE kind {kind} fenced {fenced} after {passes} writes: {status} {codes:?} unchanged={same}");
                assert_eq!(same, fenced, "kind {kind} fenced {fenced} passes {passes}: {status} {codes:?}");
                if fenced {
                    assert!(status == 503 || !codes.is_empty(), "kind {kind} passes {passes}: {status} {codes:?}");
                }
            }
            assert!(stops > 1, "kind {kind}: {stops}");
        }
    }
}
