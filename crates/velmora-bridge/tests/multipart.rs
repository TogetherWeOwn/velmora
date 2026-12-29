use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::oneshot;

use base64::Engine as _;
use futures_util::future::join;
use futures_util::stream::{self, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use velmora::nntp::PostOutcome;
use velmora::rng::SystemRng;
use velmora_bridge::config::BridgeConfig;
use velmora_bridge::crypto::{open_range, unwrap_bdk, wrap_bdk, wrap_secret, DataKey};
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{FakeJobs, FixedClock, MemBlobStore, RusqliteSql, TestKek, TestSql};
use velmora_bridge::*;

const T0: UnixMs = UnixMs(1_794_528_000_000);
const S3_HOST: &str = "127.0.0.1:8798";
const REGION: &str = "auto";
const RW_KEY: &str = "AKIDMULTIPARTRW00001";
const ALPHA_KEY: &str = "AKIDMULTIPARTALPHA01";
const RO_KEY: &str = "AKIDMULTIPARTRO00001";
const SIGNING_SECRET: &str = "multipart-test-signing-secret-0123456789";
const MIB: usize = 1024 * 1024;
const KEY: &str = "dir/big file+@.bin";

type Recorded = (String, Vec<SqlValue>);

#[derive(Clone, Copy)]
enum RaceWrite {
    Complete,
    Abort,
    UploadPart,
}

impl RaceWrite {
    fn matches(self, sql: &str) -> bool {
        let prefix = match self {
            Self::Complete => "UPDATE uploads SET state = 'completed',",
            Self::Abort => "UPDATE uploads SET state = 'aborted',",
            Self::UploadPart => "UPDATE uploads SET revision = revision + 1",
        };
        sql.starts_with(prefix)
    }
}

struct BatchPause {
    arrived: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
    finished: oneshot::Sender<()>,
}

struct RaceBatch {
    write: RaceWrite,
    pause: RefCell<Option<BatchPause>>,
}

tokio::task_local! {
    static RACE_BATCH: RaceBatch;
}

struct BatchControl {
    arrived: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    finished: oneshot::Receiver<()>,
}

fn batch_gate(write: RaceWrite) -> (RaceBatch, BatchControl) {
    let (arrived, ready) = oneshot::channel();
    let (allow, release) = oneshot::channel();
    let (finished, done) = oneshot::channel();
    (
        RaceBatch {
            write,
            pause: RefCell::new(Some(BatchPause {
                arrived,
                release,
                finished,
            })),
        },
        BatchControl {
            arrived: ready,
            release: allow,
            finished: done,
        },
    )
}

struct Probe {
    db: TestSql,
    multipart_sha256: bool,
    simulate_large_upload: Cell<bool>,
    simulate_large_once: Cell<bool>,
    recorded: RefCell<Option<Vec<Recorded>>>,
    overload: Cell<Option<(&'static str, Option<&'static str>)>>,
    lose_complete_ack: Cell<bool>,
    fail_complete_after_gate: Cell<bool>,
}

impl Probe {
    fn fault(&self, sql: &str, args: &[SqlValue]) -> Result<()> {
        if self.overload.get().is_some_and(|(needle, key)| {
            sql.contains(needle)
                && key.is_none_or(|key| {
                    args.iter()
                        .any(|arg| matches!(arg,SqlValue::Text(s) if s==key))
                })
        }) {
            self.overload.set(None);
            Err(BridgeError::Sql("pg: overloaded".into()))
        } else {
            Ok(())
        }
    }
    fn record(&self, sql: &str, params: &[SqlValue]) {
        if let Some(log) = self.recorded.borrow_mut().as_mut() {
            log.push((sql.to_string(), params.to_vec()));
        }
    }
}

impl Sql for Probe {
    fn dialect(&self) -> Dialect {
        self.db.dialect()
    }
    fn supports_multipart_sha256(&self) -> bool {
        self.multipart_sha256
    }
    fn supports_bucket_versioning(&self) -> bool {
        self.multipart_sha256
    }
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.record(sql, params);
        self.fault(sql, params)?;
        if sql.starts_with("SELECT (SELECT COUNT(*) FROM upload_parts")
            && (self.simulate_large_upload.get() || self.simulate_large_once.take())
        {
            return Ok(vec![vec![SqlValue::Int(i64::from(
                velmora_bridge::config::SINGLE_RECORD_EXTENTS + 1,
            ))]]);
        }
        self.db.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.record(sql, params);
        self.fault(sql, params)?;
        self.db.exec(sql, params).await
    }
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        for (q, p) in &stmts {
            self.record(q, p);
            self.fault(q, p)?;
        }
        let pause = RACE_BATCH
            .try_with(|gate| {
                if stmts.iter().any(|(sql, _)| gate.write.matches(sql)) {
                    gate.pause.borrow_mut().take()
                } else {
                    None
                }
            })
            .ok()
            .flatten();
        let is_complete = stmts
            .iter()
            .any(|(sql, _)| RaceWrite::Complete.matches(sql));
        if let Some(BatchPause {
            arrived,
            release,
            finished,
        }) = pause
        {
            arrived.send(()).expect("race controller watches arrivals");
            release.await.expect("race controller releases the batch");
            let result = if is_complete && self.fail_complete_after_gate.take() {
                Err(BridgeError::Sql("connection lost".into()))
            } else {
                self.db.batch(stmts).await
            };
            finished
                .send(())
                .expect("race controller watches database results");
            result
        } else if is_complete && self.lose_complete_ack.take() {
            self.db.batch(stmts).await?;
            Err(BridgeError::Sql("connection lost".into()))
        } else {
            self.db.batch(stmts).await
        }
    }
}

struct NoNntp;
struct NoSession;

impl NntpSession for NoSession {
    async fn post(&mut self, _: &str, _: &[u8]) -> Result<PostOutcome> {
        Err(BridgeError::Invalid("no NNTP in this test"))
    }
    async fn stat(&mut self, _: &str) -> Result<bool> {
        Err(BridgeError::Invalid("no NNTP in this test"))
    }
    async fn body(&mut self, _: &str, _: &mut Vec<u8>) -> Result<BodyOutcome> {
        Err(BridgeError::Invalid("no NNTP in this test"))
    }
    async fn quit(self) {}
}

impl NntpConnector for NoNntp {
    type Session = NoSession;
    async fn connect(&self, _: &ProviderConfig, _: &Permit) -> Result<NoSession> {
        Err(BridgeError::Invalid("no NNTP in this test"))
    }
}

type TestBridge = Bridge<SqlCatalog<Probe>, MemBlobStore, NoNntp, FakeJobs, TestKek, FixedClock>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn test_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut block = sha256(&[seed]);
    while out.len() < len {
        out.extend_from_slice(&block);
        block = sha256(&block);
    }
    out.truncate(len);
    out
}

fn multipart_etag(parts: &[&[u8]]) -> String {
    let md5s: Vec<u8> = parts.iter().flat_map(|p| md5::compute(p).0).collect();
    format!("\"{}-{}\"", hex(&md5::compute(&md5s).0), parts.len())
}

fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

struct Req {
    method: Method,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn sign(
    akid: &str,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    extra: &[(&str, &str)],
    body: Vec<u8>,
) -> Req {
    sign_as(akid, method, path, query, extra, body, None).0
}

fn sign_as(
    akid: &str,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    extra: &[(&str, &str)],
    body: Vec<u8>,
    streaming: Option<&str>,
) -> (Req, String) {
    let canonical_uri = uri_encode(path, true);
    let mut q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    q.sort();
    let canonical_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    // Clients send a bare `?uploads`; the canonical form has `uploads=`.
    let raw_query = q
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k.clone()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    let target = if raw_query.is_empty() {
        canonical_uri.clone()
    } else {
        format!("{canonical_uri}?{raw_query}")
    };

    let secs = T0.0.div_euclid(1000);
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    let date = format!("{y:04}{mo:02}{d:02}");
    let stamp = format!("{date}T{:02}{:02}{:02}Z", t / 3600, t % 3600 / 60, t % 60);

    let payload = streaming.map_or_else(|| hex(&sha256(&body)), str::to_owned);
    let mut signed: BTreeMap<String, String> = BTreeMap::new();
    signed.insert("host".into(), S3_HOST.into());
    signed.insert("x-amz-content-sha256".into(), payload.clone());
    signed.insert("x-amz-date".into(), stamp.clone());
    for (k, v) in extra {
        signed.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }
    let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_names = signed.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_names}\n{payload}",
        method.as_str()
    );
    let scope = format!("{date}/{REGION}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&sha256(canonical_request.as_bytes()))
    );
    let k_date = hmac(format!("AWS4{SIGNING_SECRET}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, REGION.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex(&hmac(&k_signing, to_sign.as_bytes()));

    let mut headers: Vec<(String, String)> = signed.into_iter().collect();
    headers.push((
        "authorization".into(),
        format!(
            "AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={signed_names}, \
             Signature={signature}"
        ),
    ));
    if !body.is_empty() && streaming.is_none() {
        headers.push(("content-length".into(), body.len().to_string()));
    }
    (
        Req {
            method,
            target,
            headers,
            body,
        },
        signature,
    )
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn expect_slow_down(&self) {
        assert_eq!(self.outcome(), "503 SlowDown");
        let retry_after: Vec<_> = self
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(retry_after, ["1"], "expected exactly one Retry-After");
    }

    fn outcome(&self) -> String {
        match xml_value(&self.body, "Code") {
            Some(code) => format!("{} {code}", self.status),
            None => self.status.to_string(),
        }
    }
}

fn xml_value(xml: &str, tag: &str) -> Option<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(
        xml[start..end]
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

struct Rig {
    bridge: Rc<TestBridge>,
    alpha: Bucket,
    beta: Bucket,
}

fn config(maintenance: &str) -> BridgeConfig {
    let providers = serde_json::json!([{
        "id": "unused", "host": "127.0.0.1", "port": 1, "tls": false,
        "user": "nobody", "pass": "unused", "backbone": "none",
        "post": true, "read": true, "max_conns": 1,
    }])
    .to_string();
    let vars: BTreeMap<&str, String> = [
        ("ENVIRONMENT", "dev".to_string()),
        ("S3_HOST", S3_HOST.to_string()),
        ("S3_REGION", REGION.to_string()),
        ("MAX_EXTENT_BYTES", "16777216".to_string()),
        ("REQUIRED_BACKBONES", "1".to_string()),
        ("SAFETY_MIN_AGE_SECS", "0".to_string()),
        ("VERIFY_DELAY_SECS", "1".to_string()),
        ("DEV_TRUST_HTTP", "1".to_string()),
        ("NEWSGROUPS", "alt.binaries.test".to_string()),
        ("VELMORA_KEK_ACTIVE", "1".to_string()),
        ("INFLIGHT_BUDGET_BYTES", "50331648".to_string()),
        ("GC_MODE", "disposable".to_string()),
        ("MAINTENANCE", maintenance.to_string()),
        ("SERVER_SIDE_COPY", "on".to_string()),
        (
            "ADMIN_TOKEN",
            "multipart-test-admin-token-0123456789abcdef".to_string(),
        ),
        ("NNTP_PROVIDERS", providers),
        (
            "VELMORA_KEK_1",
            base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]),
        ),
    ]
    .into_iter()
    .collect();
    BridgeConfig::from_vars(|k| vars.get(k).cloned()).expect("test configuration is valid")
}

impl Rig {
    async fn new() -> Rig {
        Rig::with_maintenance("off").await
    }

    async fn with_maintenance(maintenance: &str) -> Rig {
        Self::with_config(config(maintenance)).await
    }

    async fn with_config(cfg: BridgeConfig) -> Rig {
        Self::with_catalogue(cfg, TestSql::with_schema().expect("schema applies"), true).await
    }

    async fn with_catalogue(cfg: BridgeConfig, db: TestSql, multipart_sha256: bool) -> Rig {
        let kek = TestKek::new();
        let catalog = SqlCatalog::new(Probe {
            db,
            multipart_sha256,
            simulate_large_upload: Cell::new(false),
            simulate_large_once: Cell::new(false),
            recorded: RefCell::new(None),
            overload: Cell::new(None),
            lose_complete_ack: Cell::new(false),
            fail_complete_after_gate: Cell::new(false),
        });
        let mut buckets = Vec::new();
        for (name, seed) in [("alpha", 0xa1u8), ("beta", 0xb2)] {
            let id = BucketId::mint([seed; 8]);
            let bdk = DataKey::generate(&mut SystemRng).unwrap();
            let (kek_version, wrapped) = wrap_bdk(&kek, &id, &bdk, &mut SystemRng).unwrap();
            let bucket = Bucket {
                id,
                name: name.to_string(),
                owner: "admin".to_string(),
                bdk_wrapped: wrapped.to_vec(),
                kek_version,
                disposable: true,
                created_at: T0,
            };
            assert_eq!(
                catalog.create_bucket(&bucket).await.unwrap(),
                Guard::Applied(())
            );
            buckets.push(bucket);
        }
        let beta = buckets.pop().unwrap();
        let alpha = buckets.pop().unwrap();
        for (akid, grants) in [
            (RW_KEY, vec![(&alpha, Perm::Rw), (&beta, Perm::Rw)]),
            (ALPHA_KEY, vec![(&alpha, Perm::Rw)]),
            (RO_KEY, vec![(&alpha, Perm::Ro)]),
        ] {
            let (kek_version, secret_wrapped) =
                wrap_secret(&kek, akid, SIGNING_SECRET.as_bytes(), &mut SystemRng).unwrap();
            catalog
                .create_access_key(&AccessKeyRow {
                    access_key_id: akid.to_string(),
                    principal: "admin".to_string(),
                    secret_wrapped,
                    kek_version,
                    status: KeyStatus::Active,
                    created_at: T0,
                })
                .await
                .unwrap();
            for (bucket, perm) in grants {
                catalog.put_grant(akid, &bucket.id, perm).await.unwrap();
            }
        }
        let bridge = Rc::new(Bridge {
            catalog,
            safety: MemBlobStore::new(),
            cache: MemBlobStore::new(),
            nntp: NoNntp,
            jobs: FakeJobs::new(),
            kek,
            clock: FixedClock::new(T0),
            budget: ByteBudget::new(cfg.inflight_budget_bytes),
            cfg,
        });
        Rig {
            bridge,
            alpha,
            beta,
        }
    }

    async fn send(&self, r: Req) -> Resp {
        self.send_in(r, MIB).await
    }

    async fn send_in(&self, r: Req, piece: usize) -> Resp {
        let body = if r.body.is_empty() {
            Body::Empty
        } else {
            let len = r.body.len() as u64;
            let chunks: Vec<Result<Vec<u8>>> =
                r.body.chunks(piece).map(|c| Ok(c.to_vec())).collect();
            Body::Stream {
                declared_len: Some(len),
                stream: stream::iter(chunks).boxed_local(),
            }
        };
        let resp = Rc::clone(&self.bridge)
            .handle(S3Request {
                method: r.method,
                raw_target: r.target,
                headers: r.headers,
                body,
            })
            .await;
        let body = match resp.body {
            RespBody::Empty => Vec::new(),
            RespBody::Bytes(b) => b,
            RespBody::Deferred(body) => match body.settle(Box::pin(std::future::pending())).await {
                Ok(doc) => doc,
                Err(_) => unreachable!("the test window does not expire"),
            },
            RespBody::Stream(_) | RespBody::Fanout(_) => panic!("unexpected streamed response"),
        };
        Resp {
            status: resp.status,
            headers: resp.headers,
            body: String::from_utf8(body).expect("response body is UTF-8"),
        }
    }

    async fn create(&self, bucket: &str, key: &str) -> String {
        let r = self.send(create_req(RW_KEY, bucket, key, &[])).await;
        assert_eq!(r.outcome(), "200", "CreateMultipartUpload: {}", r.body);
        assert_eq!(xml_value(&r.body, "Bucket").as_deref(), Some(bucket));
        assert_eq!(xml_value(&r.body, "Key").as_deref(), Some(key));
        let id = xml_value(&r.body, "UploadId").expect("an UploadId");
        assert_eq!(id.len(), 32);
        id
    }

    async fn part(&self, bucket: &str, key: &str, id: &str, n: u16, bytes: &[u8]) -> String {
        let r = self.send(part_req(RW_KEY, bucket, key, id, n, bytes)).await;
        assert_eq!(r.outcome(), "200", "UploadPart {n}: {}", r.body);
        let etag = r.header("etag").expect("an ETag header").to_string();
        assert_eq!(etag, format!("\"{}\"", hex(&md5::compute(bytes).0)));
        etag
    }

    async fn complete(&self, bucket: &str, key: &str, id: &str, parts: &[(u16, &str)]) -> Resp {
        self.send(complete_req(RW_KEY, bucket, key, id, parts, &[]))
            .await
    }

    async fn abort(&self, bucket: &str, key: &str, id: &str) -> Resp {
        self.send(abort_req(RW_KEY, bucket, key, id)).await
    }

    async fn count(&self, sql: &str) -> i64 {
        let rows = self
            .bridge
            .catalog
            .sql
            .db
            .fixture_query(sql, &[])
            .await
            .unwrap();
        match rows[0][0] {
            SqlValue::Int(n) => n,
            ref other => panic!("{sql}: not a count: {other:?}"),
        }
    }

    async fn upload_state(&self, bucket: &Bucket, key: &str, id: &str) -> Option<UploadState> {
        let id = UploadId::new(id);
        let target = UploadTarget {
            bucket: &bucket.id,
            key,
            id: &id,
        };
        let found = self.bridge.catalog.upload(&target).await.unwrap();
        found.map(|(upload, _)| upload.state)
    }

    async fn object(&self, bucket: &Bucket, key: &str) -> Option<(GenerationRow, Vec<u8>)> {
        let (generation, extents) = self
            .bridge
            .catalog
            .live_object(&bucket.id, key)
            .await
            .unwrap()?;
        assert_eq!(extents.len(), generation.extent_count as usize);
        let bdk = unwrap_bdk(
            &self.bridge.kek,
            bucket.kek_version,
            &bucket.id,
            &bucket.bdk_wrapped,
        )
        .unwrap();
        let mut plain = Vec::new();
        for (i, extent) in extents.iter().enumerate() {
            assert_eq!(extent.state, ExtentState::Committed);
            assert_eq!(extent.generation_id.as_ref(), Some(&generation.id));
            assert_eq!(extent.seq, Some(i as u32));
            assert_eq!(extent.plain_offset, Some(plain.len() as u64));
            assert_eq!(extent.safety_state, SafetyState::Held);
            let blob = self
                .bridge
                .safety
                .stored(&extent.id.safety_key())
                .expect("a committed extent is in the safety store");
            assert_eq!(blob.bucket, bucket.id);
            assert_eq!(blob.cipher_sha256, extent.cipher_sha256);
            assert_eq!(sha256(&blob.bytes), extent.cipher_sha256);
            let mut part = vec![0u8; extent.plain_size as usize];
            let n = open_range(&bdk, &bucket.id, extent, 0, &blob.bytes, 0, &mut part).unwrap();
            assert_eq!(n, part.len());
            plain.extend_from_slice(&part);
        }
        assert_eq!(plain.len() as u64, generation.size);
        Some((generation, plain))
    }

    async fn race(&self, first: (RaceWrite, Req), second: (RaceWrite, Req)) -> (Resp, Resp) {
        let (first_gate, first_control) = batch_gate(first.0);
        let (second_gate, second_control) = batch_gate(second.0);
        let requests = join(
            RACE_BATCH.scope(first_gate, self.send(first.1)),
            RACE_BATCH.scope(second_gate, self.send(second.1)),
        );
        let order = async {
            let (ready_first, ready_second) =
                join(first_control.arrived, second_control.arrived).await;
            ready_first.expect("first request reached its write batch");
            ready_second.expect("second request reached its write batch");
            first_control
                .release
                .send(())
                .expect("first batch is waiting");
            first_control.finished.await.expect("first batch finished");
            second_control
                .release
                .send(())
                .expect("second batch is waiting");
            second_control
                .finished
                .await
                .expect("second batch finished");
        };
        tokio::time::timeout(Duration::from_secs(20), join(requests, order))
            .await
            .expect("multipart requests did not reach and finish their gated batches")
            .0
    }
}

fn object_path(bucket: &str, key: &str) -> String {
    format!("/{bucket}/{key}")
}

fn create_req(akid: &str, bucket: &str, key: &str, extra: &[(&str, &str)]) -> Req {
    sign(
        akid,
        Method::Post,
        &object_path(bucket, key),
        &[("uploads", "")],
        extra,
        Vec::new(),
    )
}

fn part_req(akid: &str, bucket: &str, key: &str, id: &str, n: u16, bytes: &[u8]) -> Req {
    sign(
        akid,
        Method::Put,
        &object_path(bucket, key),
        &[("partNumber", &n.to_string()), ("uploadId", id)],
        &[],
        bytes.to_vec(),
    )
}

fn complete_xml(parts: &[(u16, &str)]) -> Vec<u8> {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (n, etag) in parts {
        let etag = etag.replace('"', "&quot;");
        xml.push_str(&format!(
            "<Part><PartNumber>{n}</PartNumber><ETag>{etag}</ETag></Part>"
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml.into_bytes()
}

fn complete_req(
    akid: &str,
    bucket: &str,
    key: &str,
    id: &str,
    parts: &[(u16, &str)],
    extra: &[(&str, &str)],
) -> Req {
    sign(
        akid,
        Method::Post,
        &object_path(bucket, key),
        &[("uploadId", id)],
        extra,
        complete_xml(parts),
    )
}

fn abort_req(akid: &str, bucket: &str, key: &str, id: &str) -> Req {
    sign(
        akid,
        Method::Delete,
        &object_path(bucket, key),
        &[("uploadId", id)],
        &[],
        Vec::new(),
    )
}

#[tokio::test]
async fn forty_mib_in_five_parts_round_trips() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let parts: Vec<Vec<u8>> = (1..=5u8).map(|n| test_bytes(n, 8 * MIB)).collect();
    let mut etags = Vec::new();
    for (i, bytes) in parts.iter().enumerate() {
        etags.push(rig.part("alpha", KEY, &id, i as u16 + 1, bytes).await);
    }
    assert_eq!(rig.bridge.safety.keys().len(), 5);
    assert!(rig.bridge.cache.keys().is_empty());
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM extents WHERE state <> 'staged'")
            .await,
        0
    );
    assert!(rig.bridge.jobs.sent().is_empty());
    assert!(rig.object(&rig.alpha, KEY).await.is_none());

    let listed: Vec<(u16, &str)> = etags
        .iter()
        .enumerate()
        .map(|(i, e)| (i as u16 + 1, e.as_str()))
        .collect();
    let r = rig.complete("alpha", KEY, &id, &listed).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let want_etag = multipart_etag(&slices);
    assert!(want_etag.ends_with("-5\""));
    assert_eq!(
        xml_value(&r.body, "ETag").as_deref(),
        Some(want_etag.as_str())
    );
    assert_eq!(xml_value(&r.body, "Bucket").as_deref(), Some("alpha"));
    assert_eq!(xml_value(&r.body, "Key").as_deref(), Some(KEY));

    let (generation, plain) = rig.object(&rig.alpha, KEY).await.expect("a live object");
    assert_eq!(generation.etag, want_etag);
    assert_eq!(generation.size, 40 * MIB as u64);
    assert_eq!(generation.extent_count, 5);
    assert!(plain == parts.concat(), "object bytes differ");

    assert_eq!(
        rig.count("SELECT COUNT(*) FROM outbox WHERE stage = 'post'")
            .await,
        5
    );
    assert_eq!(
        rig.count("SELECT COUNT(DISTINCT extent_id) FROM outbox")
            .await,
        5
    );
    assert_eq!(rig.bridge.jobs.sent().len(), 5);
    assert_eq!(rig.count("SELECT COUNT(*) FROM gc").await, 0);
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Completed)
    );
    assert!(rig.object(&rig.beta, KEY).await.is_none());
}

#[tokio::test]
async fn create_stores_metadata_for_the_object() {
    let rig = Rig::new().await;
    let r = rig
        .send(create_req(
            RW_KEY,
            "alpha",
            KEY,
            &[
                ("content-type", "text/plain"),
                ("x-amz-meta-colour", "blue"),
                ("cache-control", "max-age=120"),
                ("x-amz-meta-comment", "a \"quoted\" value"),
            ],
        ))
        .await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let id = xml_value(&r.body, "UploadId").unwrap();
    let etag = rig.part("alpha", KEY, &id, 1, b"hello").await;
    let r = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let (generation, plain) = rig.object(&rig.alpha, KEY).await.unwrap();
    assert_eq!(plain, b"hello");
    assert_eq!(
        generation.content_json,
        r#"{"cache-control":"max-age=120","content-type":"text/plain"}"#
    );
    assert_eq!(
        generation.user_meta_json,
        r#"{"x-amz-meta-colour":"blue","x-amz-meta-comment":"a \"quoted\" value"}"#
    );
}

#[tokio::test]
async fn part_replace_before_complete_and_unlisted_parts_are_collected() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let old = test_bytes(1, 5 * MIB);
    let new = test_bytes(2, 5 * MIB + 7);
    let tail = test_bytes(3, 1000);
    let unlisted = test_bytes(4, 2000);
    let old_etag = rig.part("alpha", KEY, &id, 1, &old).await;
    let new_etag = rig.part("alpha", KEY, &id, 1, &new).await;
    let tail_etag = rig.part("alpha", KEY, &id, 2, &tail).await;
    rig.part("alpha", KEY, &id, 7, &unlisted).await;
    assert_ne!(old_etag, new_etag);
    assert_eq!(
        rig.count("SELECT COUNT(DISTINCT extent_id) FROM gc").await,
        1
    );

    let r = rig
        .complete("alpha", KEY, &id, &[(1, &old_etag), (2, &tail_etag)])
        .await;
    assert_eq!(r.outcome(), "400 InvalidPart");
    assert!(rig.object(&rig.alpha, KEY).await.is_none());
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);

    let r = rig
        .complete(
            "alpha",
            KEY,
            &id,
            &[(1, new_etag.trim_matches('"')), (2, &tail_etag)],
        )
        .await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let (generation, plain) = rig.object(&rig.alpha, KEY).await.unwrap();
    assert_eq!(generation.etag, multipart_etag(&[&new, &tail]));
    assert!(plain == [new.as_slice(), tail.as_slice()].concat());
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 2);
    assert_eq!(
        rig.count("SELECT COUNT(DISTINCT extent_id) FROM gc").await,
        2
    );
    assert_eq!(
        rig.count(
            "SELECT COUNT(*) FROM gc WHERE extent_id IN \
             (SELECT id FROM extents WHERE state = 'committed')"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn complete_vs_abort_race() {
    for complete_first in [true, false] {
        let rig = Rig::new().await;
        let id = rig.create("alpha", KEY).await;
        let bytes = test_bytes(9, 4096);
        let etag = rig.part("alpha", KEY, &id, 1, &bytes).await;
        let complete = complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]);
        let abort = abort_req(RW_KEY, "alpha", KEY, &id);
        let (completed, aborted) = if complete_first {
            rig.race((RaceWrite::Complete, complete), (RaceWrite::Abort, abort))
                .await
        } else {
            let (a, c) = rig
                .race((RaceWrite::Abort, abort), (RaceWrite::Complete, complete))
                .await;
            (c, a)
        };
        let object = rig.object(&rig.alpha, KEY).await;
        let state = rig.upload_state(&rig.alpha, KEY, &id).await;
        if complete_first {
            assert_eq!(completed.outcome(), "200", "{}", completed.body);
            assert_eq!(aborted.outcome(), "404 NoSuchUpload");
            assert_eq!(state, Some(UploadState::Completed));
            assert!(object.expect("the object is published").1 == bytes);
            assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 1);
            assert_eq!(rig.count("SELECT COUNT(*) FROM gc").await, 0);
        } else {
            assert_eq!(aborted.outcome(), "204");
            assert_eq!(completed.outcome(), "404 NoSuchUpload");
            assert_eq!(state, Some(UploadState::Aborted));
            assert!(object.is_none(), "an aborted upload published an object");
            assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
            assert_eq!(
                rig.count("SELECT COUNT(DISTINCT extent_id) FROM gc").await,
                1
            );
            assert!(rig.bridge.jobs.sent().is_empty());
        }
    }
}

#[tokio::test]
async fn complete_vs_upload_part_race() {
    let old = test_bytes(1, 4096);
    let new = test_bytes(2, 8192);
    for complete_first in [false, true] {
        let rig = Rig::new().await;
        let id = rig.create("alpha", KEY).await;
        let old_etag = rig.part("alpha", KEY, &id, 1, &old).await;
        let complete = complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &old_etag)], &[]);
        let part = part_req(RW_KEY, "alpha", KEY, &id, 1, &new);
        let (complete, part) = if complete_first {
            rig.race(
                (RaceWrite::Complete, complete),
                (RaceWrite::UploadPart, part),
            )
            .await
        } else {
            let (part, complete) = rig
                .race(
                    (RaceWrite::UploadPart, part),
                    (RaceWrite::Complete, complete),
                )
                .await;
            (complete, part)
        };
        if complete_first {
            assert_eq!(complete.outcome(), "200", "{}", complete.body);
            assert_eq!(part.outcome(), "404 NoSuchUpload");
            assert_eq!(
                rig.upload_state(&rig.alpha, KEY, &id).await,
                Some(UploadState::Completed)
            );
            assert!(rig.object(&rig.alpha, KEY).await.unwrap().1 == old);
            assert_eq!(rig.count("SELECT COUNT(*) FROM extents").await, 1);
            assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 1);
            let pinned = rig.bridge.safety.keys();
            assert_eq!(pinned.iter().filter(|k| k.starts_with("x/")).count(), 2);
        } else {
            assert_eq!(part.outcome(), "200", "{}", part.body);
            assert_eq!(complete.outcome(), "400 InvalidPart");
            assert!(rig.object(&rig.alpha, KEY).await.is_none());
            assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
            assert_eq!(
                rig.upload_state(&rig.alpha, KEY, &id).await,
                Some(UploadState::Open)
            );
            let new_etag = part.header("etag").unwrap().to_string();
            let retry = rig.complete("alpha", KEY, &id, &[(1, &new_etag)]).await;
            assert_eq!(retry.outcome(), "200", "{}", retry.body);
            assert!(rig.object(&rig.alpha, KEY).await.unwrap().1 == new);
        }
    }
}

#[tokio::test]
async fn complete_retry_returns_receipt() {
    let rig = Rig::new().await;
    let first = test_bytes(1, 3000);
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 1, &first).await;
    let r = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let first_etag = xml_value(&r.body, "ETag").unwrap();

    let later = test_bytes(2, 5000);
    let id2 = rig.create("alpha", KEY).await;
    let etag2 = rig.part("alpha", KEY, &id2, 1, &later).await;
    let r = rig.complete("alpha", KEY, &id2, &[(1, &etag2)]).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let (later_generation, _) = rig.object(&rig.alpha, KEY).await.unwrap();
    let outbox = rig.count("SELECT COUNT(*) FROM outbox").await;
    let generations = rig.count("SELECT COUNT(*) FROM generations").await;
    let sent = rig.bridge.jobs.sent().len();

    rig.bridge.clock.advance_secs(30);
    let retry = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(retry.outcome(), "200", "{}", retry.body);
    assert_eq!(
        xml_value(&retry.body, "ETag").as_deref(),
        Some(first_etag.as_str())
    );
    let (generation, plain) = rig.object(&rig.alpha, KEY).await.unwrap();
    assert_eq!(generation.id, later_generation.id);
    assert!(plain == later);
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, outbox);
    assert_eq!(
        rig.count("SELECT COUNT(*) FROM generations").await,
        generations
    );
    assert_eq!(rig.bridge.jobs.sent().len(), sent);

    let other = rig
        .complete("alpha", KEY, &id, &[(1, &etag), (2, &etag)])
        .await;
    assert_eq!(other.outcome(), "404 NoSuchUpload");
    let r = rig
        .send(part_req(RW_KEY, "alpha", KEY, &id, 2, b"late"))
        .await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    assert_eq!(
        rig.abort("alpha", KEY, &id).await.outcome(),
        "404 NoSuchUpload"
    );
    assert_eq!(
        generation.id,
        rig.object(&rig.alpha, KEY).await.unwrap().0.id
    );
}

#[tokio::test]
async fn upload_id_cross_bucket_is_nosuchupload() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let bytes = test_bytes(1, 2048);
    let etag = rig.part("alpha", KEY, &id, 1, &bytes).await;
    let blobs = rig.bridge.safety.keys();

    let r = rig
        .send(part_req(RW_KEY, "beta", KEY, &id, 2, &bytes))
        .await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    let r = rig.complete("beta", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    let r = rig.abort("beta", KEY, &id).await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");

    let beta_id = rig.create("beta", KEY).await;
    for req in [
        part_req(ALPHA_KEY, "beta", KEY, &beta_id, 1, &bytes),
        complete_req(ALPHA_KEY, "beta", KEY, &beta_id, &[(1, &etag)], &[]),
        abort_req(ALPHA_KEY, "beta", KEY, &beta_id),
        create_req(ALPHA_KEY, "beta", KEY, &[]),
    ] {
        let target = req.target.clone();
        assert_eq!(
            rig.send(req).await.outcome(),
            "404 NoSuchBucket",
            "{target}"
        );
    }
    for req in [
        part_req(RO_KEY, "alpha", KEY, &id, 2, &bytes),
        abort_req(RO_KEY, "alpha", KEY, &id),
        create_req(RO_KEY, "alpha", KEY, &[]),
    ] {
        let target = req.target.clone();
        assert_eq!(
            rig.send(req).await.outcome(),
            "403 AccessDenied",
            "{target}"
        );
    }

    assert_eq!(rig.bridge.safety.keys(), blobs);
    assert!(rig.object(&rig.alpha, KEY).await.is_none());
    assert!(rig.object(&rig.beta, KEY).await.is_none());
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
    assert_eq!(rig.count("SELECT COUNT(*) FROM gc").await, 0);
    assert_eq!(
        rig.upload_state(&rig.beta, KEY, &beta_id).await,
        Some(UploadState::Open)
    );
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Open)
    );
    let r = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    assert!(rig.object(&rig.alpha, KEY).await.unwrap().1 == bytes);
}

#[tokio::test]
async fn upload_id_cross_key_is_nosuchupload() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let bytes = test_bytes(1, 2048);
    let etag = rig.part("alpha", KEY, &id, 1, &bytes).await;
    let other = "dir/other.bin";

    let r = rig
        .send(part_req(RW_KEY, "alpha", other, &id, 2, &bytes))
        .await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    let r = rig.complete("alpha", other, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    let r = rig.abort("alpha", other, &id).await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    for bad in ["00000000000000000000000000000000", "nope", "' OR 1=1 --"] {
        let r = rig.complete("alpha", KEY, bad, &[(1, &etag)]).await;
        assert_eq!(r.outcome(), "404 NoSuchUpload", "{bad}");
        let r = rig.abort("alpha", KEY, bad).await;
        assert_eq!(r.outcome(), "404 NoSuchUpload", "{bad}");
    }

    assert_eq!(rig.bridge.safety.keys().len(), 1);
    assert!(rig.object(&rig.alpha, other).await.is_none());
    assert!(rig.object(&rig.alpha, KEY).await.is_none());
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Open)
    );
}

#[tokio::test]
async fn refused_conditional_write_stores_nothing() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let bytes = test_bytes(1, 2048);
    let etag = rig.part("alpha", KEY, &id, 1, &bytes).await;

    for (header, outcome) in [
        (
            ("if-match", "\"0123456789abcdef0123456789abcdef\""),
            "404 NoSuchKey",
        ),
        (("if-match", "*"), "404 NoSuchKey"),
        (
            ("if-none-match", "\"0123456789abcdef0123456789abcdef\""),
            "501 NotImplemented",
        ),
        (
            ("if-modified-since", "Fri, 13 Nov 2026 00:00:00 GMT"),
            "501 NotImplemented",
        ),
        (
            ("if-unmodified-since", "Fri, 13 Nov 2026 00:00:00 GMT"),
            "501 NotImplemented",
        ),
    ] {
        let r = rig
            .send(complete_req(
                RW_KEY,
                "alpha",
                KEY,
                &id,
                &[(1, &etag)],
                &[header],
            ))
            .await;
        assert_eq!(r.outcome(), outcome, "{}", header.0);
    }
    assert!(rig.object(&rig.alpha, KEY).await.is_none());
    assert_eq!(rig.count("SELECT COUNT(*) FROM generations").await, 0);
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Open)
    );

    let r = rig
        .send(create_req(
            RW_KEY,
            "alpha",
            "x.bin",
            &[("if-none-match", "*")],
        ))
        .await;
    assert_eq!(r.outcome(), "501 NotImplemented");
    assert_eq!(rig.count("SELECT COUNT(*) FROM uploads").await, 1);

    let r = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
}

#[tokio::test]
async fn complete_validates_the_part_list() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let small = test_bytes(1, 5 * MIB - 1);
    let tail = test_bytes(2, 100);
    let small_etag = rig.part("alpha", KEY, &id, 1, &small).await;
    let tail_etag = rig.part("alpha", KEY, &id, 2, &tail).await;

    let r = rig
        .complete("alpha", KEY, &id, &[(1, &small_etag), (2, &tail_etag)])
        .await;
    assert_eq!(r.outcome(), "400 EntityTooSmall");
    let r = rig
        .complete("alpha", KEY, &id, &[(2, &tail_etag), (1, &small_etag)])
        .await;
    assert_eq!(r.outcome(), "400 InvalidPartOrder");
    let r = rig
        .complete("alpha", KEY, &id, &[(1, &small_etag), (1, &small_etag)])
        .await;
    assert_eq!(r.outcome(), "400 InvalidPartOrder");
    let r = rig
        .complete("alpha", KEY, &id, &[(2, &tail_etag), (3, &tail_etag)])
        .await;
    assert_eq!(r.outcome(), "400 InvalidPart");
    let r = rig.complete("alpha", KEY, &id, &[(2, &small_etag)]).await;
    assert_eq!(r.outcome(), "400 InvalidPart");
    let r = rig
        .send(sign(
            RW_KEY,
            Method::Post,
            &object_path("alpha", KEY),
            &[("uploadId", &id)],
            &[],
            b"<CompleteMultipartUpload><Part>".to_vec(),
        ))
        .await;
    assert_eq!(r.outcome(), "400 MalformedXML");
    for empty in [
        "<CompleteMultipartUpload/>",
        "<CompleteMultipartUpload></CompleteMultipartUpload>",
    ] {
        let r = rig
            .send(sign(
                RW_KEY,
                Method::Post,
                &object_path("alpha", KEY),
                &[("uploadId", &id)],
                &[],
                empty.as_bytes().to_vec(),
            ))
            .await;
        assert_eq!(r.outcome(), "400 MalformedXML", "{empty}");
    }

    assert!(rig.object(&rig.alpha, KEY).await.is_none());
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
    assert_eq!(rig.count("SELECT COUNT(*) FROM gc").await, 0);
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Open)
    );
    let r = rig.complete("alpha", KEY, &id, &[(1, &small_etag)]).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    assert!(rig.object(&rig.alpha, KEY).await.unwrap().1 == small);
}

#[tokio::test]
async fn multipart_part_count_includes_part_10000() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 10_000, b"last part").await;
    let mut parts = (1..=10_001).map(|n| (n, etag.as_str())).collect::<Vec<_>>();

    let response = rig.complete("alpha", KEY, &id, &parts).await;
    assert_eq!(response.outcome(), "400 InvalidArgument");
    assert!(response.body.contains("at most 10000 parts"));
    assert!(response.body.contains("16777216 decoded bytes per part"));

    parts.pop();
    let response = rig.complete("alpha", KEY, &id, &parts).await;
    assert_eq!(response.outcome(), "400 InvalidPart");
    let response = rig.complete("alpha", KEY, &id, &parts[9_999..]).await;
    assert_eq!(response.outcome(), "200", "{}", response.body);
}

#[tokio::test]
async fn multipart_object_cap_preserves_the_open_upload_and_completion_receipt() {
    let mut rig = Rig::new().await;
    let cap = 16 * MIB;
    Rc::get_mut(&mut rig.bridge).unwrap().cfg.max_object_bytes = cap as u64;
    let id = rig.create("alpha", KEY).await;
    let part = test_bytes(1, cap / 2);
    let first = rig.part("alpha", KEY, &id, 1, &part).await;
    let second = rig.part("alpha", KEY, &id, 2, &part).await;
    let last = rig.part("alpha", KEY, &id, 3, b"x").await;

    let all = [
        (1, first.as_str()),
        (2, second.as_str()),
        (3, last.as_str()),
    ];
    let response = rig.complete("alpha", KEY, &id, &all).await;
    assert_eq!(response.outcome(), "400 EntityTooLarge");
    assert!(response.body.contains(&format!(
        "<Message>This endpoint accepts objects up to {cap} bytes. \
         Split larger files into multiple objects.</Message>"
    )));
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Open)
    );
    assert!(rig.object(&rig.alpha, KEY).await.is_none());

    let response = rig.complete("alpha", KEY, &id, &all[..2]).await;
    assert_eq!(response.outcome(), "200", "{}", response.body);
    Rc::get_mut(&mut rig.bridge).unwrap().cfg.max_object_bytes = (cap - 1) as u64;
    assert_eq!(
        rig.complete("alpha", KEY, &id, &all[..2]).await.body,
        response.body
    );
}

#[tokio::test]
async fn upload_part_refuses_bad_input_and_stores_nothing() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let bytes = test_bytes(1, 2048);
    let path = object_path("alpha", KEY);

    for number in ["0", "10001", "x", "-1"] {
        let r = rig
            .send(sign(
                RW_KEY,
                Method::Put,
                &path,
                &[("partNumber", number), ("uploadId", &id)],
                &[],
                bytes.clone(),
            ))
            .await;
        assert_eq!(r.outcome(), "400 InvalidArgument", "partNumber={number}");
    }
    let mut tampered = part_req(RW_KEY, "alpha", KEY, &id, 1, &bytes);
    tampered.body[0] ^= 1;
    assert_eq!(rig.send(tampered).await.outcome(), "400 BadDigest");
    let wrong_md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(b"other").0);
    let r = rig
        .send(sign(
            RW_KEY,
            Method::Put,
            &path,
            &[("partNumber", "1"), ("uploadId", &id)],
            &[("content-md5", &wrong_md5)],
            bytes.clone(),
        ))
        .await;
    assert_eq!(r.outcome(), "400 BadDigest");
    let mut forged = part_req(RW_KEY, "alpha", KEY, &id, 1, &bytes);
    for (name, value) in &mut forged.headers {
        if name == "authorization" {
            let flipped = if value.ends_with('0') { "1" } else { "0" };
            value.replace_range(value.len() - 1.., flipped);
        }
    }
    assert_eq!(
        rig.send(forged).await.outcome(),
        "403 SignatureDoesNotMatch"
    );
    let r = rig
        .send(part_req(
            RW_KEY,
            "alpha",
            KEY,
            &id,
            1,
            &vec![0u8; 16 * MIB + 1],
        ))
        .await;
    assert_eq!(r.outcome(), "400 EntityTooLarge");
    let r = rig
        .send(sign(
            RW_KEY,
            Method::Put,
            &path,
            &[("partNumber", "1"), ("uploadId", &id)],
            &[("x-amz-copy-source", "/alpha/src")],
            Vec::new(),
        ))
        .await;
    assert_eq!(r.outcome(), "404 NoSuchKey");

    assert!(rig.bridge.safety.keys().is_empty());
    assert_eq!(rig.count("SELECT COUNT(*) FROM extents").await, 0);
    assert_eq!(rig.count("SELECT COUNT(*) FROM upload_parts").await, 0);
    let r = rig
        .send(part_req(
            RW_KEY,
            "alpha",
            KEY,
            &id,
            1,
            &test_bytes(3, 16 * MIB),
        ))
        .await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
}

#[tokio::test]
async fn abort_collects_parts_and_closes_the_upload() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let bytes = test_bytes(1, 2048);
    let etag = rig.part("alpha", KEY, &id, 1, &bytes).await;
    rig.part("alpha", KEY, &id, 2, &bytes).await;

    assert_eq!(rig.abort("alpha", KEY, &id).await.outcome(), "204");
    assert_eq!(
        rig.upload_state(&rig.alpha, KEY, &id).await,
        Some(UploadState::Aborted)
    );
    assert_eq!(
        rig.count("SELECT COUNT(DISTINCT extent_id) FROM gc").await,
        2
    );
    assert_eq!(rig.abort("alpha", KEY, &id).await.outcome(), "204");
    let r = rig
        .send(part_req(RW_KEY, "alpha", KEY, &id, 3, &bytes))
        .await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    let r = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(r.outcome(), "404 NoSuchUpload");
    assert!(rig.object(&rig.alpha, KEY).await.is_none());
    assert_eq!(rig.count("SELECT COUNT(*) FROM outbox").await, 0);
    assert_eq!(rig.bridge.safety.keys().len(), 2);
}

#[tokio::test]
async fn restore_maintenance_refuses_every_call() {
    let rig = Rig::with_maintenance("restore").await;
    let id = "0123456789abcdef0123456789abcdef";
    for req in [
        create_req(RW_KEY, "alpha", KEY, &[]),
        part_req(RW_KEY, "alpha", KEY, id, 1, b"data"),
        complete_req(RW_KEY, "alpha", KEY, id, &[(1, "\"etag\"")], &[]),
        abort_req(RW_KEY, "alpha", KEY, id),
    ] {
        let target = req.target.clone();
        assert_eq!(rig.send(req).await.status, 503, "{target}");
    }
    assert_eq!(rig.count("SELECT COUNT(*) FROM uploads").await, 0);
    assert!(rig.bridge.safety.keys().is_empty());
}

const SIGNED: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
const SIGNED_TRAILER: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
const UNSIGNED_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn crc32c(data: &[u8]) -> [u8; 4] {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut c = !0u32;
    for b in data {
        c = table[((c ^ u32::from(*b)) & 0xff) as usize] ^ (c >> 8);
    }
    (!c).to_be_bytes()
}

fn stamp_scope() -> (String, String) {
    let secs = T0.0.div_euclid(1000);
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    let date = format!("{y:04}{mo:02}{d:02}");
    (
        format!("{date}T{:02}{:02}{:02}Z", t / 3600, t % 3600 / 60, t % 60),
        format!("{date}/{REGION}/s3/aws4_request"),
    )
}

fn signing_key() -> Vec<u8> {
    let (stamp, _) = stamp_scope();
    let k = hmac(
        format!("AWS4{SIGNING_SECRET}").as_bytes(),
        &stamp.as_bytes()[..8],
    );
    let k = hmac(&k, REGION.as_bytes());
    let k = hmac(&k, b"s3");
    hmac(&k, b"aws4_request")
}

fn signed_chunks(
    seed: &str,
    data: &[u8],
    chunk: usize,
    trailer: Option<(&str, String)>,
) -> Vec<u8> {
    let (stamp, scope) = stamp_scope();
    let key = signing_key();
    let empty = hex(&sha256(b""));
    let mut previous = seed.to_owned();
    let mut out = Vec::new();
    for c in data.chunks(chunk).chain([&b""[..]]) {
        let sts = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{stamp}\n{scope}\n{previous}\n{empty}\n{}",
            hex(&sha256(c))
        );
        previous = hex(&hmac(&key, sts.as_bytes()));
        out.extend_from_slice(format!("{:x};chunk-signature={previous}\r\n", c.len()).as_bytes());
        if !c.is_empty() {
            out.extend_from_slice(c);
            out.extend_from_slice(b"\r\n");
        }
    }
    if let Some((name, value)) = trailer {
        let sts = format!(
            "AWS4-HMAC-SHA256-TRAILER\n{stamp}\n{scope}\n{previous}\n{}",
            hex(&sha256(format!("{name}:{value}\n").as_bytes()))
        );
        let sig = hex(&hmac(&key, sts.as_bytes()));
        out.extend_from_slice(
            format!("{name}:{value}\r\nx-amz-trailer-signature:{sig}\r\n").as_bytes(),
        );
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// An unsigned aws-chunked body, the way aws-cli sends it.
fn unsigned_chunks(data: &[u8], chunk: usize, trailer: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in data.chunks(chunk) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n");
    if !trailer.is_empty() {
        out.extend_from_slice(format!("{trailer}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn chunked_req(
    path: &str,
    query: &[(&str, &str)],
    payload: &str,
    decoded: usize,
    extra: &[(&str, &str)],
) -> (Req, String) {
    let decoded = decoded.to_string();
    let mut all = vec![
        ("content-encoding", "aws-chunked"),
        ("x-amz-decoded-content-length", decoded.as_str()),
    ];
    all.extend_from_slice(extra);
    sign_as(
        RW_KEY,
        Method::Put,
        path,
        query,
        &all,
        Vec::new(),
        Some(payload),
    )
}

fn with_body(mut r: Req, body: Vec<u8>, content_length: bool) -> Req {
    if content_length {
        r.headers
            .push(("content-length".into(), body.len().to_string()));
    } else {
        r.headers
            .push(("transfer-encoding".into(), "chunked".into()));
    }
    r.body = body;
    r
}

#[tokio::test]
async fn aws_chunked_put_and_upload_part_round_trip() {
    let rig = Rig::new().await;

    // PutObject as aws-cli sends it by default over HTTPS: unsigned
    // trailer, CRC64NVME, HTTP chunked without Content-Length.
    let small = b"hello world, this is a test body\n".to_vec();
    let path = object_path("alpha", "small.txt");
    let (r, _) = chunked_req(
        &path,
        &[],
        UNSIGNED_TRAILER,
        small.len(),
        &[
            ("x-amz-trailer", "x-amz-checksum-crc64nvme"),
            ("x-amz-sdk-checksum-algorithm", "CRC64NVME"),
        ],
    );
    let body = unsigned_chunks(&small, 7, "x-amz-checksum-crc64nvme:bgGah9vCkZ4=");
    let r = rig.send_in(with_body(r, body, false), 5).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    assert_eq!(r.header("x-amz-checksum-crc64nvme"), Some("bgGah9vCkZ4="));
    let (generation, plain) = rig.object(&rig.alpha, "small.txt").await.unwrap();
    assert_eq!(plain, small);
    let stored: serde_json::Value =
        serde_json::from_str(generation.checksum_json.as_deref().unwrap()).unwrap();
    assert_eq!(stored["algorithm"], "CRC64NVME");
    assert_eq!(stored["value"], "bgGah9vCkZ4=");
    assert!(!generation.content_json.contains("aws-chunked"));

    let full = test_bytes(7, 16 * MIB);
    let path = object_path("alpha", "full.bin");
    let (r, seed) = chunked_req(&path, &[], SIGNED, full.len(), &[]);
    let body = signed_chunks(&seed, &full, 64 * 1024, None);
    assert!(body.len() > 16 * MIB);
    let r = rig.send_in(with_body(r, body, true), 100_003).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    assert_eq!(rig.object(&rig.alpha, "full.bin").await.unwrap().1, full);
    assert_eq!(rig.bridge.budget.peak(), ingress::STREAM_CHARGE_BYTES);

    // Multipart, as s3transfer sends it: Create names an algorithm.
    let r = rig
        .send(create_req(
            RW_KEY,
            "alpha",
            KEY,
            &[("x-amz-checksum-algorithm", "CRC32C")],
        ))
        .await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let id = xml_value(&r.body, "UploadId").unwrap();
    let path = object_path("alpha", KEY);
    let one = test_bytes(1, 5 * MIB);
    let two = test_bytes(2, 12345);
    let q1 = [("partNumber", "1"), ("uploadId", id.as_str())];
    let (r, _) = chunked_req(
        &path,
        &q1,
        UNSIGNED_TRAILER,
        one.len(),
        &[("x-amz-trailer", "x-amz-checksum-crc32c")],
    );
    let body = unsigned_chunks(
        &one,
        MIB,
        &format!("x-amz-checksum-crc32c:{}", b64(&crc32c(&one))),
    );
    let r = rig.send_in(with_body(r, body, false), 65_536).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let etag1 = r.header("etag").unwrap().to_string();
    assert_eq!(etag1, format!("\"{}\"", hex(&md5::compute(&one).0)));
    // No part checksum is echoed, so clients list none in Complete.
    assert!(r
        .headers
        .iter()
        .all(|(n, _)| !n.starts_with("x-amz-checksum")));
    let q2 = [("partNumber", "2"), ("uploadId", id.as_str())];
    let (r, seed) = chunked_req(
        &path,
        &q2,
        SIGNED_TRAILER,
        two.len(),
        &[("x-amz-trailer", "x-amz-checksum-crc32c")],
    );
    let crc = b64(&crc32c(&two));
    let body = signed_chunks(&seed, &two, 8192, Some(("x-amz-checksum-crc32c", crc)));
    let r = rig.send_in(with_body(r, body, true), 999).await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    let etag2 = r.header("etag").unwrap().to_string();
    let r = rig
        .complete("alpha", KEY, &id, &[(1, &etag1), (2, &etag2)])
        .await;
    assert_eq!(r.outcome(), "200", "{}", r.body);
    assert_eq!(
        xml_value(&r.body, "ETag").unwrap(),
        multipart_etag(&[&one, &two])
    );
    let (generation, plain) = rig.object(&rig.alpha, KEY).await.unwrap();
    assert_eq!(plain, [one, two].concat());
    assert_eq!(generation.checksum_json, None);
}

#[tokio::test]
async fn frozen_d1_schema_keeps_legacy_sha256_multipart_transfers() {
    let db = RusqliteSql::with_frozen_schema().unwrap();
    let rig = Rig::with_catalogue(config("off"), TestSql::Sqlite(Box::new(db)), false).await;
    let algorithm = ("x-amz-checksum-algorithm", "SHA256");
    let composite = ("x-amz-checksum-type", "COMPOSITE");
    let create = |headers: &[(&str, &str)]| create_req(RW_KEY, "alpha", KEY, headers);
    assert_eq!(
        rig.send(create(&[algorithm, composite])).await.outcome(),
        "501 NotImplemented"
    );
    let created = rig.send(create(&[algorithm])).await;
    assert_eq!(created.outcome(), "200");
    let id = xml_value(&created.body, "UploadId").unwrap();
    let path = object_path("alpha", KEY);
    let bytes = b"legacy part";
    let checksum = b64(&sha256(bytes));
    let put = |checksum: &str| {
        sign(
            RW_KEY,
            Method::Put,
            &path,
            &[("partNumber", "1"), ("uploadId", &id)],
            &[("x-amz-checksum-sha256", checksum)],
            bytes.to_vec(),
        )
    };
    assert_eq!(
        rig.send(put(&b64(&sha256(b"wrong")))).await.outcome(),
        "400 BadDigest"
    );
    let part = rig.send(put(&checksum)).await;
    assert_eq!(part.outcome(), "200");
    assert_eq!(part.header("x-amz-checksum-sha256"), None);

    let list = rig
        .send(sign(
            RW_KEY,
            Method::Get,
            &path,
            &[("uploadId", &id)],
            &[],
            vec![],
        ))
        .await;
    assert_eq!(list.outcome(), "200");
    assert_eq!(xml_value(&list.body, "ChecksumSHA256"), None);
    let parts = [(1, part.header("etag").unwrap())];
    let completed = rig.complete("alpha", KEY, &id, &parts).await;
    assert_eq!(completed.outcome(), "200");
    assert_eq!(completed.header("x-amz-checksum-sha256"), None);
    assert_eq!(
        rig.complete("alpha", KEY, &id, &parts).await.body,
        completed.body
    );
    assert_eq!(rig.object(&rig.alpha, KEY).await.unwrap().1, bytes);
}

#[tokio::test]
async fn sha256_composite_survives_part_replacement_and_completion_retry() {
    let mut cfg = config("off");
    cfg.max_put_bytes = 32 * MIB as u64;
    cfg.max_object_extents = velmora_bridge::config::SINGLE_RECORD_EXTENTS + 1;
    cfg.records = velmora_bridge::recovery::Layout::default_tenant();
    let rig = Rig::with_config(cfg).await;
    let created = rig
        .send(create_req(
            RW_KEY,
            "alpha",
            KEY,
            &[
                ("x-amz-checksum-algorithm", "SHA256"),
                ("x-amz-checksum-type", "COMPOSITE"),
            ],
        ))
        .await;
    assert_eq!(created.outcome(), "200");
    let id = xml_value(&created.body, "UploadId").unwrap();
    let path = object_path("alpha", KEY);
    let first = test_bytes(1, 16 * MIB + 1);
    let first_sha = sha256(&first);
    let first_sum = b64(&first_sha);
    let (request, _) = chunked_req(
        &path,
        &[("partNumber", "1"), ("uploadId", &id)],
        UNSIGNED_TRAILER,
        first.len(),
        &[("x-amz-trailer", "x-amz-checksum-sha256")],
    );
    let wire = unsigned_chunks(
        &first,
        64 * 1024,
        &format!("x-amz-checksum-sha256:{first_sum}"),
    );
    let first_part = rig.send(with_body(request, wire, false)).await;
    assert_eq!(first_part.outcome(), "200");
    assert_eq!(
        first_part.header("x-amz-checksum-sha256"),
        Some(first_sum.as_str())
    );

    let old = b"old part";
    let old_sum = b64(&sha256(old));
    let latest = b"latest part";
    let latest_sha = sha256(latest);
    let latest_sum = b64(&latest_sha);
    let part = |data: &[u8], checksum: &str| {
        sign(
            RW_KEY,
            Method::Put,
            &path,
            &[("partNumber", "2"), ("uploadId", &id)],
            &[("x-amz-checksum-sha256", checksum)],
            data.to_vec(),
        )
    };
    assert_eq!(rig.send(part(old, &old_sum)).await.outcome(), "200");
    let latest_part = rig.send(part(latest, &latest_sum)).await;
    assert_eq!(latest_part.outcome(), "200");
    assert_eq!(
        latest_part.header("x-amz-checksum-sha256"),
        Some(latest_sum.as_str())
    );
    assert_eq!(
        rig.send(part(old, &latest_sum)).await.outcome(),
        "400 BadDigest"
    );

    let list = rig
        .send(sign(
            RW_KEY,
            Method::Get,
            &path,
            &[("uploadId", &id)],
            &[],
            vec![],
        ))
        .await;
    assert_eq!(list.outcome(), "200");
    for sum in [&first_sum, &latest_sum] {
        assert!(list
            .body
            .contains(&format!("<ChecksumSHA256>{sum}</ChecksumSHA256>")));
    }
    assert!(!list.body.contains(&old_sum));

    let complete = |checksum: &str| {
        let xml = format!(
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag>\
             <ChecksumSHA256>{first_sum}</ChecksumSHA256></Part><Part><PartNumber>2</PartNumber>\
             <ETag>{}</ETag><ChecksumSHA256>{checksum}</ChecksumSHA256></Part></CompleteMultipartUpload>",
            first_part.header("etag").unwrap(),
            latest_part.header("etag").unwrap(),
        );
        sign(
            RW_KEY,
            Method::Post,
            &path,
            &[("uploadId", &id)],
            &[("x-amz-checksum-type", "COMPOSITE")],
            xml.into_bytes(),
        )
    };
    assert_eq!(
        rig.send(complete(&old_sum)).await.outcome(),
        "400 InvalidPart"
    );
    let expected = format!("{}-2", b64(&sha256(&[first_sha, latest_sha].concat())));
    rig.bridge.catalog.sql.simulate_large_upload.set(true);
    let completed = rig.send(complete(&latest_sum)).await;
    rig.bridge.catalog.sql.simulate_large_upload.set(false);
    assert_eq!(completed.outcome(), "200");
    assert_eq!(
        completed.header("x-amz-checksum-sha256"),
        Some(expected.as_str())
    );
    assert_eq!(
        xml_value(&completed.body, "ChecksumSHA256").as_deref(),
        Some(expected.as_str())
    );
    let generation = rig
        .bridge
        .catalog
        .live_generation(&rig.alpha.id, KEY)
        .await
        .unwrap()
        .unwrap();
    let stored: serde_json::Value =
        serde_json::from_str(generation.checksum_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        stored,
        serde_json::json!({"algorithm": "SHA256", "type": "COMPOSITE", "value": expected})
    );
    let head = rig
        .send(sign(
            RW_KEY,
            Method::Head,
            &path,
            &[],
            &[("x-amz-checksum-mode", "ENABLED")],
            vec![],
        ))
        .await;
    assert_eq!(head.outcome(), "200");
    assert_eq!(
        head.header("x-amz-checksum-sha256"),
        Some(expected.as_str())
    );

    let next = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &next, 1, b"overwrite").await;
    assert_eq!(
        rig.complete("alpha", KEY, &next, &[(1, &etag)])
            .await
            .outcome(),
        "200"
    );
    let retry = rig.send(complete(&latest_sum)).await;
    assert_eq!(retry.outcome(), "200");
    assert_eq!(retry.body, completed.body);
    assert_eq!(
        retry.header("x-amz-checksum-sha256"),
        Some(expected.as_str())
    );
    assert_eq!(
        rig.send(complete(&old_sum)).await.outcome(),
        "404 NoSuchUpload"
    );
    assert_eq!(rig.object(&rig.alpha, KEY).await.unwrap().1, b"overwrite");
}

/// The CRT client, aws-cli's default, sends each part with a checksum
/// trailer and names that checksum again when it completes the upload.
#[tokio::test]
async fn complete_compares_the_part_checksums_the_client_names() {
    let mut cfg = config("off");
    cfg.max_put_bytes = 32 * MIB as u64;
    let rig = Rig::with_config(cfg).await;
    let created = rig
        .send(create_req(
            RW_KEY,
            "alpha",
            KEY,
            &[("x-amz-checksum-algorithm", "CRC32C")],
        ))
        .await;
    assert_eq!(created.outcome(), "200");
    let id = xml_value(&created.body, "UploadId").unwrap();
    let path = object_path("alpha", KEY);
    // The first part is above one extent, so it is stored in slices.
    let first = test_bytes(1, 16 * MIB + 1);
    let last = test_bytes(2, 1000);
    let part = |number: &'static str, data: &[u8]| {
        let (request, _) = chunked_req(
            &path,
            &[("partNumber", number), ("uploadId", &id)],
            UNSIGNED_TRAILER,
            data.len(),
            &[("x-amz-trailer", "x-amz-checksum-crc32c")],
        );
        let trailer = format!("x-amz-checksum-crc32c:{}", b64(&crc32c(data)));
        with_body(request, unsigned_chunks(data, 64 * 1024, &trailer), false)
    };
    let mut etags = Vec::new();
    for sent in [
        part("1", &first),
        part("2", b"replaced below"),
        part("2", &last),
    ] {
        let resp = rig.send(sent).await;
        assert_eq!(resp.outcome(), "200", "{}", resp.body);
        etags.push(resp.header("etag").unwrap().to_owned());
    }
    let complete = |name: &str, sum: &[u8]| {
        let xml = format!(
            "<CompleteMultipartUpload><Part><ETag>{}</ETag><PartNumber>1</PartNumber>\
             <ChecksumCRC32C>{}</ChecksumCRC32C></Part><Part><ETag>{}</ETag>\
             <PartNumber>2</PartNumber><{name}>{}</{name}></Part></CompleteMultipartUpload>",
            etags[0],
            b64(&crc32c(&first)),
            etags[2],
            b64(sum),
        );
        let query = [("uploadId", id.as_str())];
        sign(RW_KEY, Method::Post, &path, &query, &[], xml.into_bytes())
    };
    let sum = crc32c(&last);
    let other = crc32c(b"replaced below");
    for (name, sum) in [("ChecksumCRC32C", other), ("ChecksumCRC32", sum)] {
        let refused = rig.send(complete(name, &sum)).await;
        assert_eq!(refused.outcome(), "400 InvalidPart", "{name}");
    }
    let done = rig.send(complete("ChecksumCRC32C", &sum)).await;
    assert_eq!(done.outcome(), "200", "{}", done.body);
    let (generation, plain) = rig.object(&rig.alpha, KEY).await.unwrap();
    assert!(plain == [first.as_slice(), &last].concat());
    assert_eq!(generation.checksum_json, None);

    let retry = rig.send(complete("ChecksumCRC32C", &sum)).await;
    assert_eq!((retry.outcome(), retry.body), (done.outcome(), done.body));
    let changed = rig.send(complete("ChecksumCRC32C", &other)).await;
    assert_eq!(changed.outcome(), "404 NoSuchUpload");
}

#[tokio::test]
async fn sparse_legacy_completion_accepts_sha256_on_an_individual_part() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let bytes = b"part three";
    let checksum = b64(&sha256(bytes));
    let uploaded = rig
        .send(sign(
            RW_KEY,
            Method::Put,
            &object_path("alpha", KEY),
            &[("partNumber", "3"), ("uploadId", &id)],
            &[("x-amz-checksum-sha256", &checksum)],
            bytes.to_vec(),
        ))
        .await;
    assert_eq!(uploaded.outcome(), "200");
    let completed = rig
        .complete("alpha", KEY, &id, &[(3, uploaded.header("etag").unwrap())])
        .await;
    assert_eq!(completed.outcome(), "200");
    assert_eq!(completed.header("x-amz-checksum-sha256"), None);
}

#[tokio::test]
async fn aws_chunked_refusals_store_nothing() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let path = object_path("alpha", KEY);
    let q = [("partNumber", "1"), ("uploadId", id.as_str())];
    let data = test_bytes(4, 20_000);

    let (r, seed) = chunked_req(&path, &q, SIGNED, data.len(), &[]);
    let mut body = signed_chunks(&seed, &data, 8192, None);
    let at = body.iter().position(|&b| b == b'=').unwrap() + 1;
    body[at] = if body[at] == b'0' { b'1' } else { b'0' };
    let r = rig.send(with_body(r, body, true)).await;
    assert_eq!(r.outcome(), "403 SignatureDoesNotMatch");

    let (r, seed) = chunked_req(&path, &q, SIGNED, data.len() + 1, &[]);
    let body = signed_chunks(&seed, &data, 8192, None);
    let r = rig.send(with_body(r, body, false)).await;
    assert_eq!(r.outcome(), "400 IncompleteBody");

    let (r, _) = chunked_req(
        &path,
        &q,
        UNSIGNED_TRAILER,
        data.len(),
        &[("x-amz-trailer", "x-amz-checksum-crc32c")],
    );
    let body = unsigned_chunks(
        &data,
        4096,
        &format!("x-amz-checksum-crc32c:{}", b64(&crc32c(b"x"))),
    );
    let r = rig.send(with_body(r, body, false)).await;
    assert_eq!(r.outcome(), "400 BadDigest");

    let crc = [("x-amz-trailer", "x-amz-checksum-crc32c")];
    let good_trailer = format!("x-amz-checksum-crc32c:{}", b64(&crc32c(&data)));

    let (r, _) = chunked_req(&path, &q, UNSIGNED_TRAILER, data.len(), &crc);
    let mut body = unsigned_chunks(&data, 4096, &good_trailer);
    let end = body.windows(5).rposition(|w| w == b"\r\n0\r\n").unwrap() + 2;
    body.truncate(end);
    let r = rig.send(with_body(r, body, false)).await;
    assert_eq!(r.outcome(), "400 IncompleteBody");

    let (r, _) = chunked_req(&path, &q, UNSIGNED_TRAILER, data.len(), &crc);
    let body = unsigned_chunks(&data, 4096, &good_trailer);
    let mut r = with_body(r, body, true);
    for (n, v) in &mut r.headers {
        if n == "content-length" {
            *v = (v.parse::<u64>().unwrap() + 1).to_string();
        }
    }
    assert_eq!(rig.send(r).await.outcome(), "400 IncompleteBody");

    let (r, _) = chunked_req(&path, &q, UNSIGNED_TRAILER, 16 * MIB + 1, &crc);
    let r = rig.send(with_body(r, b"0\r\n\r\n".to_vec(), false)).await;
    assert_eq!(r.outcome(), "400 EntityTooLarge");
    let (r, _) = sign_as(
        RW_KEY,
        Method::Put,
        &path,
        &q,
        &[
            ("content-encoding", "aws-chunked"),
            ("x-amz-trailer", "x-amz-checksum-crc32c"),
        ],
        Vec::new(),
        Some(UNSIGNED_TRAILER),
    );
    let r = rig.send(with_body(r, b"0\r\n\r\n".to_vec(), false)).await;
    assert_eq!(r.outcome(), "411 MissingContentLength");

    let r = rig
        .send(complete_req(
            RW_KEY,
            "alpha",
            KEY,
            &id,
            &[(1, "\"00000000000000000000000000000000\"")],
            &[("x-amz-checksum-crc32c", "AAAAAA==")],
        ))
        .await;
    assert_eq!(r.outcome(), "501 NotImplemented");
    let r = rig
        .send(create_req(
            RW_KEY,
            "alpha",
            "c.bin",
            &[
                ("x-amz-checksum-algorithm", "CRC32C"),
                ("x-amz-checksum-type", "COMPOSITE"),
            ],
        ))
        .await;
    assert_eq!(r.outcome(), "501 NotImplemented");

    let (r, _) = chunked_req(&path, &q, UNSIGNED_TRAILER, data.len(), &[]);
    let body = unsigned_chunks(&data, 4096, "");
    let r = rig.send(with_body(r, body, false)).await;
    assert_eq!(r.outcome(), "400 InvalidRequest");

    assert!(rig.bridge.safety.keys().is_empty());
    assert_eq!(rig.count("SELECT COUNT(*) FROM extents").await, 0);
    assert_eq!(rig.count("SELECT COUNT(*) FROM upload_parts").await, 0);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn upload_part_reads_no_other_part_of_the_upload() {
    if TestSql::postgres_selected() {
        return;
    }
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    for n in 1..=6u8 {
        rig.part("alpha", KEY, &id, u16::from(n), &test_bytes(n, 1024))
            .await;
    }
    let sql = &rig.bridge.catalog.sql;
    for (n, seed) in [(7u16, 7u8), (3, 33)] {
        *sql.recorded.borrow_mut() = Some(Vec::new());
        rig.part("alpha", KEY, &id, n, &test_bytes(seed, 1024))
            .await;
        let ran = sql.recorded.borrow_mut().take().expect("recording");
        let mut by_part = 0;
        for (q, params) in &ran {
            let plan = sql
                .db
                .fixture_query(&format!("EXPLAIN QUERY PLAN {q}"), params)
                .await
                .unwrap();
            for row in plan {
                let SqlValue::Text(step) = &row[3] else {
                    panic!("unexpected {row:?}")
                };
                by_part += usize::from(step.contains("(upload_id=? AND part_number=?)"));
                let scan_ok = [
                    "SCAN CONSTANT ROW",
                    "SCAN a",
                    "SCAN q",
                    "SCAN restore_state",
                ]
                .contains(&step.as_str());
                assert!(
                    !step.contains("(upload_id=?)") && (!step.starts_with("SCAN ") || scan_ok),
                    "part {n}: {q}\n{step}"
                );
            }
        }
        assert!(by_part >= 3, "part {n}: the GC select and the piece delete");
    }
}

#[tokio::test]
async fn nul_upload_id_is_unknown_on_all_multipart_paths() {
    let rig = Rig::new().await;
    let id = concat!("0000000000000000", "\0", "000000000000000");
    assert_eq!(id.len(), 32);
    let path = object_path("alpha", KEY);
    let requests = [
        ("UploadPart", part_req(RW_KEY, "alpha", KEY, id, 1, b"part")),
        (
            "UploadPartCopy",
            sign(
                RW_KEY,
                Method::Put,
                &path,
                &[("partNumber", "1"), ("uploadId", id)],
                &[("x-amz-copy-source", "/alpha/src")],
                Vec::new(),
            ),
        ),
        (
            "CompleteMultipartUpload",
            complete_req(RW_KEY, "alpha", KEY, id, &[(1, "part")], &[]),
        ),
        ("AbortMultipartUpload", abort_req(RW_KEY, "alpha", KEY, id)),
        (
            "ListParts",
            sign(
                RW_KEY,
                Method::Get,
                &path,
                &[("uploadId", id)],
                &[],
                Vec::new(),
            ),
        ),
    ];
    let sql = &rig.bridge.catalog.sql;
    for (operation, request) in requests {
        *sql.recorded.borrow_mut() = Some(Vec::new());
        let response = rig.send(request).await;
        assert_eq!(response.outcome(), "404 NoSuchUpload", "{operation}");
        let statements = sql.recorded.borrow_mut().take().unwrap();
        assert!(
            statements
                .iter()
                .flat_map(|(_, args)| args)
                .all(|p| !matches!(p,SqlValue::Text(s) if s.contains('\0'))),
            "{operation}"
        );
    }
}

#[tokio::test]
async fn nul_in_presigned_access_key_is_rejected_before_lookup() {
    let rig = Rig::new().await;
    let sql = &rig.bridge.catalog.sql;
    *sql.recorded.borrow_mut() = Some(Vec::new());
    let sig = "0".repeat(64);
    let response = rig.send(Req {
        method: Method::Get,
        target: format!("/alpha/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID%00B%2F20260412%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20260412T000000Z&X-Amz-Expires=30&X-Amz-SignedHeaders=host&X-Amz-Signature={sig}"),
        headers: vec![("host".into(), S3_HOST.into())],
        body: Vec::new(),
    }).await;
    assert_eq!(response.outcome(), "400 AuthorizationQueryParametersError");
    assert!(sql.recorded.borrow_mut().take().unwrap().is_empty());
}

#[tokio::test]
async fn a_well_formed_signature_with_an_unknown_access_key_is_forbidden() {
    let rig = Rig::new().await;
    for id in ["UnknownKey", "Unknown-Key"] {
        let response = rig
            .send(sign(id, Method::Get, "/alpha/key", &[], &[], Vec::new()))
            .await;
        assert_eq!(response.outcome(), "403 InvalidAccessKeyId", "{id}");
    }
}

fn plain_put(key: &str) -> Req {
    sign(
        RW_KEY,
        Method::Put,
        &object_path("alpha", key),
        &[],
        &[],
        b"bytes".to_vec(),
    )
}

async fn assert_no_publication(rig: &Rig) {
    for table in [
        "generations",
        "objects",
        "generation_extents",
        "outbox",
        "gc",
    ] {
        assert_eq!(
            rig.count(&format!("SELECT COUNT(*) FROM {table}")).await,
            0,
            "{table}"
        );
    }
}

#[tokio::test]
async fn pg_overload_fences_complete_and_discards_its_record() {
    let rig = Rig::new().await;
    let catalog = &rig.bridge.catalog;
    let sql = &catalog.sql;
    let id = rig.create("alpha", KEY).await;
    let part = b"staged part";
    let etag = rig.part("alpha", KEY, &id, 1, part).await;
    let upload = UploadId::new(&id);
    let target = UploadTarget {
        bucket: &rig.alpha.id,
        key: KEY,
        id: &upload,
    };
    let (mut expected_upload, expected_parts) = catalog.upload(&target).await.unwrap().unwrap();
    let extents = sql
        .db
        .fixture_query("SELECT * FROM extents", &[])
        .await
        .unwrap();
    let pieces = sql
        .db
        .fixture_query("SELECT * FROM upload_part_extents", &[])
        .await
        .unwrap();
    let safety_before = rig.bridge.safety.keys();

    sql.overload.set(Some(("INSERT INTO generations", None)));
    let response = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert!(sql.overload.get().is_none(), "publish fault not reached");
    response.expect_slow_down();
    assert_eq!(
        rig.bridge.safety.keys(),
        safety_before,
        "the fenced recovery record must be discarded"
    );
    assert_no_publication(&rig).await;
    expected_upload.revision += 1;
    assert_eq!(
        catalog.upload(&target).await.unwrap().unwrap(),
        (expected_upload, expected_parts),
        "only the revision fence should change the upload"
    );
    assert_eq!(
        sql.db
            .fixture_query("SELECT * FROM extents", &[])
            .await
            .unwrap(),
        extents
    );
    assert_eq!(
        sql.db
            .fixture_query("SELECT * FROM upload_part_extents", &[])
            .await
            .unwrap(),
        pieces
    );

    let retry = rig.complete("alpha", KEY, &id, &[(1, &etag)]).await;
    assert_eq!(retry.outcome(), "200", "{}", retry.body);
    assert_eq!(rig.object(&rig.alpha, KEY).await.unwrap().1, part);
    assert_eq!(rig.count("SELECT COUNT(*) FROM generations").await, 1);
}

#[tokio::test]
async fn pg_overload_during_put_publication_leaves_no_catalogue_rows() {
    let rig = Rig::new().await;
    let sql = &rig.bridge.catalog.sql;
    sql.overload.set(Some(("INSERT INTO generations", None)));
    let response = rig.send(plain_put(KEY)).await;
    assert!(sql.overload.get().is_none(), "publish fault not reached");
    response.expect_slow_down();
    assert_no_publication(&rig).await;
    assert_eq!(rig.count("SELECT COUNT(*) FROM extents").await, 0);

    assert_eq!(
        rig.bridge
            .safety
            .keys()
            .iter()
            .filter(|key| key.starts_with(velmora_bridge::recovery::GENERATION_PREFIX))
            .count(),
        1
    );
}

#[tokio::test]
async fn pg_overload_reaches_each_single_write_as_slow_down() {
    let rig = Rig::new().await;
    let sql = &rig.bridge.catalog.sql;
    assert_eq!(rig.send(plain_put("source")).await.outcome(), "200");
    let id = rig.create("alpha", KEY).await;
    let cases = [
        ("put", "INSERT INTO generations", plain_put("put")),
        (
            "copy",
            "INSERT INTO generations",
            sign(
                RW_KEY,
                Method::Put,
                "/alpha/copy",
                &[],
                &[("x-amz-copy-source", "/alpha/source")],
                Vec::new(),
            ),
        ),
        (
            "part",
            "INSERT INTO upload_parts",
            part_req(RW_KEY, "alpha", KEY, &id, 1, b"part"),
        ),
        (
            "delete",
            "DELETE FROM objects",
            sign(
                RW_KEY,
                Method::Delete,
                "/alpha/source",
                &[],
                &[],
                Vec::new(),
            ),
        ),
    ];
    let mut codes = Vec::new();
    for (op, needle, request) in cases {
        sql.overload.set(Some((needle, None)));
        codes.push((op, rig.send(request).await.outcome()));
        assert!(sql.overload.get().is_none(), "fault not reached for {op}");
    }
    for (op, code) in codes {
        assert_eq!(code, "503 SlowDown", "{op}");
    }
}

fn delete_many_req(keys: &[String]) -> Req {
    let mut xml = String::from("<Delete>");
    for key in keys {
        xml.push_str(&format!("<Object><Key>{key}</Key></Object>"));
    }
    xml.push_str("</Delete>");
    let digest = base64::engine::general_purpose::STANDARD.encode(md5::compute(xml.as_bytes()).0);
    sign(
        RW_KEY,
        Method::Post,
        "/alpha",
        &[("delete", "")],
        &[("content-md5", &digest)],
        xml.into_bytes(),
    )
}

#[tokio::test]
async fn pg_overload_before_delete_many_work_is_a_request_failure() {
    let rig = Rig::new().await;
    let sql = &rig.bridge.catalog.sql;
    sql.overload
        .set(Some(("FROM restore_state WHERE state <> 'complete'", None)));
    let resp = rig.send(delete_many_req(&["first".into()])).await;
    assert!(sql.overload.get().is_none());
    assert_eq!(resp.outcome(), "503 SlowDown");
    let retry_after = resp
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(retry_after, ["1"]);
}

#[tokio::test]
async fn pg_overload_during_delete_many_preserves_other_key_results() {
    let rig = Rig::new().await;
    assert_eq!(rig.send(plain_put("first")).await.outcome(), "200");
    assert_eq!(rig.send(plain_put("second")).await.outcome(), "200");
    let keys = std::iter::once("first".to_owned())
        .chain((1..50).map(|i| format!("missing-{i}")))
        .chain(std::iter::once("second".to_owned()))
        .collect::<Vec<_>>();
    let sql = &rig.bridge.catalog.sql;
    sql.overload
        .set(Some(("DELETE FROM objects", Some("second"))));
    let resp = rig.send(delete_many_req(&keys)).await;
    assert!(sql.overload.get().is_none());
    assert_eq!(resp.status, 200);
    assert!(
        resp.body.contains("<Deleted><Key>first</Key></Deleted>"),
        "{}",
        resp.body
    );
    assert!(
        resp.body
            .contains("<Error><Key>second</Key><Code>SlowDown</Code>"),
        "{}",
        resp.body
    );
}

#[tokio::test]
async fn pg_overload_during_write_preflight_is_consistent() {
    let rig = Rig::new().await;
    assert_eq!(rig.send(plain_put("source")).await.outcome(), "200");
    let sql = &rig.bridge.catalog.sql;
    let preflight = [
        ("LEFT JOIN access_keys k", plain_put("preflight")),
        (
            "SELECT max(id) FROM",
            sign(
                RW_KEY,
                Method::Put,
                "/alpha/dest",
                &[],
                &[("x-amz-copy-source", "/alpha/source")],
                Vec::new(),
            ),
        ),
    ];
    for (needle, request) in preflight {
        sql.overload.set(Some((needle, None)));
        let response = rig.send(request).await;
        assert!(sql.overload.get().is_none(), "fault not reached: {needle}");
        assert_eq!(response.outcome(), "503 SlowDown", "{needle}");
        let retry: Vec<_> = response
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(retry, ["1"], "{needle}");
    }
}

/// Issue #412: `large` takes the completion that writes a segmented
/// record and answers after its headers.
#[tokio::test]
async fn a_complete_of_a_part_whose_bytes_are_gone_publishes_nothing() {
    for (large, refusal) in [(false, "400 InvalidPart"), (true, "200 InvalidPart")] {
        let mut cfg = config("off");
        cfg.max_object_extents = velmora_bridge::config::SINGLE_RECORD_EXTENTS + 1;
        cfg.records = velmora_bridge::recovery::Layout::default_tenant();
        let rig = Rig::with_config(cfg).await;
        let id = rig.create("alpha", KEY).await;
        let first = test_bytes(1, 5 * MIB);
        let one = rig.part("alpha", KEY, &id, 1, &first).await;
        let two = rig.part("alpha", KEY, &id, 2, b"two").await;
        let sql = &rig.bridge.catalog.sql;
        let lose = "UPDATE extents SET safety_state = 'deleted' WHERE id = \
                    (SELECT extent_id FROM upload_parts WHERE part_number = 2)";
        assert_ne!(sql.db.fixture_exec(lose, &[]).await.unwrap(), 0);

        sql.simulate_large_upload.set(large);
        let both = [(1, one.as_str()), (2, two.as_str())];
        let refused = rig.complete("alpha", KEY, &id, &both).await;
        assert_eq!(refused.outcome(), refusal, "{}", refused.body);
        assert!(rig.object(&rig.alpha, KEY).await.is_none(), "{large}");

        let whole = rig.complete("alpha", KEY, &id, &both[..1]).await;
        assert_eq!(whole.outcome(), "200", "{}", whole.body);
        assert!(rig.object(&rig.alpha, KEY).await.unwrap().1 == first);
    }
}

#[tokio::test]
async fn a_deferred_complete_refused_by_versioning_leaves_the_upload_open() {
    let mut cfg = config("off");
    cfg.max_object_extents = velmora_bridge::config::SINGLE_RECORD_EXTENTS + 1;
    let rig = Rig::with_config(cfg).await;
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 1, b"versioned").await;
    let complete = || complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]);
    rig.bridge.catalog.sql.simulate_large_once.set(true);
    let (gate, control) = batch_gate(RaceWrite::Complete);
    let deferred = RACE_BATCH.scope(gate, rig.send(complete()));
    let enable = async {
        control
            .arrived
            .await
            .expect("the deferred Complete reached its batch");
        rig.bridge
            .catalog
            .sql
            .db
            .fixture_exec(
                "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
                 VALUES (?1, 'Enabled', 1)",
                &[SqlValue::Text(rig.alpha.id.as_str().into())],
            )
            .await
            .unwrap();
        control.release.send(()).expect("the deferred batch waits");
        control.finished.await.expect("the deferred batch finished");
    };
    let (deferred, ()) = tokio::time::timeout(Duration::from_secs(20), join(deferred, enable))
        .await
        .expect("the deferred Complete reached and finished its batch");
    assert_eq!(deferred.header("x-amz-version-id"), None);
    assert!(
        deferred.body.contains("<Code>SlowDown</Code>"),
        "{}",
        deferred.body
    );
    let retry = rig.send(complete()).await;
    assert_eq!(retry.outcome(), "200", "{}", retry.body);
    let version = retry.header("x-amz-version-id").unwrap();
    assert_ne!(version, "null");
}

#[tokio::test]
async fn a_deferred_complete_refuses_a_versioned_receipt() {
    let mut cfg = config("off");
    cfg.max_object_extents = velmora_bridge::config::SINGLE_RECORD_EXTENTS + 1;
    let rig = Rig::with_config(cfg).await;
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 1, b"versioned").await;
    let complete = || complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]);
    let configure = |sql: &'static str| async {
        rig.bridge
            .catalog
            .sql
            .db
            .fixture_exec(sql, &[SqlValue::Text(rig.alpha.id.as_str().into())])
            .await
            .unwrap()
    };
    const ENABLE: &str = "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
                          VALUES (?1, 'Enabled', 1)";
    rig.bridge.catalog.sql.simulate_large_once.set(true);
    let (gate, control) = batch_gate(RaceWrite::Complete);
    let deferred = RACE_BATCH.scope(gate, rig.send(complete()));
    let winner = async {
        control
            .arrived
            .await
            .expect("the deferred Complete reached its batch");
        configure(ENABLE).await;
        let won = rig.send(complete()).await;
        configure("DELETE FROM bucket_versioning WHERE bucket_id = ?1").await;
        control.release.send(()).expect("the deferred batch waits");
        control.finished.await.expect("the deferred batch finished");
        won
    };
    let (deferred, won) = tokio::time::timeout(Duration::from_secs(20), join(deferred, winner))
        .await
        .expect("the deferred Complete reached and finished its batch");
    configure(ENABLE).await;
    assert_eq!(won.outcome(), "200", "{}", won.body);
    let version = won.header("x-amz-version-id").unwrap().to_owned();
    assert_ne!(version, "null");
    assert_eq!(deferred.header("x-amz-version-id"), None);
    assert!(
        deferred.body.contains("<Code>SlowDown</Code>"),
        "{}",
        deferred.body
    );
    let retry = rig.send(complete()).await;
    assert_eq!(retry.outcome(), "200");
    assert_eq!(retry.header("x-amz-version-id"), Some(version.as_str()));
    assert_eq!(retry.body, won.body);
}

#[tokio::test]
async fn complete_retry_reads_upload_row_without_scanning_parts() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let body1 = vec![b'a'; 5 * MIB];
    let etag1 = rig.part("alpha", KEY, &id, 1, &body1).await;
    let etag2 = rig.part("alpha", KEY, &id, 2, b"part two").await;
    let parts = [(1, etag1.as_str()), (2, etag2.as_str())];
    let first = rig
        .send(complete_req(RW_KEY, "alpha", KEY, &id, &parts, &[]))
        .await;
    assert_eq!(first.outcome(), "200", "{}", first.body);

    rig.bridge.catalog.sql.recorded.replace(Some(Vec::new()));
    let retry = rig
        .send(complete_req(RW_KEY, "alpha", KEY, &id, &parts, &[]))
        .await;
    assert_eq!(retry.outcome(), "200", "{}", retry.body);
    assert_eq!(retry.body, first.body);
    let queries = rig.bridge.catalog.sql.recorded.take().unwrap();
    assert!(
        !queries
            .iter()
            .any(|(sql, _)| sql.contains("FROM upload_parts")),
        "completed retry scanned upload_parts: {queries:?}"
    );
}

#[tokio::test]
async fn complete_settles_applied_commit_after_lost_ack_and_wakes_outbox() {
    let rig = Rig::new().await;
    rig.bridge
        .catalog
        .sql
        .db
        .fixture_exec(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) VALUES (?1, 'Enabled', 1)",
            &[SqlValue::Text(rig.alpha.id.as_str().into())],
        )
        .await
        .unwrap();
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 1, b"applied payload").await;
    let jobs_before = rig.bridge.jobs.take().len();
    rig.bridge.catalog.sql.lose_complete_ack.set(true);

    let first = rig
        .send(complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]))
        .await;
    assert_eq!(first.outcome(), "200", "{}", first.body);
    let version = first.header("x-amz-version-id").unwrap().to_owned();
    assert_ne!(version, "null");
    let jobs_after_first = rig.bridge.jobs.take();
    assert_eq!(jobs_after_first.len(), jobs_before + 1);
    assert_eq!(
        rig.bridge.safety.list("m/", "", 100).await.unwrap().len(),
        1
    );

    let retry = rig
        .send(complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]))
        .await;
    assert_eq!(retry.outcome(), "200", "{}", retry.body);
    assert_eq!(retry.header("x-amz-version-id"), Some(version.as_str()));
    assert_eq!(retry.body, first.body);
    assert!(rig.bridge.jobs.take().is_empty());
}

#[tokio::test]
async fn ambiguous_complete_discards_record_when_concurrent_op_moved_upload() {
    let rig = Rig::new().await;
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 1, b"aborted payload").await;
    let complete = || complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]);
    rig.bridge.catalog.sql.fail_complete_after_gate.set(true);
    let (gate, control) = batch_gate(RaceWrite::Complete);
    let inflight = RACE_BATCH.scope(gate, rig.send(complete()));
    let abort = async {
        control.arrived.await.expect("Complete reached batch");
        let aborted = rig.send(abort_req(RW_KEY, "alpha", KEY, &id)).await;
        assert_eq!(aborted.outcome(), "204", "{}", aborted.body);
        control.release.send(()).expect("Complete waits");
        control.finished.await.expect("Complete finished");
    };
    let (res, ()) = tokio::time::timeout(Duration::from_secs(20), join(inflight, abort))
        .await
        .expect("race completed");
    assert_eq!(res.outcome(), "404 NoSuchUpload", "{}", res.body);
    assert_eq!(
        rig.bridge.safety.list("m/", "", 100).await.unwrap().len(),
        0,
        "orphan recovery record remained after concurrent Abort"
    );

    let rig = Rig::new().await;
    rig.bridge
        .catalog
        .sql
        .db
        .fixture_exec(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) VALUES (?1, 'Enabled', 1)",
            &[SqlValue::Text(rig.alpha.id.as_str().into())],
        )
        .await
        .unwrap();
    let id = rig.create("alpha", KEY).await;
    let etag = rig.part("alpha", KEY, &id, 1, b"winner payload").await;
    let complete = || complete_req(RW_KEY, "alpha", KEY, &id, &[(1, &etag)], &[]);
    rig.bridge.catalog.sql.fail_complete_after_gate.set(true);
    let (gate, control) = batch_gate(RaceWrite::Complete);
    let loser = RACE_BATCH.scope(gate, rig.send(complete()));
    let winner = async {
        control.arrived.await.expect("loser reached batch");
        let won = rig.send(complete()).await;
        control.release.send(()).expect("loser waits");
        control.finished.await.expect("loser finished");
        won
    };
    let (lost, won) = tokio::time::timeout(Duration::from_secs(20), join(loser, winner))
        .await
        .expect("race completed");
    assert_eq!(won.outcome(), "200", "{}", won.body);
    assert_eq!(lost.outcome(), "200", "{}", lost.body);
    assert_eq!(
        lost.header("x-amz-version-id"),
        won.header("x-amz-version-id")
    );
    assert_eq!(lost.body, won.body);
    assert_eq!(
        rig.bridge.safety.list("m/", "", 100).await.unwrap().len(),
        1,
        "orphan recovery record remained after concurrent identical Complete"
    );
}
