mod service_support;

use std::collections::BTreeMap;
use std::rc::Rc;

use base64::Engine as _;
use futures_util::future::LocalBoxFuture;
use futures_util::{stream, StreamExt};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use service_support::{config, path, NoNntp, Req, Resp, Signer, T0};
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::mgmt::contract::position::Day;
use velmora_bridge::mgmt::contract::{wire, Code};
use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig};
use velmora_bridge::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::mgmt::usage::{closed_before, utc_day, Meter, TrafficDay, TrafficRead};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{FakeJobs, FixedClock, MemBlobStore, TestKek, TestSql};
use velmora_bridge::{Body, Bridge, Clock, Method, S3Request, UnixMs};

const ADMIN: &str = "admin-token-fixture-admin-token-fixture";
const STD: &str = "fixture-standard-0123456789abcdef0123456789";
const CONF: &str = "fixture-confirmed-0123456789abcdef0123456789";
const OWNER_REF: &str = "usr_01JD2Q9A7M";
const STORAGE_LIMIT: u64 = 1 << 30;
const ALPHA_DOWNLOADED_BYTES: u64 = 4_096;
const ALPHA_REQUESTS: u64 = 3;

type ContractBridge =
    Bridge<SqlCatalog<TestSql>, MemBlobStore, NoNntp, FakeJobs, TestKek, FixedClock>;

struct StaticMeter {
    now: UnixMs,
    active_tenant: String,
}

impl Meter for StaticMeter {
    fn storage_limit_bytes(&self) -> Option<u64> {
        Some(STORAGE_LIMIT)
    }

    fn coverage_start(&self) -> LocalBoxFuture<'_, Result<i64, Code>> {
        let start = utc_day(self.now) - 2;
        Box::pin(async move { Ok(start) })
    }

    fn read(
        &self,
        tenant: &str,
        first: i64,
        last: i64,
    ) -> LocalBoxFuture<'_, Result<TrafficRead, Code>> {
        let yesterday = utc_day(self.now) - 1;
        let rows = if tenant == self.active_tenant && (first..=last).contains(&yesterday) {
            vec![TrafficDay {
                day: yesterday,
                downloaded_bytes: ALPHA_DOWNLOADED_BYTES,
                late_downloaded_bytes: 0,
                requests: ALPHA_REQUESTS,
                under_review: false,
            }]
        } else {
            Vec::new()
        };
        let closed = closed_before(self.now);
        Box::pin(async move {
            Ok(TrafficRead {
                closed_before: closed,
                rows,
            })
        })
    }
}

struct BucketModel {
    id: String,
    name: String,
    objects: BTreeMap<String, u64>,
}

impl BucketModel {
    fn object_count(&self) -> u64 {
        self.objects.len() as u64
    }

    fn stored_bytes(&self) -> u64 {
        self.objects.values().sum()
    }
}

struct TenantModel {
    id: String,
    buckets: BTreeMap<String, BucketModel>,
    signer: Option<Signer>,
    expected_downloads: u64,
}

impl TenantModel {
    fn object_count(&self) -> u64 {
        self.buckets.values().map(BucketModel::object_count).sum()
    }

    fn stored_bytes(&self) -> u64 {
        self.buckets.values().map(BucketModel::stored_bytes).sum()
    }
}

struct MgmtCall<'a> {
    meter: Option<&'a dyn Meter>,
    method: &'a str,
    target: &'a str,
    token: &'a str,
    acting: Option<&'a str>,
    idem: Option<&'a str>,
    body: Option<&'a Value>,
}

struct Harness {
    bridge: Rc<ContractBridge>,
    mgmt_cfg: MgmtConfig,
    seq: u64,
}

fn digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

fn decode<T: DeserializeOwned>(answer: &Answer, context: &str) -> T {
    serde_json::from_slice(&answer.body).unwrap_or_else(|e| {
        panic!(
            "{context}: status={} code={} body={} err={e}",
            answer.status,
            answer.code,
            String::from_utf8_lossy(&answer.body)
        )
    })
}

fn delete_xml(keys: &[&str]) -> String {
    let mut xml = String::from("<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    for key in keys {
        xml.push_str("<Object><Key>");
        xml.push_str(key);
        xml.push_str("</Key></Object>");
    }
    xml.push_str("</Delete>");
    xml
}

impl Harness {
    fn unarmed() -> Self {
        let cfg = config(Vec::new());
        let budget = ByteBudget::new(cfg.inflight_budget_bytes);
        let bridge = Rc::new(Bridge {
            catalog: SqlCatalog::new(TestSql::with_schema_unarmed().unwrap()),
            safety: MemBlobStore::new(),
            cache: MemBlobStore::new(),
            nntp: NoNntp,
            jobs: FakeJobs::new(),
            kek: TestKek::new(),
            clock: FixedClock::new(T0),
            budget,
            cfg,
        });
        let mgmt_cfg = MgmtConfig::from_vars(|name| match name {
            gate::SWITCH => Some("on".into()),
            STANDARD_HASHES => Some(digest(STD)),
            CONFIRMED_HASHES => Some(digest(CONF)),
            _ => None,
        })
        .unwrap();
        Self {
            bridge,
            mgmt_cfg,
            seq: 0,
        }
    }

    fn next_idem(&mut self, prefix: &str) -> String {
        self.seq += 1;
        format!("{prefix}-{}", self.seq)
    }

    async fn mgmt(&self, call: MgmtCall<'_>) -> Answer {
        let mut headers = vec![("authorization".into(), format!("Bearer {}", call.token))];
        if let Some(acting) = call.acting {
            headers.push(("kofra-acting-owner-ref".into(), acting.into()));
        }
        if let Some(idem) = call.idem {
            headers.push(("idempotency-key".into(), idem.into()));
        }
        let body = call.body.map_or(Body::Empty, |v| {
            let bytes = v.to_string().into_bytes();
            Body::Stream {
                declared_len: Some(bytes.len() as u64),
                stream: stream::iter([Ok(bytes)]).boxed_local(),
            }
        });
        let req = S3Request {
            method: Method::parse(call.method),
            raw_target: call.target.into(),
            headers,
            body,
        };
        let plane = gate::Plane {
            catalog: &self.bridge.catalog,
            safety: &self.bridge.safety,
            maintenance: Maintenance::Off,
            grant_prefix_writes: false,
            presign: None,
            meter: call.meter,
        };
        gate::serve(
            &plane,
            &self.mgmt_cfg,
            req,
            self.bridge.clock.now(),
            &self.bridge.kek,
            |event| panic!("unexpected management event: {event}"),
            |_| {},
        )
        .await
        .answer
    }

    async fn mgmt_get(&self, meter: Option<&dyn Meter>, target: &str) -> Answer {
        self.mgmt(MgmtCall {
            meter,
            method: "GET",
            target,
            token: STD,
            acting: None,
            idem: None,
            body: None,
        })
        .await
    }

    async fn create_tenant(&mut self, external_ref: &str, expected_downloads: u64) -> TenantModel {
        let idem = self.next_idem("tenant");
        let payload = json!({"external_ref": external_ref});
        let answer = self
            .mgmt(MgmtCall {
                meter: None,
                method: "POST",
                target: "/v1/tenants",
                token: CONF,
                acting: None,
                idem: Some(&idem),
                body: Some(&payload),
            })
            .await;
        assert_eq!(
            answer.status, 201,
            "create tenant {external_ref}: {}",
            answer.code
        );
        let created: wire::Tenant = decode(&answer, external_ref);
        TenantModel {
            id: created.id,
            buckets: BTreeMap::new(),
            signer: None,
            expected_downloads,
        }
    }

    async fn create_bucket(&mut self, tenant: &mut TenantModel, name: &str) -> String {
        let idem = self.next_idem("bucket");
        let target = format!("/v1/tenants/{}/buckets", tenant.id);
        let payload = json!({"name": name});
        let answer = self
            .mgmt(MgmtCall {
                meter: None,
                method: "POST",
                target: &target,
                token: STD,
                acting: Some(OWNER_REF),
                idem: Some(&idem),
                body: Some(&payload),
            })
            .await;
        assert_eq!(answer.status, 201, "create bucket {name}: {}", answer.code);
        let created: wire::Bucket = decode(&answer, name);
        assert_eq!((created.stored_bytes, created.object_count), (0, 0));
        let id = created.id.clone();
        tenant.buckets.insert(
            name.to_owned(),
            BucketModel {
                id: created.id,
                name: created.name,
                objects: BTreeMap::new(),
            },
        );
        id
    }

    async fn create_rw_key(&mut self, tenant: &mut TenantModel) {
        let grants: Vec<Value> = tenant
            .buckets
            .values()
            .map(|b| json!({"bucket_id": b.id, "access": "rw"}))
            .collect();
        let idem = self.next_idem("key");
        let target = format!("/v1/tenants/{}/keys", tenant.id);
        let payload = json!({"kind": "s3", "grants": grants});
        let answer = self
            .mgmt(MgmtCall {
                meter: None,
                method: "POST",
                target: &target,
                token: CONF,
                acting: Some(OWNER_REF),
                idem: Some(&idem),
                body: Some(&payload),
            })
            .await;
        assert_eq!(answer.status, 201, "create key: {}", answer.code);
        let created: wire::KeyCreated = decode(&answer, "create key");
        let secret = created
            .secret_access_key
            .expect("created key returns secret");
        tenant.signer = Some(Signer::new(&created.key.id, &secret));
    }

    async fn send_s3(&self, req: Req) -> Resp {
        let resp = Rc::clone(&self.bridge).handle(req.into_request()).await;
        Resp::collect(resp).await
    }

    async fn put_object(
        &self,
        tenant: &mut TenantModel,
        bucket: &str,
        key: &str,
        seed: u8,
        len: usize,
    ) {
        let signer = tenant.signer.as_ref().expect("tenant signer");
        let body = payload(seed, len);
        let req = signer.sign(
            self.bridge.clock.now(),
            Method::Put,
            &path(bucket, key),
            &[],
            &[],
            body,
        );
        self.send_s3(req).await.expect(200);
        tenant
            .buckets
            .get_mut(bucket)
            .unwrap()
            .objects
            .insert(key.to_owned(), len as u64);
    }

    async fn delete_object(&self, tenant: &mut TenantModel, bucket: &str, key: &str) {
        let signer = tenant.signer.as_ref().expect("tenant signer");
        let req = signer.sign(
            self.bridge.clock.now(),
            Method::Delete,
            &path(bucket, key),
            &[],
            &[],
            Vec::new(),
        );
        self.send_s3(req).await.expect(204);
        tenant.buckets.get_mut(bucket).unwrap().objects.remove(key);
    }

    async fn delete_objects(&self, tenant: &mut TenantModel, bucket: &str, keys: &[&str]) {
        let signer = tenant.signer.as_ref().expect("tenant signer");
        let xml = delete_xml(keys);
        let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(xml.as_bytes()).0);
        let req = signer.sign(
            self.bridge.clock.now(),
            Method::Post,
            &format!("/{bucket}"),
            &[("delete", "")],
            &[("content-md5", &md5)],
            xml.into_bytes(),
        );
        let resp = self.send_s3(req).await;
        resp.expect(200);
        assert!(!resp.text().contains("<Error>"), "{}", resp.text());
        let objects = &mut tenant.buckets.get_mut(bucket).unwrap().objects;
        for key in keys {
            objects.remove(*key);
        }
    }

    async fn admin(&self, method: Method, target: &str) -> Value {
        let resp = self
            .send_s3(Req {
                method,
                target: target.into(),
                headers: vec![("authorization".into(), format!("Bearer {ADMIN}"))],
                body: Vec::new(),
            })
            .await;
        resp.expect(200);
        serde_json::from_slice(&resp.body).unwrap()
    }

    async fn counters_seeded(&self) -> bool {
        let snap = self.admin(Method::Get, "/_admin/ops-snapshot").await;
        snap["seeded"].as_bool().unwrap()
    }

    async fn recount_once(&self, steps: u32, chunk: u32) -> Value {
        self.admin(
            Method::Post,
            &format!("/_admin/usage/recount?steps={steps}&chunk={chunk}"),
        )
        .await
    }

    async fn recount_to_completion(&self) {
        for _ in 0..32 {
            let reply = self.recount_once(16, 100).await;
            if !reply["recount"]["running"].as_bool().unwrap() {
                assert!(self.counters_seeded().await);
                return;
            }
        }
        panic!("usage recount did not complete");
    }

    async fn disable_counters(&self) {
        let reply = self.admin(Method::Post, "/_admin/usage/off").await;
        assert_eq!(reply["counters"], "off");
        assert!(!self.counters_seeded().await);
    }

    async fn assert_tenant_contract(
        &self,
        meter: &StaticMeter,
        phase: &str,
        tenant: &TenantModel,
        foreign_bucket: Option<(&str, &str)>,
    ) {
        let usage_resp = self
            .mgmt_get(Some(meter), &format!("/v1/tenants/{}/usage", tenant.id))
            .await;
        assert_eq!(usage_resp.status, 200, "{phase}: usage {}", tenant.id);
        let usage: wire::Usage = decode(&usage_resp, phase);
        assert_eq!(
            (usage.object_count, usage.stored_bytes),
            (tenant.object_count(), tenant.stored_bytes()),
            "{phase}: GET /usage for {}",
            tenant.id
        );
        assert_eq!(
            usage.storage_limit_bytes,
            Some(STORAGE_LIMIT),
            "{phase}: storage_limit_bytes"
        );
        assert_eq!(
            usage.downloads.as_ref().map(|d| d.used_bytes),
            Some(tenant.expected_downloads),
            "{phase}: downloads"
        );

        let usage_buckets_resp = self
            .mgmt_get(
                Some(meter),
                &format!("/v1/tenants/{}/usage/buckets", tenant.id),
            )
            .await;
        assert_eq!(usage_buckets_resp.status, 200, "{phase}: usage/buckets");
        let usage_buckets: wire::Page<wire::BucketUsage> = decode(&usage_buckets_resp, phase);
        assert_eq!(usage_buckets.next, None, "{phase}: usage/buckets next");
        let expected_usage_buckets: Vec<(String, String, u64, u64)> = tenant
            .buckets
            .values()
            .map(|b| {
                (
                    b.id.clone(),
                    b.name.clone(),
                    b.object_count(),
                    b.stored_bytes(),
                )
            })
            .collect();
        let actual_usage_buckets: Vec<(String, String, u64, u64)> = usage_buckets
            .items
            .iter()
            .map(|b| {
                (
                    b.bucket_id.clone(),
                    b.bucket.clone(),
                    b.object_count,
                    b.stored_bytes,
                )
            })
            .collect();
        assert_eq!(
            actual_usage_buckets, expected_usage_buckets,
            "{phase}: GET /usage/buckets for {}",
            tenant.id
        );

        let buckets_resp = self
            .mgmt_get(Some(meter), &format!("/v1/tenants/{}/buckets", tenant.id))
            .await;
        assert_eq!(buckets_resp.status, 200, "{phase}: buckets");
        let buckets: wire::Page<wire::Bucket> = decode(&buckets_resp, phase);
        assert_eq!(buckets.next, None, "{phase}: buckets next");
        let actual_buckets: Vec<(String, String, u64, u64)> = buckets
            .items
            .iter()
            .map(|b| (b.id.clone(), b.name.clone(), b.object_count, b.stored_bytes))
            .collect();
        assert_eq!(
            actual_buckets, expected_usage_buckets,
            "{phase}: GET /buckets for {}",
            tenant.id
        );

        for bucket in tenant.buckets.values() {
            let by_name_resp = self
                .mgmt_get(
                    Some(meter),
                    &format!("/v1/tenants/{}/buckets?name={}", tenant.id, bucket.name),
                )
                .await;
            assert_eq!(
                by_name_resp.status, 200,
                "{phase}: buckets?name={}",
                bucket.name
            );
            let by_name: wire::Page<wire::Bucket> = decode(&by_name_resp, phase);
            assert_eq!(
                by_name.items.len(),
                1,
                "{phase}: buckets?name={}",
                bucket.name
            );
            assert_eq!(
                (
                    by_name.items[0].id.as_str(),
                    by_name.items[0].name.as_str(),
                    by_name.items[0].object_count,
                    by_name.items[0].stored_bytes,
                ),
                (
                    bucket.id.as_str(),
                    bucket.name.as_str(),
                    bucket.object_count(),
                    bucket.stored_bytes(),
                ),
                "{phase}: GET /buckets?name={} for {}",
                bucket.name,
                tenant.id
            );

            let one_resp = self
                .mgmt_get(
                    Some(meter),
                    &format!("/v1/tenants/{}/buckets/{}", tenant.id, bucket.id),
                )
                .await;
            assert_eq!(one_resp.status, 200, "{phase}: bucket {}", bucket.name);
            let one: wire::Bucket = decode(&one_resp, phase);
            assert_eq!(
                (
                    one.id.as_str(),
                    one.name.as_str(),
                    one.object_count,
                    one.stored_bytes
                ),
                (
                    bucket.id.as_str(),
                    bucket.name.as_str(),
                    bucket.object_count(),
                    bucket.stored_bytes(),
                ),
                "{phase}: GET /buckets/{} for {}",
                bucket.id,
                tenant.id
            );

            let list_target = format!("/v1/tenants/{}/objects/list", tenant.id);
            let list_body = json!({"bucket_id": bucket.id, "limit": 100});
            let listed_resp = self
                .mgmt(MgmtCall {
                    meter: Some(meter),
                    method: "POST",
                    target: &list_target,
                    token: STD,
                    acting: Some(OWNER_REF),
                    idem: None,
                    body: Some(&list_body),
                })
                .await;
            assert_eq!(
                listed_resp.status, 200,
                "{phase}: objects/list {}",
                bucket.name
            );
            let listed: wire::ObjectPage = decode(&listed_resp, phase);
            assert_eq!(listed.next, None, "{phase}: objects/list next");
            let actual_objects: BTreeMap<String, u64> = listed
                .objects
                .into_iter()
                .map(|o| (o.key, o.size_bytes))
                .collect();
            assert_eq!(
                actual_objects, bucket.objects,
                "{phase}: objects/list parity for {}",
                bucket.name
            );
        }

        if let Some((foreign_id, foreign_name)) = foreign_bucket {
            let lookup = self
                .mgmt_get(
                    Some(meter),
                    &format!("/v1/tenants/{}/buckets?name={foreign_name}", tenant.id),
                )
                .await;
            assert_eq!(lookup.status, 200, "{phase}: foreign name lookup");
            let lookup: wire::Page<wire::Bucket> = decode(&lookup, phase);
            assert!(
                lookup.items.is_empty(),
                "{phase}: foreign bucket leaked by name"
            );

            let read = self
                .mgmt_get(
                    Some(meter),
                    &format!("/v1/tenants/{}/buckets/{foreign_id}", tenant.id),
                )
                .await;
            assert_eq!(
                (read.status, read.code),
                (404, "bucket_not_found"),
                "{phase}: foreign bucket leaked by id"
            );
        }

        let days_resp = self
            .mgmt_get(
                Some(meter),
                &format!(
                    "/v1/tenants/{}/usage/days?after_day=2027-01-13&limit=2",
                    tenant.id
                ),
            )
            .await;
        assert_eq!(days_resp.status, 200, "{phase}: usage/days");
        let days: wire::Page<wire::UsageDay> = decode(&days_resp, phase);
        assert_eq!(days.next, None, "{phase}: usage/days next");
        let expected_requests = if tenant.expected_downloads > 0 {
            ALPHA_REQUESTS
        } else {
            0
        };
        assert_eq!(
            days.items,
            vec![
                wire::UsageDay {
                    day: Day::parse("2027-01-14").unwrap(),
                    status: wire::DayStatus::Final,
                    peak_stored_bytes: 0,
                    peak_stored_bytes_measured: Some(false),
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: Some(false),
                    downloaded_bytes: tenant.expected_downloads,
                    requests_approx: expected_requests,
                },
                wire::UsageDay {
                    day: Day::parse("2027-01-15").unwrap(),
                    status: wire::DayStatus::Provisional,
                    peak_stored_bytes: 0,
                    peak_stored_bytes_measured: Some(false),
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: Some(false),
                    downloaded_bytes: 0,
                    requests_approx: 0,
                },
            ],
            "{phase}: usage/days for {}",
            tenant.id
        );
    }

    async fn assert_all(
        &self,
        meter: &StaticMeter,
        phase: &str,
        alpha: &TenantModel,
        beta: &TenantModel,
        empty: &TenantModel,
    ) {
        let beta_bucket = beta.buckets.get("beta-data").unwrap();
        let alpha_bucket = alpha.buckets.get("alpha-main").unwrap();
        self.assert_tenant_contract(
            meter,
            phase,
            alpha,
            Some((beta_bucket.id.as_str(), beta_bucket.name.as_str())),
        )
        .await;
        self.assert_tenant_contract(
            meter,
            phase,
            beta,
            Some((alpha_bucket.id.as_str(), alpha_bucket.name.as_str())),
        )
        .await;
        self.assert_tenant_contract(
            meter,
            phase,
            empty,
            Some((alpha_bucket.id.as_str(), alpha_bucket.name.as_str())),
        )
        .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn management_totals_match_synthetic_s3_mutations_across_counter_states() {
    let mut h = Harness::unarmed();
    assert!(!h.counters_seeded().await);

    let mut alpha = h.create_tenant("ws-alpha", ALPHA_DOWNLOADED_BYTES).await;
    let mut beta = h.create_tenant("ws-beta", 0).await;
    let empty = h.create_tenant("ws-empty", 0).await;
    let meter = StaticMeter {
        now: h.bridge.clock.now(),
        active_tenant: alpha.id.clone(),
    };

    h.create_bucket(&mut alpha, "alpha-main").await;
    h.create_bucket(&mut alpha, "alpha-archive").await;
    h.create_bucket(&mut alpha, "alpha-empty").await;
    h.create_bucket(&mut beta, "beta-data").await;
    h.create_rw_key(&mut alpha).await;
    h.create_rw_key(&mut beta).await;

    h.assert_all(
        &meter,
        "before_recount_initial_empty",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut alpha, "alpha-main", "a.bin", 1, 1_200)
        .await;
    h.put_object(&mut alpha, "alpha-main", "zero.bin", 2, 0)
        .await;
    h.put_object(&mut alpha, "alpha-main", "replace.bin", 3, 500)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "arch.bin", 4, 3_456)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "batch.bin", 41, 222)
        .await;
    h.assert_all(&meter, "before_recount_after_writes", &alpha, &beta, &empty)
        .await;

    h.put_object(&mut alpha, "alpha-main", "replace.bin", 5, 2_100)
        .await;
    h.put_object(&mut alpha, "alpha-main", "a.bin", 6, 300)
        .await;
    h.assert_all(
        &meter,
        "before_recount_after_overwrites",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.delete_object(&mut alpha, "alpha-main", "zero.bin").await;
    h.delete_objects(&mut alpha, "alpha-archive", &["arch.bin", "batch.bin"])
        .await;
    h.assert_all(
        &meter,
        "before_recount_after_deletions",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut beta, "beta-data", "b1.bin", 7, 4_096)
        .await;
    h.put_object(&mut beta, "beta-data", "b2.bin", 8, 777).await;
    h.put_object(&mut beta, "beta-data", "b1.bin", 9, 1_024)
        .await;
    h.delete_object(&mut beta, "beta-data", "b2.bin").await;
    h.assert_all(
        &meter,
        "before_recount_after_beta_mutations",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    let started = h.recount_once(1, 1).await;
    assert!(started["started"].as_bool().unwrap());
    assert!(started["recount"]["running"].as_bool().unwrap());
    assert!(!h.counters_seeded().await);

    h.put_object(&mut alpha, "alpha-archive", "mid.bin", 10, 900)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "mid-del.bin", 42, 333)
        .await;
    h.delete_object(&mut alpha, "alpha-archive", "mid-del.bin")
        .await;
    h.put_object(&mut beta, "beta-data", "b1.bin", 11, 1_500)
        .await;
    h.assert_all(&meter, "during_first_recount", &alpha, &beta, &empty)
        .await;

    h.recount_to_completion().await;
    h.assert_all(
        &meter,
        "counters_enabled_after_recount",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut alpha, "alpha-main", "c.bin", 12, 8_192)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "d.bin", 13, 64)
        .await;
    h.assert_all(
        &meter,
        "counters_enabled_after_writes",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut alpha, "alpha-main", "replace.bin", 14, 400)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "mid.bin", 15, 2_500)
        .await;
    h.assert_all(
        &meter,
        "counters_enabled_after_overwrites",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.delete_object(&mut alpha, "alpha-main", "a.bin").await;
    h.delete_objects(&mut alpha, "alpha-archive", &["d.bin", "mid.bin"])
        .await;
    h.assert_all(
        &meter,
        "counters_enabled_after_deletions",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut beta, "beta-data", "b3.bin", 16, 2_222)
        .await;
    h.put_object(&mut beta, "beta-data", "b1.bin", 17, 500)
        .await;
    h.delete_object(&mut beta, "beta-data", "b3.bin").await;
    assert!(h.counters_seeded().await);
    h.assert_all(
        &meter,
        "counters_enabled_after_beta_mutations",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.disable_counters().await;
    h.assert_all(
        &meter,
        "counters_disabled_immediately",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut alpha, "alpha-main", "after-off.bin", 18, 10_000)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "revived.bin", 19, 123)
        .await;
    h.assert_all(
        &meter,
        "counters_disabled_after_writes",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut alpha, "alpha-main", "after-off.bin", 20, 250)
        .await;
    h.put_object(&mut alpha, "alpha-archive", "revived.bin", 21, 999)
        .await;
    h.assert_all(
        &meter,
        "counters_disabled_after_overwrites",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.delete_objects(
        &mut alpha,
        "alpha-main",
        &["replace.bin", "c.bin", "after-off.bin"],
    )
    .await;
    h.assert_all(
        &meter,
        "counters_disabled_after_partial_deletions",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.delete_object(&mut alpha, "alpha-archive", "revived.bin")
        .await;
    h.assert_all(
        &meter,
        "counters_disabled_after_alpha_emptied",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut beta, "beta-data", "b-off.bin", 22, 7_777)
        .await;
    h.put_object(&mut beta, "beta-data", "b1.bin", 23, 3_333)
        .await;
    h.delete_object(&mut beta, "beta-data", "b-off.bin").await;
    h.assert_all(
        &meter,
        "counters_disabled_after_beta_mutations",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.recount_to_completion().await;
    h.assert_all(
        &meter,
        "counters_reenabled_after_disable",
        &alpha,
        &beta,
        &empty,
    )
    .await;

    h.put_object(&mut alpha, "alpha-main", "final.bin", 24, 512)
        .await;
    h.delete_object(&mut alpha, "alpha-main", "final.bin").await;
    h.assert_all(
        &meter,
        "counters_reenabled_after_final_mutation",
        &alpha,
        &beta,
        &empty,
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn empty_tenant_with_empty_bucket_stays_zero_across_counter_states() {
    let mut h = Harness::unarmed();
    let mut populated = h.create_tenant("ws-populated", 0).await;
    let mut empty = h.create_tenant("ws-empty-bucket", 0).await;
    let meter = StaticMeter {
        now: h.bridge.clock.now(),
        active_tenant: String::new(),
    };

    let pop_bucket_id = h.create_bucket(&mut populated, "pop-bucket").await;
    let empty_bucket_id = h.create_bucket(&mut empty, "empty-only").await;
    h.create_rw_key(&mut populated).await;

    h.put_object(&mut populated, "pop-bucket", "item.bin", 1, 9_001)
        .await;
    h.assert_tenant_contract(
        &meter,
        "empty_bucket_before_recount",
        &empty,
        Some((pop_bucket_id.as_str(), "pop-bucket")),
    )
    .await;
    h.assert_tenant_contract(
        &meter,
        "populated_before_recount",
        &populated,
        Some((empty_bucket_id.as_str(), "empty-only")),
    )
    .await;

    let started = h.recount_once(1, 1).await;
    assert_eq!(started["recount"]["running"], true);
    assert!(!h.counters_seeded().await);
    h.assert_tenant_contract(
        &meter,
        "empty_bucket_during_recount",
        &empty,
        Some((pop_bucket_id.as_str(), "pop-bucket")),
    )
    .await;

    h.recount_to_completion().await;
    h.assert_tenant_contract(
        &meter,
        "empty_bucket_counters_enabled",
        &empty,
        Some((pop_bucket_id.as_str(), "pop-bucket")),
    )
    .await;

    h.disable_counters().await;
    h.put_object(&mut populated, "pop-bucket", "item.bin", 2, 12_345)
        .await;
    h.assert_tenant_contract(
        &meter,
        "empty_bucket_counters_disabled",
        &empty,
        Some((pop_bucket_id.as_str(), "pop-bucket")),
    )
    .await;
    h.assert_tenant_contract(
        &meter,
        "populated_counters_disabled",
        &populated,
        Some((empty_bucket_id.as_str(), "empty-only")),
    )
    .await;

    h.recount_to_completion().await;
    h.assert_tenant_contract(
        &meter,
        "empty_bucket_counters_reenabled",
        &empty,
        Some((pop_bucket_id.as_str(), "pop-bucket")),
    )
    .await;

    h.disable_counters().await;
    let idem = h.next_idem("del-empty");
    let delete_target = format!("/v1/tenants/{}/buckets/{empty_bucket_id}", empty.id);
    let deleted = h
        .mgmt(MgmtCall {
            meter: Some(&meter),
            method: "DELETE",
            target: &delete_target,
            token: CONF,
            acting: Some(OWNER_REF),
            idem: Some(&idem),
            body: None,
        })
        .await;
    assert_eq!(deleted.status, 204);
    empty.buckets.remove("empty-only");
    h.assert_tenant_contract(
        &meter,
        "empty_after_bucket_deleted_counters_disabled",
        &empty,
        Some((pop_bucket_id.as_str(), "pop-bucket")),
    )
    .await;
}
