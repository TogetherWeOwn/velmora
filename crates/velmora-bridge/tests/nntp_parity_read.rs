mod nntp_support;
mod service_support;

use futures_util::StreamExt;
use nntp_support::*;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use velmora::rng::SystemRng;
use velmora::yenc::decode_part_to;
use velmora_bridge::fetch::{
    cold_rebuild_bytes, cold_step_bytes, ColdFetch, ColdStats, COLD_JITTER_MS, COLD_POLL_MS,
    COLD_WAIT_MS,
};
use velmora_bridge::ingress::{ByteBudget, Sleeper, Spawner, CHARGE_POLL_MS};
use velmora_bridge::metrics::{
    request_point, GetFailureStage, GetObservation, Request, RequestError,
};
use velmora_bridge::parity;
use velmora_bridge::service::PIECE_WAIT_MS;
use velmora_bridge::*;

const THREE: usize = 1_500_000;
const TEN: usize = 6_500_000;

struct Stripe {
    rig: Rig,
    s: Seeded,
    data: Vec<ArticleRow>,
    parity: Vec<ArticleRow>,
}

async fn posted(n: u8, len: usize, providers: usize) -> Stripe {
    let specs: Vec<Spec> = ["bb0", "bb1", "bb2"][..providers]
        .iter()
        .enumerate()
        .map(|(i, backbone)| Spec {
            backbone,
            post: i == 0,
            max_conns: 2,
        })
        .collect();
    let mut rig = rig(&specs).await;
    rig.bridge.cfg.packed_plans = true;
    rig.bridge.cfg.parity = true;
    let s = rig.seed(n, &marked_plaintext(len)).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let stored = rig.bridge.catalog.stored_plan(&s.extent).await.unwrap();
    let parity = stored
        .parity_plan(&s.extent, s.cipher.len() as u64)
        .unwrap()
        .expect("the extent has parity")
        .articles;
    let data = stored.rows;
    for to in 1..providers {
        let mut src = rig.raw_client(0).await;
        let mut dst = rig.raw_client(to).await;
        for row in data.iter().chain(&parity) {
            let mut article = Vec::new();
            src.article_to(&row.message_id, &mut article).await.unwrap();
            dst.post_article(&row.message_id, &article).await.unwrap();
        }
        src.quit().await;
        dst.quit().await;
    }
    rig.bridge
        .safety
        .delete(&s.extent.safety_key())
        .await
        .unwrap();
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    Stripe {
        rig,
        s,
        data,
        parity,
    }
}

impl Stripe {
    async fn read(&self) -> (ColdFetch, ColdStats) {
        let extent = self.rig.bridge.catalog.extent(&self.s.extent);
        let (mut read, stats) = self.rig.bridge.fetch_cold_run(&[extent]).await.unwrap();
        (read.remove(0), stats)
    }

    fn calls(&self, what: &str) -> usize {
        let calls = self.rig.bridge.nntp.calls();
        calls.iter().filter(|call| call.0 == what).count()
    }

    async fn held(&self) -> usize {
        let mut held = 0;
        for server in &self.rig.servers {
            held += server.posted_count().await;
        }
        held
    }

    async fn occupy(&self, i: usize) {
        let provider = self.rig.bridge.cfg.providers[i].clone();
        let now = self.rig.bridge.clock.now();
        for _ in 0..provider.max_conns {
            let permit = self.rig.bridge.catalog.acquire_permit(
                &provider,
                PermitClass::Read,
                "elsewhere",
                now,
            );
            permit.await.unwrap().expect("free slot");
        }
    }

    async fn cool(&self, i: usize) {
        let id = format!("p{i}");
        let catalog = &self.rig.bridge.catalog;
        let now = self.rig.bridge.clock.now();
        for _ in 0..10 {
            catalog
                .provider_failed(&id, ProviderFault::SessionFailed, now)
                .await
                .unwrap();
        }
        let load = catalog.provider_load(now).await.unwrap();
        let load = load.into_iter().find(|l| l.provider_id == id).unwrap();
        assert!(load.cooldown_until > now, "{id} is not cooling");
    }
}

const GET_KEY: &str = "extent.bin";

struct ColdGet {
    nntp: Rig,
    svc: service_support::Rig<TcpConnector>,
    bucket: Bucket,
    signer: service_support::Signer,
    extents: Vec<ExtentRow>,
}

fn body_requests(nntp: &TcpConnector) -> usize {
    nntp.calls().iter().filter(|call| call.0 == "body").count()
}

fn assert_cold_get_failure(observed: GetObservation, stage: GetFailureStage) {
    let request = Request {
        method: "GET",
        admin: false,
        sub: false,
        status: 503,
        latency_ms: 0,
        bytes_in: 0,
        bytes_out: 0,
        colo: "IAD",
        get: observed,
    };
    assert_eq!(
        request_point(&request, 1)
            .analytics_blobs()
            .skip(5)
            .collect::<Vec<_>>(),
        [stage.code(), "le_1gib", "cold"],
    );
    let error = RequestError {
        method: request.method,
        operation: "GetObject",
        admin: request.admin,
        sub: request.sub,
        colo: request.colo,
        status: request.status,
        s3_code: Some("SlowDown"),
        observed: &observed,
    };
    assert_eq!(&error.blobs()[6..], ["SlowDown", "unknown", "-", "legacy"]);
    assert!(!observed.is_object_download());
    assert_eq!(observed.meter_tenant(), None);
}

impl ColdGet {
    fn request(&self, headers: &[(&str, &str)]) -> S3Request {
        self.signer
            .sign(
                self.svc.now(),
                Method::Get,
                &service_support::path(&self.bucket.name, GET_KEY),
                &[],
                headers,
                Vec::new(),
            )
            .into_request()
    }

    async fn observed_get(
        &self,
        headers: &[(&str, &str)],
    ) -> (service_support::Resp, GetObservation) {
        let mut observation = GetObservation::default();
        let response = Rc::clone(&self.svc.bridge)
            .handle_observed(self.request(headers), &mut observation)
            .await;
        (service_support::Resp::collect(response).await, observation)
    }

    async fn get(&self) -> service_support::Resp {
        self.svc
            .call(
                &self.signer,
                Method::Get,
                &service_support::path(&self.bucket.name, GET_KEY),
                &[],
                &[],
                b"",
            )
            .await
    }

    async fn drill(&self) -> service_support::Resp {
        let auth = format!("Bearer {}", self.svc.bridge.cfg.admin_token.expose());
        let request = S3Request {
            method: Method::Post,
            raw_target: format!("/_admin/drill/{}/{GET_KEY}", self.bucket.name),
            headers: vec![("authorization".into(), auth)],
            body: Body::Empty,
        };
        service_support::Resp::collect(Rc::clone(&self.svc.bridge).handle(request).await).await
    }
}

async fn posted_for_get(
    body: &[u8],
    with_parity: bool,
    pooled: bool,
    sleeper: Option<Sleeper>,
    tune: impl FnOnce(&mut BridgeConfig),
) -> ColdGet {
    posted_for_get_on(body, with_parity, pooled, sleeper, None, tune).await
}

async fn posted_for_get_on(
    body: &[u8],
    with_parity: bool,
    pooled: bool,
    sleeper: Option<Sleeper>,
    spawner: Option<Spawner>,
    tune: impl FnOnce(&mut BridgeConfig),
) -> ColdGet {
    let specs = [
        Spec {
            backbone: "bb0",
            post: true,
            max_conns: 2,
        },
        Spec {
            backbone: "bb1",
            post: false,
            max_conns: 2,
        },
    ];
    let nntp = rig(&specs[..if pooled { 2 } else { 1 }]).await;
    let mut providers = nntp.bridge.cfg.providers.clone();
    if pooled {
        for p in &mut providers {
            p.pool = Some("shared".into());
            p.pool_max_conns = Some(1);
        }
    }
    let mut cfg = service_support::config(providers);
    cfg.cold_sockets = 2;
    cfg.packed_plans = with_parity;
    cfg.parity = with_parity;
    tune(&mut cfg);
    let mut budget = ByteBudget::new(cfg.inflight_budget_bytes);
    if let Some(sleeper) = sleeper {
        budget = budget.with_sleeper(sleeper);
    }
    if let Some(spawner) = spawner {
        budget = budget.with_spawner(spawner);
    }
    let svc = service_support::rig_with_budget(TcpConnector::default(), cfg, budget);
    let bridge = &svc.bridge;
    bridge
        .catalog
        .seed_permits(&bridge.cfg.providers)
        .await
        .unwrap();
    let (bucket, signer) = svc.standard("cold-read").await;
    svc.put(&signer, &bucket.name, GET_KEY, body)
        .await
        .expect(200);
    let (generation, extents) = svc.live(&bucket, GET_KEY).await.unwrap();
    for extent in &extents {
        let lease = bridge
            .catalog
            .claim(
                &extent.id,
                &generation.id,
                OutboxStage::Post,
                "post",
                svc.now(),
            )
            .await
            .unwrap()
            .unwrap();
        let job = bridge
            .catalog
            .job_extent(&extent.id, &generation.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bridge.post_stage(&lease, &job).await, JobOutcome::Ack);
        bridge.cache.delete(&extent.id.cache_key()).await.unwrap();
        bridge.safety.delete(&extent.id.safety_key()).await.unwrap();
    }
    bridge.nntp.slow(&bridge.clock, 0);
    ColdGet {
        nntp,
        svc,
        bucket,
        signer,
        extents,
    }
}

async fn shared_pool_cold_get(with_parity: bool) {
    let body = marked_plaintext(if with_parity { TEN } else { THREE });
    let cold = posted_for_get(&body, with_parity, true, None, |_| {}).await;
    let (nntp, bridge, extent) = (&cold.nntp, &cold.svc.bridge, &cold.extents[0]);
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored.parity_plan(&extent.id, extent.cipher_size).unwrap();
    let mut src = nntp.raw_client(0).await;
    let mut dst = nntp.raw_client(1).await;
    for row in &stored.rows {
        let mut article = Vec::new();
        src.article_to(&row.message_id, &mut article).await.unwrap();
        dst.post_article(&row.message_id, &article).await.unwrap();
    }
    if let Some(parity) = parity {
        assert_eq!(parity.articles.len(), 2);
        let row = &parity.articles[1];
        let mut article = Vec::new();
        src.article_to(&row.message_id, &mut article).await.unwrap();
        dst.post_article(&row.message_id, &article).await.unwrap();
        nntp.servers[0].hide(&row.message_id).await;
        for row in &stored.rows[..2] {
            for server in &nntp.servers {
                server.hide(&row.message_id).await;
            }
        }
    } else {
        nntp.servers[0].hide(&stored.rows[0].message_id).await;
        nntp.servers[1].hide(&stored.rows[1].message_id).await;
    }
    src.quit().await;
    dst.quit().await;

    let response = cold.get().await;
    response.expect(200);
    assert!(
        response.body == body,
        "cold GET did not return the original bytes"
    );
    assert_eq!(bridge.nntp.peak(), 1);
    assert!(bridge.nntp.connects_to("p1") > 0);
}

#[tokio::test]
async fn cold_get_rebuilds_with_parity_split_over_one_shared_pool_slot() {
    shared_pool_cold_get(true).await;
}

#[tokio::test]
async fn cold_get_reads_data_from_the_waiting_provider_of_a_shared_pool() {
    shared_pool_cold_get(false).await;
}

#[tokio::test]
async fn cold_get_downloads_only_once_more_when_retry_rebuild_room_is_taken() {
    cold_get_with_retry_rebuild_room_taken(false).await;
}

#[tokio::test]
async fn cold_get_does_not_retry_when_rebuild_room_arrives_after_deadline() {
    cold_get_with_retry_rebuild_room_taken(true).await;
}

async fn cold_get_with_retry_rebuild_room_taken(expired: bool) {
    let polls = Rc::new(Cell::new(0u32));
    let released = Rc::new(Cell::new(0u32));
    let sleeper: Sleeper = {
        let (polls, released) = (polls.clone(), released.clone());
        Rc::new(move |ms| {
            if !service_support::cold_get_backoff(ms) {
                return Box::pin(std::future::pending());
            }
            let poll = polls.get() + 1;
            polls.set(poll);
            let released = released.clone();
            Box::pin(async move {
                while released.get() < poll {
                    tokio::task::yield_now().await;
                }
            })
        })
    };
    let body = marked_plaintext(THREE);
    let cold = posted_for_get(&body, true, false, Some(sleeper), |_| {}).await;
    let bridge = &cold.svc.bridge;
    let extent = &cold.extents[0];
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored
        .parity_plan(&extent.id, extent.cipher_size)
        .unwrap()
        .unwrap();
    cold.nntp.server().hide(&stored.rows[1].message_id).await;

    let budget = &bridge.budget;
    let step = cold_step_bytes(extent.cipher_size, bridge.cfg.cold_sockets);
    let rebuild = cold_rebuild_bytes(parity.articles[0].cipher_len, 1);
    let base = budget.capacity() - step - rebuild;
    let block = budget.try_charge(base + 1).unwrap();
    let competitor = async {
        while polls.get() == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(body_requests(&bridge.nntp), 4);
        assert_eq!(budget.in_use(), base + 1, "the cold retry holds no bytes");
        released.set(1);
        while polls.get() < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(body_requests(&bridge.nntp), 4, "no doomed data pass");
        if expired {
            bridge.clock.advance_ms(2_000);
        }
        drop(block);
        released.set(2);
    };
    let (response, ()) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        futures_util::future::join(cold.get(), competitor),
    )
    .await
    .expect("the cold GET and competitor finish");
    if expired {
        response.expect_error(503, "SlowDown");
        assert_eq!(body_requests(&bridge.nntp), 4);
    } else {
        response.expect(200);
        assert_eq!(response.body, body);
        assert_eq!(body_requests(&bridge.nntp), 4 + 5);
    }
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn cold_get_rebuilds_after_a_confirmed_cache_write() {
    cold_get_with_held_cache_write(WriteFinish::WriteFirst).await;
}

#[tokio::test]
async fn cold_get_rebuilds_if_the_prior_cache_write_outlasts_its_slot() {
    cold_get_with_held_cache_write(WriteFinish::BothReady).await;
}

#[tokio::test]
async fn cold_get_releases_its_slot_while_the_cache_write_is_still_pending() {
    cold_get_with_held_cache_write(WriteFinish::TimerFirst).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteFinish {
    WriteFirst,
    BothReady,
    TimerFirst,
}

async fn cold_get_with_held_cache_write(finish: WriteFinish) {
    const FIRST: usize = THREE + 100_000;
    let target = Rc::new(RefCell::new(Weak::<
        service_support::TestBridge<TcpConnector>,
    >::new()));
    let sleeper: Sleeper = {
        let target = Rc::clone(&target);
        Rc::new(move |ms| {
            let target = Rc::clone(&target);
            Box::pin(std::future::poll_fn(move |_| {
                let bridge = target.borrow().upgrade().unwrap();
                if finish == WriteFinish::TimerFirst
                    && ms > CHARGE_POLL_MS
                    && ms != 12_000
                    && bridge.cache.held.get()
                    && bridge.cache.hold_put_prefix.borrow().is_some()
                {
                    bridge.clock.advance_ms(i64::from(ms));
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            }))
        })
    };
    let body = marked_plaintext(FIRST + THREE);
    let cold = posted_for_get(&body, true, false, Some(sleeper), |cfg| {
        cfg.max_extent_bytes = FIRST as u64;
        cfg.slice_bytes = FIRST as u64;
        cfg.cold_sockets = 1;
    })
    .await;
    let bridge = &cold.svc.bridge;
    target.replace(Rc::downgrade(bridge));
    let [first, second] = cold.extents.as_slice() else {
        panic!("expected two extents");
    };
    let first_plan = bridge.catalog.stored_plan(&first.id).await.unwrap();
    let stored = bridge.catalog.stored_plan(&second.id).await.unwrap();
    let parity = stored
        .parity_plan(&second.id, second.cipher_size)
        .unwrap()
        .unwrap();
    cold.nntp.server().hide(&stored.rows[1].message_id).await;
    let available = cold_step_bytes(second.cipher_size, 1)
        + cold_rebuild_bytes(parity.articles[0].cipher_len, 1);
    let held = bridge
        .budget
        .try_charge(bridge.budget.capacity() - available)
        .unwrap();
    let connects = bridge.nntp.connects();
    bridge
        .cache
        .hold_put_prefix
        .replace(Some(first.id.cache_key()));

    let release = async {
        while !bridge.cache.held.get() {
            tokio::task::yield_now().await;
        }
        assert_eq!(body_requests(&bridge.nntp), first_plan.rows.len());
        match finish {
            WriteFinish::WriteFirst => assert_eq!(bridge.nntp.live(), 1),
            WriteFinish::BothReady => bridge.clock.advance_secs(READ_PERMIT_SECS),
            WriteFinish::TimerFirst => {
                while bridge.nntp.live() != 0 {
                    tokio::task::yield_now().await;
                }
                let load = bridge
                    .catalog
                    .provider_load(bridge.clock.now())
                    .await
                    .unwrap();
                assert_eq!(load[0].held, 0, "idle permit was not released");
            }
        }
        assert!(bridge.cache.hold_put_prefix.replace(None).is_some());
    };
    let (response, ()) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        futures_util::future::join(cold.get(), release),
    )
    .await
    .expect("the cold GET finishes");
    response.expect(200);
    assert!(response.body == body);
    assert_eq!(response.stream_error, None);
    assert_eq!(bridge.nntp.connects() - connects, 2);
    assert_eq!(
        body_requests(&bridge.nntp),
        first_plan.rows.len() + stored.rows.len() + 2,
        "the second extent's data were downloaded twice"
    );
    drop(held);
    assert_eq!(bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn cold_get_keeps_previously_eligible_parity_after_a_client_stall() {
    cold_get_after_a_client_stall(false).await;
}

#[tokio::test]
async fn cold_get_does_not_count_idle_time_before_an_unread_piece() {
    cold_get_after_a_client_stall(true).await;
}

async fn cold_get_after_a_client_stall(has_unstarted_piece: bool) {
    let test = async {
        const FIRST: usize = 1_600_000;
        let body = marked_plaintext(FIRST + THREE + if has_unstarted_piece { FIRST } else { 0 });
        let expire = Rc::new(Cell::new(false));
        let expired = Rc::new(Cell::new(0));
        let sleeper: Sleeper = {
            let expire = Rc::clone(&expire);
            let expired = Rc::clone(&expired);
            Rc::new(move |ms| {
                if ms != PIECE_WAIT_MS {
                    return Box::pin(std::future::pending());
                }
                let expire = Rc::clone(&expire);
                let expired = Rc::clone(&expired);
                Box::pin(async move {
                    while !expire.get() {
                        tokio::task::yield_now().await;
                    }
                    expired.set(expired.get() + 1);
                })
            })
        };
        let spawner: Spawner = Rc::new(|task| {
            tokio::task::spawn_local(task);
        });
        let cold = posted_for_get_on(&body, true, true, Some(sleeper), Some(spawner), |cfg| {
            cfg.max_extent_bytes = FIRST as u64;
            cfg.slice_bytes = FIRST as u64;
            cfg.cold_sockets = 1;
            cfg.providers[0].priority = 0;
            cfg.providers[1].priority = 1;
            cfg.providers[0].retention_days = Some(2);
            cfg.providers[1].retention_days = Some(1);
        })
        .await;
        let bridge = &cold.svc.bridge;
        let rebuild = cold.extents.last().unwrap();
        let stored = bridge.catalog.stored_plan(&rebuild.id).await.unwrap();
        let parity = stored
            .parity_plan(&rebuild.id, rebuild.cipher_size)
            .unwrap()
            .unwrap();
        let shard = &parity.articles[0];
        let missing = &stored.rows[1];
        copy_to_second_reader(&cold.nntp, shard).await;
        cold.nntp.server().hide(&shard.message_id).await;
        cold.nntp.server().hide(&missing.message_id).await;
        bridge.clock.set(shard.posted_at.unwrap().plus_secs(86_400));
        let key = cold.extents[1].id.cache_key();

        let response = Rc::clone(bridge).handle(cold.request(&[])).await;
        assert_eq!(response.status, 200);
        let RespBody::Stream(mut stream) = response.body else {
            panic!("a GET body is a stream");
        };
        let prefetched = FIRST + if has_unstarted_piece { FIRST } else { THREE };
        while !bridge.cache.contains(&key) || bridge.budget.in_use() != prefetched as u64 {
            tokio::task::yield_now().await;
        }
        let first_dials = bridge.nntp.connects_to("p1");
        if !has_unstarted_piece {
            assert!(bridge.cache.lose(&key));
            assert!(first_dials > 0, "the prefetch must ask the parity holder");
            bridge.clock.advance_ms(1);
        }
        expire.set(true);
        while expired.get() == 0
            || bridge.budget.in_use() != FIRST as u64
            || bridge.nntp.live() != 0
        {
            tokio::task::yield_now().await;
        }
        expire.set(false);
        let mut bytes = Vec::new();
        if has_unstarted_piece {
            for _ in 0..2 {
                bytes.extend(stream.next().await.unwrap().unwrap());
            }
            expire.set(true);
            while expired.get() < 2 {
                tokio::task::yield_now().await;
            }
            expire.set(false);
            assert_eq!(bridge.nntp.connects_to("p1"), 0);
            assert_eq!(bridge.budget.in_use(), 0);
            bridge.clock.advance_ms(1);
        }
        let mut error = None;
        while let Some(part) = stream.next().await {
            match part {
                Ok(part) => bytes.extend(part),
                Err(failed) => {
                    error = Some(failed);
                    break;
                }
            }
        }
        eprintln!(
            "cold GET returned {} bytes; stream error: {error:?}",
            bytes.len()
        );
        if has_unstarted_piece {
            assert_eq!(
                bridge.nntp.connects_to("p1"),
                0,
                "p1 expired before the first read"
            );
            assert_eq!(bytes.len(), 3_200_000);
            assert!(bytes == body[..2 * FIRST]);
            assert!(matches!(
                error,
                Some(BridgeError::Invalid("read interrupted: extent unavailable"))
            ));
        } else {
            assert_eq!(bytes.len(), 3_100_000);
            assert!(bytes == body);
            assert!(error.is_none());
            assert!(bridge.nntp.connects_to("p1") > first_dials);
        }
        assert_eq!(bridge.budget.in_use(), 0);
    };
    tokio::task::LocalSet::new()
        .run_until(tokio::time::timeout(
            std::time::Duration::from_secs(5),
            test,
        ))
        .await
        .expect("the prefetched piece is dropped and read again");
}

#[tokio::test]
async fn cold_get_reads_newly_eligible_parity_after_the_data_pass() {
    cold_get_across_retention_cutoff(Cutoff::NewParity).await;
}

#[tokio::test]
async fn cold_get_retries_newly_eligible_data_after_the_data_pass() {
    cold_get_across_retention_cutoff(Cutoff::NewData).await;
}

#[tokio::test]
async fn cold_get_reads_previously_eligible_parity_after_the_data_pass() {
    cold_get_across_retention_cutoff(Cutoff::PreviousParity).await;
}

#[tokio::test]
async fn cold_get_retries_a_new_reader_busy_during_parity_in_the_data_pass() {
    cold_get_across_retention_cutoff(Cutoff::BusyDuringParity).await;
}

#[tokio::test]
async fn cold_get_retries_previously_eligible_parity_after_a_refused_slot() {
    cold_get_across_retention_cutoff(Cutoff::PreviousParityBusy).await;
}

#[tokio::test]
async fn cold_get_retries_a_new_reader_busy_in_both_recovery_passes() {
    cold_get_across_retention_cutoff(Cutoff::BusyInFallbackToo).await;
}

#[tokio::test]
async fn cold_get_reports_slot_wait_when_the_orphan_holder_is_busy_in_both_passes() {
    cold_get_with_failed_fallback(FallbackFailure::BusyInFallbackToo).await;
}

#[tokio::test]
async fn cold_get_does_not_restaff_a_fallback_reader_after_its_session_breaks() {
    cold_get_with_failed_fallback(FallbackFailure::Broken).await;
}

#[derive(Clone, Copy)]
enum FallbackFailure {
    BusyInFallbackToo,
    Broken,
}

async fn cold_get_with_failed_fallback(failure: FallbackFailure) {
    let broken = matches!(failure, FallbackFailure::Broken);
    let (len, gaps, refusals, expected_bodies, stage) = match failure {
        FallbackFailure::BusyInFallbackToo => (THREE, 1, 2, 0, GetFailureStage::SlotWait),
        FallbackFailure::Broken => (4_500_000, 2, 2, 3, GetFailureStage::Nntp),
    };
    let body = marked_plaintext(len);
    let cold = posted_for_get(&body, true, true, None, |cfg| {
        cfg.cold_sockets = if broken { 2 } else { 1 };
        if broken {
            for provider in &mut cfg.providers {
                provider.pool = None;
                provider.pool_max_conns = None;
            }
        }
        cfg.providers[0].priority = 0;
        cfg.providers[1].priority = 1;
        cfg.providers[0].retention_days = Some(2);
        cfg.providers[1].retention_days = Some(1);
    })
    .await;
    let bridge = &cold.svc.bridge;
    let extent = &cold.extents[0];
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored
        .parity_plan(&extent.id, extent.cipher_size)
        .unwrap()
        .unwrap();
    let missing = &stored.rows[1..1 + gaps];
    for row in missing {
        copy_to_second_reader(&cold.nntp, row).await;
        cold.nntp.server().hide(&row.message_id).await;
    }
    for row in &parity.articles {
        cold.nntp.server().hide(&row.message_id).await;
    }
    let cutoff = missing[0].posted_at.unwrap().plus_secs(2 * 86_400);
    bridge.clock.set(cutoff);
    refuse_p1_slots(bridge, refusals);
    let p1_bodies = Rc::new(Cell::new(0));
    before_body({
        let p1_bodies = Rc::clone(&p1_bodies);
        let clock = bridge.clock.clone();
        let shards: Vec<_> = parity
            .articles
            .into_iter()
            .map(|row| row.message_id)
            .collect();
        let missing: Vec<_> = missing.iter().map(|row| row.message_id.clone()).collect();
        move |provider, message_id| {
            if provider == "p0" && shards.iter().any(|id| id == message_id) {
                clock.set(cutoff.plus_ms(1));
            }
            if provider == "p1" {
                assert!(
                    missing.iter().any(|id| id == message_id),
                    "p1 is only staffed in the data fallback"
                );
                p1_bodies.set(p1_bodies.get() + 1);
            }
            None
        }
    });
    if broken {
        cold.nntp.servers[1].drop_next_bodies(3).await;
    }
    let held = || async {
        bridge
            .catalog
            .provider_load(bridge.clock.now())
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.held)
            .collect::<Vec<_>>()
    };
    let held_before = held().await;
    let dials = bridge.nntp.dials_to("p1");
    let (response, observation) = cold.observed_get(&[]).await;
    assert_eq!(
        (response.status, response.code().as_str()),
        (503, "SlowDown")
    );
    assert_cold_get_failure(observation, stage);
    assert_eq!(p1_refusals(bridge), refusals);
    assert_eq!(p1_bodies.get(), expected_bodies);
    assert_eq!(bridge.nntp.dials_to("p1") - dials, expected_bodies);
    assert_eq!(held().await, held_before);
    assert_eq!(bridge.nntp.live(), 0);
    assert_eq!(bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn cold_get_combines_newly_eligible_data_with_parity_after_the_data_pass() {
    cold_get_across_retention_cutoff(Cutoff::Mixed).await;
}

#[tokio::test]
async fn cold_get_retries_newly_eligible_data_without_a_prior_cache_write() {
    cold_get_across_cutoff_without_a_prior_cache_write(1, Some(4 + 1), 0).await;
}

#[tokio::test]
async fn cold_get_retries_newly_eligible_data_after_the_cutoff_crosses_during_parity() {
    cold_get_across_cutoff_without_a_prior_cache_write(6, Some(4 + 4 + 1), 0).await;
}

#[tokio::test]
async fn newly_eligible_work_goes_to_the_higher_priority_reader() {
    let mut st = posted(12, THREE, 3).await;
    st.rig.bridge.cfg.cold_sockets = 1;
    for (i, reader) in st.rig.bridge.cfg.providers.iter_mut().enumerate() {
        reader.priority = i as u8;
        reader.retention_days = Some(if i == 0 { 2 } else { 1 });
    }
    let older = &st.data[0];
    let newer = &st.data[1];
    let posted_at = newer.posted_at.unwrap();
    st.rig.bridge.catalog.edit(&st.s.extent, |e| {
        e.articles[0].posted_at = Some(posted_at.plus_ms(-1_000));
    });
    st.rig.servers[0].hide(&older.message_id).await;
    st.rig.servers[1].hide(&older.message_id).await;
    st.rig.servers[0].hide(&newer.message_id).await;

    let clock = &st.rig.bridge.clock;
    let cutoff = posted_at.plus_secs(2 * 86_400);
    clock.set(cutoff);
    let asked = Rc::new(RefCell::new(Vec::new()));
    before_body({
        let clock = clock.clone();
        let older = older.message_id.clone();
        let newer = newer.message_id.clone();
        let asked = Rc::clone(&asked);
        move |provider, message_id| {
            if provider == "p2" && message_id == older {
                clock.set(cutoff.plus_ms(1));
            }
            if message_id == newer && provider != "p0" {
                asked.borrow_mut().push(provider.to_owned());
            }
            None
        }
    });

    let (result, _) = st.read().await;
    assert_eq!(result, ColdFetch::Filled(st.s.cipher.clone()));
    assert_eq!(&*asked.borrow(), &["p1"]);
}

#[tokio::test]
async fn cold_get_retries_when_final_parity_check_finds_an_unasked_reader() {
    let body = marked_plaintext(TEN);
    let backoffs = Rc::new(Cell::new(0));
    let sleeper: Sleeper = {
        let backoffs = Rc::clone(&backoffs);
        Rc::new(move |ms| {
            if service_support::cold_get_backoff(ms) {
                backoffs.set(backoffs.get() + 1);
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        })
    };
    let cold = posted_for_get(&body, true, true, Some(sleeper), |cfg| {
        cfg.cold_sockets = 1;
        cfg.providers[0].retention_days = Some(2);
        cfg.providers[1].retention_days = Some(1);
    })
    .await;
    let bridge = &cold.svc.bridge;
    let [extent] = cold.extents.as_slice() else {
        panic!("expected one extent");
    };
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored
        .parity_plan(&extent.id, extent.cipher_size)
        .unwrap()
        .unwrap();
    let [first, second] = parity.articles.as_slice() else {
        panic!("expected two parity shards");
    };
    copy_to_second_reader(&cold.nntp, first).await;
    for row in [&stored.rows[1], first, second] {
        cold.nntp.servers[0].hide(&row.message_id).await;
    }

    let cutoff = first.posted_at.unwrap().plus_secs(2 * 86_400);
    bridge.clock.set(cutoff);
    let recovered_with_parity = Rc::new(Cell::new(false));
    before_body({
        let clock = bridge.clock.clone();
        let first_id = first.message_id.clone();
        let second_id = second.message_id.clone();
        let backoffs = Rc::clone(&backoffs);
        let recovered_with_parity = Rc::clone(&recovered_with_parity);
        move |provider, message_id| {
            if provider == "p0" && message_id == second_id {
                clock.set(cutoff.plus_ms(1));
            }
            if provider == "p1" && message_id == first_id {
                assert_eq!(backoffs.get(), 1, "parity must be read on the retry");
                recovered_with_parity.set(true);
            }
            None
        }
    });

    let response = cold.get().await;
    response.expect(200);
    assert_eq!(response.stream_error, None);
    assert!(response.body == body, "cold GET returned different bytes");
    assert!(recovered_with_parity.get());
    assert_eq!(backoffs.get(), 1);
}

#[tokio::test]
async fn cold_get_waits_for_a_reader_that_became_eligible_during_data() {
    cold_get_across_cutoff_without_a_prior_cache_write(1, None, 3).await;
}

async fn cold_get_across_cutoff_without_a_prior_cache_write(
    ms_before_cutoff: i64,
    expected_body_requests: Option<usize>,
    refusals: u32,
) {
    let body = marked_plaintext(THREE);
    let backoffs = Rc::new(Cell::new(0));
    let sleeper = (refusals > 0).then(|| {
        let backoffs = Rc::clone(&backoffs);
        let sleep: Sleeper = Rc::new(move |ms| {
            if service_support::cold_get_backoff(ms) {
                backoffs.set(backoffs.get() + 1);
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        });
        sleep
    });
    let cold = posted_for_get(&body, true, true, sleeper, |cfg| {
        cfg.cold_sockets = 1;
        cfg.providers[0].retention_days = Some(2);
        cfg.providers[1].retention_days = Some(1);
    })
    .await;
    let bridge = &cold.svc.bridge;
    let [extent] = cold.extents.as_slice() else {
        panic!("a single extent cannot wait for a previous extent's cache write");
    };
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored
        .parity_plan(&extent.id, extent.cipher_size)
        .unwrap()
        .unwrap();
    let missing = &stored.rows[1];
    copy_to_second_reader(&cold.nntp, missing).await;
    cold.nntp.servers[0].hide(&missing.message_id).await;
    cold.nntp.servers[0]
        .hide(&parity.articles[0].message_id)
        .await;

    let cutoff = missing.posted_at.unwrap().plus_secs(2 * 86_400);
    bridge.clock.set(cutoff.plus_ms(-ms_before_cutoff));
    bridge.nntp.slow(&bridge.clock, 1);
    if refusals > 0 {
        refuse_p1_slots(bridge, refusals);
    }
    let response = cold.get().await;
    eprintln!("cold GET returned {} bytes", response.body.len());
    if refusals > 0 {
        assert_eq!(p1_refusals(bridge), refusals);
    }
    response.expect(200);
    assert!(response.body == body, "cold GET returned different bytes");
    assert_eq!(response.stream_error, None);
    if let Some(expected) = expected_body_requests {
        assert_eq!(body_requests(&bridge.nntp), expected);
    }
    assert_eq!(backoffs.get(), u32::from(refusals > 0));
}

#[tokio::test]
async fn cold_get_finishes_the_prior_cache_write_before_the_data_fallback() {
    let first_len = THREE + 100_000;
    let body = marked_plaintext(first_len + THREE);
    let cold = posted_for_get(&body, true, true, None, |cfg| {
        cfg.max_extent_bytes = first_len as u64;
        cfg.slice_bytes = first_len as u64;
        cfg.cold_sockets = 1;
        cfg.providers[0].retention_days = Some(2);
        cfg.providers[1].retention_days = Some(1);
    })
    .await;
    let bridge = &cold.svc.bridge;
    let [first, second] = cold.extents.as_slice() else {
        panic!("expected two extents");
    };
    let stored = bridge.catalog.stored_plan(&second.id).await.unwrap();
    let parity = stored
        .parity_plan(&second.id, second.cipher_size)
        .unwrap()
        .unwrap();
    let missing = &stored.rows[1];
    let shard = &parity.articles[0];
    copy_to_second_reader(&cold.nntp, missing).await;
    cold.nntp.servers[0].hide(&missing.message_id).await;
    cold.nntp.servers[0].hide(&shard.message_id).await;

    let cutoff = missing.posted_at.unwrap().plus_secs(2 * 86_400);
    bridge.clock.set(cutoff);
    let cache_key = first.id.cache_key();
    let observed = Rc::new(Cell::new(false));
    before_body({
        let bridge = Rc::downgrade(bridge);
        let parity_id = shard.message_id.clone();
        let missing_id = missing.message_id.clone();
        let observed = Rc::clone(&observed);
        move |provider, message_id| {
            let bridge = bridge.upgrade().unwrap();
            if provider == "p0" && message_id == parity_id && bridge.clock.now() == cutoff {
                assert!(bridge.cache.contains(&cache_key));
                bridge.clock.advance_ms(1);
            }
            if provider == "p1" && message_id == missing_id {
                observed.set(true);
            }
            None
        }
    });
    let response = cold.get().await;
    response.expect(200);
    assert!(
        observed.get(),
        "the fallback must read the missing article from p1"
    );
    assert_eq!(response.stream_error, None);
    assert!(response.body == body, "cold GET returned different bytes");
    assert_eq!(bridge.budget.in_use(), 0);
}

fn refuse_p1_slots(bridge: &service_support::TestBridge<TcpConnector>, refusals: u32) {
    bridge.catalog.sql.with_conn(|c| {
        c.execute_batch(&format!(
            "CREATE TEMP TABLE data_refusals(n INTEGER);
             CREATE TEMP TRIGGER refuse_data_slot BEFORE UPDATE OF token ON provider_permits
             WHEN OLD.provider_id = 'p1'
               AND (SELECT COUNT(*) FROM data_refusals) < {refusals}
             BEGIN
                 INSERT INTO data_refusals VALUES (1);
                 SELECT RAISE(IGNORE);
             END;",
        ))
        .unwrap();
    });
}

fn p1_refusals(bridge: &service_support::TestBridge<TcpConnector>) -> u32 {
    bridge.catalog.sql.with_conn(|c| {
        c.query_row("SELECT COUNT(*) FROM data_refusals", [], |r| r.get(0))
            .unwrap()
    })
}

async fn copy_to_second_reader(nntp: &Rig, row: &ArticleRow) {
    let mut src = nntp.raw_client(0).await;
    let mut dst = nntp.raw_client(1).await;
    let mut article = Vec::new();
    src.article_to(&row.message_id, &mut article).await.unwrap();
    dst.post_article(&row.message_id, &article).await.unwrap();
    src.quit().await;
    dst.quit().await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cutoff {
    NewParity,
    NewData,
    PreviousParity,
    PreviousParityBusy,
    BusyDuringParity,
    BusyInFallbackToo,
    Mixed,
}

async fn cold_get_across_retention_cutoff(cutoff: Cutoff) {
    let short_reader_lapses = matches!(cutoff, Cutoff::PreviousParity | Cutoff::PreviousParityBusy);
    let refusals = match cutoff {
        Cutoff::PreviousParityBusy | Cutoff::BusyDuringParity => 1,
        Cutoff::BusyInFallbackToo => 2,
        _ => 0,
    };
    let expected_backoffs = u32::from(matches!(
        cutoff,
        Cutoff::PreviousParityBusy | Cutoff::BusyInFallbackToo
    ));
    let mixed = cutoff == Cutoff::Mixed;
    let (second_len, expected_len) = if mixed {
        (4_500_000, 9_100_000)
    } else {
        (THREE, 3_100_000)
    };
    let first_len = second_len + 100_000;
    let data_requests = Rc::new(Cell::new(0));
    let backoffs = Rc::new(Cell::new(0));
    let target = Rc::new(RefCell::new(Weak::<
        service_support::TestBridge<TcpConnector>,
    >::new()));
    let crossed = Rc::new(Cell::new(false));
    let sleeper: Sleeper = {
        let target = Rc::clone(&target);
        let data_requests = Rc::clone(&data_requests);
        let backoffs = Rc::clone(&backoffs);
        Rc::new(move |ms| {
            let retry = service_support::cold_get_backoff(ms);
            if retry && cutoff == Cutoff::BusyInFallbackToo {
                let bridge = target.borrow().upgrade().unwrap();
                bridge.catalog.sql.with_conn(|c| {
                    let count: u32 = c
                        .query_row("SELECT COUNT(*) FROM parity_refusals", [], |r| r.get(0))
                        .unwrap();
                    assert_eq!(count, 2, "both passes must be refused before the backoff");
                });
                assert_eq!(
                    body_requests(&bridge.nntp),
                    data_requests.get() + 2,
                    "the fallback must not re-ask articles already answered in this attempt"
                );
            }
            if retry {
                backoffs.set(backoffs.get() + 1);
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        })
    };
    let body = marked_plaintext(first_len + second_len);
    let cold = posted_for_get(&body, true, true, Some(sleeper), |cfg| {
        cfg.max_extent_bytes = first_len as u64;
        cfg.slice_bytes = first_len as u64;
        cfg.cold_sockets = 1;
        cfg.providers[0].retention_days = Some(2);
        cfg.providers[1].retention_days = Some(1);
        if short_reader_lapses || cutoff == Cutoff::BusyInFallbackToo {
            cfg.providers[0].priority = 0;
            cfg.providers[1].priority = 1;
        }
    })
    .await;
    let bridge = &cold.svc.bridge;
    target.replace(Rc::downgrade(bridge));
    let [first, second] = cold.extents.as_slice() else {
        panic!("expected two extents");
    };
    let stored = bridge.catalog.stored_plan(&second.id).await.unwrap();
    let parity = stored
        .parity_plan(&second.id, second.cipher_size)
        .unwrap()
        .unwrap();
    let gaps = if mixed { 2 } else { 1 };
    let missing = &stored.rows[1..1 + gaps];
    let shard = &parity.articles[0];
    assert_eq!(parity.articles.len(), gaps);
    let first_plan = bridge.catalog.stored_plan(&first.id).await.unwrap();
    let missing_retries = if short_reader_lapses { 3 } else { gaps };
    data_requests.set(first_plan.rows.len() + stored.rows.len() + missing_retries);
    let days = if short_reader_lapses { 1 } else { 2 };
    let at_cutoff = missing[0].posted_at.unwrap().plus_secs(days * 86_400);
    assert_eq!(missing[0].posted_at, shard.posted_at);
    bridge.clock.set(at_cutoff);
    let on_second = match cutoff {
        Cutoff::NewParity | Cutoff::PreviousParity | Cutoff::PreviousParityBusy => shard,
        _ => &missing[0],
    };
    let mut src = cold.nntp.raw_client(0).await;
    let mut dst = cold.nntp.raw_client(1).await;
    let mut article = Vec::new();
    src.article_to(&on_second.message_id, &mut article)
        .await
        .unwrap();
    dst.post_article(&on_second.message_id, &article)
        .await
        .unwrap();
    src.quit().await;
    dst.quit().await;
    for row in missing {
        cold.nntp.servers[0].hide(&row.message_id).await;
    }
    let lost_parity = if mixed { &parity.articles[1] } else { shard };
    cold.nntp.servers[0].hide(&lost_parity.message_id).await;

    if refusals > 0 {
        let lease_at_cutoff = at_cutoff.plus_secs(READ_PERMIT_SECS).0;
        bridge.catalog.sql.with_conn(|c| {
            c.execute_batch(&format!(
                "CREATE TEMP TABLE parity_refusals(n INTEGER);
                 CREATE TEMP TRIGGER refuse_parity_slot BEFORE UPDATE OF token ON provider_permits
                 WHEN OLD.provider_id = 'p1' AND NEW.lease_until > {lease_at_cutoff}
                   AND (SELECT COUNT(*) FROM parity_refusals) < {refusals}
                 BEGIN
                     INSERT INTO parity_refusals VALUES (1);
                     SELECT RAISE(IGNORE);
                 END;",
            ))
            .unwrap();
        });
    }

    before_body({
        let target = Rc::clone(&target);
        let crossed = Rc::clone(&crossed);
        move |_, _| {
            let bridge = target.borrow().upgrade().unwrap();
            if body_requests(&bridge.nntp) == data_requests.get() {
                bridge.clock.advance_ms(1);
                crossed.set(true);
            }
            None
        }
    });

    let response = tokio::time::timeout(std::time::Duration::from_secs(5), cold.get())
        .await
        .expect("the cold GET finishes");
    response.expect(200);
    assert!(
        crossed.get(),
        "the data pass must cross the retention cutoff"
    );
    assert_eq!(
        response.body.len(),
        expected_len,
        "cold GET stream error: {:?}",
        response.stream_error
    );
    assert!(response.body == body, "cold GET returned different bytes");
    assert_eq!(response.stream_error, None);
    if refusals > 0 {
        bridge.catalog.sql.with_conn(|c| {
            let actual: u32 = c
                .query_row("SELECT COUNT(*) FROM parity_refusals", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                actual, refusals,
                "the recovery passes must be refused slots"
            );
        });
    }
    assert_eq!(backoffs.get(), expected_backoffs, "outer slot backoffs");
    if cutoff == Cutoff::BusyInFallbackToo {
        let load = bridge
            .catalog
            .provider_load(bridge.clock.now())
            .await
            .unwrap();
        assert_eq!(load.iter().map(|p| p.held).collect::<Vec<_>>(), [0, 0]);
        assert_eq!(bridge.nntp.live(), 0);
    }
    assert_eq!(bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn cold_get_keeps_the_rebuild_shortfall_after_a_busy_slot_retry() {
    retry_keeps_the_rebuild_shortfall(ShortfallRetry::Get).await;
}

#[tokio::test]
async fn drill_keeps_the_rebuild_shortfall_after_a_busy_slot_retry() {
    retry_keeps_the_rebuild_shortfall(ShortfallRetry::Drill).await;
}

#[tokio::test]
async fn cold_get_records_budget_when_the_retained_rebuild_charge_arrives_at_the_deadline() {
    retry_keeps_the_rebuild_shortfall(ShortfallRetry::ChargeAtDeadline).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShortfallRetry {
    Get,
    Drill,
    ChargeAtDeadline,
}

#[expect(clippy::disallowed_types)]
async fn retry_keeps_the_rebuild_shortfall(retry: ShortfallRetry) {
    let drill = retry == ShortfallRetry::Drill;
    let charge_at_deadline = retry == ShortfallRetry::ChargeAtDeadline;
    let backoffs = Rc::new(Cell::new(0));
    let released = Rc::new(Cell::new(0));
    let budget_wait = Rc::new(Cell::new(false));
    let sleeper: Sleeper = {
        let (backoffs, released, budget_wait) =
            (backoffs.clone(), released.clone(), budget_wait.clone());
        Rc::new(move |ms| {
            let wait = if ms == CHARGE_POLL_MS {
                budget_wait.set(true);
                3
            } else if if drill {
                (COLD_POLL_MS..=COLD_POLL_MS + COLD_JITTER_MS).contains(&ms)
            } else {
                service_support::cold_get_backoff(ms)
            } {
                let wait = backoffs.get() + 1;
                backoffs.set(wait);
                wait
            } else {
                return Box::pin(std::future::pending());
            };
            let released = released.clone();
            Box::pin(async move {
                while released.get() < wait {
                    tokio::task::yield_now().await;
                }
            })
        })
    };
    let body = marked_plaintext(THREE);
    let cold = posted_for_get(&body, true, false, Some(sleeper), |_| {}).await;
    let bridge = &cold.svc.bridge;
    let extent = &cold.extents[0];
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored
        .parity_plan(&extent.id, extent.cipher_size)
        .unwrap()
        .unwrap();
    cold.nntp.server().hide(&stored.rows[1].message_id).await;
    let sockets = if drill { 1 } else { bridge.cfg.cold_sockets };
    let step = cold_step_bytes(extent.cipher_size, sockets);
    let rebuild = cold_rebuild_bytes(parity.articles[0].cipher_len, 1);
    let base = bridge.budget.capacity() - step - rebuild;
    let base = bridge.budget.try_charge(base).unwrap();
    let short_first = bridge.budget.try_charge(1).unwrap();
    let get_shortfall = RefCell::<Option<_>>::new(None);
    let competitor = async {
        while backoffs.get() == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(body_requests(&bridge.nntp), 4);
        let provider = &bridge.cfg.providers[0];
        let mut permits = Vec::new();
        for _ in 0..provider.max_conns {
            permits.push(
                bridge
                    .catalog
                    .acquire_permit(provider, PermitClass::Read, "elsewhere", bridge.clock.now())
                    .await
                    .unwrap()
                    .expect("the failed read gave up its slots"),
            );
        }
        drop(short_first);
        released.set(1);
        while backoffs.get() < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(body_requests(&bridge.nntp), 4, "the second try had no slot");
        for permit in permits {
            bridge.catalog.release_permit(&permit).await.unwrap();
        }
        if !drill {
            *get_shortfall.borrow_mut() = Some(bridge.budget.try_charge(1).unwrap());
            if charge_at_deadline {
                bridge.clock.advance_ms(2_000);
            }
            released.set(2);
            return;
        }
        let trip = &bridge.cache.trip;
        if charge_at_deadline {
            trip.arm(0, service_support::Trip::Stall);
            released.set(2);
            while !trip.tripped() {
                tokio::task::yield_now().await;
            }
        }
        let short_after_busy = bridge.budget.try_charge(1).unwrap();
        trip.release();
        released.set(2);
        while !budget_wait.get() && backoffs.get() < 3 {
            tokio::task::yield_now().await;
        }
        if charge_at_deadline {
            assert!(budget_wait.get(), "the retained rebuild charge must wait");
            bridge.clock.advance_ms(i64::from(COLD_WAIT_MS));
        }
        drop(short_after_busy);
        released.set(u32::MAX);
    };
    let read = async {
        if drill {
            (cold.drill().await, GetObservation::default())
        } else {
            cold.observed_get(&[]).await
        }
    };
    let ((response, observation), ()) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        futures_util::future::join(read, competitor),
    )
    .await
    .expect("the cold read and competitor finish");
    if !drill {
        assert_eq!(
            (response.status, response.code().as_str()),
            (503, "SlowDown")
        );
        assert_eq!(body_requests(&bridge.nntp), 4);
        let stage = if charge_at_deadline {
            GetFailureStage::SlotWait
        } else {
            GetFailureStage::Budget
        };
        assert_cold_get_failure(observation, stage);
        drop(get_shortfall);
        drop(base);
        assert_eq!(bridge.budget.in_use(), 0);
        return;
    }
    if charge_at_deadline {
        assert_eq!(
            (response.status, response.code().as_str()),
            (503, "SlowDown")
        );
        let mut expected = GetObservation::default();
        expected.record_size(body.len() as u64);
        expected.mark_stage(GetFailureStage::Budget);
        assert_eq!(observation, expected);
        assert_eq!(body_requests(&bridge.nntp), 4, "no read after the deadline");
        drop(base);
        assert_eq!(bridge.budget.in_use(), 0);
        return;
    }
    response.expect(200);
    if drill {
        let result: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(result["match"], true);
        assert_eq!(result["rebuilt"], 1);
    } else {
        assert!(response.body == body);
    }
    assert_eq!(
        body_requests(&bridge.nntp),
        4 + 5,
        "the rebuild shortfall was forgotten after Busy"
    );
    drop(base);
    assert_eq!(bridge.budget.in_use(), 0);
}

fn verified(stats: &ColdStats) -> u32 {
    stats.share.iter().map(|share| share.1).sum()
}

#[tokio::test]
async fn an_article_another_provider_has_costs_no_parity_read() {
    let st = posted(1, TEN, 2).await;
    st.rig.servers[0].hide(&st.data[4].message_id).await;
    st.rig.servers[1].hide(&st.data[7].message_id).await;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Filled(st.s.cipher.clone()));
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
    assert_eq!(verified(&stats), 10);
    assert_eq!(st.calls("body"), 12);
}

#[tokio::test]
async fn a_loss_beyond_parity_is_not_final_while_a_provider_is_busy() {
    let st = posted(2, THREE, 2).await;
    st.rig.servers[0].hide(&st.data[0].message_id).await;
    st.rig.servers[0].hide(&st.data[2].message_id).await;
    st.occupy(1).await;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Busy);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
    assert_eq!(verified(&stats), 1);
}

#[tokio::test]
async fn a_loss_beyond_parity_is_not_final_while_a_provider_is_cooling() {
    let st = posted(3, THREE, 2).await;
    st.rig.servers[0].hide(&st.data[0].message_id).await;
    st.rig.servers[0].hide(&st.data[2].message_id).await;
    st.cool(1).await;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Interrupted);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
}

#[tokio::test]
async fn review_orphan_losses_are_not_final_while_a_provider_is_cooling() {
    let mut st = posted(14, THREE, 2).await;
    for provider in &mut st.rig.bridge.cfg.providers {
        provider.retention_days = Some(1);
    }
    st.rig.bridge.clock.advance_secs(2 * 86_400);
    for idx in [0, 2] {
        st.rig.servers[0].hide(&st.data[idx].message_id).await;
    }
    st.cool(1).await;

    let (read, stats) = st.read().await;
    assert_eq!(read, ColdFetch::Interrupted);
    assert_eq!(stats.unrecoverable, 0);

    st.rig.bridge.clock.advance_secs(86_400);
    for idx in [0, 2] {
        st.rig.servers[1].hide(&st.data[idx].message_id).await;
    }
    let (read, stats) = st.read().await;
    assert_eq!(read, ColdFetch::Unrecoverable);
    assert_eq!(stats.unrecoverable, 1);
}

#[tokio::test]
async fn review_orphan_losses_are_interrupted_while_a_provider_is_busy() {
    let mut st = posted(16, THREE, 2).await;
    for provider in &mut st.rig.bridge.cfg.providers {
        provider.retention_days = Some(1);
    }
    st.rig.bridge.clock.advance_secs(2 * 86_400);
    for idx in [0, 2] {
        st.rig.servers[0].hide(&st.data[idx].message_id).await;
    }
    st.occupy(1).await;

    let (read, stats) = st.read().await;
    assert_eq!(read, ColdFetch::Interrupted);
    assert_eq!(stats.unrecoverable, 0);
}

#[tokio::test]
async fn review_orphan_parity_loss_is_not_final_while_a_provider_is_cooling() {
    let mut st = posted(15, THREE, 2).await;
    st.rig.bridge.cfg.providers[0].retention_days = Some(3);
    st.rig.bridge.cfg.providers[1].retention_days = Some(1);
    st.rig.bridge.clock.advance_secs(2 * 86_400);
    st.rig.bridge.catalog.edit(&st.s.extent, |e| {
        e.articles[0].posted_at = Some(UnixMs(T0.0 - 2 * 86_400_000));
    });
    st.rig.servers[0].hide(&st.data[1].message_id).await;
    st.rig.servers[0].hide(&st.parity[0].message_id).await;
    st.cool(1).await;

    let (read, stats) = st.read().await;
    assert_eq!(read, ColdFetch::Interrupted);
    assert_eq!(stats.unrecoverable, 0);

    st.rig.bridge.clock.advance_secs(3_600);
    st.rig.servers[1].hide(&st.parity[0].message_id).await;
    let (read, stats) = st.read().await;
    assert_eq!(read, ColdFetch::Unrecoverable);
    assert_eq!(stats.unrecoverable, 1);
}

#[tokio::test]
async fn a_loss_beyond_parity_on_every_provider_is_unrecoverable() {
    let st = posted(4, THREE, 2).await;
    for server in &st.rig.servers {
        server.hide(&st.data[0].message_id).await;
        server.hide(&st.data[2].message_id).await;
    }

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Unrecoverable);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 1));
    assert_eq!(stats.extents, 0);
}

#[tokio::test]
async fn a_loss_within_parity_is_rebuilt_while_a_provider_is_busy() {
    let st = posted(5, THREE, 2).await;
    st.rig.servers[0].hide(&st.data[1].message_id).await;
    st.occupy(1).await;
    let held = st.held().await;
    let catalog = &st.rig.bridge.catalog;
    let before = (
        catalog.mark_batches.get(),
        catalog.stored_plan(&st.s.extent).await.unwrap(),
        catalog.extent(&st.s.extent),
    );

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Filled(st.s.cipher.clone()));
    assert_eq!((stats.rebuilt, stats.unrecoverable), (1, 0));
    assert_eq!(stats.extents, 1);
    assert_eq!(verified(&stats), 3);
    assert_eq!(st.calls("post"), 0);
    assert_eq!(st.held().await, held);
    let after = (
        catalog.mark_batches.get(),
        catalog.stored_plan(&st.s.extent).await.unwrap(),
        catalog.extent(&st.s.extent),
    );
    assert!(before == after, "the read changed the catalogue");
}

#[tokio::test]
async fn a_loss_within_parity_is_rebuilt_while_a_provider_is_cooling() {
    let st = posted(6, THREE, 2).await;
    st.rig.servers[0].hide(&st.data[1].message_id).await;
    st.cool(1).await;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Filled(st.s.cipher.clone()));
    assert_eq!((stats.rebuilt, stats.unrecoverable), (1, 0));
}

#[tokio::test]
async fn a_rebuild_short_of_parity_is_not_final_while_a_provider_is_busy() {
    let st = posted(7, THREE, 2).await;
    st.rig.servers[0].hide(&st.data[1].message_id).await;
    st.rig.servers[0].hide(&st.parity[0].message_id).await;
    st.occupy(1).await;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Busy);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
}

#[tokio::test]
async fn an_extent_nobody_answered_for_is_not_counted_unrecoverable() {
    let mut st = posted(8, THREE, 1).await;
    st.rig.bridge.cfg.providers[0].read = false;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Unavailable);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
    assert_eq!(st.calls("body"), 0);
}

#[tokio::test]
async fn a_rebuild_without_room_is_busy_and_holds_nothing() {
    let st = posted(9, TEN, 1).await;
    st.rig.servers[0].hide(&st.data[3].message_id).await;
    let shard = st.parity[0].cipher_len;
    let need = cold_rebuild_bytes(shard, 1);
    assert_eq!(need, 5 * shard + 4);
    let budget = &st.rig.bridge.budget;
    let taken = budget.try_charge(budget.capacity() - need + 1).unwrap();

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Busy);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
    assert_eq!(budget.in_use(), taken.bytes());
    assert_eq!(verified(&stats), 9);

    drop(taken);
    let taken = budget.try_charge(budget.capacity() - need).unwrap();
    let (read, stats) = st.read().await;
    assert_eq!(read, ColdFetch::Filled(st.s.cipher.clone()));
    assert_eq!((stats.rebuilt, verified(&stats)), (1, 10));
    assert_eq!(budget.in_use(), taken.bytes());
    assert_eq!(budget.peak(), budget.capacity());
}

#[tokio::test]
async fn a_parity_article_that_is_lost_leaves_its_place_to_the_next() {
    let st = posted(10, TEN, 1).await;
    st.rig.servers[0].hide(&st.data[3].message_id).await;
    st.rig.servers[0].hide(&st.parity[0].message_id).await;
    let need = cold_rebuild_bytes(st.parity[0].cipher_len, 1);
    let budget = &st.rig.bridge.budget;
    let taken = budget.try_charge(budget.capacity() - need).unwrap();

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Filled(st.s.cipher.clone()));
    assert_eq!((stats.rebuilt, verified(&stats)), (1, 10));
    assert_eq!(budget.in_use(), taken.bytes());
}

#[tokio::test]
async fn a_rebuilt_article_that_is_not_the_planned_one_is_not_used() {
    read_with_inconsistent_parity(false).await;
}

#[tokio::test]
async fn a_bad_rebuild_is_retryable_when_a_reader_became_eligible_during_parity() {
    read_with_inconsistent_parity(true).await;
}

async fn read_with_inconsistent_parity(late_reader: bool) {
    let mut st = posted(11, THREE, if late_reader { 2 } else { 1 }).await;
    if late_reader {
        st.rig.bridge.cfg.providers[0].retention_days = Some(2);
        st.rig.bridge.cfg.providers[1].retention_days = Some(1);
    }
    let rig = &st.rig;
    let old = &st.parity[0];
    let mut client = rig.raw_client(0).await;
    let mut article = Vec::new();
    client
        .article_to(&old.message_id, &mut article)
        .await
        .unwrap();
    let mut shard = vec![0u8; old.cipher_len as usize];
    let part = decode_part_to(&old.message_id, &article, &mut shard).unwrap();
    assert_eq!(part.written as u64, old.cipher_len);
    client.quit().await;
    let row = plant_parity(&st, 5, &shard).await;

    let (read, _) = st.read().await;
    assert_eq!(read, ColdFetch::Filled(st.s.cipher.clone()));

    rig.servers[0].hide(&st.data[1].message_id).await;
    if late_reader {
        let clock = rig.bridge.clock.clone();
        let cutoff = st.data[1].posted_at.unwrap().plus_secs(2 * 86_400);
        let parity_id = row.message_id.clone();
        clock.set(cutoff);
        before_body(move |provider, message_id| {
            if provider == "p0" && message_id == parity_id {
                clock.set(cutoff.plus_ms(1));
            }
            None
        });
    }
    let (read, stats) = st.read().await;

    if late_reader {
        assert_eq!(read, ColdFetch::Interrupted);
        assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 0));
        let (retried, _) = st.read().await;
        assert_eq!(retried, ColdFetch::Filled(st.s.cipher.clone()));
    } else {
        assert_eq!(read, ColdFetch::Unrecoverable);
        assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 1));
    }
    assert_eq!(verified(&stats), 3);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn a_rebuilt_article_from_other_bytes_is_not_used() {
    let st = posted(17, THREE, 1).await;
    let lost = &st.data[1];
    let mut other = st.s.cipher.clone();
    other[lost.cipher_offset as usize] ^= 1;
    let shards: Vec<&[u8]> = st
        .data
        .iter()
        .map(|row| &other[row.cipher_offset as usize..][..row.cipher_len as usize])
        .collect();
    let shard = velmora::rs::encode(&shards, &[0]).unwrap().remove(0);
    plant_parity(&st, 0, &shard).await;
    st.rig.servers[0].hide(&lost.message_id).await;

    let (read, stats) = st.read().await;

    assert_eq!(read, ColdFetch::Unrecoverable);
    assert_eq!((stats.rebuilt, stats.unrecoverable), (0, 1));
}

async fn plant_parity(st: &Stripe, row: u16, shard: &[u8]) -> ArticleRow {
    let rig = &st.rig;
    let cipher_len = st.s.cipher.len() as u64;
    rig.bridge.catalog.edit(&st.s.extent, |e| {
        let packed = e.packed.clone().unwrap();
        let groups = ["alt.binaries.test"];
        let rows = [(row, sha256(shard))];
        let plan = parity::build(
            &mut SystemRng,
            T0.secs().0,
            &groups,
            &st.s.extent,
            cipher_len,
            &packed,
            &rows,
        );
        e.parity = Some(plan.unwrap());
    });
    let stored = rig.bridge.catalog.stored_plan(&st.s.extent).await.unwrap();
    let renamed = stored
        .parity_plan(&st.s.extent, cipher_len)
        .unwrap()
        .unwrap()
        .articles;
    let planted = renamed[0].clone();
    let mut bytes = vec![0u8; (planted.cipher_offset + planted.cipher_len) as usize];
    bytes[planted.cipher_offset as usize..].copy_from_slice(shard);
    let all: Vec<ArticleRow> = st.data.iter().chain(&renamed).cloned().collect();
    let mut client = rig.raw_client(0).await;
    let article = render(&all, &planted, &bytes, false);
    client
        .post_article(&planted.message_id, &article)
        .await
        .unwrap();
    client.quit().await;
    planted
}

#[tokio::test]
async fn parity_is_read_from_a_provider_whose_slots_a_tier_switch_freed() {
    let mut st = posted(12, THREE, 2).await;
    st.rig.bridge.cfg.cold_sockets = 4;
    st.rig.bridge.cfg.providers[1].priority = 1;
    st.rig.servers[0].hide(&st.data[1].message_id).await;
    st.rig.servers[1].hide(&st.data[1].message_id).await;
    st.rig.servers[1].hide(&st.parity[0].message_id).await;

    let (read, stats) = st.read().await;

    assert!(read == ColdFetch::Filled(st.s.cipher.clone()), "{stats:?}");
    assert_eq!((stats.rebuilt, stats.unrecoverable), (1, 0));
}

#[tokio::test]
async fn a_broken_session_frees_the_shared_slot_for_a_waiting_provider() {
    let mut st = posted(13, THREE, 2).await;
    st.rig.bridge.cfg.cold_sockets = 2;
    for p in &mut st.rig.bridge.cfg.providers {
        p.pool = Some("shared".into());
        p.pool_max_conns = Some(1);
    }
    st.rig.servers[1].drop_next_bodies(100).await;

    let (read, stats) = st.read().await;

    assert!(read == ColdFetch::Filled(st.s.cipher.clone()), "{stats:?}");
    assert!(stats.broken > 0);
    assert_eq!(stats.rebuilt, 0);
}

/// Bytes of plaintext in one article.
const ARTICLE: usize = 720_896;

/// An extent that is released, on no R2 store and last read long ago, so
/// that a cold read of it is not written to the cache.
struct Deferred {
    cold: ColdGet,
    body: Vec<u8>,
    data: Vec<ArticleRow>,
    parity: Vec<ArticleRow>,
    asked: Rc<RefCell<Vec<String>>>,
}

async fn deferred(with_parity: bool, sleeper: Option<Sleeper>) -> Deferred {
    deferred_of(TEN, with_parity, sleeper).await
}

async fn deferred_of(len: usize, with_parity: bool, sleeper: Option<Sleeper>) -> Deferred {
    deferred_with(len, with_parity, false, sleeper, |_| {}).await
}

#[expect(clippy::disallowed_methods)]
async fn deferred_with(
    len: usize,
    with_parity: bool,
    pooled: bool,
    sleeper: Option<Sleeper>,
    tune: impl FnOnce(&mut BridgeConfig),
) -> Deferred {
    let body = marked_plaintext(len);
    let cold = posted_for_get(&body, with_parity, pooled, sleeper, |cfg| {
        cfg.cold_fill = config::ColdFill::Reread;
        tune(cfg);
    })
    .await;
    let bridge = &cold.svc.bridge;
    let sql = "UPDATE extents SET safety_state = 'released', hot_safety_bytes = 0, \
                 last_read_at = created_at - 1, release_evidence = \
                 '[{\"backbone\":\"bb0\",\"kind\":\"body\",\"plan_rev\":' || plan_rev || '}]'";
    bridge.catalog.sql.inner.fixture_script(sql).unwrap();
    bridge.clock.advance_secs(3 * 86_400);
    let extent = &cold.extents[0];
    let stored = bridge.catalog.stored_plan(&extent.id).await.unwrap();
    let parity = stored.parity_plan(&extent.id, extent.cipher_size).unwrap();
    let asked = Rc::new(RefCell::new(Vec::new()));
    before_body({
        let asked = Rc::clone(&asked);
        move |_, id| {
            asked.borrow_mut().push(id.to_owned());
            None
        }
    });
    Deferred {
        data: stored.rows,
        parity: parity.map(|plan| plan.articles).unwrap_or_default(),
        cold,
        body,
        asked,
    }
}

impl Deferred {
    async fn get(&self, from: usize, len: usize) -> service_support::Resp {
        self.asked.borrow_mut().clear();
        let range = format!("bytes={from}-{}", from + len - 1);
        self.cold.observed_get(&[("range", &range)]).await.0
    }

    async fn expect(&self, from: usize, len: usize) {
        let response = self.get(from, len).await;
        response.expect(206);
        assert!(response.stream_error.is_none());
        assert!(response.body == self.body[from..from + len], "other bytes");
        assert_eq!(self.cold.svc.bridge.budget.in_use(), 0);
    }

    /// How often each data and each parity article was asked for.
    fn asks(&self) -> (Vec<usize>, Vec<usize>) {
        let asked = self.asked.borrow();
        let count = |rows: &[ArticleRow]| {
            let of = |row: &ArticleRow| asked.iter().filter(|id| **id == row.message_id).count();
            rows.iter().map(of).collect()
        };
        (count(&self.data), count(&self.parity))
    }

    fn cached(&self) -> bool {
        let key = self.cold.extents[0].id.cache_key();
        self.cold.svc.bridge.cache.contains(&key)
    }
}

fn only(articles: std::ops::Range<usize>) -> Vec<usize> {
    let mut asks = vec![0; 10];
    asks[articles].fill(1);
    asks
}

#[tokio::test]
async fn an_unstored_range_reads_only_its_articles_and_a_reread_fills_the_cache() {
    for (from, len, articles) in [
        (0, 1, 0..1),
        (5 * ARTICLE, 65_536, 5..6),
        (6 * ARTICLE - 1, 2, 5..7),
        (TEN - 4_096, 4_096, 9..10),
    ] {
        let read = deferred(true, None).await;

        read.expect(from, len).await;
        assert_eq!(read.asks(), (only(articles), vec![0, 0]), "{from}+{len}");
        assert!(!read.cached());

        read.cold.svc.bridge.clock.advance_secs(60);
        read.expect(from, len).await;
        assert_eq!(read.asks(), (vec![1; 10], vec![0, 0]));
        assert!(read.cached());

        read.expect(from, len).await;
        assert_eq!(read.asks(), (vec![0; 10], vec![0, 0]));
    }
}

#[tokio::test]
async fn a_range_read_that_another_read_overtook_stores_the_whole_extent() {
    let read = deferred(true, None).await;
    let bridge = &read.cold.svc.bridge;
    let sql = format!("UPDATE extents SET last_read_at = {}", bridge.clock.now().0);
    let admission = "SELECT last_read_at FROM extents WHERE id";
    *bridge.catalog.sql.before_matching.borrow_mut() = Some((admission, 0, sql));

    read.expect(5 * ARTICLE, 4_096).await;

    assert_eq!(read.asks(), (vec![1; 10], vec![0, 0]));
    let extent = &read.cold.extents[0];
    let stored = bridge.cache.inner.stored(&extent.id.cache_key()).unwrap();
    assert_eq!(sha256(&stored.bytes), extent.cipher_sha256);
}

#[tokio::test]
async fn a_range_with_a_lost_article_is_rebuilt_without_asking_twice() {
    for other in [None, Some(8)] {
        let read = deferred(true, None).await;
        let mut data = vec![1; 10];
        for lost in [Some(5), other].into_iter().flatten() {
            let id = &read.data[lost].message_id;
            read.cold.nntp.server().hide(id).await;
            data[lost] = 2;
        }

        read.expect(5 * ARTICLE + 9_000, 4_096).await;

        let parity = vec![1, usize::from(other.is_some())];
        assert_eq!(read.asks(), (data, parity));
        assert!(!read.cached());
    }
}

/// The range is held by two articles. One is lost, and the other arrives
/// only once an article outside the range was asked for.
#[tokio::test]
async fn a_range_with_a_lost_article_goes_on_with_the_rest_at_once() {
    let read = deferred(true, None).await;
    read.cold.nntp.server().hide(&read.data[5].message_id).await;
    let (asked, slow) = (Rc::clone(&read.asked), read.data[6].message_id.clone());
    let rest = read.data[0].message_id.clone();
    before_body(move |_, id| {
        asked.borrow_mut().push(id.to_owned());
        let (asked, rest) = (Rc::clone(&asked), rest.clone());
        (id == slow).then(|| -> futures_util::future::LocalBoxFuture<'static, ()> {
            Box::pin(async move {
                while !asked.borrow().contains(&rest) {
                    tokio::task::yield_now().await;
                }
            })
        })
    });

    let get = read.expect(6 * ARTICLE - 1, 2);
    let limit = std::time::Duration::from_secs(10);
    tokio::time::timeout(limit, get)
        .await
        .expect("the rest waits for the range");
}

/// One connection reads the range while the other waits. After the loss
/// neither has to ask the catalogue anything before its next article.
#[tokio::test]
async fn a_range_with_a_lost_article_reads_the_rest_without_the_catalogue() {
    let sleeper: Sleeper = Rc::new(|_| Box::pin(std::future::pending()));
    let read = deferred(true, Some(sleeper)).await;
    read.cold.nntp.server().hide(&read.data[5].message_id).await;
    let bridge = Rc::clone(&read.cold.svc.bridge);
    let data: Vec<_> = read.data.iter().map(|row| row.message_id.clone()).collect();
    let trips = Rc::new(RefCell::new(Vec::new()));
    before_body({
        let trips = Rc::clone(&trips);
        move |_, id| {
            if data.iter().any(|row| row == id) {
                let sql = &bridge.catalog.sql;
                trips.borrow_mut().push(sql.round_trips.get());
            }
            None
        }
    });

    read.expect(5 * ARTICLE, 4_096).await;

    let trips = trips.borrow();
    assert_eq!(trips.len(), 11);
    assert!(trips.iter().all(|at| *at == trips[0]), "{trips:?}");
}

#[tokio::test]
async fn a_range_is_served_when_only_other_articles_are_lost() {
    for with_parity in [false, true] {
        let read = deferred(with_parity, None).await;
        for lost in [1, 2, 8] {
            let id = &read.data[lost].message_id;
            read.cold.nntp.server().hide(id).await;
        }

        read.expect(5 * ARTICLE, 4_096).await;

        assert_eq!(read.asks().0, only(5..6));
        assert!(!read.cached());
    }
}

#[tokio::test]
async fn a_lost_parity_article_is_replaced_by_the_next_one() {
    let read = deferred(true, None).await;
    let server = read.cold.nntp.server();
    server.hide(&read.data[5].message_id).await;
    server.hide(&read.parity[0].message_id).await;

    read.expect(5 * ARTICLE, 4_096).await;

    assert_eq!(read.asks().1, [2, 1]);
}

#[tokio::test]
async fn a_range_with_a_damaged_article_is_rebuilt_or_refused() {
    for with_parity in [true, false] {
        let read = deferred(with_parity, None).await;
        let row = &read.data[5];
        let server = read.cold.nntp.server();
        assert!(
            server
                .replace_posted_body(&row.message_id, b"junk\r\n")
                .await
        );

        if with_parity {
            read.expect(5 * ARTICLE, 4_096).await;
        } else {
            read.get(5 * ARTICLE, 4_096).await.expect(503);
            assert_eq!(read.asks().0, vec![1; 10]);
        }
        assert!(!read.cached());
    }
}

#[tokio::test]
async fn a_range_that_reads_the_whole_extent_checks_its_digest() {
    for damaged in [false, true] {
        let read = deferred(true, None).await;
        read.cold.nntp.server().hide(&read.data[5].message_id).await;
        if damaged {
            let sql = "UPDATE extents SET cipher_sha256 = zeroblob(32)";
            let catalog = &read.cold.svc.bridge.catalog;
            catalog.sql.inner.fixture_script(sql).unwrap();
        }

        if damaged {
            read.get(5 * ARTICLE, 4_096).await.expect(503);
        } else {
            read.expect(5 * ARTICLE, 4_096).await;
        }

        assert!(!read.cached());
    }
}

#[tokio::test]
async fn a_retried_range_read_asks_again_whether_to_fill_the_cache() {
    let block = Rc::new(RefCell::new(None));
    let (retrying, answers) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
    let sleeper: Sleeper = {
        let (block, retrying) = (Rc::clone(&block), Rc::clone(&retrying));
        let answers = Rc::clone(&answers);
        Rc::new(move |ms| {
            if !service_support::cold_get_backoff(ms) {
                return Box::pin(std::future::pending());
            }
            block.borrow_mut().take();
            retrying.set(true);
            let answers = Rc::clone(&answers);
            Box::pin(async move {
                while !answers.get() {
                    tokio::task::yield_now().await;
                }
            })
        })
    };
    let read = deferred(true, Some(sleeper)).await;
    let bridge = &read.cold.svc.bridge;
    // A read that cannot learn when the extent was read last fills the cache.
    let admission = "SELECT last_read_at FROM extents WHERE id";
    *bridge.catalog.sql.fail_matching.borrow_mut() = Some((admission, 0));
    // The first try reads the whole extent and has no room for the rebuild.
    read.cold.nntp.server().hide(&read.data[8].message_id).await;
    let step = cold_step_bytes(read.cold.extents[0].cipher_size, bridge.cfg.cold_sockets);
    let rest = bridge.budget.try_charge(bridge.budget.capacity() - step);
    *block.borrow_mut() = Some(rest.expect("the budget is free"));
    let recovery = async {
        while !retrying.get() {
            tokio::task::yield_now().await;
        }
        *bridge.catalog.sql.fail_matching.borrow_mut() = None;
        answers.set(true);
    };

    let get = read.expect(5 * ARTICLE, 4_096);
    let both = futures_util::future::join(get, recovery);
    let limit = std::time::Duration::from_secs(10);
    tokio::time::timeout(limit, both)
        .await
        .expect("both finish");

    assert!(!read.cached(), "the retry kept the answer of the first try");
}

/// The first try finds all connections that may have the article in use: by
/// other reads, by another client of the account, or, of two providers, those
/// of the only one that still keeps it.
#[tokio::test]
async fn a_range_read_that_waits_for_a_connection_reads_only_its_articles() {
    for (other_client, one_keeps_it) in [(false, false), (true, false), (false, true)] {
        let (waits, freed) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let sleeper: Sleeper = {
            let (waits, freed) = (Rc::clone(&waits), Rc::clone(&freed));
            Rc::new(move |ms| {
                if !service_support::cold_get_backoff(ms) {
                    return Box::pin(std::future::pending());
                }
                waits.set(true);
                let freed = Rc::clone(&freed);
                Box::pin(async move {
                    while !freed.get() {
                        tokio::task::yield_now().await;
                    }
                })
            })
        };
        let read = deferred_with(TEN, !one_keeps_it, one_keeps_it, Some(sleeper), |cfg| {
            for p in &mut cfg.providers {
                (p.pool, p.pool_max_conns) = (None, None);
            }
            cfg.providers[0].retention_days = one_keeps_it.then_some(4);
        })
        .await;
        let (bridge, nntp) = (&read.cold.svc.bridge, &read.cold.nntp);
        let (catalog, now) = (&bridge.catalog, bridge.clock.now());
        if one_keeps_it {
            copy_to_second_reader(nntp, &read.data[5]).await;
            let sql = "UPDATE articles SET posted_at = posted_at - 2 * 86400000 WHERE idx = 5";
            catalog.sql.inner.fixture_script(sql).unwrap();
        }
        let holder = bridge.cfg.providers.last().unwrap();
        let (mut permits, mut clients) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            if other_client {
                let addr = nntp.server().addr();
                let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
                clients.push(dial(&cfg).await.unwrap());
            } else {
                let permit = catalog.acquire_permit(holder, PermitClass::Read, "other", now);
                permits.push(permit.await.unwrap().unwrap());
            }
        }
        let others = async {
            while !waits.get() {
                tokio::task::yield_now().await;
            }
            for permit in &permits {
                catalog.release_permit(permit).await.unwrap();
            }
            for client in clients {
                client.quit().await;
            }
            freed.set(true);
        };

        let both = futures_util::future::join(read.expect(5 * ARTICLE, 4_096), others);
        let limit = std::time::Duration::from_secs(10);
        tokio::time::timeout(limit, both)
            .await
            .expect("both finish");

        let (data, parity) = read.asks();
        assert_eq!(data, only(5..6), "{other_client} {one_keeps_it}");
        assert!(parity.iter().all(|&asks| asks == 0));
        assert!(!read.cached());
    }
}

/// The provider that still keeps the article comes after one that does not.
#[tokio::test]
async fn a_range_read_goes_on_to_the_next_provider_that_keeps_its_article() {
    for pooled in [false, true] {
        let read = deferred_with(TEN, false, true, None, |cfg| {
            for (p, priority) in cfg.providers.iter_mut().zip(0..) {
                p.priority = priority;
                if !pooled {
                    (p.pool, p.pool_max_conns) = (None, None);
                }
            }
            cfg.providers[0].retention_days = Some(4);
        })
        .await;
        copy_to_second_reader(&read.cold.nntp, &read.data[5]).await;
        let sql = "UPDATE articles SET posted_at = posted_at - 2 * 86400000 WHERE idx = 5";
        let catalog = &read.cold.svc.bridge.catalog;
        catalog.sql.inner.fixture_script(sql).unwrap();

        read.expect(5 * ARTICLE, 4_096).await;

        assert_eq!(read.asks().0[5], 1);
    }
}

#[tokio::test]
async fn a_missing_article_of_a_range_is_asked_for_again_after_the_others() {
    // Without parity, or with more articles lost than the parity covers.
    for (with_parity, lost) in [(false, vec![5]), (true, vec![5, 7, 8])] {
        for appears in [true, false] {
            let read = deferred(with_parity, None).await;
            let server = read.cold.nntp.server();
            let mut data = vec![1; 10];
            for &slot in &lost {
                server.hide(&read.data[slot].message_id).await;
                data[slot] = 2;
            }
            let rest = async {
                while (0..10).any(|slot| read.asks().0[slot] == 0) {
                    tokio::task::yield_now().await;
                }
                if appears {
                    server.unhide(&read.data[5].message_id).await;
                }
            };
            let (asked, late) = (Rc::clone(&read.asked), read.data[5].message_id.clone());
            let shown = Rc::new(Cell::new(false));
            before_body({
                let shown = Rc::clone(&shown);
                move |_, id| {
                    asked.borrow_mut().push(id.to_owned());
                    let again = asked.borrow().iter().filter(|a| **a == late).count() == 2;
                    let shown = Rc::clone(&shown);
                    (id == late && again).then(
                        || -> futures_util::future::LocalBoxFuture<'static, ()> {
                            Box::pin(async move {
                                // Asked too early, it is still missing.
                                for _ in 0..1_000 {
                                    if shown.get() {
                                        break;
                                    }
                                    tokio::task::yield_now().await;
                                }
                            })
                        },
                    )
                }
            });

            let get = async { read.get(5 * ARTICLE, 4_096).await };
            let show = async {
                rest.await;
                shown.set(true);
                std::future::pending::<()>().await;
            };
            let response = tokio::select! {
                response = get => response,
                () = show => unreachable!(),
            };

            if appears {
                response.expect(206);
                assert!(response.body == read.body[5 * ARTICLE..][..4_096]);
            } else {
                response.expect(503);
            }
            assert_eq!(read.asks().0, data, "{lost:?} {appears}");
            assert!(read.asks().1.iter().all(|&asks| asks <= 1));
            assert!(!read.cached());
        }
    }
}

#[tokio::test]
async fn a_range_whose_connection_keeps_breaking_goes_on_over_new_ones() {
    for with_parity in [false, true] {
        let read = deferred(with_parity, None).await;
        read.cold.nntp.server().drop_next_bodies(3).await;

        read.expect(5 * ARTICLE, 4_096).await;

        assert_eq!(read.asks().0[5], 4);
        assert!(!read.cached());
    }
}

/// An article of the second extent appears when a read of the whole first
/// extent would have asked for all of its articles.
#[tokio::test]
async fn a_range_over_two_extents_does_not_ask_for_the_second_too_early() {
    let extent = 4 * service_support::MIB;
    let read = deferred_with(2 * extent, false, false, None, |cfg| {
        cfg.max_extent_bytes = extent as u64;
        cfg.slice_bytes = extent as u64;
    })
    .await;
    let bridge = &read.cold.svc.bridge;
    assert_eq!(read.cold.extents.len(), 2);
    let second = bridge.catalog.stored_plan(&read.cold.extents[1].id).await;
    let late = second.unwrap().rows[0].message_id.clone();
    let server = read.cold.nntp.server();
    server.hide(&late).await;
    let hidden = late.clone();
    let shown = Rc::new(Cell::new(false));
    before_body({
        let (asked, shown) = (Rc::clone(&read.asked), Rc::clone(&shown));
        let first: Vec<_> = read.data.iter().map(|row| row.message_id.clone()).collect();
        move |_, id| {
            asked.borrow_mut().push(id.to_owned());
            let due = first.iter().all(|id| asked.borrow().contains(id));
            let shown = Rc::clone(&shown);
            (id == late && due).then(|| -> futures_util::future::LocalBoxFuture<'static, ()> {
                Box::pin(async move {
                    while !shown.get() {
                        tokio::task::yield_now().await;
                    }
                })
            })
        }
    });
    let show = async {
        while read.asks().0.contains(&0) {
            tokio::task::yield_now().await;
        }
        server.unhide(&hidden).await;
        shown.set(true);
        std::future::pending::<()>().await;
    };

    tokio::select! {
        () = read.expect(extent - 4_096, 8_192) => {}
        () = show => unreachable!(),
    }
}

/// Three tries share one deadline. An article that is read alone on the first
/// retry takes until then, and the third try is the one that succeeds.
#[tokio::test]
async fn a_retried_range_read_does_not_wait_for_its_own_articles_first() {
    let tries = Rc::new(Cell::new(1));
    let sleeper: Sleeper = {
        let tries = Rc::clone(&tries);
        Rc::new(move |ms| match service_support::cold_get_backoff(ms) {
            true => {
                tries.set(tries.get() + 1);
                Box::pin(std::future::ready(()))
            }
            false => Box::pin(std::future::pending()),
        })
    };
    let read = deferred(false, Some(sleeper)).await;
    let bridge = Rc::clone(&read.cold.svc.bridge);
    let covering = read.data[5].message_id.clone();
    let others = Rc::new(Cell::new(0));
    before_body({
        let tries = Rc::clone(&tries);
        move |_, id| {
            if tries.get() != 2 {
                return None;
            }
            if id != covering {
                others.set(others.get() + 1);
            } else if others.get() == 0 {
                bridge.clock.advance_ms(1_750);
            }
            None
        }
    });
    let server = read.cold.nntp.server();
    server.drop_next_bodies(1_000).await;
    let outage = async {
        while tries.get() < 3 {
            tokio::task::yield_now().await;
        }
        server.drop_next_bodies(0).await;
        std::future::pending::<()>().await;
    };

    tokio::select! {
        () = read.expect(5 * ARTICLE, 4_096) => {}
        () = outage => unreachable!(),
    }
}

/// Two tries find both providers down. The third needs the second one, which
/// must not be cooling: a whole read counts one failure for each try.
#[tokio::test]
async fn a_range_read_counts_an_outage_once_for_each_try() {
    let tries = Rc::new(Cell::new(1));
    let sleeper: Sleeper = {
        let tries = Rc::clone(&tries);
        Rc::new(move |ms| match service_support::cold_get_backoff(ms) {
            true => {
                tries.set(tries.get() + 1);
                let tries = Rc::clone(&tries);
                Box::pin(async move {
                    while tries.get() == 3 {
                        tokio::task::yield_now().await;
                    }
                })
            }
            false => Box::pin(std::future::pending()),
        })
    };
    let read = deferred_with(TEN, false, true, Some(sleeper), |cfg| {
        for p in &mut cfg.providers {
            (p.pool, p.pool_max_conns) = (None, None);
        }
    })
    .await;
    let nntp = &read.cold.nntp;
    let id = &read.data[5].message_id;
    let mut article = Vec::new();
    let mut src = nntp.raw_client(0).await;
    src.article_to(id, &mut article).await.unwrap();
    src.quit().await;
    let mut dst = nntp.raw_client(1).await;
    dst.post_article(id, &article).await.unwrap();
    dst.quit().await;
    nntp.servers[0].hide(id).await;
    for server in &nntp.servers {
        server.drop_next_logins(1_000).await;
    }
    let outage = async {
        while tries.get() < 3 {
            tokio::task::yield_now().await;
        }
        for server in &nntp.servers {
            server.drop_next_logins(0).await;
        }
        tries.set(4);
        std::future::pending::<()>().await;
    };

    tokio::select! {
        () = read.expect(5 * ARTICLE, 4_096) => {}
        () = outage => unreachable!(),
    }
    assert_eq!(tries.get(), 4);
}

/// The first provider has the article read when the second one's first login
/// fails. Three such reads cool the second one only when it is down.
#[tokio::test]
async fn a_login_a_range_read_did_not_need_is_no_strike_unless_the_provider_is_down() {
    // Connections of each provider, logins of one of them that fail, cooling.
    for (conns, fails, cools) in [(1, 1, false), (2, 3, false), (1, 3, true)] {
        let read = deferred_with(TEN, false, true, None, |cfg| {
            cfg.cold_sockets = 2 * conns;
            for p in &mut cfg.providers {
                (p.pool, p.pool_max_conns) = (None, None);
            }
        })
        .await;
        let (bridge, nntp) = (&read.cold.svc.bridge, &read.cold.nntp);
        let (first, fail) = (Rc::new(Cell::new(true)), Rc::new(Cell::new(false)));
        before_login({
            let (asked, first, fail) = (read.asked.clone(), first.clone(), fail.clone());
            move |id| {
                if id != "p1" {
                    return None;
                }
                let (asked, fail, first) = (asked.clone(), fail.clone(), first.replace(false));
                Some(Box::pin(async move {
                    while asked.borrow().is_empty() || (first && !fail.get()) {
                        tokio::task::yield_now().await;
                    }
                }))
            }
        });
        for _ in 0..3 {
            let sql = "UPDATE extents SET last_read_at = created_at - 1";
            bridge.catalog.sql.inner.fixture_script(sql).unwrap();
            read.asked.borrow_mut().clear();
            first.set(true);
            fail.set(false);
            nntp.servers[1].drop_next_logins(0).await;
            let others = bridge.nntp.connects_to("p1") + conns as usize - 1;
            let failing = async {
                while read.asked.borrow().is_empty() || bridge.nntp.connects_to("p1") < others {
                    tokio::task::yield_now().await;
                }
                nntp.servers[1].drop_next_logins(fails).await;
                fail.set(true);
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = read.expect(2 * ARTICLE, 4_096) => {}
                () = failing => unreachable!(),
            }
        }
        let now = bridge.clock.now();
        let load = bridge.catalog.provider_load(now).await.unwrap();
        let load = load.iter().find(|l| l.provider_id == "p1").unwrap();
        assert_eq!(load.cooldown_until > now, cools, "{conns} {fails}");
    }
}

/// The first provider's connections have the range when the second one still
/// logs in, for longer than a slot lasts. No one else may take their slots.
#[tokio::test]
async fn a_range_read_keeps_the_slots_of_its_open_connections_until_it_ends() {
    let clock = Rc::new(RefCell::new(None::<testkit::FixedClock>));
    let moved = Rc::new(tokio::sync::Notify::new());
    let sleeper: Sleeper = {
        let (clock, moved) = (Rc::clone(&clock), Rc::clone(&moved));
        Rc::new(move |ms| {
            let (clock, moved) = (clock.borrow().clone(), Rc::clone(&moved));
            Box::pin(async move {
                let Some(clock) = clock else {
                    return std::future::pending().await;
                };
                let end = clock.now().plus_ms(i64::from(ms));
                while clock.now() < end {
                    moved.notified().await;
                }
            })
        })
    };
    let read = deferred_with(TEN, false, true, Some(Rc::clone(&sleeper)), |cfg| {
        cfg.cold_sockets = 4;
        for p in &mut cfg.providers {
            (p.pool, p.pool_max_conns) = (None, None);
        }
    })
    .await;
    let bridge = &read.cold.svc.bridge;
    *clock.borrow_mut() = Some(bridge.clock.clone());
    // Each of its two connections logs in at the third try, after 57 s.
    before_login(move |id| (id == "p1").then(|| sleeper(19_000)));
    read.cold.nntp.servers[1].drop_next_logins(4).await;
    let time = async {
        while read.asked.borrow().is_empty() || bridge.nntp.dials_to("p1") < 2 {
            tokio::task::yield_now().await;
        }
        for second in 0..57 {
            let mut turns = 0;
            while turns < 50 || !bridge.nntp.idle() {
                tokio::task::yield_now().await;
                turns += 1;
            }
            for p in bridge.cfg.providers.iter().filter(|_| second < 50) {
                let now = bridge.clock.now();
                let slot = bridge
                    .catalog
                    .acquire_permit(p, PermitClass::Read, "other", now);
                assert!(slot.await.unwrap().is_none(), "{} at {second} s", p.id);
            }
            bridge.clock.advance_secs(1);
            moved.notify_waiters();
        }
        // Only the end of a login can end the read now, no timer.
        std::future::pending::<()>().await;
    };

    tokio::select! {
        () = read.expect(5 * ARTICLE, 4_096) => {}
        () = time => unreachable!(),
        () = tokio::time::sleep(WAIT_TIMEOUT) => panic!("the read did not end"),
    }
    assert_eq!(bridge.nntp.dials_to("p1"), 6);
}

/// A read of the first provider's article finds two strikes of the second
/// one. A login does not end them, an answer does, and a failure is the third.
#[tokio::test]
async fn a_range_read_clears_strikes_only_when_the_provider_answers() {
    for answers in [true, false] {
        let read = deferred_with(TEN, false, true, None, |cfg| {
            for p in &mut cfg.providers {
                (p.pool, p.pool_max_conns) = (None, None);
            }
        })
        .await;
        let (bridge, nntp) = (&read.cold.svc.bridge, &read.cold.nntp);
        for row in &read.data {
            copy_to_second_reader(nntp, row).await;
        }
        let now = bridge.clock.now();
        for _ in 0..2 {
            let struck = bridge
                .catalog
                .provider_failed("p1", ProviderFault::LoginRefused, now);
            struck.await.unwrap();
        }
        let until = |met: Rc<dyn Fn() -> bool>| -> BodyWait {
            Box::pin(async move {
                while !met() {
                    tokio::task::yield_now().await;
                }
            })
        };
        let second = Rc::new(Cell::new(false));
        before_login({
            let asked = Rc::clone(&read.asked);
            move |id| {
                let asked = Rc::clone(&asked);
                (id == "p1").then(|| until(Rc::new(move || !asked.borrow().is_empty())))
            }
        });
        before_body({
            let (asked, second) = (Rc::clone(&read.asked), Rc::clone(&second));
            move |provider, id| {
                asked.borrow_mut().push(id.to_owned());
                second.set(second.get() || provider == "p1");
                let second = Rc::clone(&second);
                (asked.borrow().len() > 1).then(|| until(Rc::new(move || second.get())))
            }
        });
        if !answers {
            nntp.servers[1].drop_next_bodies(1_000).await;
        }

        read.expect(5 * ARTICLE, 4_096).await;

        let load = bridge.catalog.provider_load(now).await.unwrap();
        let load = load.iter().find(|l| l.provider_id == "p1").unwrap();
        assert_eq!(load.healthy(), answers);
        assert_eq!(load.cooldown_until > now, !answers);

        let sql = "UPDATE extents SET last_read_at = created_at - 1";
        bridge.catalog.sql.inner.fixture_script(sql).unwrap();
        read.expect(5 * ARTICLE, 4_096).await;
        assert_eq!(read.asks().0, only(5..6));
    }
}
