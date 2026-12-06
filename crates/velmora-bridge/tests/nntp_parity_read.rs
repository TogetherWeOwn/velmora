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
