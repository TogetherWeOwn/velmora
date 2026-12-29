#![cfg(feature = "testkit-pg")]

mod pg_commit_fault;

use futures_util::future::join_all;
use velmora_bridge::pg::{PgConfig, PgSql};
use velmora_bridge::recovery::Recorded;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::*;

const C: u8 = 8;
const NOW: UnixMs = UnixMs(1_762_992_000_123);

fn catalogue() -> Option<SqlCatalog<TestSql>> {
    TestSql::postgres_selected().then(|| SqlCatalog::new(TestSql::with_schema().unwrap()))
}

async fn bucket(c: &SqlCatalog<TestSql>, seed: u8) -> Bucket {
    let bucket = Bucket {
        id: BucketId::mint([seed; 8]),
        name: format!("test-bucket-{seed}"),
        owner: "fixture".into(),
        bdk_wrapped: vec![0],
        kek_version: 1,
        disposable: true,
        created_at: NOW,
    };
    assert_eq!(c.create_bucket(&bucket).await.unwrap(), Guard::Applied(()));
    bucket
}

fn extent(bucket: &Bucket, seed: u8) -> ExtentRow {
    ExtentRow {
        id: ExtentId::mint([seed; 13]),
        bucket_id: bucket.id.clone(),
        generation_id: None,
        state: ExtentState::Staged,
        seq: None,
        plain_offset: None,
        plain_size: 5,
        cipher_size: 69,
        media_header: vec![0; 48],
        key_mode: 1,
        wrapped_file_key: Some(vec![0; 73]),
        plain_md5: [seed; 16],
        plain_sha256: [seed; 32],
        cipher_sha256: [seed; 32],
        safety_state: SafetyState::Held,
        article_count: None,
        plan_rev: 0,
        last_verified_at: None,
        release_evidence: None,
        released_at: None,
        created_at: NOW,
    }
}

fn generation(bucket: &Bucket, key: &str, seed: u8) -> GenerationRow {
    let at = NOW.plus_ms(i64::from(seed));
    GenerationRow {
        id: GenerationId::mint(at, [seed; 8]),
        bucket_id: bucket.id.clone(),
        key: key.into(),
        state: GenerationState::Live,
        size: 5,
        etag: format!("\"etag-{seed}\""),
        checksum_json: None,
        content_json: "{}".into(),
        user_meta_json: "{}".into(),
        extent_count: 1,
        created_at: at,
        retired_at: None,
    }
}

fn put(bucket: &Bucket, key: &str, seed: u8) -> CommitGeneration {
    let generation = generation(bucket, key, seed);
    let mut row = extent(bucket, seed);
    row.generation_id = Some(generation.id.clone());
    row.state = ExtentState::Committed;
    row.seq = Some(0);
    row.plain_offset = Some(0);
    CommitGeneration {
        now: generation.created_at,
        generation,
        extents: vec![row],
    }
}

async fn publish(
    c: &SqlCatalog<TestSql>,
    put: &CommitGeneration,
    cond: Option<&Precondition>,
) -> bool {
    match c
        .commit_generation(put, cond, Recorded::for_test(&put.generation.id))
        .await
        .unwrap()
    {
        PublishOutcome::Applied => true,
        PublishOutcome::Refused(_) => false,
        other => panic!("PUT unexpectedly fenced: {other:?}"),
    }
}

async fn rows(c: &SqlCatalog<TestSql>, query: &str, params: &[SqlValue]) -> Vec<Row> {
    c.sql.fixture_query(query, params).await.unwrap()
}

#[tokio::test]
async fn customer_quota_rolls_back_the_losing_publication_across_buckets() {
    let Some(mut c) = catalogue() else { return };
    c.enable_customer_quotas(5, None).unwrap();
    c.sql
        .fixture_exec(
            "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
             VALUES ('fixture', 'workspace-fixture', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    let buckets = [bucket(&c, 1).await, bucket(&c, 2).await];
    let puts = [put(&buckets[0], "object", 1), put(&buckets[1], "object", 2)];
    let results = join_all(
        puts.iter()
            .map(|put| c.commit_generation(put, None, Recorded::for_test(&put.generation.id))),
    )
    .await;
    let (winner, loser) = match results.as_slice() {
        [Ok(PublishOutcome::Applied), Ok(PublishOutcome::QuotaRefused(_, velmora_bridge::CustomerQuotaRefusal::StorageLimit))] => {
            (0, 1)
        }
        [Ok(PublishOutcome::QuotaRefused(_, velmora_bridge::CustomerQuotaRefusal::StorageLimit)), Ok(PublishOutcome::Applied)] => {
            (1, 0)
        }
        other => panic!("expected exactly one write at the quota: {other:?}"),
    };
    assert!(c
        .live_object(&buckets[loser].id, "object")
        .await
        .unwrap()
        .is_none());

    // Overwriting an unversioned object replaces the prior bytes in the
    // same transaction, so the existing object can be changed at the cap.
    assert!(publish(&c, &put(&buckets[winner], "object", 3), None).await);
    assert_eq!(
        c.live_object(&buckets[winner].id, "object")
            .await
            .unwrap()
            .unwrap()
            .0
            .etag,
        "\"etag-3\""
    );
}

#[cfg(feature = "tenancy-catalogue")]
#[tokio::test]
async fn customer_bucket_quota_leaves_retries_and_other_tenants_independent() {
    use velmora_bridge::idem::{Once, OnceOutcome, Rid, Scope, StoredAnswer};
    use velmora_mgmt_types::key_hash;
    let Some(mut c) = catalogue() else { return };
    c.enable_customer_quotas(5, Some(UnixMs(2))).unwrap();
    c.sql
        .fixture_exec(
            "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
             VALUES ('fixture', 'workspace-fixture', 2, 2), ('other', 'workspace-other', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    c.sql
        .fixture_exec(
            "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             SELECT t.id || '-' || n, t.id || '-' || n, t.id, ?1, 1, 1 \
             FROM tenants t CROSS JOIN generate_series(1, 99) n",
            &[SqlValue::Blob(vec![0])],
        )
        .await
        .unwrap();
    let new_bucket = |id, owner: &str| Bucket {
        id: BucketId::mint([id; 8]),
        name: format!("managed-bucket-{id}"),
        owner: owner.to_owned(),
        bdk_wrapped: vec![0],
        kek_version: 1,
        disposable: false,
        created_at: NOW,
    };
    let request = |owner: &str, name: &str| {
        let scope = Scope::new(owner, None, &key_hash(name));
        let fingerprint = key_hash(name);
        Once {
            rid: Rid::from_bytes(fingerprint[..16].try_into().unwrap()),
            scope,
            fingerprint,
            answer: StoredAnswer::new(201, "{}").unwrap(),
        }
    };
    let last = new_bucket(100, "fixture");
    let last_request = request("fixture", &last.name);
    assert_eq!(
        c.bucket_create_once(&last_request, &last).await.unwrap(),
        OnceOutcome::Applied
    );
    let extra = new_bucket(101, "fixture");
    let extra_request = request("fixture", &extra.name);
    assert!(matches!(
        c.bucket_create_once(&extra_request, &extra).await,
        Err(BridgeError::CustomerQuota(
            velmora_bridge::CustomerQuotaRefusal::BucketLimit
        ))
    ));
    assert!(matches!(
        c.bucket_create_once(&last_request, &last).await,
        Ok(OnceOutcome::Replay(_))
    ));
    assert_eq!(
        rows(
            &c,
            "SELECT count(*) FROM buckets WHERE owner = 'fixture'",
            &[]
        )
        .await,
        vec![vec![SqlValue::Int(100)]]
    );
    let other = new_bucket(102, "other");
    assert_eq!(
        c.bucket_create_once(&request("other", &other.name), &other)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    let extra = new_bucket(103, "other");
    assert_eq!(
        c.bucket_create_once(&request("other", &extra.name), &extra)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
}

#[tokio::test]
async fn u1_lost_commit_acknowledgements_are_not_guard_refusals() {
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 5).await;
    let name = rows(&c, "SELECT current_schema()::text", &[]).await;
    let [SqlValue::Text(schema)] = name[0].as_slice() else {
        panic!("expected test schema")
    };
    let puts: Vec<_> = (0..C)
        .map(|i| put(&b, &format!("unknown-{i}"), 175 + i))
        .collect();
    let lock_key = c.sql.postgres_lock_key().unwrap();
    let results = join_all(puts.iter().map(|put| async move {
        let socket = pg_commit_fault::DropCommitAck::for_schema(schema);
        let faulted = SqlCatalog::new(PgSql::new(
            socket.clone(),
            socket.clone(),
            PgConfig {
                lock_key,
                ..PgConfig::default()
            },
        ));
        let result = faulted
            .commit_generation(put, None, Recorded::for_test(&put.generation.id))
            .await;
        assert!(
            socket.saw_commit(),
            "test transport never observed a COMMIT acknowledgement"
        );
        result
    }))
    .await;
    for (put, result) in puts.iter().zip(results) {
        assert!(
            matches!(result, Err(BridgeError::Sql(ref error)) if error == "pg: statement failed"),
            "{result:?}"
        );
        let (head, extents) = c
            .live_object(&b.id, &put.generation.key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.id, put.generation.id);
        assert_eq!(extents[0].id, put.extents[0].id);
        assert!(
            !publish(&c, put, None).await,
            "duplicate retry must not republish"
        );
    }
}

#[tokio::test]
async fn s1_stale_etag_refuses_a_higher_generation() {
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 1).await;
    let initial = put(&b, "match", 1);
    let winner = put(&b, "match", 2);
    let later = put(&b, "match", 3);
    assert!(later.generation.id > winner.generation.id);
    assert!(publish(&c, &initial, None).await);
    let condition = Precondition::Etag(initial.generation.etag.clone());
    assert!(publish(&c, &winner, Some(&condition)).await);
    assert!(
        !publish(&c, &later, Some(&condition)).await,
        "higher generation bypassed the stale ETag guard"
    );
    let (head, _) = c.live_object(&b.id, "match").await.unwrap().unwrap();
    assert_eq!(head.id, winner.generation.id);
}

#[tokio::test]
async fn s1_conditional_put_has_no_wrong_outcomes_at_eight_contenders() {
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 1).await;
    for (case, key) in ["new", "match", "missing", "mixed"].into_iter().enumerate() {
        let base = 10 + u8::try_from(case).unwrap() * 10;
        let initial = put(&b, key, base);
        if matches!(key, "match" | "mixed") {
            assert!(publish(&c, &initial, None).await);
        }
        let guard = if key == "new" {
            Precondition::Absent
        } else {
            Precondition::Etag(initial.generation.etag.clone())
        };
        let writes: Vec<_> = (1..=C)
            .map(|i| {
                let offset = if key == "mixed" { C + 1 - i } else { i };
                put(&b, key, base + offset)
            })
            .collect();
        let outcomes = join_all(writes.iter().enumerate().map(|(i, put)| {
            let cond = if key == "mixed" && i == 0 {
                None
            } else {
                Some(&guard)
            };
            publish(&c, put, cond)
        }))
        .await;
        let successes: Vec<_> = writes
            .iter()
            .zip(outcomes)
            .filter_map(|(put, applied)| applied.then_some(&put.generation.id))
            .collect();
        let current = c.live_object(&b.id, key).await.unwrap();
        if key == "missing" {
            assert!(successes.is_empty() && current.is_none());
        } else if key == "mixed" {
            assert!(matches!(successes.len(), 1 | 2), "{key}: {successes:?}");
            assert_eq!(successes[0], &writes[0].generation.id);
            assert_eq!(current.unwrap().0.id, writes[0].generation.id);
        } else {
            assert_eq!(successes.len(), 1, "{key}: {successes:?}");
            assert_eq!(&current.unwrap().0.id, successes[0]);
        }
        let key_bind = [SqlValue::Text(key.into())];
        let committed = successes.len() + usize::from(matches!(key, "match" | "mixed"));
        let actual = rows(
            &c,
            "SELECT count(*) FROM generations WHERE key = ?1",
            &key_bind,
        )
        .await;
        assert_eq!(actual, vec![vec![SqlValue::Int(committed as i64)]]);
        let missing_refs = rows(
            &c,
            "SELECT count(*) FROM generations g WHERE g.key = ?1 AND NOT EXISTS (\
             SELECT 1 FROM generation_extents ge JOIN outbox o ON o.extent_id = ge.extent_id \
             WHERE ge.generation_id = g.id AND o.generation_id = g.id)",
            &key_bind,
        )
        .await;
        assert_eq!(missing_refs, vec![vec![SqlValue::Int(0)]]);
    }
}

#[tokio::test]
async fn s2_eight_takeover_contenders_leave_one_owner_and_fence_stale_writes() {
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 3).await;
    let p = put(&b, "lease", 50);
    assert!(publish(&c, &p, None).await);
    let at = p.now;
    let lease = c
        .claim(
            &p.extents[0].id,
            &p.generation.id,
            OutboxStage::Post,
            "original",
            at,
        )
        .await
        .unwrap()
        .unwrap();
    let later = at.plus_ms(600_001);
    let contenders: Vec<_> = (0..C).map(|i| format!("contender-{i}")).collect();
    let claims = join_all(contenders.iter().map(|name| {
        c.claim(
            &lease.extent,
            &lease.generation,
            OutboxStage::Post,
            name,
            later,
        )
    }))
    .await;
    let winners: Vec<_> = claims
        .into_iter()
        .filter_map(|claim| claim.unwrap())
        .collect();
    assert_eq!(winners.len(), 1);
    assert!(winners[0].token > lease.token);

    let bound = [SqlValue::Text(lease.extent.as_str().into())];
    let snapshot = "SELECT lease_token, lease_owner, lease_until, next_at, stage, cursor FROM outbox WHERE extent_id = ?1";
    let before = rows(&c, snapshot, &bound).await;
    let cipher_size = p.extents[0].cipher_size;
    let (packed, articles) = velmora_bridge::plan::plan_seeded(
        &mut velmora::rng::SystemRng,
        NOW.0 / 1000,
        &["alt.binaries.test"],
        &lease.extent,
        cipher_size,
        |_| Some([0; 32]),
    )
    .unwrap();
    assert!(!c.renew(&lease, later).await.unwrap());
    assert!(!c
        .advance(&lease, OutboxStage::Verify, later, later)
        .await
        .unwrap());
    assert!(!c
        .fail(&lease, FailClass::Internal, later, later)
        .await
        .unwrap());
    assert!(!c.defer(&lease, later, later).await.unwrap());
    assert!(!c.defer_at(&lease, 1, later, later).await.unwrap());
    assert!(!c.set_cursor(&lease, 1, later).await.unwrap());
    assert!(c.plan_articles(&lease, &articles).await.unwrap().is_none());
    assert!(c
        .plan_packed(&lease, cipher_size, &packed, None)
        .await
        .unwrap()
        .is_none());
    assert!(!c.mark_posted(&lease, 0, "p1", later).await.unwrap());
    assert!(!c
        .mark_posted_many(&lease, &[(0, "p1")], later)
        .await
        .unwrap());
    assert!(!c.mark_reposted_many(&lease, &[0], later).await.unwrap());
    assert_eq!(
        c.renew_all(&lease, &[], later).await.unwrap(),
        (false, vec![])
    );
    assert_eq!(rows(&c, snapshot, &bound).await, before);
    assert!(c.articles(&lease.extent).await.unwrap().is_empty());
    let owner = &winners[0];
    assert!(c.plan_articles(owner, &articles).await.unwrap().is_some());
    for article in &articles {
        assert!(c
            .mark_posted(owner, article.idx, "p1", later)
            .await
            .unwrap());
    }
    assert!(c
        .advance(owner, OutboxStage::Verify, later, later)
        .await
        .unwrap());
    let claim = |stage, time, who: &'static str| {
        c.claim(&lease.extent, &lease.generation, stage, who, time)
    };
    let stale_verify = claim(OutboxStage::Verify, later, "verifier-old")
        .await
        .unwrap()
        .unwrap();
    let t2 = later.plus_ms(600_001);
    let pass = |at, backbone: &str| VerificationRow {
        extent_id: lease.extent.clone(),
        backbone: backbone.into(),
        provider_id: "p1".into(),
        verified_at: at,
        plan_rev: 1,
        articles_ok: articles.len() as u32,
        articles_total: articles.len() as u32,
        result: VerifyResult::Ok,
        kind: VerifyKind::Body,
    };
    assert!(matches!(
        c.record_verification(&stale_verify, &pass(t2, "bb")).await,
        Ok(VerifyRecord::Stored)
    ));
    let verify = claim(OutboxStage::Verify, t2, "verifier-new")
        .await
        .unwrap()
        .unwrap();
    assert!(verify.token > stale_verify.token);
    assert!(matches!(
        c.record_verification(&stale_verify, &pass(t2, "other"))
            .await,
        Ok(VerifyRecord::Fenced)
    ));
    for mode in [None, Some(false), Some(true)] {
        let outcome = c
            .release_at_verify(&stale_verify, 1, &["bb".into()], "[]", t2, mode)
            .await;
        assert!(
            matches!(outcome, Ok(Guard::Lost)),
            "release at verify ({mode:?}): {outcome:?}"
        );
    }
    assert!(c
        .advance(&verify, OutboxStage::Release, t2, t2)
        .await
        .unwrap());
    let stale_release = claim(OutboxStage::Release, t2, "releaser-old")
        .await
        .unwrap()
        .unwrap();
    let t3 = t2.plus_ms(600_001);
    assert!(matches!(
        c.record_verification(&stale_release, &pass(t3, "bb")).await,
        Ok(VerifyRecord::Stored)
    ));
    let release = claim(OutboxStage::Release, t3, "releaser-new")
        .await
        .unwrap()
        .unwrap();
    assert!(release.token > stale_release.token);
    let before = rows(&c, snapshot, &bound).await;
    let outcome = c
        .begin_release(&stale_release, 1, &["bb".into()], "[]", t3)
        .await;
    assert!(
        matches!(outcome, Ok(Guard::Lost)),
        "begin release: {outcome:?}"
    );
    for need_full in [false, true] {
        let outcome = c
            .begin_release_light(&stale_release, 1, &["bb".into()], "[]", t3, need_full)
            .await;
        assert!(
            matches!(outcome, Ok(Guard::Lost)),
            "begin light release ({need_full}): {outcome:?}"
        );
    }
    let outcome = c.begin_release(&release, 1, &["bb".into()], "[]", t3).await;
    assert!(
        matches!(outcome, Ok(Guard::Lost)),
        "current holder cannot release using the previous holder's pass: {outcome:?}"
    );
    assert_eq!(rows(&c, snapshot, &bound).await, before);

    let t4 = t3.plus_ms(1);
    assert!(matches!(
        c.record_verification(&release, &pass(t4, "bb")).await,
        Ok(VerifyRecord::Stored)
    ));
    assert!(matches!(
        c.begin_release(&release, 1, &["bb".into()], "[]", t4).await,
        Ok(Guard::Applied(()))
    ));
    let state = "SELECT safety_state FROM extents WHERE id = ?1";
    let releasing = vec![vec![SqlValue::Text("releasing".into())]];
    assert_eq!(rows(&c, state, &bound).await, releasing);
    assert!(
        matches!(c.finish_release(&stale_release, t4).await, Ok(false)),
        "stale finish changed a releasing extent"
    );
    assert!(
        matches!(c.reopen_release(&stale_release, t4).await, Ok(false)),
        "stale reopen changed a releasing extent"
    );
    assert_eq!(rows(&c, state, &bound).await, releasing);
}

#[tokio::test]
async fn s3_complete_abort_and_replacement_leave_a_consistent_upload() {
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 2).await;
    for i in 0..C {
        let id = UploadId::mint([i; 16]);
        let key = format!("upload-{i}");
        let t = UploadTarget {
            bucket: &b.id,
            key: &key,
            id: &id,
        };
        c.create_upload(&UploadRow {
            id: id.clone(),
            bucket_id: b.id.clone(),
            key: key.clone(),
            content_json: "{}".into(),
            user_meta_json: "{}".into(),
            state: UploadState::Open,
            revision: 0,
            completed_generation_id: None,
            complete_digest: None,
            result_etag: None,
            result_checksum_json: None,
            sha256_composite: false,
            initiated_at: NOW,
        })
        .await
        .unwrap();
        let old = extent(&b, 70 + i);
        let part = |row: &ExtentRow| UploadPartRow {
            upload_id: id.clone(),
            part_number: 1,
            extent_id: row.id.clone(),
            size: 5,
            etag: "\"part\"".into(),
            uploaded_at: NOW,
            checksum_sha256: None,
            checksum_other: None,
        };
        assert_eq!(
            c.put_upload_part(&t, &part(&old), &old, NOW).await.unwrap(),
            Guard::Applied(())
        );
        let commit = CompleteUpload {
            headers_sent: false,
            generation: generation(&b, &key, 70 + i),
            placements: vec![ExtentPlacement {
                extent_id: old.id.clone(),
                seq: 0,
                plain_offset: 0,
            }],
            now: NOW,
        };
        let replacements: Vec<_> = (0..C - 2)
            .map(|n| {
                let row = extent(&b, 100 + i * C + n);
                (part(&row), row)
            })
            .collect();
        let (done, aborted, replaced) = tokio::join!(
            c.complete_upload(
                &t,
                1,
                &[42; 32],
                &commit,
                None,
                Recorded::for_test(&commit.generation.id)
            ),
            c.abort_upload(&t, NOW),
            join_all(
                replacements
                    .iter()
                    .map(|(part, row)| c.put_upload_part(&t, part, row, NOW))
            ),
        );
        let head = c.live_object(&b.id, &key).await.unwrap();
        let (upload, _) = c
            .upload(&t)
            .await
            .unwrap()
            .expect("persisted upload receipt");
        match done.unwrap() {
            PublishOutcome::Applied => {
                assert_eq!(upload.state, UploadState::Completed);
                assert_eq!(
                    upload.completed_generation_id.as_ref(),
                    Some(&commit.generation.id)
                );
                assert_eq!(aborted.unwrap(), Guard::Lost);
                assert!(replaced
                    .into_iter()
                    .all(|result| result.unwrap() == Guard::Lost));
                let (head, extents) = head.unwrap();
                assert_eq!(head.id, commit.generation.id);
                assert_eq!(extents.len(), 1);
                assert_eq!(extents[0].id, old.id);
                assert_eq!(extents[0].safety_state, SafetyState::Held);
            }
            PublishOutcome::Refused(_) => {
                assert_eq!(upload.state, UploadState::Aborted);
                assert!(upload.completed_generation_id.is_none());
                assert_eq!(aborted.unwrap(), Guard::Applied(()));
                for result in replaced {
                    let _ = result.unwrap();
                }
                assert!(head.is_none());
            }
            other => panic!("unexpected unknown outcome: {other:?}"),
        }
    }
}

#[tokio::test]
async fn bucket_delete_and_put_cannot_both_succeed() {
    let Some(c) = catalogue() else { return };
    let mut buckets = Vec::new();
    for i in 0..C {
        buckets.push(bucket(&c, 100 + i).await);
    }
    for (batch, group) in buckets.chunks(usize::from(C / 2)).enumerate() {
        join_all(group.iter().enumerate().map(|(i, b)| {
            let c = &c;
            async move {
                let put = put(b, "key", 100 + batch as u8 * (C / 2) + i as u8);
                let (deleted, outcome) = tokio::join!(
                    c.delete_bucket(b),
                    c.commit_generation(&put, None, Recorded::for_test(&put.generation.id)),
                );
                let deleted = deleted.unwrap() == Guard::Applied(());
                let stored = match outcome {
                    Ok(PublishOutcome::Applied) => true,
                    Ok(PublishOutcome::Refused(_)) => false,
                    Err(BridgeError::Sql(error)) if error == "pg: constraint violation" => false,
                    other => panic!("unexpected concurrent PUT result: {other:?}"),
                };
                assert_ne!(deleted, stored);
                assert_eq!(c.bucket_by_name(&b.name).await.unwrap().is_some(), stored);
                assert_eq!(c.live_object(&b.id, "key").await.unwrap().is_some(), stored);
            }
        }))
        .await;
    }
}

async fn stage_replay_orphan(c: &SqlCatalog<TestSql>, b: &Bucket) -> (ExtentId, GcRow) {
    use velmora_bridge::replay::ReplayExtent;
    let source = extent(b, 200);
    let stranded = c
        .sql
        .in_replay(c.replay_extents(
            UnixMs(0),
            b,
            &[ReplayExtent {
                row: source.clone(),
                plan: None,
                packed: None,
                parity: None,
                safety_present: true,
            }],
            NOW,
        ))
        .await
        .unwrap();
    assert!(stranded.is_empty());
    let inserted = rows(
        c,
        "INSERT INTO gc(extent_id, action, due_at) VALUES (?1, 'delete_safety', ?2) RETURNING id",
        &[
            SqlValue::Text(source.id.as_str().into()),
            SqlValue::Int(NOW.0),
        ],
    )
    .await;
    let [SqlValue::Int(id)] = inserted[0].as_slice() else {
        panic!("expected GC row ID")
    };
    let gc = GcRow {
        id: *id,
        extent_id: source.id.clone(),
        action: GcAction::DeleteSafety,
        due_at: NOW,
        done_at: None,
    };
    (source.id, gc)
}

#[tokio::test]
async fn replay_marker_refuses_orphan_claims_in_both_orders() {
    use velmora_bridge::replay::ReplayPublish;
    for (started_before_cutoff, replay_first) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let c = SqlCatalog::new(TestSql::with_schema().unwrap());
        let b = bucket(&c, 4).await;
        let (extent_id, gc) = stage_replay_orphan(&c, &b).await;
        let now = NOW.plus_ms(32 * 86_400_000);
        let cutoff = NOW.plus_ms(1);
        let started_at = if started_before_cutoff { NOW } else { now };
        let mark = c
            .restore_begin(NOW, started_at)
            .await
            .unwrap()
            .expect("restore starts");
        assert_eq!(mark < cutoff, started_before_cutoff);
        assert!(c.restore_pending().await.unwrap());
        let gen = generation(&b, "replay", 200);
        let placements = [ExtentPlacement {
            extent_id: extent_id.clone(),
            seq: 0,
            plain_offset: 0,
        }];
        let gc = [gc];
        let claim = || c.gc_orphan_claim(&gc, now, cutoff);
        let replay = || c.replay_publish(mark, &gen, &placements, now);
        let ((claimed, status), published) = if replay_first {
            let published = replay().await;
            (claim().await, published)
        } else {
            let claimed = claim().await;
            (claimed, replay().await)
        };
        status.unwrap();
        let case =
            format!("started_before_cutoff={started_before_cutoff}, replay_first={replay_first}");
        assert_eq!(claimed, [false], "{case}");
        assert_eq!(published.unwrap(), ReplayPublish::Published, "{case}");
        let (head, extents) = c.live_object(&b.id, &gen.key).await.unwrap().unwrap();
        assert_eq!(head.id, gen.id);
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].id, extent_id);
        assert_eq!(extents[0].safety_state, SafetyState::Held);
    }
}

#[tokio::test]
async fn without_the_replay_marker_an_earlier_claim_can_leave_a_damaged_object() {
    use velmora_bridge::replay::ReplayPublish;
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 4).await;
    let (extent_id, gc) = stage_replay_orphan(&c, &b).await;
    assert!(!c.restore_pending().await.unwrap());
    let now = NOW.plus_ms(32 * 86_400_000);
    let (claimed, status) = c.gc_orphan_claim(&[gc], now, NOW.plus_ms(1)).await;
    status.unwrap();
    assert_eq!(claimed, [true]);
    let gen = generation(&b, "replay", 200);
    let placements = [ExtentPlacement {
        extent_id: extent_id.clone(),
        seq: 0,
        plain_offset: 0,
    }];
    assert_eq!(
        c.sql
            .in_replay(c.replay_publish(UnixMs(0), &gen, &placements, now))
            .await
            .unwrap(),
        ReplayPublish::Published
    );
    let (head, extents) = c.live_object(&b.id, &gen.key).await.unwrap().unwrap();
    assert_eq!(head.id, gen.id);
    assert_eq!(extents.len(), 1);
    assert_eq!(extents[0].id, extent_id);
    assert_eq!(extents[0].safety_state, SafetyState::Deleted);
    assert_eq!(c.replay_damaged(10).await.unwrap(), (1, vec![gen.id]));
    assert_eq!(c.replay_unchecked().await.unwrap(), 1);
    let page = c.replay_unchecked_page("", 10).await.unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, extent_id);
    let rest = c.replay_unchecked_page(extent_id.as_str(), 10).await;
    assert_eq!(rest.unwrap(), []);
    let asked = [extent_id.as_str().to_owned(), "not-an-extent".to_owned()];
    assert_eq!(c.replay_unchecked_among(&asked).await.unwrap(), page);
    let other = c.replay_unchecked_among(&asked[1..]).await;
    assert_eq!(other.unwrap(), []);
    let file = velmora_bridge::replay::RecordRef {
        id: head.id.as_str().to_owned(),
        bucket: b.name,
        key: gen.key,
    };
    let files = c.extent_files(&extent_id, 10).await;
    assert_eq!(files.unwrap(), (1, vec![file]));
}

#[tokio::test]
async fn orphan_scan_claim_and_finish_persist_the_gc_decision() {
    use velmora_bridge::replay::ReplayExtent;
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 6).await;
    let source = extent(&b, 223);
    let prepared = c
        .sql
        .in_replay(c.replay_extents(
            UnixMs(0),
            &b,
            &[ReplayExtent {
                row: source.clone(),
                plan: None,
                packed: None,
                parity: None,
                safety_present: true,
            }],
            NOW,
        ))
        .await
        .unwrap();
    assert!(prepared.is_empty());
    let id = SqlValue::Text(source.id.as_str().into());
    c.sql
        .fixture_exec(
            "INSERT INTO gc(extent_id,action,due_at) VALUES (?1,'delete_safety',?2)",
            &[id.clone(), SqlValue::Int(NOW.0)],
        )
        .await
        .unwrap();
    let now = NOW.plus_ms(32 * 86_400_000);
    let cutoff = NOW.plus_ms(1);
    assert!(c.gc_orphans_due(now).await.unwrap());
    let due = c.gc_orphans(now, cutoff, 2, 2).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].extent_id, source.id);
    let (claimed, result) = c.gc_orphan_claim(&due, now, cutoff).await;
    result.unwrap();
    assert_eq!(claimed, [true]);
    c.gc_orphan_done(due[0].id, now).await.unwrap();
    let done = rows(&c, "SELECT done_at FROM gc WHERE extent_id = ?1", &[id]).await;
    assert_eq!(done, [vec![SqlValue::Int(now.0)]]);
}

#[tokio::test]
async fn catalogue_reads_report_live_heads_and_health_and_clean_stale_selftests() {
    if !TestSql::postgres_selected() {
        return;
    }
    let c = SqlCatalog::new(TestSql::with_schema_unarmed().unwrap());
    assert!(!c.usage_counters().await.unwrap().seeded);
    let b = bucket(&c, 7).await;
    let p = put(&b, "found", 224);
    assert!(publish(&c, &p, None).await);
    let heads = c
        .key_heads(&b.id, &["missing", "found", "missing"])
        .await
        .unwrap();
    assert_eq!(
        heads
            .iter()
            .map(|head| head.live.as_ref())
            .collect::<Vec<_>>(),
        [None, Some(&p.generation.id), None]
    );
    let (found, generation) = c
        .generation_by_id(&b.id, &p.generation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((found.id, generation.id), (b.id, p.generation.id));
    let hot = c.hot_stats().await.unwrap();
    assert_eq!((hot.pinned_bytes, hot.pinned_extents), (69, 1));
    assert_eq!(
        c.outbox_stats().await.unwrap().by_stage,
        [(OutboxStage::Post, 1)]
    );
    c.provider_failed("fixture-provider", ProviderFault::LoginRefused, NOW)
        .await
        .unwrap();
    assert!(c
        .providers_to_probe(NOW, NOW.plus_ms(-1), NOW.plus_ms(-1))
        .await
        .unwrap()
        .is_empty());
    let tomorrow = NOW.plus_secs(86_400);
    assert_eq!(
        c.providers_to_probe(tomorrow, tomorrow, tomorrow)
            .await
            .unwrap(),
        ["fixture-provider"]
    );

    c.sql
        .fixture_exec(
            "INSERT INTO meta(k,v) VALUES ('guard_selftest_marker',1)",
            &[],
        )
        .await
        .unwrap();
    assert!(!c.guard_selftest().await.unwrap());
    assert!(c.guard_selftest().await.unwrap());
}

#[tokio::test]
async fn replay_closes_the_posting_pipeline_when_safety_is_absent() {
    use velmora_bridge::replay::ReplayExtent;
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 8).await;
    for (key, seed, packed) in [("packed", 225, true), ("rows", 226, false)] {
        let p = put(&b, key, seed);
        assert!(publish(&c, &p, None).await);
        let row = p.extents[0].clone();
        let (encoded, articles) = velmora_bridge::plan::plan_seeded(
            &mut velmora::rng::SystemRng,
            NOW.0 / 1000,
            &["alt.binaries.test"],
            &row.id,
            row.cipher_size,
            |_| Some([0; 32]),
        )
        .unwrap();
        let replay = ReplayExtent {
            row: row.clone(),
            plan: (!packed).then_some(articles),
            packed: packed.then_some(encoded),
            parity: None,
            safety_present: false,
        };
        assert!(c
            .sql
            .in_replay(c.replay_extents(UnixMs(0), &b, &[replay], p.now))
            .await
            .unwrap()
            .is_empty());
        let (head, extents) = c.live_object(&b.id, key).await.unwrap().unwrap();
        assert_eq!(head.id, p.generation.id);
        assert_eq!(extents[0].safety_state, SafetyState::Deleted);
        if !packed {
            let posted = c.articles(&row.id).await.unwrap();
            assert!(
                !posted.is_empty()
                    && posted
                        .iter()
                        .all(|article| article.state == ArticleState::Posted)
            );
        }
    }
    assert_eq!(
        c.outbox_stats().await.unwrap().by_stage,
        [(OutboxStage::Done, 2)]
    );
}

#[tokio::test]
async fn orphan_claim_recognizes_the_part_of_an_aborted_upload() {
    let Some(c) = catalogue() else { return };
    let b = bucket(&c, 9).await;
    let id = UploadId::mint([11; 16]);
    let key = "aborted";
    let target = UploadTarget {
        bucket: &b.id,
        key,
        id: &id,
    };
    c.create_upload(&UploadRow {
        id: id.clone(),
        bucket_id: b.id.clone(),
        key: key.into(),
        content_json: "{}".into(),
        user_meta_json: "{}".into(),
        state: UploadState::Open,
        revision: 0,
        completed_generation_id: None,
        complete_digest: None,
        result_etag: None,
        result_checksum_json: None,
        sha256_composite: false,
        initiated_at: NOW,
    })
    .await
    .unwrap();
    let x = extent(&b, 227);
    let part = UploadPartRow {
        upload_id: id.clone(),
        part_number: 1,
        extent_id: x.id.clone(),
        size: x.plain_size,
        etag: "\"part\"".into(),
        uploaded_at: NOW,
        checksum_sha256: None,
        checksum_other: None,
    };
    assert_eq!(
        c.put_upload_part(&target, &part, &x, NOW).await.unwrap(),
        Guard::Applied(())
    );
    assert_eq!(
        c.abort_upload(&target, NOW).await.unwrap(),
        Guard::Applied(())
    );
    let now = NOW.plus_ms(32 * 86_400_000);
    let cutoff = NOW.plus_ms(1);
    let due = c.gc_orphans(now, cutoff, 10, 10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].extent_id, x.id);
    let (claimed, result) = c.gc_orphan_claim(&due, now, cutoff).await;
    result.unwrap();
    assert_eq!(claimed, [true]);
    c.gc_orphan_done(due[0].id, now).await.unwrap();
}

/// Completes, as far as a delete can tell, an upload that left `put`.
async fn completed_by(c: &SqlCatalog<TestSql>, put: &CommitGeneration, seed: u8) -> CompletedCopy {
    let upload = UploadId::mint([seed; 16]);
    let g = &put.generation;
    c.sql
        .fixture_exec(
            "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, \
               initiated_at, completed_generation_id) \
             VALUES (?1, ?2, ?3, '{}', '{}', 'completed', 1, ?4)",
            &[upload.as_str(), g.bucket_id.as_str(), &g.key, g.id.as_str()]
                .map(|v| SqlValue::Text(v.into())),
        )
        .await
        .unwrap();
    CompletedCopy {
        bucket: g.bucket_id.clone(),
        key: g.key.clone(),
        upload,
    }
}

fn move_of(put: &CommitGeneration, copy: &CompletedCopy) -> GenerationDelete {
    GenerationDelete {
        bucket: put.generation.bucket_id.clone(),
        key: put.generation.key.clone(),
        generation: put.generation.id.clone(),
        copy: Some(copy.clone()),
    }
}

/// Eight files in two buckets, each vouched for by the next one, deleted
/// at once: judged on a view of its own, every delete would pass.
#[tokio::test]
async fn s5_moves_that_vouch_for_each_other_never_delete_the_last_copy() {
    let Some(c) = catalogue() else { return };
    let buckets = [bucket(&c, 1).await, bucket(&c, 2).await];
    for round in 0..8u8 {
        for ring in [2u8, C] {
            let base = 1 + round * 20 + if ring == C { 2 } else { 0 };
            let mut puts = Vec::new();
            let mut copies = Vec::new();
            for i in 0..ring {
                let key = format!("ring-{ring}-{round}-{i}");
                let put = put(&buckets[usize::from(i % 2)], &key, base + i);
                assert!(publish(&c, &put, None).await);
                copies.push(completed_by(&c, &put, base + i).await);
                puts.push(put);
            }
            copies.rotate_left(1);
            let now = NOW.plus_ms(10_000);
            let results = join_all(
                puts.iter()
                    .zip(&copies)
                    .enumerate()
                    .map(|(i, (put, copy))| {
                        let c = &c;
                        async move {
                            let before = GenerationId::mint(now, [i as u8 + 1; 8]);
                            let delete = move_of(put, copy);
                            c.delete_generation(&delete, &before, now).await.unwrap()
                        }
                    }),
            )
            .await;
            let mut left = 0;
            for (put, deleted) in puts.iter().zip(&results) {
                let g = &put.generation;
                let live = c.live_object(&g.bucket_id, &g.key).await.unwrap();
                assert_eq!(live.is_none(), *deleted, "{}", g.key);
                left += usize::from(live.is_some());
            }
            assert!(left > 0, "round {round}: every copy of {ring} is gone");
            assert!(left < puts.len(), "round {round}: no move went through");
        }
    }
}

#[tokio::test]
async fn s5_a_move_and_the_writes_of_both_its_keys_have_one_order() {
    let Some(c) = catalogue() else { return };
    let buckets = [bucket(&c, 1).await, bucket(&c, 2).await];
    let mut refused = [0; 2];
    for round in 0..16u8 {
        let base = 1 + round * 8;
        let source = put(&buckets[0], &format!("from-{round}"), base);
        let copied = put(&buckets[1], &format!("to-{round}"), base + 1);
        assert!(publish(&c, &source, None).await && publish(&c, &copied, None).await);
        let copy = completed_by(&c, &copied, base).await;
        // The same bytes again, on the source or on the copy.
        let side = usize::from(round % 2);
        let mut rewrite = put(
            &buckets[side],
            [&source, &copied][side].generation.key.as_str(),
            base + 2,
        );
        rewrite.generation.etag = [&source, &copied][side].generation.etag.clone();
        let now = NOW.plus_ms(10_000);
        let delete = move_of(&source, &copy);
        let deletes = join_all((0..C - 1).map(|i| {
            let (c, delete) = (&c, &delete);
            async move {
                let before = GenerationId::mint(now, [i + 1; 8]);
                c.delete_generation(delete, &before, now).await.unwrap()
            }
        }));
        let (deleted, rewritten) = tokio::join!(deletes, publish(&c, &rewrite, None));
        let deleted = deleted.iter().filter(|d| **d).count();
        assert!(deleted <= 1, "round {round}: deleted {deleted} times");
        refused[side] += usize::from(deleted == 0);

        let g = &source.generation;
        let live = c.live_object(&g.bucket_id, &g.key).await.unwrap();
        let live = live.map(|(g, _)| g.id);
        let state = c.generation_delete_state(&delete).await.unwrap();
        assert_eq!(state.deleted.is_some(), deleted == 1, "round {round}");
        assert_eq!(state.live, live, "round {round}");
        match (side, deleted) {
            // A rewrite of the source outlives the move, or was refused
            // because it sorts below the delete.
            (0, 1) => assert!(live.is_none() && !rewritten, "round {round}"),
            (0, _) => assert_eq!(live.as_ref(), Some(&rewrite.generation.id)),
            (_, 1) => assert!(live.is_none(), "round {round}"),
            (_, _) => {
                assert_eq!(live.as_ref(), Some(&source.generation.id));
                assert!(rewritten && !state.copied, "round {round}");
            }
        }
        assert_eq!(state.unrecorded, deleted == 1, "round {round}");
    }
    println!(
        "refused by a rewrite of the source {}, of the copy {}",
        refused[0], refused[1]
    );
}
