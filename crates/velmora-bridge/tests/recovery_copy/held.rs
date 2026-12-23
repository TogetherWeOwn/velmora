use super::*;

const HOUR: i64 = 60 * 60 * 1000;
const SIX_HOURS: i64 = 6 * HOUR;
const QUOTA: usize = JOB_COPIES / 4;

fn held(key: &str) -> (String, u32) {
    let minted_ms = i64::from_str_radix(&key["m/g_".len()..][..13], 16).unwrap();
    (format!("h:{key}"), (minted_ms / 1000).try_into().unwrap())
}

async fn save_held(w: &World, entries: impl IntoIterator<Item = (String, u32)>) {
    let map: BTreeMap<_, _> = entries.into_iter().collect();
    w.raw(SWEEP_KEY, serde_json::to_vec(&map).unwrap()).await;
}

async fn held_map(w: &World) -> BTreeMap<String, u32> {
    let text = known(w).await;
    if text.is_empty() {
        BTreeMap::new()
    } else {
        serde_json::from_str(&text).unwrap()
    }
}

async fn rest(w: &World, at: UnixMs) {
    w.clock.set(at);
    w.raw(STORE_KEY, w.remote.place().into_bytes()).await;
    w.raw(WALKED_KEY, at.0.to_string().into_bytes()).await;
    w.raw(
        SWEPT_KEY,
        (at.0 - PASS_INTERVAL_MS).to_string().into_bytes(),
    )
    .await;
}

async fn pass(w: &World, at: UnixMs) {
    pass_with(w, at, &w.copier()).await;
}

async fn pass_with<B: BlobStore>(
    w: &World,
    at: UnixMs,
    copier: &Copier<'_, B, TestKek, FixedClock, &'static FakeE2>,
) {
    let mut cursor = String::new();
    for _ in 0..10 {
        let (outcome, report) = copier.run_job_report(&w.jobs, at, &cursor).await;
        assert_eq!((outcome, report.error), (JobOutcome::Ack, None));
        let jobs = w.jobs.take();
        if jobs.is_empty() {
            return;
        }
        assert_eq!(jobs.len(), 1);
        let Job::RecoveryCopy { cursor: next, .. } = &jobs[0].job else {
            panic!("unexpected successor");
        };
        cursor.clone_from(next);
    }
    panic!("pass did not end");
}

#[tokio::test(flavor = "current_thread")]
async fn held_generation_is_retried_next_pass_after_leaving_the_fresh_window() {
    let w = World::with_parallel_fresh(true);
    let key = generation(FRESH_MS - PASS_INTERVAL_MS + 1, "_held");
    w.generation(&key, &["x_held"]).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    pass(&w, now).await;
    assert!(w.e2.get(&key).is_none());
    let (held_key, stamped) = held(&key);
    assert_eq!(held_map(&w).await.get(&held_key), Some(&stamped));
    assert_eq!(time_at(&w, WANT_KEY).await, None);

    let plan = "m/art/x_held";
    w.posted("x_held").await;
    let next = UnixMs(NOW + PASS_INTERVAL_MS);
    w.clock.set(next);
    pass(&w, next).await;
    assert!(put_at(w.e2, plan).unwrap() < put_at(w.e2, &key).unwrap());
    assert!(!held_map(&w).await.contains_key(&held_key));
}

#[tokio::test(flavor = "current_thread")]
async fn held_generation_waits_over_there_without_reading_the_safety_bucket() {
    let w = World::with_parallel_fresh(true);
    let key = generation(FRESH_MS - PASS_INTERVAL_MS + 1, "_wait");
    w.generation(&key, &["x_wait"]).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    pass(&w, now).await;
    let map = held_map(&w).await;
    assert!(map.contains_key(&held(&key).0));
    assert_eq!(map.get(&format!("w:{key}\nm/art/x_wait")), Some(&0));

    for k in 1..=8 {
        let at = UnixMs(NOW + k * PASS_INTERVAL_MS);
        rest(&w, at).await;
        let reads = Reads(&w.safety, RefCell::default());
        let copier = Copier {
            safety: &reads,
            kek: &w.kek,
            clock: &w.clock,
            remote: &w.remote,
            maintenance: Maintenance::Off,
        };
        let (mut cursor, mut waits) = (String::new(), 0);
        loop {
            let (outcome, report) = copier.run_job_report(&w.jobs, at, &cursor).await;
            assert_eq!((outcome, report.error), (JobOutcome::Ack, None));
            waits += report.timing.plan_waits;
            match w.jobs.take().pop().map(|queued| queued.job) {
                Some(Job::RecoveryCopy { cursor: next, .. }) => cursor = next,
                Some(other) => panic!("{other:?}"),
                None => break,
            }
        }
        assert_eq!(waits, 1, "pass {k}");
        assert_eq!(reads.of("m/"), Vec::<String>::new(), "pass {k}");
        assert!(w.e2.get(&key).is_none());
    }

    w.posted("x_wait").await;
    let at = UnixMs(NOW + 9 * PASS_INTERVAL_MS);
    rest(&w, at).await;
    pass(&w, at).await;
    let plan = put_at(w.e2, "m/art/x_wait").unwrap();
    assert!(plan < put_at(w.e2, &key).unwrap());
    let map = held_map(&w).await;
    assert!(map.keys().all(|entry| !entry.contains(&key)), "{map:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn destination_change_rechecks_held_prefix_before_publishing() {
    for other_tag in [false, true] {
        let w = World::with_parallel_fresh(true);
        let key = generation(FRESH_MS - PASS_INTERVAL_MS + 1, "_destination");
        let first = "m/art/x_bound_a";
        let second = "m/art/x_bound_b";
        w.generation(&key, &["x_bound_a", "x_bound_b"]).await;
        w.record(first, b"first plan").await;
        let now = UnixMs(NOW);
        rest(&w, now).await;
        pass(&w, now).await;
        assert!(w.e2.get(first).is_some() && w.e2.get(&key).is_none());
        let mut previous = held_map(&w).await;
        assert_eq!(previous.get(&format!("w:{key}\n{second}")), Some(&1));
        assert!(previous.contains_key(&held(&key).0));

        previous.retain(|entry, _| !entry.starts_with("d:"));
        if other_tag {
            previous.insert("d:0000000000000000".into(), 0);
        }
        save_held(&w, previous).await;
        w.e2.objects.borrow_mut().remove(first);
        w.e2.log.borrow_mut().clear();
        w.record(second, b"second plan").await;
        let next = UnixMs(NOW + PASS_INTERVAL_MS);
        w.clock.set(next);
        pass(&w, next).await;
        let published = put_at(w.e2, &key).expect("held generation was retried");
        assert!(put_at(w.e2, first).is_some_and(|at| at < published));
        assert!(put_at(w.e2, second).is_some_and(|at| at < published));
        let marker = held_map(&w).await;
        assert_eq!(
            marker,
            BTreeMap::from([(format!("d:{}", w.remote.place()), 0)])
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn destination_cursor_prefix_is_trusted_only_at_its_destination_in_strict_mode() {
    for (parallel, tagged, resume) in [
        (true, None, false),
        (true, Some(false), false),
        (true, Some(true), true),
        (false, Some(false), true),
    ] {
        let w = World::with_parallel_fresh(parallel);
        let key = generation(600_000, "_queued");
        let first = "m/art/x_first";
        let bytes = w.record(first, b"first plan").await;
        w.record("m/art/x_last", b"last plan").await;
        w.generation(&key, &["x_first", "x_last"]).await;
        if resume {
            w.e2.set(first, &bytes);
        }
        let now = UnixMs(NOW);
        rest(&w, now).await;
        w.raw(SWEEP_KEY, b"{}".to_vec()).await;
        let copier = Copier {
            safety: &NoRead(&w.safety, SWEEP_KEY, false),
            kek: &w.kek,
            clock: &w.clock,
            remote: &w.remote,
            maintenance: Maintenance::Off,
        };
        let mut cursor = serde_json::json!({"p": "g", "k": "m/g_", "g": key, "n": 1});
        if let Some(matching) = tagged {
            cursor["d"] = if matching {
                w.remote.place()
            } else {
                "0000000000000000".into()
            }
            .into();
        }
        copier.step(now, &cursor.to_string()).await.unwrap();
        assert!(w.e2.get(&key).is_some());
        assert!(
            w.e2.get(first).is_some(),
            "published without a prefix plan: parallel={parallel}, tagged={tagged:?}"
        );
        assert_eq!(asked_for(w.e2, "HEAD", first), if resume { 0 } else { 2 });
    }
}

#[tokio::test(flavor = "current_thread")]
async fn expired_hold_repairs_a_lost_hint_without_starting_an_early_walk() {
    let w = World::with_parallel_fresh(true);
    let key = generation(SIX_HOURS, "_expired");
    let missed_hint = "m/art/x_missed_hint";
    let replaced = "m/art/x_replaced";
    w.generation(&key, &["x_missed_hint", "x_replaced"]).await;
    let expected = w.record(missed_hint, b"plan from a lost hint").await;
    let newer = w.record(replaced, b"plan after a repair").await;
    w.e2.set(replaced, b"plan before it");
    save_held(&w, [held(&key)]).await;
    rest(&w, UnixMs(NOW - WALK_SOON_MS)).await;
    let now = UnixMs(NOW);
    w.clock.set(now);
    no_gap(&w, now).await;

    let (outcome, report) = w.copier().run_job_report(&w.jobs, now, "").await;
    assert_eq!((outcome, report.error), (JobOutcome::Ack, None));
    assert_eq!(report.timing.held_repaired, 1);
    assert_eq!(report.timing.held_walk_requested, 0);
    assert_eq!(w.e2.get(missed_hint), Some(expected));
    assert_eq!(w.e2.get(replaced), Some(newer));
    assert!(put_at(w.e2, missed_hint).unwrap() < put_at(w.e2, &key).unwrap());
    assert!(put_at(w.e2, replaced).unwrap() < put_at(w.e2, &key).unwrap());
    assert!(time_at(&w, WANT_KEY).await.is_none());
    assert!(saved(&w).await.is_none());
    assert!(!held_map(&w).await.contains_key(&held(&key).0));
}

#[tokio::test(flavor = "current_thread")]
async fn expired_hold_without_a_usable_plan_drops_only_after_requesting_the_walk() {
    for (unsaved, absent) in [
        (Some(WANT_KEY), false),
        (None, false),
        (Some(WANT_KEY), true),
        (Some("rc/held-left"), true),
        (None, true),
    ] {
        let w = World::with_parallel_fresh(true);
        let key = generation(SIX_HOURS, "_expired");
        w.generation(&key, &["x_unusable"]).await;
        if !absent {
            w.raw("m/art/x_unusable", b"unreadable".to_vec()).await;
        }
        let (held_key, stamped) = held(&key);
        save_held(&w, [(held_key.clone(), stamped)]).await;
        let now = UnixMs(NOW);
        rest(&w, now).await;
        let source = NoMark(&w.safety, unsaved.unwrap_or("unused"));
        let copier = Copier {
            safety: &source,
            kek: &w.kek,
            clock: &w.clock,
            remote: &w.remote,
            maintenance: Maintenance::Off,
        };
        assert_eq!(
            copier.run_job_report(&w.jobs, now, "").await.0,
            JobOutcome::Ack
        );
        let asked = time_at(&w, WANT_KEY).await.is_some();
        assert_eq!(asked, unsaved != Some(WANT_KEY));
        assert_eq!(
            held_map(&w).await.contains_key(&held_key),
            unsaved.is_some()
        );
        assert!(w.e2.get(&key).is_none());
        if unsaved.is_some() {
            let next = UnixMs(NOW + PASS_INTERVAL_MS);
            rest(&w, next).await;
            pass(&w, next).await;
            assert_eq!(time_at(&w, WANT_KEY).await, Some(next.0.to_string()));
            assert!(!held_map(&w).await.contains_key(&held_key));
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn plans_with_lost_hints_are_all_over_there_by_the_next_early_walk() {
    const SEEN: i64 = 4;
    // The holds expire in pass 0, the recent ones in pass 16. The walk runs in
    // pass 8. In the last case it comes before the plans, and the recent hold
    // has to bring the next one.
    for (expired, recent, written, by) in [
        (2 * QUOTA, 0, 0, 12),
        (1, QUOTA, 0, 12),
        (1, 0, 1, 12),
        (1, 1, 9, 20),
    ] {
        let w = World::with_parallel_fresh(true);
        let (mut holds, mut keys, mut plans) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0..expired + recent {
            let age = if i < expired { SIX_HOURS } else { 2 * HOUR };
            let key = generation(age, &format!("_{i:03}"));
            let ids: Vec<_> = (0..8).map(|n| format!("x_{i:03}_{n}")).collect();
            let named: Vec<_> = ids.iter().map(String::as_str).collect();
            w.generation(&key, &named).await;
            plans.extend(ids.iter().map(|id| format!("m/art/{id}")));
            holds.push(held(&key));
            keys.push(key);
        }
        save_held(&w, holds).await;
        rest(&w, UnixMs(NOW - SEEN * PASS_INTERVAL_MS)).await;

        for i in -SEEN..=by {
            if i == written {
                for plan in &plans {
                    w.record(plan, b"plan from a lost hint").await;
                }
            }
            let at = UnixMs(NOW + i * PASS_INTERVAL_MS);
            w.clock.set(at);
            pass(&w, at).await;
        }
        let left = keys
            .iter()
            .chain(&plans)
            .filter(|key| w.e2.get(key).is_none());
        assert_eq!(
            left.count(),
            0,
            "{expired} expired and {recent} recent holds, plans written in pass {written}"
        );
    }
}

/// No pass can tell that an unrelated plan was replaced, or written late, when
/// its hint is lost: only the walk finds it. So a hold that expires has to bring
/// the walk even when its own plans are all written.
#[tokio::test(flavor = "current_thread")]
async fn every_expired_hold_brings_the_walk_for_plans_whose_hints_were_lost() {
    for own_plan_written in [true, false] {
        for replaced in [true, false] {
            let w = World::with_parallel_fresh(true);
            let key = generation(SIX_HOURS, "_expired");
            w.generation(&key, &["x_own"]).await;
            if own_plan_written {
                w.record("m/art/x_own", b"plan").await;
            }
            save_held(&w, [held(&key)]).await;
            let (other, plan) = (generation(5 * SIX_HOURS, "_other"), "m/art/x_other");
            let copied = w.generation(&other, &["x_other"]).await;
            w.e2.set(&other, &copied);
            if replaced {
                let first = w.record(plan, b"first plan").await;
                w.e2.set(plan, &first);
            }
            let written = w.record(plan, b"plan from a lost hint").await;
            rest(&w, UnixMs(NOW)).await;

            for i in 0..=WALK_SOON_MS / PASS_INTERVAL_MS {
                let at = UnixMs(NOW + i * PASS_INTERVAL_MS);
                w.clock.set(at);
                pass(&w, at).await;
            }
            assert_eq!(
                w.e2.get(plan),
                Some(written),
                "own plan written: {own_plan_written}, other plan replaced: {replaced}"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn held_entries_take_cap_slots_and_overflow_requests_the_walk() {
    let w = World::with_parallel_fresh(true);
    let key = generation(FRESH_MS - PASS_INTERVAL_MS + 1, "_overflow");
    w.generation(&key, &["x_missing"]).await;
    let entries = (0..SWEEP_RECORDS).map(|i| held(&generation(600_000, &format!("_{i:04}"))));
    save_held(&w, entries).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    pass(&w, now).await;
    let saved = held_map(&w).await;
    assert_eq!(saved.len(), SWEEP_RECORDS + 1, "one destination tag");
    assert_eq!(
        saved.keys().filter(|key| key.starts_with("h:")).count(),
        SWEEP_RECORDS
    );
    assert!(!saved.contains_key(&held(&key).0));
    assert_eq!(time_at(&w, WANT_KEY).await, Some(NOW.to_string()));
    assert!(w.e2.get(&key).is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_sweep_ignores_held_markers() {
    let w = World::new();
    let key = generation(FRESH_MS - PASS_INTERVAL_MS + 1, "_legacy");
    w.generation(&key, &["x_missing"]).await;
    let entry = held(&key);
    save_held(&w, [entry.clone()]).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    pass(&w, now).await;
    assert!(
        w.e2.get(&key).is_some(),
        "legacy publication rule is unchanged"
    );
    assert!(!held_map(&w).await.contains_key(&entry.0));
    assert_eq!(time_at(&w, WANT_KEY).await, Some(NOW.to_string()));
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_sweep_does_not_discard_held_markers_if_the_walk_request_fails() {
    let w = World::new();
    let key = generation(FRESH_MS - PASS_INTERVAL_MS + 1, "_rollback");
    w.generation(&key, &["x_missing"]).await;
    let entry = held(&key);
    save_held(&w, [entry.clone()]).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    let copier = Copier {
        safety: &NoMark(&w.safety, WANT_KEY),
        kek: &w.kek,
        clock: &w.clock,
        remote: &w.remote,
        maintenance: Maintenance::Off,
    };
    let (outcome, report) = copier.run_job_report(&w.jobs, now, "").await;
    assert_eq!(
        (outcome, report.error),
        (JobOutcome::Ack, Some(StepError::Mark))
    );
    assert_eq!(held_map(&w).await.get(&entry.0), Some(&entry.1));
}

#[tokio::test(flavor = "current_thread")]
async fn disabled_sweep_hands_off_aged_holds_even_without_fresh_work() {
    for fail in [false, true] {
        let w = World::new();
        let key = generation(FRESH_MS + PASS_INTERVAL_MS, "_aged_only");
        w.generation(&key, &["x_missing"]).await;
        let (marker, stamp) = held(&key);
        save_held(&w, [(marker.clone(), stamp)]).await;
        let now = UnixMs(NOW);
        rest(&w, now).await;
        w.raw(WALKED_KEY, (NOW - WALK_SOON_MS).to_string().into_bytes())
            .await;
        let copier = Copier {
            safety: &NoMark(&w.safety, if fail { WANT_KEY } else { "unused" }),
            kek: &w.kek,
            clock: &w.clock,
            remote: &w.remote,
            maintenance: Maintenance::Off,
        };
        let (outcome, report) = copier.run_job_report(&w.jobs, now, "").await;
        assert_eq!(outcome, JobOutcome::Ack);
        assert!(report.swept);
        assert_eq!(report.error, fail.then_some(StepError::Mark));
        assert_eq!(
            w.safety.gets_under(SWEEP_KEY),
            1,
            "one marker read at the pass boundary"
        );
        assert_eq!(
            time_at(&w, WANT_KEY).await,
            (!fail).then(|| NOW.to_string())
        );
        assert_eq!(held_map(&w).await.contains_key(&marker), fail);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn oversized_held_head_resumes_without_repeating_its_slice_on_redelivery() {
    let w = World::with_parallel_fresh(true);
    let key = generation(FRESH_MS + 1, "_resume");
    let sealed = w.segmented(&key, JOB_COPIES + 40, 64, true).await;
    for (name, bytes) in &sealed.segments {
        w.e2.set(name, bytes);
    }
    let first_plan = format!("m/art/{}", sealed.plain[0].extents[0].id);
    let (marker, stamp) = held(&key);
    save_held(&w, [(marker.clone(), stamp)]).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    pass(&w, now).await;
    assert!(w.e2.get(&key).is_none());
    assert_eq!(held_map(&w).await.get(&key), Some(&(JOB_COPIES as u32 - 1)));
    pass(&w, now).await;
    assert!(
        w.e2.get(&key).is_none(),
        "redelivery must not consume a second held slice"
    );

    let next = UnixMs(NOW + PASS_INTERVAL_MS);
    rest(&w, next).await;
    pass(&w, next).await;
    assert!(w.e2.get(&key).is_some());
    assert!(!held_map(&w).await.contains_key(&marker));
    assert_eq!(
        asked_for(w.e2, "HEAD", &first_plan),
        2,
        "one missing HEAD, one PUT verification"
    );
}

struct ListedSource<'a>(&'a MemBlobStore);

impl BlobStore for ListedSource<'_> {
    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        self.0.get(key, span).await
    }
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.0.put(key, bytes, meta).await
    }
    async fn head(&self, key: &str) -> Result<Option<u64>> {
        self.0.head(key).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(key).await
    }
    async fn delete_record(&self, refused: &recovery::Unpublished) -> Result<()> {
        self.0.delete_record(refused).await
    }
    async fn list(&self, prefix: &str, after: &str, limit: u32) -> Result<Vec<String>> {
        self.0.list(prefix, after, limit).await
    }
    async fn list_entries(&self, prefix: &str, after: &str, limit: u32) -> Result<Vec<BlobEntry>> {
        Ok(self
            .list(prefix, after, limit)
            .await?
            .into_iter()
            .map(|key| {
                let bytes = self.0.stored(&key).unwrap().bytes;
                BlobEntry {
                    key,
                    size: bytes.len() as u64,
                    md5: md5_hex(&bytes),
                }
            })
            .collect())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn held_slice_rotates_with_an_oversized_head_and_leaves_room_for_fresh_work() {
    let w = World::with_parallel_fresh(true);
    let age = FRESH_MS + 1;
    let keys: Vec<_> = (0..SWEEP_RECORDS)
        .map(|i| generation(age, &format!("_{i:04}")))
        .collect();
    let oversized = &keys[10];
    const SEGMENTS: usize = 64;
    let sealed = w.segmented(oversized, SEGMENTS, 1, true).await;
    for (key, bytes) in sealed.segments {
        w.e2.set(&key, &bytes);
    }
    for key in keys.iter().filter(|key| *key != oversized) {
        w.record(key, b"not a generation manifest").await;
    }
    save_held(&w, keys.iter().map(|key| held(key))).await;
    let ops = keys.len() - 1 + 1 + 2 * SEGMENTS;
    let passes = ops.div_ceil(QUOTA) + 1;
    let aged_prefix = &keys[0][.."m/g_".len() + 13];
    let copier = Copier {
        safety: &ListedSource(&w.safety),
        kek: &w.kek,
        clock: &w.clock,
        remote: &w.remote,
        maintenance: Maintenance::Off,
    };
    for i in 0..passes {
        let at = UnixMs(NOW + i as i64 * PASS_INTERVAL_MS);
        rest(&w, at).await;
        let fresh = generation(2 * MIN_AGE_MS - i as i64 * PASS_INTERVAL_MS, "_fresh");
        w.generation(&fresh, &[]).await;
        let before = w.safety.gets_under(aged_prefix);
        let was_published = w.e2.get(oversized).is_some();
        pass_with(&w, at, &copier).await;
        let reads = w.safety.gets_under(aged_prefix) - before;
        if !was_published && w.e2.get(oversized).is_some() {
            assert_eq!(reads, 1, "oversized head must own the entire slice");
        } else {
            assert!(reads <= QUOTA as u64, "held reads: {reads}");
        }
        assert!(
            w.e2.get(&fresh).is_some(),
            "fresh sweep made no progress in pass {i}"
        );
    }
    assert!(w.e2.get(oversized).is_some());
    assert!(keys.iter().all(|key| w.safety.gets_under(key) > 0));
}

#[tokio::test(flavor = "current_thread")]
async fn every_held_record_keeps_its_wait_beside_its_hold() {
    let w = World::with_parallel_fresh(true);
    let many = SWEEP_RECORDS * 3 / 5;
    for g in 0..many {
        let key = generation(2 * MIN_AGE_MS, &format!("_{g:04}"));
        w.generation(&key, &[&format!("x_{g:04}")]).await;
    }
    w.pass().await;
    let map = held_map(&w).await;
    let count = |prefix: &str| map.keys().filter(|k| k.starts_with(prefix)).count();
    assert_eq!((count("h:"), count("w:")), (many, many));

    w.clock.advance_ms(PASS_INTERVAL_MS);
    let reads = Reads(&w.safety, RefCell::default());
    reads.pass(&w).await;
    assert_eq!(reads.of("m/g_"), Vec::<String>::new());
    let map = held_map(&w).await;
    let count = |prefix: &str| map.keys().filter(|k| k.starts_with(prefix)).count();
    assert_eq!((count("h:"), count("w:")), (many, many));
}

#[tokio::test(flavor = "current_thread")]
async fn only_one_wait_of_a_record_is_believed() {
    let w = World::with_parallel_fresh(true);
    let key = generation(FRESH_MS + PASS_INTERVAL_MS, "_dup");
    w.generation(&key, &["x_dup"]).await;
    let mut marker: BTreeMap<String, u32> = (0..2_001)
        .map(|i| (format!("w:{key}\nm/art/x_{i:05}"), 0))
        .collect();
    marker.insert(held(&key).0, held(&key).1);
    marker.insert(format!("d:{}", w.remote.place()), 0);
    save_held(&w, marker).await;
    let now = UnixMs(NOW);
    rest(&w, now).await;
    pass(&w, now).await;
    let map = held_map(&w).await;
    let waits: Vec<_> = map.keys().filter(|k| k.starts_with("w:")).collect();
    assert_eq!(waits.len(), 1, "{waits:?}");
}
