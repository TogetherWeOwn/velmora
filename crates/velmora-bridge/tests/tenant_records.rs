//! Recovery records of tenant state (`velmora_bridge::tenancy`): the
//! record is stored before the row, a replay brings back the tenants
//! and the disables a restored catalogue lacks, and a disabled digest
//! is never served again, whatever the catalogue holds.

mod service_support;

use std::future::Future;
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::config::Maintenance;
use velmora_bridge::recovery::{TENANT_CREATED_PREFIX, TOKEN_DISABLED_PREFIX};
use velmora_bridge::replay::{ReplayCursor, ReplayLimits, ReplayPhase};
use velmora_bridge::tenancy::{
    create_tenant, disable_management_token, disable_record_key, management_open,
    management_token_disabled, read_disable_record, read_tenant_record, tenant_id_for,
    tenant_record_key, TenantCreated, TenantRecorded, TokenDisabled,
};
use velmora_bridge::*;

const TOKEN: &str = "admin-token-fixture-admin-token-fixture";
const REF_A: &str = "ws_alpha";
const REF_B: &str = "ws:bravo-2";

fn digest(c: char) -> String {
    c.to_string().repeat(64)
}

async fn create(rig: &Rig, external_ref: &str, name: Option<&str>, at: UnixMs) -> Result<Tenant> {
    Ok(create_outcome(rig, external_ref, name, at)
        .await?
        .into_tenant())
}

async fn create_outcome(
    rig: &Rig,
    external_ref: &str,
    name: Option<&str>,
    at: UnixMs,
) -> Result<TenantCreate> {
    let b = &rig.bridge;
    create_tenant(&b.catalog, &b.safety, &b.kek, external_ref, name, at).await
}

async fn disable(rig: &Rig, sha256: &str, class: &str, reason: &str, at: UnixMs) -> Result<()> {
    let b = &rig.bridge;
    disable_management_token(&b.catalog, &b.safety, &b.kek, sha256, class, reason, at).await
}

async fn refused(rig: &Rig, sha256: &str) -> bool {
    let b = &rig.bridge;
    management_token_disabled(&b.catalog, &b.safety, sha256)
        .await
        .unwrap()
}

async fn tenant_record(rig: &Rig, id: &str) -> Option<TenantCreated> {
    let b = &rig.bridge;
    read_tenant_record(&b.safety, &b.kek, id).await.unwrap()
}

async fn disable_record(rig: &Rig, sha256: &str) -> Option<TokenDisabled> {
    let b = &rig.bridge;
    read_disable_record(&b.safety, &b.kek, sha256)
        .await
        .unwrap()
}

/// What the tenant-state phases of a replay did, run as the restore
/// route runs them: one step after the other, from the start of a
/// replay, until the replay of objects begins.
#[derive(Debug, Default, PartialEq, Eq)]
struct StateReplay {
    disables: u32,
    tenants: u32,
    conflicts: Vec<String>,
    /// Steps taken, and the most records one of them read.
    steps: u32,
    most_reads: u64,
}

async fn replay(rig: &Rig, records: u32) -> StateReplay {
    let mut out = StateReplay::default();
    let mut cursor = ReplayCursor::start(UnixMs(0));
    loop {
        out.steps += 1;
        let before = rig.bridge.safety.inner.gets();
        let r = rig
            .bridge
            .replay_step_within(
                cursor,
                ReplayLimits {
                    records,
                    extents: 100,
                },
            )
            .await
            .unwrap();
        out.most_reads = out.most_reads.max(rig.bridge.safety.inner.gets() - before);
        out.disables += r.disables;
        out.tenants += r.tenants;
        if !r.tenant_conflicts.is_empty() {
            out.conflicts = r.tenant_conflicts;
            return out;
        }
        match r.next {
            Some(c) if matches!(c.phase, ReplayPhase::Disables | ReplayPhase::Tenants) => {
                cursor = c
            }
            _ => return out,
        }
    }
}

async fn fixture_exec(rig: &Rig, sql: &str, params: &[SqlValue]) {
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(sql, params)
        .await
        .unwrap();
}

/// What a point-in-time restore to before these writes leaves: the
/// rows are gone, the records stay.
async fn roll_back_tenant(rig: &Rig, id: &str) {
    fixture_exec(
        rig,
        "DELETE FROM tenants WHERE id = ?1",
        &[SqlValue::Text(id.into())],
    )
    .await;
}

async fn roll_back_disable(rig: &Rig, sha256: &str) {
    fixture_exec(
        rig,
        "DELETE FROM mgmt_tokens_disabled WHERE token_sha256 = ?1",
        &[SqlValue::Text(sha256.into())],
    )
    .await;
}

fn record_of(t: &Tenant) -> TenantCreated {
    TenantCreated {
        v: 1,
        id: t.id.clone(),
        external_ref: t.external_ref.clone(),
        display_name: t.display_name.clone(),
        created_at: t.created_at.0,
    }
}

fn restore_rig() -> Rig {
    let mut cfg = config(Vec::new());
    cfg.maintenance = Maintenance::Restore;
    rig_with_selected(NoNntp, cfg)
}

async fn restore_call(rig: &Rig, body: Value) -> Resp {
    let body = body.to_string().into_bytes();
    rig.send(Req {
        method: Method::Post,
        target: "/_admin/restore".to_string(),
        headers: vec![
            ("authorization".to_string(), format!("Bearer {TOKEN}")),
            ("content-type".to_string(), "application/json".to_string()),
            ("content-length".to_string(), body.len().to_string()),
        ],
        body,
    })
    .await
}

/// Runs a whole restore as `ops/catalog-replay.sh` does: the first call
/// with the restore point, then `next` until it is null.
async fn full_restore(rig: &Rig, since_ms: i64) {
    full_restore_from(rig, json!({ "since_ms": since_ms, "margin_ms": 0 })).await;
}

async fn full_restore_from(rig: &Rig, first: Value) {
    let mut body = first;
    for _ in 0..100 {
        let r = restore_call(rig, body).await;
        assert_eq!(r.status, 200, "{}", r.text());
        let v: Value = serde_json::from_str(&r.text()).unwrap();
        match v.get("next") {
            Some(next) if !next.is_null() => body = json!({ "cursor": next }),
            _ => return,
        }
    }
    panic!("the replay did not end");
}

// ---------------------------------------------------------------------------
// Tenant create
// ---------------------------------------------------------------------------

#[test]
fn a_tenant_id_is_derived_from_its_reference() {
    let a = tenant_id_for(REF_A).unwrap();
    assert_eq!(a, tenant_id_for(REF_A).unwrap());
    assert_ne!(a, tenant_id_for(REF_B).unwrap());
    let hex = a.strip_prefix("t_").unwrap();
    assert_eq!(hex.len(), 16);
    assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert!(matches!(
        tenant_id_for("not a reference"),
        Err(BridgeError::Invalid(_))
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn a_tenant_is_recorded_before_its_row() {
    let rig = rig_selected();
    let id = tenant_id_for(REF_A).unwrap();

    // The record cannot be stored: nothing reaches the catalogue.
    *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some(TENANT_CREATED_PREFIX.to_string());
    assert!(create(&rig, REF_A, Some("Alpha"), rig.now()).await.is_err());
    assert_eq!(rig.count("tenants"), 0);
    assert!(!rig.bridge.safety.inner.contains(&tenant_record_key(&id)));

    *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    let t = create(&rig, REF_A, Some("Alpha"), rig.now()).await.unwrap();
    assert_eq!(t.id, id);
    assert_eq!(t.external_ref, REF_A);
    assert_eq!(t.display_name.as_deref(), Some("Alpha"));
    assert_eq!(tenant_record(&rig, &id).await, Some(record_of(&t)));
}

#[tokio::test(flavor = "current_thread")]
async fn a_retry_after_a_failed_insert_keeps_the_recorded_fields() {
    let rig = rig_selected();
    let first = UnixMs(rig.now().0);
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("INSERT INTO tenants", 0));
    assert!(create(&rig, REF_A, Some("First"), first).await.is_err());
    assert_eq!(rig.count("tenants"), 0);
    let id = tenant_id_for(REF_A).unwrap();
    let stored = tenant_record(&rig, &id).await.expect("record stored first");
    assert_eq!(stored.display_name.as_deref(), Some("First"));

    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    let t = create(&rig, REF_A, Some("Second"), UnixMs(first.0 + 5_000))
        .await
        .unwrap();
    assert_eq!(t.display_name.as_deref(), Some("First"));
    assert_eq!(t.created_at, first);
    assert_eq!(tenant_record(&rig, &id).await, Some(stored));
}

#[tokio::test(flavor = "current_thread")]
async fn a_create_of_a_present_tenant_answers_it_unchanged() {
    let rig = rig_selected();
    let t = create(&rig, REF_A, Some("Alpha"), rig.now()).await.unwrap();
    let again = create(&rig, REF_A, Some("Other"), UnixMs(rig.now().0 + 1))
        .await
        .unwrap();
    assert_eq!(again, t);
    assert_eq!(rig.count("tenants"), 1);
    assert_eq!(
        rig.bridge
            .safety
            .inner
            .keys()
            .iter()
            .filter(|k| k.starts_with(TENANT_CREATED_PREFIX))
            .count(),
        1
    );
    assert_eq!(tenant_record(&rig, &t.id).await, Some(record_of(&t)));
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_creates_leave_one_tenant_and_a_record_that_matches_it() {
    let rig = rig_selected();
    let (a, b) = tokio::join!(
        create(&rig, REF_A, Some("One"), rig.now()),
        create(&rig, REF_A, Some("Two"), UnixMs(rig.now().0 + 7)),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a, b);
    assert_eq!(rig.count("tenants"), 1);
    assert_eq!(tenant_record(&rig, &a.id).await, Some(record_of(&a)));
}

// The contract answers 201 for `Created` and 200 for `Existing`.

#[tokio::test(flavor = "current_thread")]
async fn a_new_tenant_is_created_and_a_retry_is_existing() {
    let rig = rig_selected();
    let first = create_outcome(&rig, REF_A, Some("Alpha"), rig.now())
        .await
        .unwrap();
    assert!(first.created());
    let retry = create_outcome(&rig, REF_A, Some("Alpha"), rig.now())
        .await
        .unwrap();
    assert_eq!(retry, TenantCreate::Existing(first.into_tenant()));
}

#[tokio::test(flavor = "current_thread")]
async fn of_concurrent_creates_exactly_one_is_created() {
    let rig = rig_selected();
    let (a, b, c) = tokio::join!(
        create_outcome(&rig, REF_A, Some("One"), rig.now()),
        create_outcome(&rig, REF_A, Some("Two"), UnixMs(rig.now().0 + 7)),
        create_outcome(&rig, REF_A, None, UnixMs(rig.now().0 + 9)),
    );
    let all = [a.unwrap(), b.unwrap(), c.unwrap()];
    assert_eq!(all.iter().filter(|o| o.created()).count(), 1);
    assert!(all.iter().all(|o| o.tenant() == all[0].tenant()));
    assert_eq!(rig.count("tenants"), 1);
}

/// The race itself: A has passed its lookup and stored the record, and
/// is held just before its insert; B runs the whole create meanwhile.
/// B's insert wrote the row, so B is `Created` and A, whose insert then
/// changes nothing, is `Existing`, although both name the same id.
#[tokio::test(flavor = "current_thread")]
async fn the_create_whose_insert_lost_the_race_is_existing() {
    let rig = rig_selected();
    let sql = &rig.bridge.catalog.sql;
    sql.stall_exec_matching.set(Some("INSERT INTO tenants"));
    let mut a = pin!(create_outcome(&rig, REF_A, Some("A"), rig.now()));
    tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(a.as_mut().poll(cx).is_pending(), "A ran past its insert");
            if sql.stall_exec_matching.get().is_none() {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }),
    )
    .await
    .expect("A reached its insert");
    assert_eq!(rig.count("tenants"), 0);

    let b = create_outcome(&rig, REF_A, Some("B"), UnixMs(rig.now().0 + 3))
        .await
        .unwrap();
    assert!(b.created());

    sql.selected_exec.release();
    let a = a.await.unwrap();
    assert_eq!(a, TenantCreate::Existing(b.tenant().clone()));
    // A stored its record before B; it now says what B's row says.
    assert_eq!(
        tenant_record(&rig, &b.tenant().id).await,
        Some(record_of(b.tenant()))
    );
}

/// The record was stored and the insert never ran (the call failed in
/// between): the next call inserts the row, so it is the one that
/// created the tenant.
#[tokio::test(flavor = "current_thread")]
async fn the_call_after_a_crash_between_record_and_insert_is_created() {
    let rig = rig_selected();
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("INSERT INTO tenants", 0));
    assert!(create_outcome(&rig, REF_A, None, rig.now()).await.is_err());
    assert!(tenant_record(&rig, &tenant_id_for(REF_A).unwrap())
        .await
        .is_some());
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    assert!(create_outcome(&rig, REF_A, None, rig.now())
        .await
        .unwrap()
        .created());
}

#[tokio::test(flavor = "current_thread")]
async fn no_tenant_record_is_written_while_the_catalogue_is_frozen() {
    let rig = rig_selected();
    rig.bridge.catalog.sql.frozen.set(true);
    assert!(create(&rig, REF_A, None, rig.now()).await.is_err());
    assert!(
        disable(&rig, &digest('a'), "standard", "revoked", rig.now())
            .await
            .is_err()
    );
    assert!(rig
        .bridge
        .safety
        .inner
        .keys()
        .iter()
        .all(|k| !k.starts_with(TENANT_CREATED_PREFIX) && !k.starts_with(TOKEN_DISABLED_PREFIX)));
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_inputs_write_nothing() {
    let rig = rig_selected();
    for reference in ["", "a b", "café", &"x".repeat(127)] {
        assert!(matches!(
            create(&rig, reference, None, rig.now()).await,
            Err(BridgeError::Invalid(_))
        ));
    }
    assert!(matches!(
        create(&rig, REF_A, Some("bad\0name"), rig.now()).await,
        Err(BridgeError::Invalid(_))
    ));
    for (d, class, reason) in [
        ("A".repeat(64), "standard", "revoked"),
        (digest('a'), "other", "revoked"),
        (digest('a'), "standard", "because"),
    ] {
        assert!(matches!(
            disable(&rig, &d, class, reason, rig.now()).await,
            Err(BridgeError::Invalid(_))
        ));
    }
    assert!(rig.bridge.safety.inner.keys().is_empty());
}

// ---------------------------------------------------------------------------
// Token disable
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_disable_is_recorded_before_its_row() {
    let rig = rig_selected();
    let d = digest('a');

    *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some(TOKEN_DISABLED_PREFIX.to_string());
    assert!(disable(&rig, &d, "standard", "revoked", rig.now())
        .await
        .is_err());
    assert_eq!(rig.count("mgmt_tokens_disabled"), 0);
    assert!(!refused(&rig, &d).await);

    // The record is stored and the row is not: the digest is refused
    // all the same, and the retry stores the row.
    *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() =
        Some(("INSERT INTO mgmt_tokens_disabled", 0));
    assert!(disable(&rig, &d, "standard", "revoked", rig.now())
        .await
        .is_err());
    assert_eq!(rig.count("mgmt_tokens_disabled"), 0);
    assert!(rig.bridge.safety.inner.contains(&disable_record_key(&d)));
    assert!(refused(&rig, &d).await);

    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    disable(&rig, &d, "standard", "revoked", rig.now())
        .await
        .unwrap();
    assert_eq!(rig.count("mgmt_tokens_disabled"), 1);
    assert!(rig.bridge.catalog.mgmt_token_row_exists(&d).await.unwrap());
    assert!(!refused(&rig, &digest('b')).await);
}

#[tokio::test(flavor = "current_thread")]
async fn a_disable_retry_keeps_the_first_record_and_row() {
    let rig = rig_selected();
    let d = digest('c');
    let first = rig.now();
    disable(&rig, &d, "confirmed", "leaked", first)
        .await
        .unwrap();
    disable(&rig, &d, "standard", "rotated", UnixMs(first.0 + 9))
        .await
        .unwrap();
    assert_eq!(
        disable_record(&rig, &d).await,
        Some(TokenDisabled {
            v: 1,
            token_sha256: d.clone(),
            token_class: "confirmed".into(),
            reason: "leaked".into(),
            disabled_at: first.0,
        })
    );
    let row = rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT token_class, reason, disabled_at_ms FROM mgmt_tokens_disabled WHERE token_sha256 = ?1",
            &[SqlValue::Text(d)],
        )
        .await
        .unwrap();
    assert_eq!(
        row,
        vec![vec![
            SqlValue::Text("confirmed".into()),
            SqlValue::Text("leaked".into()),
            SqlValue::Int(first.0),
        ]]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_catalogue_restored_to_before_a_disable_still_refuses_the_token() {
    let rig = rig_selected();
    let d = digest('d');
    disable(&rig, &d, "standard", "revoked", rig.now())
        .await
        .unwrap();
    roll_back_disable(&rig, &d).await;
    assert!(!rig.bridge.catalog.mgmt_token_row_exists(&d).await.unwrap());
    // Before any replay: the record alone refuses it.
    assert!(refused(&rig, &d).await);
}

#[tokio::test(flavor = "current_thread")]
async fn the_refusal_check_fails_closed() {
    let rig = rig_selected();
    let d = digest('e');
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM mgmt_tokens_disabled", 0));
    let b = &rig.bridge;
    assert!(management_token_disabled(&b.catalog, &b.safety, &d)
        .await
        .is_err());
    assert!(matches!(
        management_token_disabled(&b.catalog, &b.safety, "not-a-digest").await,
        Err(BridgeError::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------
// Races on the record
// ---------------------------------------------------------------------------

/// A second disable of the digest runs to its end between the first
/// one's start and its record write: the second one's record and row
/// are the first durable ones, and stay. The first call stores and
/// inserts nothing of its own.
#[tokio::test(flavor = "current_thread")]
async fn a_disable_that_loses_the_record_race_keeps_the_winners_record() {
    let rig = rig_selected();
    let d = digest('9');
    let bridge = Rc::clone(&rig.bridge);
    let winner = d.clone();
    rig.bridge
        .safety
        .before_put_async
        .replace(Some(Box::new(move |_| {
            Box::pin(async move {
                let b = &bridge;
                disable_management_token(
                    &b.catalog,
                    &b.safety,
                    &b.kek,
                    &winner,
                    "standard",
                    "revoked",
                    UnixMs(1),
                )
                .await
                .unwrap();
            })
        })));
    disable(&rig, &d, "confirmed", "rotated", UnixMs(2))
        .await
        .unwrap();
    assert!(rig.bridge.safety.before_put_async.borrow().is_none());
    let first = TokenDisabled {
        v: 1,
        token_sha256: d.clone(),
        token_class: "standard".into(),
        reason: "revoked".into(),
        disabled_at: 1,
    };
    assert_eq!(disable_record(&rig, &d).await, Some(first));
    let row = rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT token_class, reason, disabled_at_ms FROM mgmt_tokens_disabled WHERE token_sha256 = ?1",
            &[SqlValue::Text(d.clone())],
        )
        .await
        .unwrap();
    assert_eq!(
        row,
        vec![vec![
            SqlValue::Text("standard".into()),
            SqlValue::Text("revoked".into()),
            SqlValue::Int(1),
        ]]
    );

    // After a restore to before both, the replay gives the first one.
    roll_back_disable(&rig, &d).await;
    replay(&rig, 50).await;
    let again = rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT reason FROM mgmt_tokens_disabled WHERE token_sha256 = ?1",
            &[SqlValue::Text(d)],
        )
        .await
        .unwrap();
    assert_eq!(again, vec![vec![SqlValue::Text("revoked".into())]]);
}

/// A second create of the reference runs to its end between the first
/// one's lookup and its record write: the first call finds the second
/// one's record, inserts nothing new and answers its row as `Existing`;
/// the record is the second one's, and so is what a replay restores.
#[tokio::test(flavor = "current_thread")]
async fn a_create_that_loses_the_record_race_answers_the_winners_tenant() {
    let rig = rig_selected();
    let bridge = Rc::clone(&rig.bridge);
    rig.bridge
        .safety
        .before_put_async
        .replace(Some(Box::new(move |_| {
            Box::pin(async move {
                let b = &bridge;
                let won = create_tenant(
                    &b.catalog,
                    &b.safety,
                    &b.kek,
                    REF_A,
                    Some("Winner"),
                    UnixMs(1),
                )
                .await
                .unwrap();
                assert!(won.created());
            })
        })));
    let lost = create_outcome(&rig, REF_A, Some("Loser"), UnixMs(2))
        .await
        .unwrap();
    assert!(!lost.created());
    let t = lost.into_tenant();
    assert_eq!(t.display_name.as_deref(), Some("Winner"));
    assert_eq!(t.created_at, UnixMs(1));
    assert_eq!(tenant_record(&rig, &t.id).await, Some(record_of(&t)));
    roll_back_tenant(&rig, &t.id).await;
    replay(&rig, 50).await;
    assert_eq!(rig.bridge.catalog.tenant_get(&t.id).await.unwrap(), Some(t));
}

// ---------------------------------------------------------------------------
// Retired references
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_reference_whose_tenant_is_being_deleted_is_retired() {
    let rig = rig_selected();
    let t = create(&rig, REF_A, None, rig.now()).await.unwrap();
    fixture_exec(
        &rig,
        "UPDATE tenants SET state = 'deleting' WHERE id = ?1",
        &[SqlValue::Text(t.id.clone())],
    )
    .await;
    let again = create_outcome(&rig, REF_A, None, rig.now()).await.unwrap();
    assert!(matches!(&again, TenantCreate::Retired(r) if r.id == t.id));
    assert!(!again.created());
    assert_eq!(rig.count("tenants"), 1);
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_replay_restores_tenants_and_disables_and_leaves_present_rows() {
    let rig = rig_selected();
    let a = create(&rig, REF_A, Some("Alpha"), rig.now()).await.unwrap();
    let b = create(&rig, REF_B, None, UnixMs(rig.now().0 + 1))
        .await
        .unwrap();
    let (d1, d2) = (digest('1'), digest('2'));
    disable(&rig, &d1, "standard", "rotated", rig.now())
        .await
        .unwrap();
    disable(&rig, &d2, "confirmed", "leaked", rig.now())
        .await
        .unwrap();

    // Nothing is missing: nothing is written.
    let r = replay(&rig, 50).await;
    assert_eq!((r.disables, r.tenants, r.conflicts.len()), (0, 0, 0));

    roll_back_tenant(&rig, &b.id).await;
    roll_back_disable(&rig, &d2).await;
    let r = replay(&rig, 50).await;
    assert_eq!((r.disables, r.tenants, r.conflicts.len()), (1, 1, 0));
    assert_eq!(rig.bridge.catalog.tenant_get(&a.id).await.unwrap(), Some(a));
    assert_eq!(rig.bridge.catalog.tenant_get(&b.id).await.unwrap(), Some(b));
    assert!(rig.bridge.catalog.mgmt_token_row_exists(&d1).await.unwrap());
    assert!(rig.bridge.catalog.mgmt_token_row_exists(&d2).await.unwrap());

    // The replay did not need to know who created the row; a create
    // of the reference now finds it.
    assert!(!create_outcome(&rig, REF_B, None, rig.now())
        .await
        .unwrap()
        .created());

    // A second replay changes nothing.
    assert_eq!(replay(&rig, 50).await.tenants, 0);
    assert_eq!(rig.count("tenants"), 2);
    assert_eq!(rig.count("mgmt_tokens_disabled"), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_never_changes_a_present_row() {
    let rig = rig_selected();
    let t = create(&rig, REF_A, Some("Alpha"), rig.now()).await.unwrap();
    let d = digest('f');
    disable(&rig, &d, "standard", "rotated", rig.now())
        .await
        .unwrap();
    // A later state change of the tenant (made outside these records).
    fixture_exec(
        &rig,
        "UPDATE tenants SET state = 'suspended', suspension_mode = 'blocked' WHERE id = ?1",
        &[SqlValue::Text(t.id.clone())],
    )
    .await;
    replay(&rig, 50).await;
    let row = rig.bridge.catalog.tenant_get(&t.id).await.unwrap().unwrap();
    assert_eq!(row.state, TenantState::Suspended);
    assert!(rig.bridge.catalog.mgmt_token_row_exists(&d).await.unwrap());
}

/// Every name a step lists counts toward its records, present rows
/// too, across both phases, and each step goes on from where the last
/// one stopped. Every listed name here is read once (each disable is
/// missing, and every tenant record is read), so the reads of a step
/// are the names it took: never more than `records`.
#[tokio::test(flavor = "current_thread")]
async fn each_replay_step_takes_a_bounded_page_and_goes_on_from_its_place() {
    let rig = rig_selected();
    for i in 0..7 {
        let t = create(&rig, &format!("ws-{i}"), None, rig.now())
            .await
            .unwrap();
        if i % 2 == 0 {
            roll_back_tenant(&rig, &t.id).await;
        }
    }
    for c in ['5', '6', '7', '8', '9'] {
        disable(&rig, &digest(c), "standard", "revoked", rig.now())
            .await
            .unwrap();
        roll_back_disable(&rig, &digest(c)).await;
    }
    let gets = rig.bridge.safety.inner.gets();
    let r = replay(&rig, 2).await;
    assert_eq!((r.disables, r.tenants, r.conflicts.len()), (5, 4, 0));
    assert!(r.most_reads <= 2, "{r:?}");
    // 12 names in steps of at most 2, and one more that finds the
    // tenants listed to their end.
    assert_eq!(r.steps, 7, "{r:?}");
    assert_eq!(rig.bridge.safety.inner.gets() - gets, 12);
    assert_eq!(rig.count("tenants"), 7);
    assert_eq!(rig.count("mgmt_tokens_disabled"), 5);
}

/// A phase that ends within a call hands what is left of the call's
/// names to the next phase, and the objects never share a call with
/// tenant names: 49 disables and 49 tenants against a limit of 50 take
/// 49 + 1 names, then 48, then the objects.
#[tokio::test(flavor = "current_thread")]
async fn a_phase_boundary_does_not_raise_the_names_of_one_call() {
    let rig = rig_selected();
    for i in 0..49 {
        disable(&rig, &format!("{i:064x}"), "standard", "revoked", rig.now())
            .await
            .unwrap();
        let t = create(&rig, &format!("ws-{i}"), None, rig.now())
            .await
            .unwrap();
        roll_back_tenant(&rig, &t.id).await;
    }
    fixture_exec(&rig, "DELETE FROM mgmt_tokens_disabled", &[]).await;
    let limits = ReplayLimits {
        records: 50,
        extents: 100,
    };
    let before = rig.bridge.safety.inner.gets();
    let first = rig
        .bridge
        .replay_step_within(ReplayCursor::start(UnixMs(0)), limits)
        .await
        .unwrap();
    assert_eq!((first.disables, first.tenants), (49, 1));
    assert_eq!(rig.bridge.safety.inner.gets() - before, 50);
    let next = first.next.unwrap();
    assert_eq!(next.phase, ReplayPhase::Tenants);

    let before = rig.bridge.safety.inner.gets();
    let second = rig.bridge.replay_step_within(next, limits).await.unwrap();
    assert_eq!((second.disables, second.tenants), (0, 48));
    assert_eq!(rig.bridge.safety.inner.gets() - before, 48);
    // The tenants are done, and the objects start in a call of their own.
    let objects = second.next.unwrap();
    assert_eq!(objects.phase, ReplayPhase::Manifests);
    assert_eq!(second.manifests, 0);
    assert_eq!(rig.count("tenants"), 49);
    assert_eq!(rig.count("mgmt_tokens_disabled"), 49);
}

/// The presence of a page's rows is one lookup, not one per record.
#[tokio::test(flavor = "current_thread")]
async fn a_page_of_present_rows_is_looked_up_in_one_query() {
    let rig = rig_selected();
    for i in 0..600 {
        disable(&rig, &format!("{i:064x}"), "standard", "revoked", rig.now())
            .await
            .unwrap();
    }
    for i in 0..30 {
        create(&rig, &format!("ws-{i}"), None, rig.now())
            .await
            .unwrap();
    }
    // Two pages of disables and one of tenants: one lookup each.
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM mgmt_tokens_disabled", 2));
    let r = replay(&rig, 500).await;
    assert_eq!((r.disables, r.tenants, r.conflicts.len()), (0, 0, 0));
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM tenants", 1));
    replay(&rig, 500).await;
}

/// The catalogue holds the record's id under another reference: a
/// conflict, not a skip.
#[tokio::test(flavor = "current_thread")]
async fn a_present_tenant_under_another_reference_is_a_conflict() {
    let rig = rig_selected();
    let t = create(&rig, REF_A, None, rig.now()).await.unwrap();
    fixture_exec(
        &rig,
        "UPDATE tenants SET external_ref = 'ws-elsewhere' WHERE id = ?1",
        &[SqlValue::Text(t.id.clone())],
    )
    .await;
    let r = replay(&rig, 50).await;
    assert_eq!(r.conflicts, vec![t.id.clone()]);
    assert_eq!(r.tenants, 0);
    assert_eq!(
        rig.bridge
            .catalog
            .tenant_get(&t.id)
            .await
            .unwrap()
            .unwrap()
            .external_ref,
        "ws-elsewhere"
    );
}

/// The catalogue holds the record's reference under another id: a
/// conflict, not an overwrite.
#[tokio::test(flavor = "current_thread")]
async fn a_reference_held_under_another_id_is_a_conflict_not_an_overwrite() {
    let rig = rig_selected();
    let t = create(&rig, REF_A, None, rig.now()).await.unwrap();
    roll_back_tenant(&rig, &t.id).await;
    let other = "t_00000000000000aa";
    rig.bridge
        .catalog
        .tenant_create(&TenantRecorded::for_test(other, REF_A, None, rig.now()))
        .await
        .unwrap();
    let r = replay(&rig, 50).await;
    assert_eq!(r.conflicts, vec![t.id.clone()]);
    assert_eq!(r.tenants, 0);
    assert_eq!(rig.bridge.catalog.tenant_get(&t.id).await.unwrap(), None);
    assert_eq!(
        rig.bridge
            .catalog
            .tenant_by_external_ref(REF_A)
            .await
            .unwrap()
            .unwrap()
            .id,
        other
    );

    // Through the restore route: the call is refused with the ids, and
    // the replay stays unfinished, so the entrypoint stays closed.
    let rig = restore_rig();
    let t = create(&rig, REF_A, None, rig.now()).await.unwrap();
    roll_back_tenant(&rig, &t.id).await;
    rig.bridge
        .catalog
        .tenant_create(&TenantRecorded::for_test(other, REF_A, None, rig.now()))
        .await
        .unwrap();
    let r = restore_call(&rig, json!({ "since_ms": 0 })).await;
    assert_eq!(r.status, 409, "{}", r.text());
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    assert_eq!(v["tenant_conflicts"], json!([t.id]));
    assert!(rig.bridge.catalog.restore_pending().await.unwrap());
    assert!(!management_open(&rig.bridge.catalog, Maintenance::Off)
        .await
        .unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn the_management_entrypoint_is_closed_until_the_replay_has_ended() {
    let rig = rig_selected();
    let c = &rig.bridge.catalog;
    assert!(management_open(c, Maintenance::Off).await.unwrap());
    assert!(!management_open(c, Maintenance::Restore).await.unwrap());
    fixture_exec(
        &rig,
        "INSERT INTO restore_state(id,state,since_ms,started_at) VALUES (1,'replaying',0,1)",
        &[],
    )
    .await;
    assert!(!management_open(c, Maintenance::Off).await.unwrap());
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("restore_state", 0));
    assert!(management_open(c, Maintenance::Off).await.is_err());
}

/// The first call of a restore takes one page of the tenant state and
/// answers 200 with the place to go on from. The replay is on record
/// as unfinished from that call on, so the entrypoint is closed even
/// with maintenance off, until the last call.
#[tokio::test(flavor = "current_thread")]
async fn after_a_partial_tenant_replay_the_entrypoint_stays_closed() {
    let rig = restore_rig();
    for i in 0..120 {
        disable(&rig, &format!("{i:064x}"), "standard", "revoked", rig.now())
            .await
            .unwrap();
    }
    fixture_exec(&rig, "DELETE FROM mgmt_tokens_disabled", &[]).await;
    let r = restore_call(&rig, json!({ "since_ms": 0 })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    assert_eq!(v["next"]["phase"], "disables");
    assert_eq!(v["disables"], 50);
    assert!(rig.bridge.catalog.restore_pending().await.unwrap());
    let cat = &rig.bridge.catalog;
    assert!(!management_open(cat, Maintenance::Off).await.unwrap());

    full_restore_from(&rig, json!({ "cursor": v["next"] })).await;
    assert_eq!(rig.count("mgmt_tokens_disabled"), 120);
    assert!(management_open(cat, Maintenance::Off).await.unwrap());
}

/// A row of another reference holds the id the request derives (a
/// collision, or a row made without a record): the create is refused
/// before any record is sealed, and the row's own tenant then gets the
/// record of its own reference.
#[tokio::test(flavor = "current_thread")]
async fn a_create_whose_id_another_reference_holds_seals_no_record() {
    let rig = rig_selected();
    let id = tenant_id_for(REF_B).unwrap();
    rig.bridge
        .catalog
        .tenant_create(&TenantRecorded::for_test(&id, "ws-legacy", None, rig.now()))
        .await
        .unwrap();
    assert!(matches!(
        create(&rig, REF_B, None, rig.now()).await,
        Err(BridgeError::Invalid("tenant id is taken"))
    ));
    assert!(!rig.bridge.safety.inner.contains(&tenant_record_key(&id)));

    let legacy = create_outcome(&rig, "ws-legacy", None, rig.now())
        .await
        .unwrap();
    assert!(matches!(&legacy, TenantCreate::Existing(t) if t.id == id));
    assert_eq!(
        tenant_record(&rig, &id).await.map(|r| r.external_ref),
        Some("ws-legacy".to_string())
    );
}

/// The record stored under a present row's id names another reference:
/// a create of the row's reference is a conflict, never an answer.
#[tokio::test(flavor = "current_thread")]
async fn a_present_row_whose_record_names_another_reference_is_refused() {
    let rig = rig_selected();
    let t = create(&rig, REF_B, None, rig.now()).await.unwrap();
    roll_back_tenant(&rig, &t.id).await;
    rig.bridge
        .catalog
        .tenant_create(&TenantRecorded::for_test(
            &t.id,
            "ws-legacy",
            None,
            rig.now(),
        ))
        .await
        .unwrap();
    assert!(matches!(
        create(&rig, "ws-legacy", None, rig.now()).await,
        Err(BridgeError::Invalid("tenant id is taken"))
    ));
    assert_eq!(
        tenant_record(&rig, &t.id).await.map(|r| r.external_ref),
        Some(REF_B.to_string())
    );
}

fn reached_phase(rig: &Rig) -> SqlValue {
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_query_now("SELECT reached_phase FROM restore_state WHERE id = 1", &[])
        .unwrap()[0][0]
        .clone()
}

/// A page with a conflict and two tenants that are fine: the two are
/// inserted, the conflicting one is not, the replay's saved place does
/// not move and the fence stays up. Sent again, the call changes
/// nothing more; once the catalogue is put right, the replay ends.
#[tokio::test(flavor = "current_thread")]
async fn a_page_with_a_conflict_commits_the_others_and_keeps_its_place() {
    let rig = restore_rig();
    let mut tenants = Vec::new();
    for r in ["ws-a1", "ws-b2", "ws-c3"] {
        let t = create(&rig, r, None, rig.now()).await.unwrap();
        roll_back_tenant(&rig, &t.id).await;
        tenants.push((t.id, r));
    }
    // In the page's order (by id): the conflict comes first, so a page
    // that stopped at its first conflict would leave the others out.
    tenants.sort();
    let ids: Vec<String> = tenants.iter().map(|(id, _)| id.clone()).collect();
    let other = "t_00000000000000aa";
    rig.bridge
        .catalog
        .tenant_create(&TenantRecorded::for_test(
            other,
            tenants[0].1,
            None,
            rig.now(),
        ))
        .await
        .unwrap();
    let cat = &rig.bridge.catalog;
    for round in 0..2 {
        let r = restore_call(&rig, json!({ "since_ms": 0 })).await;
        assert_eq!(r.status, 409, "round {round}: {}", r.text());
        let v: Value = serde_json::from_str(&r.text()).unwrap();
        assert_eq!(v["tenant_conflicts"], json!([ids[0]]));
        assert_eq!(cat.tenant_get(&ids[0]).await.unwrap(), None);
        assert!(cat.tenant_get(&ids[1]).await.unwrap().is_some());
        assert!(cat.tenant_get(&ids[2]).await.unwrap().is_some());
        assert_eq!(rig.count("tenants"), 3);
        assert_eq!(reached_phase(&rig), SqlValue::Null);
        assert!(cat.restore_pending().await.unwrap());
        assert!(!management_open(cat, Maintenance::Off).await.unwrap());
    }
    fixture_exec(
        &rig,
        "DELETE FROM tenants WHERE id = ?1",
        &[SqlValue::Text(other.into())],
    )
    .await;
    full_restore(&rig, 0).await;
    for id in &ids {
        assert!(cat.tenant_get(id).await.unwrap().is_some());
    }
    assert_eq!(rig.count("tenants"), 3);
    assert!(!cat.restore_pending().await.unwrap());
}

/// Another call writes a tenant's row between a replay page's presence
/// lookup and the page's insert: it is the record's row, so no
/// conflict, and the page counts no insert of its own.
#[tokio::test(flavor = "current_thread")]
async fn a_row_another_call_writes_meanwhile_is_not_counted_as_replayed() {
    let rig = rig_selected();
    let t = create(&rig, REF_A, None, rig.now()).await.unwrap();
    roll_back_tenant(&rig, &t.id).await;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_exec_matching.set(Some("INSERT INTO tenants"));
    let limits = ReplayLimits {
        records: 50,
        extents: 100,
    };
    let mut step = pin!(rig
        .bridge
        .replay_step_within(ReplayCursor::start(UnixMs(0)), limits));
    tokio::time::timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(
                step.as_mut().poll(cx).is_pending(),
                "the step ran past its insert"
            );
            if sql.stall_exec_matching.get().is_none() {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }),
    )
    .await
    .expect("the step reached its insert");
    sql.inner
        .fixture_exec(
            "INSERT INTO tenants (id, external_ref, display_name, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, NULL, ?3, ?3)",
            &[
                SqlValue::Text(t.id.clone()),
                SqlValue::Text(REF_A.into()),
                SqlValue::Int(t.created_at.0),
            ],
        )
        .await
        .unwrap();
    sql.selected_exec.release();
    let r = step.await.unwrap();
    assert_eq!((r.tenants, r.tenant_conflicts.len()), (0, 0));
    assert_eq!(rig.bridge.catalog.tenant_get(&t.id).await.unwrap(), Some(t));
}

/// The drill: a catalogue restored to a point before a tenant create
/// and before a token disable, then the restore runbook's replay. After
/// it the tenant is back under its id and the token is refused.
#[tokio::test(flavor = "current_thread")]
async fn drill_restore_to_before_a_create_and_a_disable_then_replay() {
    let rig = restore_rig();
    // Before the restore point.
    let kept = create(&rig, REF_A, Some("Kept"), rig.now()).await.unwrap();
    let old_token = digest('3');
    disable(&rig, &old_token, "standard", "rotated", rig.now())
        .await
        .unwrap();
    let restore_point = rig.now().0 + 1;

    // After it.
    let created = create(
        &rig,
        REF_B,
        Some("Created after"),
        UnixMs(restore_point + 1),
    )
    .await
    .unwrap();
    let token = digest('4');
    disable(
        &rig,
        &token,
        "confirmed",
        "leaked",
        UnixMs(restore_point + 2),
    )
    .await
    .unwrap();

    // The point-in-time restore: the two rows written after the point
    // are gone.
    roll_back_tenant(&rig, &created.id).await;
    roll_back_disable(&rig, &token).await;
    let cat = &rig.bridge.catalog;
    assert_eq!(cat.tenant_get(&created.id).await.unwrap(), None);
    assert!(!cat.mgmt_token_row_exists(&token).await.unwrap());
    // The management entrypoint is closed, and the token is refused
    // even now.
    assert!(!management_open(cat, rig.bridge.cfg.maintenance)
        .await
        .unwrap());
    assert!(refused(&rig, &token).await);

    full_restore(&rig, restore_point).await;

    assert_eq!(
        cat.tenant_get(&created.id).await.unwrap(),
        Some(created.clone())
    );
    assert_eq!(
        cat.tenant_by_external_ref(REF_B).await.unwrap(),
        Some(created)
    );
    assert_eq!(cat.tenant_get(&kept.id).await.unwrap(), Some(kept));
    assert!(cat.mgmt_token_row_exists(&token).await.unwrap());
    assert!(cat.mgmt_token_row_exists(&old_token).await.unwrap());
    assert!(refused(&rig, &token).await);
    assert!(refused(&rig, &old_token).await);
    assert!(!cat.restore_pending().await.unwrap());
}
