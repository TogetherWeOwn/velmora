//! The tenancy catalogue contract on the selected SQLite or PostgreSQL backend.

use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::tenancy::{DisableRecorded, TenantRecorded};
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{
    BridgeError, Bucket, BucketId, Catalog, Guard, SqlValue, TenantCreate, TenantState, UnixMs,
};

const NOW: UnixMs = UnixMs(100);
const LATER: UnixMs = UnixMs(200);
const OWNER: &str = "t_1234567890123456";
const OTHER_OWNER: &str = "t_1234567890123457";

fn catalogue() -> SqlCatalog<TestSql> {
    SqlCatalog::new(TestSql::with_schema().unwrap())
}

async fn create(
    cat: &SqlCatalog<TestSql>,
    id: &str,
    external_ref: &str,
    display_name: Option<&str>,
    at: UnixMs,
) -> velmora_bridge::Result<Option<velmora_bridge::Tenant>> {
    Ok(outcome(cat, id, external_ref, display_name, at)
        .await?
        .map(TenantCreate::into_tenant))
}

async fn outcome(
    cat: &SqlCatalog<TestSql>,
    id: &str,
    external_ref: &str,
    display_name: Option<&str>,
    at: UnixMs,
) -> velmora_bridge::Result<Option<TenantCreate>> {
    cat.tenant_create(&TenantRecorded::for_test(
        id,
        external_ref,
        display_name,
        at,
    ))
    .await
}

/// The insert's own count of changed rows decides `Created`: the first
/// insert of a reference, and no other, on either backend.
#[tokio::test]
async fn only_the_insert_that_wrote_the_row_is_created() {
    let cat = catalogue();
    let first = outcome(&cat, OWNER, "workspace-o", None, NOW)
        .await
        .unwrap()
        .unwrap();
    assert!(first.created());
    let again = outcome(&cat, OWNER, "workspace-o", Some("Retry"), LATER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again, TenantCreate::Existing(first.tenant().clone()));
    let other_id = outcome(&cat, OTHER_OWNER, "workspace-o", None, LATER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other_id, TenantCreate::Existing(first.into_tenant()));

    let (a, b) = tokio::join!(
        outcome(&cat, OTHER_OWNER, "workspace-p", Some("A"), NOW),
        outcome(&cat, OTHER_OWNER, "workspace-p", Some("B"), LATER),
    );
    let (a, b) = (a.unwrap().unwrap(), b.unwrap().unwrap());
    assert_eq!(a.tenant(), b.tenant());
    assert_eq!(usize::from(a.created()) + usize::from(b.created()), 1);
}

async fn disable(
    cat: &SqlCatalog<TestSql>,
    digest: &str,
    class: &str,
    reason: &str,
    at: UnixMs,
) -> velmora_bridge::Result<()> {
    cat.mgmt_token_disable(&DisableRecorded::for_test(digest, class, reason, at))
        .await
}

#[tokio::test]
async fn tenant_create_keeps_the_original_fields_on_retry() {
    let cat = catalogue();
    assert_eq!(cat.tenant_get(OWNER).await.unwrap(), None);
    assert_eq!(
        cat.tenant_by_external_ref("workspace-a").await.unwrap(),
        None
    );

    let first = create(&cat, OWNER, "workspace-a", None, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.id, OWNER);
    assert_eq!(first.external_ref, "workspace-a");
    assert_eq!(first.display_name, None);
    assert_eq!(first.state, TenantState::Active);
    assert_eq!(first.suspension_mode, None);
    assert_eq!(first.created_at, NOW);
    assert_eq!(first.updated_at, NOW);
    assert_eq!(
        create(&cat, OWNER, "workspace-a", Some("Changed"), LATER)
            .await
            .unwrap(),
        Some(first.clone())
    );
    // Another id for the same reference adopts the first row.
    assert_eq!(
        create(&cat, OTHER_OWNER, "workspace-a", None, LATER)
            .await
            .unwrap(),
        Some(first.clone())
    );
    assert_eq!(cat.tenant_get(OTHER_OWNER).await.unwrap(), None);
    assert_eq!(
        cat.tenant_get(&first.id).await.unwrap(),
        Some(first.clone())
    );
    assert_eq!(
        cat.tenant_by_external_ref("workspace-a").await.unwrap(),
        Some(first)
    );
}

#[tokio::test]
async fn a_tenant_id_held_by_another_reference_inserts_nothing() {
    let cat = catalogue();
    create(&cat, OWNER, "workspace-a", None, NOW)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        create(&cat, OWNER, "workspace-b", None, LATER)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        cat.tenant_by_external_ref("workspace-b").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn concurrent_tenant_creates_share_one_identity() {
    let cat = catalogue();
    let (first, second) = tokio::join!(
        create(&cat, OWNER, "workspace-race", Some("First"), NOW),
        create(&cat, OWNER, "workspace-race", Some("Second"), LATER),
    );
    let first = first.unwrap().unwrap();
    assert_eq!(second.unwrap().unwrap(), first);
    let count = cat
        .sql
        .fixture_query(
            "SELECT count(*) FROM tenants WHERE external_ref = ?1",
            &[SqlValue::Text("workspace-race".into())],
        )
        .await
        .unwrap();
    assert_eq!(count, vec![vec![SqlValue::Int(1)]]);
}

#[tokio::test]
async fn tenant_inputs_are_bounded_before_reaching_sql() {
    let cat = catalogue();
    for reference in [
        "",
        "workspace\n",
        "workspace A",
        "team.a",
        "café",
        &"x".repeat(127),
    ] {
        assert!(matches!(
            create(&cat, OWNER, reference, None, NOW).await,
            Err(BridgeError::Invalid(_))
        ));
        assert!(matches!(
            cat.tenant_by_external_ref(reference).await,
            Err(BridgeError::Invalid(_))
        ));
    }
    assert!(matches!(
        create(&cat, OWNER, "workspace", Some(&"é".repeat(101)), NOW).await,
        Err(BridgeError::Invalid(_))
    ));
    assert!(matches!(
        create(&cat, OWNER, "workspace", Some("bad\0name"), NOW).await,
        Err(BridgeError::Invalid(_))
    ));
    assert!(matches!(
        cat.tenant_get("t_0000000000000000").await,
        Err(BridgeError::Invalid(_))
    ));
    for id in [
        "t_0000000000000000",
        "t_123",
        "T_1234567890123456",
        "t_123456789012345G",
    ] {
        assert!(matches!(
            create(&cat, id, "workspace", None, NOW).await,
            Err(BridgeError::Invalid(_))
        ));
    }
    let max_ref = format!("Ab_1:c-{}", "x".repeat(119));
    assert_eq!(max_ref.len(), 126);
    let max_name = "é".repeat(100);
    assert_eq!(
        create(&cat, OWNER, &max_ref, Some(&max_name), NOW)
            .await
            .unwrap()
            .unwrap()
            .display_name
            .as_deref(),
        Some(max_name.as_str())
    );
}

#[tokio::test]
async fn tenant_reads_require_a_consistent_state_and_suspension_mode() {
    use velmora_bridge::TenantSuspensionMode;

    let cat = catalogue();
    let id = create(&cat, OWNER, "workspace", None, NOW)
        .await
        .unwrap()
        .unwrap()
        .id;
    let set_state = |state: &str, mode: Option<&str>| {
        let args = [
            SqlValue::Text(state.into()),
            mode.map_or(SqlValue::Null, |mode| SqlValue::Text(mode.into())),
            SqlValue::Text(id.clone()),
        ];
        let sql = &cat.sql;
        async move {
            sql.fixture_exec(
                "UPDATE tenants SET state = ?1, suspension_mode = ?2 WHERE id = ?3",
                &args,
            )
            .await
            .unwrap();
        }
    };
    for (stored_state, stored_mode, expected_state, expected_mode) in [
        ("active", None, TenantState::Active, None),
        ("deleting", None, TenantState::Deleting, None),
        (
            "suspended",
            Some("read_only"),
            TenantState::Suspended,
            Some(TenantSuspensionMode::ReadOnly),
        ),
        (
            "suspended",
            Some("blocked"),
            TenantState::Suspended,
            Some(TenantSuspensionMode::Blocked),
        ),
    ] {
        set_state(stored_state, stored_mode).await;
        let row = cat.tenant_get(&id).await.unwrap().unwrap();
        assert_eq!(
            (row.state, row.suspension_mode),
            (expected_state, expected_mode)
        );
    }
    for (state, mode) in [
        ("unknown", None),
        ("suspended", None),
        ("suspended", Some("unknown")),
        ("active", Some("read_only")),
        ("deleting", Some("blocked")),
    ] {
        set_state(state, mode).await;
        assert!(matches!(
            cat.tenant_get(&id).await,
            Err(BridgeError::Sql(_))
        ));
    }
}

async fn add_bucket(cat: &SqlCatalog<TestSql>, name: &str, owner: &str) {
    let bucket = Bucket {
        id: BucketId::new(format!("b_{name}")),
        name: name.into(),
        owner: owner.into(),
        bdk_wrapped: vec![0; 73],
        kek_version: 1,
        disposable: false,
        created_at: NOW,
    };
    assert_eq!(
        cat.create_bucket(&bucket).await.unwrap(),
        Guard::Applied(())
    );
}

#[tokio::test]
async fn bucket_pages_are_owner_scoped_and_use_an_exclusive_name_cursor() {
    let cat = catalogue();
    add_bucket(&cat, "alpha", OWNER).await;
    add_bucket(&cat, "charlie", OWNER).await;
    add_bucket(&cat, "delta", OTHER_OWNER).await;
    let first = cat.buckets_by_owner(OWNER, None, 1).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].name, "alpha");

    add_bucket(&cat, "able", OWNER).await;
    add_bucket(&cat, "bravo", OWNER).await;
    let next = cat
        .buckets_by_owner(OWNER, Some(&first[0].name), 1000)
        .await
        .unwrap();
    assert_eq!(
        next.into_iter().map(|b| b.name).collect::<Vec<_>>(),
        ["bravo", "charlie"]
    );
    assert!(cat
        .buckets_by_owner(OWNER, Some("charlie"), 1)
        .await
        .unwrap()
        .is_empty());
    assert!(matches!(
        cat.buckets_by_owner(OWNER, None, 1001).await,
        Err(BridgeError::Invalid(_))
    ));
}

#[tokio::test]
async fn disabled_token_retries_keep_the_first_record() {
    let cat = catalogue();
    let digest = "a".repeat(64);
    assert!(!cat.mgmt_token_row_exists(&digest).await.unwrap());
    disable(&cat, &digest, "standard", "rotated", NOW)
        .await
        .unwrap();
    disable(&cat, &digest, "confirmed", "leaked", LATER)
        .await
        .unwrap();
    assert!(cat.mgmt_token_row_exists(&digest).await.unwrap());
    assert!(!cat.mgmt_token_row_exists(&"b".repeat(64)).await.unwrap());
    let row = cat.sql.fixture_query(
        "SELECT token_class, reason, disabled_at_ms FROM mgmt_tokens_disabled WHERE token_sha256 = ?1",
        &[SqlValue::Text(digest)],
    ).await.unwrap();
    assert_eq!(
        row,
        vec![vec![
            SqlValue::Text("standard".into()),
            SqlValue::Text("rotated".into()),
            SqlValue::Int(NOW.0)
        ]]
    );
}

#[tokio::test]
async fn disabled_token_store_refuses_non_digests_and_non_registry_values() {
    let cat = catalogue();
    for digest in ["", &"a".repeat(63), &"A".repeat(64), &"g".repeat(64)] {
        assert!(matches!(
            cat.mgmt_token_row_exists(digest).await,
            Err(BridgeError::Invalid(_))
        ));
        assert!(matches!(
            disable(&cat, digest, "standard", "rotated", NOW).await,
            Err(BridgeError::Invalid(_))
        ));
    }
    let digest = "a".repeat(64);
    assert!(matches!(
        disable(&cat, &digest, "unknown", "rotated", NOW).await,
        Err(BridgeError::Invalid(_))
    ));
    assert!(matches!(
        disable(&cat, &digest, "standard", "arbitrary note", NOW).await,
        Err(BridgeError::Invalid(_))
    ));
    assert!(!cat.mgmt_token_row_exists(&digest).await.unwrap());
}

#[tokio::test]
async fn presence_lookups_answer_the_present_subset_and_are_bounded() {
    let cat = catalogue();
    create(&cat, OWNER, "workspace-a", None, NOW).await.unwrap();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    disable(&cat, &a, "standard", "revoked", NOW).await.unwrap();

    assert_eq!(
        cat.tenants_present(&[OWNER.into(), OTHER_OWNER.into()])
            .await
            .unwrap(),
        vec![(OWNER.to_string(), "workspace-a".to_string())]
    );
    assert_eq!(
        cat.mgmt_token_rows_present(&[a.clone(), b.clone()])
            .await
            .unwrap(),
        vec![a.clone()]
    );
    assert!(cat.tenants_present(&[]).await.unwrap().is_empty());
    assert!(cat.mgmt_token_rows_present(&[]).await.unwrap().is_empty());

    // Every entry is checked, and one lookup names at most 500.
    assert!(matches!(
        cat.tenants_present(&["t_0000000000000000".into()]).await,
        Err(BridgeError::Invalid(_))
    ));
    assert!(matches!(
        cat.mgmt_token_rows_present(&["A".repeat(64)]).await,
        Err(BridgeError::Invalid(_))
    ));
    assert_eq!(
        cat.mgmt_token_rows_present(&vec![a.clone(); 500])
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        cat.mgmt_token_rows_present(&vec![a; 501]).await,
        Err(BridgeError::Invalid(_))
    ));
}
