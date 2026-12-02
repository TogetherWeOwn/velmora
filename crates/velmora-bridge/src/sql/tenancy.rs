//! Account catalogue; not used by the S3 or operator request paths.

use velmora_mgmt_types::{
    ids::{
        valid_smoke_tenant_id, valid_smoke_tenant_ref, SMOKE_TENANT_ID_PREFIX, SMOKE_TENANT_PREFIX,
    },
    wire::SmokeTenantCounts,
};

use super::auth::bucket_row;
use super::objects::{ms, text, Cols};
use super::SqlCatalog;
use crate::ports::{Row, Sql, SqlValue};
use crate::tenancy::{
    check_digest, check_disable_reason, check_display_name, check_external_ref, check_tenant_id,
    check_token_class, DisableRecorded, TenantRecorded,
};
use crate::types::{
    BridgeError, Bucket, Result, Tenant, TenantCreate, TenantState, TenantSuspensionMode, UnixMs,
};

fn tenant_row(row: Row) -> Result<Tenant> {
    let mut cols = Cols::new(row);
    let id = cols.text()?;
    let external_ref = cols.text()?;
    let (state, suspension_mode) = match (cols.text()?.as_str(), cols.opt_text()?.as_deref()) {
        ("active", None) => (TenantState::Active, None),
        ("deleting", None) => (TenantState::Deleting, None),
        ("suspended", Some("read_only")) => {
            (TenantState::Suspended, Some(TenantSuspensionMode::ReadOnly))
        }
        ("suspended", Some("blocked")) => {
            (TenantState::Suspended, Some(TenantSuspensionMode::Blocked))
        }
        _ => {
            return Err(BridgeError::Sql(
                "invalid stored tenant state or suspension mode".into(),
            ))
        }
    };
    Ok(Tenant {
        id,
        external_ref,
        state,
        suspension_mode,
        display_name: cols.opt_text()?,
        created_at: cols.ms()?,
        updated_at: cols.ms()?,
    })
}

pub(super) async fn tenant_create<S: Sql>(
    catalogue: &SqlCatalog<S>,
    recorded: &TenantRecorded,
) -> Result<Option<TenantCreate>> {
    check_tenant_id(recorded.id())?;
    check_external_ref(recorded.external_ref())?;
    check_display_name(recorded.display_name())?;
    let inserted = catalogue
        .sql
        .exec(
            TENANT_CREATE,
            &[
                text(recorded.id()),
                text(recorded.external_ref()),
                recorded.display_name().map_or(SqlValue::Null, text),
                ms(recorded.created_at()),
            ],
        )
        .await?;
    // This is a separate statement so it sees the committed winner even
    // when a unique constraint made this insert wait on another create.
    let row = tenant_lookup(catalogue, TENANT_BY_EXTERNAL_REF, recorded.external_ref()).await?;
    Ok(match (inserted, row) {
        // This insert wrote the reference's row: no other create can
        // have changed a row of the same reference.
        (1, Some(row)) => Some(TenantCreate::Created(row)),
        (0, Some(row)) => Some(TenantCreate::Existing(row)),
        (0, None) => None,
        _ => {
            return Err(BridgeError::Sql(
                "tenant insert changed an unexpected number of rows".into(),
            ))
        }
    })
}

impl<S: Sql> SqlCatalog<S> {
    pub(crate) async fn smoke_tenant_create(
        &self,
        external_ref: &str,
        now: UnixMs,
    ) -> Result<TenantCreate> {
        let id = smoke_tenant_id(external_ref)?;
        let rows = self
            .sql
            .exec(
                SMOKE_TENANT_CREATE,
                &[text(&id), text(external_ref), ms(now)],
            )
            .await?;
        let tenant = smoke_tenant_get(self, &id)
            .await?
            .ok_or(BridgeError::Invalid("smoke tenant missing after create"))?;
        match rows {
            0 => Ok(TenantCreate::Existing(tenant)),
            1 => Ok(TenantCreate::Created(tenant)),
            _ => Err(BridgeError::Invalid("smoke tenant insert count")),
        }
    }

    pub(crate) async fn smoke_tenant_erase(&self, external_ref: &str) -> Result<SmokeTenantCounts> {
        let id = smoke_tenant_id(external_ref)?;
        let rows = self
            .sql
            .exec(SMOKE_TENANT_ERASE, &[text(&id), text(external_ref)])
            .await?;
        match rows {
            0 | 1 => Ok(SmokeTenantCounts {
                before: rows as u8,
                after: u8::from(smoke_tenant_get(self, &id).await?.is_some()),
            }),
            _ => Err(BridgeError::Invalid("smoke tenant erase count")),
        }
    }
}

fn smoke_tenant_id(external_ref: &str) -> Result<String> {
    if !valid_smoke_tenant_ref(external_ref) {
        return Err(BridgeError::Invalid("invalid smoke tenant reference"));
    }
    Ok(format!(
        "{SMOKE_TENANT_ID_PREFIX}{}",
        &external_ref[SMOKE_TENANT_PREFIX.len()..]
    ))
}

pub(super) async fn smoke_tenant_get<S: Sql>(
    catalogue: &SqlCatalog<S>,
    id: &str,
) -> Result<Option<Tenant>> {
    if !valid_smoke_tenant_id(id) {
        return Err(BridgeError::Invalid("invalid smoke tenant id"));
    }
    tenant_lookup(catalogue, SMOKE_TENANT_GET, id).await
}

pub(super) async fn tenant_get<S: Sql>(
    catalogue: &SqlCatalog<S>,
    id: &str,
) -> Result<Option<Tenant>> {
    check_tenant_id(id)?;
    tenant_lookup(catalogue, TENANT_GET, id).await
}

pub(super) async fn tenant_by_external_ref<S: Sql>(
    catalogue: &SqlCatalog<S>,
    external_ref: &str,
) -> Result<Option<Tenant>> {
    check_external_ref(external_ref)?;
    tenant_lookup(catalogue, TENANT_BY_EXTERNAL_REF, external_ref).await
}

async fn tenant_lookup<S: Sql>(
    catalogue: &SqlCatalog<S>,
    sql: &str,
    value: &str,
) -> Result<Option<Tenant>> {
    let rows = catalogue.sql.query(sql, &[text(value)]).await?;
    rows.into_iter().next().map(tenant_row).transpose()
}

pub(super) async fn buckets_by_owner<S: Sql>(
    catalogue: &SqlCatalog<S>,
    owner: &str,
    after_name: Option<&str>,
    limit: u32,
) -> Result<Vec<Bucket>> {
    check_tenant_id(owner)?;
    if limit > 1000 || after_name.is_some_and(|name| name.len() > 63 || name.contains('\0')) {
        return Err(BridgeError::Invalid("invalid tenant bucket page"));
    }
    let limit = SqlValue::Int(i64::from(limit));
    let rows = match after_name {
        Some(name) => {
            catalogue
                .sql
                .query(BUCKETS_AFTER, &[text(owner), text(name), limit])
                .await?
        }
        None => {
            catalogue
                .sql
                .query(BUCKETS_FIRST, &[text(owner), limit])
                .await?
        }
    };
    rows.into_iter().map(bucket_row).collect()
}

pub(super) async fn mgmt_token_row_exists<S: Sql>(
    catalogue: &SqlCatalog<S>,
    sha256: &str,
) -> Result<bool> {
    check_digest(sha256)?;
    let rows = catalogue
        .sql
        .query(TOKEN_IS_DISABLED, &[text(sha256)])
        .await?;
    Ok(!rows.is_empty())
}

/// The JSON array of a presence lookup, after every entry passed `check`.
fn lookup_list(values: &[String], check: fn(&str) -> Result<()>) -> Result<String> {
    if values.len() > crate::tenancy::MAX_REPLAY_PAGE as usize {
        return Err(BridgeError::Invalid("too many names for one lookup"));
    }
    for v in values {
        check(v)?;
    }
    serde_json::to_string(values).map_err(|_| BridgeError::Invalid("lookup list"))
}

pub(super) async fn mgmt_token_rows_present<S: Sql>(
    catalogue: &SqlCatalog<S>,
    sha256s: &[String],
) -> Result<Vec<String>> {
    if sha256s.is_empty() {
        return Ok(Vec::new());
    }
    let list = lookup_list(sha256s, check_digest)?;
    let sql = catalogue
        .sql
        .dialect()
        .pick(TOKENS_PRESENT, TOKENS_PRESENT_PG);
    let rows = catalogue.sql.query(sql, &[SqlValue::Text(list)]).await?;
    rows.into_iter().map(|row| Cols::new(row).text()).collect()
}

pub(super) async fn tenants_present<S: Sql>(
    catalogue: &SqlCatalog<S>,
    ids: &[String],
) -> Result<Vec<(String, String)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let list = lookup_list(ids, check_tenant_id)?;
    let sql = catalogue
        .sql
        .dialect()
        .pick(TENANTS_PRESENT, TENANTS_PRESENT_PG);
    let rows = catalogue.sql.query(sql, &[SqlValue::Text(list)]).await?;
    rows.into_iter()
        .map(|row| {
            let mut cols = Cols::new(row);
            Ok((cols.text()?, cols.text()?))
        })
        .collect()
}

pub(super) async fn mgmt_token_disable<S: Sql>(
    catalogue: &SqlCatalog<S>,
    recorded: &DisableRecorded,
) -> Result<()> {
    check_digest(recorded.token_sha256())?;
    check_token_class(recorded.token_class())?;
    check_disable_reason(recorded.reason())?;
    catalogue
        .sql
        .exec(
            TOKEN_DISABLE,
            &[
                text(recorded.token_sha256()),
                text(recorded.token_class()),
                ms(recorded.disabled_at()),
                text(recorded.reason()),
            ],
        )
        .await?;
    Ok(())
}

const SMOKE_TENANT_CREATE: &str = "INSERT INTO smoke_tenants (id, external_ref, created_at_ms)
     VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING";
const SMOKE_TENANT_GET: &str =
    "SELECT id, external_ref, 'active', NULL, NULL, created_at_ms, created_at_ms
     FROM smoke_tenants WHERE id = ?1";
const SMOKE_TENANT_ERASE: &str = "DELETE FROM smoke_tenants WHERE id = ?1 AND external_ref = ?2";

const TENANT_CREATE: &str =
    "INSERT INTO tenants (id, external_ref, display_name, created_at_ms, updated_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?4) ON CONFLICT DO NOTHING";
const TENANT_GET: &str =
    "SELECT id, external_ref, state, suspension_mode, display_name, created_at_ms, updated_at_ms \
     FROM tenants WHERE id = ?1";
const TENANT_BY_EXTERNAL_REF: &str =
    "SELECT id, external_ref, state, suspension_mode, display_name, created_at_ms, updated_at_ms \
     FROM tenants WHERE external_ref = ?1";
const BUCKETS_FIRST: &str =
    "SELECT id, name, owner, bdk_wrapped, kek_version, disposable, created_at \
     FROM buckets WHERE owner = ?1 ORDER BY name LIMIT ?2";
const BUCKETS_AFTER: &str =
    "SELECT id, name, owner, bdk_wrapped, kek_version, disposable, created_at \
     FROM buckets WHERE owner = ?1 AND name > ?2 ORDER BY name LIMIT ?3";
const TOKEN_IS_DISABLED: &str = "SELECT 1 FROM mgmt_tokens_disabled WHERE token_sha256 = ?1";
const TOKENS_PRESENT: &str = "SELECT token_sha256 FROM mgmt_tokens_disabled \
     WHERE token_sha256 IN (SELECT value FROM json_each(?1))";
const TOKENS_PRESENT_PG: &str = "SELECT token_sha256 FROM mgmt_tokens_disabled \
     WHERE token_sha256 = ANY (ARRAY(SELECT jsonb_array_elements_text(?1::jsonb)))";
const TENANTS_PRESENT: &str = "SELECT id, external_ref FROM tenants \
     WHERE id IN (SELECT value FROM json_each(?1))";
const TENANTS_PRESENT_PG: &str = "SELECT id, external_ref FROM tenants \
     WHERE id = ANY (ARRAY(SELECT jsonb_array_elements_text(?1::jsonb)))";
const TOKEN_DISABLE: &str =
    "INSERT INTO mgmt_tokens_disabled (token_sha256, token_class, disabled_at_ms, reason) \
     VALUES (?1, ?2, ?3, ?4) ON CONFLICT (token_sha256) DO NOTHING";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (SMOKE_TENANT_CREATE, "TTI"),
        (SMOKE_TENANT_GET, "T"),
        (SMOKE_TENANT_ERASE, "TT"),
        (TENANT_CREATE, "TTTI"),
        (TENANT_GET, "T"),
        (TENANT_BY_EXTERNAL_REF, "T"),
        (BUCKETS_FIRST, "TI"),
        (BUCKETS_AFTER, "TTI"),
        (TOKEN_IS_DISABLED, "T"),
        (TOKENS_PRESENT_PG, "T"),
        (TENANTS_PRESENT_PG, "T"),
        (TOKEN_DISABLE, "TTIT"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TestSql;

    /// The plan of a presence lookup over a JSON list of `list`. On
    /// PostgreSQL the list is inlined: the plan is the same, and the
    /// test does not need the adapter's parameter typing.
    async fn presence_plan(db: &TestSql, sqlite: &str, pg: &str, list: &str) -> Vec<String> {
        #[cfg(feature = "testkit-pg")]
        if let Some(pgdb) = db.postgres() {
            let client = pgdb.client().await.unwrap();
            let inline = pg.replace("?1", &format!("'{list}'"));
            let sql = crate::pg::normalize_statement(&inline).unwrap();
            return client
                .query(&format!("EXPLAIN (COSTS OFF) {sql}"), &[])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
        }
        let _ = pg;
        db.fixture_query(
            &format!("EXPLAIN QUERY PLAN {sqlite}"),
            &[SqlValue::Text(list.to_owned())],
        )
        .await
        .unwrap()
        .into_iter()
        .flatten()
        .filter_map(|v| match v {
            SqlValue::Text(s) => Some(s),
            _ => None,
        })
        .collect()
    }

    /// One page's presence lookup is a primary key search per listed
    /// name on both backends, never a scan of the table.
    #[tokio::test]
    async fn presence_lookups_use_the_primary_keys() {
        let db = TestSql::with_schema().unwrap();
        let ids = format!("[\"t_{}\",\"t_{}\"]", "1".repeat(16), "2".repeat(16));
        let digests = format!("[\"{}\",\"{}\"]", "a".repeat(64), "b".repeat(64));
        for (sqlite, pg, list, table, pkey) in [
            (
                TENANTS_PRESENT,
                TENANTS_PRESENT_PG,
                &ids,
                "tenants",
                "tenants_pkey",
            ),
            (
                TOKENS_PRESENT,
                TOKENS_PRESENT_PG,
                &digests,
                "mgmt_tokens_disabled",
                "mgmt_tokens_disabled_pkey",
            ),
        ] {
            let plan = presence_plan(&db, sqlite, pg, list).await;
            if db.dialect() == crate::ports::Dialect::Postgres {
                assert!(plan.iter().any(|l| l.contains(pkey)), "{plan:?}");
                assert!(!plan.iter().any(|l| l.contains("Seq Scan")), "{plan:?}");
            } else {
                assert!(
                    plan.iter()
                        .any(|l| l.starts_with(&format!("SEARCH {table} "))),
                    "{plan:?}"
                );
                assert!(
                    !plan.iter().any(|l| l.starts_with(&format!("SCAN {table}"))),
                    "{plan:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_disabled_token_lookup_uses_the_primary_key() {
        let db = TestSql::with_schema().unwrap();
        let digest = "a".repeat(64);
        #[cfg(feature = "testkit-pg")]
        if let Some(pg) = db.postgres() {
            let client = pg.client().await.unwrap();
            let sql = crate::pg::normalize_statement(TOKEN_IS_DISABLED).unwrap();
            let plan: Vec<String> = client
                .query(&format!("EXPLAIN (COSTS OFF) {sql}"), &[&digest])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert!(
                plan.iter()
                    .any(|line| line.contains("mgmt_tokens_disabled_pkey")),
                "{plan:?}"
            );
            assert!(
                plan.iter().any(|line| line
                    .trim_start()
                    .starts_with("Index Cond: (token_sha256 = ")),
                "{plan:?}"
            );
            return;
        }

        let plan = db
            .fixture_query(
                &format!("EXPLAIN QUERY PLAN {TOKEN_IS_DISABLED}"),
                &[text(&digest)],
            )
            .await
            .unwrap();
        assert!(
            plan.iter().flatten().any(|v| matches!(v, SqlValue::Text(s)
            if s.starts_with("SEARCH mgmt_tokens_disabled ")
                && s.contains("sqlite_autoindex_mgmt_tokens_disabled_1")
                && s.ends_with("(token_sha256=?)"))),
            "{plan:?}"
        );
    }
}
