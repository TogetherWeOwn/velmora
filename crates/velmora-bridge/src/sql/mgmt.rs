use crate::ports::{Guard, Row, Sql, SqlValue};
use crate::types::{BucketId, ListPage, ListQuery, Result, UnixMs};

use super::auth;
use super::mgmt_objects;
use super::objects::{text, Cols};
use super::SqlCatalog;

pub(crate) struct OwnedBucket {
    pub(crate) id: BucketId,
    pub(crate) name: String,
    pub(crate) created_at: UnixMs,
    pub(crate) bytes: u64,
    pub(crate) objects: u64,
}

/// An owned bucket without its totals, for work that must not wait for a
/// measurement.
pub(crate) struct BucketIdentity {
    pub(crate) id: BucketId,
    pub(crate) name: String,
}

fn bucket(row: Row) -> Result<OwnedBucket> {
    let mut c = Cols::new(row);
    Ok(OwnedBucket {
        id: BucketId::new(c.text()?),
        name: c.text()?,
        created_at: c.ms()?,
        bytes: c.num()?,
        objects: c.num()?,
    })
}

/// One answer from the usage counters, with their coverage as an extra last
/// column, and the same answer counted from the tables.
struct Stored {
    counters: &'static str,
    tables: &'static str,
}

impl<S: Sql> SqlCatalog<S> {
    /// The counters miss rows until the first recount ends and are stale
    /// after `/usage/off`, so without coverage the tables answer instead.
    async fn stored(&self, statement: &Stored, params: &[SqlValue]) -> Result<Vec<Row>> {
        let rows = self.sql.query(statement.counters, params).await?;
        match rows.first().and_then(|row| row.last()) {
            None | Some(SqlValue::Int(1)) => Ok(rows),
            Some(_) => self.sql.query(statement.tables, params).await,
        }
    }

    pub(crate) async fn mgmt_bucket_identity(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<BucketIdentity>> {
        let rows = self.sql.query(IDENTITY, &[text(owner), text(id)]).await?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let mut c = Cols::new(row);
        Ok(Some(BucketIdentity {
            id: BucketId::new(c.text()?),
            name: c.text()?,
        }))
    }

    pub(crate) async fn mgmt_bucket_by_id(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<OwnedBucket>> {
        self.mgmt_bucket_point(&BY_ID, owner, id).await
    }

    pub(crate) async fn mgmt_bucket_by_name(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<Option<OwnedBucket>> {
        self.mgmt_bucket_point(&BY_NAME, owner, name).await
    }

    async fn mgmt_bucket_point(
        &self,
        statement: &Stored,
        owner: &str,
        value: &str,
    ) -> Result<Option<OwnedBucket>> {
        let rows = self.stored(statement, &[text(owner), text(value)]).await?;
        rows.into_iter().next().map(bucket).transpose()
    }

    /// The empty string is below every valid bucket name. The query always
    /// restricts the index range to one owner and takes at most one lookahead.
    pub(crate) async fn mgmt_bucket_page(
        &self,
        owner: &str,
        after: &str,
        limit: u32,
    ) -> Result<Vec<OwnedBucket>> {
        let rows = self
            .stored(
                &PAGE,
                &[text(owner), text(after), SqlValue::Int(i64::from(limit))],
            )
            .await?;
        rows.into_iter().map(bucket).collect()
    }

    pub(crate) async fn mgmt_usage_total(&self, owner: &str) -> Result<(u64, u64)> {
        let rows = self.stored(&USAGE_TOTAL, &[text(owner)]).await?;
        let mut cols = Cols::new(
            rows.into_iter()
                .next()
                .ok_or_else(|| crate::BridgeError::Sql("mgmt usage total missing".into()))?,
        );
        Ok((cols.num()?, cols.num()?))
    }

    pub(crate) async fn mgmt_list_owned(
        &self,
        owner: &str,
        bucket: &str,
        query: &ListQuery,
    ) -> Result<Option<ListPage>> {
        mgmt_objects::list(self, owner, bucket, query).await
    }

    pub(crate) async fn mgmt_delete_bucket(
        &self,
        owner: &str,
        bucket: &BucketIdentity,
    ) -> Result<Guard<()>> {
        let result = auth::delete_bucket_guarded(
            self,
            &bucket.id,
            (
                GUARD_OWNER,
                vec![text(owner), text(bucket.id.as_str()), text(&bucket.name)],
            ),
        )
        .await;
        if self.cors_enabled {
            self.cors_cache.invalidate(&bucket.name);
        }
        result
    }
}

macro_rules! covered {
    () => {
        ", COALESCE((SELECT all_g FROM usage_global WHERE id = 1), 0) "
    };
}

macro_rules! counted {
    ($from:expr) => {
        concat!(
            "SELECT b.id, b.name, b.created_at, \
             (SELECT CAST(COALESCE(SUM(g.size), 0) AS BIGINT) FROM generations g \
               WHERE g.bucket_id = b.id AND g.state = 'live'), \
             (SELECT COUNT(*) FROM generations g \
               WHERE g.bucket_id = b.id AND g.state = 'live') FROM ",
            $from,
        )
    };
}

macro_rules! bucket_where {
    ($clause:literal) => {
        Stored {
            counters: concat!(
                "SELECT b.id, b.name, b.created_at, COALESCE(u.live_bytes, 0), COALESCE(u.live_objects, 0)",
                covered!(),
                "FROM buckets b LEFT JOIN usage_buckets u ON u.kind = 1 AND u.bucket_id = b.id WHERE ",
                $clause,
            ),
            tables: counted!(concat!("buckets b WHERE ", $clause)),
        }
    };
}

macro_rules! page {
    () => {
        "(SELECT id, name, created_at FROM buckets WHERE owner = ?1 AND name > ?2 \
          ORDER BY name LIMIT ?3) b ORDER BY b.name"
    };
}

const IDENTITY: &str = "SELECT id, name FROM buckets WHERE owner = ?1 AND id = ?2";
const BY_ID: Stored = bucket_where!("b.owner = ?1 AND b.id = ?2");
const BY_NAME: Stored = bucket_where!("b.owner = ?1 AND b.name = ?2");
// Keep the usage probes correlated to the limited owner page. PostgreSQL
// can turn a left join into a hash join that scans all tenants' usage before
// applying the limit, even though both join keys have indexes.
const PAGE: Stored = Stored {
    counters: concat!(
        "SELECT b.id, b.name, b.created_at, \
         COALESCE((SELECT u.live_bytes FROM usage_buckets u WHERE u.kind = 1 AND u.bucket_id = b.id), 0), \
         COALESCE((SELECT u.live_objects FROM usage_buckets u WHERE u.kind = 1 AND u.bucket_id = b.id), 0)",
        covered!(),
        "FROM ",
        page!(),
    ),
    tables: counted!(page!()),
};
// Each aggregate feeds from one owner-index range. The scalar subqueries
// prevent PostgreSQL choosing a full usage-table hash join, and keep the
// SUMs (both fields and every bucket) in a single database snapshot.
const USAGE_TOTAL: Stored = Stored {
    counters: concat!(
        "SELECT CAST(COALESCE(SUM((SELECT u.live_bytes FROM usage_buckets u \
         WHERE u.kind = 1 AND u.bucket_id = b.id)), 0) AS BIGINT), \
         CAST(COALESCE(SUM((SELECT u.live_objects FROM usage_buckets u \
         WHERE u.kind = 1 AND u.bucket_id = b.id)), 0) AS BIGINT)",
        covered!(),
        "FROM buckets b WHERE b.owner = ?1"
    ),
    tables: "SELECT CAST(COALESCE(SUM((SELECT SUM(g.size) FROM generations g \
         WHERE g.bucket_id = b.id AND g.state = 'live')), 0) AS BIGINT), \
         CAST(COALESCE(SUM((SELECT COUNT(*) FROM generations g \
         WHERE g.bucket_id = b.id AND g.state = 'live')), 0) AS BIGINT) \
         FROM buckets b WHERE b.owner = ?1",
};
const GUARD_OWNER: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
    (SELECT 1 FROM buckets WHERE owner = ?1 AND id = ?2 AND name = ?3)";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (IDENTITY, "TT"),
        (BY_ID.counters, "TT"),
        (BY_ID.tables, "TT"),
        (BY_NAME.counters, "TT"),
        (BY_NAME.tables, "TT"),
        (PAGE.counters, "TTI"),
        (PAGE.tables, "TTI"),
        (USAGE_TOTAL.counters, "T"),
        (USAGE_TOTAL.tables, "T"),
        (GUARD_OWNER, "TTT"),
        (mgmt_objects::OBJECT_PAGE_PG, "TTTTIITTTT"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TestSql;

    const OWNER: &str = "t_0000000000000001";
    const OTHER: &str = "t_0000000000000002";
    const ID: &str = "b_0000000000000001";
    const NAME: &str = "sample-bucket";

    #[tokio::test]
    async fn management_delete_refuses_a_bucket_whose_owner_changed() {
        let cat = SqlCatalog::new(TestSql::with_schema().unwrap());
        cat.sql
            .fixture_exec(
                "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, 1)",
                &[text(ID), text(NAME), text(OWNER), SqlValue::Blob(vec![0])],
            )
            .await
            .unwrap();
        let stale = cat.mgmt_bucket_identity(OWNER, ID).await.unwrap().unwrap();
        cat.sql
            .fixture_exec(
                "UPDATE buckets SET owner = ?1 WHERE id = ?2",
                &[text(OTHER), text(ID)],
            )
            .await
            .unwrap();
        assert_eq!(
            cat.mgmt_delete_bucket(OWNER, &stale).await.unwrap(),
            Guard::Lost
        );
        assert!(cat.mgmt_bucket_by_id(OTHER, ID).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn management_listing_cannot_read_objects_after_a_bucket_moves() {
        let cat = SqlCatalog::new(TestSql::with_schema().unwrap());
        cat.sql
            .fixture_exec(
                "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, 1)",
                &[text(ID), text(NAME), text(OWNER), SqlValue::Blob(vec![0])],
            )
            .await
            .unwrap();
        let snapshot = cat.mgmt_bucket_by_id(OWNER, ID).await.unwrap().unwrap();
        cat.sql
            .fixture_exec(
                "UPDATE buckets SET owner = ?1 WHERE id = ?2",
                &[text(OTHER), text(ID)],
            )
            .await
            .unwrap();
        cat.sql.fixture_exec(
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
             user_meta_json, extent_count, created_at) \
             VALUES ('fixture-generation', ?1, 'private/file', 'live', 1, 'etag', '{}', '{}', 0, 1)",
            &[text(ID)],
        ).await.unwrap();
        cat.sql.fixture_exec("INSERT INTO objects(bucket_id, key, generation_id) VALUES (?1, 'private/file', 'fixture-generation')", &[text(ID)]).await.unwrap();
        for prefix in ["", "private/"] {
            let q = crate::ListQuery {
                prefix: prefix.into(),
                delimiter: None,
                after: None,
                skip_prefix: None,
                max_keys: 3,
            };
            let vacant = cat
                .mgmt_list_owned(OWNER, snapshot.id.as_str(), &q)
                .await
                .unwrap();
            let visible = cat
                .mgmt_list_owned(OTHER, snapshot.id.as_str(), &q)
                .await
                .unwrap()
                .unwrap();
            assert!(vacant.is_none());
            assert_eq!(visible.entries[0].key, "private/file");
        }
    }

    #[tokio::test]
    async fn management_queries_use_point_and_owner_range_indexes() {
        let db = TestSql::with_schema().unwrap();
        db.fixture_exec(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2048) \
             INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             SELECT 'bucket-id-' || i, 'bucket-name-' || i, 'owner-' || (i % 32), ?1, 1, 1 FROM n",
            &[SqlValue::Blob(vec![0])],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO usage_buckets(kind, bucket_id, live_objects, live_bytes) \
             SELECT 1, id, 1, 1 FROM buckets",
            &[],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
             user_meta_json, extent_count, created_at) \
             SELECT 'gen-' || id, id, 'keys/example', 'live', 1, 'etag', '{}', '{}', 0, 1 FROM buckets", &[],
        ).await.unwrap();
        db.fixture_exec(
            "INSERT INTO objects(bucket_id, key, generation_id) \
             SELECT bucket_id, key, id FROM generations",
            &[],
        )
        .await
        .unwrap();
        db.fixture_script(
            "ANALYZE buckets; ANALYZE usage_buckets; ANALYZE objects; ANALYZE generations;",
        )
        .unwrap();
        let cases = [
            (
                "bucket-identity",
                IDENTITY,
                vec![text("owner-1"), text("bucket-id-1")],
                "buckets_pkey",
                "sqlite_autoindex_buckets_1",
            ),
            (
                "bucket-by-id",
                BY_ID.counters,
                vec![text("owner-1"), text("bucket-id-1")],
                "buckets_pkey",
                "sqlite_autoindex_buckets_1",
            ),
            (
                "bucket-by-id-counted",
                BY_ID.tables,
                vec![text("owner-1"), text("bucket-id-1")],
                "buckets_pkey",
                "sqlite_autoindex_buckets_1",
            ),
            (
                "name-lookup",
                BY_NAME.counters,
                vec![text("owner-1"), text("bucket-name-1")],
                "buckets_name_key",
                "sqlite_autoindex_buckets_2",
            ),
            (
                "name-lookup-counted",
                BY_NAME.tables,
                vec![text("owner-1"), text("bucket-name-1")],
                "buckets_name_key",
                "sqlite_autoindex_buckets_2",
            ),
            (
                "bucket-and-usage-page",
                PAGE.counters,
                vec![text("owner-1"), text(""), SqlValue::Int(101)],
                "buckets_owner_name",
                "buckets_owner_name",
            ),
            (
                "bucket-and-usage-page-counted",
                PAGE.tables,
                vec![text("owner-1"), text(""), SqlValue::Int(101)],
                "buckets_owner_name",
                "buckets_owner_name",
            ),
            (
                "usage-total",
                USAGE_TOTAL.counters,
                vec![text("owner-1")],
                "buckets_owner_name",
                "buckets_owner_name",
            ),
            (
                "usage-total-counted",
                USAGE_TOTAL.tables,
                vec![text("owner-1")],
                "buckets_owner_name",
                "buckets_owner_name",
            ),
            (
                "delete-owner-guard",
                GUARD_OWNER,
                vec![text("owner-1"), text("bucket-id-1"), text("bucket-name-1")],
                "buckets_pkey",
                "sqlite_autoindex_buckets_1",
            ),
        ];
        for (label, statement, bind, pg_index, sqlite_index) in cases {
            let (explain, index, usage_index) = if TestSql::postgres_selected() {
                ("EXPLAIN (COSTS OFF)", pg_index, "usage_buckets_pkey")
            } else {
                (
                    "EXPLAIN QUERY PLAN",
                    sqlite_index,
                    "USING PRIMARY KEY (kind=? AND bucket_id=?)",
                )
            };
            let generations_range = if TestSql::postgres_selected() {
                "Index Cond: (bucket_id = b.id)"
            } else {
                "SEARCH g USING INDEX generations_"
            };
            let plan = plan(&db, explain, statement, &bind).await;
            println!("{label}\n{plan}");
            let owner_name_point = [BY_NAME.counters, BY_NAME.tables, GUARD_OWNER]
                .contains(&statement)
                && plan.contains("buckets_owner_name")
                && plan.contains(if TestSql::postgres_selected() {
                    "name ="
                } else {
                    "name=?"
                });
            let unique_name_guard = statement == GUARD_OWNER
                && plan.contains(if TestSql::postgres_selected() {
                    "buckets_name_key"
                } else {
                    "sqlite_autoindex_buckets_2"
                });
            assert!(
                plan.contains(index) || unique_name_guard || owner_name_point,
                "{label} did not use {index}: {plan}"
            );
            if statement.contains("FROM generations") {
                assert_eq!(
                    plan.matches(generations_range).count(),
                    2,
                    "{label}: {plan}"
                );
            } else if statement.contains("usage_buckets") {
                assert!(plan.contains(usage_index), "{label}: {plan}");
            }
        }
        let (explain, statement, indexes) = if TestSql::postgres_selected() {
            (
                "EXPLAIN (COSTS OFF, VERBOSE)",
                mgmt_objects::OBJECT_PAGE_PG,
                ["objects_pkey", "generations_pkey", "buckets_pkey"],
            )
        } else {
            (
                "EXPLAIN QUERY PLAN",
                mgmt_objects::OBJECT_PAGE,
                [
                    "SEARCH o USING PRIMARY KEY (bucket_id=? AND key>",
                    "sqlite_autoindex_generations_1",
                    "sqlite_autoindex_buckets_1",
                ],
            )
        };
        let params = mgmt_objects::list_params(
            "owner-1",
            "bucket-id-1",
            &ListQuery {
                prefix: "keys/".into(),
                delimiter: Some("/".into()),
                after: None,
                skip_prefix: None,
                max_keys: 10,
            },
        );
        let plan = plan(&db, explain, statement, &params).await;
        println!("objects-owned-page\n{plan}");
        assert!(
            !plan.lines().any(|line| line.contains("Seq Scan")
                && (line.contains("on objects ") || line.contains(".objects "))),
            "{plan}"
        );
        if TestSql::postgres_selected() {
            let (_, worktable) = plan.split_once("WorkTable Scan").expect("recursive step");
            let step = worktable
                .split_once("\n  ->")
                .map_or(worktable, |(step, _)| step);
            assert!(
                step.contains("objects_pkey") && step.contains("Index Cond:"),
                "{step}"
            );
        } else {
            assert_eq!(
                plan.matches("SEARCH o USING PRIMARY KEY (bucket_id=? AND key>? AND key<?)")
                    .count(),
                2,
                "{plan}"
            );
        }
        for index in indexes {
            assert!(
                plan.contains(index),
                "objects-owned-page did not use {index}: {plan}"
            );
        }
    }

    #[tokio::test]
    async fn pristine_bucket_delete_requires_bucket_fk_indexes() {
        let db = TestSql::with_schema().unwrap();
        db.fixture_exec(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2048) \
             INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             SELECT 'used-' || i, 'used-name-' || i, 'owner', ?1, 1, 1 FROM n \
             UNION ALL SELECT 'pristine', 'pristine-name', 'owner', ?1, 1, 1",
            &[SqlValue::Blob(vec![0])],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, initiated_at) \
             SELECT 'upload-' || id, id, 'old', '{}', '{}', 'aborted', 1 FROM buckets WHERE id <> 'pristine'",
            &[],
        ).await.unwrap();
        db.fixture_exec(
            "INSERT INTO extents(id, bucket_id, state, plain_size, cipher_size, media_header, \
              plain_md5, plain_sha256, cipher_sha256, safety_state, created_at) \
             SELECT 'extent-' || id, id, 'staged', 1, 1, ?1, ?1, ?1, ?1, 'held', 1 \
             FROM buckets WHERE id <> 'pristine'",
            &[SqlValue::Blob(vec![0])],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, status, created_at) \
             SELECT 'key-' || id, 'owner', ?1, 1, 'disabled', 1 FROM buckets WHERE id <> 'pristine'",
            &[SqlValue::Blob(vec![0])],
        ).await.unwrap();
        db.fixture_script(
            "INSERT INTO grants(access_key_id, bucket_id, perm) \
            SELECT 'key-' || id, id, 'rw' FROM buckets WHERE id <> 'pristine'; \
            ANALYZE buckets; ANALYZE extents; ANALYZE uploads; ANALYZE grants;",
        )
        .unwrap();
        let pg = TestSql::postgres_selected();
        let explain = if pg {
            "EXPLAIN (COSTS OFF)"
        } else {
            "EXPLAIN QUERY PLAN"
        };
        let args = [text("pristine")];
        let guard = plan(&db, explain, auth::GUARD_EMPTY_BUCKET_VERSIONS, &args).await;
        let in_use = plan(&db, explain, auth::BUCKET_IN_USE_VERSIONS, &args).await;
        let delete = plan(&db, explain, auth::DELETE_BUCKET, &args).await;
        let grants = plan(&db, explain, auth::DELETE_BUCKET_GRANTS, &args).await;
        let cors = plan(&db, explain, super::super::cors::DELETE_BUCKET_CORS, &args).await;
        let (replay, params) = super::super::replay::guard_no_replay();
        let replay = plan(&db, explain, replay, &params).await;
        let owner = plan(
            &db,
            explain,
            GUARD_OWNER,
            &[text("owner"), text("pristine"), text("pristine-name")],
        )
        .await;
        for (label, query) in [
            ("guard-owner", &owner),
            ("guard-no-replay", &replay),
            ("guard-empty-bucket", &guard),
            ("bucket-in-use", &in_use),
            ("delete-grants", &grants),
            ("delete-cors", &cors),
            ("delete-bucket", &delete),
        ] {
            println!("{label}\n{query}");
            for table in ["extents", "uploads", "grants"] {
                assert!(!query.contains(&format!("Seq Scan on {table}")), "{query}");
                assert!(!query.contains(&format!("SCAN {table}")), "{query}");
            }
        }
        for query in [&guard, &in_use] {
            for index in ["extents_by_bucket", "uploads_by_bucket"] {
                assert!(query.contains(index), "{query}");
            }
        }
        assert!(grants.contains("grants_by_bucket"), "{grants}");
        if pg {
            assert!(delete.contains("buckets_pkey"), "{delete}");
            // PostgreSQL EXPLAIN DELETE does not expand FK trigger plans.
            // Explain the same reference probes for each affected table.
            for (table, sql) in [
                ("uploads", "SELECT 1 FROM ONLY uploads x WHERE ?1 OPERATOR(pg_catalog.=) x.bucket_id FOR KEY SHARE OF x"),
                ("extents", "SELECT 1 FROM ONLY extents x WHERE ?1 OPERATOR(pg_catalog.=) x.bucket_id FOR KEY SHARE OF x"),
                ("grants", "SELECT 1 FROM ONLY grants x WHERE ?1 OPERATOR(pg_catalog.=) x.bucket_id FOR KEY SHARE OF x"),
            ] {
                let probe = plan(&db, explain, sql, &args).await;
                println!("foreign-key-probe-{table}\n{probe}");
                assert!(!probe.contains(&format!("Seq Scan on {table}")), "{probe}");
                assert!(probe.contains(&format!("{table}_by_bucket")) && probe.contains("Index Cond:") && probe.contains("bucket_id"), "{probe}");
            }
        } else {
            for index in ["extents_by_bucket", "uploads_by_bucket", "grants_by_bucket"] {
                assert!(delete.contains(index), "{delete}");
            }
        }
    }

    async fn plan(db: &TestSql, explain: &str, statement: &str, bind: &[SqlValue]) -> String {
        #[cfg(feature = "testkit-pg")]
        if let Some(pg) = db.postgres() {
            use tokio_postgres::types::ToSql;
            let params: Vec<&(dyn ToSql + Sync)> = bind
                .iter()
                .map(|value| match value {
                    SqlValue::Text(value) => value as &(dyn ToSql + Sync),
                    SqlValue::Int(value) => value as &(dyn ToSql + Sync),
                    _ => unreachable!("this query fixture binds only text and numbers"),
                })
                .collect();
            let statement = crate::pg::normalize_statement(statement).unwrap();
            return pg
                .client()
                .await
                .unwrap()
                .query(&format!("{explain} {statement}"), &params)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>()
                .join("\n");
        }
        db.fixture_query(&format!("{explain} {statement}"), bind)
            .await
            .unwrap()
            .into_iter()
            .flatten()
            .filter_map(|cell| match cell {
                SqlValue::Text(t) => Some(t),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}
