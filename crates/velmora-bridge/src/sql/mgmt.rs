//! Tenant-scoped management queries. No S3 request uses these statements.

use crate::ports::{Guard, Row, Sql, SqlValue};
use crate::types::{BucketId, ListPage, ListQuery, Result, UnixMs};

use super::auth;
use super::objects::{self, text, Cols};
use super::SqlCatalog;

pub(crate) struct OwnedBucket {
    pub(crate) id: BucketId,
    pub(crate) name: String,
    pub(crate) created_at: UnixMs,
    pub(crate) bytes: u64,
    pub(crate) objects: u64,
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

impl<S: Sql> SqlCatalog<S> {
    pub(crate) async fn mgmt_bucket_by_id(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<OwnedBucket>> {
        self.mgmt_bucket_point(BY_ID, owner, id).await
    }

    pub(crate) async fn mgmt_bucket_by_name(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<Option<OwnedBucket>> {
        self.mgmt_bucket_point(BY_NAME, owner, name).await
    }

    async fn mgmt_bucket_point(
        &self,
        statement: &str,
        owner: &str,
        value: &str,
    ) -> Result<Option<OwnedBucket>> {
        let rows = self
            .sql
            .query(statement, &[text(owner), text(value)])
            .await?;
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
            .sql
            .query(
                PAGE,
                &[text(owner), text(after), SqlValue::Int(i64::from(limit))],
            )
            .await?;
        rows.into_iter().map(bucket).collect()
    }

    pub(crate) async fn mgmt_list_owned(
        &self,
        owner: &str,
        bucket: &BucketId,
        query: &ListQuery,
    ) -> Result<ListPage> {
        objects::list_owned(self, owner, bucket, query).await
    }

    pub(crate) async fn mgmt_delete_bucket(
        &self,
        owner: &str,
        bucket: &OwnedBucket,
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

macro_rules! with_usage {
    ($clause:literal) => {
        concat!(
            "SELECT b.id, b.name, b.created_at, COALESCE(u.live_bytes, 0), COALESCE(u.live_objects, 0) \
             FROM buckets b LEFT JOIN usage_buckets u ON u.kind = 1 AND u.bucket_id = b.id ",
            $clause,
        )
    };
}

const BY_ID: &str = with_usage!("WHERE b.owner = ?1 AND b.id = ?2");
const BY_NAME: &str = with_usage!("WHERE b.owner = ?1 AND b.name = ?2");
// Keep the usage probes correlated to the limited owner page. PostgreSQL
// can turn a left join into a hash join that scans all tenants' usage before
// applying the limit, even though both join keys have indexes.
const PAGE: &str = "SELECT b.id, b.name, b.created_at, \
    COALESCE((SELECT u.live_bytes FROM usage_buckets u WHERE u.kind = 1 AND u.bucket_id = b.id), 0), \
    COALESCE((SELECT u.live_objects FROM usage_buckets u WHERE u.kind = 1 AND u.bucket_id = b.id), 0) \
    FROM (SELECT id, name, created_at FROM buckets WHERE owner = ?1 AND name > ?2 \
          ORDER BY name LIMIT ?3) b ORDER BY b.name";
const GUARD_OWNER: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
    (SELECT 1 FROM buckets WHERE owner = ?1 AND id = ?2 AND name = ?3)";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (BY_ID, "TT"),
        (BY_NAME, "TT"),
        (PAGE, "TTI"),
        (GUARD_OWNER, "TTT"),
        (objects::LIST_OWNED_OBJECTS_PG, "TTTIT"),
        (objects::LIST_OWNED_OBJECTS_BELOW_PG, "TTTITT"),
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
        let stale = cat.mgmt_bucket_by_id(OWNER, ID).await.unwrap().unwrap();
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
            let vacant = cat.mgmt_list_owned(OWNER, &snapshot.id, &q).await.unwrap();
            let visible = cat.mgmt_list_owned(OTHER, &snapshot.id, &q).await.unwrap();
            assert!(vacant.entries.is_empty());
            assert_eq!(visible.entries[0].key, "private/file");
        }
    }

    #[tokio::test]
    async fn management_queries_use_point_and_owner_range_indexes() {
        let db = TestSql::with_schema().unwrap();
        // A sizeable tenant: a point lookup must not scan its owner range.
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
                "bucket-by-id",
                BY_ID,
                vec![text("owner-1"), text("bucket-id-1")],
                "buckets_pkey",
                "sqlite_autoindex_buckets_1",
            ),
            (
                "name-lookup",
                BY_NAME,
                vec![text("owner-1"), text("bucket-name-1")],
                "buckets_name_key",
                "sqlite_autoindex_buckets_2",
            ),
            (
                "bucket-and-usage-page",
                PAGE,
                vec![text("owner-1"), text(""), SqlValue::Int(101)],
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
            let plan = plan(&db, explain, statement, &bind).await;
            println!("{label}\n{plan}");
            let owner_name_point = matches!(statement, BY_NAME | GUARD_OWNER)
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
            if statement != GUARD_OWNER {
                assert!(plan.contains(usage_index), "{label}: {plan}");
            }
        }
        for (label, statement, bind) in [
            (
                "objects-open-range",
                if TestSql::postgres_selected() {
                    objects::LIST_OWNED_OBJECTS_PG
                } else {
                    objects::LIST_OWNED_OBJECTS
                },
                vec![
                    text("bucket-id-1"),
                    text(""),
                    text(""),
                    SqlValue::Int(10),
                    text("owner-1"),
                ],
            ),
            (
                "objects-bounded-range",
                if TestSql::postgres_selected() {
                    objects::LIST_OWNED_OBJECTS_BELOW_PG
                } else {
                    objects::LIST_OWNED_OBJECTS_BELOW
                },
                vec![
                    text("bucket-id-1"),
                    text("keys/"),
                    text(""),
                    SqlValue::Int(10),
                    text("keys0"),
                    text("owner-1"),
                ],
            ),
        ] {
            let (explain, indexes) = if TestSql::postgres_selected() {
                (
                    "EXPLAIN (COSTS OFF)",
                    ["objects_pkey", "generations_pkey", "buckets_pkey"],
                )
            } else {
                (
                    "EXPLAIN QUERY PLAN",
                    [
                        "SEARCH o USING PRIMARY KEY (bucket_id=? AND key>",
                        "sqlite_autoindex_generations_1",
                        "sqlite_autoindex_buckets_1",
                    ],
                )
            };
            let plan = plan(&db, explain, statement, &bind).await;
            println!("{label}\n{plan}");
            for index in indexes {
                assert!(plan.contains(index), "{label} did not use {index}: {plan}");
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
