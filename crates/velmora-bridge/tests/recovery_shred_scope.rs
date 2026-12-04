#![cfg(feature = "testkit-pg")]

use velmora_bridge::recovery::{read_tombstone, write_tombstone, Layout};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{MemBlobStore, TestKek, TestSql};
use velmora_bridge::{BucketId, Catalog, GcAction, GcStep, GenerationId, SqlValue, UnixMs};

const SOURCE: &str = "g_00000000000010000000000000000";
const COPY: &str = "g_00000000000020000000000000000";
const SCOPE_SQL: &str = include_str!("../../../workers/s3-bridge/ops/recovery_shred_scope.sql");

#[tokio::test]
async fn client_delete_can_raise_the_shred_scope_floor_above_the_stored_tombstone() {
    if !TestSql::postgres_selected() {
        return;
    }
    let c = SqlCatalog::new(TestSql::with_schema().unwrap());
    c.sql
        .fixture_batch(vec![
            (
                "INSERT INTO buckets (id,name,owner,bdk_wrapped,kek_version,created_at)
                 VALUES ('b_fixture','fixture','fixture',decode('00','hex'),1,1)",
                vec![],
            ),
            (
                "INSERT INTO generations
                 (id,bucket_id,key,state,size,etag,content_json,user_meta_json,extent_count,created_at,retired_at)
                 VALUES (?1,'b_fixture','source','superseded',1,'a','{}','{}',1,1,2),
                        (?2,'b_fixture','copy','live',1,'a','{}','{}',1,2,NULL),
                        ('g_00000000000025000000000000000','b_fixture','source','live',0,'b','{}','{}',0,2,NULL)",
                vec![SqlValue::Text(SOURCE.into()), SqlValue::Text(COPY.into())],
            ),
            (
                "INSERT INTO extents
                 (id,bucket_id,generation_id,state,seq,plain_offset,plain_size,cipher_size,media_header,
                  wrapped_file_key,plain_md5,plain_sha256,cipher_sha256,safety_state,created_at)
                 VALUES ('x_target','b_fixture',?1,'committed',0,0,1,65,decode('00','hex'),
                         decode('00','hex'),decode('00','hex'),decode('00','hex'),decode('00','hex'),'held',1)",
                vec![SqlValue::Text(SOURCE.into())],
            ),
            (
                "INSERT INTO generation_extents(generation_id,seq,extent_id,plain_offset)
                 VALUES (?1,0,'x_target',0)",
                vec![SqlValue::Text(COPY.into())],
            ),
            (
                "INSERT INTO objects
                 SELECT bucket_id,key,id FROM generations WHERE state='live'",
                vec![],
            ),
        ])
        .await
        .unwrap();

    let safety = MemBlobStore::new();
    let kek = TestKek::new();
    let layout = Layout::flat();
    let bucket = BucketId::new("b_fixture");
    let mut stored = Vec::new();
    for (key, millis) in [("source", 3), ("copy", 4)] {
        let now = UnixMs(millis);
        let id = GenerationId::mint(now, [0; 8]);
        write_tombstone(&c, &safety, &kek, &layout, &bucket, key, &id, now)
            .await
            .unwrap();
        assert!(c
            .delete_object_before(&bucket, key, &id, now)
            .await
            .unwrap());
        let record = read_tombstone(&safety, &kek, &layout.tombstone_key(&id))
            .await
            .unwrap()
            .unwrap();
        stored.push(record);
    }

    let now = UnixMs(32 * 24 * 60 * 60 * 1_000);
    let candidates = c.gc_due(now, 10, false).await.unwrap();
    let shred = candidates
        .iter()
        .find(|row| row.action == GcAction::ShredKey && row.extent_id.as_str() == "x_target")
        .unwrap();
    assert!(matches!(
        c.gc_begin(shred, now).await.unwrap(),
        GcStep::Done
    ));

    // Keep the production SELECT intact except for the psql binding
    // syntax and transaction wrapper, which TestSql supplies separately.
    let select = SCOPE_SQL
        .split_once("\nWITH")
        .unwrap()
        .1
        .split_once(";\n")
        .unwrap()
        .0;
    let select = format!(
        "SELECT scope::text FROM (WITH {}) AS result(scope)",
        select.replace(":'extent_ids'", "?1"),
    );
    let rows = c
        .sql
        .fixture_query(&select, &[SqlValue::Text(r#"["x_target"]"#.into())])
        .await
        .unwrap();
    let [row] = rows.as_slice() else {
        panic!("expected an eligible scope")
    };
    let [SqlValue::Text(json)] = row.as_slice() else {
        panic!("expected JSON text")
    };
    let scope: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(scope["extent_ids"], serde_json::json!(["x_target"]));
    let retirements = scope["retirements"].as_array().unwrap();
    assert_eq!(retirements.len(), 2);
    for (((generation, retired_at), retirement), record) in [(SOURCE, 2), (COPY, 4)]
        .into_iter()
        .zip(retirements)
        .zip(&stored)
    {
        assert_eq!(retirement["generation_id"], generation);
        assert_eq!(retirement["retired_at_ms"], retired_at);
        let floor = retirement["floor_id"].as_str().unwrap();
        assert!(generation < record.id.as_str() && record.id.as_str() < floor);
        assert!(floor.ends_with("ffffffffffffffff"));
    }
}
