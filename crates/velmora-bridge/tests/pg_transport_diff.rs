#![cfg(all(feature = "testkit-pg", feature = "pg-test-record"))]

use velmora_bridge::pg::{is_postgres_read_only, ErrorPosition, ProbeOutcome};
use velmora_bridge::sql::{pg_background_statements, pg_datapath_statements};
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{BridgeError, SqlValue, MAX_SQL_INT};

const WORKERS: usize = 4;

const NASTY: &str = "it's a \\ back\\\\slash; -- $1 ?1 /* $$ E'x' \"q\" é 中 😀 \u{1}\t\n\u{7f}";

/// The largest integer to bind. The statements that seed a provider's slots write
/// that many rows, so MAX_SQL_INT would only compare two statement timeouts.
fn upper_edge(sql: &str) -> i64 {
    if sql.contains("WITH RECURSIVE s(n)") {
        1_000
    } else {
        MAX_SQL_INT
    }
}

fn variants(sql: &str, params: &[SqlValue]) -> Vec<(String, Vec<SqlValue>)> {
    let map = |int: i64, text: &str, blob: &[u8]| {
        params
            .iter()
            .map(|p| match p {
                SqlValue::Int(_) => SqlValue::Int(int),
                SqlValue::Text(_) => SqlValue::Text(text.into()),
                SqlValue::Blob(_) => SqlValue::Blob(blob.to_vec()),
                SqlValue::Null => SqlValue::Null,
            })
            .collect::<Vec<_>>()
    };
    let nulls = vec![SqlValue::Null; params.len()];
    let mut out = vec![
        ("manifest values".to_owned(), params.to_vec()),
        ("NULL in every position".to_owned(), nulls),
        (
            "upper edges".to_owned(),
            map(upper_edge(sql), NASTY, &[0, 0x27, 0x5c, 0xff]),
        ),
        (
            "lower edges".to_owned(),
            map(-MAX_SQL_INT, "''\\'\\\\", &[]),
        ),
        ("ones".to_owned(), map(1, "x", &[1])),
    ];
    for i in 0..params.len() {
        let mut v = params.to_vec();
        v[i] = SqlValue::Null;
        out.push((format!("NULL at ?{}", i + 1), v));
    }
    let first = |kind: fn(&SqlValue) -> bool, value: SqlValue| {
        params.iter().position(kind).map(|i| {
            let mut v = params.to_vec();
            v[i] = value;
            v
        })
    };
    for (name, refused) in [
        (
            "integer above the range",
            first(
                |p| matches!(p, SqlValue::Int(_)),
                SqlValue::Int(MAX_SQL_INT + 1),
            ),
        ),
        (
            "i64::MIN",
            first(|p| matches!(p, SqlValue::Int(_)), SqlValue::Int(i64::MIN)),
        ),
        (
            "text with NUL",
            first(
                |p| matches!(p, SqlValue::Text(_)),
                SqlValue::Text("a\0b".into()),
            ),
        ),
    ] {
        if let Some(v) = refused {
            out.push((name.to_owned(), v));
        }
    }
    out
}

fn same(a: &ProbeOutcome, b: &ProbeOutcome) -> bool {
    match (a, b) {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => format!("{a:?}") == format!("{b:?}"),
        _ => false,
    }
}

fn class(o: &ProbeOutcome) -> String {
    match o {
        Ok((counts, tags, rows)) => format!("Ok(counts {counts:?}, tags {tags:?}, rows {rows:?})"),
        Err(e) => format!("Err({e:?})"),
    }
}

/// Compares every statement in its own schema, and returns how many comparisons
/// it made and what differed.
#[tokio::main(flavor = "current_thread")]
async fn compare<'a>(
    statements: impl Iterator<Item = &'a (String, Vec<SqlValue>)>,
) -> (usize, Vec<String>) {
    let db = TestSql::with_schema_unrecorded().unwrap();
    let pg = db.postgres().unwrap();
    let mut differences = Vec::new();
    let mut runs = 0;
    for (sql, params) in statements {
        let write = !is_postgres_read_only(sql);
        for (variant, values) in variants(sql, params) {
            for (shape, collect_rows) in [
                ("alone", false),
                ("alone", true),
                ("before an error", false),
            ] {
                if collect_rows && !write {
                    continue;
                }
                let failing = ("SELECT 1/0", Vec::new());
                let one = (sql.as_str(), values.clone());
                let stmts = if shape == "alone" {
                    vec![one]
                } else {
                    vec![one, failing]
                };
                let variant = format!("{variant}, {shape}");
                let (pipelined, single_sync) = pg.compare_transports(&stmts, collect_rows).await;
                let single_sync = single_sync.expect("manifest statements fit one request");
                runs += 1;
                if !same(&pipelined, &single_sync) {
                    differences.push(format!(
                        "{variant}, rows={collect_rows}: pipelined {} / single Sync {}: {sql}",
                        class(&pipelined),
                        class(&single_sync)
                    ));
                }
            }
        }
    }
    (runs, differences)
}

#[test]
fn both_transports_return_the_same_for_every_manifest_statement() {
    if !TestSql::postgres_selected() {
        return;
    }
    let manifest: Vec<(String, Vec<SqlValue>)> = pg_datapath_statements()
        .into_iter()
        .map(|(sql, params)| (sql.to_owned(), params))
        .chain(pg_background_statements())
        .collect();
    let manifest = &manifest;
    let mut differences = Vec::new();
    let mut runs = 0;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|first| scope.spawn(move || compare(manifest.iter().skip(first).step_by(WORKERS))))
            .collect();
        for worker in workers {
            let (compared, different) = worker.join().unwrap();
            runs += compared;
            differences.extend(different);
        }
    });
    assert!(runs > 8_000, "{runs} comparisons");
    assert!(
        differences.is_empty(),
        "{} of {runs} comparisons differ:\n{}",
        differences.len(),
        differences.join("\n")
    );
}

#[tokio::test]
async fn both_transports_report_a_statement_timeout_as_overload() {
    if !TestSql::postgres_selected() {
        return;
    }
    let db = TestSql::with_schema_unrecorded().unwrap();
    let pg = db.postgres().unwrap();
    let slow = [
        (
            "SELECT set_config('statement_timeout', '200ms', true)",
            vec![],
        ),
        ("SELECT pg_sleep(5)", vec![]),
    ];
    let (pipelined, single_sync) = pg.compare_transports(&slow, false).await;
    for outcome in [pipelined, single_sync.unwrap()] {
        assert!(
            matches!(
                &outcome,
                Err((Some(ErrorPosition::Statement(1)), BridgeError::Sql(e))) if e == "pg: overloaded"
            ),
            "{}",
            class(&outcome)
        );
    }
}
