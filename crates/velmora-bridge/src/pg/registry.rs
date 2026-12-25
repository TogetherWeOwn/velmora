//! Opt-in native test coverage recorder. Records SQL identity and wire
//! parameter types, never bound values. Each process has its own append log
//! and writes each statement to it once.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

/// The parameter types this process has written, by statement.
static WRITTEN: Mutex<BTreeMap<String, BTreeSet<Vec<u32>>>> = Mutex::new(BTreeMap::new());

#[derive(serde::Serialize)]
struct Statement<'a> {
    sql: &'a str,
    parameter_oids: Vec<u32>,
}

pub(super) fn record(sql: &str, parameter_oids: impl Iterator<Item = u32>) {
    let Some(dir) = std::env::var_os("VELMORA_PG_STATEMENTS_DIR") else {
        return;
    };
    let parameter_oids: Vec<u32> = parameter_oids.collect();
    let mut written = WRITTEN.lock().expect("PG statement recorder lock");
    if written
        .get(sql)
        .is_some_and(|types| types.contains(&parameter_oids))
    {
        return;
    }
    let path = PathBuf::from(dir).join(format!("{}.jsonl", std::process::id()));
    let mut entry = serde_json::to_vec(&Statement {
        sql,
        parameter_oids: parameter_oids.clone(),
    })
    .expect("serialize PG statement identity");
    entry.push(b'\n');
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(&entry))
        .expect("write PG statement identity to VELMORA_PG_STATEMENTS_DIR");
    written
        .entry(sql.to_owned())
        .or_default()
        .insert(parameter_oids);
}
