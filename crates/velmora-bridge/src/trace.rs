//! Phase timings of a post job, for the Worker's log.
//!
//! A post job notes how long each of its phases took; the Worker takes
//! the record after the job and logs it as one line. The record holds
//! milliseconds and counts only: no extent, key, message-id, provider or
//! host, so the line is safe to log.
//!
//! Records are kept per extent in the isolate, because one isolate runs
//! several jobs at once. A job's extent is leased to it alone, so two
//! running jobs never share a record. Time is the runtime clock, which in
//! a Worker only moves while the job waits on I/O: the phases measure the
//! waits (catalogue, R2, providers), not CPU time.

use core::fmt;
use std::cell::RefCell;
use std::collections::VecDeque;

use crate::types::{ExtentId, UnixMs};

mod job;
pub use job::*;

const MAX_RECORDS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PostTrace {
    pub wait_ms: i64,
    pub permits_ms: i64,
    pub load_ms: i64,
    pub connect_ms: i64,
    pub post_ms: i64,
    pub advance_ms: i64,
    pub total_ms: i64,
    pub sockets: u32,
    pub articles: u32,
    started: i64,
    finished: bool,
}

impl fmt::Display for PostTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "wait_ms={} permits_ms={} load_ms={} connect_ms={} post_ms={} advance_ms={} \
             total_ms={} sockets={} articles={}",
            self.wait_ms,
            self.permits_ms,
            self.load_ms,
            self.connect_ms,
            self.post_ms,
            self.advance_ms,
            self.total_ms,
            self.sockets,
            self.articles
        )
    }
}

thread_local! {
    // Keep start order because clocks from different invocations can disagree.
    static RECORDS: RefCell<VecDeque<(ExtentId, PostTrace)>> = const { RefCell::new(VecDeque::new()) };
}

pub(crate) fn begin(extent: &ExtentId, now: UnixMs) {
    RECORDS.with(|r| {
        let mut r = r.borrow_mut();
        r.retain(|(id, _)| id != extent);
        if r.len() >= MAX_RECORDS {
            r.pop_front();
        }
        let trace = PostTrace {
            started: now.0,
            ..PostTrace::default()
        };
        r.push_back((extent.clone(), trace));
    });
}

pub(crate) fn note(extent: &ExtentId, f: impl FnOnce(&mut PostTrace)) {
    RECORDS.with(|r| {
        if let Some((_, t)) = r.borrow_mut().iter_mut().rfind(|(id, _)| id == extent) {
            f(t);
        }
    });
}

pub(crate) fn finish(extent: &ExtentId, now: UnixMs) {
    note(extent, |t| {
        t.total_ms = now.0 - t.started;
        t.finished = true;
    });
}

pub fn take(extent: &ExtentId) -> Option<PostTrace> {
    RECORDS.with(|r| {
        let mut r = r.borrow_mut();
        let at = r.iter().rposition(|(id, t)| id == extent && t.finished)?;
        r.remove(at).map(|(_, t)| t)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_taken_once_after_its_job_returned() {
        let extent = ExtentId::new("x_trace_once");
        begin(&extent, UnixMs(1_000));
        note(&extent, |t| t.post_ms = 40);
        assert_eq!(take(&extent), None);
        finish(&extent, UnixMs(1_250));
        let t = take(&extent).expect("record");
        assert_eq!((t.post_ms, t.total_ms), (40, 250));
        assert_eq!(take(&extent), None);
    }

    #[test]
    fn the_line_names_no_extent() {
        let extent = ExtentId::new("x_secretive");
        begin(&extent, UnixMs(0));
        finish(&extent, UnixMs(5));
        let line = take(&extent).expect("record").to_string();
        assert!(!line.contains("secretive"), "{line}");
        assert!(line.starts_with("wait_ms=0 ") && line.contains(" total_ms=5 "));
    }

    #[test]
    fn retry_at_capacity_preserves_other_traces() {
        let extents: Vec<_> = (0..MAX_RECORDS)
            .map(|i| ExtentId::new(format!("x_{i}")))
            .collect();
        for extent in &extents {
            begin(extent, UnixMs(0));
            finish(extent, UnixMs(5));
        }

        begin(&extents[0], UnixMs(100));
        finish(&extents[0], UnixMs(191));
        assert_eq!(take(&extents[0]).expect("retry").total_ms, 91);
        for extent in &extents[1..] {
            assert_eq!(take(extent).expect("unrelated trace").total_ms, 5);
        }
    }

    #[test]
    fn a_new_post_preserves_an_overlapping_retry_at_capacity() {
        let retry = ExtentId::new("x_retry");
        let new = ExtentId::new("x_new");
        begin(&retry, UnixMs(0));
        for i in 1..MAX_RECORDS {
            begin(&ExtentId::new(format!("x_{i}")), UnixMs(0));
        }

        begin(&retry, UnixMs(100));
        begin(&new, UnixMs(120));
        finish(&new, UnixMs(125));
        assert_eq!(take(&new).map(|t| t.total_ms), Some(5));
        finish(&retry, UnixMs(129));
        assert_eq!(take(&retry).map(|t| t.total_ms), Some(29));
    }

    #[test]
    fn the_map_stays_bounded() {
        for i in 0..(MAX_RECORDS * 3) {
            begin(&ExtentId::new(format!("x_{i}")), UnixMs(0));
        }
        RECORDS.with(|r| assert!(r.borrow().len() <= MAX_RECORDS));
    }
}

thread_local! {
    static COLD_READS: std::cell::Cell<Option<fn(&str)>> = const { std::cell::Cell::new(None) };
}

/// No key, bucket, message-id or host. An extent that lost more than its
/// parity rebuilds gets a line of its own, with its id.
pub fn log_cold_reads(to: fn(&str)) {
    COLD_READS.with(|log| log.set(Some(to)));
}

thread_local! {
    static ALERTS: std::cell::Cell<Option<fn(&str)>> = const { std::cell::Cell::new(None) };
}

/// No key, bucket, message-id or host.
pub fn log_alerts(to: fn(&str)) {
    ALERTS.with(|log| log.set(Some(to)));
}

thread_local! {
    static SCRUB_RUNS: std::cell::Cell<Option<fn(&str)>> = const { std::cell::Cell::new(None) };
}

/// No key, bucket, message-id or host.
pub fn log_scrub_runs(to: fn(&str)) {
    SCRUB_RUNS.with(|log| log.set(Some(to)));
}

pub(crate) fn scrub_run(line: impl FnOnce() -> String) {
    if let Some(to) = SCRUB_RUNS.with(std::cell::Cell::get) {
        to(&line());
    }
}

pub(crate) fn alert(line: impl FnOnce() -> String) {
    if let Some(to) = ALERTS.with(std::cell::Cell::get) {
        to(&line());
    }
}

pub(crate) fn cold_read(line: impl FnOnce() -> String) {
    if let Some(to) = COLD_READS.with(std::cell::Cell::get) {
        to(&line());
    }
}
