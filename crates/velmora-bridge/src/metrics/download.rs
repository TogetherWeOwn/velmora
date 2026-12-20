use std::cell::{Cell, RefCell};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::Rc;

use super::{FailureStage, Point};

#[derive(Clone, Copy)]
pub enum Tier {
    Cache,
    Safety,
}

pub enum Operation {
    Get { range_bytes: u64 },
    ReadBytes(u64),
    Missing,
    ReadError,
    Head,
    Put,
    List,
    Delete,
}

#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Front,
    Part,
    Metadata(&'static str),
}

impl Scope {
    fn source(self) -> &'static str {
        match self {
            Self::Front => "front",
            Self::Part => "part",
            Self::Metadata(operation) => operation,
        }
    }
}

#[derive(Default)]
struct TierCounts {
    gets: u64,
    heads: u64,
    puts: u64,
    lists: u64,
    deletes: u64,
    read_bytes: u64,
    range_bytes: u64,
    missing: u64,
    read_errors: u64,
}

#[derive(Default)]
struct Counts {
    cache: TierCounts,
    safety: TierCounts,
    stalls: u64,
    provider_retries: u64,
    uncounted_misses: u64,
    unsure_misses: u64,
}

pub(crate) struct ReadActivity {
    write: fn(&Point),
    scope: Scope,
    counts: RefCell<Counts>,
}

thread_local! {
    static SINK: Cell<Option<fn(&Point)>> = const { Cell::new(None) };
    static CURRENT: RefCell<Option<Rc<ReadActivity>>> = const { RefCell::new(None) };
}

pub fn set_sink(write: Option<fn(&Point)>) {
    SINK.set(write);
}

pub(crate) fn current() -> Option<Rc<ReadActivity>> {
    CURRENT.with_borrow(Clone::clone)
}

pub(crate) fn observe<T>(
    scope: Scope,
    read: Pin<Box<impl Future<Output = T>>>,
) -> impl Future<Output = T> {
    let activity = SINK.get().map(|write| {
        Rc::new(ReadActivity {
            write,
            scope,
            counts: RefCell::default(),
        })
    });
    scoped(activity, read)
}

pub(crate) fn observe_metadata<T>(
    operation: &'static str,
    read: impl Future<Output = T>,
) -> impl Future<Output = T> {
    observe(Scope::Metadata(operation), Box::pin(read))
}

pub(crate) fn scoped<T>(
    mut activity: Option<Rc<ReadActivity>>,
    mut read: Pin<Box<impl Future<Output = T>>>,
) -> impl Future<Output = T> {
    struct RestoreActivity<'a> {
        saved: Option<Rc<ReadActivity>>,
        activity: &'a mut Option<Rc<ReadActivity>>,
    }
    impl Drop for RestoreActivity<'_> {
        fn drop(&mut self) {
            *self.activity = CURRENT.replace(self.saved.take());
        }
    }
    poll_fn(move |cx| {
        if activity.is_none() {
            return read.as_mut().poll(cx);
        }
        let saved = CURRENT.replace(activity.take());
        let _restore = RestoreActivity {
            saved,
            activity: &mut activity,
        };
        read.as_mut().poll(cx)
    })
}

pub fn record(tier: Tier, op: Operation) {
    CURRENT.with_borrow(|slot| {
        let Some(activity) = slot else { return };
        let mut counts = activity.counts.borrow_mut();
        let tier = match tier {
            Tier::Cache => &mut counts.cache,
            Tier::Safety => &mut counts.safety,
        };
        match op {
            Operation::Get { range_bytes } => {
                tier.gets += 1;
                tier.range_bytes += range_bytes;
            }
            Operation::ReadBytes(bytes) => tier.read_bytes += bytes,
            Operation::Missing => tier.missing += 1,
            Operation::ReadError => tier.read_errors += 1,
            Operation::Head => tier.heads += 1,
            Operation::Put => tier.puts += 1,
            Operation::List => tier.lists += 1,
            Operation::Delete => tier.deletes += 1,
        }
    });
}

pub(crate) fn stalled_piece() {
    CURRENT.with_borrow(|slot| {
        if let Some(activity) = slot {
            activity.counts.borrow_mut().stalls += 1;
        }
    });
}

pub(crate) fn provider_retry() {
    CURRENT.with_borrow(|slot| {
        if let Some(activity) = slot {
            activity.counts.borrow_mut().provider_retries += 1;
        }
    });
}

pub(crate) fn uncounted_miss() {
    CURRENT.with_borrow(|slot| {
        if let Some(activity) = slot {
            activity.counts.borrow_mut().uncounted_misses += 1;
        }
    });
}

pub(crate) fn unsure_miss() {
    CURRENT.with_borrow(|slot| {
        if let Some(activity) = slot {
            activity.counts.borrow_mut().unsure_misses += 1;
        }
    });
}

impl Drop for ReadActivity {
    fn drop(&mut self) {
        let Counts {
            cache,
            safety,
            stalls,
            provider_retries,
            uncounted_misses,
            unsure_misses,
        } = self.counts.get_mut();
        let attempts = [
            cache.gets,
            safety.gets,
            cache.heads,
            safety.heads,
            cache.puts,
            safety.puts,
            cache.lists,
            safety.lists,
        ];
        let (index, doubles) = if matches!(self.scope, Scope::Metadata(_)) {
            (
                "metadata.r2.v1",
                attempts
                    .into_iter()
                    .chain([cache.deletes, safety.deletes])
                    .map(|n| n as f64)
                    .collect(),
            )
        } else {
            if attempts.iter().all(|&count| count == 0)
                && *uncounted_misses == 0
                && *unsure_misses == 0
            {
                return;
            }
            (
                "get.r2.v1",
                attempts
                    .into_iter()
                    .chain([
                        cache.read_bytes,
                        safety.read_bytes,
                        cache.range_bytes,
                        safety.range_bytes,
                        cache.missing,
                        safety.missing,
                        cache.read_errors,
                        safety.read_errors,
                        *stalls,
                        *provider_retries,
                        *uncounted_misses + *unsure_misses,
                        *unsure_misses,
                    ])
                    .map(|n| n as f64)
                    .collect(),
            )
        };
        (self.write)(&Point {
            index,
            blobs: vec![index, self.scope.source()],
            colo: "-".into(),
            doubles,
            failure: None,
            tier: None,
        });
    }
}

impl ReadActivity {
    pub(crate) fn body_error(&self, stage: FailureStage, kind: &'static str) {
        (self.write)(&Point {
            index: "get.body_error.v1",
            blobs: vec!["get.body_error.v1", self.scope.source(), stage.code(), kind],
            colo: "-".into(),
            doubles: vec![],
            failure: None,
            tier: None,
        });
    }
}

pub fn body_point(ranged: bool, bytes: u64, expected_bytes: u64, part_retries: u64) -> Point {
    Point {
        index: "get.body.v1",
        blobs: vec!["get.body.v1", if ranged { "range" } else { "full" }],
        colo: "-".into(),
        doubles: vec![bytes as f64, expected_bytes as f64, part_retries as f64],
        failure: None,
        tier: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    thread_local! {
        static POINTS: RefCell<Vec<Point>> = const { RefCell::new(Vec::new()) };
    }

    #[test]
    fn metadata_routes_report_zero_operations_and_count_attempts() {
        set_sink(Some(|point| {
            POINTS.with_borrow_mut(|points| points.push(point.clone()))
        }));
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut head = std::pin::pin!(observe_metadata("HeadObject", async {}));
            let mut list = std::pin::pin!(observe_metadata("ListObjects", async {
                record(Tier::Safety, Operation::Get { range_bytes: 0 });
                record(Tier::Cache, Operation::List);
                record(Tier::Cache, Operation::List);
                record(Tier::Safety, Operation::Delete);
            }));
            assert!(head.as_mut().poll(&mut cx).is_ready());
            assert!(list.as_mut().poll(&mut cx).is_ready());
        }
        assert!(current().is_none());
        let mut points = POINTS.with_borrow_mut(std::mem::take);
        points.sort_by_key(|point| point.blobs[1]);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].blobs, ["metadata.r2.v1", "HeadObject"]);
        assert_eq!(points[0].doubles, [0.; 10]);
        assert_eq!(points[1].blobs, ["metadata.r2.v1", "ListObjects"]);
        assert_eq!(points[1].doubles, [0., 1., 0., 0., 0., 0., 2., 0., 0., 1.]);
        set_sink(None);
    }

    #[test]
    fn interleaved_gets_keep_separate_counts_after_headers_and_on_cancel() {
        set_sink(Some(|point| {
            POINTS.with_borrow_mut(|points| points.push(point.clone()))
        }));
        let mut cx = Context::from_waker(Waker::noop());
        let mut front = Box::pin(observe(
            Scope::Front,
            Box::pin(async {
                record(Tier::Cache, Operation::Get { range_bytes: 4096 });
                std::future::pending::<()>().await;
            }),
        ));
        {
            let mut child = std::pin::pin!(observe(
                Scope::Part,
                Box::pin(async {
                    record(Tier::Cache, Operation::Get { range_bytes: 2048 });
                    record(Tier::Cache, Operation::Missing);
                    record(Tier::Safety, Operation::Head);
                    record(Tier::Cache, Operation::Put);
                    current()
                })
            ));
            assert!(front.as_mut().poll(&mut cx).is_pending());
            record(Tier::Cache, Operation::List);
            let Poll::Ready(activity) = child.as_mut().poll(&mut cx) else {
                panic!("child headers should be ready");
            };
            assert!(POINTS.with_borrow(Vec::is_empty));
            let mut body = std::pin::pin!(scoped(
                activity,
                Box::pin(async {
                    record(Tier::Cache, Operation::Get { range_bytes: 2048 });
                    record(Tier::Cache, Operation::ReadBytes(2048));
                })
            ));
            assert!(body.as_mut().poll(&mut cx).is_ready());
        }
        let points = POINTS.with_borrow_mut(std::mem::take);
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].blobs, ["get.r2.v1", "part"]);
        assert_eq!(
            points[0].doubles[0..9],
            [2., 0., 0., 1., 1., 0., 0., 0., 2048.]
        );
        assert_eq!(points[0].doubles[9..15], [0., 4096., 0., 1., 0., 0.]);
        assert!(current().is_none());
        drop(front);
        let points = POINTS.with_borrow_mut(std::mem::take);
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].blobs, ["get.r2.v1", "front"]);
        assert_eq!(points[0].doubles[0], 1.);
        assert_eq!(points[0].doubles[6], 0.);

        for (miss, expected) in [
            (None, vec![]),
            (Some(uncounted_miss as fn()), vec![(1., 0.)]),
            (Some(unsure_miss), vec![(1., 1.)]),
        ] {
            let mut unfilled = Box::pin(observe(
                Scope::Front,
                Box::pin(async move {
                    if let Some(miss) = miss {
                        miss();
                    }
                }),
            ));
            assert!(unfilled.as_mut().poll(&mut cx).is_ready());
            drop(unfilled);
            let points = POINTS.with_borrow_mut(std::mem::take);
            let lost: Vec<_> = points
                .iter()
                .map(|point| (point.doubles[18], point.doubles[19]))
                .collect();
            assert_eq!(lost, expected, "a read without R2 calls");
        }
        set_sink(None);
    }
}
