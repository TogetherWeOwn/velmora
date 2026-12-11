//! The jobs an isolate runs, held where a later invocation can reach
//! them.
//!
//! A job holds a [`Charge`](crate::ingress::Charge) against the
//! isolate's byte budget, an extent in memory and its sockets. All of it
//! is given back when the future of the job is dropped. An invocation
//! that the runtime cancels (the queue's connection to the consumer is
//! lost, say) is not dropped: its future is never polled again, and
//! nothing ever runs its destructors. The isolate lives on and serves
//! the next invocations with those bytes still charged; after a few such
//! jobs every job waits for room that never comes.
//!
//! So a job does not live in the frame of its invocation. The invocation
//! puts it in the isolate's [`JobTable`] and polls it there
//! ([`JobTable::run`]). A job that ends, or whose invocation is dropped,
//! leaves the table. One that is still there after
//! [`JOB_MAX_AGE_MS`] belongs to an invocation that is gone, since the
//! platform ends every invocation before that: [`JobTable::reap`] drops
//! it, which gives back its charge and its memory together. A charge is
//! therefore never given back while its memory may still be in use.
//!
//! Sixteen minutes is long: cancelled invocations come in bursts, and a
//! few of them hold the budget of an isolate until then. So a live
//! invocation also marks its job every [`JOB_BEAT_MS`]
//! ([`Running::seen`]), on a timer of its own. The timers of a cancelled
//! invocation never fire, so its job stops being marked, and
//! [`JobTable::reap_quiet`] drops a job not marked for [`JOB_QUIET_MS`].
//! Should a live invocation be that late once, its job is dropped and
//! its message is tried again: nothing is given back twice, and no
//! memory stays in use behind a charge that was returned.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use futures_util::future::LocalBoxFuture;

use crate::types::UnixMs;

/// An invocation of a queue consumer is ended by the platform
/// after 15 minutes of wall time, so nothing polls a job older than
/// that. Only for jobs that run inside one such invocation.
pub const JOB_MAX_AGE_MS: i64 = 16 * 60 * 1000;

pub const JOB_BEAT_MS: i64 = 5_000;

pub const JOB_QUIET_MS: i64 = 60_000;

/// How long an invocation waits for its job: 13 minutes. After that it
/// drops the job and has the message tried again.
///
/// The beat is a timer that is always pending, so the runtime never
/// sees an invocation whose job waits on something that cannot come as
/// hung, which it ended at once when the job was awaited alone. This
/// limit ends such an invocation instead. It is under the 15 minutes
/// the platform gives an invocation of a queue consumer, so the job is
/// dropped inside its own invocation and the retry is asked for rather
/// than left to the platform; and it is about twice the longest
/// invocation that succeeded in a day of production (393 s), so no job
/// that was going to end is cut short. A job has no shorter limit of
/// its own to go by: it renews its lease for as long as it runs.
pub const JOB_WAIT_MS: i64 = 13 * 60 * 1000;

pub const JOB_GROUP_START_MS: i64 = 60_000;

const _: () = assert!(JOB_WAIT_MS < JOB_MAX_AGE_MS - 2 * 60 * 1000);
const _: () = assert!(JOB_GROUP_START_MS + JOB_WAIT_MS <= 14 * 60 * 1000);
const _: () = assert!(JOB_BEAT_MS * 4 <= JOB_QUIET_MS);

#[derive(Debug, PartialEq, Eq)]
pub enum Ran<T> {
    Done(T),
    Dropped { unmarked_ms: i64 },
    Overdue { waited_ms: i64 },
}

struct Slot<'a, T> {
    id: u64,
    started: UnixMs,
    seen: UnixMs,
    job: Option<LocalBoxFuture<'a, T>>,
}

struct Inner<'a, T> {
    next_id: Cell<u64>,
    slots: RefCell<Vec<Slot<'a, T>>>,
    reaped: Cell<u64>,
}

impl<'a, T> Inner<'a, T> {
    fn remove(&self, id: u64) -> Option<Slot<'a, T>> {
        let mut slots = self.slots.borrow_mut();
        let at = slots.iter().position(|s| s.id == id)?;
        Some(slots.swap_remove(at))
    }
}

pub struct JobTable<'a, T> {
    inner: Rc<Inner<'a, T>>,
}

impl<T> Clone for JobTable<'_, T> {
    fn clone(&self) -> Self {
        JobTable {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<T> Default for JobTable<'_, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, T> JobTable<'a, T> {
    pub fn new() -> Self {
        JobTable {
            inner: Rc::new(Inner {
                next_id: Cell::new(0),
                slots: RefCell::new(Vec::new()),
                reaped: Cell::new(0),
            }),
        }
    }

    pub fn run(&self, now: UnixMs, job: impl Future<Output = T> + 'a) -> Running<'a, T> {
        let id = self.inner.next_id.get();
        self.inner.next_id.set(id.wrapping_add(1));
        self.inner.slots.borrow_mut().push(Slot {
            id,
            started: now,
            seen: now,
            job: Some(Box::pin(job)),
        });
        Running {
            inner: Rc::clone(&self.inner),
            id,
        }
    }

    /// The future that ran a dropped job is not woken, on purpose: were
    /// its invocation cancelled, a wake would resume that invocation
    /// inside this one. Should it be alive after all, it learns of the
    /// drop when something else wakes it.
    pub fn reap(&self, now: UnixMs, max_age_ms: i64) -> usize {
        self.reap_where(|s| now.0.saturating_sub(s.started.0) >= max_age_ms)
    }

    pub fn reap_quiet(&self, now: UnixMs, max_quiet_ms: i64) -> usize {
        self.reap_where(|s| now.0.saturating_sub(s.seen.0) >= max_quiet_ms)
    }

    fn reap_where(&self, gone: impl Fn(&Slot<'a, T>) -> bool) -> usize {
        let mut n = 0;
        loop {
            let old = {
                let mut slots = self.inner.slots.borrow_mut();
                let at = slots.iter().position(&gone);
                at.map(|at| slots.swap_remove(at))
            };
            let Some(old) = old else {
                return n;
            };
            n += 1;
            self.inner
                .reaped
                .set(self.inner.reaped.get().saturating_add(1));
            drop(old);
        }
    }

    pub fn len(&self) -> usize {
        self.inner.slots.borrow().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn oldest(&self) -> Option<UnixMs> {
        self.inner.slots.borrow().iter().map(|s| s.started).min()
    }

    pub fn reaped(&self) -> u64 {
        self.inner.reaped.get()
    }
}

#[must_use = "a job runs only while this is polled"]
pub struct Running<'a, T> {
    inner: Rc<Inner<'a, T>>,
    id: u64,
}

impl<T> Running<'_, T> {
    pub fn seen(&self, now: UnixMs) {
        let mut slots = self.inner.slots.borrow_mut();
        if let Some(slot) = slots.iter_mut().find(|s| s.id == self.id) {
            if now.0 > slot.seen.0 {
                slot.seen = now;
            }
        }
    }
}

impl<T> Running<'_, T> {
    pub async fn marked<B>(
        mut self,
        started: UnixMs,
        now: impl Fn() -> UnixMs,
        beat: impl Fn() -> B,
    ) -> Ran<T>
    where
        B: Future<Output = ()>,
    {
        use futures_util::future::{select, Either};
        let mut marked = started;
        loop {
            let timer = Box::pin(beat());
            match select(self, timer).await {
                Either::Left((Some(out), _)) => return Ran::Done(out),
                Either::Left((None, _)) => {
                    return Ran::Dropped {
                        unmarked_ms: now().0.saturating_sub(marked.0),
                    }
                }
                Either::Right(((), running)) => {
                    self = running;
                    marked = now();
                    let waited_ms = marked.0.saturating_sub(started.0);
                    if waited_ms >= JOB_WAIT_MS {
                        return Ran::Overdue { waited_ms };
                    }
                    self.seen(marked);
                }
            }
        }
    }
}

impl<T> Future for Running<'_, T> {
    type Output = Option<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let job = {
            let mut slots = self.inner.slots.borrow_mut();
            slots
                .iter_mut()
                .find(|s| s.id == self.id)
                .and_then(|s| s.job.take())
        };
        let Some(mut job) = job else {
            return Poll::Ready(None);
        };
        match job.as_mut().poll(cx) {
            Poll::Ready(out) => {
                let slot = self.inner.remove(self.id);
                drop(slot);
                drop(job);
                Poll::Ready(Some(out))
            }
            Poll::Pending => {
                let mut slots = self.inner.slots.borrow_mut();
                match slots.iter_mut().find(|s| s.id == self.id) {
                    Some(slot) => {
                        slot.job = Some(job);
                        Poll::Pending
                    }
                    None => {
                        drop(slots);
                        drop(job);
                        Poll::Ready(None)
                    }
                }
            }
        }
    }
}

impl<T> Drop for Running<'_, T> {
    fn drop(&mut self) {
        let slot = self.inner.remove(self.id);
        drop(slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress::ByteBudget;
    use futures_util::future::pending;
    use futures_util::FutureExt;

    const MIB: u64 = 1024 * 1024;

    async fn stuck(budget: Rc<ByteBudget>, bytes: u64) -> i32 {
        let _charge = budget.charge_job(bytes).await.expect("room");
        pending().await
    }

    #[test]
    fn a_job_that_ends_or_is_dropped_leaves_the_table_and_gives_its_bytes_back() {
        let budget = Rc::new(ByteBudget::new(72 * MIB));
        let table = JobTable::new();
        let b = Rc::clone(&budget);
        let done = table.run(UnixMs(0), async move {
            let _charge = b.charge_job(22 * MIB).await.expect("room");
            7
        });
        assert_eq!(table.len(), 1);
        assert_eq!(done.now_or_never(), Some(Some(7)));
        assert_eq!((table.len(), budget.in_use()), (0, 0));

        let mut dropped = table.run(UnixMs(0), stuck(Rc::clone(&budget), 22 * MIB));
        assert!((&mut dropped).now_or_never().is_none());
        assert_eq!((table.len(), budget.in_use()), (1, 22 * MIB));
        drop(dropped);
        assert_eq!((table.len(), budget.in_use()), (0, 0));
        assert_eq!(table.reaped(), 0);
    }

    #[test]
    fn an_abandoned_job_gives_its_bytes_back_once_it_is_too_old_to_be_running() {
        let budget = Rc::new(ByteBudget::new(72 * MIB));
        let table = JobTable::new();
        for _ in 0..3 {
            let mut job = table.run(UnixMs(1_000), stuck(Rc::clone(&budget), 22 * MIB));
            assert!((&mut job).now_or_never().is_none());
            std::mem::forget(job);
        }
        assert_eq!(budget.in_use(), 66 * MIB);
        assert!(budget.try_charge_job(22 * MIB).is_none());

        assert_eq!(
            table.reap(UnixMs(1_000 + JOB_MAX_AGE_MS - 1), JOB_MAX_AGE_MS),
            0
        );
        assert_eq!((table.len(), budget.in_use()), (3, 66 * MIB));
        assert_eq!(table.oldest(), Some(UnixMs(1_000)));

        assert_eq!(
            table.reap(UnixMs(1_000 + JOB_MAX_AGE_MS), JOB_MAX_AGE_MS),
            3
        );
        assert_eq!((table.len(), budget.in_use()), (0, 0));
        assert_eq!(table.reaped(), 3);
        assert!(budget.try_charge_job(22 * MIB).is_some());
    }

    #[test]
    fn a_job_whose_invocation_went_quiet_gives_its_bytes_back_soon() {
        let budget = Rc::new(ByteBudget::new(72 * MIB));
        let table = JobTable::new();
        let mut live = table.run(UnixMs(1_000), stuck(Rc::clone(&budget), 22 * MIB));
        assert!((&mut live).now_or_never().is_none());
        for _ in 0..2 {
            let mut job = table.run(UnixMs(1_000), stuck(Rc::clone(&budget), 22 * MIB));
            assert!((&mut job).now_or_never().is_none());
            job.seen(UnixMs(3_000));
            std::mem::forget(job);
        }
        assert!(budget.try_charge_job(22 * MIB).is_none());

        let mut now = 3_000;
        while now + JOB_BEAT_MS < 3_000 + JOB_QUIET_MS {
            now += JOB_BEAT_MS;
            live.seen(UnixMs(now));
            assert_eq!(table.reap_quiet(UnixMs(now), JOB_QUIET_MS), 0);
        }
        assert_eq!(
            table.reap_quiet(UnixMs(3_000 + JOB_QUIET_MS - 1), JOB_QUIET_MS),
            0
        );
        assert_eq!((table.len(), budget.in_use()), (3, 66 * MIB));

        live.seen(UnixMs(3_000 + JOB_QUIET_MS));
        assert_eq!(
            table.reap_quiet(UnixMs(3_000 + JOB_QUIET_MS), JOB_QUIET_MS),
            2
        );
        assert_eq!((table.len(), budget.in_use()), (1, 22 * MIB));
        assert_eq!(table.reaped(), 2);
        assert!(budget.try_charge_job(22 * MIB).is_some());

        let late = 3_000 + 10 * JOB_QUIET_MS;
        live.seen(UnixMs(late));
        assert_eq!(
            table.reap_quiet(UnixMs(late + JOB_BEAT_MS), JOB_QUIET_MS),
            0
        );
        assert!((&mut live).now_or_never().is_none());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn an_unmarked_job_is_quiet_from_its_start() {
        let table: JobTable<'_, i32> = JobTable::new();
        let job = table.run(UnixMs(5_000), pending());
        job.seen(UnixMs(4_000));
        assert_eq!(
            table.reap_quiet(UnixMs(5_000 + JOB_QUIET_MS - 1), JOB_QUIET_MS),
            0
        );
        assert_eq!(
            table.reap_quiet(UnixMs(5_000 + JOB_QUIET_MS), JOB_QUIET_MS),
            1
        );
        job.seen(UnixMs(5_000 + JOB_QUIET_MS));
        assert_eq!(job.now_or_never(), Some(None));
    }

    #[test]
    fn a_reaped_job_gives_its_bytes_back_exactly_once() {
        let budget = Rc::new(ByteBudget::new(72 * MIB));
        let table = JobTable::new();
        let mut old = table.run(UnixMs(0), stuck(Rc::clone(&budget), 22 * MIB));
        assert!((&mut old).now_or_never().is_none());
        let mut young = table.run(UnixMs(JOB_MAX_AGE_MS), stuck(Rc::clone(&budget), 30 * MIB));
        assert!((&mut young).now_or_never().is_none());
        assert_eq!(budget.in_use(), 52 * MIB);

        assert_eq!(table.reap(UnixMs(JOB_MAX_AGE_MS), JOB_MAX_AGE_MS), 1);
        assert_eq!((table.len(), budget.in_use()), (1, 30 * MIB));
        assert_eq!((&mut old).now_or_never(), Some(None));
        assert_eq!((&mut old).now_or_never(), Some(None));
        drop(old);
        assert_eq!(table.reap(UnixMs(JOB_MAX_AGE_MS), JOB_MAX_AGE_MS), 0);
        assert_eq!((table.len(), budget.in_use()), (1, 30 * MIB));
        assert!((&mut young).now_or_never().is_none());
        drop(young);
        assert_eq!((table.len(), budget.in_use()), (0, 0));
    }

    #[test]
    fn the_table_is_free_while_a_job_is_polled_or_dropped() {
        struct OnDrop<'a>(JobTable<'a, ()>, Rc<Cell<usize>>);
        impl Drop for OnDrop<'_> {
            fn drop(&mut self) {
                self.1.set(self.0.len() + 100);
            }
        }
        let table: JobTable<'_, ()> = JobTable::new();
        let seen = Rc::new(Cell::new(0));
        let guard = OnDrop(table.clone(), Rc::clone(&seen));
        let inner = table.clone();
        let mut job = table.run(UnixMs(0), async move {
            let _guard = guard;
            inner.reap(UnixMs(JOB_MAX_AGE_MS), JOB_MAX_AGE_MS);
            pending::<()>().await;
        });
        assert_eq!((&mut job).now_or_never(), Some(None));
        assert_eq!(seen.get(), 100);
        assert!(table.is_empty());
    }

    fn beats(clock: &Rc<Cell<i64>>) -> impl Fn() -> LocalBoxFuture<'static, ()> + '_ {
        move || {
            let clock = Rc::clone(clock);
            Box::pin(async move { clock.set(clock.get() + JOB_BEAT_MS) })
        }
    }

    #[test]
    fn a_job_that_never_ends_is_given_up_at_the_wait_limit() {
        let budget = Rc::new(ByteBudget::new(72 * MIB));
        let table = JobTable::new();
        let clock = Rc::new(Cell::new(1_000));
        let running = table.run(UnixMs(1_000), stuck(Rc::clone(&budget), 22 * MIB));
        let ran = running
            .marked(UnixMs(1_000), || UnixMs(clock.get()), beats(&clock))
            .now_or_never()
            .expect("ends without anything waking it but the beats");
        assert_eq!(
            ran,
            Ran::Overdue {
                waited_ms: JOB_WAIT_MS
            }
        );
        assert_eq!((table.len(), budget.in_use()), (0, 0));
        assert_eq!(table.reaped(), 0);
    }

    #[test]
    fn a_waited_job_is_marked_until_it_ends() {
        let table = JobTable::new();
        let clock = Rc::new(Cell::new(0));
        let c = Rc::clone(&clock);
        let t = table.clone();
        let job = std::future::poll_fn(move |_| {
            assert_eq!(t.reap_quiet(UnixMs(c.get()), JOB_QUIET_MS), 0);
            if c.get() >= 10 * 60 * 1000 {
                Poll::Ready(7)
            } else {
                Poll::Pending
            }
        });
        let ran = table
            .run(UnixMs(0), job)
            .marked(UnixMs(0), || UnixMs(clock.get()), beats(&clock))
            .now_or_never();
        assert_eq!(ran, Some(Ran::Done(7)));
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn a_job_dropped_under_its_invocation_reports_how_late_the_mark_was() {
        let table = JobTable::new();
        let clock = Rc::new(Cell::new(0));
        let running = table.run(UnixMs(0), pending::<i32>());
        assert_eq!(table.reap_quiet(UnixMs(70_000), JOB_QUIET_MS), 1);
        clock.set(70_000);
        let ran = running
            .marked(UnixMs(0), || UnixMs(clock.get()), beats(&clock))
            .now_or_never();
        assert_eq!(
            ran,
            Some(Ran::Dropped {
                unmarked_ms: 70_000
            })
        );
    }
}
