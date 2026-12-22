use std::collections::{BTreeMap, BTreeSet};

use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use super::{
    equal, generation, md5_hex, minted_ms, put_mark, waiting_record, BlobEntry, BlobStore, Budget,
    Clock, Copied, Copier, CopyCounts, HttpSend, Item, Kek, Known, Named, Phase, Place, Plan, Read,
    ReadChunk, Span, UnixMs, Walked, What, CONCURRENCY, JOB_COPIES, MAX_KEY_BYTES, SWEEP_RECORDS,
    WALK_INTERVAL_MS, WANT_KEY,
};

const PREFIX: &str = "h:";
const AFTER_KEY: &str = "rc/held-after";
/// When a pass last left an expired hold to the walk.
const LEFT_KEY: &str = "rc/held-left";
const QUOTA: usize = JOB_COPIES / 4;
const MAX_AGE_MS: i64 = 6 * 60 * 60 * 1000;

#[derive(Default, Deserialize, Serialize)]
struct Rotation {
    pass: i64,
    key: String,
}

fn stamped(key: &str) -> Option<(i64, u32)> {
    let at = minted_ms(key).filter(|_| generation(key))?;
    Some((at, u32::try_from(at / 1000).ok()?))
}

fn hold_key(entry: &str, stamp: u32) -> Option<&str> {
    let key = entry.strip_prefix(PREFIX)?;
    (stamped(key)?.1 == stamp).then_some(key)
}

pub(super) fn has_hold(saved: &BTreeMap<String, u32>) -> bool {
    saved
        .iter()
        .any(|(entry, &stamp)| hold_key(entry, stamp).is_some())
}

pub(super) fn retain(
    saved: BTreeMap<String, u32>,
    since: i64,
    parallel: bool,
    trust_prefixes: bool,
) -> BTreeMap<String, u32> {
    let holds: BTreeSet<String> = if parallel {
        saved
            .iter()
            .filter_map(|(entry, &stamp)| hold_key(entry, stamp).map(str::to_owned))
            .take(SWEEP_RECORDS)
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut result: BTreeMap<_, _> = holds
        .iter()
        .map(|key| {
            let entry = format!("{PREFIX}{key}");
            let stamp = saved[&entry];
            (entry, stamp)
        })
        .collect();
    if trust_prefixes {
        let room = SWEEP_RECORDS - result.len();
        let kept = |key: &str| minted_ms(key).is_some_and(|ms| ms >= since) || holds.contains(key);
        let (waits, rest): (BTreeMap<_, _>, BTreeMap<_, _>) = saved
            .into_iter()
            .filter(|(key, _)| kept(waiting_record(key).unwrap_or(key)))
            .partition(|(key, _)| waiting_record(key).is_some_and(|r| holds.contains(r)));
        result.extend(waits);
        result.extend(rest.into_iter().take(room));
    }
    result
}

impl Known {
    fn holds(&self, key: &str) -> bool {
        self.plans.contains_key(&format!("{PREFIX}{key}"))
    }

    pub(super) fn forget_hold(&mut self, key: &str) {
        self.forget(&format!("{PREFIX}{key}"));
    }
}

impl<B: BlobStore, K: Kek, T: Clock, H: HttpSend> Copier<'_, B, K, T, H> {
    pub(super) async fn ask_for_held_walk(&self, known: &mut Known) -> bool {
        if !known.walk_requested {
            known.walk_requested = self.save_time(WANT_KEY, self.clock.now()).await.is_ok();
            known.mark_failed |= !known.walk_requested;
        }
        known.walk_requested
    }

    pub(super) async fn remember_hold(&self, known: &mut Known, key: &str) {
        let Some((_, stamp)) = stamped(key) else {
            self.ask_for_held_walk(known).await;
            return;
        };
        let entry = format!("{PREFIX}{key}");
        if known.plans.contains_key(&entry) {
            return;
        }
        if known.slots() >= SWEEP_RECORDS {
            self.ask_for_held_walk(known).await;
            return;
        }
        known.plans.insert(entry, stamp);
        known.changed = true;
    }

    /// Sends an old generation once every plan it names is over there,
    /// including plans that arrived without a hint. A plan that is still
    /// absent can lose its hint when it is written, so that hold is left to
    /// the walk, as is one whose check fails.
    async fn repair_expired(
        &self,
        key: &str,
        bytes: &[u8],
        plans: &[String],
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
    ) -> Option<Copied> {
        for batch in plans.chunks(CONCURRENCY) {
            if self.spent(budget.started) {
                return None;
            }
            budget.copies += batch.len();
            budget.timing.plan_checks += batch.len() as u64;
            let started = self.clock.now();
            let results = stream::iter(batch)
                .map(|plan| self.plan(plan))
                .buffer_unordered(CONCURRENCY)
                .collect::<Vec<_>>()
                .await;
            budget.timing.plan_ms += self.elapsed_ms(started);
            counts.copied += results.iter().filter(|&&plan| plan == Plan::Sent).count() as u64;
            if results
                .iter()
                .any(|plan| !matches!(plan, Plan::There | Plan::Sent))
            {
                return None;
            }
        }
        if self.spent(budget.started) {
            return None;
        }
        let started = self.clock.now();
        let existing = self.remote.head(self.clock, key).await.ok()?;
        let result = if equal(existing.as_ref(), bytes.len() as u64, &md5_hex(bytes)) {
            Copied::Same
        } else {
            budget.timing.generation_writes += 1;
            self.send(key, bytes).await
        };
        budget.timing.generation_ms += self.elapsed_ms(started);
        Some(result)
    }

    async fn left_lately(&self, pass: UnixMs) -> bool {
        match self.read_time(LEFT_KEY).await {
            Ok(left) => left.is_some_and(|at| pass.0.saturating_sub(at) < WALK_INTERVAL_MS),
            Err(_) => true,
        }
    }

    pub(super) async fn retry_held(
        &self,
        pass: UnixMs,
        span: &Span,
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
        known: &mut Known,
    ) -> Walked {
        self.load_known(known, span).await;
        let mut keys: Vec<(String, i64)> = known
            .plans
            .keys()
            .filter_map(|entry| {
                let key = entry.strip_prefix(PREFIX)?;
                let at = minted_ms(key)?;
                (at < span.since).then(|| (key.to_owned(), at))
            })
            .collect();
        if keys.is_empty() {
            return Walked::End;
        }
        let after: Rotation = self
            .read_mark(AFTER_KEY, MAX_KEY_BYTES + 64)
            .await
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .filter(|rotation: &Rotation| generation(&rotation.key))
            .unwrap_or_default();
        if after.pass >= pass.0 && !after.key.is_empty() {
            return Walked::End;
        }
        let has_expired = |written: i64| pass.0.saturating_sub(written) >= MAX_AGE_MS;
        let start = keys.partition_point(|(key, _)| *key <= after.key);
        keys.rotate_left(start);
        let mut done = 0;
        let mut outage = false;
        for (key, written) in &keys {
            if budget.copies >= QUOTA || self.spent(budget.started) {
                break;
            }
            let first = budget.copies == 0;
            let remaining = QUOTA - budget.copies;
            budget.copies += 1;
            let expired = has_expired(*written);

            let waiting = known.waiting(key).filter(|_| !expired);
            if let Some(plan) = waiting {
                if self.arrived(plan).await == Some(false) {
                    counts.records += 1;
                    counts.pending += 1;
                    counts.plan_blocked += 1;
                    budget.timing.plan_waits += 1;
                    done += 1;
                    continue;
                }
            }

            let started = self.clock.now();
            let read = self.read_generation(key, None, true).await;
            budget.timing.generation_reads += 1;
            budget.timing.generation_ms += self.elapsed_ms(started);
            if matches!(read, Read::Is(Copied::Gone)) {
                known.forget(key);
                known.forget_hold(key);
                done += 1;
                continue;
            }
            if expired {
                if let Read::Generation {
                    bytes,
                    named: Named::Plans(plans),
                } = &read
                {
                    if plans.len() < remaining {
                        let repaired = self.repair_expired(key, bytes, plans, budget, counts).await;
                        if matches!(repaired, Some(Copied::Done | Copied::Same)) {
                            counts.records += 1;
                            counts.bytes += bytes.len() as u64;
                            counts.copied += u64::from(repaired == Some(Copied::Done));
                            counts.same += u64::from(repaired == Some(Copied::Same));
                            budget.timing.held_repaired += 1;
                            known.forget(key);
                            known.forget_hold(key);
                        }
                    }
                }
                done += 1;
                continue;
            }
            let mut place = Place::first(Phase::Held, pass);
            let (size, of, cost) = match &read {
                Read::Generation { bytes, named } => {
                    let of = named.extents();
                    let segments = match named {
                        Named::Plans(_) => 0,
                        Named::Segments(head) => head.segments.len(),
                    };
                    (
                        bytes.len() as u64,
                        of,
                        1 + of - known.confirmed(&place, key, named) + segments,
                    )
                }
                _ => (0, 0, 1),
            };
            let oversized = cost > remaining;
            if oversized && !first {
                break;
            }
            budget.copy_limit = if oversized { JOB_COPIES } else { QUOTA };
            let entry = BlobEntry {
                key: key.clone(),
                size,
                md5: String::new(),
            };
            let input = ReadChunk {
                items: &[Item {
                    entry: &entry,
                    what: What::Copy(None),
                }],
                records: vec![(0, read)],
            };
            let chunk = self
                .copy_read_chunk(input, span, &mut place, budget, counts, known)
                .await;
            budget.copy_limit = JOB_COPIES;
            if chunk.finished == 0 {
                known.keep_for_retry(key, place.plans as usize, of);
            }
            done += 1;
            outage = chunk.outage;
            if oversized || outage {
                break;
            }
        }
        // Once a hold has expired, later slices can take longer than the walk
        // to settle what this one left. An expired hold goes only when that
        // walk is asked for. The walk can run before a missing plan is written,
        // so for a day each hold that expires asks for another.
        let unrepaired = keys[..done]
            .iter()
            .filter(|(key, written)| has_expired(*written) && known.holds(key));
        let left: Vec<_> = unrepaired.chain(&keys[done..]).collect();
        let late = keys.iter().any(|(_, written)| has_expired(*written));
        if late
            && (!left.is_empty() || self.left_lately(pass).await)
            && self.ask_for_held_walk(known).await
        {
            let expired: Vec<_> = left.iter().filter(|(_, at)| has_expired(*at)).collect();
            if !expired.is_empty() && self.save_time(LEFT_KEY, pass).await.is_err() {
                known.mark_failed = true;
            } else {
                for (key, _) in expired {
                    known.forget(key);
                    known.forget_hold(key);
                }
            }
            budget.timing.held_walk_requested += left.len().max(1) as u64;
        }
        if let Some((key, _)) = keys[..done].last() {
            let mark = Rotation {
                pass: pass.0,
                key: key.clone(),
            };
            let bytes = serde_json::to_vec(&mark).unwrap_or_default();
            known.mark_failed |= put_mark(self.safety, AFTER_KEY, bytes).await.is_err();
        }
        if outage {
            Walked::Outage
        } else {
            Walked::End
        }
    }
}
