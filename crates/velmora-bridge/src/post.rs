use core::cell::{Cell, RefCell};
use core::task::{Poll, Waker};
use std::collections::VecDeque;

use futures_util::future::{join, join_all, poll_fn};
use futures_util::lock::Mutex;
use sha2::{Digest, Sha256};
use velmora::article::{assemble_article_with, OBFUSCATED_YENC_NAME_LEN};
use velmora::nntp::{is_retryable_post_error, NntpClient, PostOutcome, MAX_POST_ATTEMPTS};
use velmora::rng::{uniform_below, SystemRng};
use velmora::transport::Transport;
use velmora::yenc::{encode_segment_vec, SegmentParams};

use crate::articles::article_spans;
use crate::fetch::{forgiven, job_holder, report_health, Health, ProviderSession};
use crate::jobs::{parity_job_bytes, JOB_OVERHEAD_BYTES};
use crate::parity::{self, ParityPlan};
use crate::plan::{draw, pack_seeded, StoredPlan};
use crate::pool::Pool;
use crate::ports::{
    BlobStore, BodyOutcome, Bridge, Catalog, Clock, JobSink, Kek, Lease, NntpConnector,
    NntpSession, Permit, PermitClass, SizeOutcome, LEASE_SECS, MAX_QUEUE_DELAY_SECS,
    NNTP_CALL_SECS, PERMIT_SECS,
};
use crate::recovery::write_stored_plan;
use crate::types::{
    valid_yenc_name, ArticleRow, ArticleState, BridgeError, ExtentRow, FailClass, JobExtent,
    JobOutcome, OutboxStage, ProviderConfig, Result, SafetyState, SizeCommand, UnixMs,
};

pub async fn stored_size<T: Transport>(
    client: &mut NntpClient<T>,
    message_id: &str,
    how: SizeCommand,
) -> Result<SizeOutcome> {
    let mut sizes = stored_sizes(client, &[message_id], Some(how)).await?;
    sizes.pop().ok_or(BridgeError::Invalid("message-id"))
}

pub async fn stored_sizes<T: Transport>(
    client: &mut NntpClient<T>,
    message_ids: &[&str],
    how: Option<SizeCommand>,
) -> Result<Vec<SizeOutcome>> {
    let plain = |c: char| c == '<' || c == '>' || c.is_whitespace() || c.is_control();
    for id in message_ids {
        if id.is_empty() || id.chars().any(plain) {
            return Err(BridgeError::Invalid("message-id"));
        }
    }
    let Some(how) = how else {
        let found = client.stat_many(message_ids).await?;
        return Ok(found
            .into_iter()
            .map(|there| match there {
                true => SizeOutcome::Present(None),
                false => SizeOutcome::Missing,
            })
            .collect());
    };
    let (verb, expect) = match how {
        SizeCommand::Hdr => ("HDR :bytes", 225),
        SizeCommand::Over => ("OVER", 224),
        SizeCommand::Head => ("HEAD", 221),
    };
    for id in message_ids {
        client.raw_send(&format!("{verb} <{id}>")).await?;
    }
    let mut out: Vec<Option<SizeOutcome>> = Vec::with_capacity(message_ids.len());
    let mut block = Vec::new();
    for id in message_ids {
        let reply = client.raw_reply().await?;
        if reply.code == 430 {
            out.push(Some(SizeOutcome::Missing));
            continue;
        }
        if reply.code != expect {
            out.push(None);
            continue;
        }
        block.clear();
        client.raw_dot_block(&mut block).await?;
        let named = format!("<{id}>");
        if how == SizeCommand::Head && !head_names(&reply.text, &named) {
            return Err(
                velmora::Error::Malformed("HEAD reply names another article".into()).into(),
            );
        }
        out.push(match reported_size(&block, &named, how) {
            Some(Reported::Own(size)) => Some(SizeOutcome::Present(Some(size))),
            Some(Reported::Carried(size)) => Some(SizeOutcome::Carried(size)),
            None if how == SizeCommand::Head => Some(SizeOutcome::Present(None)),
            None => None,
        });
    }
    let asked = message_ids.iter().zip(&out);
    let again: Vec<&str> = asked
        .filter(|(_, answer)| answer.is_none())
        .map(|(id, _)| *id)
        .collect();
    let mut found = Vec::new();
    if !again.is_empty() {
        found = client.stat_many(&again).await?;
    }
    if found.len() != again.len() {
        return Err(BridgeError::Invalid("STAT answers"));
    }
    let mut found = found.into_iter();
    let sizes = out.into_iter().map(|answer| match answer {
        Some(answer) => answer,
        None => match found.next() {
            Some(true) => SizeOutcome::Present(None),
            _ => SizeOutcome::Missing,
        },
    });
    Ok(sizes.collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reported {
    Own(u64),
    Carried(u64),
}

/// Whether the text of a `221` reply (`n <message-id> ...`) names the
/// article `named`: in its second field, where `STAT` is read too. The
/// same id further on in the line is free text.
fn head_names(text: &str, named: &str) -> bool {
    text.split_whitespace().nth(1) == Some(named)
}

fn reported_size(block: &[u8], named: &str, how: SizeCommand) -> Option<Reported> {
    let text = core::str::from_utf8(block).ok()?;
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let number = |v: &str| {
        let v = v.trim();
        (!v.is_empty() && v.len() <= 15 && v.bytes().all(|b| b.is_ascii_digit()))
            .then(|| v.parse::<u64>().ok())
            .flatten()
    };
    match how {
        SizeCommand::Hdr => {
            let mut lines = lines.filter(|l| !l.is_empty());
            let (line, more) = (lines.next()?, lines.next());
            let mut words = line.split_whitespace();
            let (_, value, rest) = (words.next()?, words.next()?, words.next());
            match (more, rest) {
                (None, None) => number(value).map(Reported::Own),
                _ => None,
            }
        }
        SizeCommand::Over => {
            let mut lines = lines.filter(|l| !l.is_empty());
            let (line, more) = (lines.next()?, lines.next());
            let fields: Vec<&str> = line.split('\t').collect();
            match more.is_none() && fields.get(4).map(|f| f.trim()) == Some(named) {
                true => number(fields.get(6)?).map(Reported::Own),
                false => None,
            }
        }
        SizeCommand::Head => {
            // The headers end at the first empty line. `Bytes:` is the
            // provider's own count; `X-Received-Bytes:` came with the
            // article.
            let (mut own, mut carried) = (None, None);
            for line in lines.by_ref().take_while(|l| !l.is_empty()) {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                if name.eq_ignore_ascii_case("bytes") {
                    own = own.or(Some(number(value)));
                } else if name.eq_ignore_ascii_case("x-received-bytes") {
                    carried = carried.or(Some(number(value)));
                }
            }
            match own {
                Some(own) => own.map(Reported::Own),
                None => carried.flatten().map(Reported::Carried),
            }
        }
    }
}

impl<T: Transport> NntpSession for NntpClient<T> {
    async fn post(&mut self, message_id: &str, article: &[u8]) -> Result<PostOutcome> {
        Ok(self.post_article(message_id, article).await?)
    }

    async fn post_observed(
        &mut self,
        message_id: &str,
        article: &[u8],
        written: impl FnOnce(),
    ) -> Result<PostOutcome> {
        Ok(self
            .post_article_observed(message_id, article, written)
            .await?)
    }

    async fn stat(&mut self, message_id: &str) -> Result<bool> {
        match NntpClient::stat(self, message_id).await {
            Ok(_) => Ok(true),
            Err(velmora::Error::ArticleNotFound(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    async fn head_exists(&mut self, message_id: &str) -> Result<Option<bool>> {
        Ok(NntpClient::head_exists(self, message_id).await?)
    }

    async fn body_exists(&mut self, message_id: &str) -> Result<Option<bool>> {
        Ok(Some(NntpClient::body_exists(self, message_id).await?))
    }

    async fn size(&mut self, message_id: &str, how: SizeCommand) -> Result<SizeOutcome> {
        stored_size(self, message_id, how).await
    }

    async fn ask_many(
        &mut self,
        message_ids: &[&str],
        how: Option<SizeCommand>,
    ) -> Result<Vec<SizeOutcome>> {
        stored_sizes(self, message_ids, how).await
    }

    async fn body(&mut self, message_id: &str, out: &mut Vec<u8>) -> Result<BodyOutcome> {
        match self.body_to(message_id, out).await {
            Ok(()) => Ok(BodyOutcome::Found),
            // A single-line reply: the session stays at a command boundary.
            Err(velmora::Error::ArticleNotFound(_)) => Ok(BodyOutcome::Missing),
            Err(e) => Err(e.into()),
        }
    }

    async fn quit(self) {
        NntpClient::quit(self).await;
    }
}

const RETRY_BASE_SECS: u32 = 60;
const RETRY_MAX_SECS: u32 = 3600;
const CATALOG_RETRY_SECS: u32 = 60;
const NO_PERMIT_MIN_SECS: u32 = 15;
const NO_PERMIT_SPREAD_SECS: u32 = 46;

#[derive(Debug)]
pub(crate) enum Stop {
    Fenced,
    NoPermit,
    Refused,
    Cooling(UnixMs),
    Fail(FailClass, Option<u32>),
    Catalog,
    Session(BridgeError),
}

impl Stop {
    pub(crate) fn fail(class: FailClass) -> Stop {
        Stop::Fail(class, None)
    }
}

impl From<BridgeError> for Stop {
    fn from(e: BridgeError) -> Stop {
        match e {
            BridgeError::Nntp(
                velmora::Error::PostProhibited(_) | velmora::Error::NoPermission(_),
            ) => Stop::fail(FailClass::PostRefused),
            BridgeError::Nntp(_) => Stop::fail(FailClass::NntpError),
            BridgeError::Blob(_) => Stop::fail(FailClass::BlobError),
            BridgeError::Crypto(_) => Stop::fail(FailClass::CryptoError),
            BridgeError::Queue(_) => Stop::fail(FailClass::QueueError),
            BridgeError::Sql(_) | BridgeError::GuardFailed => Stop::Catalog,
            _ => Stop::fail(FailClass::Internal),
        }
    }
}

pub(crate) fn backoff_secs(attempts: u32) -> u32 {
    let shift = attempts.saturating_sub(1).min(6);
    (RETRY_BASE_SECS << shift).min(RETRY_MAX_SECS)
}

pub(crate) async fn settle<C: Catalog, T: Clock>(
    catalog: &C,
    clock: &T,
    lease: &Lease,
    stop: Stop,
) -> JobOutcome {
    settle_at(catalog, clock, lease, stop, None).await
}

pub(crate) async fn settle_at<C: Catalog, T: Clock>(
    catalog: &C,
    clock: &T,
    lease: &Lease,
    stop: Stop,
    cursor: Option<u32>,
) -> JobOutcome {
    let now = clock.now();
    let defer = |next_at: UnixMs| async move {
        match cursor {
            Some(cursor) => catalog.defer_at(lease, cursor, next_at, now).await,
            None => catalog.defer(lease, next_at, now).await,
        }
    };
    let stop = match stop {
        Stop::Session(e) => e.into(),
        stop => stop,
    };
    crate::trace::job_note(|t| {
        use crate::trace::JobResult;
        t.result = match &stop {
            Stop::Fenced => JobResult::Fenced,
            Stop::NoPermit if t.result == JobResult::Budget => JobResult::Budget,
            Stop::NoPermit => JobResult::NoPermit,
            Stop::Refused | Stop::Fail(FailClass::PostRefused, _) => JobResult::Refused,
            Stop::Cooling(_) => JobResult::Cooling,
            _ => JobResult::Failed,
        };
    });
    match stop {
        Stop::Fenced | Stop::Session(_) => JobOutcome::Ack,
        Stop::Catalog => JobOutcome::Retry {
            delay_secs: CATALOG_RETRY_SECS,
        },
        Stop::NoPermit | Stop::Refused => {
            let jitter = uniform_below(&mut SystemRng, u64::from(NO_PERMIT_SPREAD_SECS))
                .ok()
                .and_then(|j| u32::try_from(j).ok())
                .unwrap_or(0);
            let delay_secs = NO_PERMIT_MIN_SECS + jitter;
            match defer(now.plus_secs(delay_secs)).await {
                Ok(false) => JobOutcome::Ack,
                _ => JobOutcome::Retry { delay_secs },
            }
        }
        Stop::Cooling(until) => {
            let secs = (until.0 - now.0).saturating_add(999).div_euclid(1000);
            let delay_secs = u32::try_from(secs)
                .unwrap_or(0)
                .clamp(1, MAX_QUEUE_DELAY_SECS);
            match defer(until.max(now)).await {
                Ok(false) => JobOutcome::Ack,
                _ => JobOutcome::Retry { delay_secs },
            }
        }
        Stop::Fail(class, delay) => {
            let delay_secs = delay.unwrap_or_else(|| backoff_secs(lease.attempts));
            if let Some(cursor) = cursor {
                let _ = catalog.set_cursor(lease, cursor, now).await;
            }
            match catalog
                .fail(lease, class, now.plus_secs(delay_secs), now)
                .await
            {
                Ok(false) => JobOutcome::Ack,
                _ => JobOutcome::Retry {
                    delay_secs: delay_secs.min(MAX_QUEUE_DELAY_SECS),
                },
            }
        }
    }
}

#[inline(never)]
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn payload_of<'a>(cipher: &'a [u8], parity: &'a [Vec<u8>], row: &ArticleRow) -> Option<&'a [u8]> {
    let start = usize::try_from(row.cipher_offset).ok()?;
    let len = usize::try_from(row.cipher_len).ok()?;
    match start.checked_sub(cipher.len()) {
        Some(past) if !parity.is_empty() => {
            if len == 0 || past % len != 0 {
                return None;
            }
            let shard = parity.get(past / len)?;
            (shard.len() == len).then_some(shard.as_slice())
        }
        _ => cipher.get(start..start.checked_add(len)?),
    }
}

fn parity_shards(cipher: &[u8], rows: &[u16]) -> Option<Vec<Vec<u8>>> {
    let data: Option<Vec<&[u8]>> = article_spans(cipher.len() as u64)
        .iter()
        .map(|span| {
            let start = usize::try_from(span.start).ok()?;
            let end = usize::try_from(span.end()).ok()?;
            cipher.get(start..end)
        })
        .collect();
    velmora::rs::encode(&data?, rows).ok()
}

fn stored_shards(cipher: &[u8], parity: &ParityPlan) -> Option<Vec<Vec<u8>>> {
    let shards = parity_shards(cipher, &parity.rows)?;
    let same = shards.len() == parity.articles.len()
        && shards.iter().zip(&parity.articles).all(|(shard, a)| {
            shard.len() as u64 == a.cipher_len && sha256(shard) == a.payload_sha256
        });
    same.then_some(shards)
}

struct DrawnParity {
    addendum: Vec<u8>,
    shards: Vec<Vec<u8>>,
}

struct Loaded {
    cipher: Vec<u8>,
    plan: Vec<ArticleRow>,
    parity: Vec<Vec<u8>>,
    drawn: bool,
}

fn render_article(row: &ArticleRow, total: u32, file_size: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let params = match &row.yenc_name {
        Some(name) if valid_yenc_name(name) => SegmentParams::single(name.clone()),
        Some(_) => return Err(BridgeError::Invalid("stored yEnc name is malformed")),
        None => SegmentParams {
            name: row
                .message_id
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .take(OBFUSCATED_YENC_NAME_LEN)
                .collect(),
            part: row.idx + 1,
            total,
            begin: row.cipher_offset + 1,
            end: row.cipher_offset + row.cipher_len,
            file_size,
        },
    };
    Ok(assemble_article_with(
        &row.headers,
        payload.len() + payload.len() / 16 + 10 * 1024,
        |out| encode_segment_vec(out, &params, payload),
    )?)
}

#[doc(hidden)]
pub fn bench_sha256(bytes: &[u8]) -> [u8; 32] {
    sha256(bytes)
}

#[doc(hidden)]
pub fn bench_render_article(
    row: &ArticleRow,
    total: u32,
    file_size: u64,
    payload: &[u8],
) -> Result<Vec<u8>> {
    render_article(row, total, file_size, payload)
}

impl<C, B, N, J, K, T> Bridge<C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    pub async fn post_stage(&self, lease: &Lease, job: &JobExtent) -> JobOutcome {
        self.post_with_wakes(lease, job, None).await
    }

    pub(crate) async fn post_with_wakes(
        &self,
        lease: &Lease,
        job: &JobExtent,
        wakes: Option<&crate::jobs::VerifyWakes>,
    ) -> JobOutcome {
        match self.post_extent(lease, job, wakes).await {
            Ok(()) => JobOutcome::Ack,
            Err(stop) => settle(&self.catalog, &self.clock, lease, stop).await,
        }
    }

    async fn post_extent(
        &self,
        lease: &Lease,
        job: &JobExtent,
        wakes: Option<&crate::jobs::VerifyWakes>,
    ) -> core::result::Result<(), Stop> {
        let extent = &job.extent;
        let stored = self.catalog.stored_plan(&extent.id).await?;
        if !stored.rows.is_empty() && stored.rows.iter().all(|a| a.state == ArticleState::Posted) {
            self.load_planned(lease, extent, stored).await?;
            return self.to_verify(lease, wakes).await;
        }
        let holder = job_holder(lease);
        let todo = match stored.rows.is_empty() {
            true => {
                let data = article_spans(extent.cipher_size).len();
                match self.cfg.packed_plans && self.cfg.parity {
                    true => data + parity::parity_count(data),
                    false => data,
                }
            }
            false => {
                let planned = |a: &&ArticleRow| a.state == ArticleState::Planned;
                let data = stored.rows.iter().filter(planned).count();
                match data {
                    0 => 0,
                    _ => data + job.parity_count.unwrap_or(0) as usize,
                }
            }
        };
        let asked = self.clock.now();
        crate::trace::job_note(|t| t.articles = u32::try_from(todo).unwrap_or(u32::MAX));
        let mut waited = false;
        let (cooling, probing, order, mut held) = loop {
            let pool = match Pool::load(&self.catalog, &self.cfg.providers, self.clock.now()).await
            {
                Err(_) if waited => return Err(Stop::NoPermit),
                pool => pool?,
            };
            let posters: Vec<&ProviderConfig> =
                self.cfg.providers.iter().filter(|p| p.post).collect();
            let cooling = pool.cooling_until(&posters);
            let probing = pool.refusing(&posters);
            let order = pool.order(posters, PermitClass::Background);
            let Some(first_tier) = order.chunk_by(|a, b| a.priority == b.priority).next() else {
                return Err(match cooling {
                    Some(until) => Stop::Cooling(until),
                    None => Stop::fail(FailClass::Internal),
                });
            };
            let tier = first_tier.len();
            let held = match self
                .open_sessions(first_tier, &holder, todo, &probing)
                .await
            {
                Err(_) if waited => return Err(Stop::NoPermit),
                opened => opened?.0,
            };
            if !held.is_empty() || !self.slot_wait(lease, tier).await {
                break (cooling, probing, order, held);
            }
            waited = true;
        };
        let permits_ms = self.clock.now().0 - asked.0;
        crate::trace::note(&lease.extent, |t| {
            t.permits_ms = permits_ms;
            t.sockets = u32::try_from(held.len()).unwrap_or(u32::MAX);
            t.articles = u32::try_from(todo).unwrap_or(u32::MAX);
        });
        if held.is_empty() {
            return Err(Stop::NoPermit);
        }
        let kept_at = match lease.fresh_at(self.clock.now()) {
            true => Some(lease.claimed_at),
            false => match self.renew_held(lease, &held).await {
                Ok(kept_at) => kept_at,
                Err(stop) => {
                    close_all(held).await;
                    return Err(stop);
                }
            },
        };
        let (turned_away, loaded) = join(
            self.connect_all(lease, &mut held, kept_at),
            self.load_planned(lease, extent, stored),
        )
        .await;
        let mut loaded = match loaded {
            Ok(loaded) => loaded,
            Err(stop) => {
                close_all(held).await;
                return Err(stop);
            }
        };
        if loaded.plan.iter().any(|a| a.state == ArticleState::Planned) {
            let started = self.clock.now();
            let opened = Opened {
                sessions: held,
                kept_at,
                turned_away,
                probing,
            };
            let posted = self
                .post_with_failover(lease, extent, &mut loaded, &order, cooling, opened)
                .await;
            let post_ms = self.clock.now().0 - started.0;
            crate::trace::note(&lease.extent, |t| t.post_ms = post_ms);
            posted?;
        } else {
            close_all(held).await;
        }
        let advancing = self.clock.now();
        let advanced = self.to_verify(lease, wakes).await;
        let advance_ms = self.clock.now().0 - advancing.0;
        crate::trace::note(&lease.extent, |t| t.advance_ms = advance_ms);
        advanced
    }

    async fn renew_held<'a>(
        &self,
        lease: &Lease,
        sessions: &[ProviderSession<'a, C, N, T>],
    ) -> core::result::Result<Option<UnixMs>, Stop> {
        let now = self.clock.now();
        let permits: Vec<Permit> = sessions.iter().map(|s| s.permit().clone()).collect();
        let confirmed = match self.catalog.renew_all(lease, &permits, now).await {
            Ok((false, _)) => return Err(Stop::Fenced),
            Ok((true, held)) => held.len() == permits.len() && held.iter().all(|h| *h),
            Err(_) => false,
        };
        let in_time = (0..KEEP_EVERY_MS).contains(&(self.clock.now().0 - now.0));
        Ok((confirmed && in_time).then_some(now))
    }

    async fn connect_all<'a>(
        &self,
        lease: &Lease,
        sessions: &mut Vec<ProviderSession<'a, C, N, T>>,
        kept_at: Option<UnixMs>,
    ) -> TurnedAway<'a> {
        let mut away = TurnedAway::default();
        if kept_at.is_none() {
            return away;
        }
        let now = self.clock.now();
        let stops = join_all(
            sessions
                .iter_mut()
                .map(|session| async move { session.session().await.err() }),
        )
        .await;
        let connect_ms = self.clock.now().0 - now.0;
        crate::trace::note(&lease.extent, |t| t.connect_ms = connect_ms);
        let logged_in: Vec<&'a str> = sessions
            .iter()
            .filter(|s| s.connected())
            .map(|s| s.provider.id.as_str())
            .collect();
        for (session, stop) in sessions.iter_mut().zip(&stops) {
            let id = session.provider.id.as_str();
            let list = match stop {
                Some(Stop::NoPermit) => &mut away.busy,
                Some(Stop::Refused) if logged_in.contains(&id) => {
                    session.forgive_refusal();
                    &mut away.busy
                }
                Some(Stop::Refused) => &mut away.refused,
                _ => continue,
            };
            if !list.contains(&id) {
                list.push(id);
            }
        }
        if away.busy.is_empty() && away.refused.is_empty() {
            return away;
        }
        let (out, kept): (Vec<_>, Vec<_>) =
            sessions.drain(..).zip(stops).partition(|(session, stop)| {
                matches!(stop, Some(Stop::NoPermit | Stop::Refused))
                    || away.refused.contains(&session.provider.id.as_str())
            });
        sessions.extend(kept.into_iter().map(|(s, _)| s));
        close_all(out.into_iter().map(|(s, _)| s).collect()).await;
        away
    }

    async fn to_verify(
        &self,
        lease: &Lease,
        wakes: Option<&crate::jobs::VerifyWakes>,
    ) -> core::result::Result<(), Stop> {
        let due = self.clock.now().plus_secs(self.cfg.verify_delay_secs);
        match wakes {
            Some(wakes) => self.queue_verify_wake(lease, due, wakes).await,
            None => self.advance_notify(lease, OutboxStage::Verify, due).await,
        }
    }

    async fn load_planned(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        stored: StoredPlan,
    ) -> core::result::Result<Loaded, Stop> {
        let started = self.clock.now();
        let loaded = self.safety.get(&extent.id.safety_key(), None).await;
        crate::trace::job_note(|t| t.load_ms += crate::trace::elapsed(started, self.clock.now()));
        let cipher = loaded?.ok_or(Stop::fail(FailClass::BlobError))?;
        if cipher.len() as u64 != extent.cipher_size || sha256(&cipher) != extent.cipher_sha256 {
            return Err(Stop::fail(FailClass::Corrupt));
        }
        let (plan, drawn, mine) = self.stored_plan(lease, extent, &cipher, stored).await?;
        let corrupt = Stop::fail(FailClass::Corrupt);
        let parity = plan
            .parity_plan(&extent.id, extent.cipher_size)
            .map_err(|_| Stop::fail(FailClass::Corrupt))?;
        let mine = mine
            .filter(|mine| plan.parity.as_deref() == Some(&mine.addendum[..]))
            .map(|mine| mine.shards);
        let (parity, shards) = match (parity, mine) {
            (None, _) => (Vec::new(), Vec::new()),
            (Some(parity), Some(shards)) => (parity.articles, shards),
            (Some(parity), None) => {
                let shards = stored_shards(&cipher, &parity).ok_or(corrupt)?;
                (parity.articles, shards)
            }
        };
        write_stored_plan(&self.safety, &self.kek, &self.cfg.records, extent, &plan)
            .await
            .map_err(|_| Stop::fail(FailClass::BlobError))?;
        let load_ms = self.clock.now().0 - started.0;
        crate::trace::note(&lease.extent, |t| t.load_ms = load_ms);
        let mut rows = plan.rows;
        rows.extend(parity);
        Ok(Loaded {
            cipher,
            plan: rows,
            parity: shards,
            drawn,
        })
    }

    fn draw_parity(
        &self,
        extent: &ExtentRow,
        cipher: &[u8],
        packed: &[u8],
        groups: &[&str],
        now_secs: i64,
    ) -> Option<DrawnParity> {
        let rows = parity::new_rows(article_spans(extent.cipher_size).len());
        let shards = parity_shards(cipher, &rows)?;
        let hashed: Vec<(u16, [u8; 32])> = rows
            .iter()
            .zip(&shards)
            .map(|(row, shard)| (*row, sha256(shard)))
            .collect();
        let addendum = parity::build(
            &mut SystemRng,
            now_secs,
            groups,
            &extent.id,
            extent.cipher_size,
            packed,
            &hashed,
        )
        .ok()?;
        Some(DrawnParity { addendum, shards })
    }

    async fn stored_plan(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        cipher: &[u8],
        stored: StoredPlan,
    ) -> core::result::Result<(StoredPlan, bool, Option<DrawnParity>), Stop> {
        let spans = article_spans(extent.cipher_size);
        let mut plan = stored;
        let mut drawn = false;
        let mut mine = None;
        if plan.rows.is_empty() {
            let groups: Vec<&str> = self.cfg.newsgroups.iter().map(String::as_str).collect();
            let now_secs = self.clock.now().secs().0;
            let (seed, rows) = draw(
                &mut SystemRng,
                now_secs,
                &groups,
                &extent.id,
                extent.cipher_size,
                |span| {
                    let start = usize::try_from(span.start).ok()?;
                    let end = usize::try_from(span.end()).ok()?;
                    cipher.get(start..end).map(sha256)
                },
            )
            .map_err(|_| Stop::fail(FailClass::Internal))?;
            let packed = match self.cfg.packed_plans {
                true => pack_seeded(&seed, &extent.id, extent.cipher_size, &rows).ok(),
                false => None,
            };
            plan = match packed {
                Some(packed) => {
                    if self.cfg.parity {
                        let parity = self
                            .draw_parity(extent, cipher, &packed, &groups, now_secs)
                            .ok_or(Stop::fail(FailClass::Internal))?;
                        mine = Some(parity);
                    }
                    let addendum = mine.as_ref().map(|m| m.addendum.as_slice());
                    self.catalog
                        .plan_packed(lease, extent.cipher_size, &packed, addendum)
                        .await?
                        .ok_or(Stop::Fenced)?
                }
                None => StoredPlan {
                    rows: self
                        .catalog
                        .plan_articles(lease, &rows)
                        .await?
                        .ok_or(Stop::Fenced)?,
                    packed: None,
                    parity: None,
                },
            };
            drawn = plan.rows.first().map(|a| &a.message_id) == rows.first().map(|a| &a.message_id);
        }
        let matches = plan.rows.len() == spans.len()
            && (0u32..)
                .zip(&plan.rows)
                .zip(&spans)
                .all(|((idx, row), span)| {
                    row.idx == idx && row.cipher_offset == span.start && row.cipher_len == span.len
                });
        if !matches {
            return Err(Stop::fail(FailClass::Internal));
        }
        Ok((plan, drawn, mine))
    }

    async fn post_with_failover<'a>(
        &'a self,
        lease: &Lease,
        extent: &ExtentRow,
        loaded: &mut Loaded,
        order: &[&'a ProviderConfig],
        cooling: Option<UnixMs>,
        first: Opened<'a, C, N, T>,
    ) -> core::result::Result<(), Stop> {
        let Loaded {
            cipher,
            plan,
            parity,
            drawn,
        } = loaded;
        let (cipher, parity, drawn) = (cipher.as_slice(), parity.as_slice(), *drawn);
        let holder = job_holder(lease);
        let probing = first.probing.clone();
        let mut first = Some(first);
        let mut failed = None;
        let mut refused = false;
        let mut unknown = vec![!drawn; plan.len()];
        let mut posted_by: Vec<Option<String>> = vec![None; plan.len()];
        for tier in order.chunk_by(|a, b| a.priority == b.priority) {
            let mut untried: Vec<&ProviderConfig> = tier.to_vec();
            let mut busy = false;
            let mut no_slot;
            loop {
                let todo: Vec<usize> = (0..plan.len())
                    .filter(|at| plan[*at].state == ArticleState::Planned)
                    .collect();
                let (sessions, kept_at) = match first.take() {
                    Some(opened) => {
                        no_slot = false;
                        let away = opened.turned_away;
                        busy |= !away.busy.is_empty();
                        refused |= !away.refused.is_empty();
                        untried.retain(|p| {
                            let id = p.id.as_str();
                            !away.busy.contains(&id) && !away.refused.contains(&id)
                        });
                        if opened.sessions.is_empty() {
                            continue;
                        }
                        (opened.sessions, opened.kept_at)
                    }
                    None => {
                        let (sessions, without) = self
                            .open_sessions(&untried, &holder, todo.len(), &probing)
                            .await?;
                        no_slot = without;
                        (sessions, None)
                    }
                };
                if sessions.is_empty() {
                    break;
                }
                untried.retain(|p| !sessions.iter().any(|s| s.provider.id == p.id));
                let round = Round::new(&self.catalog, &self.clock, lease, extent, cipher, plan)
                    .parity(parity)
                    .kept_at(kept_at);
                let ended = round
                    .run(
                        sessions,
                        todo.iter().map(|at| (*at, unknown[*at])),
                        Record::Posted,
                    )
                    .await;
                for (flag, landed) in unknown.iter_mut().zip(&ended.unknown) {
                    *flag |= *landed;
                }
                for (at, by) in ended.accepted.into_iter().enumerate() {
                    if by.is_some() {
                        plan[at].state = ArticleState::Posted;
                        posted_by[at] = by;
                    }
                }
                busy |= ended.busy;
                match ended.stop {
                    None if plan.iter().all(|a| a.state == ArticleState::Posted) => {
                        return self.record_posted(lease, plan, &posted_by).await;
                    }
                    None => return Err(Stop::fail(FailClass::Internal)),
                    Some(stop @ Stop::Fail(FailClass::PostRefused | FailClass::NntpError, _)) => {
                        if matches!(stop, Stop::Fail(FailClass::NntpError, _)) {
                            unknown.fill(true);
                        }
                        failed.get_or_insert(stop);
                    }
                    Some(Stop::NoPermit) => {}
                    Some(Stop::Refused) => refused = true,
                    Some(stop) => return Err(stop),
                }
            }
            if busy || no_slot {
                return Err(Stop::NoPermit);
            }
        }
        Err(match (failed, refused, cooling) {
            (Some(stop), ..) => stop,
            (None, true, _) => Stop::Refused,
            (None, false, Some(until)) => Stop::Cooling(until),
            (None, false, None) => Stop::fail(FailClass::Internal),
        })
    }

    async fn record_posted(
        &self,
        lease: &Lease,
        plan: &[ArticleRow],
        posted_by: &[Option<String>],
    ) -> core::result::Result<(), Stop> {
        let rows: Vec<(u32, &str)> = plan
            .iter()
            .zip(posted_by)
            .filter_map(|(a, by)| Some((a.idx, by.as_deref()?)))
            .collect();
        let mut tries = 0;
        loop {
            tries += 1;
            let now = self.clock.now();
            match self.catalog.mark_posted_many(lease, &rows, now).await {
                Ok(true) => return Ok(()),
                Ok(false) => return Err(Stop::Fenced),
                Err(e) if tries == 2 => return Err(e.into()),
                Err(_) => {}
            }
        }
    }

    pub(crate) async fn open_sessions<'a>(
        &'a self,
        providers: &[&'a ProviderConfig],
        holder: &str,
        articles: usize,
        probing: &[&str],
    ) -> Result<(Vec<ProviderSession<'a, C, N, T>>, bool)> {
        let wanted = usize::try_from(self.cfg.post_sockets)
            .unwrap_or(1)
            .clamp(1, articles.max(1));
        crate::trace::job_note(|t| t.ask(self.clock.now(), wanted as u32));
        let mut busy = false;
        let mut open: Vec<&ProviderConfig> = providers.to_vec();
        let mut turn = 0;
        let mut sessions: Vec<ProviderSession<'a, C, N, T>> = Vec::new();
        while sessions.len() < wanted && !open.is_empty() {
            let need = wanted - sessions.len();
            let mut asked: Vec<&ProviderConfig> = Vec::with_capacity(need);
            for i in 0..need * open.len() {
                if asked.len() == need {
                    break;
                }
                let provider = open[(turn + i) % open.len()];
                let gave = sessions.iter().any(|s| s.provider.id == provider.id);
                if gave || !asked.iter().any(|a| a.id == provider.id) {
                    asked.push(provider);
                }
            }
            let opened = join_all(asked.iter().map(|provider| {
                ProviderSession::open(
                    &self.catalog,
                    &self.nntp,
                    &self.clock,
                    provider,
                    PermitClass::Background,
                    holder,
                )
            }))
            .await;
            let mut failed = None;
            let mut refused: Vec<&str> = Vec::new();
            for (provider, opened) in asked.iter().zip(opened) {
                match opened {
                    Ok(Some(session)) => sessions.push(session),
                    Ok(None) => refused.push(provider.id.as_str()),
                    Err(e) => {
                        failed.get_or_insert(e);
                    }
                }
            }
            if let Some(e) = failed {
                close_all(sessions).await;
                return Err(e);
            }
            let next = asked.last().map(|p| p.id.as_str());
            for id in refused {
                busy |= !sessions.iter().any(|s| s.provider.id == id);
                open.retain(|p| p.id != id);
            }
            open.retain(|p| {
                let id = p.id.as_str();
                !(probing.contains(&id) && sessions.iter().any(|s| s.provider.id == id))
            });
            turn = next
                .and_then(|id| open.iter().position(|p| p.id == id))
                .map_or(0, |at| at + 1);
        }
        Ok((sessions, busy))
    }

    pub(crate) async fn repost(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        plan: &[ArticleRow],
        missing: &[u32],
        providers: &[&ProviderConfig],
        parity: Option<&ParityPlan>,
    ) -> core::result::Result<bool, Stop> {
        let mut other_shards = false;
        let done = self
            .repost_from_copy(
                lease,
                extent,
                plan,
                missing,
                providers,
                parity,
                &mut other_shards,
            )
            .await;
        match (other_shards, done) {
            (true, Ok(_)) => Err(Stop::fail(FailClass::Corrupt)),
            (_, done) => done,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn repost_from_copy(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        plan: &[ArticleRow],
        missing: &[u32],
        providers: &[&ProviderConfig],
        parity: Option<&ParityPlan>,
        other_shards: &mut bool,
    ) -> core::result::Result<bool, Stop> {
        if providers.is_empty() || extent.safety_state != SafetyState::Held {
            return Ok(false);
        }
        let data = plan.len();
        let parity = parity.filter(|p| p.articles.iter().any(|a| missing.contains(&a.idx)));
        let with_parity: Vec<ArticleRow>;
        let plan = match parity {
            Some(parity) => {
                with_parity = [plan, &parity.articles].concat();
                &with_parity[..]
            }
            None => plan,
        };
        let shard_bytes = parity.map_or(0, |p| {
            parity_job_bytes(extent.cipher_size, p.articles.len())
        });
        let room = self
            .budget
            .job_capacity()
            .saturating_sub(JOB_OVERHEAD_BYTES);
        let bytes = extent
            .cipher_size
            .saturating_add(u64::from(self.cfg.post_sockets) * POST_SOCKET_BYTES)
            .saturating_add(shard_bytes)
            .min(room);
        let Ok(_charge) = self.budget.charge_job(bytes).await else {
            crate::trace::job_note(|t| t.result = crate::trace::JobResult::Budget);
            return Err(Stop::NoPermit);
        };
        let started = crate::trace::job_note(|t| {
            t.kind = Some(crate::trace::JobKind::Repost);
            self.clock.now()
        });
        let copy = self.safety.get(&extent.id.safety_key(), None).await;
        if let Some(started) = started {
            crate::trace::job_note(|t| {
                t.load_ms += crate::trace::elapsed(started, self.clock.now())
            });
        }
        let cipher = match copy {
            Ok(Some(cipher)) => cipher,
            _ => return Ok(false),
        };
        if cipher.len() as u64 != extent.cipher_size || sha256(&cipher) != extent.cipher_sha256 {
            return Ok(false);
        }
        let shards = match parity.map(|parity| stored_shards(&cipher, parity)) {
            Some(Some(shards)) => shards,
            Some(None) => {
                *other_shards = true;
                Vec::new()
            }
            None => Vec::new(),
        };
        let pool = Pool::load(&self.catalog, &self.cfg.providers, self.clock.now()).await?;
        let order = pool.order(providers.to_vec(), PermitClass::Background);
        if order.is_empty() {
            return match pool.cooling_until(providers) {
                Some(until) => Err(Stop::Cooling(until)),
                None => Ok(false),
            };
        }
        let todo: Vec<usize> = (0..plan.len())
            .filter(|at| missing.contains(&plan[*at].idx))
            .filter(|at| *at < data || !*other_shards)
            .collect();
        if todo.is_empty() {
            return Ok(false);
        }
        let holder = job_holder(lease);
        let probing = pool.refusing(&order);
        let (sessions, _) = self
            .open_sessions(&order, &holder, todo.len(), &probing)
            .await?;
        if sessions.is_empty() {
            return Err(Stop::NoPermit);
        }
        let idxs: Vec<u32> = todo.iter().map(|at| plan[*at].idx).collect();
        let stamped = self
            .catalog
            .mark_reposted_many(lease, &idxs, self.clock.now())
            .await;
        if !matches!(stamped, Ok(true)) {
            close_all(sessions).await;
            return Err(match stamped {
                Ok(_) => Stop::Fenced,
                Err(_) => Stop::Catalog,
            });
        }
        let round =
            Round::new(&self.catalog, &self.clock, lease, extent, &cipher, plan).parity(&shards);
        crate::trace::job_note(|t| t.articles = u32::try_from(todo.len()).unwrap_or(u32::MAX));
        let todo = todo.into_iter().map(|at| (at, true));
        let ended = round.run(sessions, todo, Record::Reposted).await;
        match ended.stop {
            None => Ok(true),
            Some(stop @ (Stop::Fenced | Stop::Catalog | Stop::NoPermit)) => Err(stop),
            Some(_) => Ok(false),
        }
    }

    #[cfg(feature = "testkit")]
    pub async fn repost_run(
        &self,
        lease: &Lease,
        job: &JobExtent,
        missing: &[u32],
    ) -> core::result::Result<bool, Option<FailClass>> {
        let extent = &job.extent;
        let run = async {
            let stored = self.catalog.stored_plan(&extent.id).await?;
            let parity = stored
                .parity_plan(&extent.id, extent.cipher_size)
                .map_err(|_| Stop::fail(FailClass::Corrupt))?;
            let posters: Vec<&ProviderConfig> = self
                .cfg
                .providers
                .iter()
                .filter(|p| p.post && p.enabled)
                .collect();
            self.repost(
                lease,
                extent,
                &stored.rows,
                missing,
                &posters,
                parity.as_ref(),
            )
            .await
        };
        run.await.map_err(|stop| match stop {
            Stop::Fail(class, _) => Some(class),
            _ => None,
        })
    }
}

pub(crate) const POST_SOCKET_BYTES: u64 = 3 * 512 * 1024;

struct Opened<'a, C: Catalog, N: NntpConnector, T: Clock> {
    sessions: Vec<ProviderSession<'a, C, N, T>>,
    kept_at: Option<UnixMs>,
    turned_away: TurnedAway<'a>,
    probing: Vec<&'a str>,
}

#[derive(Default)]
struct TurnedAway<'a> {
    busy: Vec<&'a str>,
    refused: Vec<&'a str>,
}

async fn close_all<C: Catalog, N: NntpConnector, T: Clock>(
    sessions: Vec<ProviderSession<'_, C, N, T>>,
) {
    ProviderSession::close_all(sessions).await;
}

pub(crate) const KEEP_EVERY_MS: i64 = 20_000;
pub(crate) const POST_RESERVE_MS: i64 = 90_000;
const _: () = assert!(POST_RESERVE_MS >= NNTP_CALL_SECS as i64 * 1000 + 10_000);
const _: () = assert!(PERMIT_SECS as i64 * 1000 - KEEP_EVERY_MS >= POST_RESERVE_MS);
const _: () = assert!(LEASE_SECS >= PERMIT_SECS);

#[derive(Clone, Copy)]
enum Fatal {
    Fenced,
    Catalog,
}

impl Fatal {
    fn stop(self) -> Stop {
        match self {
            Fatal::Fenced => Stop::Fenced,
            Fatal::Catalog => Stop::Catalog,
        }
    }
}

struct Socket<'a> {
    provider: &'a str,
    permit: Option<Permit>,
    logged_in: bool,
}

struct RoundState<'a> {
    queue: VecDeque<usize>,
    unknown: Vec<bool>,
    in_flight: usize,
    data_in_flight: usize,
    idle: Vec<Waker>,
    kept_at: Option<UnixMs>,
    fatal: Option<Fatal>,
    sockets: Vec<Socket<'a>>,
    closed: Vec<&'a str>,
    accepted: Vec<Option<&'a str>>,
    marked: Vec<bool>,
}

pub(crate) struct Ended {
    pub(crate) stop: Option<Stop>,
    pub(crate) accepted: Vec<Option<String>>,
    pub(crate) unknown: Vec<bool>,
    pub(crate) busy: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum Record {
    Posted,
    Reposted,
}

pub(crate) struct Round<'a, C: Catalog, T: Clock> {
    catalog: &'a C,
    clock: &'a T,
    lease: &'a Lease,
    extent: &'a ExtentRow,
    cipher: &'a [u8],
    parity: &'a [Vec<u8>],
    plan: &'a [ArticleRow],
    record: Cell<Record>,
    tick: Mutex<()>,
    state: RefCell<RoundState<'a>>,
}

impl<'a, C: Catalog, T: Clock> Round<'a, C, T> {
    pub(crate) fn new(
        catalog: &'a C,
        clock: &'a T,
        lease: &'a Lease,
        extent: &'a ExtentRow,
        cipher: &'a [u8],
        plan: &'a [ArticleRow],
    ) -> Self {
        Round {
            catalog,
            clock,
            lease,
            extent,
            cipher,
            parity: &[],
            plan,
            record: Cell::new(Record::Posted),
            tick: Mutex::new(()),
            state: RefCell::new(RoundState {
                queue: VecDeque::new(),
                unknown: vec![false; plan.len()],
                in_flight: 0,
                data_in_flight: 0,
                idle: Vec::new(),
                kept_at: None,
                fatal: None,
                sockets: Vec::new(),
                closed: Vec::new(),
                accepted: vec![None; plan.len()],
                marked: vec![false; plan.len()],
            }),
        }
    }

    pub(crate) fn parity(mut self, shards: &'a [Vec<u8>]) -> Self {
        self.parity = shards;
        self
    }

    fn is_data(&self, at: usize) -> bool {
        self.plan[at].cipher_offset < self.extent.cipher_size
    }

    pub(crate) fn kept_at(self, at: Option<UnixMs>) -> Self {
        self.state.borrow_mut().kept_at = at;
        self
    }

    pub(crate) async fn run<N: NntpConnector>(
        self,
        sessions: Vec<ProviderSession<'a, C, N, T>>,
        todo: impl Iterator<Item = (usize, bool)>,
        record: Record,
    ) -> Ended {
        self.record.set(record);
        let mut providers: Vec<&'a str> = Vec::new();
        {
            let mut state = self.state.borrow_mut();
            for (at, unknown) in todo {
                state.queue.push_back(at);
                state.unknown[at] |= unknown;
            }
            for session in &sessions {
                let provider = session.provider.id.as_str();
                if !providers.contains(&provider) {
                    providers.push(provider);
                }
                state.sockets.push(Socket {
                    provider,
                    permit: Some(session.permit().clone()),
                    logged_in: session.connected(),
                });
            }
        }
        let work = sessions
            .into_iter()
            .enumerate()
            .map(|(slot, session)| self.work(slot, session));
        let mut ended = join_all(work).await;
        let logged_in: Vec<&'a str> = ended
            .iter()
            .zip(&self.state.borrow().sockets)
            .filter(|(_, socket)| socket.logged_in)
            .map(|(end, _)| end.0)
            .collect();
        for end in ended.iter_mut().filter(|e| logged_in.contains(&e.0)) {
            if matches!(end.1, Some(Stop::Refused)) {
                end.1 = Some(Stop::NoPermit);
            }
            end.2 = forgiven(end.2);
        }
        self.flush(true).await;

        for provider in providers {
            let mine = || ended.iter().filter(|e| e.0 == provider);
            let health = match mine().any(|e| e.2 == Some(Ok(()))) {
                true => Some(Ok(())),
                false => mine().find_map(|e| e.2),
            };
            report_health(self.catalog, self.clock, provider, health).await;
        }
        let busy = ended.iter().any(|e| matches!(e.1, Some(Stop::NoPermit)));
        let state = self.state.into_inner();
        let left = state.queue.len() + state.in_flight;
        let stop = match (state.fatal, left) {
            (Some(fatal), _) => Some(fatal.stop()),
            (None, 0) => None,
            (None, _) => {
                let weight = |stop: &Stop| match stop {
                    Stop::NoPermit => 2,
                    Stop::Refused => 1,
                    _ => 0,
                };
                let stop = ended
                    .into_iter()
                    .filter_map(|e| e.1)
                    .min_by_key(weight)
                    .unwrap_or(Stop::fail(FailClass::Internal));
                Some(stop)
            }
        };
        Ended {
            stop,
            accepted: state
                .accepted
                .iter()
                .map(|by| by.map(str::to_owned))
                .collect(),
            unknown: state.unknown,
            busy,
        }
    }

    async fn work<N: NntpConnector>(
        &self,
        slot: usize,
        mut session: ProviderSession<'a, C, N, T>,
    ) -> (&'a str, Option<Stop>, Health) {
        let provider = session.provider.id.as_str();
        let stop = loop {
            let Some(at) = self.take(provider).await else {
                break None;
            };
            let posted = self.post_at(slot, &mut session, at).await;
            let mut state = self.state.borrow_mut();
            state.in_flight -= 1;
            state.data_in_flight -= usize::from(self.is_data(at));
            state.idle.drain(..).for_each(Waker::wake);
            match posted {
                Ok(()) => {
                    state.accepted[at] = Some(provider);
                    if state.sockets[slot].permit.is_none() {
                        session.discard();
                        break Some(Stop::NoPermit);
                    }
                }
                Err(stop) => {
                    let stop = match stop {
                        Stop::Session(e) => e.into(),
                        stop => stop,
                    };
                    let landed = matches!(stop, Stop::Fail(FailClass::NntpError, _));
                    state.unknown[at] |= landed;
                    state.queue.push_front(at);
                    if !(landed || matches!(stop, Stop::NoPermit | Stop::Refused)) {
                        state.closed.push(provider);
                    }
                    break Some(stop);
                }
            }
        };
        {
            let mut state = self.state.borrow_mut();
            state.sockets[slot].permit = None;
            state.idle.drain(..).for_each(Waker::wake);
        }
        let health = session.finish().await;
        (provider, stop, health)
    }

    async fn take(&self, provider: &str) -> Option<usize> {
        poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            if state.fatal.is_some() || state.closed.contains(&provider) {
                return Poll::Ready(None);
            }
            let data = state.queue.iter().position(|at| self.is_data(*at));
            if let Some(next) = data.and_then(|at| state.queue.remove(at)) {
                state.in_flight += 1;
                state.data_in_flight += 1;
                return Poll::Ready(Some(next));
            }
            if !state.queue.is_empty() && !self.holds_back(&state, provider) {
                if let Some(next) = state.queue.pop_front() {
                    state.in_flight += 1;
                    return Poll::Ready(Some(next));
                }
            }
            if state.queue.is_empty() && state.in_flight == 0 {
                return Poll::Ready(None);
            }
            state.idle.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    fn holds_back(&self, state: &RoundState<'a>, provider: &str) -> bool {
        if !matches!(self.record.get(), Record::Posted) {
            return false;
        }
        if state.data_in_flight > 0 {
            return true;
        }
        let took = |provider: &str| {
            (0..self.plan.len())
                .filter(|at| self.is_data(*at) && state.accepted[*at] == Some(provider))
                .count()
        };
        let mine = took(provider);
        state.sockets.iter().any(|socket| {
            socket.permit.is_some()
                && socket.provider != provider
                && !state.closed.contains(&socket.provider)
                && took(socket.provider) < mine
        })
    }

    async fn post_at<N: NntpConnector>(
        &self,
        slot: usize,
        session: &mut ProviderSession<'a, C, N, T>,
        at: usize,
    ) -> core::result::Result<(), Stop> {
        let row = &self.plan[at];
        let data = (0..self.plan.len()).filter(|at| self.is_data(*at)).count();
        let total = u32::try_from(data).map_err(|_| Stop::fail(FailClass::Internal))?;
        self.keep(slot, session).await?;
        let payload = payload_of(self.cipher, self.parity, row)
            .filter(|p| sha256(p) == row.payload_sha256)
            .ok_or(Stop::fail(FailClass::Internal))?;
        let article = render_article(row, total, self.extent.cipher_size, payload)
            .map_err(|_| Stop::fail(FailClass::Internal))?;
        post_one(self, slot, session, at, &article).await
    }

    async fn keep<N: NntpConnector>(
        &self,
        slot: usize,
        session: &mut ProviderSession<'a, C, N, T>,
    ) -> core::result::Result<(), Stop> {
        let kept = self.kept(slot).await;
        if kept.is_err() {
            session.discard();
        }
        kept
    }

    async fn kept(&self, slot: usize) -> core::result::Result<(), Stop> {
        let _one_at_a_time = self.tick.lock().await;
        for _ in 0..2 {
            let now = self.clock.now();
            {
                let state = self.state.borrow();
                if let Some(fatal) = state.fatal {
                    return Err(fatal.stop());
                }
                let fresh = state
                    .kept_at
                    .is_some_and(|at| (0..KEEP_EVERY_MS).contains(&(now.0 - at.0)));
                if fresh {
                    return match state.sockets[slot].permit {
                        Some(_) => Ok(()),
                        None => Err(Stop::NoPermit),
                    };
                }
            }
            self.renew(now).await;
        }
        Err(Stop::Catalog)
    }

    async fn renew(&self, now: UnixMs) {
        let (slots, permits): (Vec<usize>, Vec<Permit>) = {
            let state = self.state.borrow();
            (0..)
                .zip(&state.sockets)
                .filter_map(|(slot, s)| s.permit.clone().map(|p| (slot, p)))
                .unzip()
        };
        let renewed = self.catalog.renew_all(self.lease, &permits, now).await;
        {
            let mut state = self.state.borrow_mut();
            match renewed {
                Ok((true, held)) if held.len() == slots.len() => {
                    for (slot, held) in slots.into_iter().zip(held) {
                        if !held {
                            state.sockets[slot].permit = None;
                            state.idle.drain(..).for_each(Waker::wake);
                        }
                    }
                    state.kept_at = Some(now);
                }
                Ok((false, _)) => state.fatal = Some(Fatal::Fenced),
                _ => state.fatal = Some(Fatal::Catalog),
            }
        }
        self.flush(false).await;
    }

    async fn flush(&self, last: bool) {
        let due: Vec<(usize, u32, &str)> = {
            let state = self.state.borrow();
            let stopped = match state.fatal {
                None => false,
                Some(Fatal::Catalog) => !last,
                Some(Fatal::Fenced) => true,
            };
            if stopped {
                return;
            }
            (0..self.plan.len())
                .filter(|at| !state.marked[*at])
                .filter_map(|at| Some((at, self.plan[at].idx, state.accepted[at]?)))
                .collect()
        };
        if due.is_empty() {
            return;
        }
        let now = self.clock.now();
        let marked = match self.record.get() {
            Record::Posted => Ok(true),
            Record::Reposted => {
                let idxs: Vec<u32> = due.iter().map(|(_, idx, _)| *idx).collect();
                self.catalog
                    .mark_reposted_many(self.lease, &idxs, now)
                    .await
            }
        };
        let mut state = self.state.borrow_mut();
        match marked {
            Ok(true) => due.iter().for_each(|(at, ..)| state.marked[*at] = true),
            Ok(false) => state.fatal = Some(Fatal::Fenced),
            Err(_) => state.fatal = Some(Fatal::Catalog),
        }
    }
}

async fn exchange<'a, C: Catalog, N: NntpConnector, T: Clock>(
    round: &Round<'a, C, T>,
    slot: usize,
    session: &mut ProviderSession<'a, C, N, T>,
    row: &ArticleRow,
    article: &[u8],
    unknown: bool,
) -> core::result::Result<Result<()>, Stop> {
    session.session().await?;
    round.state.borrow_mut().sockets[slot].logged_in = true;
    round.keep(slot, session).await?;
    if unknown {
        let call = session.session().await?.stat(&row.message_id);
        match crate::trace::observe_wire(round.clock, call).await {
            Ok(true) => return Ok(Ok(())),
            Ok(false) => {}
            Err(e) => return Ok(Err(e)),
        }
        round.keep(slot, session).await?;
    }
    let provider = session.provider.id.as_str();
    let connected = session.session().await?;
    let call = connected.post_observed(&row.message_id, article, || {
        crate::trace::job_note(|t| t.sent(provider, row.cipher_len));
    });
    let posted = crate::trace::observe_wire(round.clock, call).await;
    Ok(posted.map(|_| ()))
}

async fn post_one<'a, C: Catalog, N: NntpConnector, T: Clock>(
    round: &Round<'a, C, T>,
    slot: usize,
    session: &mut ProviderSession<'a, C, N, T>,
    at: usize,
    article: &[u8],
) -> core::result::Result<(), Stop> {
    let row = &round.plan[at];
    let mut attempt = 1;
    loop {
        let unknown = round.state.borrow().unknown[at];
        let result = match exchange(round, slot, session, row, article, unknown).await {
            Ok(result) => result,
            Err(Stop::Session(e)) => Err(e),
            Err(stop) => return Err(stop),
        };
        let err = match result {
            Ok(()) => {
                session.note_ok();
                return Ok(());
            }
            Err(e) => e,
        };
        session.note_err(&err);
        session.discard();
        if matches!(&err, BridgeError::Nntp(e) if is_retryable_post_error(e)) {
            round.state.borrow_mut().unknown[at] = true;
        }
        match err {
            BridgeError::Nntp(e) if is_retryable_post_error(&e) && attempt < MAX_POST_ATTEMPTS => {
                attempt += 1;
                round.keep(slot, session).await?;
            }
            BridgeError::Nntp(velmora::Error::NntpReply {
                code: 435 | 441, ..
            }) => return Err(Stop::fail(FailClass::DupUnconfirmed)),
            other => return Err(other.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMED: &str = "<a1@example.invalid>";

    #[test]
    fn a_head_reply_names_its_article_in_the_second_field() {
        assert!(head_names(&format!("0 {NAMED}"), NAMED));
        assert!(head_names(&format!("7 {NAMED} article"), NAMED));
        assert!(!head_names(
            &format!("7 <b2@example.invalid> {NAMED}"),
            NAMED
        ));
        assert!(!head_names(NAMED, NAMED));
        assert!(!head_names("", NAMED));
    }

    #[test]
    fn head_takes_the_providers_own_size_first() {
        let head = |block: &str| reported_size(block.as_bytes(), NAMED, SizeCommand::Head);
        assert_eq!(
            head("Subject: x\r\nBytes: 744918\r\n"),
            Some(Reported::Own(744_918))
        );
        assert_eq!(head("subject: x\nbytes:12\n"), Some(Reported::Own(12)));
        assert_eq!(
            head("X-Received-Bytes: 1883\r\nPath: a!b\r\n"),
            Some(Reported::Carried(1_883))
        );
        assert_eq!(
            head("X-Received-Bytes: 1883\r\nBytes: 1900\r\n"),
            Some(Reported::Own(1_900))
        );
        assert_eq!(head("Bytes: 7\r\nBytes: 9\r\n"), Some(Reported::Own(7)));
        assert_eq!(head("Bytes: many\r\nX-Received-Bytes: 5\r\n"), None);
        assert_eq!(head("Bytes: -5\r\n"), None);
        assert_eq!(head("Bytes: 1e3\r\n"), None);
        assert_eq!(head("Bytes: 9999999999999999\r\n"), None);
        assert_eq!(head("Subject: Bytes: 5\r\n"), None);
        assert_eq!(head(""), None);
        assert_eq!(head("Subject: x\r\n\r\nBytes: 5\r\n"), None);
        assert_eq!(reported_size(&[0xff, 0xfe], NAMED, SizeCommand::Head), None);
    }

    #[test]
    fn hdr_takes_one_line_with_one_value() {
        let hdr = |block: &str| reported_size(block.as_bytes(), NAMED, SizeCommand::Hdr);
        assert_eq!(hdr("0 744918\r\n"), Some(Reported::Own(744_918)));
        assert_eq!(hdr("3000234 12\r\n"), Some(Reported::Own(12)));
        assert_eq!(hdr(""), None);
        assert_eq!(hdr("0\r\n"), None);
        assert_eq!(hdr("0 12 13\r\n"), None);
        assert_eq!(hdr("0 twelve\r\n"), None);
        assert_eq!(hdr("1 12\r\n2 13\r\n"), None);
    }

    #[test]
    fn over_takes_the_size_of_the_article_asked_for() {
        let over = |block: &str| reported_size(block.as_bytes(), NAMED, SizeCommand::Over);
        let line = |id: &str, bytes: &str| {
            format!("0\tsubject\tfrom\tdate\t{id}\t\t{bytes}\t17\tXref: x\r\n")
        };
        assert_eq!(over(&line(NAMED, "744918")), Some(Reported::Own(744_918)));
        assert_eq!(over(&line("<other@example.invalid>", "744918")), None);
        assert_eq!(over(&line(NAMED, "")), None);
        assert_eq!(over(&line(NAMED, "big")), None);
        assert_eq!(over("0\tsubject\r\n"), None);
        assert_eq!(over(""), None);
        let two = line(NAMED, "744918") + &line("<other@example.invalid>", "12");
        assert_eq!(over(&two), None);
    }
}
