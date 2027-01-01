//! NNTP reads: permit-scoped provider sessions, the checked article read
//! shared by verify, release and cold reads, and the cold read itself.
//!
//! Every NNTP path holds a provider connection slot before it opens a
//! socket ("no permit, no socket"). Every article is read with one `BODY`,
//! decoded, and compared with the SHA-256 stored in its plan row before
//! anything uses its bytes.

use core::cell::Cell;

use futures_util::future::{join, join_all, maybe_done, select, Either, LocalBoxFuture};
use velmora::rng::{FillRandom, SystemRng};
use velmora::rs::{reconstruct, DataShard, ParityShard};
use velmora::transport::is_article_limit_error;
use velmora::yenc::decode_part_to;

use crate::articles::article_spans;
use crate::ingress::{ByteBudget, Charge, Sleeper};
use crate::plan::StoredPlan;
use crate::pool::Pool;
use crate::ports::{
    BlobMeta, BlobStore, BodyOutcome, Bridge, Catalog, Clock, JobSink, Kek, Lease, NntpConnector,
    NntpSession, Permit, PermitClass, SizeOutcome, ASK_MANY, QUIT_SECS, READ_RENEW_SECS,
    READ_SLACK_SECS,
};
use crate::post::{sha256, Stop, KEEP_EVERY_MS};
use crate::types::{
    ArticleRow, BridgeError, ExtentRow, FailClass, ProviderConfig, ProviderFault, Result,
    SizeCommand, UnixMs,
};

/// One provider connection slot and the session opened under it.
///
/// The session connects lazily and is replaced after [`Self::discard`], so
/// a caller reconnects by discarding and asking for the session again; the
/// slot stays the same, so reconnects never add a connection. Call
/// [`Self::close`] on every exit path: there is no async drop. If the job
/// dies first, the slot frees itself when the permit expires.
pub(crate) struct ProviderSession<'a, C: Catalog, N: NntpConnector, T: Clock> {
    catalog: &'a C,
    nntp: &'a N,
    clock: &'a T,
    pub(crate) provider: &'a ProviderConfig,
    permit: Permit,
    session: Option<N::Session>,
    health: Health,
    timer: Option<Sleeper>,
    kept: Option<(UnixMs, bool)>,
    held_from: UnixMs,
    freed: bool,
    broke_early: u32,
}

impl<C: Catalog, N: NntpConnector, T: Clock> Drop for ProviderSession<'_, C, N, T> {
    fn drop(&mut self) {
        if !self.freed {
            self.catalog.forget_permit(&self.permit);
        }
    }
}

/// The permit holder of a job run. One claim of an outbox row is one
/// Worker invocation, whose connections all leave from one address: every
/// slot the run takes, on any provider and for any step (post, verify,
/// repost), carries this name, and a provider with `max_ips` counts the
/// run once. A later run of the job claims again, so it gets a new name.
pub(crate) fn job_holder(lease: &Lease) -> String {
    format!(
        "job:{}:{}:{}",
        lease.extent,
        lease.stage.as_str(),
        lease.token
    )
}

pub(crate) fn request_holder(kind: &str) -> Result<String> {
    let mut id = [0u8; 16];
    SystemRng.fill_bytes(&mut id)?;
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{kind}:{hex}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Limit,
    Account(ProviderFault),
}

fn refusal(e: &BridgeError) -> Option<Refusal> {
    use velmora::nntp::{is_limit_reply, REDACTED_REPLY};
    use velmora::Error as E;
    if crate::hosts::proxy_failure(e) {
        return Some(Refusal::Account(ProviderFault::ProxyFailed));
    }
    let (code, text, login) = match e {
        BridgeError::Nntp(E::NoPermission(text)) => (502, text, true),
        BridgeError::Nntp(E::AuthFailed(text)) => (481, text, true),
        BridgeError::Nntp(E::NntpReply { code, text }) => (*code, text, text == REDACTED_REPLY),
        _ => return None,
    };
    if is_limit_reply(text) {
        return Some(Refusal::Limit);
    }
    matches!(code, 480..=482 | 502).then_some(Refusal::Account(match login {
        true => ProviderFault::LoginRefused,
        false => ProviderFault::ConnectRefused,
    }))
}

fn is_provider_fault(e: &BridgeError) -> bool {
    use velmora::Error as E;
    match e {
        BridgeError::Nntp(E::Io(io)) => !is_article_limit_error(io),
        BridgeError::Nntp(
            E::ArticleNotFound(_)
            | E::PostProhibited(_)
            | E::NoPermission(_)
            | E::NntpReply {
                code: 435 | 441, ..
            },
        ) => false,
        BridgeError::Nntp(_) => true,
        _ => false,
    }
}

impl<'a, C: Catalog, N: NntpConnector, T: Clock> ProviderSession<'a, C, N, T> {
    pub(crate) async fn open(
        catalog: &'a C,
        nntp: &'a N,
        clock: &'a T,
        provider: &'a ProviderConfig,
        class: PermitClass,
        holder: &str,
    ) -> Result<Option<Self>> {
        let asked = clock.now();
        let permit = catalog
            .acquire_permit(provider, class, holder, asked)
            .await?;
        if permit.is_some() {
            crate::trace::job_note(|t| t.permit(clock.now(), true));
        }
        Ok(permit.map(|permit| ProviderSession {
            catalog,
            nntp,
            clock,
            provider,
            permit,
            session: None,
            health: None,
            timer: None,
            kept: (class == PermitClass::Background).then_some((asked, false)),
            held_from: asked,
            freed: false,
            broke_early: 0,
        }))
    }

    /// With the host's timer, a renewal that is bounded for the permit's
    /// class ([`PermitClass::renew_secs`]) is given up when the bound
    /// passes, and not only found late once it returns: a catalogue call
    /// that hangs cannot keep the socket open past the slot's expiry.
    pub(crate) fn with_timer(mut self, timer: Option<&Sleeper>) -> Self {
        self.timer = timer.cloned();
        self
    }

    /// Renews the job's lease (if it has one) and then the permit. Call it
    /// before every article and before every reconnect: no POST, read or
    /// new socket happens on a lease or a slot that now belongs to someone
    /// else. On a lost permit the socket is dropped at once, and so it is
    /// when the renewal of a read's permit did not come back in time
    /// ([`PermitClass::renew_secs`]).
    ///
    /// A background job is not renewed again while its last renewal is
    /// less than [`KEEP_EVERY_MS`] old. That renewal holds the slot for
    /// [`PERMIT_SECS`](crate::ports::PERMIT_SECS) and the lease for longer
    /// ([`LEASE_SECS`](crate::ports::LEASE_SECS)), each counted from the
    /// time read before its round trip, so a call that starts now ends
    /// with [`POST_RESERVE_MS`](crate::post::POST_RESERVE_MS) minus its
    /// own time to spare on both, as
    /// in a post job. Nobody else can be given the slot or the row before
    /// then.
    ///
    /// The permit of a read is short, and so is the time its renewal is
    /// counted on: [`READ_RENEW_SECS`](crate::ports::READ_RENEW_SECS),
    /// from the time read before the round trip. That is the bound a
    /// renewal that was slow has always had (a call that starts this
    /// long after that time ends with the goodbye and
    /// [`READ_SLACK_SECS`](crate::ports::READ_SLACK_SECS) to spare), so
    /// the articles that follow within it need no round trip each.
    pub(crate) async fn keep(&mut self, lease: Option<&Lease>) -> core::result::Result<(), Stop> {
        let now = self.clock.now();
        let every = match self.permit.class.renew_secs() {
            None => KEEP_EVERY_MS,
            Some(secs) => i64::from(secs) * 1000,
        };
        let fresh = self.kept.is_some_and(|(at, leased)| {
            now.own_wait_under(at, every) && (leased || lease.is_none_or(|l| l.fresh_at(now)))
        });
        if fresh {
            return Ok(());
        }
        self.kept = None;
        // After a timer that fired late the permit may have run out, or run
        // out during the renewal. No socket is kept open past its end.
        if self.permit.class.renew_secs().is_some() && self.ms_until_last(0) == 0 {
            self.session = None;
        }
        let left = match self.session {
            Some(_) => self.ms_until_last(0),
            None => u32::MAX,
        };
        if let Some(lease) = lease {
            if !self.catalog.renew(lease, now).await? {
                return Err(Stop::Fenced);
            }
        }
        let (now, renewed) = {
            let (catalog, permit) = (self.catalog, &self.permit);
            let renew = |now| async move { (now, catalog.renew_permit(permit, now).await) };
            match (self.permit.class.renew_secs(), &self.timer) {
                (Some(secs), Some(sleep)) => {
                    // An error is no refusal: the permit still runs.
                    let renewal = core::pin::pin!(async {
                        let mut renewed = renew(now).await;
                        for _ in 1..PERMIT_TRIES {
                            if renewed.1.is_ok() {
                                break;
                            }
                            sleep(ASK_AGAIN_MS).await;
                            renewed = renew(self.clock.now()).await;
                        }
                        renewed
                    });
                    let limit = core::pin::pin!(async { sleep(left.min(secs * 1000)).await });
                    match select(renewal, limit).await {
                        Either::Left((renewed, _)) => renewed,
                        // Given up. If it lands after all, the slot is
                        // extended once and then released or left to
                        // expire: nothing here counts on it.
                        Either::Right(_) => (now, Ok(false)),
                    }
                }
                _ => renew(now).await,
            }
        };
        // The new expiry counts from `now`. A renewal that took too long
        // has used up the time the next call needs. Without a timer, or
        // with one that fired late, this is the only check.
        let late =
            self.permit.class.renew_secs().is_some_and(|secs| {
                self.clock.now().0.saturating_sub(now.0) > i64::from(secs) * 1000
            });
        match renewed {
            Ok(true) if !late => {
                self.kept = Some((now, lease.is_some()));
                self.permit_renewed(now);
                Ok(())
            }
            Ok(_) => {
                self.session = None;
                Err(Stop::NoPermit)
            }
            Err(e) => {
                self.session = None;
                Err(e.into())
            }
        }
    }

    /// The live session, connecting first when there is none.
    ///
    /// A provider that refuses the connection or the login with a text
    /// that states a connection limit is reported as "no slot"
    /// ([`Stop::NoPermit`]): no strike, and the caller waits as it does
    /// for a permit. Those are the replies of an account at a limit:
    /// "too many connections", and the address limit (`502 max number of
    /// simultaneous IPs (3) reached`, `482 Already connected from
    /// different IP`), which another client of the account or an address
    /// the provider still counts can cause below `max_ips`.
    ///
    /// Any other refusal with `502`, `480`, `481` or `482` is about the
    /// account itself (denied, suspended, out of quota, a wrong login) or
    /// the service. It is a strike, with the stage as its reason
    /// ([`ProviderFault::LoginRefused`], [`ProviderFault::ConnectRefused`]),
    /// and [`Stop::Refused`]: asking again at once gets the same answer,
    /// so the caller does not reconnect and goes on to another provider.
    pub(crate) async fn session(&mut self) -> core::result::Result<&mut N::Session, Stop> {
        if self.session.is_none() {
            crate::trace::job_note(|t| t.connecting(self.clock.now()));
            let connected = self.nntp.connect(self.provider, &self.permit).await;
            crate::trace::job_note(|t| t.connect_finished(self.clock.now()));
            let session = match connected {
                Ok(session) => session,
                Err(e) => {
                    return Err(match refusal(&e) {
                        Some(Refusal::Limit) => Stop::NoPermit,
                        Some(Refusal::Account(fault)) => {
                            self.health = Some(Err(fault));
                            Stop::Refused
                        }
                        None => {
                            self.note_err(&e);
                            Stop::Session(e)
                        }
                    });
                }
            };
            self.session = Some(session);
        }
        self.session.as_mut().ok_or(Stop::fail(FailClass::Internal))
    }

    // A late connect can leave us with a renewed permit but no socket.
    // Check every replacement before handing it to a read.
    async fn read_session(
        &mut self,
        lease: Option<&Lease>,
    ) -> core::result::Result<&mut N::Session, Stop> {
        for _ in 0..=MAX_READ_RECONNECTS {
            if self.connected() {
                break;
            }
            self.session().await?;
            self.keep(lease).await?;
        }
        self.session.as_mut().ok_or(Stop::NoPermit)
    }

    pub(crate) fn forgive_refusal(&mut self) {
        self.health = forgiven(self.health);
    }

    pub(crate) fn connected(&self) -> bool {
        self.session.is_some()
    }

    pub(crate) fn idle_ms(&self) -> u32 {
        self.ms_until_last(QUIT_SECS + READ_SLACK_SECS)
    }

    /// Time until the permit has only its last `secs` to run.
    fn ms_until_last(&self, secs: u32) -> u32 {
        let life = i64::from(self.permit.class.permit_secs().saturating_sub(secs)) * 1000;
        let left = self
            .held_from
            .0
            .saturating_add(life)
            .saturating_sub(self.clock.now().0);
        u32::try_from(left.clamp(0, life)).unwrap_or(0)
    }

    pub(crate) fn permit(&self) -> &Permit {
        &self.permit
    }

    pub(crate) fn permit_renewed(&mut self, at: UnixMs) {
        self.held_from = at;
    }

    pub(crate) fn discard(&mut self) {
        self.session = None;
    }

    pub(crate) fn note_ok(&mut self) {
        self.health = Some(Ok(()));
    }

    pub(crate) fn note_err(&mut self, e: &BridgeError) {
        if is_provider_fault(e) {
            self.health = Some(Err(ProviderFault::SessionFailed));
        }
    }

    /// Ends the session and frees the slot. The release is fenced by the
    /// permit token, so a holder that lost its slot frees nothing.
    ///
    /// A session whose last word from the provider was a failure is one
    /// strike against it; a good session clears the strikes. The catalogue
    /// decides on the provider's state at that moment, so a session that
    /// started before another one failed still clears that failure.
    pub(crate) async fn close(self) {
        let (catalog, clock, id) = (self.catalog, self.clock, self.provider.id.as_str());
        let health = self.finish().await;
        report_health(catalog, clock, id, health).await;
    }

    pub(crate) async fn close_all(sessions: Vec<Self>) {
        let Some(first) = sessions.first() else {
            return;
        };
        let (catalog, clock) = (first.catalog, first.clock);
        let mut sessions = sessions;
        join_all(sessions.iter_mut().map(|session| async move {
            session.say_goodbye().await;
        }))
        .await;
        let ended = join_all(sessions.into_iter().map(|session| {
            let id = session.provider.id.as_str();
            async move { (id, session.finish().await) }
        }))
        .await;
        let mut ids: Vec<&str> = Vec::new();
        for (id, _) in &ended {
            if !ids.contains(id) {
                ids.push(id);
            }
        }
        for id in ids {
            let mine = || ended.iter().filter(|e| e.0 == id);
            let health = match mine().any(|e| e.1 == Some(Ok(()))) {
                true => Some(Ok(())),
                false => mine().find_map(|e| e.1),
            };
            report_health(catalog, clock, id, health).await;
        }
    }

    /// Drops the socket instead when the permit could end before the
    /// goodbye does, as it can after a timer that fired late.
    async fn say_goodbye(&mut self) {
        let in_time = self.ms_until_last(QUIT_SECS) > 0;
        if let Some(open) = self.session.take().filter(|_| in_time) {
            open.quit().await;
        }
    }

    pub(crate) async fn finish(mut self) -> Health {
        self.say_goodbye().await;
        // A failed release is safe: the permit expires on its own.
        self.freed = self.catalog.release_permit(&self.permit).await.is_ok();
        if self.freed {
            crate::trace::job_note(|t| t.released(self.clock.now()));
        }
        self.health
    }
}

/// How often a read makes a permit call that fails, one second apart: an
/// outage of the catalogue may be shorter than the time a renewal has anyway.
const PERMIT_TRIES: u32 = READ_RENEW_SECS;
const ASK_AGAIN_MS: u32 = 1_000;

pub(crate) type Health = Option<core::result::Result<(), ProviderFault>>;

pub(crate) fn forgiven(health: Health) -> Health {
    match health {
        Some(Err(fault)) if fault.is_refusal() => None,
        health => health,
    }
}

pub(crate) async fn report_health<C: Catalog, T: Clock>(
    catalog: &C,
    clock: &T,
    id: &str,
    health: Health,
) {
    let now = clock.now();
    let _ = match health {
        Some(Err(fault)) => catalog.provider_failed(id, fault, now).await,
        Some(Ok(())) => catalog.provider_recovered(id, now).await,
        None => Ok(()),
    };
}

pub(crate) const MAX_READ_RECONNECTS: u32 = 2;

#[derive(Debug, Default)]
pub(crate) struct ReadTally {
    pub(crate) ok: u32,
    pub(crate) missing: Vec<u32>,
    pub(crate) corrupt: Vec<u32>,
    pub(crate) sized: u32,
}

enum Checked {
    Good(Vec<u8>),
    Present,
    Wire,
    Sized,
    Missing,
    Corrupt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Body,
    Stat,
    Wire,
    Size(SizeCommand),
}

enum Got {
    Body(BodyOutcome),
    Present,
    Size(Option<u64>),
    Carried(u64),
}

/// The sizes, in bytes, a provider may report for the stored article of
/// `row`: `(least, most)`, both inclusive.
///
/// What is compared. The catalogue keeps the length of an article's
/// payload (`cipher_len`, ciphertext) and its header block, not the
/// length of its yEnc text, so the reported size is held against the
/// range that text can have:
/// - the payload itself, `cipher_len` bytes;
/// - one more byte for every escaped byte. yEnc escapes 4 of the 256
///   byte values everywhere, and ciphertext is uniform, so their number
///   is `cipher_len / 64` give or take a few standard deviations: 8 are
///   allowed each way (`8 * sqrt(cipher_len / 64) + 8`). An encoder may
///   also escape a dot, a tab or a space at the edge of a line: up to 2
///   more per line are allowed upward;
/// - a line end (2 bytes) for each line of at most 128 characters;
/// - upward only: the `=ybegin` and `=yend` lines (256 bytes), the
///   header block that was posted, and 8192 bytes for the headers the
///   servers on the way add (`Path`, `Xref` and the like).
///
/// `least` counts no header at all, so a provider that reports the size
/// of the body alone passes too. It does count a line end as 2 bytes: a
/// provider that counts it as 1 reports less than `least` for a whole
/// article, which is recorded as corrupt and releases nothing. Such a
/// provider is not given a size command. An article cut short by more than the
/// slack (about 0.1 % of a full article plus its headers) is below
/// `least`; one that is another, larger article is above `most`.
pub fn size_bounds(row: &ArticleRow) -> (u64, u64) {
    let n = row.cipher_len;
    let escapes = n / 64;
    let spread = 8 * escapes.isqrt() + 8;
    let least_lines = n / 129;
    let least = n + escapes.saturating_sub(spread) + 2 * least_lines;
    let most_text = n + escapes + spread;
    let most_lines = most_text / 127 + 1;
    let headers = u64::try_from(row.headers.len()).unwrap_or(u64::MAX);
    let most = (most_text + 4 * most_lines + 256 + 8192).saturating_add(headers);
    (least, most)
}

fn check_payload(row: &ArticleRow, wire: &[u8]) -> Checked {
    let Ok(len) = usize::try_from(row.cipher_len) else {
        return Checked::Corrupt;
    };
    let mut payload = vec![0u8; len];
    match decode_part_to(&row.message_id, wire, &mut payload) {
        Ok(part) if part.written == len && sha256(&payload) == row.payload_sha256 => {
            Checked::Good(payload)
        }
        _ => Checked::Corrupt,
    }
}

fn place_payload(row: &ArticleRow, wire: &[u8], place: &mut [u8]) -> bool {
    let len = place.len();
    decode_part_to(&row.message_id, wire, place).is_ok_and(|part| part.written == len)
        && sha256(place) == row.payload_sha256
}

#[doc(hidden)]
pub fn bench_check_payload(row: &ArticleRow, wire: &[u8]) -> Option<Vec<u8>> {
    match check_payload(row, wire) {
        Checked::Good(payload) => Some(payload),
        _ => None,
    }
}

#[doc(hidden)]
pub fn bench_place_payload(row: &ArticleRow, wire: &[u8], place: &mut [u8]) -> bool {
    place_payload(row, wire, place)
}

/// One `BODY`, checked, or one `STAT` (`ask`). A `430` leaves the session in use. Any session
/// error drops the session and resumes at the same message-id on a new
/// one, while `reconnects` lasts. A connect the provider refused is not
/// tried again: the pass ends with [`Stop::NoPermit`] or
/// [`Stop::Refused`].
///
/// The lease and the permit are renewed before each connect and again
/// after it, before the `BODY`: each of the two may take a whole call
/// ([`PermitClass::call_secs`]), and a permit is not counted on for more
/// than one call past its last renewal.
async fn read_one<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    lease: Option<&Lease>,
    row: &ArticleRow,
    ask: Ask,
    wire: &mut Vec<u8>,
    reconnects: &mut u32,
) -> core::result::Result<Checked, Stop> {
    loop {
        wire.clear();
        let clock = session.clock;
        let result = match session.read_session(lease).await {
            Ok(s) => {
                crate::trace::observe_wire(clock, async {
                    match ask {
                        Ask::Body | Ask::Wire => s.body(&row.message_id, wire).await.map(Got::Body),
                        Ask::Stat => s.stat(&row.message_id).await.map(|there| match there {
                            true => Got::Present,
                            false => Got::Body(BodyOutcome::Missing),
                        }),
                        Ask::Size(how) => s.size(&row.message_id, how).await.map(|o| match o {
                            SizeOutcome::Present(size) => Got::Size(size),
                            SizeOutcome::Carried(size) => Got::Carried(size),
                            SizeOutcome::Missing => Got::Body(BodyOutcome::Missing),
                        }),
                    }
                })
                .await
            }
            Err(Stop::Session(e)) => Err(e),
            Err(stop) => return Err(stop),
        };
        let err = match result {
            Ok(found) => {
                session.note_ok();
                return Ok(match found {
                    Got::Body(BodyOutcome::Found) if ask == Ask::Wire => Checked::Wire,
                    Got::Body(BodyOutcome::Found) => check_payload(row, wire),
                    Got::Body(BodyOutcome::Missing) => Checked::Missing,
                    Got::Present => Checked::Present,
                    Got::Size(size) => check_size(row, SizeOutcome::Present(size)),
                    Got::Carried(size) => check_size(row, SizeOutcome::Carried(size)),
                });
            }
            Err(e) => e,
        };
        session.note_err(&err);
        session.discard();
        match err {
            BridgeError::Nntp(velmora::Error::Io(io)) if is_article_limit_error(&io) => {
                return Ok(Checked::Corrupt);
            }
            BridgeError::Nntp(_) if *reconnects < MAX_READ_RECONNECTS => {
                *reconnects += 1;
                session.keep(lease).await?;
            }
            BridgeError::Nntp(_) => return Err(Stop::fail(FailClass::NntpError)),
            other => return Err(other.into()),
        }
    }
}

fn check_size(row: &ArticleRow, answer: SizeOutcome) -> Checked {
    let fits = |size: u64| {
        let (least, most) = size_bounds(row);
        (least..=most).contains(&size)
    };
    match answer {
        SizeOutcome::Missing => Checked::Missing,
        SizeOutcome::Present(None) => Checked::Present,
        SizeOutcome::Present(Some(size)) if fits(size) => Checked::Sized,
        // A size that came with the article: one that cannot be the
        // article that was posted is a failure, one that can says
        // nothing of what is stored here.
        SizeOutcome::Carried(size) if fits(size) => Checked::Present,
        SizeOutcome::Present(Some(_)) | SizeOutcome::Carried(_) => Checked::Corrupt,
    }
}

/// Reads `rows` one `BODY` at a time on `session` and hands every verified
/// payload to `sink`. Unverified bytes never reach the sink.
///
/// A `430` is retried once at the end of the pass, on the same session
/// (a fresh article can be invisible for a moment). With a `lease`, the
/// lease is renewed with the slot ([`ProviderSession::keep`]) and a stale
/// lease stops the read.
pub(crate) async fn read_articles<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    lease: Option<&Lease>,
    rows: &[&ArticleRow],
    sink: impl FnMut(&ArticleRow, Vec<u8>),
) -> core::result::Result<ReadTally, Stop> {
    ask_articles(session, lease, rows, Ask::Body, false, sink).await
}

/// This is not a check of the bytes. A provider can answer `STAT` for an
/// article whose `BODY` it does not serve; only [`read_articles`] proves
/// an article can be read back.
pub(crate) async fn stat_articles<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    lease: Option<&Lease>,
    rows: &[&ArticleRow],
) -> core::result::Result<ReadTally, Stop> {
    ask_articles(session, lease, rows, Ask::Stat, false, |_, _| {}).await
}

/// Asks the provider whether it has each of `rows`, with `STAT` (`how`
/// is `None`, as [`stat_articles`]) or with its size command `how`,
/// which also gives the size it reports: no article is read.
/// `ReadTally::ok` counts the articles it has, `sized` those of them
/// whose reported size fits ([`size_bounds`]), and `corrupt` those with
/// a size that does not. The retry of a `430` and the lease are as in
/// [`read_articles`].
///
/// The commands of up to [`ASK_MANY`] articles are written ahead of
/// their replies ([`NntpSession::ask_many`]): a round trip for an extent
/// instead of one per article.
///
/// This is not a check of the bytes: only [`read_articles`] proves an
/// article can be read back.
///
/// The lease and the slot are renewed before every such call. A call
/// that fails counts for nothing: the session is dropped, and its
/// articles and those after them are asked one by one, as in
/// [`stat_articles`], with the reconnects and the errors of that way.
pub(crate) async fn ask_articles_together<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    lease: Option<&Lease>,
    rows: &[&ArticleRow],
    how: Option<SizeCommand>,
) -> core::result::Result<ReadTally, Stop> {
    let ask = how.map_or(Ask::Stat, Ask::Size);
    ask_articles(session, lease, rows, ask, true, |_, _| {}).await
}

async fn ask_articles<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    lease: Option<&Lease>,
    rows: &[&ArticleRow],
    ask: Ask,
    together: bool,
    mut sink: impl FnMut(&ArticleRow, Vec<u8>),
) -> core::result::Result<ReadTally, Stop> {
    let mut tally = ReadTally::default();
    let mut wire = Vec::new();
    let mut reconnects = 0;
    let mut retry: Vec<&ArticleRow> = Vec::new();
    let mut first = rows;
    let how = match ask {
        Ask::Stat => Some(None),
        Ask::Size(how) => Some(Some(how)),
        Ask::Body | Ask::Wire => None,
    };
    if let (true, Some(how)) = (together, how) {
        while !first.is_empty() {
            let (now, later) = first.split_at(first.len().min(ASK_MANY));
            let Some(answers) = ask_together(session, lease, now, how).await? else {
                break;
            };
            for (row, answer) in now.iter().zip(answers) {
                match check_size(row, answer) {
                    Checked::Sized => {
                        tally.ok += 1;
                        tally.sized += 1;
                    }
                    Checked::Corrupt => tally.corrupt.push(row.idx),
                    Checked::Missing => retry.push(row),
                    Checked::Present | Checked::Wire | Checked::Good(_) => tally.ok += 1,
                }
            }
            first = later;
        }
    }
    for pass in 0..2 {
        let todo = if pass == 0 {
            first.to_vec()
        } else {
            core::mem::take(&mut retry)
        };
        for row in todo {
            session.keep(lease).await?;
            match read_one(session, lease, row, ask, &mut wire, &mut reconnects).await? {
                Checked::Good(payload) => {
                    tally.ok += 1;
                    sink(row, payload);
                }
                Checked::Present | Checked::Wire => tally.ok += 1,
                Checked::Sized => {
                    tally.ok += 1;
                    tally.sized += 1;
                }
                Checked::Corrupt => tally.corrupt.push(row.idx),
                Checked::Missing if pass == 0 => retry.push(row),
                Checked::Missing => tally.missing.push(row.idx),
            }
        }
    }
    Ok(tally)
}

async fn ask_together<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    lease: Option<&Lease>,
    rows: &[&ArticleRow],
    how: Option<SizeCommand>,
) -> core::result::Result<Option<Vec<SizeOutcome>>, Stop> {
    session.keep(lease).await?;
    let ids: Vec<&str> = rows.iter().map(|r| r.message_id.as_str()).collect();
    let clock = session.clock;
    let answers = match session.read_session(lease).await {
        Ok(s) => crate::trace::observe_wire(clock, s.ask_many(&ids, how)).await,
        Err(Stop::Session(_)) => {
            session.discard();
            return Ok(None);
        }
        Err(stop) => return Err(stop),
    };
    match answers {
        Ok(answers) if answers.len() == rows.len() => {
            session.note_ok();
            Ok(Some(answers))
        }
        Ok(_) => {
            session.discard();
            Ok(None)
        }
        Err(e @ BridgeError::Nntp(_)) => {
            session.note_err(&e);
            session.discard();
            Ok(None)
        }
        Err(other) => {
            session.discard();
            Err(other.into())
        }
    }
}

/// Shared by the presence checks of a run, two of which can be asking at
/// the same time.
pub(crate) struct StatConfirms {
    pub(crate) remaining: core::cell::Cell<u32>,
    pub(crate) deadline: UnixMs,
    pub(crate) head_hits: core::cell::RefCell<std::collections::BTreeMap<String, u32>>,
}

impl StatConfirms {
    fn take(&self, now: UnixMs) -> bool {
        let remaining = self.remaining.get();
        if remaining == 0 || now >= self.deadline {
            return false;
        }
        self.remaining.set(remaining - 1);
        true
    }
}

/// Whether this copy has every planned article. `None` leaves the copy
/// due when a STAT miss could not be confirmed within the run's budget.
pub(crate) async fn scrub_stat<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    mut rows: &[&ArticleRow],
    confirms: &StatConfirms,
    budget: &ByteBudget,
) -> core::result::Result<Option<bool>, Stop> {
    while !rows.is_empty() {
        let (batch, rest) = rows.split_at(rows.len().min(ASK_MANY));
        let Some(answers) = ask_together(session, None, batch, None).await? else {
            break;
        };
        for (row, answer) in batch.iter().zip(answers) {
            if answer == SizeOutcome::Missing {
                let found = confirm_stat_miss(session, row, confirms, budget).await?;
                if found != Some(true) {
                    return Ok(found);
                }
            }
        }
        rows = rest;
    }
    // A failed pipeline yields no evidence. As in the regular STAT pass,
    // ask its rows individually, with the same reconnect limit.
    let mut reconnects = 0;
    for row in rows {
        session.keep(None).await?;
        let checked = read_one(
            session,
            None,
            row,
            Ask::Stat,
            &mut Vec::new(),
            &mut reconnects,
        )
        .await?;
        if matches!(checked, Checked::Missing) {
            let found = confirm_stat_miss(session, row, confirms, budget).await?;
            if found != Some(true) {
                return Ok(found);
            }
        }
    }
    Ok(Some(true))
}

async fn confirm_stat_miss<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    row: &ArticleRow,
    confirms: &StatConfirms,
    budget: &ByteBudget,
) -> core::result::Result<Option<bool>, Stop> {
    // HEAD and BODY presence reads drain the bounded reply. Keep the
    // socket charge, with no full reply buffer, and never wait for memory
    // with a live connection.
    let Some(_charge) = budget.try_charge_job(COLD_SOCKET_BYTES) else {
        return Ok(None);
    };
    let clock = session.clock;
    let id = &row.message_id;
    let result = async {
        session.keep(None).await?;
        // Use the live connection that answered STAT. `session()` could
        // otherwise open a socket that never saw the original request.
        let client = session.session.as_mut().ok_or(Stop::NoPermit)?;
        if !confirms.take(clock.now()) {
            return Ok(None);
        }
        if let Some(found) = crate::trace::observe_wire(clock, client.head_exists(id))
            .await
            .map_err(Stop::Session)?
        {
            if found {
                let name = crate::verify::label(&session.provider.backbone);
                *confirms.head_hits.borrow_mut().entry(name).or_default() += 1;
            }
            return Ok(Some(found));
        }

        session.keep(None).await?;
        let client = session.session.as_mut().ok_or(Stop::NoPermit)?;
        if !confirms.take(clock.now()) {
            return Ok(None);
        }
        crate::trace::observe_wire(clock, client.body_exists(id))
            .await
            .map_err(Stop::Session)
    }
    .await;
    match result {
        Ok(Some(_)) => session.note_ok(),
        Err(Stop::Session(ref e)) => {
            session.note_err(e);
            session.discard();
        }
        _ => {}
    }
    result
}

/// Longest a cold read keeps retrying while every provider slot it could
/// use is taken, before `503 SlowDown`. Clients fan one download out into
/// many concurrent range reads, more than a provider has connections.
/// It is longer than a read's permit: a waiter outlasts the slot of a
/// read that was dropped and released nothing.
pub const COLD_WAIT_MS: u32 = 40_000;
const _: () = assert!(COLD_WAIT_MS > crate::ports::READ_PERMIT_SECS * 1000);

pub const COLD_POLL_MS: u32 = 50;

pub const COLD_JITTER_MS: u32 = 25;

pub fn cold_poll_ms(seed: u64) -> u32 {
    // splitmix64 finaliser: spreads nearby seeds over the whole range.
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    COLD_POLL_MS
        + u32::try_from(z % u64::from(COLD_JITTER_MS + 1))
            .expect("jitter bounded by COLD_JITTER_MS")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FillStore {
    Cache,
    Safety,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum FillWrite {
    #[default]
    NotSent,
    Sent(FillStore),
    Stored(FillStore),
    Unread(FillStore),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdFetch {
    Filled(Vec<u8>),
    Busy,
    Interrupted,
    Unavailable,
    Unrecoverable,
}

/// How a cold read that asked for the articles of a byte range first ended.
pub(crate) enum RangeRead {
    /// The ciphertext with only those articles in place. Each was compared
    /// with the SHA-256 of its plan row, but nothing with the digest of the
    /// extent. The other bytes mean nothing: never open or store them.
    Part(Vec<u8>),
    /// No connection to a provider that may have them was to be had, so
    /// nothing was asked for.
    Unasked,
    Whole(ColdFetch),
}

/// The articles that hold a byte range, and whether the extent is to be
/// stored after all, asked once they are here.
type RangeFirst<'f> = (core::ops::Range<usize>, LocalBoxFuture<'f, bool>);

/// Bytes one socket of a cold read holds beside the extent it fills: the
/// wire text of the article it is reading. An article's wire text is its
/// payload plus the yEnc overhead of a few percent; the buffer that
/// takes it may have grown to twice that.
pub const COLD_SOCKET_BYTES: u64 = 1536 * 1024;

/// What a cold read of one extent of `cipher_size` bytes over `sockets`
/// connections charges to the byte budget. Two extents' worth is live at
/// the peak (the ciphertext and its copy for the cache while that is
/// written, then the ciphertext and the plaintext), and the wire text on
/// every socket after the first; the first socket's was never charged.
pub fn cold_read_bytes(cipher_size: u64, sockets: u32) -> u64 {
    cipher_size
        .saturating_mul(2)
        .saturating_add(u64::from(sockets.saturating_sub(1)) * COLD_SOCKET_BYTES)
}

/// Peak working bytes of a cold GET extent. Usenet fetch, cache fill and
/// R2 readback are sequential. Beside one ciphertext-sized buffer, allow
/// for another while filling or opening, or for the socket wire buffers
/// (excluding the first socket, which has a separate allowance).
pub fn cold_step_bytes(cipher_size: u64, sockets: u32) -> u64 {
    let wire = u64::from(sockets.saturating_sub(1)) * COLD_SOCKET_BYTES;
    cipher_size.saturating_add(cipher_size.max(wire))
}

/// What rebuilding `lost` data articles of an extent charges to the byte
/// budget, on top of what the read of the extent holds: as many parity
/// articles of `shard_len` bytes each as articles are lost (no more are
/// kept at a time), the rebuilt articles, and the working memory of the
/// codec ([`velmora::rs`]: `lost + 2` shards and two small matrices).
pub fn cold_rebuild_bytes(shard_len: u64, lost: u64) -> u64 {
    let shards = lost.saturating_mul(3).saturating_add(2);
    shards
        .saturating_mul(shard_len)
        .saturating_add(lost.saturating_mul(lost).saturating_mul(4))
}

/// The most [`cold_rebuild_bytes`] is for an extent of `cipher_size`
/// bytes: as many articles lost as a new extent of that size gets
/// parity articles ([`crate::parity::parity_count`]). Nothing for a size
/// that has no stripe.
pub fn cold_rebuild_most(cipher_size: u64) -> u64 {
    match crate::parity::stripe_of(cipher_size) {
        Some((k, shard)) => {
            let most = crate::parity::parity_count(usize::from(k)) as u64;
            cold_rebuild_bytes(u64::from(shard), most)
        }
        None => 0,
    }
}

/// Times one provider may answer `430` for one article within one cold
/// read before the article is asked of the next: the second ask comes
/// after the provider's other articles (a fresh article can be invisible
/// for a moment).
const MISSING_ASKS: u8 = 2;

/// What a cold reader did, for the logs: no article names, no bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColdStats {
    pub extents: u32,
    pub opened: u32,
    pub broken: u32,
    pub open_ms: i64,
    pub slow: u32,
    pub share: Vec<(String, u32, u64)>,
    pub refetched: u32,
    pub rebuilt: u32,
    pub unrecoverable: u32,
    pub failed: Vec<(String, u32)>,
}

impl ColdStats {
    fn refetch(&mut self, provider: &str) {
        self.refetched += 1;
        match self.failed.iter_mut().find(|f| f.0 == provider) {
            Some(f) => f.1 += 1,
            None => self.failed.push((provider.to_owned(), 1)),
        }
    }

    fn count(&mut self, provider: &str, bytes: u64) {
        match self.share.iter_mut().find(|s| s.0 == provider) {
            Some(s) => {
                s.1 += 1;
                s.2 += bytes;
            }
            None => self.share.push((provider.to_owned(), 1, bytes)),
        }
    }
}

impl core::fmt::Display for ColdStats {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "extents={} opened={} open_ms={} broken={} slow={} refetched={}",
            self.extents, self.opened, self.open_ms, self.broken, self.slow, self.refetched
        )?;
        for (id, articles, bytes) in &self.share {
            write!(f, " {id}={articles}/{bytes}")?;
        }
        if self.rebuilt > 0 {
            write!(f, " rebuilt={}", self.rebuilt)?;
        }
        if self.unrecoverable > 0 {
            write!(f, " extent-unrecoverable={}", self.unrecoverable)?;
        }
        Ok(())
    }
}

struct Board {
    cipher: Vec<u8>,
    starts: Vec<usize>,
    have: Vec<bool>,
    taken: Vec<bool>,
    asks: Vec<u8>,
    providers: usize,
    turn: u64,
    waiting: Vec<core::task::Waker>,
    /// While set, only these articles are given out. It is cleared when one
    /// of them is not intact, when a provider with strikes reads too, and
    /// when those that may have the rest wait for a socket that may not.
    first: Option<core::ops::Range<usize>>,
    /// Sockets that log in before they take one of these.
    logins: usize,
}

/// Held by a socket while it logs in without an article.
struct EarlyLogin<'b>(&'b core::cell::RefCell<Board>);

impl<'b> EarlyLogin<'b> {
    fn begin(board: &'b core::cell::RefCell<Board>) -> Option<Self> {
        let mut b = board.borrow_mut();
        b.first.as_ref()?;
        b.logins += 1;
        Some(EarlyLogin(board))
    }
}

impl Drop for EarlyLogin<'_> {
    fn drop(&mut self) {
        let mut b = self.0.borrow_mut();
        b.logins -= 1;
        let woken = b.turned();
        drop(b);
        for socket in woken {
            socket.wake();
        }
    }
}

impl Board {
    fn new(bytes: usize, starts: Vec<usize>, providers: usize) -> Self {
        let articles = starts.len();
        Board {
            cipher: vec![0u8; bytes],
            starts,
            have: vec![false; articles],
            taken: vec![false; articles],
            asks: vec![0u8; articles * providers],
            providers,
            turn: 0,
            waiting: Vec::new(),
            first: None,
            logins: 0,
        }
    }

    /// Whether the articles asked for first are all here.
    fn first_done(&self) -> bool {
        let here = |first: core::ops::Range<usize>| self.have[first].iter().all(|have| *have);
        self.first.clone().is_some_and(here)
    }

    /// Whether a socket reads, or logs in to read.
    fn reading(&self) -> bool {
        self.logins > 0 || self.taken.iter().any(|taken| *taken)
    }

    #[must_use]
    fn give_back(&mut self, article: usize) -> Vec<core::task::Waker> {
        self.taken[article] = false;
        self.turned()
    }

    #[must_use]
    fn turned(&mut self) -> Vec<core::task::Waker> {
        self.turn += 1;
        core::mem::take(&mut self.waiting)
    }

    fn asks(&self, article: usize, provider: usize) -> u8 {
        self.asks[article * self.providers + provider]
    }

    fn open(&self, article: usize, provider: usize) -> bool {
        !self.have[article] && self.asks(article, provider) < MISSING_ASKS
    }

    fn take(&mut self, provider: usize, wanted: impl Fn(usize) -> bool) -> Option<usize> {
        let free = |b: &Board, a: usize| !b.taken[a] && b.open(a, provider) && wanted(a);
        let all = self.first.clone().unwrap_or(0..self.have.len());
        let next = all
            .clone()
            .find(|&a| free(self, a) && self.asks(a, provider) == 0)
            .or_else(|| all.clone().find(|&a| free(self, a)))?;
        self.taken[next] = true;
        Some(next)
    }
}

pub(crate) const CATALOGUE_FAILED: &str = "catalogue failed during a cold read";

#[derive(Clone, Copy)]
enum Phase {
    Retained,
    Orphan,
    RetainedOrOrphan,
    Any,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EligibleSince {
    First,
    Now,
}

struct Eligibility<'a, T> {
    first: UnixMs,
    clock: &'a T,
}

impl<T: Clock> Eligibility<'_, T> {
    fn decision(&self) -> EligibilityDecision {
        EligibilityDecision {
            first: self.first,
            now: self.clock.now(),
        }
    }

    fn qualifies(
        &self,
        provider: &ProviderConfig,
        article: &ArticleRow,
        readers: &[&ProviderConfig],
        phase: Phase,
    ) -> Option<EligibleSince> {
        self.decision().qualifies(provider, article, readers, phase)
    }
}

struct EligibilityDecision {
    first: UnixMs,
    now: UnixMs,
}

impl EligibilityDecision {
    fn qualifies(
        &self,
        provider: &ProviderConfig,
        article: &ArticleRow,
        readers: &[&ProviderConfig],
        phase: Phase,
    ) -> Option<EligibleSince> {
        if !provider.enabled {
            return None;
        }
        let at = |at| {
            let retains = |p: &ProviderConfig| p.enabled && p.retains(article.posted_at, at);
            let orphan = || !readers.iter().copied().any(retains);
            match phase {
                Phase::Retained => retains(provider),
                Phase::Orphan => orphan(),
                Phase::RetainedOrOrphan => retains(provider) || orphan(),
                Phase::Any => true,
            }
        };
        if at(self.first) {
            Some(EligibleSince::First)
        } else if self.first != self.now && at(self.now) {
            Some(EligibleSince::Now)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Out {
    Busy,
    Broken,
}

struct Lost<'p> {
    stored: &'p StoredPlan,
    data: &'p mut core::cell::RefCell<Board>,
    end: ColdFetch,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotRetry {
    Normal,
    Pending,
    Spent,
}

struct Desk<'a> {
    order: Vec<&'a ProviderConfig>,
    out: Vec<Option<Out>>,
    full: Vec<bool>,
    retry_slot: Vec<SlotRetry>,
    breaks: Vec<u32>,
    /// Whether the provider has strikes on record.
    struck: Vec<bool>,
    drill: bool,
}

impl Desk<'_> {
    /// How a read ends that could not get every article of `rows`, or of
    /// those it asked for first.
    /// For each missing article, a counted provider must have answered
    /// missing for that article, not just answered some other request.
    fn short(
        &self,
        readers: &[&ProviderConfig],
        rows: &[ArticleRow],
        board: &Board,
        eligibility: &Eligibility<'_, impl Clock>,
    ) -> ColdFetch {
        let mut busy = false;
        let mut unasked = false;
        for &provider in readers {
            let index = self.order.iter().position(|p| p.id == provider.id);
            for a in board.first.clone().unwrap_or(0..rows.len()) {
                let row = &rows[a];
                if board.have[a] || index.is_some_and(|i| !board.open(a, i)) {
                    continue;
                }
                let can = |phase| {
                    eligibility
                        .qualifies(provider, row, readers, phase)
                        .is_some()
                };
                let retained = can(Phase::Retained);
                let orphan = !retained && can(Phase::Orphan);
                if !(retained || orphan || self.drill && can(Phase::Any)) {
                    continue;
                }
                let out = index.and_then(|i| self.out[i]);
                let retried_busy = out == Some(Out::Busy)
                    && index.is_some_and(|i| self.retry_slot.get(i) == Some(&SlotRetry::Spent));
                if orphan && !retried_busy {
                    return ColdFetch::Interrupted;
                }
                match out {
                    Some(Out::Busy) => busy = true,
                    Some(Out::Broken) => return ColdFetch::Interrupted,
                    None => unasked = true,
                }
            }
        }
        if unasked && !(self.drill && busy) {
            ColdFetch::Interrupted
        } else if busy {
            ColdFetch::Busy
        } else {
            ColdFetch::Unavailable
        }
    }
}

/// Whether a read can ask for every article of `spans`. If not, it ends as
/// [`ColdFetch::Unavailable`] before it asks any provider.
pub(crate) fn plan_covers(plan: &[ArticleRow], spans: &[crate::types::ByteSpan]) -> bool {
    !plan.is_empty()
        && plan.len() == spans.len()
        && (0u32..).zip(plan).zip(spans).all(|((idx, row), span)| {
            row.idx == idx && row.cipher_offset == span.start && row.cipher_len == span.len
        })
}

/// Reads extents from Usenet over several connections at once.
///
/// One reader belongs to one invocation: every slot it takes carries one
/// holder name, so a provider with `max_ips` counts it once. It keeps up
/// to `sockets` sessions and reuses them for the next extent, so a run
/// of extents costs one login per socket, not one per extent. Call
/// [`Self::close`] on every exit path. A reader must not sit idle with
/// open sessions for longer than [`Self::idle_ms`]: between extents a
/// slot is not renewed, so a caller that waits for something else ends
/// the sessions when that time is over.
pub(crate) struct ColdReader<'a, C: Catalog, N: NntpConnector, T: Clock> {
    catalog: &'a C,
    nntp: &'a N,
    clock: &'a T,
    providers: &'a [ProviderConfig],
    timer: Option<Sleeper>,
    sockets: usize,
    holder: String,
    sessions: Vec<ProviderSession<'a, C, N, T>>,
    replacements: u32,
    stats: std::rc::Rc<core::cell::RefCell<ColdStats>>,
    drill: bool,
    /// Providers that refused this drill's login. They are not asked
    /// again by this reader: each ask would be one more refused login
    /// on the account's record, and a cooldown begins only after
    /// several. Always empty for a read.
    shunned: Vec<String>,
    room: std::rc::Rc<ByteBudget>,
    reserve: Option<Charge>,
    lacked: u64,
    background: bool,
}

fn tier_of(drill: bool, p: &ProviderConfig) -> u16 {
    match (drill, p.drill_conns) {
        (false, _) => u16::from(p.priority),
        (true, 0) => 1 + u16::from(p.priority),
        (true, _) => 0,
    }
}

fn pool_siblings(a: &ProviderConfig, b: &ProviderConfig) -> bool {
    a.id != b.id && a.pool.is_some() && a.pool == b.pool
}

fn free_pool_slot(provider: &ProviderConfig, order: &[&ProviderConfig], full: &mut [bool]) {
    for (p, full) in order.iter().zip(full) {
        if *full && (p.id == provider.id || pool_siblings(p, provider)) {
            *full = false;
        }
    }
}

type Kept<'s> = LocalBoxFuture<'s, core::result::Result<(), Stop>>;

fn by_tier(order: &mut [&ProviderConfig], drill: bool) {
    for i in 1..order.len() {
        let mut j = i;
        while j > 0 && tier_of(drill, order[j - 1]) > tier_of(drill, order[j]) {
            order.swap(j - 1, j);
            j -= 1;
        }
    }
}

fn class_of(drill: bool, p: &ProviderConfig) -> PermitClass {
    if drill && p.drill_conns > 0 {
        PermitClass::Drill
    } else {
        PermitClass::Read
    }
}

fn cap_of(drill: bool, p: &ProviderConfig) -> usize {
    match (drill, p.drill_conns) {
        (false, _) => usize::MAX,
        (true, 0) => 1,
        (true, n) => usize::try_from(n).unwrap_or(usize::MAX),
    }
}

impl<'a, C: Catalog, N: NntpConnector, T: Clock> ColdReader<'a, C, N, T> {
    pub(crate) fn charged_to(mut self, room: std::rc::Rc<ByteBudget>) -> Self {
        self.room = room;
        self
    }

    pub(crate) fn fund(&mut self, room: Charge) {
        self.reserve = Some(room);
    }

    pub(crate) fn settle(&mut self) -> u64 {
        self.reserve = None;
        core::mem::take(&mut self.lacked)
    }

    pub(crate) async fn close(mut self) {
        self.hang_up().await;
    }

    pub(crate) async fn hang_up(&mut self) {
        self.hang_up_pool(&[], &mut []).await;
    }

    async fn hang_up_pool(&mut self, order: &[&ProviderConfig], full: &mut [bool]) {
        for session in &self.sessions {
            free_pool_slot(session.provider, order, full);
        }
        ProviderSession::close_all(core::mem::take(&mut self.sessions)).await;
    }

    /// Waits for `f` while the sessions sit open, and ends them once they
    /// have idled for [`Self::idle_ms`]. `f` is polled meanwhile: it may
    /// be the goodbye of other sessions, whose sockets must close too.
    pub(crate) async fn between_reads<F: core::future::Future>(&mut self, f: F) -> F::Output {
        self.wait_with_pool(f, &[], &mut []).await
    }

    async fn wait_with_pool<F: core::future::Future>(
        &mut self,
        f: F,
        order: &[&ProviderConfig],
        full: &mut [bool],
    ) -> F::Output {
        let mut f = core::pin::pin!(f);
        if let (Some(timer), Some(ms)) = (self.timer.clone(), self.idle_ms()) {
            match select(f.as_mut(), timer(ms)).await {
                Either::Left((out, _)) => {
                    if self.idle_ms() == Some(0) {
                        self.hang_up_pool(order, full).await;
                    }
                    return out;
                }
                Either::Right(_) => return join(f, self.hang_up_pool(order, full)).await.0,
            }
        }
        f.await
    }

    /// Ends `rest` while the other sessions sit open. Those are read next,
    /// so the first time their idle time ends they are renewed, not ended.
    /// Only once: a goodbye is over long before their idle time ends again.
    fn close_rest<'s>(
        &'s mut self,
        rest: Vec<ProviderSession<'a, C, N, T>>,
        order: &'s [&'a ProviderConfig],
        full: &'s mut [bool],
    ) -> LocalBoxFuture<'s, ()> {
        if rest.is_empty() {
            return Box::pin(core::future::ready(()));
        }
        // Boxed here, not by its callers: by value it is 9 KB in the future of
        // every read, and unoptimized code copies that in each frame above it.
        Box::pin(async move {
            for session in &rest {
                free_pool_slot(session.provider, order, full);
            }
            let mut closing = core::pin::pin!(maybe_done(ProviderSession::close_all(rest)));
            let mut lost = Vec::new();
            // The renewal of a background permit has no time limit.
            let timer = self.timer.clone().filter(|_| !self.background);
            if let (Some(timer), Some(ms)) = (timer, self.idle_ms()) {
                let idled = matches!(select(closing.as_mut(), timer(ms)).await, Either::Right(_));
                if idled || self.idle_ms() == Some(0) {
                    lost = match select(Box::pin(self.renew_open()), closing.as_mut()).await {
                        Either::Left((lost, _)) => lost,
                        Either::Right(((), renewing)) => renewing.await,
                    };
                }
            }
            self.stats.borrow_mut().broken +=
                u32::try_from(lost.len()).expect("provider count bounded by MAX_PROVIDERS");
            let lost = lost
                .into_iter()
                .map(|(session, _)| {
                    free_pool_slot(session.provider, order, full);
                    session
                })
                .collect();
            self.wait_with_pool(join(closing, ProviderSession::close_all(lost)), order, full)
                .await;
        })
    }

    /// Renews every open session and takes out those that lost their slot.
    async fn renew_open(&mut self) -> Vec<(ProviderSession<'a, C, N, T>, Stop)> {
        let kept = join_all(
            self.sessions
                .iter_mut()
                .map(|s| -> Kept<'_> { Box::pin(s.keep(None)) }),
        )
        .await;
        let mut lost = Vec::new();
        for (n, kept) in kept.into_iter().enumerate().rev() {
            if let Err(stop) = kept {
                lost.push((self.sessions.remove(n), stop));
            }
        }
        lost
    }

    pub(crate) fn sockets(&self) -> u32 {
        u32::try_from(self.sockets).unwrap_or(u32::MAX)
    }

    pub(crate) fn idle_ms(&self) -> Option<u32> {
        self.sessions.iter().map(ProviderSession::idle_ms).min()
    }

    pub(crate) fn holder(&self) -> &str {
        &self.holder
    }

    pub(crate) fn stats(&self) -> ColdStats {
        self.stats.borrow().clone()
    }

    fn logged_in(&self, provider: &ProviderConfig) -> bool {
        self.sessions
            .iter()
            .any(|s| s.provider.id == provider.id && s.connected())
    }

    fn held(&self, provider: &ProviderConfig) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.provider.id == provider.id)
            .count()
    }

    fn renew_all<'s>(
        &'s mut self,
        order: &'s [&'a ProviderConfig],
        full: &'s mut [bool],
    ) -> LocalBoxFuture<'s, bool> {
        Box::pin(async move {
            let mut lost = Vec::new();
            let mut fatal = false;
            for (session, stop) in self.renew_open().await {
                fatal |= matches!(stop, Stop::Fenced | Stop::Catalog);
                lost.push(session);
            }
            self.stats.borrow_mut().broken +=
                u32::try_from(lost.len()).expect("provider count bounded by MAX_PROVIDERS");
            self.close_rest(lost, order, full).await;
            fatal
        })
    }

    fn first_logins<'s>(
        &'s mut self,
        first: &'s [(usize, usize)],
        order: &'s [&'a ProviderConfig],
        out: &'s mut [Option<Out>],
        full: &'s mut [bool],
    ) -> LocalBoxFuture<'s, bool> {
        Box::pin(async move {
            let logins = join_all(
                self.sessions
                    .iter_mut()
                    .enumerate()
                    .filter(|(n, _)| first.iter().any(|f| f.1 == *n))
                    .map(|(_, s)| -> Kept<'_> {
                        Box::pin(async move {
                            s.keep(None).await?;
                            s.session().await.map(|_| ())
                        })
                    }),
            )
            .await;
            let mut fatal = false;
            let mut ended = Vec::new();
            for (&(i, n), login) in first.iter().zip(logins).rev() {
                let stop = match login {
                    Ok(()) => continue,
                    Err(Stop::Session(_)) => {
                        self.sessions[n].broke_early += 1;
                        continue;
                    }
                    Err(stop) => stop,
                };
                let session = self.sessions.remove(n);
                if session.health == Some(Err(ProviderFault::LoginRefused))
                    && !self.shunned.contains(&session.provider.id)
                {
                    self.shunned.push(session.provider.id.clone());
                }
                fatal |= matches!(stop, Stop::Fenced | Stop::Catalog);
                out[i] = Some(match stop {
                    Stop::NoPermit => Out::Busy,
                    _ => Out::Broken,
                });
                ended.push(session);
            }
            self.stats.borrow_mut().broken +=
                u32::try_from(ended.len()).expect("provider count bounded by MAX_PROVIDERS");
            self.close_rest(ended, order, full).await;
            fatal
        })
    }

    async fn staff(
        &mut self,
        order: &[&'a ProviderConfig],
        work: &[usize],
        out: &mut [Option<Out>],
        full: &mut [bool],
        retry_slot: &mut [SlotRetry],
        until: UnixMs,
    ) -> Result<()> {
        let drill = self.drill;
        let mut failing = None;
        let mut tries = 0;
        let mut rounds_lost = 0;
        loop {
            // A drill opens several connections on one account at once,
            // and an account that refuses the login would refuse each of
            // them: that many strikes against a provider reads use too.
            // So on a provider where this reader has no login yet, the
            // drill logs one connection in before it takes the others.
            let unproven: Vec<bool> = order.iter().map(|p| drill && !self.logged_in(p)).collect();
            let room = |i: usize| {
                let most = match retry_slot.get(i) {
                    Some(SlotRetry::Spent) => 0,
                    Some(SlotRetry::Pending) => 1,
                    _ if unproven[i] => 1,
                    _ => cap_of(drill, order[i]),
                };
                work[i].min(most)
            };
            let tier = (0..order.len())
                .filter(|&i| work[i] > 0 && out[i].is_none())
                .map(|i| tier_of(drill, order[i]))
                .min();
            let needy: Vec<usize> = (0..order.len())
                .filter(|&i| {
                    Some(tier_of(drill, order[i])) == tier
                        && work[i] > 0
                        && out[i].is_none()
                        && !full[i]
                        && self.held(order[i]) < room(i)
                        && !self.shunned.contains(&order[i].id)
                })
                .collect();
            if needy.is_empty() {
                return Ok(());
            }
            if self.sessions.len() >= self.sockets {
                if !needy.iter().any(|&i| self.held(order[i]) == 0) {
                    return Ok(());
                }
                let idle = self.sessions.iter().position(|s| {
                    !(0..order.len())
                        .any(|i| order[i].id == s.provider.id && work[i] > 0 && out[i].is_none())
                });
                let Some(idle) = idle else {
                    return Ok(());
                };
                let idle = self.sessions.swap_remove(idle);
                self.close_rest(vec![idle], order, full).await;
            }
            let need = self.sockets - self.sessions.len();
            let mut asked: Vec<usize> = Vec::with_capacity(need);
            for turn in 0..need {
                for &i in &needy {
                    let mine = asked.iter().filter(|&&a| a == i).count();
                    if asked.len() < need && mine == turn && self.held(order[i]) + mine < room(i) {
                        asked.push(i);
                    }
                }
            }
            if !asked.is_empty() && !self.sessions.is_empty() {
                let held = self.sessions.len();
                if self.renew_all(order, full).await {
                    return Err(BridgeError::Sql(CATALOGUE_FAILED.into()));
                }
                rounds_lost += u32::from(self.sessions.len() < held);
            }
            let began = self.clock.now();
            let holder = self.holder.clone();
            let opening = join_all(asked.iter().map(|&i| {
                let class = match (self.background, class_of(drill, order[i])) {
                    (true, PermitClass::Read) => PermitClass::Background,
                    (_, class) => class,
                };
                ProviderSession::open(
                    self.catalog,
                    self.nntp,
                    self.clock,
                    order[i],
                    class,
                    &holder,
                )
            }));
            let open = !self.sessions.is_empty();
            let opened = self.wait_with_pool(opening, order, full).await;
            let hung_up = open && self.sessions.is_empty();
            self.stats.borrow_mut().open_ms += self.clock.now().0 - began.0;
            let mut failed = None;
            let mut fallback_failed = false;
            let mut first = Vec::new();
            for (&i, opened) in asked.iter().zip(opened) {
                // Only a definitive answer spends the one fallback request.
                // Catalogue errors share the bounded retry below.
                if opened.is_ok() && retry_slot.get(i) == Some(&SlotRetry::Pending) {
                    retry_slot[i] = SlotRetry::Spent;
                }
                match opened {
                    Ok(Some(session)) => {
                        self.stats.borrow_mut().opened += 1;
                        if unproven[i] {
                            first.push((i, self.sessions.len()));
                        }
                        self.sessions.push(session.with_timer(self.timer.as_ref()));
                    }
                    Ok(None) => full[i] = true,
                    Err(e) => {
                        fallback_failed |= retry_slot.get(i) == Some(&SlotRetry::Pending);
                        failed.get_or_insert(e);
                    }
                }
            }
            let mut pause = None;
            if let Some(e) = failed {
                tries += 1;
                let from: UnixMs = *failing.get_or_insert(began);
                let spent = self.clock.now().0 - from.0 >= i64::from(READ_RENEW_SECS) * 1000;
                match &self.timer {
                    Some(sleep)
                        if (!self.background || fallback_failed)
                            && !spent
                            && tries < PERMIT_TRIES =>
                    {
                        pause = Some(sleep(ASK_AGAIN_MS));
                    }
                    _ => return Err(e),
                }
            }
            if !first.is_empty() && self.first_logins(&first, order, out, full).await {
                return Err(BridgeError::Sql(CATALOGUE_FAILED.into()));
            }
            for &i in &needy {
                if full[i]
                    && self.held(order[i]) == 0
                    && (retry_slot.get(i) == Some(&SlotRetry::Spent)
                        || !self
                            .sessions
                            .iter()
                            .any(|s| pool_siblings(s.provider, order[i])))
                {
                    out[i] = Some(Out::Busy);
                }
            }
            if let Some(pause) = pause {
                self.wait_with_pool(pause, order, full).await;
                continue;
            }
            // Another round could end these sessions too, and so on for as
            // long as the catalogue is this slow: read with what there is.
            // One round of slow renewals may be a single stall, and more
            // are waited out for as long as a slot is ([`COLD_WAIT_MS`]).
            let waited = rounds_lost > 1 && self.clock.now() >= until;
            if hung_up || waited && !self.sessions.is_empty() {
                return Ok(());
            }
        }
    }

    async fn read_rows(
        &mut self,
        desk: &mut Desk<'a>,
        readers: &[&'a ProviderConfig],
        eligibility: &Eligibility<'_, T>,
        plan: &[ArticleRow],
        chosen: &[bool],
        board: &core::cell::RefCell<Board>,
    ) -> Result<()> {
        let drill = self.drill;
        let Desk {
            order,
            out,
            full,
            retry_slot,
            breaks,
            struck,
            ..
        } = desk;
        let order = &*order;
        let stats = std::rc::Rc::clone(&self.stats);
        let stats = &*stats;
        let mut failure = None;
        let until = eligibility.first.plus_ms(i64::from(COLD_WAIT_MS));
        // A drill has a third: its answer says whether Usenet has the
        // object, so before it says no, every reader is asked for what is
        // still missing, whatever retention it states. (A reader past its
        // stated retention often has the article; the other readers'
        // retention says nothing about that.)
        let phases: &[Phase] = match drill {
            true => &[Phase::Retained, Phase::Orphan, Phase::Any],
            false => &[Phase::Retained, Phase::Orphan],
        };
        let mut offered = vec![false; order.len() * plan.len()];
        'phases: for &phase in phases {
            let mut idle = false;
            loop {
                if board.borrow().first_done() {
                    break 'phases;
                }
                let work: Vec<usize> = {
                    let decision = eligibility.decision();
                    let b = board.borrow();
                    (0..order.len())
                        .map(|i| {
                            let mut count = 0;
                            for a in 0..plan.len() {
                                let offer = chosen[a]
                                    && b.open(a, i)
                                    && decision
                                        .qualifies(order[i], &plan[a], readers, phase)
                                        .is_some();
                                offered[i * plan.len() + a] = offer;
                                count += usize::from(offer);
                            }
                            count
                        })
                        .collect()
                };
                let first = board.borrow().first.clone();
                let mut asked = first.unwrap_or(0..plan.len());
                let left =
                    |a| (0..order.len()).any(|i| offered[i * plan.len() + a] && out[i].is_none());
                if !asked.any(left) {
                    break;
                }
                if idle {
                    // Who may have them waits for a socket with other work.
                    board.borrow_mut().first = None;
                }
                let tier = (0..order.len())
                    .filter(|&i| work[i] > 0 && out[i].is_none())
                    .map(|i| tier_of(drill, order[i]))
                    .min();
                let index = |s: &ProviderSession<'a, C, N, T>| {
                    order.iter().position(|p| p.id == s.provider.id)
                };
                let lends_slot = |s: &ProviderSession<'a, C, N, T>,
                                  out: &[Option<Out>],
                                  full: &[bool],
                                  retry_slot: &[SlotRetry]| {
                    index(s).is_some_and(|i| work[i] == 0)
                        && (0..order.len()).any(|i| {
                            work[i] > 0
                                && out[i].is_none()
                                && (full[i] || retry_slot.get(i) == Some(&SlotRetry::Pending))
                                && pool_siblings(s.provider, order[i])
                        })
                };
                loop {
                    let (kept, other): (Vec<_>, Vec<_>) = core::mem::take(&mut self.sessions)
                        .into_iter()
                        .partition(|s| {
                            Some(tier_of(drill, s.provider)) == tier
                                && index(s).is_some_and(|i| out[i].is_none())
                                && !lends_slot(s, out, full, retry_slot)
                        });
                    self.sessions = kept;
                    self.close_rest(other, order, full).await;
                    if let Err(e) = self.staff(order, &work, out, full, retry_slot, until).await {
                        failure = Some(e);
                        break 'phases;
                    }
                    if !self
                        .sessions
                        .iter()
                        .any(|s| lends_slot(s, out, full, retry_slot))
                    {
                        break;
                    }
                }
                let staffed = self
                    .sessions
                    .iter()
                    .any(|s| index(s).is_some_and(|i| work[i] > 0 && out[i].is_none()));
                if !staffed {
                    for i in 0..order.len() {
                        if Some(tier_of(drill, order[i])) == tier && work[i] > 0 && out[i].is_none()
                        {
                            out[i] = Some(Out::Busy);
                        }
                    }
                    continue;
                }
                // Only an answer clears strikes, not a login. A provider that
                // has some gets the work of a whole read, and may answer.
                if self
                    .sessions
                    .iter()
                    .any(|s| index(s).is_some_and(|i| out[i].is_none() && struck[i]))
                {
                    board.borrow_mut().first = None;
                }
                let (kept, other): (Vec<_>, Vec<_>) = core::mem::take(&mut self.sessions)
                    .into_iter()
                    .partition(|s| index(s).is_some_and(|i| out[i].is_none()));
                self.sessions = kept;
                self.close_rest(other, order, full).await;
                let ended = join_all(self.sessions.iter_mut().map(|session| {
                    let (offered, out) = (&offered, &*out);
                    let provider = index(session).filter(|&i| out[i].is_none());
                    // Counted here, before any socket looks for the others.
                    let login = provider.and_then(|_| EarlyLogin::begin(board));
                    async move {
                        let Some(provider) = provider else {
                            return Ok(Pace::default());
                        };
                        read_shared(session, provider, plan, board, stats, login, |a| {
                            offered[provider * plan.len() + a]
                        })
                        .await
                    }
                }))
                .await;
                if board.borrow().first_done() {
                    // Nothing was lost, so only logins failed. That is no strike
                    // while another login of the provider works.
                    let connected = self.sessions.iter().filter(|s| s.connected());
                    let works: Vec<_> = connected.filter_map(index).collect();
                    for s in &mut self.sessions {
                        if index(s).is_some_and(|i| works.contains(&i)) {
                            s.health = s.health.filter(|health| health.is_ok());
                        }
                    }
                }
                idle = ended.iter().all(|end| end.is_ok());
                let mut live = Vec::with_capacity(self.sessions.len());
                let mut dead = Vec::new();
                let mut stops: Vec<(usize, Stop)> = Vec::new();
                let lagging = stragglers(&ended);
                let mut slow = Vec::new();
                let sessions = core::mem::take(&mut self.sessions);
                for ((session, end), lags) in sessions.into_iter().zip(ended).zip(lagging) {
                    match (end, index(&session)) {
                        (Err(stop), Some(i)) => {
                            let refused = session.health == Some(Err(ProviderFault::LoginRefused));
                            if drill && refused && !self.shunned.contains(&session.provider.id) {
                                self.shunned.push(session.provider.id.clone());
                            }
                            stops.push((i, stop));
                            dead.push(session);
                        }
                        (Ok(_), _) if lags => slow.push(session),
                        _ => live.push(session),
                    }
                }
                self.sessions = live;
                stats.borrow_mut().broken +=
                    u32::try_from(dead.len()).expect("provider count bounded by MAX_PROVIDERS");
                let mut fatal = false;
                for (i, stop) in stops {
                    fatal |= matches!(stop, Stop::Fenced | Stop::Catalog);
                    breaks[i] += 1;
                    let spent = self.held(order[i]) == 0 || breaks[i] > MAX_READ_RECONNECTS;
                    if spent && out[i].is_none() {
                        out[i] = Some(match stop {
                            Stop::NoPermit => Out::Busy,
                            _ => Out::Broken,
                        });
                    }
                }
                (self.sockets, self.replacements) =
                    after_slow(self.sockets, self.replacements, slow.len());
                stats.borrow_mut().slow +=
                    u32::try_from(slow.len()).expect("provider count bounded by MAX_PROVIDERS");
                // In one wait, so that no open session is out of its sight,
                // and after `held` was asked: it may end the live ones.
                dead.append(&mut slow);
                self.close_rest(dead, order, full).await;
                if fatal {
                    failure = Some(BridgeError::Sql(CATALOGUE_FAILED.into()));
                    break 'phases;
                }
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Rebuilds the lost data articles of `extent` from its parity
    /// articles. `None` = every lost article is in its place and equal to
    /// the SHA-256 of its plan row; otherwise how the read ends. Only
    /// verified articles are written to the data board.
    ///
    /// The parity articles are read like the data articles: each with one
    /// `BODY` from the providers of the desk, accepted only when it is
    /// exactly the payload the addendum names (length and SHA-256). As
    /// many are asked for as articles are lost, and another for each
    /// that no provider has intact, while the addendum has more; one
    /// that was not read leaves its place to the next. The codec is
    /// given verified shards only, and cannot tell a wrong one
    /// ([`velmora::rs`]); what it rebuilds is used only once every
    /// rebuilt article matches its own planned SHA-256.
    ///
    /// A rebuild is tried while a reader could not be asked, too
    /// (`lost.end` is not [`ColdFetch::Unavailable`]): what the readers
    /// that answered lack may be within the parity. Only then, a rebuild
    /// that cannot be done ends the read as `lost.end`, never as
    /// [`ColdFetch::Unrecoverable`]: the reader that was not asked may
    /// have the articles.
    ///
    /// Nothing is written or posted for the extent being rebuilt.
    async fn rebuild(
        &mut self,
        extent: &ExtentRow,
        lost: Lost<'_>,
        desk: &mut Desk<'a>,
        readers: &[&'a ProviderConfig],
        eligibility: &Eligibility<'_, T>,
    ) -> Result<Option<ColdFetch>> {
        let Lost {
            stored,
            data,
            mut end,
        } = lost;
        let plan = &stored.rows[..];
        let unrecoverable = |end, stats: &core::cell::RefCell<ColdStats>| {
            if end != ColdFetch::Unavailable {
                return Ok(Some(end));
            }
            stats.borrow_mut().unrecoverable += 1;
            Ok(Some(ColdFetch::Unrecoverable))
        };
        let parity = match stored.parity_plan(&extent.id, extent.cipher_size) {
            Ok(None) => return Ok(Some(end)),
            Ok(Some(parity)) => parity,
            Err(_) => return unrecoverable(end, &self.stats),
        };
        let mut gaps: Vec<usize> = data
            .get_mut()
            .have
            .iter()
            .enumerate()
            .filter_map(|(a, have)| (!have).then_some(a))
            .collect();
        let (m, t) = (parity.articles.len(), gaps.len());
        let len = parity.shard_len as usize;
        let laid_out = parity.rows.len() == m
            && parity
                .articles
                .iter()
                .all(|a| a.cipher_len == u64::from(parity.shard_len));
        if !laid_out || t > m {
            return unrecoverable(end, &self.stats);
        }
        // The rebuild is held beside the extent. Without room for it the
        // read is tried again later, like one that got no connection;
        // the caller is told how much was lacking ([`Self::settle`]).
        let need = cold_rebuild_bytes(u64::from(parity.shard_len), t as u64);
        let funded = self.reserve.take().filter(|room| room.bytes() >= need);
        let Some(_room) = funded.or_else(|| self.room.try_charge(need)) else {
            self.lacked = need;
            return Ok(Some(ColdFetch::Busy));
        };
        let board = core::cell::RefCell::new(Board::new(t * len, vec![0; m], desk.order.len()));
        let before_parity = desk.out.clone();
        let mut free: Vec<usize> = (0..t).rev().collect();
        let mut seat = vec![0usize; m];
        let (mut chosen, mut tried) = (vec![false; m], vec![false; m]);
        loop {
            {
                let b = board.borrow();
                for slot in 0..m {
                    if chosen[slot] && !b.have[slot] {
                        chosen[slot] = false;
                        free.push(seat[slot]);
                    }
                }
            }
            let more: Vec<usize> = (0..m)
                .filter(|&slot| !tried[slot])
                .take(free.len())
                .collect();
            if more.is_empty() {
                break;
            }
            for slot in more {
                let Some(place) = free.pop() else { break };
                (tried[slot], chosen[slot], seat[slot]) = (true, true, place);
                board.borrow_mut().starts[slot] = place * len;
            }
            let read = self.read_rows(
                desk,
                readers,
                eligibility,
                &parity.articles,
                &chosen,
                &board,
            );
            read.await?;
        }
        let board = board.into_inner();
        let usable: Vec<usize> = (0..m).filter(|&slot| board.have[slot]).collect();
        if usable.len() < t {
            let data_board = data.get_mut();
            let mut retry_data = false;
            for (i, &reader) in desk.order.iter().enumerate() {
                if desk.out[i] == Some(Out::Broken) {
                    continue;
                }
                if gaps.iter().any(|&a| {
                    if !data_board.open(a, i) {
                        return false;
                    }
                    let since =
                        eligibility.qualifies(reader, &plan[a], readers, Phase::RetainedOrOrphan);
                    match before_parity[i] {
                        None => since.is_some(),
                        Some(Out::Busy) => since == Some(EligibleSince::Now),
                        Some(Out::Broken) => false,
                    }
                }) {
                    retry_data = true;
                    if desk.out[i] == Some(Out::Busy) {
                        if desk.retry_slot.is_empty() {
                            desk.retry_slot = vec![SlotRetry::Normal; desk.order.len()];
                        }
                        desk.out[i] = None;
                        desk.full[i] = false;
                        desk.retry_slot[i] = SlotRetry::Pending;
                    }
                }
            }
            if retry_data {
                let chosen = vec![true; plan.len()];
                let read = self.read_rows(desk, readers, eligibility, plan, &chosen, data);
                Box::pin(read).await?;
                gaps.retain(|&a| !data.get_mut().have[a]);
            }
            if gaps.is_empty() {
                return Ok(None);
            }
            end = desk.short(readers, plan, data.get_mut(), eligibility);
        }
        if usable.len() < gaps.len() {
            if end != ColdFetch::Unavailable {
                return Ok(Some(end));
            }
            return match desk.short(readers, &parity.articles, &board, eligibility) {
                ColdFetch::Unavailable => unrecoverable(end, &self.stats),
                end => Ok(Some(end)),
            };
        }
        let failed_rebuild = |data: &Board| {
            let end = desk.short(readers, plan, data, eligibility);
            unrecoverable(end, &self.stats)
        };
        let shards = board.cipher;
        let Board { cipher, have, .. } = data.get_mut();
        let rebuilt = {
            // Every shard passed in was compared with its SHA-256 when it
            // was read: the present data articles with their plan rows,
            // the parity articles with the addendum.
            let data: Vec<DataShard<'_>> = plan
                .iter()
                .zip(have)
                .map(|(row, have)| match have {
                    true => {
                        let start = usize::try_from(row.cipher_offset)
                            .expect("plan validated against addressable extent");
                        DataShard::Present(
                            &cipher[start
                                ..start
                                    + usize::try_from(row.cipher_len)
                                        .expect("plan validated against addressable extent")],
                        )
                    }
                    false => DataShard::Lost {
                        len: usize::try_from(row.cipher_len)
                            .expect("plan validated against addressable extent"),
                    },
                })
                .collect();
            let parity: Vec<ParityShard<'_>> = usable
                .iter()
                .map(|&slot| ParityShard {
                    row: parity.rows[slot],
                    bytes: &shards[seat[slot] * len..(seat[slot] + 1) * len],
                })
                .collect();
            reconstruct(&data, &parity)
        };
        let Ok(rebuilt) = rebuilt else {
            return failed_rebuild(data.get_mut());
        };
        // Nothing of a rebuild is used unless all of it is what the plan
        // says: one article that differs means the stripe is not the one
        // the parity was made of.
        let whole = rebuilt.len() == gaps.len()
            && gaps.iter().zip(&rebuilt).all(|(&a, bytes)| {
                bytes.len() as u64 == plan[a].cipher_len && sha256(bytes) == plan[a].payload_sha256
            });
        if !whole {
            return failed_rebuild(data.get_mut());
        }
        for (&a, bytes) in gaps.iter().zip(&rebuilt) {
            let start = usize::try_from(plan[a].cipher_offset)
                .expect("plan validated against addressable extent");
            cipher[start..start + bytes.len()].copy_from_slice(bytes);
        }
        Ok(None)
    }

    /// Reads one extent: every article with one `BODY`, each on whichever
    /// socket is free, decoded into its place and compared with the
    /// SHA-256 of its plan row; then the whole ciphertext against the
    /// extent's digest. Nothing is returned that did not pass both.
    ///
    /// An article goes to the best tier of `read` providers that retains
    /// it. One that a provider does not have, or has with other bytes, is
    /// asked of the next provider; one whose connection broke goes back
    /// to the other sockets, and the broken session reconnects (through
    /// the next proxy, if the provider has several) while its reconnects
    /// last ([`MAX_READ_RECONNECTS`]). A provider is not asked for an
    /// article older than its retention unless it is past every reader's
    /// retention. Then every reader counts, including those that cannot
    /// be asked because they are cooling.
    ///
    /// Articles that were asked for but not found intact can be rebuilt
    /// from the extent's parity articles, when it has any ([`Self::rebuild`]);
    /// an extent that lost none reads no parity.
    pub(crate) async fn fetch(&mut self, extent: &ExtentRow) -> Result<ColdFetch> {
        self.fetch_at(extent, self.clock.now()).await
    }

    pub(crate) async fn fetch_at(
        &mut self,
        extent: &ExtentRow,
        first_eligible_at: UnixMs,
    ) -> Result<ColdFetch> {
        let catalog = self.catalog;
        let stored = self.between_reads(catalog.stored_plan(&extent.id)).await?;
        self.fetch_planned(extent, stored, first_eligible_at).await
    }

    pub(crate) async fn fetch_planned(
        &mut self,
        extent: &ExtentRow,
        stored: StoredPlan,
        first_eligible_at: UnixMs,
    ) -> Result<ColdFetch> {
        let read = self.read_extent(extent, stored, first_eligible_at, None);
        match read.await? {
            RangeRead::Whole(read) => Ok(read),
            RangeRead::Unasked => Ok(ColdFetch::Busy),
            RangeRead::Part(_) => Ok(ColdFetch::Unavailable),
        }
    }

    /// [`Self::fetch_at`] that asks for `articles` first. When all of them
    /// are intact and `fills` says the extent is not to be stored, that is
    /// the read. At the first that is not, the same sockets go on with the
    /// rest: a loss costs one wait more, and is asked for again after them.
    pub(crate) async fn fetch_range(
        &mut self,
        extent: &ExtentRow,
        articles: core::ops::Range<usize>,
        first_eligible_at: UnixMs,
        fills: LocalBoxFuture<'_, bool>,
    ) -> Result<RangeRead> {
        let catalog = self.catalog;
        let stored = self.between_reads(catalog.stored_plan(&extent.id)).await?;
        self.read_extent(extent, stored, first_eligible_at, Some((articles, fills)))
            .await
    }

    async fn read_extent(
        &mut self,
        extent: &ExtentRow,
        stored: StoredPlan,
        first_eligible_at: UnixMs,
        first: Option<RangeFirst<'_>>,
    ) -> Result<RangeRead> {
        let drill = self.drill;
        let plan = &stored.rows[..];
        let size =
            usize::try_from(extent.cipher_size).map_err(|_| BridgeError::Invalid("extent size"))?;
        let spans = article_spans(extent.cipher_size);
        if !plan_covers(plan, &spans) {
            return Ok(RangeRead::Whole(ColdFetch::Unavailable));
        }

        let now = self.clock.now();
        let pool = self
            .between_reads(Pool::load(self.catalog, self.providers, now))
            .await?;
        let readers: Vec<&'a ProviderConfig> = self.providers.iter().filter(|p| p.read).collect();
        let askable: Vec<&'a ProviderConfig> = readers
            .iter()
            .copied()
            .filter(|p| !self.shunned.contains(&p.id))
            .collect();
        let mut order = pool.order(askable.clone(), PermitClass::Read);
        by_tier(&mut order, drill);
        if order.is_empty() {
            order.extend(pool.soonest_cooling(&askable));
        }
        let (kept, gone): (Vec<_>, Vec<_>) = core::mem::take(&mut self.sessions)
            .into_iter()
            .partition(|s| order.iter().any(|p| p.id == s.provider.id));
        self.sessions = kept;
        self.close_rest(gone, &[], &mut []).await;

        let mut desk = Desk {
            drill,
            out: vec![None; order.len()],
            full: vec![false; order.len()],
            retry_slot: Vec::new(),
            breaks: vec![0; order.len()],
            struck: order.iter().map(|p| !pool.healthy(p)).collect(),
            order,
        };
        let starts = spans
            .iter()
            .map(|span| {
                usize::try_from(span.start).expect("plan validated against addressable extent")
            })
            .collect();
        let mut board = core::cell::RefCell::new(Board::new(size, starts, desk.order.len()));
        let (articles, fills) = first.unzip();
        board.get_mut().first = articles.filter(|a| !a.is_empty() && a.end <= plan.len());
        let all = vec![true; plan.len()];
        let eligibility = Eligibility {
            first: first_eligible_at,
            clock: self.clock,
        };
        let read = self.read_rows(&mut desk, &readers, &eligibility, plan, &all, &board);
        Box::pin(read).await?;
        if let Some(fills) = fills.filter(|_| board.get_mut().first_done()) {
            if !self
                .wait_with_pool(fills, &desk.order, &mut desk.full)
                .await
            {
                self.stats.borrow_mut().extents += 1;
                return Ok(RangeRead::Part(board.into_inner().cipher));
            }
            board.get_mut().first = None;
            let rest = self.read_rows(&mut desk, &readers, &eligibility, plan, &all, &board);
            Box::pin(rest).await?;
        }
        let data = board.get_mut();
        if data.have.iter().any(|have| !have) {
            let end = desk.short(&readers, plan, data, &eligibility);
            // The extent's parity, if it has any, is read only for
            // articles that are lost where they were asked for: each by
            // a provider that said it has it not, or sent other bytes.
            // An article nobody answered for (no reader, or none that
            // could be asked) is not known to be lost.
            let answered = |article: usize| (0..data.providers).any(|i| data.asks(article, i) > 0);
            if !(0..plan.len()).all(|a| data.have[a] || answered(a)) {
                return Ok(match end {
                    ColdFetch::Busy if data.first.is_some() && !data.have.contains(&true) => {
                        RangeRead::Unasked
                    }
                    end => RangeRead::Whole(end),
                });
            }
            let lost = Lost {
                stored: &stored,
                data: &mut board,
                end,
            };
            let rebuild = self.rebuild(extent, lost, &mut desk, &readers, &eligibility);
            if let Some(end) = Box::pin(rebuild).await? {
                return Ok(RangeRead::Whole(end));
            }
        }
        let board = board.into_inner();
        let cipher = board.cipher;
        if sha256(&cipher) != extent.cipher_sha256 {
            return Ok(RangeRead::Whole(ColdFetch::Unavailable));
        }
        let mut stats = self.stats.borrow_mut();
        stats.rebuilt += u32::try_from(board.have.iter().filter(|have| !**have).count())
            .expect("article count bounded by extent size");
        stats.extents += 1;
        drop(stats);
        Ok(RangeRead::Whole(ColdFetch::Filled(cipher)))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pace {
    articles: u32,
    ms: i64,
}

/// How long a socket with nothing to read waits for an article to come
/// back before it looks at its slot again. Under
/// [`READ_RENEW_SECS`](crate::ports::READ_RENEW_SECS), so a slot is
/// renewed at twice this age at most.
const IDLE_KEEP_MS: u32 = 4_000;

const SLOW_FACTOR: i64 = 3;

const SLOW_ARTICLE_MS: i64 = 1_000;

pub(crate) const SLOW_REPLACEMENTS: u32 = 8;

fn stragglers(ended: &[core::result::Result<Pace, Stop>]) -> Vec<bool> {
    let per = |pace: &Pace| pace.ms / i64::from(pace.articles.max(1));
    let mut all: Vec<i64> = ended
        .iter()
        .filter_map(|end| end.as_ref().ok())
        .filter(|pace| pace.articles > 0)
        .map(per)
        .collect();
    all.sort_unstable();
    let Some(&mid) = all.get(all.len().saturating_sub(1) / 2) else {
        return vec![false; ended.len()];
    };
    ended
        .iter()
        .map(|end| {
            end.as_ref().is_ok_and(|pace| {
                pace.articles > 0
                    && per(pace) > SLOW_ARTICLE_MS
                    && per(pace) > mid.saturating_mul(SLOW_FACTOR)
            })
        })
        .collect()
}

fn after_slow(sockets: usize, replacements: u32, slow: usize) -> (usize, u32) {
    let slow = u32::try_from(slow).unwrap_or(u32::MAX);
    let replaced = slow.min(replacements);
    let lost = (slow - replaced) as usize;
    (sockets.saturating_sub(lost).max(1), replacements - replaced)
}

async fn read_shared<C: Catalog, N: NntpConnector, T: Clock>(
    session: &mut ProviderSession<'_, C, N, T>,
    provider: usize,
    plan: &[ArticleRow],
    board: &core::cell::RefCell<Board>,
    stats: &core::cell::RefCell<ColdStats>,
    login: Option<EarlyLogin<'_>>,
    wanted: impl Fn(usize) -> bool,
) -> core::result::Result<Pace, Stop> {
    let mut wire = Vec::new();
    let mut reconnects = core::mem::take(&mut session.broke_early);
    let mut pace = Pace::default();
    // Once one of these is lost, no socket is to wait for more than that.
    if let Some(login) = login {
        // Tried as often as with an article in hand: one failure is no strike.
        let health = session.health.filter(|health| health.is_ok());
        loop {
            session.keep(None).await?;
            match session.session().await {
                Ok(_) => break,
                Err(Stop::Session(BridgeError::Nntp(_))) if reconnects < MAX_READ_RECONNECTS => {
                    reconnects += 1;
                }
                Err(stop) => return Err(stop),
            }
        }
        session.health = health;
        session.keep(None).await?;
        drop(login);
    }
    loop {
        let Some(article) = board.borrow_mut().take(provider, &wanted) else {
            // Nothing is free for this provider. While another socket
            // still reads, of this provider or not, the pass is not
            // over: its article may come back to this socket, and this
            // socket stays logged in until the pass ends either way. A
            // host with a timer waits, and renews the slot meanwhile:
            // the socket must not sit there while its slot runs out
            // (another socket may be on its third attempt of a `BODY`).
            let timer = match board.borrow().reading() {
                true => session.timer.clone(),
                false => None,
            };
            let Some(sleep) = timer else {
                return Ok(pace);
            };
            let seen = board.borrow().turn;
            let turned = core::future::poll_fn(|cx| {
                let mut b = board.borrow_mut();
                if b.turn != seen {
                    return core::task::Poll::Ready(());
                }
                b.waiting.push(cx.waker().clone());
                core::task::Poll::Pending
            });
            select(core::pin::pin!(turned), sleep(IDLE_KEEP_MS)).await;
            session.keep(None).await?;
            continue;
        };
        let row = &plan[article];
        let read = match session.keep(None).await {
            Ok(()) => {
                let stands = session.session.is_some();
                let began = session.clock.now();
                let read =
                    read_one(session, None, row, Ask::Wire, &mut wire, &mut reconnects).await;
                if stands && matches!(read, Ok(Checked::Wire)) {
                    pace.articles += 1;
                    pace.ms += session.clock.now().0 - began.0;
                }
                read
            }
            Err(stop) => Err(stop),
        };
        let woken = board.borrow_mut().give_back(article);
        for socket in woken {
            socket.wake();
        }
        let mut b = board.borrow_mut();
        let slot = article * b.providers + provider;
        if !matches!(read, Ok(Checked::Wire)) {
            b.first = None;
        }
        match read? {
            Checked::Wire => {
                let start = b.starts[article];
                let len = usize::try_from(row.cipher_len)
                    .expect("plan validated against addressable extent");
                let place = &mut b.cipher[start..start + len];
                let good = place_payload(row, &wire, place);
                if good {
                    b.have[article] = true;
                    stats
                        .borrow_mut()
                        .count(&session.provider.id, row.cipher_len);
                } else {
                    b.first = None;
                    b.asks[slot] = MISSING_ASKS;
                    stats.borrow_mut().refetch(&session.provider.id);
                }
            }
            Checked::Corrupt => {
                b.asks[slot] = MISSING_ASKS;
                stats.borrow_mut().refetch(&session.provider.id);
            }
            Checked::Missing => {
                b.asks[slot] += 1;
                if b.asks[slot] == MISSING_ASKS {
                    stats.borrow_mut().refetch(&session.provider.id);
                }
            }
            Checked::Good(_) | Checked::Present | Checked::Sized => b.asks[slot] = MISSING_ASKS,
        }
    }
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
    pub(crate) fn cold_reader(&self) -> Result<ColdReader<'_, C, N, T>> {
        Ok(ColdReader {
            catalog: &self.catalog,
            nntp: &self.nntp,
            clock: &self.clock,
            providers: &self.cfg.providers,
            timer: self.budget.sleeper().cloned(),
            sockets: usize::try_from(self.cfg.cold_sockets).unwrap_or(1).max(1),
            holder: request_holder("get")?,
            sessions: Vec::new(),
            replacements: SLOW_REPLACEMENTS,
            stats: Default::default(),
            room: std::rc::Rc::new(self.budget.for_request()),
            reserve: None,
            lacked: 0,
            drill: false,
            shunned: Vec::new(),
            background: false,
        })
    }

    pub(crate) fn drill_reader(&self, sockets: u32) -> Result<ColdReader<'_, C, N, T>> {
        let dedicated = self
            .cfg
            .providers
            .iter()
            .any(|p| p.read && p.enabled && p.drill_conns > 0);
        let sockets = match dedicated {
            true => sockets.clamp(1, self.cfg.cold_sockets.max(1)),
            false => 1,
        };
        Ok(ColdReader {
            sockets: usize::try_from(sockets).unwrap_or(1),
            holder: request_holder("drill")?,
            drill: true,
            ..self.cold_reader()?
        })
    }

    pub(crate) fn scrub_reader(&self, sockets: u32) -> Result<ColdReader<'_, C, N, T>> {
        Ok(ColdReader {
            holder: request_holder("scrub")?,
            background: true,
            ..self.drill_reader(sockets)?
        })
    }

    pub(crate) async fn cache_fill(
        &self,
        extent: &ExtentRow,
        cipher: Vec<u8>,
        wrote: &Cell<FillWrite>,
    ) -> Result<FillStore> {
        if self.unreleasable_now(extent) {
            self.fill_safety_copy(extent, cipher, wrote).await?;
            return Ok(FillStore::Safety);
        }
        let meta = BlobMeta {
            bucket: &extent.bucket_id,
            extent: &extent.id,
            cipher_sha256: &extent.cipher_sha256,
        };
        let count = || self.catalog.record_cache_fill(&extent.id, self.clock.now());
        count().await?;
        wrote.set(FillWrite::Sent(FillStore::Cache));
        self.cache
            .put(&extent.id.cache_key(), cipher, &meta)
            .await?;
        wrote.set(FillWrite::Stored(FillStore::Cache));
        count().await?;
        Ok(FillStore::Cache)
    }

    pub(crate) fn unreleasable_now(&self, extent: &ExtentRow) -> bool {
        extent.safety_state == crate::types::SafetyState::Released
            && !crate::verify::evidence_releasable(
                extent.release_evidence.as_deref(),
                extent.plan_rev,
                &crate::verify::release_labels(&self.cfg.providers),
                self.cfg.required_backbones,
                self.cfg.verify.mode,
            )
    }

    async fn fill_safety_copy(
        &self,
        extent: &ExtentRow,
        cipher: Vec<u8>,
        wrote: &Cell<FillWrite>,
    ) -> Result<()> {
        let key = extent.id.safety_key();
        let written = async {
            let until = self.clock.now().plus_ms(crate::jobtable::JOB_MAX_AGE_MS);
            self.catalog.scrub_put_intent(&extent.id, until).await?;
            let meta = BlobMeta {
                bucket: &extent.bucket_id,
                extent: &extent.id,
                cipher_sha256: &extent.cipher_sha256,
            };
            wrote.set(FillWrite::Sent(FillStore::Safety));
            self.safety.put(&key, cipher, &meta).await?;
            self.catalog
                .gc_enqueue_scrub_safety(&extent.id, self.clock.now())
                .await?;
            self.catalog.safety_copy_written(&extent.id).await?;
            wrote.set(FillWrite::Stored(FillStore::Safety));
            crate::trace::alert(|| {
                format!(
                    "fill-protect {} not releasable; its verified cold fill is its safety copy",
                    extent.id.as_str()
                )
            });
            Ok(())
        };
        let result = written.await;
        if result.is_err() {
            crate::trace::alert(|| {
                format!(
                    "fill-protect-failed {} not releasable and the safety write failed; \
                     nothing was cached, the next read fills it again",
                    extent.id.as_str()
                )
            });
        }
        result
    }

    #[cfg(feature = "testkit")]
    pub async fn fetch_cold_run(
        &self,
        extents: &[ExtentRow],
    ) -> Result<(Vec<ColdFetch>, ColdStats)> {
        let mut reader = self.cold_reader()?;
        let mut read = Vec::new();
        for extent in extents {
            match reader.fetch(extent).await {
                Ok(one) => read.push(one),
                Err(e) => {
                    reader.close().await;
                    return Err(e);
                }
            }
        }
        let stats = reader.stats();
        reader.close().await;
        Ok((read, stats))
    }

    pub async fn fetch_cold(&self, extent: &ExtentRow) -> Result<ColdFetch> {
        let mut reader = self.cold_reader()?;
        let read = reader.fetch(extent).await;
        reader.close().await;
        match read? {
            ColdFetch::Filled(cipher) => {
                let wrote = Cell::default();
                let _ = self.cache_fill(extent, cipher.clone(), &wrote).await;
                Ok(ColdFetch::Filled(cipher))
            }
            other => Ok(other),
        }
    }
}

#[cfg(all(test, feature = "testkit"))]
mod permit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use velmora::nntp::{REDACTED_LIMIT, REDACTED_REPLY};
    use velmora::Error as E;

    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn a_spent_fallback_is_busy_even_with_a_live_pool_sibling() {
        use crate::sql::SqlCatalog;
        use crate::testkit::{FixedClock, RusqliteSql};

        struct NoDial;
        impl NntpConnector for NoDial {
            type Session = velmora::nntp::NntpClient<velmora::transports::NativeTlsTransport>;

            async fn connect(&self, _: &ProviderConfig, _: &Permit) -> Result<Self::Session> {
                panic!("staffing only takes permits");
            }
        }

        let provider = |id| {
            serde_json::from_value::<ProviderConfig>(serde_json::json!({
                "id": id, "host": "fixture.invalid", "port": 563, "tls": true,
                "user": "fixture", "pass": "fixture", "backbone": "fixture",
                "post": false, "read": true, "max_conns": 1,
                "pool": "shared", "pool_max_conns": 1,
            }))
            .unwrap()
        };
        let providers = [provider("late"), provider("sibling")];
        let order = [&providers[0], &providers[1]];
        let catalog = SqlCatalog::new(RusqliteSql::with_schema().unwrap());
        catalog.seed_permits(&providers).await.unwrap();
        let clock = FixedClock::new(UnixMs(1_800_000_000_000));
        let sibling = ProviderSession::open(
            &catalog,
            &NoDial,
            &clock,
            order[1],
            PermitClass::Read,
            "get",
        )
        .await
        .unwrap()
        .unwrap();
        let mut reader = ColdReader {
            catalog: &catalog,
            nntp: &NoDial,
            clock: &clock,
            providers: &providers,
            timer: None,
            sockets: 2,
            holder: "get".into(),
            sessions: vec![sibling],
            replacements: 0,
            stats: Default::default(),
            drill: false,
            shunned: Vec::new(),
            room: std::rc::Rc::new(ByteBudget::new(0)),
            reserve: None,
            lacked: 0,
            background: false,
        };
        let mut out = [None, None];
        let mut full = [false, false];
        let mut retry = [SlotRetry::Pending, SlotRetry::Normal];
        reader
            .staff(
                &order,
                &[1, 1],
                &mut out,
                &mut full,
                &mut retry,
                clock.now(),
            )
            .await
            .unwrap();
        assert_eq!(
            reader.held(order[1]),
            1,
            "the sibling still holds the pool slot"
        );
        reader.close().await;
        assert!(retry[0] == SlotRetry::Spent);
        assert!(
            out == [Some(Out::Busy), None],
            "the exhausted fallback must be Busy before read_rows can staff again"
        );
    }

    fn plain(code: u16, text: &str) -> BridgeError {
        BridgeError::Nntp(E::NntpReply {
            code,
            text: text.into(),
        })
    }

    fn paced(ms: &[i64]) -> Vec<core::result::Result<Pace, Stop>> {
        ms.iter()
            .map(|&ms| {
                Ok(Pace {
                    articles: 3,
                    ms: ms * 3,
                })
            })
            .collect()
    }

    #[test]
    fn a_rebuild_is_charged_its_parity_its_articles_and_the_codec() {
        let shard = velmora::article::ARTICLE_ZERO_PAYLOAD_BYTES;
        let need = cold_rebuild_bytes(shard, 4);
        assert_eq!(need, 14 * shard + 64);
        assert_eq!(cold_rebuild_bytes(shard, 1), 5 * shard + 4);
        assert_eq!(cold_rebuild_bytes(shard, 2), 8 * shard + 16);
        let extent = 24 * shard;
        assert!(cold_step_bytes(extent, 8) + need <= 48 * 1024 * 1024);
        assert_eq!(cold_rebuild_bytes(u64::MAX, 4), u64::MAX);
    }

    #[test]
    fn a_rebuild_is_named_in_the_log_line_only_when_there_was_one() {
        let mut stats = ColdStats::default();
        let plain = stats.to_string();
        assert!(!plain.contains("rebuilt") && !plain.contains("unrecoverable"));
        stats.rebuilt = 3;
        stats.unrecoverable = 1;
        assert_eq!(
            stats.to_string(),
            format!("{plain} rebuilt=3 extent-unrecoverable=1")
        );
    }

    #[test]
    fn a_connection_far_slower_than_the_middle_one_is_a_straggler() {
        let ended = paced(&[150, 3_300, 200, 180, 3_400, 160, 170, 190]);
        assert_eq!(
            stragglers(&ended),
            [false, true, false, false, true, false, false, false]
        );
    }

    #[test]
    fn connections_that_are_slow_together_or_fast_enough_are_left_alone() {
        assert_eq!(
            stragglers(&paced(&[3_000, 3_300, 3_100, 4_000])),
            [false; 4]
        );
        assert_eq!(stragglers(&paced(&[10, 900, 20, 1_000])), [false; 4]);
        assert_eq!(stragglers(&paced(&[5_000])), [false]);
        assert_eq!(stragglers(&[]), Vec::<bool>::new());
    }

    #[test]
    fn at_most_half_the_connections_are_stragglers() {
        assert_eq!(stragglers(&paced(&[200, 3_000])), [false, true]);
        assert_eq!(
            stragglers(&paced(&[3_000, 200, 3_500, 150])),
            [true, false, true, false]
        );
        assert_eq!(stragglers(&paced(&[3_000, 200, 3_500, 3_200])), [false; 4]);
    }

    #[test]
    fn broken_and_idle_connections_do_not_set_the_pace() {
        let mut ended = paced(&[200, 3_000, 180]);
        ended.push(Err(Stop::NoPermit));
        ended.push(Ok(Pace {
            articles: 0,
            ms: 9_000,
        }));
        assert_eq!(stragglers(&ended), [false, true, false, false, false]);
    }

    #[test]
    fn slow_connections_are_replaced_until_the_replacements_are_spent() {
        assert_eq!(
            after_slow(8, SLOW_REPLACEMENTS, 2),
            (8, SLOW_REPLACEMENTS - 2)
        );
        assert_eq!(after_slow(8, 1, 3), (6, 0));
        assert_eq!(after_slow(6, 0, 1), (5, 0));
        assert_eq!(after_slow(2, 0, 5), (1, 0));
        assert_eq!(after_slow(4, 3, 0), (4, 3));
    }

    const LOGIN: Option<Refusal> = Some(Refusal::Account(ProviderFault::LoginRefused));
    const GREETING: Option<Refusal> = Some(Refusal::Account(ProviderFault::ConnectRefused));

    #[test]
    fn a_stated_limit_is_a_limit_under_any_code() {
        let limit = "Too many connections for user";
        for e in [
            E::NoPermission(limit.into()).into(),
            E::AuthFailed(limit.into()).into(),
            plain(480, limit),
            plain(481, limit),
            plain(482, limit),
            plain(502, limit),
            plain(400, limit),
            plain(482, REDACTED_LIMIT),
            plain(400, REDACTED_LIMIT),
            plain(451, REDACTED_LIMIT),
            plain(503, REDACTED_LIMIT),
        ] {
            assert_eq!(refusal(&e), Some(Refusal::Limit), "{e:?}");
        }
    }

    #[test]
    fn a_refusal_is_sorted_by_its_stage() {
        let account = "Account suspended";
        assert_eq!(refusal(&E::NoPermission(account.into()).into()), LOGIN);
        assert_eq!(refusal(&E::AuthFailed(account.into()).into()), LOGIN);
        assert_eq!(refusal(&E::NoPermission(String::new()).into()), LOGIN);
        assert_eq!(refusal(&plain(482, REDACTED_REPLY)), LOGIN);
        for code in [480, 481, 482, 502] {
            assert_eq!(refusal(&plain(code, account)), GREETING, "{code}");
            assert_eq!(refusal(&plain(code, "")), GREETING, "{code}");
        }
    }

    #[test]
    fn another_failure_is_not_a_refusal() {
        for e in [
            plain(400, "Service temporarily unavailable"),
            plain(400, REDACTED_REPLY),
            plain(451, REDACTED_REPLY),
            plain(500, "What?"),
            plain(503, REDACTED_REPLY),
            E::Io(std::io::Error::other("reset")).into(),
            E::ArticleNotFound("a@x".into()).into(),
            BridgeError::Invalid("permit is for another provider"),
        ] {
            assert_eq!(refusal(&e), None, "{e:?}");
        }
    }

    #[test]
    fn only_the_strike_of_a_refusal_is_forgiven() {
        let strike = |fault| Some(Err(fault));
        assert_eq!(forgiven(strike(ProviderFault::LoginRefused)), None);
        assert_eq!(forgiven(strike(ProviderFault::ConnectRefused)), None);
        assert_eq!(
            forgiven(strike(ProviderFault::SessionFailed)),
            strike(ProviderFault::SessionFailed)
        );
        assert_eq!(forgiven(Some(Ok(()))), Some(Ok(())));
        assert_eq!(forgiven(None), None);
    }
}
