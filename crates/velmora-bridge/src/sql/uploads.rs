//! Multipart uploads: guarded batches and the completion receipt (catalogue lane B).
//!
//! Every mutation is one atomic [`Sql::batch`] whose first statement is a
//! `tx_guard` insert naming the full authorized target `(id, bucket, key)`
//! and the expected state. A failed guard rolls the whole batch back and is
//! reported as [`Guard::Lost`]. UploadPart, Abort and Complete each bump
//! `uploads.revision`, so `revision = R` pins the exact part set a Complete
//! validated. Statements are fixed-shape and bind at most 21 parameters.

use super::intents::{part_intents_close, part_intents_open};
use super::objects::{
    before_nul, clear_floor, guard_newest, guard_precondition, skip_prefix_bound, successor,
};
use super::replay::guard_no_replay;
use super::SqlCatalog;
use crate::ports::{Dialect, Guard, PublishOutcome, Row, Sql, SqlValue, UploadTarget};
use crate::recovery::Recorded;
use crate::types::{
    BridgeError, BucketId, CompleteUpload, CompleteUploadParts, ExtentId, ExtentRow, ExtentState,
    GenerationId, GenerationState, OpenUpload, Precondition, Result, UnixMs, UploadId,
    UploadListQuery, UploadPartRow, UploadRow, UploadState, VersionStamp, WriteId,
};

/// A retired extent's key is shredded this long after retirement; its
/// pinned ciphertext is due for deletion immediately.
const SHRED_GRACE_MS: i64 = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// Statement and row helpers (shared with `outbox`, `gc` and `permits`)
// ---------------------------------------------------------------------------

pub(super) type Stmt = (&'static str, Vec<SqlValue>);

pub(super) fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_string())
}

pub(super) fn ms(t: UnixMs) -> SqlValue {
    SqlValue::Int(t.0)
}

pub(super) fn int(v: impl TryInto<i64>) -> Result<SqlValue> {
    v.try_into()
        .map(SqlValue::Int)
        .map_err(|_| BridgeError::Invalid("integer exceeds the catalogue range"))
}

fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> SqlValue) -> SqlValue {
    v.map_or(SqlValue::Null, f)
}

fn bad(what: &'static str) -> BridgeError {
    BridgeError::Sql(format!("row decode: {what}"))
}

/// Reads one result row column by column, in statement order.
pub(super) struct Cols(std::vec::IntoIter<SqlValue>);

impl Cols {
    pub(super) fn new(row: Row) -> Self {
        Cols(row.into_iter())
    }

    fn next(&mut self) -> Result<SqlValue> {
        self.0.next().ok_or_else(|| bad("missing column"))
    }

    /// The next column as it is stored, of whatever type.
    pub(super) fn value(&mut self) -> Result<SqlValue> {
        self.next()
    }

    pub(super) fn opt_text(&mut self) -> Result<Option<String>> {
        match self.next()? {
            SqlValue::Null => Ok(None),
            SqlValue::Text(s) => Ok(Some(s)),
            _ => Err(bad("expected text")),
        }
    }

    pub(super) fn text(&mut self) -> Result<String> {
        self.opt_text()?.ok_or_else(|| bad("unexpected NULL"))
    }

    pub(super) fn opt_num<T: TryFrom<i64>>(&mut self) -> Result<Option<T>> {
        match self.next()? {
            SqlValue::Null => Ok(None),
            SqlValue::Int(i) => T::try_from(i)
                .map(Some)
                .map_err(|_| bad("integer out of range")),
            _ => Err(bad("expected integer")),
        }
    }

    pub(super) fn num<T: TryFrom<i64>>(&mut self) -> Result<T> {
        self.opt_num()?.ok_or_else(|| bad("unexpected NULL"))
    }

    pub(super) fn opt_blob(&mut self) -> Result<Option<Vec<u8>>> {
        match self.next()? {
            SqlValue::Null => Ok(None),
            SqlValue::Blob(b) => Ok(Some(b)),
            _ => Err(bad("expected blob")),
        }
    }

    pub(super) fn blob(&mut self) -> Result<Vec<u8>> {
        self.opt_blob()?.ok_or_else(|| bad("unexpected NULL"))
    }

    /// A fixed-length digest column.
    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        <[u8; N]>::try_from(self.blob()?).map_err(|_| bad("digest length"))
    }

    /// A `CHECK (… IN (…))` column through the enum's `parse`.
    pub(super) fn parsed<T>(&mut self, parse: fn(&str) -> Option<T>) -> Result<T> {
        parse(&self.text()?).ok_or_else(|| bad("unknown enum value"))
    }
}

/// Runs a batch whose first statement is a `tx_guard` insert.
pub(super) async fn guarded<S: Sql>(c: &SqlCatalog<S>, stmts: Vec<Stmt>) -> Result<Guard<()>> {
    match c.sql.batch(stmts).await {
        Ok(_) => Ok(Guard::Applied(())),
        Err(BridgeError::GuardFailed) => Ok(Guard::Lost),
        Err(e) => Err(e),
    }
}

/// Runs the batch that publishes the generation `id`. It runs only
/// against the proof of that generation's recovery record, and turns the
/// proof into the one that deletes only when the guard failed and
/// nothing was written. With `stamped` the batch ends with
/// [`super::versioning::stamp_stmts`] of `id`, and the answer says which
/// version it published.
pub(super) async fn published_stamped<S: Sql>(
    c: &SqlCatalog<S>,
    stmts: Vec<Stmt>,
    id: &GenerationId,
    record: Recorded,
    stamped: bool,
) -> Result<(PublishOutcome, VersionStamp)> {
    if record.generation() != id {
        return Err(BridgeError::Invalid(
            "the recovery record is of another generation",
        ));
    }
    match c.sql.batch(stmts).await {
        Ok(changed) => Ok((
            PublishOutcome::Applied,
            if stamped {
                super::versioning::stamp(&changed, id)?
            } else {
                VersionStamp::Unversioned
            },
        )),
        Err(error @ (BridgeError::GuardFailed | BridgeError::CustomerStorageLimit)) => {
            Ok(unpublished_outcome(error, record))
        }
        Err(e) => Err(e),
    }
}

fn unpublished_outcome(error: BridgeError, record: Recorded) -> (PublishOutcome, VersionStamp) {
    let unpublished = record.refused(super::GuardRefused(()));
    let outcome = if matches!(error, BridgeError::CustomerStorageLimit) {
        PublishOutcome::StorageQuota(unpublished)
    } else {
        PublishOutcome::Refused(unpublished)
    };
    (outcome, VersionStamp::Unversioned)
}

// ---------------------------------------------------------------------------
// Shared statements
// ---------------------------------------------------------------------------

fn target(t: &UploadTarget<'_>) -> Vec<SqlValue> {
    vec![text(t.id.as_str()), text(t.bucket.as_str()), text(t.key)]
}

/// First statement of every upload mutation: the upload exists for this
/// exact target and is still `open`.
fn guard_open(t: &UploadTarget<'_>) -> Stmt {
    (GUARD_OPEN, target(t))
}

/// GC rows for this upload's part extents that are still `staged`: all of
/// them, or only those currently stored under `part_number`. A part of
/// several extents has its first in `upload_parts` and the others in
/// `upload_part_extents`.
///
/// Two statement texts, not one with `?4 IS NULL OR part_number = ?4`:
/// SQLite cannot seek on that `OR`, so the one-part form would walk every
/// part of the upload (rows read growing with the part count on each
/// UploadPart). Each text seeks the primary key on what it binds.
fn gc_staged_parts(dialect: Dialect, id: &UploadId, part_number: Option<u16>, now: UnixMs) -> Stmt {
    let mut params = vec![text(id.as_str()), ms(now), ms(now.plus_ms(SHRED_GRACE_MS))];
    let sql = match part_number {
        Some(n) => {
            params.push(SqlValue::Int(i64::from(n)));
            dialect.pick(GC_STAGED_PART, GC_STAGED_PART_PG)
        }
        None => dialect.pick(GC_STAGED_ALL, GC_STAGED_ALL_PG),
    };
    (sql, params)
}

/// Removes the rows naming the extents after the first of every part.
/// For a batch that closes the upload, after the extents were adopted or
/// sent to GC.
fn drop_pieces(id: &UploadId) -> Stmt {
    (DROP_PIECES, vec![text(id.as_str())])
}

// ---------------------------------------------------------------------------
// Create and read
// ---------------------------------------------------------------------------

pub(super) async fn create_upload<S: Sql>(c: &SqlCatalog<S>, u: &UploadRow) -> Result<()> {
    if u.state != UploadState::Open || u.revision != 0 || u.completed_generation_id.is_some() {
        return Err(BridgeError::Invalid("a new upload is open at revision 0"));
    }
    // Nothing for a bucket the catalogue does not have (it was deleted
    // after the request was authorized): the upload is not opened.
    let mut args = vec![
        text(u.id.as_str()),
        text(u.bucket_id.as_str()),
        text(&u.key),
        text(&u.content_json),
        text(&u.user_meta_json),
        ms(u.initiated_at),
    ];
    let stmt = if c.sql.supports_multipart_sha256() {
        args.push(SqlValue::Int(i64::from(u.sha256_composite)));
        CREATE_UPLOAD
    } else {
        CREATE_UPLOAD_D1
    };
    let opened = c.sql.exec(stmt, &args).await?;
    if opened != 1 {
        return Err(BridgeError::Invalid(
            "the bucket of the upload does not exist",
        ));
    }
    Ok(())
}

/// An upload id is lowercase hex: this sorts after every one of them.
const AFTER_EVERY_UPLOAD_ID: &str = "~";

/// The open uploads of a bucket in `(key, upload id)` order. The prefix
/// is a key range (no `LIKE`); a skipped common prefix moves the lower
/// bound to its successor.
pub(super) async fn list_uploads<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    q: &UploadListQuery,
) -> Result<Vec<OpenUpload>> {
    if q.limit == 0 || q.prefix.contains('\0') {
        return Ok(Vec::new());
    }
    let mut from = q.prefix.clone(); // inclusive lower bound
    if let Some(done) = &q.skip_prefix {
        match skip_prefix_bound(done) {
            Some(s) => from = from.max(s),
            None => return Ok(Vec::new()),
        }
    }
    let (after_key, after_id) = match &q.after {
        Some((key, _)) if key.contains('\0') => (before_nul(key), AFTER_EVERY_UPLOAD_ID),
        Some((key, id)) => (
            key.as_str(),
            before_nul(id.as_deref().unwrap_or(AFTER_EVERY_UPLOAD_ID)),
        ),
        None => ("", ""),
    };
    let upper = successor(&q.prefix);
    let sql = if upper.is_some() {
        LIST_UPLOADS_BELOW
    } else {
        LIST_UPLOADS
    };
    let mut params = vec![
        text(bucket.as_str()),
        text(&from),
        text(after_key),
        text(after_id),
        SqlValue::Int(i64::from(q.limit)),
    ];
    params.extend(upper.as_deref().map(text));
    let rows = c.sql.query(sql, &params).await?;
    rows.into_iter()
        .map(|row| {
            let mut r = Cols::new(row);
            Ok(OpenUpload {
                key: r.text()?,
                id: UploadId::new(r.text()?),
                initiated_at: UnixMs(r.num()?),
            })
        })
        .collect()
}

/// The upload status from its row alone (one primary-key seek).
pub(super) async fn upload_status<S: Sql>(
    c: &SqlCatalog<S>,
    t: &UploadTarget<'_>,
) -> Result<Option<(UploadState, bool)>> {
    let stmt = if c.sql.supports_multipart_sha256() {
        UPLOAD_STATE
    } else {
        UPLOAD_STATE_D1
    };
    let rows = c.sql.query(stmt, &target(t)).await?;
    match rows.into_iter().next() {
        Some(row) => {
            let mut r = Cols::new(row);
            Ok(Some((r.parsed(UploadState::parse)?, r.num::<i64>()? != 0)))
        }
        None => Ok(None),
    }
}

/// The upload row is read before its parts: a part written in between
/// makes the parts newer than `revision`, never older, and the revision
/// guard of Complete then refuses that view.
pub(super) async fn upload<S: Sql>(
    c: &SqlCatalog<S>,
    t: &UploadTarget<'_>,
) -> Result<Option<(UploadRow, Vec<UploadPartRow>)>> {
    let (upload_stmt, parts_stmt) = if c.sql.supports_multipart_sha256() {
        (READ_UPLOAD, READ_PARTS)
    } else {
        (READ_UPLOAD_D1, READ_PARTS_D1)
    };
    let rows = c.sql.query(upload_stmt, &target(t)).await?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let mut r = Cols::new(row);
    let upload = UploadRow {
        id: UploadId::new(r.text()?),
        bucket_id: BucketId::new(r.text()?),
        key: r.text()?,
        content_json: r.text()?,
        user_meta_json: r.text()?,
        state: r.parsed(UploadState::parse)?,
        revision: r.num()?,
        completed_generation_id: r.opt_text()?.map(GenerationId::new),
        complete_digest: match r.opt_blob()? {
            Some(d) => Some(<[u8; 32]>::try_from(d).map_err(|_| bad("digest length"))?),
            None => None,
        },
        result_etag: r.opt_text()?,
        initiated_at: UnixMs(r.num()?),
        result_checksum_json: r.opt_text()?,
        sha256_composite: r.num::<i64>()? != 0,
    };
    let rows = c.sql.query(parts_stmt, &[text(t.id.as_str())]).await?;
    let mut parts = Vec::with_capacity(rows.len());
    for row in rows {
        let mut r = Cols::new(row);
        let mut part = UploadPartRow {
            upload_id: UploadId::new(r.text()?),
            part_number: r.num()?,
            extent_id: ExtentId::new(r.text()?),
            size: r.num()?,
            etag: r.text()?,
            uploaded_at: UnixMs(r.num()?),
            checksum_sha256: None,
        };
        // A Worker running before the migration can replace the part
        // without updating this column. Accept evidence of this extent only.
        part.checksum_sha256 = r.opt_text()?.and_then(|value| {
            let (extent, checksum) = value.split_once(':')?;
            (extent == part.extent_id.as_str()).then(|| checksum.to_owned())
        });
        parts.push(part);
    }
    Ok(Some((upload, parts)))
}

// ---------------------------------------------------------------------------
// UploadPart and Abort
// ---------------------------------------------------------------------------

/// The insert of one staged part extent.
fn staged_extent(e: &ExtentRow) -> Result<Stmt> {
    Ok((
        INSERT_STAGED,
        vec![
            text(e.id.as_str()),
            text(e.bucket_id.as_str()),
            int(e.plain_size)?,
            int(e.cipher_size)?,
            SqlValue::Blob(e.media_header.clone()),
            SqlValue::Int(i64::from(e.key_mode)),
            opt(e.wrapped_file_key.clone(), SqlValue::Blob),
            SqlValue::Blob(e.plain_md5.to_vec()),
            SqlValue::Blob(e.plain_sha256.to_vec()),
            SqlValue::Blob(e.cipher_sha256.to_vec()),
            text(e.safety_state.as_str()),
            SqlValue::Int(i64::from(e.plan_rev)),
            ms(e.created_at),
        ],
    ))
}

/// The statements that make `extents`, in body order, the part: the
/// staged extents, the part row (replacing an earlier upload of the same
/// number, whose extents go to GC) and the rows of the extents after the
/// first. They follow the guards of the batch.
fn part_statements(
    sql: &impl Sql,
    t: &UploadTarget<'_>,
    part: &UploadPartRow,
    extents: &[ExtentRow],
    now: UnixMs,
) -> Result<Vec<Stmt>> {
    let whole = extents
        .iter()
        .try_fold(0u64, |sum, e| sum.checked_add(e.plain_size));
    let staged = extents.iter().all(|e| {
        &e.bucket_id == t.bucket && e.state == ExtentState::Staged && e.generation_id.is_none()
    });
    let first = extents.first();
    if &part.upload_id != t.id
        || first.map(|e| &e.id) != Some(&part.extent_id)
        || whole != Some(part.size)
        || !staged
    {
        return Err(BridgeError::Invalid(
            "part does not describe staged extents of this upload",
        ));
    }
    let number = || SqlValue::Int(i64::from(part.part_number));
    let mut stmts = Vec::with_capacity(2 * extents.len() + 2);
    // Before the upsert: this still names the part being replaced.
    stmts.push(gc_staged_parts(
        sql.dialect(),
        t.id,
        Some(part.part_number),
        now,
    ));
    for e in extents {
        stmts.push(staged_extent(e)?);
    }
    let mut args = vec![
        text(t.id.as_str()),
        number(),
        text(part.extent_id.as_str()),
        int(part.size)?,
        text(&part.etag),
        ms(part.uploaded_at),
    ];
    let stmt = if sql.supports_multipart_sha256() {
        let evidence = part
            .checksum_sha256
            .as_ref()
            .map(|sum| format!("{}:{sum}", part.extent_id));
        args.push(opt(evidence.as_deref(), text));
        UPSERT_PART
    } else {
        UPSERT_PART_D1
    };
    stmts.push((stmt, args));
    // The extents after the first of the part that was replaced.
    stmts.push((CLEAR_PART_PIECES, vec![text(t.id.as_str()), number()]));
    for (piece, e) in extents.iter().enumerate().skip(1) {
        stmts.push((
            INSERT_PART_PIECE,
            vec![
                text(t.id.as_str()),
                number(),
                int(piece)?,
                text(e.id.as_str()),
            ],
        ));
    }
    Ok(stmts)
}

fn bump_revision(t: &UploadTarget<'_>) -> Stmt {
    (BUMP_REVISION, target(t))
}

/// Stores one part of one extent: the staged extent, the part row
/// (replacing an earlier upload of the same number, whose extents go to
/// GC) and `revision + 1`.
pub(super) async fn put_upload_part<S: Sql>(
    c: &SqlCatalog<S>,
    t: &UploadTarget<'_>,
    part: &UploadPartRow,
    e: &ExtentRow,
    now: UnixMs,
) -> Result<Guard<()>> {
    let mut stmts = vec![guard_open(t)];
    stmts.extend(part_statements(
        &c.sql,
        t,
        part,
        std::slice::from_ref(e),
        now,
    )?);
    stmts.push(bump_revision(t));
    guarded(c, stmts).await
}

/// Stores one part whose body was stored as slices, the write `write`:
/// one staged extent per slice, in body order. Like [`put_upload_part`],
/// and in the same batch the intents of the write go: every one of them
/// is still `open` and names an extent this batch inserted. A write the
/// sweep took, or one a replay removed, is `Lost` and nothing is written.
pub(super) async fn put_upload_part_sliced<S: Sql>(
    c: &SqlCatalog<S>,
    t: &UploadTarget<'_>,
    part: &UploadPartRow,
    extents: &[ExtentRow],
    write: &WriteId,
    now: UnixMs,
) -> Result<Guard<()>> {
    let mut stmts = vec![guard_open(t), guard_no_replay()];
    let part_stmts = part_statements(&c.sql, t, part, extents, now)?;
    stmts.extend(part_intents_open(c.sql.dialect(), write, extents.len())?);
    stmts.extend(part_stmts);
    stmts.extend(part_intents_close(write, extents.len())?);
    stmts.push(bump_revision(t));
    guarded(c, stmts).await
}

/// Extents held under the other part numbers of the upload.
pub(super) async fn extents_held<S: Sql>(
    c: &SqlCatalog<S>,
    upload: &UploadId,
    except: u16,
) -> Result<u64> {
    let rows = c
        .sql
        .query(
            HELD_EXTENTS,
            &[text(upload.as_str()), SqlValue::Int(i64::from(except))],
        )
        .await?;
    match rows.into_iter().next() {
        Some(row) => Cols::new(row).num(),
        None => Ok(0),
    }
}

/// Closes the upload and sends every part extent to GC. The rows that
/// name the extents after the first of a part go with it.
pub(super) async fn abort_upload<S: Sql>(
    c: &SqlCatalog<S>,
    t: &UploadTarget<'_>,
    now: UnixMs,
) -> Result<Guard<()>> {
    let stmts = vec![
        guard_open(t),
        gc_staged_parts(c.sql.dialect(), t.id, None, now),
        drop_pieces(t.id),
        (ABORT, target(t)),
    ];
    guarded(c, stmts).await
}

// ---------------------------------------------------------------------------
// Complete
// ---------------------------------------------------------------------------

/// The extents generation `?1` adopted, as `e`: its references, kept to
/// the extents first published in it. Every adopted extent has its
/// reference by the time this is read, so these are the rows of
/// `extents WHERE generation_id = ?1`, each found by its primary key.
/// `CROSS JOIN` and the unary `+` fix that order. The trigger copies
/// `seq` into the reference; `+e.seq = ge.seq` holds that, so the walk
/// in `ge.seq` order is the extents' order, read from the primary key of
/// `generation_extents` with no sort.
macro_rules! adopted {
    () => {
        "generation_extents ge CROSS JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 AND +e.generation_id = ?1 AND +e.seq = ge.seq"
    };
}

macro_rules! adopted_pg {
    () => {
        "generation_extents ge JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 AND e.generation_id = ?1 AND e.seq = ge.seq"
    };
}

/// Publishes the upload as one generation, in one batch.
///
/// - Guard: the target is `open` at exactly `revision`, so the parts are
///   the ones the caller validated. A completed or aborted upload is
///   `Lost` and nothing is published again; the caller answers a retry
///   from the stored receipt.
/// - A placement adopts an extent only if it is a still-staged extent of
///   a part of **this** upload in this bucket. The placements are bound
///   as a few JSON values ([`super::publish`]), so the batch does not
///   grow with the extents. A second guard then requires that
///   exactly `extent_count` extents were adopted and that they tile
///   `size` bytes in `seq` order; a foreign, repeated or misplaced extent
///   id therefore rolls everything back (`Lost`). So does a part of
///   several extents that is not adopted whole and in body order.
/// - Parts the request did not list go to GC; the key's previous
///   generation is retired; the receipt is stored with `revision + 1`.
#[derive(Clone, Copy)]
pub(super) enum Completion<'a> {
    Extents(&'a CompleteUpload),
    Parts(&'a CompleteUploadParts),
}

impl<'a> From<&'a CompleteUpload> for Completion<'a> {
    fn from(commit: &'a CompleteUpload) -> Self {
        Self::Extents(commit)
    }
}

impl<'a> From<&'a CompleteUploadParts> for Completion<'a> {
    fn from(commit: &'a CompleteUploadParts) -> Self {
        Self::Parts(commit)
    }
}

pub(super) async fn complete_upload<S: Sql>(
    c: &SqlCatalog<S>,
    t: &UploadTarget<'_>,
    revision: u64,
    digest: &[u8; 32],
    commit: Completion<'_>,
    condition: Option<&Precondition>,
    record: Recorded,
) -> Result<(PublishOutcome, VersionStamp)> {
    let (g, now, valid) = match &commit {
        Completion::Extents(commit) => {
            let valid = usize::try_from(commit.generation.extent_count).ok()
                == Some(commit.placements.len())
                && commit
                    .placements
                    .iter()
                    .enumerate()
                    .all(|(i, p)| u32::try_from(i).ok() == Some(p.seq));
            (&commit.generation, commit.now, valid)
        }
        Completion::Parts(commit) => {
            let valid = commit
                .parts
                .first()
                .is_some_and(|p| p.seq == 0 && p.plain_offset == 0)
                && commit
                    .parts
                    .windows(2)
                    .all(|p| p[0].number < p[1].number && p[0].seq < p[1].seq);
            (&commit.generation, commit.now, valid)
        }
    };
    if &g.bucket_id != t.bucket
        || g.key != t.key
        || g.state != GenerationState::Live
        || g.retired_at.is_some()
        || g.extent_count == 0
        || !valid
    {
        return Err(BridgeError::Invalid(
            "completion does not describe one live generation of this target",
        ));
    }
    let headers_sent = match &commit {
        Completion::Extents(commit) => commit.headers_sent,
        Completion::Parts(commit) => commit.headers_sent,
    };
    let gen_id = || text(g.id.as_str());
    let key = || vec![text(t.bucket.as_str()), text(t.key)];

    // Built before any statement runs: placements that do not fit the
    // database's statements are refused here, with nothing written.
    let dialect = c.sql.dialect();
    let adopt = match commit {
        Completion::Extents(commit) => {
            let values = super::publish::placement_values(&commit.placements, c.sql.limits())?;
            super::publish::adopt_in(
                dialect,
                &g.id,
                t.bucket,
                super::publish::Source::Upload(t.id),
                &values,
            )
        }
        Completion::Parts(commit) => {
            super::publish::adopt_parts_in(dialect, &g.id, t.bucket, t.id, &commit.parts)?
        }
    };

    let mut stmts: Vec<Stmt> = Vec::with_capacity(17 + adopt.len());
    let mut guard = target(t);
    guard.push(int(revision)?);
    stmts.push((GUARD_REVISION, guard));
    stmts.push(guard_no_replay());
    stmts.extend(condition.map(|c| guard_precondition(t.bucket, t.key, c)));
    stmts.push(guard_newest(
        t.bucket,
        t.key,
        &g.id,
        c.sql.supports_bucket_versioning(),
    ));
    if headers_sent {
        stmts.extend(super::recovery::guard_unversioned(c, t.bucket));
    }
    stmts.push(clear_floor(t.bucket, t.key, &g.id));
    stmts.push((
        INSERT_GENERATION,
        vec![
            gen_id(),
            text(g.bucket_id.as_str()),
            text(&g.key),
            int(g.size)?,
            text(&g.etag),
            opt(g.checksum_json.as_deref(), text),
            text(&g.content_json),
            text(&g.user_meta_json),
            SqlValue::Int(i64::from(g.extent_count)),
            ms(g.created_at),
        ],
    ));
    stmts.extend(adopt);
    // The references reads go through. `OR IGNORE`: the migration's
    // trigger records the same rows for the adoptions above.
    //
    // No statement of this batch filters `extents` by generation: no
    // index serves that. The extents this generation adopted are found
    // by primary key instead. Here from the parts of the upload, which
    // an adopted extent always is one of ([`super::publish`]); below
    // from the references this statement leaves, one per adopted extent.
    stmts.push((
        c.sql
            .dialect()
            .pick(ADOPTED_REFERENCES, ADOPTED_REFERENCES_PG),
        vec![gen_id(), text(t.id.as_str())],
    ));
    stmts.push((
        c.sql
            .dialect()
            .pick(GUARD_ADOPTED_LAYOUT, GUARD_ADOPTED_LAYOUT_PG),
        vec![
            gen_id(),
            SqlValue::Int(i64::from(g.extent_count)),
            int(g.size)?,
        ],
    ));
    // A part of several extents is adopted whole and in body order.
    stmts.push((
        c.sql
            .dialect()
            .pick(GUARD_COMPLETE_PIECES, GUARD_COMPLETE_PIECES_PG),
        vec![text(t.id.as_str()), gen_id()],
    ));
    let sent = matches!(commit, Completion::Extents(_)).then_some(now);
    stmts.push((
        c.sql.dialect().pick(POST_ADOPTED, POST_ADOPTED_PG),
        vec![gen_id(), ms(now), sent.map_or(SqlValue::Null, ms)],
    ));
    // After adoption: whatever is still staged was not listed.
    stmts.push(gc_staged_parts(c.sql.dialect(), t.id, None, now));
    // Nothing reads the order within a part once the upload is closed.
    stmts.push(drop_pieces(t.id));
    // Retire the generation the live pointer names, before moving it
    // (with versioning configured: what the new version replaces).
    let versioning = c.sql.supports_bucket_versioning();
    if versioning {
        stmts.extend(super::versioning::replaced_in(t.bucket, t.key, &g.id, now));
    } else {
        stmts.extend(super::objects::retire_live_in(
            c.sql.dialect(),
            t.bucket,
            t.key,
            GenerationState::Superseded,
            now,
        ));
    }
    let mut pointer = key();
    pointer.push(gen_id());
    stmts.push((UPSERT_POINTER, pointer));
    let mut receipt = target(t);
    receipt.extend([
        int(revision)?,
        gen_id(),
        SqlValue::Blob(digest.to_vec()),
        text(&g.etag),
    ]);
    let receipt_stmt = if c.sql.supports_multipart_sha256() {
        receipt.push(opt(g.checksum_json.as_deref(), text));
        COMPLETE_RECEIPT
    } else {
        COMPLETE_RECEIPT_D1
    };
    stmts.push((receipt_stmt, receipt));
    stmts.extend(c.customer_quota_guard(t.bucket, false));
    if versioning {
        stmts.extend(super::versioning::stamp_stmts(t.bucket, &g.id));
    }
    if record.generation() != &g.id {
        return Err(BridgeError::Invalid(
            "the recovery record is of another generation",
        ));
    }
    let failed = match c.sql.batch(stmts).await {
        Ok(changed) => {
            let stamp = if versioning {
                super::versioning::stamp(&changed, &g.id)?
            } else {
                VersionStamp::Unversioned
            };
            return Ok((PublishOutcome::Applied, stamp));
        }
        Err(error @ (BridgeError::GuardFailed | BridgeError::CustomerStorageLimit)) => {
            return Ok(unpublished_outcome(error, record));
        }
        Err(e) => e,
    };
    // The outcome is unknown: the batch may have applied, or may still.
    // Moving the upload to its next revision settles it. If that applies,
    // the upload was still open at `revision`, so the batch had not
    // applied, and its own guard on `revision` fails from here on. Then
    // nothing is published under this id, and its record may go, so
    // that a replay cannot publish an upload the client aborts later.
    let mut open_at = target(t);
    open_at.push(int(revision)?);
    let fence = vec![(GUARD_REVISION, open_at.clone()), (FENCE_REVISION, open_at)];
    match c.sql.batch(fence).await {
        Ok(_) => {
            let unpublished = record.refused(super::GuardRefused(()));
            let outcome = if failed.is_pg_overloaded() {
                PublishOutcome::FencedOverloaded(unpublished)
            } else {
                PublishOutcome::Fenced(unpublished)
            };
            Ok((outcome, VersionStamp::Unversioned))
        }
        // Still unknown, or it had applied: the record stays.
        Err(_) => Err(failed),
    }
}

const GUARD_OPEN: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM uploads \
         WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open')";

const DROP_PIECES: &str = "DELETE FROM upload_part_extents WHERE upload_id = ?1";

const CREATE_UPLOAD: &str =
    "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, \
               revision, initiated_at, sha256_composite) SELECT ?1, ?2, ?3, ?4, ?5, 'open', 0, ?6, ?7 \
             WHERE EXISTS (SELECT 1 FROM buckets WHERE id = ?2)";

const CREATE_UPLOAD_D1: &str =
    "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, \
               revision, initiated_at) SELECT ?1, ?2, ?3, ?4, ?5, 'open', 0, ?6 \
             WHERE EXISTS (SELECT 1 FROM buckets WHERE id = ?2)";

const UPLOAD_STATE: &str =
    "SELECT state, sha256_composite FROM uploads WHERE id = ?1 AND bucket_id = ?2 AND key = ?3";

const UPLOAD_STATE_D1: &str =
    "SELECT state, 0 FROM uploads WHERE id = ?1 AND bucket_id = ?2 AND key = ?3";

const READ_UPLOAD: &str =
    "SELECT id, bucket_id, key, content_json, user_meta_json, state, revision, \
               completed_generation_id, complete_digest, result_etag, initiated_at, \
               result_checksum_json, sha256_composite \
             FROM uploads WHERE id = ?1 AND bucket_id = ?2 AND key = ?3";

const READ_UPLOAD_D1: &str =
    "SELECT id, bucket_id, key, content_json, user_meta_json, state, revision, \
               completed_generation_id, complete_digest, result_etag, initiated_at, NULL, 0 \
             FROM uploads WHERE id = ?1 AND bucket_id = ?2 AND key = ?3";

const READ_PARTS: &str =
    "SELECT upload_id, part_number, extent_id, size, etag, uploaded_at, sha256_evidence \
       FROM upload_parts WHERE upload_id = ?1 ORDER BY part_number";

const READ_PARTS_D1: &str =
    "SELECT upload_id, part_number, extent_id, size, etag, uploaded_at, NULL \
             FROM upload_parts WHERE upload_id = ?1 ORDER BY part_number";

const INSERT_STAGED: &str =
    "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
           plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
           plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
         VALUES (?1,?2,NULL,'staged',NULL,NULL,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL,?12,?13)";

const UPSERT_PART: &str =
    "INSERT INTO upload_parts(upload_id, part_number, extent_id, size, etag, uploaded_at, sha256_evidence) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(upload_id, part_number) DO UPDATE SET extent_id = excluded.extent_id, \
           size = excluded.size, etag = excluded.etag, uploaded_at = excluded.uploaded_at, \
           sha256_evidence = excluded.sha256_evidence";

const UPSERT_PART_D1: &str =
    "INSERT INTO upload_parts(upload_id, part_number, extent_id, size, etag, uploaded_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(upload_id, part_number) DO UPDATE SET extent_id = excluded.extent_id, \
           size = excluded.size, etag = excluded.etag, uploaded_at = excluded.uploaded_at";

const CLEAR_PART_PIECES: &str =
    "DELETE FROM upload_part_extents WHERE upload_id = ?1 AND part_number = ?2";

const INSERT_PART_PIECE: &str =
    "INSERT INTO upload_part_extents(upload_id, part_number, piece, extent_id) \
             VALUES (?1, ?2, ?3, ?4)";

const BUMP_REVISION: &str = "UPDATE uploads SET revision = revision + 1 \
         WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open'";

const HELD_EXTENTS: &str =
    "SELECT (SELECT COUNT(*) FROM upload_parts WHERE upload_id = ?1 AND part_number <> ?2) \
                  + (SELECT COUNT(*) FROM upload_part_extents \
                      WHERE upload_id = ?1 AND part_number <> ?2)";

const ABORT: &str = "UPDATE uploads SET state = 'aborted', revision = revision + 1 \
             WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open'";

const GUARD_REVISION: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM uploads \
         WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open' AND revision = ?4)";

const INSERT_GENERATION: &str =
    "INSERT INTO generations(id, bucket_id, key, state, size, etag, checksum_json, \
           content_json, user_meta_json, extent_count, created_at, retired_at) \
         VALUES (?1,?2,?3,'live',?4,?5,?6,?7,?8,?9,?10,NULL)";

const ADOPTED_REFERENCES_PG: &str =
    "INSERT INTO generation_extents(generation_id, seq, extent_id, plain_offset) \
         SELECT e.generation_id, e.seq, e.id, e.plain_offset \
           FROM (SELECT extent_id FROM upload_parts WHERE upload_id = ?2 \
                 UNION SELECT extent_id FROM upload_part_extents WHERE upload_id = ?2) p \
          JOIN extents e ON e.id = p.extent_id \
          WHERE e.generation_id = ?1 \
          ON CONFLICT (generation_id, seq) DO NOTHING";

const ADOPTED_REFERENCES: &str =
    "INSERT OR IGNORE INTO generation_extents(generation_id, seq, extent_id, plain_offset) \
         SELECT e.generation_id, e.seq, e.id, e.plain_offset \
           FROM (SELECT extent_id FROM upload_parts WHERE upload_id = ?2 \
                 UNION SELECT extent_id FROM upload_part_extents WHERE upload_id = ?2) p \
          CROSS JOIN extents e ON e.id = p.extent_id \
          WHERE +e.generation_id = ?1";

const GUARD_COMPLETE_PIECES_PG: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
           (SELECT 1 FROM upload_part_extents x \
              JOIN upload_parts p ON p.upload_id = x.upload_id \
               AND p.part_number = x.part_number \
              JOIN extents e0 ON e0.id = p.extent_id \
              JOIN extents e ON e.id = x.extent_id \
             WHERE x.upload_id = ?1 \
               AND ((e.generation_id IS NOT DISTINCT FROM ?2) <> (e0.generation_id IS NOT DISTINCT FROM ?2) \
                    OR ((e0.generation_id IS NOT DISTINCT FROM ?2) AND e.seq <> e0.seq + x.piece)))";

const GUARD_COMPLETE_PIECES: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
           (SELECT 1 FROM upload_part_extents x \
              JOIN upload_parts p ON p.upload_id = x.upload_id \
               AND p.part_number = x.part_number \
              JOIN extents e0 ON e0.id = p.extent_id \
              JOIN extents e ON e.id = x.extent_id \
             WHERE x.upload_id = ?1 \
               AND ((e.generation_id IS ?2) <> (e0.generation_id IS ?2) \
                    OR (e0.generation_id IS ?2 AND e.seq <> e0.seq + x.piece)))";

const UPSERT_POINTER: &str =
    "INSERT INTO objects(bucket_id, key, generation_id) VALUES (?1, ?2, ?3) \
         ON CONFLICT(bucket_id, key) DO UPDATE SET generation_id = excluded.generation_id";

const COMPLETE_RECEIPT: &str = "UPDATE uploads SET state = 'completed', revision = revision + 1, \
           completed_generation_id = ?5, complete_digest = ?6, result_etag = ?7, result_checksum_json = ?8 \
         WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open' AND revision = ?4";

const COMPLETE_RECEIPT_D1: &str =
    "UPDATE uploads SET state = 'completed', revision = revision + 1, \
           completed_generation_id = ?5, complete_digest = ?6, result_etag = ?7 \
         WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open' AND revision = ?4";

const FENCE_REVISION: &str = "UPDATE uploads SET revision = revision + 1 \
             WHERE id = ?1 AND bucket_id = ?2 AND key = ?3 AND state = 'open' AND revision = ?4";

macro_rules! gc_staged {
    ($filter:literal, $join:literal) => {
        concat!(
            "INSERT INTO gc(extent_id, action, due_at) \
             SELECT p.extent_id, a.action, a.due_at FROM \
               (SELECT extent_id FROM upload_parts WHERE upload_id = ?1",
            $filter,
            " UNION ALL SELECT extent_id FROM upload_part_extents WHERE upload_id = ?1",
            $filter,
            ") p \
             JOIN extents e ON e.id = p.extent_id ",
            $join,
            "JOIN (SELECT 'delete_safety' AS action, ?2 AS due_at \
                   UNION ALL SELECT 'shred_key', ?3) a \
             WHERE e.state = 'staged'"
        )
    };
}

const GC_STAGED_ALL: &str = gc_staged!("", "");

const GC_STAGED_ALL_PG: &str = gc_staged!("", "CROSS ");

const GC_STAGED_PART: &str = gc_staged!(" AND part_number = ?4", "");

const GC_STAGED_PART_PG: &str = gc_staged!(" AND part_number = ?4", "CROSS ");

const LIST_UPLOADS: &str = "SELECT key, id, initiated_at FROM uploads \
         WHERE bucket_id = ?1 AND state = 'open' AND key >= ?2 \
           AND (key > ?3 OR (key = ?3 AND id > ?4))  \
         ORDER BY key, id LIMIT ?5";

const LIST_UPLOADS_BELOW: &str = "SELECT key, id, initiated_at FROM uploads \
         WHERE bucket_id = ?1 AND state = 'open' AND key >= ?2 \
           AND (key > ?3 OR (key = ?3 AND id > ?4)) AND key < ?6 \
         ORDER BY key, id LIMIT ?5";

const GUARD_ADOPTED_LAYOUT: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
               (SELECT COUNT(*) FROM generation_extents WHERE generation_id = ?1) <> ?2 \
               OR (SELECT MAX(seq) FROM generation_extents WHERE generation_id = ?1) <> ?2 - 1 \
               OR (SELECT COUNT(*) FROM ",
    adopted!(),
    ") <> ?2 \
               OR (SELECT COALESCE(SUM(e.plain_size), 0) FROM ",
    adopted!(),
    ") <> ?3 \
               OR EXISTS (SELECT 1 FROM (SELECT e.plain_offset AS plain_offset, \
                    SUM(e.plain_size) OVER (ORDER BY ge.seq \
                    ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS expected FROM ",
    adopted!(),
    ") WHERE plain_offset <> COALESCE(expected, 0))"
);

const GUARD_ADOPTED_LAYOUT_PG: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
               (SELECT COUNT(*) FROM generation_extents WHERE generation_id = ?1) <> ?2 \
               OR (SELECT MAX(seq) FROM generation_extents WHERE generation_id = ?1) <> ?2 - 1 \
               OR (SELECT COUNT(*) FROM ",
    adopted_pg!(),
    ") <> ?2 \
               OR (SELECT COALESCE(SUM(e.plain_size), 0) FROM ",
    adopted_pg!(),
    ") <> ?3 \
               OR EXISTS (SELECT 1 FROM (SELECT e.plain_offset AS plain_offset, \
                    SUM(e.plain_size) OVER (ORDER BY ge.seq \
                    ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS expected FROM ",
    adopted_pg!(),
    ") WHERE plain_offset <> COALESCE(expected, 0))"
);

const POST_ADOPTED: &str = concat!(
    "INSERT INTO outbox(extent_id, generation_id, stage, next_at, updated_at, sent_at) \
             SELECT e.id, e.generation_id, 'post', ?2, ?2, ?3 FROM ",
    adopted!()
);

const POST_ADOPTED_PG: &str = concat!(
    "INSERT INTO outbox(extent_id, generation_id, stage, next_at, updated_at, sent_at) \
             SELECT e.id, e.generation_id, 'post', ?2, ?2, ?3 FROM ",
    adopted_pg!()
);

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<Stmt> {
    super::pg_manifest(&[
        (GUARD_OPEN, "TTT"),
        (DROP_PIECES, "T"),
        (CREATE_UPLOAD, "TTTTTII"),
        (UPLOAD_STATE, "TTT"),
        (READ_UPLOAD, "TTT"),
        (READ_PARTS, "T"),
        (INSERT_STAGED, "TTIIBIBBBBTII"),
        (INSERT_STAGED, "TTIIBINBBBTII"),
        (UPSERT_PART, "TITITIT"),
        (UPSERT_PART, "TITITIN"),
        (CLEAR_PART_PIECES, "TI"),
        (INSERT_PART_PIECE, "TIIT"),
        (BUMP_REVISION, "TTT"),
        (HELD_EXTENTS, "TI"),
        (ABORT, "TTT"),
        (GUARD_REVISION, "TTTI"),
        (INSERT_GENERATION, "TTTITTTTII"),
        (INSERT_GENERATION, "TTTITNTTII"),
        (ADOPTED_REFERENCES_PG, "TT"),
        (GUARD_COMPLETE_PIECES_PG, "TT"),
        (UPSERT_POINTER, "TTT"),
        (COMPLETE_RECEIPT, "TTTITBTT"),
        (COMPLETE_RECEIPT, "TTTITBTN"),
        (FENCE_REVISION, "TTTI"),
        (GC_STAGED_ALL_PG, "TII"),
        (GC_STAGED_PART_PG, "TIII"),
        (LIST_UPLOADS, "TTTTI"),
        (LIST_UPLOADS_BELOW, "TTTTIT"),
        (GUARD_ADOPTED_LAYOUT_PG, "TII"),
        (POST_ADOPTED_PG, "TII"),
    ])
}

#[cfg(test)]
mod complete_fence_tests {
    use super::*;
    use crate::ports::Catalog;
    use crate::testkit::RusqliteSql;
    use crate::types::{Bucket, ExtentPlacement, GenerationRow, SafetyState};
    use std::cell::Cell;

    struct FailOnce<S> {
        inner: S,
        error: Cell<Option<BridgeError>>,
    }

    impl<S: Sql> Sql for FailOnce<S> {
        fn dialect(&self) -> Dialect {
            self.inner.dialect()
        }

        async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
            self.inner.query(sql, params).await
        }

        async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
            self.inner.exec(sql, params).await
        }

        async fn batch(&self, stmts: Vec<Stmt>) -> Result<Vec<u64>> {
            if let Some(error) = self.error.take() {
                return Err(error);
            }
            self.inner.batch(stmts).await
        }
    }

    async fn complete_after_fence<S: Sql>(sql: S, overloaded: bool) {
        let cat = SqlCatalog::new(FailOnce {
            inner: sql,
            error: Cell::new(None),
        });
        let now = UnixMs(1);
        let bucket = BucketId::new("b_fixture");
        let upload = UploadId::new("u_fixture");
        let target = UploadTarget {
            bucket: &bucket,
            key: "fixture",
            id: &upload,
        };
        assert!(matches!(
            cat.create_bucket(&Bucket {
                id: bucket.clone(),
                name: "fence-test".into(),
                owner: "fixture".into(),
                bdk_wrapped: vec![0; 73],
                kek_version: 1,
                disposable: false,
                created_at: now,
            })
            .await
            .unwrap(),
            Guard::Applied(())
        ));
        cat.create_upload(&UploadRow {
            id: upload.clone(),
            bucket_id: bucket.clone(),
            key: target.key.into(),
            content_json: "{}".into(),
            user_meta_json: "{}".into(),
            state: UploadState::Open,
            revision: 0,
            completed_generation_id: None,
            complete_digest: None,
            result_etag: None,
            result_checksum_json: None,
            sha256_composite: false,
            initiated_at: now,
        })
        .await
        .unwrap();

        let mut placements = Vec::new();
        for part_number in 1..=2 {
            let extent = ExtentRow {
                id: ExtentId::new(format!("x_fixture_{part_number}")),
                bucket_id: bucket.clone(),
                generation_id: None,
                state: ExtentState::Staged,
                seq: None,
                plain_offset: None,
                plain_size: 1,
                cipher_size: 65,
                media_header: vec![0; 48],
                key_mode: 1,
                wrapped_file_key: Some(vec![1; 73]),
                plain_md5: [0; 16],
                plain_sha256: [0; 32],
                cipher_sha256: [0; 32],
                safety_state: SafetyState::Held,
                article_count: None,
                plan_rev: 0,
                last_verified_at: None,
                release_evidence: None,
                released_at: None,
                created_at: now,
            };
            let part = UploadPartRow {
                upload_id: upload.clone(),
                part_number,
                extent_id: extent.id.clone(),
                size: 1,
                etag: format!("part-{part_number}"),
                uploaded_at: now,
                checksum_sha256: None,
            };
            assert!(matches!(
                cat.put_upload_part(&target, &part, &extent, now)
                    .await
                    .unwrap(),
                Guard::Applied(())
            ));
            placements.push(ExtentPlacement {
                extent_id: extent.id,
                seq: u32::from(part_number - 1),
                plain_offset: u64::from(part_number - 1),
            });
        }
        let (before, original_parts) = cat.upload(&target).await.unwrap().unwrap();
        let id = GenerationId::new("g_before_fence");
        let digest = [7; 32];
        let completion = CompleteUpload {
            headers_sent: false,
            generation: GenerationRow {
                id: id.clone(),
                bucket_id: bucket.clone(),
                key: target.key.into(),
                state: GenerationState::Live,
                size: 2,
                etag: "result".into(),
                checksum_json: None,
                content_json: "{}".into(),
                user_meta_json: "{}".into(),
                extent_count: 2,
                created_at: now,
                retired_at: None,
            },
            placements,
            now,
        };
        cat.sql.error.set(Some(BridgeError::Sql(
            if overloaded {
                "pg: overloaded"
            } else {
                "fixture: unknown commit"
            }
            .into(),
        )));
        let result = cat
            .complete_upload(
                &target,
                before.revision,
                &digest,
                &completion,
                None,
                Recorded::for_test(&id),
            )
            .await
            .unwrap();
        let record = match result {
            PublishOutcome::FencedOverloaded(record) if overloaded => record,
            PublishOutcome::Fenced(record) if !overloaded => record,
            PublishOutcome::Fenced(_) => {
                panic!("Complete returned ordinary Fenced after PostgreSQL overload")
            }
            _ => panic!("Complete did not return the expected fenced outcome"),
        };
        assert_eq!(record.generation(), &id);
        let (fenced, retained_parts) = cat.upload(&target).await.unwrap().unwrap();
        assert_eq!(fenced.state, UploadState::Open);
        assert_eq!(fenced.revision, before.revision + 1);
        assert_eq!(retained_parts, original_parts);
        assert!(matches!(
            cat.complete_upload(
                &target,
                before.revision,
                &digest,
                &completion,
                None,
                Recorded::for_test(&id)
            )
            .await
            .unwrap(),
            PublishOutcome::Refused(_)
        ));

        // The next Complete request retains the upload, digest and parts,
        // but publishes a fresh generation at the new upload revision.
        let mut retry = completion;
        let retry_id = GenerationId::new("g_retry");
        retry.generation.id = retry_id.clone();
        assert!(matches!(
            cat.complete_upload(
                &target,
                fenced.revision,
                &digest,
                &retry,
                None,
                Recorded::for_test(&retry_id)
            )
            .await
            .unwrap(),
            PublishOutcome::Applied
        ));
        let (completed, parts) = cat.upload(&target).await.unwrap().unwrap();
        assert_eq!(completed.state, UploadState::Completed);
        assert_eq!(completed.completed_generation_id.as_ref(), Some(&retry_id));
        assert_eq!(completed.complete_digest, Some(digest));
        assert_eq!(parts, original_parts);
        let (generation, extents) = cat.live_object(&bucket, target.key).await.unwrap().unwrap();
        assert_eq!(generation.id, retry_id);
        assert_eq!(
            extents.iter().map(|e| &e.id).collect::<Vec<_>>(),
            original_parts
                .iter()
                .map(|p| &p.extent_id)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            cat.sql
                .query("SELECT COUNT(*) FROM generations", &[])
                .await
                .unwrap(),
            vec![vec![SqlValue::Int(1)]]
        );
    }

    #[tokio::test]
    async fn sqlite_unknown_complete_stays_fenced_and_retry_publishes_once() {
        complete_after_fence(RusqliteSql::with_schema().unwrap(), false).await;
    }

    #[tokio::test]
    async fn complete_preserves_overload_class_after_fencing() {
        // SQLite supplies the transactional fixture; the first Complete
        // batch receives the same classified error as the PG adapter.
        complete_after_fence(RusqliteSql::with_schema().unwrap(), true).await;
    }
}
