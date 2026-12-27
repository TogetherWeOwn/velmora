use sha2::{Digest, Sha256};

use crate::ports::{
    BlobMeta, BlobStore, Bridge, Catalog, Clock, Guard, JobSink, Kek, NntpConnector,
};
use crate::types::{BridgeError, BucketId, ExtentId, Result, UnixMs};

pub const STAMP_PREFIX: &str = "rs/";

pub const ERR_ROLLED_BACK: BridgeError =
    BridgeError::Invalid("the catalogue is behind its rollback stamp");

pub const ERR_CATALOGUE_ID: BridgeError = BridgeError::Invalid(CATALOGUE_ID);
const CATALOGUE_ID: &str =
    "CATALOGUE_ID is not the id this catalogue's rollback stamp was raised under";

pub fn is_catalogue_id_error(e: &BridgeError) -> bool {
    matches!(e, BridgeError::Invalid(text) if *text == CATALOGUE_ID)
}

const MOVING: &str = "the rollback stamp counter kept moving";
const ERR_STAMP_KEY: BridgeError = BridgeError::Invalid("a rollback stamp key is malformed");
const ERR_STAMP_BODY: BridgeError = BridgeError::Invalid("a rollback stamp object is malformed");

const ADVANCE_ATTEMPTS: usize = 5;
const PUT_ATTEMPTS: usize = 3;
const TOP_PAGE: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StampRow {
    pub counter: Option<u64>,
    pub rolled_back: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Advance {
    Raised(u64),
    Checked,
    RolledBack,
}

pub fn is_stamp_key(key: &str) -> bool {
    key.starts_with(STAMP_PREFIX)
}

fn stamp_dir(catalogue: &str) -> String {
    format!("{STAMP_PREFIX}{catalogue}/")
}

/// The key of the stamp object for `counter`. Fixed width, so that key
/// order is counter order.
pub fn stamp_key(catalogue: &str, counter: u64) -> String {
    format!("{STAMP_PREFIX}{catalogue}/{counter:020}")
}

fn counter_of(dir: &str, key: &str) -> Result<u64> {
    key.strip_prefix(dir)
        .filter(|n| n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok())
        .ok_or(ERR_STAMP_KEY)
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
    pub(crate) async fn stamp_row(&self) -> Result<StampRow> {
        self.catalog.stamp(&self.cfg.catalogue_id).await
    }

    async fn stamp_ahead(&self, counter: Option<u64>) -> Result<bool> {
        let dir = stamp_dir(&self.cfg.catalogue_id);
        let after = match counter {
            Some(c) => stamp_key(&self.cfg.catalogue_id, c),
            None => dir.clone(),
        };
        Ok(!self.safety.list(&dir, &after, 1).await?.is_empty())
    }

    /// Whether the catalogue was restored to an earlier point and no
    /// replay of the recovery records has ended since. One catalogue
    /// read and one list call of the safety bucket. A rollback that is
    /// found is recorded in the catalogue: from then on every write gate
    /// and every job refuses on the catalogue alone.
    ///
    /// `Err` = the check could not be made. A caller that would delete
    /// something treats that like `true`.
    pub async fn catalogue_rolled_back(&self) -> Result<bool> {
        Ok(self.stamp_checked().await?.is_none())
    }

    pub(crate) async fn stamp_read_checked(&self) -> Result<Option<Option<u64>>> {
        let row = self.stamp_row().await?;
        if row.rolled_back || self.stamp_ahead(row.counter).await? {
            return Ok(None);
        }
        Ok(Some(row.counter))
    }

    pub(crate) async fn stamp_checked(&self) -> Result<Option<Option<u64>>> {
        for _ in 0..ADVANCE_ATTEMPTS {
            let row = self.stamp_row().await?;
            if row.rolled_back {
                return Ok(None);
            }
            if !self.stamp_ahead(row.counter).await? {
                return Ok(Some(row.counter));
            }
            if self.stamp_behind(row.counter).await? {
                return Ok(None);
            }
        }
        Err(BridgeError::Invalid(MOVING))
    }

    async fn stamp_behind(&self, seen: Option<u64>) -> Result<bool> {
        self.catalog
            .stamp_rolled_back(seen, self.clock.now(), &self.cfg.catalogue_id)
            .await
    }

    pub(crate) async fn stamp_advance(&self, must_raise: bool) -> Result<Advance> {
        let mut last = BridgeError::Invalid(MOVING);
        for _ in 0..ADVANCE_ATTEMPTS {
            let row = match self.stamp_row().await {
                Ok(row) => row,
                Err(e) if is_catalogue_id_error(&e) => return Err(e),
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            if row.rolled_back {
                return Ok(Advance::RolledBack);
            }
            if self.stamp_ahead(row.counter).await? {
                if self.stamp_behind(row.counter).await? {
                    return Ok(Advance::RolledBack);
                }
                continue;
            }
            // An answer that was lost may have moved the counter. The
            // next round starts from what the catalogue holds then; a
            // value without an object is harmless.
            match self
                .catalog
                .stamp_advance(row.counter, &self.cfg.catalogue_id)
                .await
            {
                Ok(true) => return Ok(Advance::Raised(row.counter.map_or(1, |c| c + 1))),
                Ok(false) if must_raise => {}
                Ok(false) => {
                    let now = self.stamp_row().await?;
                    if now.rolled_back {
                        return Ok(Advance::RolledBack);
                    }
                    if now.counter > row.counter {
                        return Ok(Advance::Checked);
                    }
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    pub(crate) async fn stamp_store(&self, counter: u64) -> Result<()> {
        let key = stamp_key(&self.cfg.catalogue_id, counter);
        // The body is the time of the raise: read by the last step of
        // a replay, and by the operator who looks for the restore point.
        let body = self.clock.now().0.to_string().into_bytes();
        let sha: [u8; 32] = Sha256::digest(&body).into();
        let bucket = BucketId::new("-");
        let meta = BlobMeta {
            bucket: &bucket,
            extent: &ExtentId::new("rollback-stamp"),
            cipher_sha256: &sha,
        };
        let mut last = Ok(());
        for _ in 0..PUT_ATTEMPTS {
            last = self.safety.put(&key, body.clone(), &meta).await;
            if last.is_ok() {
                break;
            }
        }
        last
    }

    /// Raises the stamp: checks, moves the counter by compare-and-set,
    /// then puts the object of the new value.
    ///
    /// A raise is safe at any point of a request, before or after a
    /// commit and whatever the outcome of that commit: it depends on
    /// nothing but the counter, and the bucket is never ahead of the
    /// catalogue. Where it is placed decides only which rollbacks are
    /// found: one to any point before the raise. So a raise after a
    /// confirmed commit and before the `200` covers that commit, and a
    /// raise before a commit covers what was written up to there, not
    /// the commit.
    ///
    /// `Err` undoes nothing. [`ERR_ROLLED_BACK`] = the catalogue is
    /// behind its stamp (now recorded; writes are refused from here on).
    /// Any other error = the stamp was not raised after several tries:
    /// what the raise was to cover is covered by the next raise (at the
    /// latest the next cron tick). A caller that needs the cover before
    /// it goes on fails its request; a caller whose write is committed
    /// still answers `200`.
    pub async fn raise_stamp(&self) -> Result<()> {
        match self.stamp_advance(true).await? {
            Advance::Raised(counter) => self.stamp_store(counter).await,
            Advance::Checked => Err(BridgeError::Invalid(MOVING)),
            Advance::RolledBack => Err(ERR_ROLLED_BACK),
        }
    }

    /// The mark of the write fence, if it stands: the mark of a rollback,
    /// set on purpose. Every write of a client checks for it under the
    /// writer lock (issue #570). None stands behind the rollback stamp:
    /// the database brought it back, and writes can have followed it.
    pub async fn write_fence(&self) -> Result<Option<UnixMs>> {
        let Some(mark) = self.catalog.write_fence().await? else {
            return Ok(None);
        };
        let row = self.stamp_row().await?;
        Ok((!self.stamp_ahead(row.counter).await?).then_some(mark))
    }

    /// Raises the write fence and answers with its mark, or with that of
    /// the fence that stands. `None` = refused: the catalogue is behind
    /// its rollback stamp, or a replay has not ended.
    pub async fn raise_write_fence(&self) -> Result<Option<UnixMs>> {
        // The second round finds the fence that another call raised.
        for _ in 0..2 {
            let rolled_back = self.catalogue_rolled_back().await?;
            if let Some(mark) = self.write_fence().await? {
                return Ok(Some(mark));
            }
            if rolled_back {
                return Ok(None);
            }
            if let Guard::Applied(mark) = self
                .catalog
                .raise_write_fence(self.clock.now(), &self.cfg.catalogue_id)
                .await?
            {
                return Ok(Some(mark));
            }
        }
        Ok(None)
    }

    /// `true` = this call took the fence with this mark down, and it
    /// stood without a break since it was raised. `false` = it does not
    /// stand, and nothing changed. A second call gets that too: a write
    /// can have committed since the first one.
    pub async fn lift_write_fence(&self, mark: UnixMs) -> Result<bool> {
        let row = self.stamp_row().await?;
        if self.stamp_ahead(row.counter).await? {
            return Ok(false);
        }
        Ok(self.catalog.lift_write_fence(mark).await? == Guard::Applied(()))
    }

    async fn stamp_time(&self, counter: u64) -> Result<UnixMs> {
        let key = stamp_key(&self.cfg.catalogue_id, counter);
        let body = self.safety.get(&key, None).await?.ok_or(ERR_STAMP_BODY)?;
        std::str::from_utf8(&body)
            .ok()
            .and_then(|text| text.parse().ok())
            .map(UnixMs)
            .ok_or(ERR_STAMP_BODY)
    }

    pub(crate) async fn stamp_level(&self, run: UnixMs) -> Result<Option<(u64, Option<u64>)>> {
        for _ in 0..ADVANCE_ATTEMPTS {
            let row = self.stamp_row().await?;
            let top = self.stamp_top(row.counter).await?;
            if top <= row.counter.unwrap_or(0) || self.stamp_time(top).await? <= run {
                return Ok(Some((top, row.counter)));
            }
            if row.rolled_back || self.stamp_behind(row.counter).await? {
                return Ok(None);
            }
        }
        Err(BridgeError::Invalid(MOVING))
    }

    async fn stamp_top(&self, counter: Option<u64>) -> Result<u64> {
        let dir = stamp_dir(&self.cfg.catalogue_id);
        let mut top = 0;
        let mut after = match counter {
            Some(c) if c > 0 => stamp_key(&self.cfg.catalogue_id, c - 1),
            _ => dir.clone(),
        };
        loop {
            let page = self.safety.list(&dir, &after, TOP_PAGE).await?;
            let Some(last) = page.last() else {
                return Ok(top);
            };
            top = counter_of(&dir, last)?;
            if (page.len() as u64) < u64::from(TOP_PAGE) {
                return Ok(top);
            }
            after = last.clone();
        }
    }
}
