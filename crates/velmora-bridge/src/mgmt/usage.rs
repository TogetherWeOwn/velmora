//! Billing reads the tenant's daily traffic totals. Empty calendar days
//! are filled on read, so an idle tenant needs no writes or scheduled job.

use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use velmora_mgmt_types::{
    ids::MAX_SAFE_INTEGER,
    position::{Day, DayPosition},
    query::UsageDaysQuery,
    wire::{DayStatus, Downloads, Page, UsageDay},
    Code,
};

use velmora_s3_proto::{civil_from_days, days_from_civil};

use crate::{Tenant, UnixMs};

pub const DAY_MS: i64 = 86_400_000;
/// An isolate can still be flushing traffic observed just before midnight.
pub const SETTLE_MS: i64 = 30_000;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct TrafficDay {
    pub day: i64,
    pub downloaded_bytes: u64,
    pub late_downloaded_bytes: u64,
    pub requests: u64,
    pub under_review: bool,
}

#[derive(Deserialize, Serialize)]
pub struct TrafficRead {
    /// UTC day index. Earlier days have settled according to the ledger.
    pub closed_before: i64,
    pub rows: Vec<TrafficDay>,
}

pub trait Meter {
    fn storage_limit_bytes(&self) -> Option<u64>;
    /// First UTC day intended to have full metering coverage.
    fn coverage_start(&self) -> LocalBoxFuture<'_, Result<i64, Code>>;
    /// Sparse, ascending traffic rows within the inclusive range.
    fn read(
        &self,
        tenant: &str,
        first: i64,
        last: i64,
    ) -> LocalBoxFuture<'_, Result<TrafficRead, Code>>;
}

pub fn utc_day(now: UnixMs) -> i64 {
    now.0.div_euclid(DAY_MS)
}

pub fn day_index(day: Day) -> i64 {
    days_from_civil(day.year().into(), day.month().into(), day.day().into())
}

fn wire_day(day: i64) -> Result<Day, Code> {
    let (year, month, date) = civil_from_days(day);
    Day::new(
        u16::try_from(year).map_err(|_| Code::InternalError)?,
        month as u8,
        date as u8,
    )
    .ok_or(Code::InternalError)
}

pub fn closed_before(now: UnixMs) -> i64 {
    utc_day(now.plus_ms(-SETTLE_MS))
}

pub(super) async fn days(
    meter: &dyn Meter,
    tenant: &Tenant,
    query: UsageDaysQuery,
    now: UnixMs,
) -> Result<Page<UsageDay>, Code> {
    let position = query.list.after_as(DayPosition::parse)?.map(|p| p.day);
    let today = utc_day(now);
    let created = utc_day(tenant.created_at);
    let first = position
        .max(query.after_day)
        .map_or(created.min(today - 1), |after| day_index(after) + 1);
    let last = (first + i64::from(query.list.limit) - 1).min(today);
    if first > last {
        return Ok(Page {
            items: Vec::new(),
            next: None,
        });
    }
    let (traffic, coverage_start) =
        futures_util::future::try_join(meter.read(&tenant.id, first, last), meter.coverage_start())
            .await?;
    let mut rows = traffic.rows.into_iter().peekable();
    let items = (first..=last)
        .map(|day| {
            let row = rows.next_if(|row| row.day == day).unwrap_or_default();
            let status = if row.under_review || (day >= created && day < coverage_start) {
                DayStatus::UnderReview
            } else if day < traffic.closed_before {
                DayStatus::Final
            } else {
                DayStatus::Provisional
            };
            if row.downloaded_bytes > MAX_SAFE_INTEGER || row.requests > MAX_SAFE_INTEGER {
                return Err(Code::InternalError);
            }
            Ok(UsageDay {
                day: wire_day(day)?,
                status,
                peak_stored_bytes: 0,
                uploaded_bytes: 0,
                downloaded_bytes: row.downloaded_bytes,
                requests_approx: row.requests,
            })
        })
        .collect::<Result<Vec<_>, Code>>()?;
    let next = if last < today {
        Some(
            DayPosition {
                day: wire_day(last)?,
            }
            .encode(),
        )
    } else {
        None
    };
    Ok(Page { items, next })
}

pub(super) async fn downloads(
    meter: &dyn Meter,
    tenant: &str,
    now: UnixMs,
) -> Result<Downloads, Code> {
    let today = utc_day(now);
    let (_, _, date) = civil_from_days(today);
    let first = today - i64::from(date - 1);
    let used_bytes = meter
        .read(tenant, first, today)
        .await?
        .rows
        .into_iter()
        .try_fold(0_u64, |sum, row| {
            sum.checked_add(row.downloaded_bytes)?
                .checked_add(row.late_downloaded_bytes)
        })
        .filter(|total| *total <= MAX_SAFE_INTEGER)
        .ok_or(Code::InternalError)?;
    Ok(Downloads {
        period_start_ms: u64::try_from(first * DAY_MS).map_err(|_| Code::InternalError)?,
        allowance_bytes: None,
        used_bytes,
    })
}
