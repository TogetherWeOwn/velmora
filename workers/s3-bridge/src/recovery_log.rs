//! Short-lived, best-effort telemetry; never a copy checkpoint.
use velmora_bridge::audit::AuditCounts;
use velmora_bridge::copy::{JobReport, StepError};
use velmora_bridge::remote::Problem;
use velmora_bridge::{JobOutcome, Result, Sql, SqlValue, UnixMs};

const INSERT: &str =
    "INSERT INTO recovery_copy_log (at, kind, pass, swept, problems, checked, detail)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
const PRUNE: &str = include_str!("recovery_log_prune.sql");
const PRUNE_PG: &str = include_str!("recovery_log_prune_pg.sql");
const RETENTION_MS: i64 = 7 * 24 * 3_600_000;

fn skip_frozen(db: &impl Sql, operation: &'static str) -> bool {
    if !db.is_frozen() {
        return false;
    }
    #[cfg(target_arch = "wasm32")]
    worker::console_log!("recovery copy: {operation} telemetry skipped; catalogue is frozen");
    #[cfg(not(target_arch = "wasm32"))]
    let _ = operation;
    true
}

pub struct Log {
    pub at: UnixMs,
    pub pass: UnixMs,
    pub destination: Option<String>,
    pub first: Option<Problem>,
}

impl Log {
    pub fn config_refused(pass: UnixMs, at: UnixMs) -> Self {
        Self {
            at,
            pass,
            destination: None,
            first: Some(Problem {
                operation: "config",
                kind: "config_error",
                status: None,
                code: None,
            }),
        }
    }

    fn detail(&self, counts: serde_json::Value) -> serde_json::Value {
        let first = self.first.map(|p| {
            serde_json::json!({
                "op": p.operation, "kind": p.kind, "status": p.status, "code": p.code,
            })
        });
        serde_json::json!({ "destination": self.destination, "counts": counts, "first": first })
    }

    async fn insert(
        &self,
        db: &impl Sql,
        kind: &'static str,
        swept: bool,
        problems: u64,
        checked: u64,
        detail: serde_json::Value,
    ) -> Result<()> {
        db.exec(
            INSERT,
            &[
                SqlValue::Int(self.at.0),
                SqlValue::Text(kind.into()),
                SqlValue::Int(self.pass.0),
                SqlValue::Int(swept.into()),
                SqlValue::Int(problems as i64),
                SqlValue::Int(checked as i64),
                SqlValue::Text(detail.to_string()),
            ],
        )
        .await
        .map(|_| ())
    }

    pub async fn job(&self, db: &impl Sql, report: &JobReport, problems: u64) -> Result<()> {
        if self.pass.0 == 0 || skip_frozen(db, "job") {
            return Ok(());
        }
        let checked = report.counts.as_ref().map_or(0, |c| c.records);
        let mut detail = self.detail(serde_json::json!(report.counts));
        detail["timing"] = serde_json::json!(report.timing);
        let job = self
            .insert(db, "job", report.swept, problems, checked, detail)
            .await;
        if report.walk_ended {
            let walk = self
                .insert(
                    db,
                    "walk",
                    false,
                    0,
                    0,
                    self.detail(serde_json::Value::Null),
                )
                .await;
            return job.and(walk);
        }
        job
    }

    pub async fn audit(&self, db: &impl Sql, counts: &AuditCounts) -> Result<()> {
        if skip_frozen(db, "audit") {
            return Ok(());
        }
        self.insert(
            db,
            "audit",
            false,
            counts.problems(),
            counts.checked,
            self.detail(serde_json::json!(counts)),
        )
        .await
    }
}

pub fn source_problem(report: &JobReport) -> Option<Problem> {
    (report.error == Some(StepError::Source)).then_some(Problem {
        operation: "source",
        kind: "source_error",
        status: None,
        code: None,
    })
}

/// One cleanup attempt per pass interval even while copying is off or paused.
pub async fn prune_tick(db: &impl Sql, scheduled: UnixMs, now: UnixMs) -> Result<()> {
    if !velmora_bridge::copy::pass_due(scheduled) || skip_frozen(db, "prune") {
        return Ok(());
    }
    db.exec(
        db.dialect().pick(PRUNE, PRUNE_PG),
        &[SqlValue::Int(now.0 - RETENTION_MS)],
    )
    .await
    .map(|_| ())
}

/// Register best-effort persistence without taking a new queue decision.
pub fn complete_job(outcome: JobOutcome, persist: impl FnOnce()) -> JobOutcome {
    persist();
    outcome
}

#[cfg(test)]
#[path = "recovery_log_checks.rs"]
mod tests;
