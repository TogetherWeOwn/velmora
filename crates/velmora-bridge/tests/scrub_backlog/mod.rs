//! A routine backlog of several days, with due loss confirmations behind
//! it: what the scrub reaches in a run, and how much it gets through.

use velmora_bridge::testkit::Delays;

use super::*;

mod capacity;
mod confirmations;
mod share;

const HOUR_MS: i64 = 3_600_000;
const NEVER: i64 = velmora_bridge::scrub::NEVER_MS;
/// Overdue pieces: far more than the runs of a test get to.
const BACKLOG: usize = 600;

/// Which copies of a clone are due, and since when.
#[derive(Clone, Copy)]
struct Due {
    backbone: &'static str,
    due_ms: i64,
    /// The first sighting of a loss, by the kind of check that is due.
    loss_ms: Option<i64>,
    full: bool,
}

fn presence(backbone: &'static str, due_ms: i64) -> Due {
    Due {
        backbone,
        due_ms,
        loss_ms: None,
        full: false,
    }
}

fn confirmation(backbone: &'static str, due_ms: i64) -> Due {
    Due {
        loss_ms: Some(due_ms - HOUR_MS),
        ..presence(backbone, due_ms)
    }
}

impl World {
    fn now_ms(&self) -> i64 {
        self.bridge().clock.now().0
    }

    /// A released extent to clone, enrolled and not due.
    async fn original(&self, key: &str, seed: u8) -> Obj {
        let o = self.released_unenrolled(key, seed).await;
        self.scrub().await;
        self.bridge().catalog.pack_plans(100).await.unwrap();
        o
    }

    async fn columns(&self, table: &str) -> Vec<String> {
        let db = &self.bridge().catalog.sql.inner;
        let sql = db.fixture(
            "SELECT name FROM pragma_table_info(?1)",
            "SELECT column_name FROM information_schema.columns \
             WHERE table_name = ?1 AND table_schema = current_schema()",
        );
        let rows = db
            .fixture_query(sql, &[SqlValue::Text(table.into())])
            .await
            .unwrap();
        rows.into_iter()
            .map(|row| match &row[..] {
                [SqlValue::Text(name)] => name.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    /// `n` live released extents with the articles of `of`. Clone `i` is
    /// due `i * step_ms` after each clock's deadline.
    async fn clones(
        &self,
        of: &Obj,
        prefix: &str,
        (n, step_ms): (usize, i64),
        clocks: &[Due],
    ) -> Vec<Obj> {
        let db = &self.bridge().catalog.sql.inner;
        let source = of.extent.as_str();
        let first_seq = 1 + self.rig.count("generation_extents");
        let stored = self.bridge().catalog.stored_plan(&of.extent).await.unwrap();
        let last = stored.rows.last().unwrap();
        let size = last.cipher_offset + last.cipher_len;
        let ids: Vec<ExtentId> = (0..n)
            .map(|x| ExtentId::new(format!("{prefix}-{x:06}")))
            .collect();
        // A packed plan is bound to its extent's id.
        let rows: Vec<String> = ids
            .iter()
            .enumerate()
            .map(|(x, id)| {
                let mut articles = stored.rows.clone();
                for row in &mut articles {
                    row.extent_id = id.clone();
                }
                let plan = velmora_bridge::plan::pack_explicit(id, size, &articles).unwrap();
                let plan = hex(&plan);
                let sqlite = format!("X'{plan}'");
                let postgres = format!("decode('{plan}', 'hex')");
                format!(
                    "({x}, '{}', {})",
                    id.as_str(),
                    db.fixture(&sqlite, &postgres)
                )
            })
            .collect();
        let with = format!("WITH n(x, id, plan) AS (VALUES {})", rows.join(","));
        let mut script = String::new();
        for table in ["extents", "outbox"] {
            let columns: Vec<String> = self
                .columns(table)
                .await
                .into_iter()
                .filter(|c| table == "extents" || c != "seq")
                .collect();
            let values: Vec<String> = columns
                .iter()
                .map(|c| match c.as_str() {
                    "id" | "extent_id" => "n.id".to_owned(),
                    "plan" => "n.plan".to_owned(),
                    "seq" => format!("{first_seq} + n.x"),
                    other => format!("e.{other}"),
                })
                .collect();
            let key = if table == "extents" {
                "id"
            } else {
                "extent_id"
            };
            script.push_str(&format!(
                "{with} INSERT INTO {table}({}) SELECT {} FROM {table} e CROSS JOIN n \
                 WHERE e.{key} = '{source}';\n",
                columns.join(","),
                values.join(","),
            ));
        }
        let mut backbones = vec!["alpha", "beta"];
        backbones.extend(clocks.iter().map(|c| c.backbone));
        backbones.sort_unstable();
        backbones.dedup();
        for backbone in backbones {
            let clock = |full: bool| {
                let mut clocks = clocks.iter();
                clocks.find(|c| c.backbone == backbone && c.full == full)
            };
            let due = |full: bool| match clock(full) {
                Some(c) => format!("{} + n.x * {step_ms}", c.due_ms),
                None => NEVER.to_string(),
            };
            let loss = |full: bool| match clock(full).and_then(|c| c.loss_ms) {
                Some(at) => at.to_string(),
                None => "NULL".to_owned(),
            };
            let (stat, full) = (due(false), due(true));
            script.push_str(&format!(
                "{with} \
                 INSERT INTO scrub_copies(extent_id, backbone, stat_at, full_at, stat_phase_at, \
                   full_phase_at, stat_loss_at, full_loss_at, posted_at) \
                 SELECT n.id, '{backbone}', {stat}, {full}, {stat}, {full}, {}, {}, 1 FROM n;\n",
                loss(false),
                loss(true),
            ));
        }
        db.fixture_script(&script).unwrap();
        ids.into_iter()
            .map(|extent| Obj {
                extent,
                generation: of.generation.clone(),
                plain: Vec::new(),
            })
            .collect()
    }

    /// The routine backlog: every piece due on both networks at once, the
    /// oldest four days ago.
    async fn backlog(&self, of: &Obj) -> Vec<Obj> {
        let oldest = self.now_ms() - 96 * HOUR_MS;
        let step = 90 * HOUR_MS / BACKLOG as i64;
        self.clones(
            of,
            "due",
            (BACKLOG, step),
            &[presence("alpha", oldest), presence("beta", oldest)],
        )
        .await
    }

    async fn results(&self, objs: &[Obj]) -> Vec<String> {
        let mut out = Vec::new();
        for o in objs {
            out.push(self.result(o).await);
        }
        out
    }

    async fn loss_at(&self, o: &Obj, backbone: &str) -> Option<i64> {
        self.scalar(
            &format!(
                "SELECT COALESCE(stat_loss_at, full_loss_at) FROM scrub_copies \
                 WHERE extent_id = ?1 AND backbone = '{backbone}'"
            ),
            &o.extent,
        )
        .await
        .parse()
        .ok()
    }
}

/// The scrub as the issue describes it: presence checks alone on a
/// schedule, 90 days apart, a run every five minutes.
async fn backlog_world(tune: impl FnOnce(&mut velmora_bridge::config::BridgeConfig)) -> World {
    world_with(|cfg| {
        cfg.scrub.interval_days = 90;
        cfg.scrub.full_interval_days = None;
        tune(cfg);
    })
    .await
}
