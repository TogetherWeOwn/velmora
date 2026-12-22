//! The recovery copy after a plan was replaced: what a catalogue rebuilt
//! from the records of the other store alone has and reads.

use velmora_bridge::config::Maintenance;
use velmora_bridge::copy::{plan_hint, Copier, PASS_INTERVAL_MS, WALK_INTERVAL_MS};
use velmora_bridge::remote::{
    md5_hex, HttpRequest, HttpResponse, HttpSend, RemoteConfig, S3Remote, TransportError,
};
use velmora_bridge::testkit::FakeJobs;

use super::records::{dead_under, layouts, Under};
use super::*;

const PREFIX: &str = "drill-1/";

/// The other store, in memory.
#[derive(Default)]
struct OffSite(RefCell<Records>);

impl HttpSend for &OffSite {
    async fn send(
        &self,
        request: &HttpRequest,
    ) -> std::result::Result<HttpResponse, TransportError> {
        let target = request.url.strip_prefix("https://e2.test/records").unwrap();
        let (status, headers, body) = match (request.method, target.split_once('?')) {
            ("GET", Some((_, query))) => (200, vec![], self.list(query).into_bytes()),
            ("PUT", None) => {
                let name = target[1..].strip_prefix(PREFIX).unwrap().to_owned();
                self.0.borrow_mut().insert(name, request.body.clone());
                (200, vec![], vec![])
            }
            ("HEAD", None) => match self
                .0
                .borrow()
                .get(target[1..].strip_prefix(PREFIX).unwrap())
            {
                None => (404, vec![], vec![]),
                Some(bytes) => {
                    let etag = format!("\"{}\"", md5_hex(bytes));
                    let size = bytes.len().to_string();
                    let fields = [("content-length", size), ("etag", etag)];
                    (200, fields.map(|(k, v)| (k.into(), v)).into(), vec![])
                }
            },
            other => panic!("{other:?} sent to the recovery store"),
        };
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn pause(&self, _: u64) {}
}

impl OffSite {
    fn list(&self, query: &str) -> String {
        let field = |name: &str| {
            let mut fields = query.split('&').filter_map(|f| f.split_once('='));
            let found = fields.find(|(k, _)| *k == name)?.1;
            Some(found.replace("%2F", "/").replace("%60", "`"))
        };
        let own = |name: &str| field(name).map(|v| v.strip_prefix(PREFIX).unwrap().to_owned());
        let (prefix, after) = (
            own("prefix").unwrap(),
            own("start-after").unwrap_or_default(),
        );
        let most: usize = field("max-keys").unwrap().parse().unwrap();
        let records = self.0.borrow();
        let listed = records
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && **k > after);
        let listed: Vec<_> = listed.collect();
        assert!(listed.len() <= most, "one page is enough here");
        let rows = listed.into_iter().map(|(name, bytes)| {
            let (md5, size) = (md5_hex(bytes), bytes.len());
            format!("<Contents><Key>{PREFIX}{name}</Key><ETag>&quot;{md5}&quot;</ETag><Size>{size}</Size></Contents>")
        });
        let rows: String = rows.collect();
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{rows}</ListBucketResult>")
    }

    fn records(&self) -> Records {
        self.0.borrow().clone()
    }

    /// Runs `job` of the recovery copy and the ones it sends, all to their
    /// end. The records that were sent.
    async fn run(&self, r: &Relayed, job: Job) -> u64 {
        let vars = |name: &str| {
            let value = match name {
                "RECOVERY_COPY" => "on",
                "E2_ENDPOINT" => "https://e2.test",
                "E2_REGION" => "us-west-1",
                "E2_BUCKET" => "records",
                "RECOVERY_PREFIX" => PREFIX,
                "E2_ACCESS_KEY" => "AKTESTTESTTESTTEST00",
                "E2_SECRET_KEY" => "synthetic-secret-for-a-test-only-0000000",
                _ => return None,
            };
            Some(value.to_owned())
        };
        let remote = S3Remote::new(RemoteConfig::from_vars(vars).unwrap().unwrap(), self);
        let (b, jobs) = (r.w.bridge(), FakeJobs::new());
        let copier = Copier {
            safety: &b.safety.inner,
            kek: &b.kek,
            clock: &b.clock,
            remote: &remote,
            maintenance: Maintenance::Off,
        };
        let (mut next, mut copied) = (Some(job), 0);
        while let Some(job) = next {
            let Job::RecoveryCopy { pass, cursor, .. } = job else {
                panic!("{job:?}");
            };
            let (outcome, counts, why) = copier.run_job(&jobs, pass, &cursor).await;
            assert_eq!((outcome, why), (JobOutcome::Ack, None));
            let counts = counts.unwrap();
            assert!(
                counts.clean() && counts.source_unreadable == 0,
                "{counts:?}"
            );
            copied += counts.copied;
            next = jobs.take().pop().map(|sent| sent.job);
        }
        copied
    }

    async fn pass(&self, r: &Relayed) -> u64 {
        let job = Job::RecoveryCopy {
            v: JOB_VERSION,
            pass: r.w.bridge().clock.now(),
            cursor: String::new(),
        };
        self.run(r, job).await
    }
}

/// The hint of the row's `post` job.
fn hint(r: &Relayed, o: &Obj) -> Job {
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: o.extent.clone(),
        generation: o.generation.clone(),
        stage: OutboxStage::Post,
    };
    let now = r.w.bridge().clock.now();
    plan_hint(&job, &JobOutcome::Ack, now).unwrap()
}

/// An object whose records are all in the copy, with a loss that needs a
/// fresh plan. `both`: its plan is on record in both layouts, as after the
/// setting was changed between two of its `post` jobs.
async fn copied([stored, now]: &Under, both: bool, seed: u8) -> (Relayed, Obj, OffSite) {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    cfg_mut(&mut r.w).records = stored.clone();
    let o = r.uploaded("a", seed).await;
    if both {
        let other = Layout::all().into_iter().find(|l| l != stored);
        cfg_mut(&mut r.w).records = other.unwrap();
        r.w.run(&o, OutboxStage::Post).await;
        r.change("UPDATE outbox SET stage = 'post', next_at = 0, lease_until = NULL");
        cfg_mut(&mut r.w).records = stored.clone();
    }
    r.release(&o).await;
    let plans = Layout::all().map(|l| r.records().contains_key(&l.article_key(&o.extent)));
    assert_eq!(plans.iter().filter(|p| **p).count(), 1 + usize::from(both));
    r.lose_on_beta(std::slice::from_ref(&o)).await;
    cfg_mut(&mut r.w).records = now.clone();
    let store = OffSite::default();
    store.pass(&r).await;
    (r, o, store)
}

/// Every network loses the articles `old`.
async fn gone(r: &Relayed, old: &[String]) {
    for server in &r.w.servers {
        for id in old {
            server.hide(id).await;
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_delivered_hint_brings_a_replaced_plan_to_the_copy_in_every_layout() {
    for under in layouts() {
        for both in [false, true] {
            let case = format!("{under:?}, both on record: {both}");
            let (r, o, store) = copied(&under, both, 240).await;
            let (old, all) = (ids(&r.w.plan(&o).await), ids(&r.w.all_articles(&o).await));
            let before = r.restored(&store.records(), &o).await;
            assert_eq!(before, (old.clone(), true), "{case}");
            r.replaced(&o).await;
            let fresh = ids(&r.w.plan(&o).await);
            let sent = hint(&r, &o);
            gone(&r, &all).await;
            let before = r.restored(&store.records(), &o).await;
            assert_eq!(before, (old, false), "{case}");

            store.run(&r, sent.clone()).await;
            let after = r.restored(&store.records(), &o).await;
            assert_eq!(after, (fresh.clone(), true), "{case}");
            assert_eq!(store.run(&r, sent).await, 0, "{case}: it is there");
            assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
            r.recovers(&o, &fresh, &case).await;
        }
    }
}

/// No pass of the copy sends the plan again before the walk of the next day.
#[tokio::test(flavor = "current_thread")]
async fn a_lost_hint_leaves_a_replaced_plan_to_the_walk() {
    for under in layouts() {
        let case = format!("{under:?}");
        let (r, o, store) = copied(&under, true, 241).await;
        let (old, all) = (ids(&r.w.plan(&o).await), ids(&r.w.all_articles(&o).await));
        let walked = r.w.bridge().clock.now();
        r.replaced(&o).await;
        let fresh = ids(&r.w.plan(&o).await);
        assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
        gone(&r, &all).await;
        let clock = &r.w.bridge().clock;
        let last = WALK_INTERVAL_MS / PASS_INTERVAL_MS;
        assert!(clock.now().0 < walked.0 + WALK_INTERVAL_MS, "{case}");
        for pass in 1..last {
            clock.set(UnixMs(walked.0 + pass * PASS_INTERVAL_MS));
            assert_eq!(store.pass(&r).await, 0, "{case}: pass {pass}");
        }
        let before = r.restored(&store.records(), &o).await;
        assert_eq!(before, (old, false), "{case}");
        clock.set(UnixMs(walked.0 + WALK_INTERVAL_MS));
        store.pass(&r).await;
        let after = r.restored(&store.records(), &o).await;
        assert_eq!(after, (fresh.clone(), true), "{case}");
        assert_eq!(store.run(&r, hint(&r, &o)).await, 0, "{case}");
        r.recovers(&o, &fresh, &case).await;
    }
}

/// An undo sends no hint. The copy has the plan that was undone until the
/// walk, and the object reads back through either.
#[tokio::test(flavor = "current_thread")]
async fn a_replacement_that_is_taken_back_reads_from_the_copy_all_the_way() {
    for under in layouts() {
        let case = format!("{under:?}");
        let (mut r, o) = dead_under(&under, 242).await;
        let store = OffSite::default();
        store.pass(&r).await;
        let old = ids(&r.w.plan(&o).await);
        let target = [r.target(&o).await];
        assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
        r.replaced(&o).await;
        let fresh = ids(&r.w.plan(&o).await);
        store.run(&r, hint(&r, &o)).await;
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (fresh.clone(), true), "{case}: live");

        let undo = [r.live(&o).await];
        r.switch(&[]);
        assert_eq!(r.admin("undo", &undo).await, ["undone"], "{case}");
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (fresh.clone(), true), "{case}: undone");
        r.w.advance_secs(DAY_SECS);
        store.pass(&r).await;
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (old, true), "{case}: undone, and walked");

        r.switch(&[("SCRUB_REPLAN_RECOVERY", "1")]);
        assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
        r.replaced(&o).await;
        assert_eq!(ids(&r.w.plan(&o).await), fresh, "{case}");
        store.run(&r, hint(&r, &o)).await;
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (fresh, true), "{case}: live again");
    }
}
