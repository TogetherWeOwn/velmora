use super::*;
use crate::sql::SqlCatalog;
use crate::testkit::{FixedClock, RusqliteSql};
use crate::types::{ArticleState, ExtentId};
use std::rc::Rc;

fn provider(id: &str) -> ProviderConfig {
    serde_json::from_value(serde_json::json!({
        "id": id, "host": "fixture.invalid", "port": 563, "tls": true,
        "user": "fixture", "pass": "fixture", "backbone": "fixture",
        "post": false, "read": true, "max_conns": 1,
        "pool": "shared", "pool_max_conns": 1,
    }))
    .unwrap()
}

struct Dial {
    clock: FixedClock,
    delays: Vec<u32>,
    calls: Cell<usize>,
    reads: Rc<Cell<usize>>,
}

impl Dial {
    fn new(delays: Vec<u32>) -> Self {
        Self {
            clock: FixedClock::new(UnixMs(1_800_000_000_000)),
            delays,
            calls: Cell::new(0),
            reads: Default::default(),
        }
    }
}

struct Socket(Rc<Cell<usize>>);

impl NntpConnector for Dial {
    type Session = Socket;
    async fn connect(&self, _: &ProviderConfig, _: &Permit) -> Result<Socket> {
        let n = self.calls.get();
        self.calls.set(n + 1);
        self.clock.advance_secs(self.delays[n]);
        Ok(Socket(self.reads.clone()))
    }
}

impl NntpSession for Socket {
    async fn post(&mut self, _: &str, _: &[u8]) -> Result<velmora::nntp::PostOutcome> {
        unreachable!()
    }
    async fn stat(&mut self, _: &str) -> Result<bool> {
        self.0.set(self.0.get() + 1);
        Ok(true)
    }
    async fn body(&mut self, _: &str, _: &mut Vec<u8>) -> Result<BodyOutcome> {
        self.0.set(self.0.get() + 1);
        Ok(BodyOutcome::Missing)
    }
    async fn quit(self) {}
}

async fn check_connect(batch: bool) {
    let p = provider("one");
    let catalog = SqlCatalog::new(RusqliteSql::with_schema().unwrap());
    catalog
        .seed_permits(std::slice::from_ref(&p))
        .await
        .unwrap();
    let row = ArticleRow {
        extent_id: ExtentId::new("0123456789abcdef0123456789abcdef"),
        idx: 0,
        message_id: "one@fixture".into(),
        newsgroup: "group".into(),
        headers: vec![],
        cipher_offset: 0,
        cipher_len: 1,
        payload_sha256: [0; 32],
        yenc_name: None,
        state: ArticleState::Posted,
        provider_id: None,
        posted_at: None,
        reposted_at: None,
    };
    let ttl = PermitClass::Read.permit_secs();
    // At lease_until == now SQL still accepts renewal, but keep discards
    // the socket. The second connect consumes a full read call.
    for (delays, renewals, success) in [
        (vec![0], 1, true),
        (vec![ttl, PermitClass::Read.call_secs()], 3, true),
        (vec![ttl; MAX_READ_RECONNECTS as usize + 1], 4, false),
    ] {
        let dial = Dial::new(delays);
        let mut s =
            ProviderSession::open(&catalog, &dial, &dial.clock, &p, PermitClass::Read, "get")
                .await
                .unwrap()
                .unwrap();
        let changes = || catalog.sql.with_conn(|db| db.total_changes());
        let before = changes();
        let result = if batch {
            ask_together(&mut s, None, &[&row], None)
                .await
                .map(|answers| assert!(answers.is_some()))
        } else {
            s.keep(None).await.unwrap();
            read_one(&mut s, None, &row, Ask::Body, &mut vec![], &mut 0)
                .await
                .map(|_| ())
        };
        if success {
            result.unwrap();
            assert_eq!(s.held_from, dial.clock.now());
        } else {
            assert!(matches!(result, Err(Stop::NoPermit)));
        }
        assert_eq!(dial.calls.get(), dial.delays.len());
        assert_eq!(dial.reads.get(), usize::from(success));
        assert_eq!(changes() - before, renewals);
        s.close().await;
    }
}

#[tokio::test]
async fn read_one_checks_each_replacement() {
    check_connect(false).await;
}

#[tokio::test]
async fn ask_together_checks_each_replacement() {
    check_connect(true).await;
}

type Reader<'a> = ColdReader<'a, SqlCatalog<RusqliteSql>, Dial, FixedClock>;

fn reader<'a>(
    catalog: &'a SqlCatalog<RusqliteSql>,
    dial: &'a Dial,
    providers: &'a [ProviderConfig],
    mode: &str,
) -> Reader<'a> {
    ColdReader {
        catalog,
        nntp: dial,
        clock: &dial.clock,
        providers,
        timer: Some(Rc::new(|_| Box::pin(core::future::ready(())))),
        sockets: 2,
        holder: mode.into(),
        sessions: vec![],
        replacements: 0,
        stats: Default::default(),
        drill: mode != "get",
        shunned: vec![],
        room: Rc::new(ByteBudget::new(0)),
        reserve: None,
        lacked: 0,
        background: mode == "scrub",
    }
}

#[tokio::test]
async fn lost_and_idle_sessions_reopen_the_pool() {
    for mode in ["get", "drill", "scrub"] {
        let catalog = SqlCatalog::new(RusqliteSql::with_schema().unwrap());
        let mut other = provider("other");
        other.pool = None;
        let providers = [provider("held"), provider("waiting"), other];
        let order = [&providers[0], &providers[1], &providers[2]];
        let dial = Dial::new(vec![0; 4]);
        let mut r = reader(&catalog, &dial, &providers, mode);
        let class = if r.background {
            PermitClass::Background
        } else {
            PermitClass::Read
        };
        for closing in [true, false] {
            let held = ProviderSession::open(&catalog, &dial, &dial.clock, order[0], class, mode)
                .await
                .unwrap()
                .unwrap();
            r.sessions.push(held);
            let idle = (class.permit_secs() - QUIT_SECS - READ_SLACK_SECS) * 1000;
            assert_eq!(r.idle_ms(), Some(idle));
            let mut full = [true, true, false];
            if closing {
                let other =
                    ProviderSession::open(&catalog, &dial, &dial.clock, order[2], class, mode)
                        .await
                        .unwrap()
                        .unwrap();
                dial.clock.advance_secs(class.permit_secs() + 1);
                r.close_rest(vec![other], &order, &mut full).await;
            } else {
                r.wait_with_pool(
                    async {
                        dial.clock.advance_ms(i64::from(idle));
                    },
                    &order,
                    &mut full,
                )
                .await;
            }
            assert!(r.sessions.is_empty());
            assert_eq!(full, [false; 3], "{mode}, closing={closing}");
            r.staff(
                &order,
                &[0, 1, 0],
                &mut [None; 3],
                &mut full,
                &mut [],
                dial.clock.now(),
            )
            .await
            .unwrap();
            assert_eq!(r.held(order[1]), 1);
            r.hang_up().await;
        }
    }
}

#[tokio::test]
async fn only_a_catalogue_answer_spends_the_fallback() {
    for mode in ["get", "drill", "scrub"] {
        for transient in [true, false] {
            let catalog = Rc::new(SqlCatalog::new(RusqliteSql::with_schema().unwrap()));
            let providers = [provider("fallback")];
            catalog.seed_permits(&providers).await.unwrap();
            catalog.sql.with_conn(|db| {
                db.execute_batch(
                    "CREATE TRIGGER fail_take BEFORE UPDATE OF token ON provider_permits
                     BEGIN SELECT RAISE(ABORT, 'busy'); END",
                )
                .unwrap()
            });
            let dial = Dial::new(vec![0]);
            let mut r = reader(&catalog, &dial, &providers, mode);
            let pauses = Rc::new(Cell::new(0));
            r.timer = Some(Rc::new({
                let catalog = catalog.clone();
                let pauses = pauses.clone();
                move |_| {
                    pauses.set(pauses.get() + 1);
                    if transient {
                        catalog
                            .sql
                            .with_conn(|db| db.execute_batch("DROP TRIGGER fail_take").unwrap());
                    }
                    Box::pin(core::future::ready(()))
                }
            }));
            let mut retry = [SlotRetry::Pending];
            let result = r
                .staff(
                    &[&providers[0]],
                    &[1],
                    &mut [None],
                    &mut [false],
                    &mut retry,
                    dial.clock.now(),
                )
                .await;
            if transient {
                result.unwrap();
                assert_eq!(pauses.get(), 1);
                assert_eq!(r.held(&providers[0]), 1);
                assert!(retry[0] == SlotRetry::Spent);
            } else {
                assert!(result.is_err());
                assert_eq!(pauses.get(), PERMIT_TRIES - 1);
                assert!(retry[0] == SlotRetry::Pending);
            }
            r.close().await;
        }
    }
}
