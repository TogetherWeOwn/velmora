//! Offline ledger of the buffers cold restores hold, against the byte budget
//! that is charged for them (#526).
//!
//! The allocator below records every buffer of at least [`heap::LARGE`] bytes
//! with its owner, the GET it belongs to and the call site, and reads
//! `ByteBudget::in_use` at the same instant. Nothing here trusts the charge
//! code to say what is live. One case runs per process:
//!
//! `LIVE_BUFFERS_CASE=<name> LIVE_BUFFERS_OUT=<dir> cargo test -p velmora-bridge --test live_buffers`

mod nntp_support;
mod service_support;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::future::{select, Either, LocalBoxFuture};
use futures_util::stream::{self, StreamExt};
use heap::{Kind, Owner};
use nntp_support::{TcpConnector, PASS, T0, USER};
use service_support::{config, path, rig_with_budget_selected, Jobs, Signer};
use sha2::{Digest, Sha256};
use velmora_bridge::config::ColdFill;
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::recovery::Unpublished;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestKek;
use velmora_bridge::*;
use velmora_test_nntp::{ServerConfig, TestNntpServer, UserConfig};

mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::backtrace::Backtrace;
    use std::cell::{Cell, RefCell};
    use std::ptr;
    use std::sync::atomic::{AtomicI64, AtomicU32, Ordering::Relaxed};
    use std::time::Instant;

    use velmora_bridge::ingress::ByteBudget;

    pub const LARGE: usize = 16 * 1024;
    const HEAD: usize = size_of::<Head>();
    const MAGIC: u32 = 0x0526_b0ff;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Owner {
        /// Threads nobody named.
        Other,
        /// The bridge and its adapters: what the Worker keeps in wasm memory.
        Bridge,
        /// This file's own bookkeeping.
        Fixture,
        /// The synthetic NNTP server.
        Server,
        /// The copy a store makes of a put, as the R2 binding does.
        Store,
        /// Plaintext handed to the client, whose charge has ended.
        Client,
    }
    pub const OWNERS: usize = 6;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        Alloc,
        Grow,
        Free,
        Hand,
        Poll,
    }

    #[repr(C, align(16))]
    struct Head {
        size: usize,
        magic: u32,
        id: u32,
        site: u32,
        get: u32,
        owner: Owner,
        large: bool,
    }

    #[derive(Clone, Debug)]
    pub struct Event {
        pub us: u64,
        pub kind: Kind,
        pub owner: Owner,
        pub id: u32,
        pub get: u32,
        pub site: u32,
        pub size: usize,
        pub old: usize,
        pub charged: u64,
        pub small: i64,
    }

    static LIVE: [[AtomicI64; 2]; OWNERS] = [const { [const { AtomicI64::new(0) }; 2] }; OWNERS];
    static NEXT: AtomicU32 = AtomicU32::new(1);

    thread_local! {
        static OWNER: Cell<Owner> = const { Cell::new(Owner::Other) };
        static GET: Cell<u32> = const { Cell::new(0) };
        static BUSY: Cell<bool> = const { Cell::new(false) };
        static BUDGET: Cell<*const ByteBudget> = const { Cell::new(ptr::null()) };
        static BEGAN: Cell<Option<Instant>> = const { Cell::new(None) };
        static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
        static SITES: RefCell<Vec<Backtrace>> = const { RefCell::new(Vec::new()) };
    }

    pub struct Ledger;

    struct Busy;
    impl Drop for Busy {
        fn drop(&mut self) {
            let _ = BUSY.try_with(|b| b.set(false));
        }
    }

    fn enter() -> Option<Busy> {
        match BUSY.try_with(|b| b.replace(true)) {
            Ok(false) => Some(Busy),
            _ => None,
        }
    }

    fn owner() -> Owner {
        match BUSY.try_with(Cell::get) {
            Ok(false) => OWNER.try_with(Cell::get).unwrap_or(Owner::Other),
            _ => Owner::Fixture,
        }
    }

    fn add(owner: Owner, large: bool, by: i64) {
        LIVE[owner as usize][usize::from(large)].fetch_add(by, Relaxed);
    }

    pub fn live(owner: Owner, large: bool) -> i64 {
        LIVE[owner as usize][usize::from(large)].load(Relaxed)
    }

    fn charged() -> u64 {
        let budget = BUDGET.with(Cell::get);
        // SAFETY: `watch` points this at a budget that outlives `settle`, on
        // this thread. `in_use` reads two cells and allocates nothing.
        unsafe { budget.as_ref() }.map_or(0, ByteBudget::in_use)
    }

    fn note(kind: Kind, head: &mut Head, old: usize) {
        let Some(began) = BEGAN.try_with(Cell::get).ok().flatten() else {
            return;
        };
        if matches!(head.owner, Owner::Other | Owner::Fixture | Owner::Server) {
            return;
        }
        let Some(_busy) = enter() else { return };
        if head.site == 0 && matches!(kind, Kind::Alloc | Kind::Grow) {
            head.id = NEXT.fetch_add(1, Relaxed);
            head.get = GET.with(Cell::get);
            head.site = SITES.with_borrow_mut(|sites| {
                sites.push(Backtrace::force_capture());
                sites.len() as u32
            });
        }
        EVENTS.with_borrow_mut(|events| {
            events.push(Event {
                us: began.elapsed().as_micros() as u64,
                kind,
                owner: head.owner,
                id: head.id,
                get: head.get,
                site: head.site,
                size: head.size,
                old,
                charged: charged(),
                small: live(Owner::Bridge, false),
            })
        });
    }

    fn shape(layout: Layout) -> (Layout, usize) {
        let align = layout.align().max(16);
        let lead = HEAD.next_multiple_of(align);
        // SAFETY: `align` is a power of two and no request here nears `isize::MAX`.
        let whole = unsafe { Layout::from_size_align_unchecked(layout.size() + lead, align) };
        (whole, lead)
    }

    /// # Safety
    /// `at` starts `lead` writable bytes in front of the caller's block.
    unsafe fn open(at: *mut u8, lead: usize, size: usize) -> *mut u8 {
        if at.is_null() {
            return at;
        }
        let block = at.add(lead);
        let head = &mut *block.sub(HEAD).cast::<Head>();
        *head = Head {
            size,
            magic: MAGIC,
            id: 0,
            site: 0,
            get: 0,
            owner: owner(),
            large: size >= LARGE,
        };
        add(head.owner, head.large, size as i64);
        if head.large {
            note(Kind::Alloc, head, 0);
        }
        block
    }

    // SAFETY: every block comes from the system allocator with room for the
    // header in front of it, and goes back with the layout it was made with.
    unsafe impl GlobalAlloc for Ledger {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let (whole, lead) = shape(layout);
            open(System.alloc(whole), lead, layout.size())
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let (whole, lead) = shape(layout);
            open(System.alloc_zeroed(whole), lead, layout.size())
        }
        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            let (whole, lead) = shape(layout);
            let head = &mut *block.sub(HEAD).cast::<Head>();
            add(head.owner, head.large, -(head.size as i64));
            if head.large {
                note(Kind::Free, head, head.size);
            }
            head.magic = 0;
            System.dealloc(block.sub(lead), whole)
        }
        unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            let (whole, lead) = shape(layout);
            let from = block.sub(lead);
            let at = System.realloc(from, whole, size + lead);
            if at.is_null() {
                return at;
            }
            let block = at.add(lead);
            let head = &mut *block.sub(HEAD).cast::<Head>();
            let (old, was) = (head.size, head.large);
            add(head.owner, was, -(old as i64));
            (head.size, head.large) = (size, size >= LARGE);
            add(head.owner, head.large, size as i64);
            match (was, head.large) {
                (_, true) => note(Kind::Grow, head, if was { old } else { 0 }),
                (true, false) => note(Kind::Free, head, old),
                (false, false) => {}
            }
            block
        }
    }

    /// Gives a byte buffer another owner without moving it.
    pub fn hand(bytes: &[u8], to: Owner) {
        if bytes.is_empty() {
            return;
        }
        // SAFETY: a `Vec<u8>` starts at its block, whose alignment is 1, so the
        // header is right in front of it. The magic says so.
        let head = unsafe { &mut *bytes.as_ptr().cast_mut().sub(HEAD).cast::<Head>() };
        assert_eq!(head.magic, MAGIC, "not the start of an owned buffer");
        add(head.owner, head.large, -(head.size as i64));
        head.owner = to;
        add(to, head.large, head.size as i64);
        if head.large {
            note(Kind::Hand, head, head.size);
        }
    }

    pub fn own_thread(owner: Owner) {
        OWNER.set(owner);
    }

    pub fn as_owner<R>(owner: Owner, f: impl FnOnce() -> R) -> R {
        let before = OWNER.replace(owner);
        let out = f();
        OWNER.set(before);
        out
    }

    pub fn get() -> u32 {
        GET.get()
    }

    pub fn swap_get(get: u32) -> u32 {
        GET.replace(get)
    }

    /// Charge and live bytes between two polls: what another task can see.
    pub fn sample() {
        let Some(began) = BEGAN.get() else { return };
        let Some(_busy) = enter() else { return };
        let charged = charged();
        EVENTS.with_borrow_mut(|events| {
            let last = events.last();
            if last.is_some_and(|e| e.kind == Kind::Poll && e.charged == charged) {
                return;
            }
            events.push(Event {
                us: began.elapsed().as_micros() as u64,
                kind: Kind::Poll,
                owner: Owner::Bridge,
                id: 0,
                get: GET.get(),
                site: 0,
                size: 0,
                old: 0,
                charged,
                small: live(Owner::Bridge, false),
            });
        });
    }

    pub fn watch(budget: &ByteBudget) {
        BUDGET.set(budget);
        BEGAN.set(Some(Instant::now()));
    }

    pub fn settle() -> (Vec<Event>, Vec<String>) {
        BEGAN.set(None);
        BUDGET.set(ptr::null());
        as_owner(Owner::Fixture, || {
            let sites = SITES.take();
            (
                EVENTS.take(),
                sites.iter().map(ToString::to_string).collect(),
            )
        })
    }
}

#[global_allocator]
static HEAP: heap::Ledger = heap::Ledger;

/// What a buffer is for, by the file and the function that asked for it. The
/// last column is whether its bytes are the object's. A boxed future or a
/// vector of futures is always `future`. The buffers of the PostgreSQL
/// connection outlive a restore because the connection does.
const CLASSES: &[(&str, &str, &str, bool)] = &[
    ("/velmora-bridge/src/fetch.rs", "new", "cipher", true),
    ("/velmora/src/rs.rs", "", "rebuilt", true),
    ("/velmora/src/transport.rs", "run", "wire", true),
    ("/velmora/src/transport.rs", "", "socket", false),
    ("/velmora/src/media.rs", "open_chunk", "scratch", true),
    ("/velmora-bridge/src/service/get.rs", "open", "plain", true),
    ("/tests/live_buffers.rs", "get", "readback", true),
    ("/tests/live_buffers.rs", "put", "store-copy", true),
    ("/vendor/tokio-postgres-0.7.18/", "", "catalogue", false),
];
/// The ledger's own functions, which are in front of every trace. The compiler
/// puts the allocator's entry points at `HEAP`, right behind `settle`.
const LEDGER: &[&str] = &["note", "open", "alloc", "alloc_zeroed", "realloc", "settle"];

struct Site {
    class: &'static str,
    frame: String,
}

/// Names a trace by source position: inlined frames have no usable names in a
/// build with line tables only, and the position is right in both.
#[derive(Default)]
struct Sources(HashMap<String, Vec<String>>);

impl Sources {
    fn function_at(&mut self, file: &str, line: usize) -> String {
        let text = self.0.entry(file.to_owned()).or_insert_with(|| {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            text.lines().map(str::to_owned).collect()
        });
        let head = text.iter().take(line).rev().find_map(|l| {
            let (before, name) = l.split_once("fn ")?;
            let words = ["pub", "pub(crate)", "async", "const", "unsafe"];
            before
                .split_whitespace()
                .all(|w| words.contains(&w))
                .then_some(name)
        });
        let name = head.unwrap_or("?").split(['(', '<']).next();
        name.unwrap_or("?").to_owned()
    }

    fn site_of(&mut self, trace: &str) -> Site {
        let here = std::env::current_dir().unwrap();
        let mut boxed = false;
        let mut ours: Vec<(String, String)> = Vec::new();
        for line in trace.lines() {
            let Some(at) = line.trim_start().strip_prefix("at ") else {
                boxed |= ours.is_empty() && line.contains("MaybeDone<");
                continue;
            };
            let mut parts = at.rsplitn(3, ':').skip(1);
            let number = parts.next().and_then(|n| n.parse().ok()).unwrap_or(0);
            let file = parts.next().unwrap_or("");
            let file = match file.strip_prefix("./") {
                Some(rest) => here.join(rest).to_string_lossy().into_owned(),
                None => file.to_owned(),
            };
            boxed |= ours.is_empty() && file.ends_with("/alloc/src/boxed.rs");
            if !file.contains("/crates/") && !file.contains("/vendor/") {
                continue;
            }
            let function = self.function_at(&file, number);
            let ledger = file.ends_with("/live_buffers.rs") && LEDGER.contains(&function.as_str());
            if !ledger {
                ours.push((file, function));
            }
        }
        let Some((file, function)) = ours.first() else {
            return Site {
                class: "other",
                frame: "?".into(),
            };
        };
        let class = CLASSES
            .iter()
            .find(|(of, name, ..)| file.contains(of) && (name.is_empty() || function == name));
        let class = match class {
            _ if boxed => "future",
            Some((.., "cipher", _)) if ours.iter().any(|(_, f)| f == "rebuild") => "parity",
            Some((_, _, class, _)) => class,
            None => "other",
        };
        let tail = file
            .rsplit_once("/crates/")
            .map_or(file.as_str(), |(_, tail)| tail);
        Site {
            class,
            frame: format!("{tail} {function}"),
        }
    }
}

fn is_payload(class: &str) -> bool {
    class == "parity" || CLASSES.iter().any(|c| c.2 == class && c.3)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Phase {
    /// The nth `BODY` of a GET was asked for.
    Body(u32),
    /// The cache write was sent.
    Put,
    /// The read back from the cache has its buffer.
    Readback,
    /// The response is there and the client has not read it.
    Unread,
    /// The client took the first piece.
    FirstPiece,
}

#[derive(Default)]
struct Trips {
    armed: RefCell<HashMap<u32, Phase>>,
    bodies: RefCell<HashMap<u32, u32>>,
    fired: RefCell<HashMap<u32, Rc<tokio::sync::Notify>>>,
}

impl Trips {
    fn arm(&self, get: u32, phase: Phase) -> Rc<tokio::sync::Notify> {
        let fired = Rc::new(tokio::sync::Notify::new());
        self.armed.borrow_mut().insert(get, phase);
        self.fired.borrow_mut().insert(get, Rc::clone(&fired));
        fired
    }

    fn hit(&self, phase: Phase) {
        heap::as_owner(Owner::Fixture, || {
            let get = heap::get();
            let phase = match phase {
                Phase::Body(_) => {
                    let mut bodies = self.bodies.borrow_mut();
                    let n = bodies.entry(get).or_default();
                    *n += 1;
                    Phase::Body(*n)
                }
                other => other,
            };
            if self.armed.borrow().get(&get) == Some(&phase) {
                self.armed.borrow_mut().remove(&get);
                self.fired.borrow()[&get].notify_one();
            }
        });
    }
}

/// Runs `inner` as GET `get` and samples the ledger after each poll.
struct Traced<T: 'static> {
    get: u32,
    inner: LocalBoxFuture<'static, T>,
}

impl<T: 'static> Future for Traced<T> {
    type Output = T;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let before = heap::swap_get(self.get);
        let polled = self.inner.as_mut().poll(cx);
        heap::sample();
        heap::swap_get(before);
        polled
    }
}

impl<T: 'static> Drop for Traced<T> {
    fn drop(&mut self) {
        let before = heap::swap_get(self.get);
        self.inner = Box::pin(std::future::pending());
        heap::sample();
        heap::swap_get(before);
    }
}

/// A store on disk that holds memory the way the Worker's R2 adapter does. A
/// put copies the bytes out and drops them (`Data::Bytes` into a
/// `Uint8Array`), and cannot be recalled once sent: the copy lives until the
/// store answers, whether or not anybody still waits. A get gives one buffer
/// of the range's length, filled while the caller waits.
struct R2Model {
    dir: PathBuf,
    blobs: Rc<RefCell<HashMap<String, PathBuf>>>,
    trips: Rc<Trips>,
    put_ms: u64,
    get_ms: u64,
}

impl R2Model {
    fn new(dir: PathBuf, trips: &Rc<Trips>, case: &Case) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        R2Model {
            dir,
            blobs: Rc::default(),
            trips: Rc::clone(trips),
            put_ms: case.put_ms,
            get_ms: case.get_ms,
        }
    }
}

fn no_blob(what: &'static str) -> BridgeError {
    BridgeError::Blob(what.into())
}

impl BlobStore for R2Model {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != *meta.cipher_sha256 {
            return Err(no_blob("model: put digest mismatch"));
        }
        let copy = heap::as_owner(Owner::Store, || bytes.clone());
        drop(bytes);
        let (done, answer) = tokio::sync::oneshot::channel();
        let (blobs, wait) = (Rc::clone(&self.blobs), self.put_ms);
        let (key, file) = (key.to_owned(), self.dir.join(key.replace('/', "_")));
        tokio::task::spawn_local(Traced {
            get: heap::get(),
            inner: Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                std::fs::write(&file, &copy).unwrap();
                drop(copy);
                blobs.borrow_mut().insert(key, file);
                let _ = done.send(());
            }),
        });
        self.trips.hit(Phase::Put);
        answer.await.map_err(|_| no_blob("model: put lost"))
    }

    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        let file = self.blobs.borrow().get(key).cloned();
        let Some(file) = file else {
            tokio::task::yield_now().await;
            return Ok(None);
        };
        let file = std::fs::File::open(file).unwrap();
        let size = file.metadata().unwrap().len();
        let (start, len) = span.map_or((0, size), |s| (s.start, s.len));
        if start + len > size {
            return Err(no_blob("model: range past end"));
        }
        let mut out = vec![0u8; len as usize];
        self.trips.hit(Phase::Readback);
        tokio::time::sleep(Duration::from_millis(self.get_ms)).await;
        file.read_exact_at(&mut out, start).unwrap();
        Ok(Some(out))
    }

    async fn head(&self, key: &str) -> Result<Option<u64>> {
        let file = self.blobs.borrow().get(key).cloned();
        Ok(file.map(|f| std::fs::metadata(f).unwrap().len()))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.blobs.borrow_mut().remove(key);
        Ok(())
    }

    async fn delete_record(&self, _: &Unpublished) -> Result<()> {
        Err(no_blob("model: a restore publishes nothing"))
    }

    async fn list(&self, _: &str, _: &str, _: u32) -> Result<Vec<String>> {
        Err(no_blob("model: a restore lists nothing"))
    }
}

struct WallClock(Instant);

impl Clock for WallClock {
    fn now(&self) -> UnixMs {
        T0.plus_ms(60_000 + self.0.elapsed().as_millis() as i64)
    }
}

type Catalogue = SqlCatalog<service_support::FailSql>;
type RestoreBridge = Bridge<Catalogue, R2Model, TcpConnector, Jobs, TestKek, WallClock>;

#[derive(Clone, Debug)]
struct Case {
    name: &'static str,
    extent: usize,
    extents: usize,
    objects: usize,
    /// GETs in flight.
    width: usize,
    /// `Reread` is the shipped default: a first cold read is served without a
    /// cache write. `Always` writes each to the cache and reads it back.
    fill: ColdFill,
    /// Restores everything once before the measurement, so it reads R2.
    warm: bool,
    /// Articles hidden per extent; the extents get parity.
    lost: usize,
    /// Every second GET is dropped here, and asked again at the end.
    cancel: Option<Phase>,
    /// `BODY` replies the server breaks off halfway.
    broken: usize,
    /// How long the client takes over each piece.
    client_ms: u64,
    put_ms: u64,
    get_ms: u64,
}

const MIB: usize = 1 << 20;
const BUCKET: &str = "bkt-live-buffers";
const SOCKETS: u32 = 8;
const CAPACITY: u64 = 48 * MIB as u64;
const JOB_CAPACITY: u64 = 90 * MIB as u64;
const SEED: u64 = 526;
/// Opening an extent decrypts one sealed chunk at a time into a buffer that no
/// charge covers. It is the only one, since opening never awaits.
const SCRATCH: i64 = 64 * 1024 + 16;

const BASE: Case = Case {
    name: "",
    extent: 16 * MIB,
    extents: 1,
    objects: 6,
    width: 6,
    fill: ColdFill::Always,
    warm: false,
    lost: 0,
    cancel: None,
    broken: 0,
    client_ms: 5,
    put_ms: 60,
    get_ms: 20,
};

fn cases() -> Vec<Case> {
    let four = Case {
        extent: 4 * MIB,
        objects: 12,
        ..BASE
    };
    let many = Case {
        extent: 4 * MIB,
        extents: 4,
        objects: 3,
        width: 3,
        ..BASE
    };
    let tiny = Case {
        extent: 64 * 1024,
        objects: 24,
        width: 8,
        ..BASE
    };
    let cancel = Case {
        objects: 4,
        width: 4,
        ..BASE
    };
    vec![
        Case {
            name: "fill-16m-serial",
            width: 1,
            ..BASE
        },
        Case {
            name: "fill-16m-parallel",
            ..BASE
        },
        Case {
            name: "fill-4m-serial",
            width: 1,
            ..four
        },
        Case {
            name: "fill-4m-parallel",
            ..four
        },
        Case {
            name: "fill-64k-serial",
            width: 1,
            ..tiny
        },
        Case {
            name: "fill-64k-parallel",
            ..tiny
        },
        Case {
            name: "body-4x4m-serial",
            width: 1,
            ..many
        },
        Case {
            name: "body-4x4m-parallel",
            ..many
        },
        Case {
            name: "first-16m-serial",
            fill: ColdFill::Reread,
            width: 1,
            ..BASE
        },
        Case {
            name: "first-16m-parallel",
            fill: ColdFill::Reread,
            ..BASE
        },
        Case {
            name: "first-4m-parallel",
            fill: ColdFill::Reread,
            ..four
        },
        Case {
            name: "warm-16m-serial",
            warm: true,
            width: 1,
            ..BASE
        },
        Case {
            name: "warm-16m-parallel",
            warm: true,
            ..BASE
        },
        Case {
            name: "rebuild-16m-serial",
            lost: 4,
            objects: 3,
            width: 1,
            ..BASE
        },
        Case {
            name: "rebuild-16m-parallel",
            lost: 4,
            objects: 3,
            width: 3,
            ..BASE
        },
        Case {
            name: "retry-16m-serial",
            broken: 30,
            width: 1,
            ..BASE
        },
        Case {
            name: "retry-16m-parallel",
            broken: 30,
            ..BASE
        },
        Case {
            name: "retry-4m-parallel",
            broken: 30,
            ..four
        },
        Case {
            name: "cancel-fetch",
            cancel: Some(Phase::Body(14)),
            ..cancel
        },
        Case {
            name: "cancel-put",
            cancel: Some(Phase::Put),
            ..cancel
        },
        Case {
            name: "cancel-readback",
            cancel: Some(Phase::Readback),
            ..cancel
        },
        Case {
            name: "cancel-unread",
            cancel: Some(Phase::Unread),
            ..cancel
        },
        Case {
            name: "cancel-body",
            cancel: Some(Phase::FirstPiece),
            objects: 4,
            width: 4,
            ..many
        },
        Case {
            name: "slow-client-4m",
            client_ms: 1_500,
            width: 12,
            ..four
        },
        Case {
            name: "slow-client-16m",
            client_ms: 3_000,
            ..BASE
        },
    ]
}

/// The bytes of one object: splitmix64 from the seed and the object's number.
fn content(object: usize, len: usize) -> Vec<u8> {
    let mut state = SEED << 32 | object as u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The server on a thread of its own, so that no byte of it is the bridge's.
fn serve() -> Arc<TestNntpServer> {
    let (up, started) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        heap::own_thread(Owner::Server);
        let mut cfg = ServerConfig::for_test();
        cfg.articles = Vec::new();
        cfg.missing_ids.clear();
        cfg.paced_bytes_per_sec = Some(24_000_000);
        cfg.users.insert(
            USER.to_string(),
            UserConfig {
                password: PASS.to_string(),
                max_connections: 256,
            },
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            up.send(Arc::new(TestNntpServer::spawn(cfg).await)).unwrap();
            std::future::pending::<()>().await;
        });
    });
    started.recv().unwrap()
}

fn provider(server: &TestNntpServer) -> ProviderConfig {
    serde_json::from_value(serde_json::json!({
        "id": "p0", "host": server.addr().ip().to_string(), "port": server.addr().port(),
        "tls": false, "user": USER, "pass": PASS, "backbone": "alpha",
        "post": true, "read": true, "max_conns": 200,
    }))
    .unwrap()
}

struct Object {
    key: String,
    len: usize,
    sha256: [u8; 32],
    extents: Vec<ExtentRow>,
}

struct World {
    bridge: Rc<RestoreBridge>,
    server: Arc<TestNntpServer>,
    signer: Signer,
    objects: Vec<Object>,
    trips: Rc<Trips>,
    client_ms: Cell<u64>,
}

async fn seeded(case: &Case, dir: PathBuf) -> World {
    let server = serve();
    let mut cfg = config(vec![provider(&server)]);
    cfg.max_extent_bytes = case.extent as u64;
    cfg.slice_bytes = case.extent as u64;
    cfg.max_put_bytes = (case.extent * case.extents) as u64;
    cfg.inflight_budget_bytes = CAPACITY;
    cfg.job_budget_bytes = JOB_CAPACITY;
    cfg.cold_sockets = SOCKETS;
    cfg.cold_fill = case.fill;
    cfg.packed_plans = true;
    cfg.parity = case.lost > 0;
    let rig = rig_with_budget_selected(TcpConnector::default(), cfg, ByteBudget::new(1 << 30));
    let catalog = &rig.bridge.catalog;
    catalog
        .seed_permits(&rig.bridge.cfg.providers)
        .await
        .unwrap();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let mut objects = Vec::new();
    for n in 0..case.objects {
        let key = format!("object-{n:02}");
        let bytes = content(n, case.extent * case.extents);
        rig.put(&signer, BUCKET, &key, &bytes).await.expect(200);
        let (generation, extents) = rig.live(&bucket, &key).await.unwrap();
        assert_eq!(extents.len(), case.extents);
        for extent in &extents {
            let now = rig.now();
            let lease = catalog
                .claim(
                    &extent.id,
                    &generation.id,
                    OutboxStage::Post,
                    "fixture",
                    now,
                )
                .await
                .unwrap()
                .expect("a posting obligation");
            let job = catalog
                .job_extent(&extent.id, &generation.id)
                .await
                .unwrap();
            let posted = rig.bridge.post_stage(&lease, &job.unwrap()).await;
            assert_eq!(posted, JobOutcome::Ack);
            rig.bridge
                .safety
                .delete(&extent.id.safety_key())
                .await
                .unwrap();
            let released = catalog.sql.inner.fixture_query_now(
                "UPDATE extents SET safety_state = 'released', \
                   release_evidence = '[{\"backbone\":\"alpha\",\"kind\":\"body\",\"plan_rev\":' \
                     || plan_rev || '}]' \
                 WHERE id = ?1 RETURNING 1",
                &[SqlValue::Text(extent.id.as_str().into())],
            );
            assert_eq!(released.unwrap().len(), 1);
            let plan = catalog.stored_plan(&extent.id).await.unwrap();
            for row in plan.rows.iter().rev().take(case.lost) {
                server.hide(&format!("<{}>", row.message_id)).await;
            }
        }
        objects.push(Object {
            key,
            len: bytes.len(),
            sha256: Sha256::digest(&bytes).into(),
            extents,
        });
    }
    let trips = Rc::new(Trips::default());
    let Ok(bridge) = Rc::try_unwrap(rig.bridge) else {
        panic!("the rig alone holds the bridge")
    };
    let budget = ByteBudget::new(CAPACITY)
        .with_job_capacity(JOB_CAPACITY)
        .with_sleeper(Rc::new(|ms| {
            Box::pin(tokio::time::sleep(Duration::from_millis(u64::from(ms))))
        }))
        .with_spawner(Rc::new(|task| {
            tokio::task::spawn_local(Traced {
                get: heap::get(),
                inner: task,
            });
        }));
    let bridge = Rc::new(Bridge {
        safety: R2Model::new(dir.join("safety"), &trips, case),
        cache: R2Model::new(dir.join("cache"), &trips, case),
        catalog: bridge.catalog,
        nntp: bridge.nntp,
        jobs: bridge.jobs,
        kek: bridge.kek,
        clock: WallClock(Instant::now()),
        budget,
        cfg: bridge.cfg,
    });
    let bodies = Rc::clone(&trips);
    nntp_support::before_body(move |_, _| {
        bodies.hit(Phase::Body(0));
        None
    });
    World {
        bridge,
        server,
        signer,
        objects,
        trips,
        client_ms: Cell::new(case.client_ms),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Whole,
    Cancelled,
    Refused(u16),
    Cut,
}

/// One restore as a client makes it: the bytes are hashed piece by piece, and
/// each piece is let go before the next is asked for.
async fn restore(world: Rc<World>, object: usize, stop: Option<Phase>) -> End {
    let want = &world.objects[object];
    let target = path(BUCKET, &want.key);
    let now = world.bridge.clock.now();
    let req = world
        .signer
        .sign(now, Method::Get, &target, &[], &[], Vec::new());
    let resp = Rc::clone(&world.bridge).handle(req.into_request()).await;
    if resp.status != 200 {
        return End::Refused(resp.status);
    }
    let RespBody::Stream(mut body) = resp.body else {
        panic!("a restore answers with a stream")
    };
    if stop == Some(Phase::Unread) {
        tokio::time::sleep(Duration::from_millis(400)).await;
        world.trips.hit(Phase::Unread);
        return std::future::pending().await;
    }
    let (mut hash, mut len) = (Sha256::new(), 0);
    while let Some(piece) = body.next().await {
        let Ok(piece) = piece else { return End::Cut };
        heap::hand(&piece, Owner::Client);
        hash.update(&piece);
        len += piece.len();
        world.trips.hit(Phase::FirstPiece);
        tokio::time::sleep(Duration::from_millis(world.client_ms.get())).await;
    }
    let got: [u8; 32] = hash.finalize().into();
    assert_eq!(
        (len, got),
        (want.len, want.sha256),
        "{}: other bytes",
        want.key
    );
    End::Whole
}

async fn restore_or_stop(world: Rc<World>, get: u32, object: usize, stop: Option<Phase>) -> End {
    let whole = Traced {
        get,
        inner: Box::pin(restore(Rc::clone(&world), object, stop)),
    };
    let Some(phase) = stop else {
        return whole.await;
    };
    let fired = world.trips.arm(get, phase);
    let fired = std::pin::pin!(fired.notified());
    match select(whole, fired).await {
        Either::Left((end, _)) => end,
        Either::Right(((), whole)) => {
            drop(whole);
            End::Cancelled
        }
    }
}

fn status_kib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[derive(Default)]
struct Books {
    /// Live bytes by owner and class.
    live: BTreeMap<(&'static str, &'static str), i64>,
    /// Live article buffers by GET.
    wire: BTreeMap<u32, u32>,
}

impl Books {
    fn of(&self, owner: &str, payload: bool) -> i64 {
        self.live
            .iter()
            .filter(|((o, c), _)| *o == owner && is_payload(c) == payload)
            .map(|(_, bytes)| bytes)
            .sum()
    }

    fn show(&self) -> serde_json::Value {
        self.live
            .iter()
            .filter(|(_, bytes)| **bytes != 0)
            .map(|((owner, class), bytes)| (format!("{owner}/{class}"), (*bytes).into()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

fn owner_name(owner: Owner) -> &'static str {
    match owner {
        Owner::Bridge => "bridge",
        Owner::Store => "store",
        Owner::Client => "client",
        Owner::Other | Owner::Fixture | Owner::Server => "outside",
    }
}

/// The highest value of one measure, with what was live at that moment.
#[derive(Default)]
struct Peak {
    bytes: i64,
    us: u64,
    charged: u64,
    live: serde_json::Value,
}

impl Peak {
    fn see(&mut self, bytes: i64, event: &heap::Event, books: &Books) {
        if bytes > self.bytes {
            *self = Peak {
                bytes,
                us: event.us,
                charged: event.charged,
                live: books.show(),
            };
        }
    }

    fn show(&self) -> serde_json::Value {
        serde_json::json!({
            "bytes": self.bytes, "us": self.us, "charged": self.charged, "live": self.live,
        })
    }
}

struct Verdict {
    report: serde_json::Value,
    timeline: String,
    over_charge: i64,
    over_capacity: bool,
    /// A buffer no class names, which no payload count would see.
    unnamed: Vec<String>,
    /// What the restores made and nobody let go.
    kept: Vec<String>,
}

/// Replays the ledger: live bytes by class beside the charge at every event.
fn reconcile(events: &[heap::Event], sites: &[String], already: i64) -> Verdict {
    let mut sources = Sources::default();
    let known: Vec<_> = sites.iter().map(|s| sources.site_of(s)).collect();
    let class = |site: u32| match site {
        0 => "before",
        n => known[n as usize - 1].class,
    };
    let mut frames: BTreeMap<&str, BTreeMap<&str, (u32, usize)>> = BTreeMap::new();
    let mut books = Books::default();
    books.live.insert(("bridge", "before"), already);
    let mut born = BTreeSet::new();
    let mut timeline = String::from(
        "us,kind,get,id,owner,class,size,bridge_payload,store_payload,client_payload,\
         bridge_overhead_large,bridge_overhead_small,charged,capacity,uncovered\n",
    );
    let mut peaks: BTreeMap<&str, Peak> = BTreeMap::new();
    let (mut charged_peak, mut over_capacity) = (0u64, false);
    let (mut over_events, mut over_us, mut open_us) = (0u32, 0u64, 0u64);
    let (mut live_area, mut charge_area) = (0u128, 0u128);
    let (mut growth, mut small_peak, mut busiest) = (0i64, 0i64, 0usize);
    let mut last: Option<(u64, i64, u64)> = None;
    for event in events {
        let (owner, class) = (owner_name(event.owner), class(event.site));
        let key = (owner, class);
        match event.kind {
            Kind::Alloc | Kind::Grow => {
                let grown_from = match born.insert(event.id) {
                    true => (owner, "before"),
                    false => key,
                };
                *books.live.entry(grown_from).or_default() -= event.old as i64;
                *books.live.entry(key).or_default() += event.size as i64;
                let frame = known[event.site as usize - 1].frame.as_str();
                let seen = frames.entry(class).or_default().entry(frame).or_default();
                seen.0 += u32::from(event.old == 0);
                seen.1 = seen.1.max(event.size);
            }
            Kind::Free => *books.live.entry(key).or_default() -= event.old as i64,
            Kind::Hand => {
                *books.live.entry(("bridge", class)).or_default() -= event.old as i64;
                *books.live.entry(key).or_default() += event.size as i64;
            }
            Kind::Poll => {}
        }
        if class == "wire" {
            let open = books.wire.entry(event.get).or_default();
            match event.kind {
                Kind::Free => *open -= 1,
                _ => *open += u32::from(event.old == 0),
            }
        }
        let bridge = books.of("bridge", true);
        let (store, client) = (books.of("store", true), books.of("client", true));
        let charged = event.charged as i64;
        let total = bridge + books.of("bridge", false) + event.small;
        if let Some((us, live, charge)) = last {
            let dt = event.us - us;
            live_area += u128::from(dt) * live.max(0) as u128;
            charge_area += u128::from(dt) * u128::from(charge);
            open_us += if live > 0 { dt } else { 0 };
            over_us += if live > charge as i64 { dt } else { 0 };
        }
        last = Some((event.us, bridge, event.charged));
        over_events += u32::from(bridge > charged);
        charged_peak = charged_peak.max(event.charged);
        over_capacity |= event.charged > CAPACITY;
        small_peak = small_peak.max(event.small);
        if event.kind == Kind::Grow {
            // Where growing copies, the old buffer is live beside the new one.
            growth = growth.max(bridge + event.old as i64 - charged);
        }
        let reading = books.wire.values().filter(|open| **open > 0).count();
        busiest = busiest.max(reading);
        for (name, bytes) in [
            ("bridge_payload", bridge),
            ("store_payload", store),
            ("client_payload", client),
            ("all_payload", bridge + store + client),
            ("bridge_overhead_large", books.of("bridge", false)),
            ("bridge_over_charge", bridge - charged),
            ("bridge_total", total),
            ("bridge_total_over_charge", total - charged),
            ("bridge_and_store_over_charge", bridge + store - charged),
            ("all_over_charge", bridge + store + client - charged),
            ("everything", total + store + client),
        ] {
            peaks.entry(name).or_default().see(bytes, event, &books);
        }
        writeln!(
            timeline,
            "{},{:?},{},{},{owner},{class},{},{bridge},{store},{client},{},{},{},{CAPACITY},{}",
            event.us,
            event.kind,
            event.get,
            event.id,
            event.size,
            books.of("bridge", false),
            event.small,
            event.charged,
            bridge - charged,
        )
        .unwrap();
    }
    let us = last.map_or(1, |(us, _, _)| us.max(1));
    let over_charge = peaks["bridge_over_charge"].bytes;
    let report = serde_json::json!({
        "events": events.len(),
        "span_us": us,
        "peaks": peaks.iter().map(|(n, p)| ((*n).to_owned(), p.show()))
            .collect::<serde_json::Map<_, _>>(),
        "charged_peak": charged_peak,
        "capacity": CAPACITY,
        "job_capacity": JOB_CAPACITY,
        "reading_gets_peak": busiest,
        "bridge_payload_mean": (live_area / u128::from(us)) as u64,
        "charged_mean": (charge_area / u128::from(us)) as u64,
        "payload_live_us": open_us,
        "over_charge_events": over_events,
        "over_charge_us": over_us,
        "growth_copy_over_charge": growth,
        "bridge_overhead_small_peak": small_peak,
        "live_at_end": books.show(),
        "frames": frames,
    });
    Verdict {
        report,
        timeline,
        over_charge,
        over_capacity,
        unnamed: frames
            .get("other")
            .map_or(Vec::new(), |f| f.keys().map(ToString::to_string).collect()),
        kept: books
            .live
            .iter()
            .filter(|((_, class), bytes)| **bytes != 0 && !["before", "catalogue"].contains(class))
            .map(|((owner, class), bytes)| format!("{owner}/{class} {bytes}"))
            .collect(),
    }
}

async fn measure(case: &Case, out: &std::path::Path) {
    let store = std::env::temp_dir().join(format!("live-buffers-{}", std::process::id()));
    let world = Rc::new(seeded(case, store.clone()).await);
    let bridge = &world.bridge;
    if case.warm {
        for object in 0..case.objects {
            let end = restore_or_stop(Rc::clone(&world), 0, object, None).await;
            assert_eq!(end, End::Whole);
        }
        let extents = world.objects.iter().flat_map(|o| &o.extents);
        for extent in extents {
            assert!(bridge
                .cache
                .head(&extent.id.cache_key())
                .await
                .unwrap()
                .is_some());
        }
    }
    if case.broken > 0 {
        world.server.drop_next_bodies(case.broken).await;
    }
    let connects = bridge.nntp.connects();
    let start = |owner| (heap::live(owner, true), heap::live(owner, false));
    let before = (
        start(Owner::Bridge),
        start(Owner::Store),
        start(Owner::Client),
    );
    let rss_before = status_kib("VmRSS:");
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    heap::watch(&bridge.budget);

    let first: Vec<(u32, End)> = stream::iter(0..case.objects)
        .map(|object| {
            let get = object as u32 + 1;
            let stop = case.cancel.filter(|_| object % 2 == 0);
            let one = restore_or_stop(Rc::clone(&world), get, object, stop);
            async move { (get, one.await) }
        })
        .buffer_unordered(case.width)
        .collect()
        .await;
    let mut ends = heap::as_owner(Owner::Fixture, || first.clone());
    // What a client does about a cancelled or refused restore: it asks again.
    for round in 1..=4u32 {
        let again: Vec<u32> = (1..=case.objects as u32)
            .filter(|n| {
                let object = |get: &u32| (get - 1) % 100 + 1;
                !ends
                    .iter()
                    .any(|(get, end)| object(get) == *n && *end == End::Whole)
            })
            .collect();
        for object in again {
            let get = round * 100 + object;
            let end = restore_or_stop(Rc::clone(&world), get, object as usize - 1, None).await;
            heap::as_owner(Owner::Fixture, || ends.push((get, end)));
        }
    }
    // Puts that were sent and dropped still run in the store.
    tokio::time::sleep(Duration::from_millis(case.put_ms + 250)).await;
    heap::sample();
    let rss_peak = status_kib("VmHWM:");
    let (events, sites) = heap::settle();
    let after = (
        start(Owner::Bridge),
        start(Owner::Store),
        start(Owner::Client),
    );

    let mut verdict = reconcile(&events, &sites, before.0 .0);
    let whole = ends.iter().filter(|(_, end)| *end == End::Whole).count();
    let cancelled = ends
        .iter()
        .filter(|(_, end)| *end == End::Cancelled)
        .count();
    let mut wanted = vec![("every object restored byte for byte", whole == case.objects)];
    wanted.push(("every large buffer has a class", verdict.unnamed.is_empty()));
    wanted.push(("charges stay within the capacity", !verdict.over_capacity));
    wanted.push((
        "bridge buffers stay within their charges and one chunk",
        verdict.over_charge <= SCRATCH,
    ));
    wanted.push((
        "every buffer is let go",
        verdict.kept.is_empty() && after.1 == before.1 && after.2 == before.2,
    ));
    wanted.push(("every charge is given back", bridge.budget.in_use() == 0));
    wanted.push(("no connection is left", bridge.nntp.live() == 0));
    wanted.push(("nobody waits for room", bridge.budget.waiting() == 0));
    if case.cancel.is_some() {
        wanted.push((
            "the restores were cancelled",
            cancelled == case.objects.div_ceil(2),
        ));
    }
    let failed: Vec<_> = wanted
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(w, _)| *w)
        .collect();
    let report = verdict.report.as_object_mut().unwrap();
    for (key, value) in [
        ("case", serde_json::json!(case.name)),
        ("setup", serde_json::json!(format!("{case:?}"))),
        ("seed", serde_json::json!(SEED)),
        ("sockets", serde_json::json!(SOCKETS)),
        (
            "source_bytes",
            serde_json::json!(world.objects.iter().map(|o| o.len).sum::<usize>()),
        ),
        (
            "ends",
            serde_json::json!(ends
                .iter()
                .map(|(g, e)| format!("{g}:{e:?}"))
                .collect::<Vec<_>>()),
        ),
        (
            "connects",
            serde_json::json!(bridge.nntp.connects() - connects),
        ),
        ("budget_peak", serde_json::json!(bridge.budget.peak())),
        (
            "pressure",
            serde_json::json!(format!("{:?}", bridge.budget.pressure())),
        ),
        ("rss_before_kib", serde_json::json!(rss_before)),
        ("rss_peak_kib", serde_json::json!(rss_peak)),
        ("server_heap", serde_json::json!(start(Owner::Server))),
        ("bridge_before", serde_json::json!(before.0)),
        ("bridge_after", serde_json::json!(after.0)),
        ("store_after", serde_json::json!(after.1)),
        ("client_after", serde_json::json!(after.2)),
        ("charged_after", serde_json::json!(bridge.budget.in_use())),
        ("failed", serde_json::json!(failed)),
    ] {
        report.insert(key.to_owned(), value);
    }
    let name = |ext: &str| out.join(format!("{}.{ext}", case.name));
    std::fs::write(
        name("json"),
        serde_json::to_vec_pretty(&verdict.report).unwrap(),
    )
    .unwrap();
    std::fs::write(name("csv"), &verdict.timeline).unwrap();
    let _ = std::fs::remove_dir_all(&store);
    let (unnamed, kept) = (&verdict.unnamed, &verdict.kept);
    assert!(
        failed.is_empty(),
        "{}: {failed:?} unnamed {unnamed:?} kept {kept:?}",
        case.name
    );
}

#[test]
fn restores_hold_no_more_than_they_are_charged() {
    heap::own_thread(Owner::Bridge);
    let named = std::env::var("LIVE_BUFFERS_CASE").unwrap_or("fill-4m-parallel".into());
    let out =
        std::env::var("LIVE_BUFFERS_OUT").map_or_else(|_| std::env::temp_dir(), PathBuf::from);
    std::fs::create_dir_all(&out).unwrap();
    let cases = cases();
    let case = cases.iter().find(|case| case.name == named);
    let case = case.unwrap_or_else(|| {
        panic!(
            "no such case; one of {:?}",
            cases.iter().map(|c| c.name).collect::<Vec<_>>()
        )
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, measure(case, &out));
}
