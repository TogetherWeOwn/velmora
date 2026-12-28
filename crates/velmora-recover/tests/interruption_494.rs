//! Issue #494, on made-up data and invented keys. The cases, results and
//! limits are in `docs/receipts/2026-12-22-recovery-interruptions.md`.
#![cfg(all(feature = "recovery-cli", unix))]

// It names `testkit-pg`, a feature of its own crate.
#[allow(unexpected_cfgs)]
#[path = "../../velmora-bridge/tests/service_support/mod.rs"]
mod service_support;

use std::{
    cell::Cell,
    fs,
    io::Cursor,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    rc::Rc,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use service_support::*;
use velmora::{
    nntp::{NntpClient, NntpConfig, PostOutcome},
    rng::{FillRandom, SystemRng},
    transports::NativeTlsTransport,
};
use velmora_bridge::{
    articles::article_spans,
    config::Maintenance,
    testkit::{RusqliteSql, TestKek, TestSql},
    *,
};
use velmora_kit as kit;
use velmora_test_nntp::{ServerConfig, TestNntpServer, UserConfig};

type KekVersion = (u32, [u8; 32]);

const KEK_1: KekVersion = (1, [0x11; 32]);
const KEK_2: KekVersion = (2, [0x22; 32]);
const WRONG_KEK: KekVersion = (1, [0x33; 32]);
const OWNER: &str = "AKVLOWNER00000000001";
const READER: &str = "AKVLREADER0000000001";
const REVOKED: &str = "AKVLREVOKED000000001";
const POSTER: (&str, &str) = ("poster", "invented-poster-password");

const BUCKETS: [&str; 3] = ["vault", "shelf", "empty"];
const FILES: [&str; 5] = [
    "/vault/album.bin",
    "/vault/plan.txt",
    "/vault/gone.txt",
    "/shelf/note.txt",
    "/shelf/trash.txt",
];
const BODIES: [(&str, usize); 8] = [
    ("album", 2 * MIB + MIB / 2),
    ("plan-1", 1_000),
    ("plan-2", 1_100),
    ("plan-3", 1_200),
    ("gone-1", 1_300),
    ("note-1", 1_400),
    ("note-2", 1_500),
    ("trash-1", 1_600),
];

/// In a file's line, a name stands for the exact bytes, content type and
/// metadata of that write. Brackets hold its listed versions, newest first.
const EVERYTHING: &str = "\
owner: vault rw, shelf rw, empty rw
reader: vault ro, shelf none, empty none
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: album [album]
/vault/plan.txt: plan-2 [plan-2] [plan-1]
/vault/gone.txt: 404 NoSuchKey [deleted] [gone-1]
/shelf/note.txt: note-2 [note-2]
/shelf/trash.txt: 404 NoSuchKey
";

const FROM_RECORDS: &str = "\
owner: vault rw, shelf rw, empty none
reader: vault ro, shelf none, empty none
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: album [album]
/vault/plan.txt: plan-2 [plan-2]
/vault/gone.txt: 404 NoSuchKey
/shelf/note.txt: note-2 [note-2]
/shelf/trash.txt: 404 NoSuchKey
";

fn body(name: &str) -> Vec<u8> {
    let at = BODIES.iter().position(|(n, _)| *n == name).unwrap();
    pattern(at as u8 + 1, BODIES[at].1)
}

fn named(bytes: &[u8]) -> String {
    let known = BODIES.iter().find(|(name, _)| body(name) == bytes);
    known.map_or_else(
        || format!("{} unknown bytes", bytes.len()),
        |(name, _)| (*name).to_owned(),
    )
}

fn answer(resp: &Resp) -> String {
    if resp.header("x-amz-delete-marker") == Some("true") && resp.status == 405 {
        return "deleted".to_owned();
    }
    if resp.status != 200 {
        return format!("{} {}", resp.status, resp.code());
    }
    if resp.stream_error.is_some() {
        return format!("cut off after {} bytes", resp.body.len());
    }
    let name = named(&resp.body);
    let kept = ["content-type", "x-amz-meta-body"].map(|h| resp.header(h).unwrap_or("-"));
    if kept == ["text/plain", &name] {
        name
    } else {
        format!("{name} with {kept:?}")
    }
}

struct Dial {
    posts_left: Rc<Cell<usize>>,
}

struct Session {
    inner: NntpClient<NativeTlsTransport>,
    posts_left: Rc<Cell<usize>>,
}

impl NntpConnector for Dial {
    type Session = Session;
    async fn connect(&self, p: &ProviderConfig, _: &Permit) -> Result<Session> {
        let config = NntpConfig {
            host: p.host.clone(),
            port: p.port,
            tls: false,
            allow_insecure_plaintext: true,
            username: Some(p.user.clone()),
            password: Some(p.pass.clone()),
            ..NntpConfig::default()
        };
        let transport = velmora::transports::tokio_tls::connect(&config)
            .await
            .map_err(velmora::Error::Io)?;
        Ok(Session {
            inner: NntpClient::connect(transport, &config).await?,
            posts_left: Rc::clone(&self.posts_left),
        })
    }
}

impl NntpSession for Session {
    async fn post(&mut self, id: &str, article: &[u8]) -> Result<PostOutcome> {
        let Some(left) = self.posts_left.get().checked_sub(1) else {
            let cut = std::io::ErrorKind::ConnectionReset.into();
            return Err(BridgeError::Nntp(velmora::Error::Io(cut)));
        };
        self.posts_left.set(left);
        NntpSession::post(&mut self.inner, id, article).await
    }
    async fn stat(&mut self, id: &str) -> Result<bool> {
        NntpSession::stat(&mut self.inner, id).await
    }
    async fn body(&mut self, id: &str, out: &mut Vec<u8>) -> Result<BodyOutcome> {
        NntpSession::body(&mut self.inner, id, out).await
    }
    async fn quit(self) {
        NntpSession::quit(self.inner).await;
    }
}

struct World {
    rig: Rig<Dial>,
    usenet: TestNntpServer,
}

async fn usenet_without_articles() -> TestNntpServer {
    let mut server = ServerConfig::for_test();
    server.articles.clear();
    server.missing_ids.clear();
    server.require_auth = false;
    let login = UserConfig {
        password: POSTER.1.to_owned(),
        max_connections: 16,
    };
    server.users.insert(POSTER.0.to_owned(), login);
    TestNntpServer::spawn(server).await
}

impl World {
    async fn empty() -> World {
        let usenet = usenet_without_articles().await;
        let mut cfg = config(vec![ProviderConfig {
            id: "p0".to_owned(),
            host: usenet.addr().ip().to_string(),
            hosts: Vec::new(),
            host_select: Default::default(),
            port: usenet.addr().port(),
            tls: false,
            user: POSTER.0.to_owned(),
            pass: POSTER.1.to_owned(),
            backbone: "alpha".to_owned(),
            post: true,
            read: true,
            max_conns: 3,
            max_ips: None,
            drill_conns: 2,
            priority: 0,
            retention_days: None,
            pool: None,
            pool_max_conns: None,
            proxies: Vec::new(),
            enabled: true,
            release: true,
        }]);
        cfg.max_extent_bytes = MIB as u64;
        cfg.slice_bytes = MIB as u64;
        cfg.post_sockets = 1;
        let posts_left = Rc::new(Cell::new(usize::MAX));
        let world = World {
            rig: rig_with(Dial { posts_left }, cfg),
            usenet,
        };
        world.seed_permits().await;
        for bucket in BUCKETS {
            world.rig.bucket(bucket, false).await;
        }
        world.issue(OWNER, &BUCKETS.map(|b| (b, Perm::Rw))).await;
        world.issue(READER, &[("vault", Perm::Ro)]).await;
        world.issue(REVOKED, &[("vault", Perm::Rw)]).await;
        let on = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        let query = [("versioning", "")];
        world
            .call(Method::Put, "/vault", &query, &[], on)
            .await
            .expect(200);
        world
    }

    async fn unarchived() -> World {
        let world = World::empty().await;
        world.store_files().await;
        world.revoke(REVOKED).await;
        assert_eq!(world.view().await, EVERYTHING);
        world
    }

    async fn store_files(&self) {
        self.put("/vault/album.bin", "album").await;
        self.put("/vault/plan.txt", "plan-1").await;
        self.put("/vault/plan.txt", "plan-2").await;
        self.put("/vault/gone.txt", "gone-1").await;
        self.delete("/vault/gone.txt").await;
        self.put("/shelf/note.txt", "note-1").await;
        self.put("/shelf/note.txt", "note-2").await;
        self.put("/shelf/trash.txt", "trash-1").await;
        self.delete("/shelf/trash.txt").await;
    }

    async fn seed_permits(&self) {
        let bridge = &self.rig.bridge;
        let seeded = bridge.catalog.seed_permits(&bridge.cfg.providers);
        seeded.await.unwrap();
    }

    fn bridge(&mut self) -> &mut TestBridge<Dial> {
        Rc::get_mut(&mut self.rig.bridge).expect("no request is running")
    }

    async fn call(
        &self,
        method: Method,
        target: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Resp {
        self.rig.bridge.clock.advance_ms(1_000);
        let owner = Signer::new(OWNER, secret());
        self.rig
            .call(&owner, method, target, query, headers, body)
            .await
    }

    async fn get(&self, target: &str) -> String {
        answer(&self.call(Method::Get, target, &[], &[], b"").await)
    }

    async fn put(&self, target: &str, name: &str) {
        let headers = [("content-type", "text/plain"), ("x-amz-meta-body", name)];
        self.call(Method::Put, target, &[], &headers, &body(name))
            .await
            .expect(200);
    }

    async fn delete(&self, target: &str) {
        self.call(Method::Delete, target, &[], &[], b"")
            .await
            .expect(204);
    }

    async fn admin(&self, method: Method, target: &str, body: Value) -> Resp {
        self.rig.bridge.clock.advance_ms(1_000);
        let body = body.to_string().into_bytes();
        let token = self.rig.bridge.cfg.admin_token.expose();
        let mut req = Req {
            method,
            target: format!("/_admin{target}"),
            headers: Vec::new(),
            body,
        };
        req.set_header("host", HOST);
        req.set_header("content-length", &req.body.len().to_string());
        req.set_header("authorization", &format!("Bearer {token}"));
        self.rig.send(req).await
    }

    async fn issue(&self, id: &str, grants: &[(&str, Perm)]) {
        self.rig.key(id, secret(), KeyStatus::Active).await;
        for (bucket, perm) in grants {
            let found = self.rig.bridge.catalog.bucket_by_name(bucket).await;
            self.rig.grant(id, &found.unwrap().unwrap(), *perm).await;
        }
    }

    async fn reissue_keys(&self) {
        let owned = [("vault", Perm::Rw), ("shelf", Perm::Rw)];
        self.issue(OWNER, &owned).await;
        self.issue(READER, &[("vault", Perm::Ro)]).await;
    }

    async fn revoke(&self, id: &str) {
        self.admin(Method::Delete, &format!("/keys/{id}"), json!({}))
            .await
            .expect(204);
    }

    async fn view(&self) -> String {
        let mut out = String::new();
        for (who, id) in [("owner", OWNER), ("reader", READER), ("revoked", REVOKED)] {
            let signer = Signer::new(id, secret());
            let mut access = Vec::new();
            for bucket in BUCKETS {
                let list = format!("/{bucket}");
                let read = self.rig.call(&signer, Method::Get, &list, &[], &[], b"");
                let read = read.await;
                // Tells whether the key may write, and stores nothing.
                let wrong_md5 = [("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")];
                let probe = path(bucket, "probe");
                let write = self
                    .rig
                    .call(&signer, Method::Put, &probe, &[], &wrong_md5, b"x");
                let write = write.await;
                let codes = (read.code(), write.code());
                let may = match (codes.0.as_str(), codes.1.as_str()) {
                    ("", "BadDigest") => "rw".to_owned(),
                    ("", "AccessDenied") => "ro".to_owned(),
                    ("NoSuchBucket", "NoSuchBucket") => "none".to_owned(),
                    ("InvalidAccessKeyId", "InvalidAccessKeyId") => "refused".to_owned(),
                    ("", other) => format!("read, write {other}"),
                    (both, other) if both == other => both.to_owned(),
                    (read, write) => format!("read {read}, write {write}"),
                };
                access.push(format!("{bucket} {may}"));
            }
            out += &format!("{who}: {}\n", access.join(", "));
        }
        for target in FILES {
            out += &format!("{target}: {}", self.get(target).await);
            let (bucket, key) = target[1..].split_once('/').unwrap();
            let query = [("versions", ""), ("prefix", key)];
            let bucket = format!("/{bucket}");
            let list = self.call(Method::Get, &bucket, &query, &[], b"").await;
            for id in list.values("VersionId") {
                let query = [("versionId", id.as_str())];
                let version = self.call(Method::Get, target, &query, &[], b"").await;
                out += &format!(" [{}]", answer(&version));
            }
            out += "\n";
        }
        out
    }

    async fn post(&self) {
        self.work(1).await;
    }

    async fn post_verify_and_release(&self) {
        self.work(3).await;
    }

    async fn work(&self, rounds: usize) {
        let bridge = &self.rig.bridge;
        for _ in 0..rounds {
            bridge.dispatch().await.unwrap();
            for sent in bridge.jobs.inner.take() {
                bridge.run_job(&sent.job).await;
            }
            bridge.clock.advance_secs(300);
        }
    }

    fn posts_left(&self, n: usize) {
        self.rig.bridge.nntp.posts_left.set(n);
    }

    fn rows(&self, sql: &str) -> Vec<Vec<SqlValue>> {
        let db = &self.rig.bridge.catalog.sql.inner;
        db.fixture_query_now(sql, &[]).unwrap()
    }

    fn texts(&self, sql: &str) -> Vec<String> {
        let text = |row: Vec<SqlValue>| match row.into_iter().next() {
            Some(SqlValue::Text(text)) => text,
            other => panic!("expected text, got {other:?}"),
        };
        self.rows(sql).into_iter().map(text).collect()
    }

    fn album_articles(&self, extent: usize) -> Vec<String> {
        let ids = self.texts(&format!(
            "SELECT a.message_id FROM articles a \
             JOIN generation_extents x ON x.extent_id = a.extent_id \
             JOIN generations g ON g.id = x.generation_id \
             WHERE g.key = 'album.bin' AND x.seq = {extent}"
        ));
        assert!(!ids.is_empty(), "the extent has a plan");
        ids
    }

    fn lose_cache(&self) {
        for key in self.rig.bridge.cache.keys() {
            self.rig.bridge.cache.lose(&key);
        }
    }

    fn lose_protected_copies(&self) {
        self.lose_cache();
        let safety = &self.rig.bridge.safety;
        let pinned = safety.keys().into_iter().filter(|k| k.starts_with("x/"));
        let lost = pinned.filter(|k| safety.lose(k)).count();
        assert_ne!(lost, 0, "there were copies to lose");
    }

    /// The runbook's steps before a replay.
    async fn replace_catalogue(&mut self, db: TestSql) {
        db.fixture_script(include_str!(
            "../../../workers/s3-bridge/ops/restore-arm.sql"
        ))
        .unwrap();
        self.lose_cache();
        self.bridge().cfg.maintenance = Maintenance::Restore;
        self.bridge().catalog.sql.inner = db;
        self.seed_permits().await;
    }

    async fn lose_catalogue(&mut self) {
        let empty = RusqliteSql::with_schema().unwrap();
        self.replace_catalogue(TestSql::Sqlite(Box::new(empty)))
            .await;
    }

    fn hold(&mut self, versions: &[KekVersion]) {
        let active = versions.iter().map(|(v, _)| *v).max().unwrap();
        self.bridge().kek = TestKek::with_versions(active, versions);
    }

    /// The runbook's steps from the replay on: names what is damaged or
    /// lost, each file once.
    async fn replay_and_reopen(&mut self) -> String {
        let (damage, unchecked) = self.replay(0).await;
        let mut found: Vec<String> = damage.split("; ").map(str::to_owned).collect();
        let checked = self.check().await;
        assert_eq!(checked.total, unchecked.unwrap());
        assert_eq!(checked.unresolved, [""; 0]);
        for lost in checked.lost {
            found.retain(|f| f != "no damage");
            if !found.contains(&lost) {
                found.push(lost);
            }
        }
        self.bridge().cfg.maintenance = Maintenance::Off;
        found.join("; ")
    }

    async fn check_step(&self, request: Value) -> Value {
        let resp = self.admin(Method::Post, "/restore/check", request).await;
        serde_json::from_slice(&resp.expect(200).body).unwrap()
    }

    /// Says what one pass of `ops/catalog-check.sh` would.
    async fn check(&self) -> Checked {
        let mut request = json!({});
        let mut said = Checked::default();
        let mut seen = 0;
        loop {
            let step = self.check_step(request).await;
            said.whole += step["whole"].as_u64().unwrap();
            seen += step["whole"].as_u64().unwrap();
            for (list, files) in [
                ("lost", &mut said.lost),
                ("unresolved", &mut said.unresolved),
            ] {
                for extent in step[list].as_array().unwrap() {
                    seen += 1;
                    for file in extent["files"].as_array().unwrap() {
                        let part = |name: &str| file[name].as_str().unwrap();
                        files.push(format!("no bytes for /{}/{}", part("bucket"), part("key")));
                    }
                }
            }
            if step["next"].is_null() {
                said.total = step["unchecked_total"].as_u64().unwrap();
                assert_eq!(seen, said.total);
                said.lost.dedup();
                said.unresolved.dedup();
                return said;
            }
            request = json!({ "cursor": step["next"] });
        }
    }

    /// Says what `ops/catalog-replay.sh` would call damage, and how many
    /// extents it would call unchecked.
    async fn replay(&mut self, since_ms: i64) -> (String, Option<u64>) {
        self.bridge().cfg.maintenance = Maintenance::Restore;
        let mut request = json!({ "since_ms": since_ms, "margin_ms": 0 });
        let mut found = Vec::new();
        let mut unreadable = 0;
        let unchecked = loop {
            let resp = self.admin(Method::Post, "/restore", request).await;
            resp.expect(200);
            let step: Value = serde_json::from_slice(&resp.body).unwrap();
            for at in step["damaged_unpublished"].as_array().unwrap() {
                let part = |name: &str| at[name].as_str().unwrap().to_owned();
                found.push(format!("not restored /{}/{}", part("bucket"), part("key")));
            }
            unreadable += step["unreadable"].as_array().unwrap().len();
            for other in ["held_missing", "other_bucket", "unpublishable", "twins"] {
                assert_eq!(step[other], json!([]), "{other}");
            }
            if step["next"].is_null() {
                for id in step["damaged"].as_array().unwrap() {
                    let id = id.as_str().unwrap();
                    found.extend(self.texts(&format!(
                        "SELECT 'no bytes for /' || b.name || '/' || g.key FROM generations g \
                         JOIN buckets b ON b.id = g.bucket_id WHERE g.id = '{id}'"
                    )));
                }
                break step["unchecked_total"].as_u64();
            }
            assert_eq!(step.get("unchecked_total"), None, "only the end knows");
            request = json!({ "cursor": step["next"] });
        };
        if unreadable > 0 {
            found.push(format!("{unreadable} unreadable records"));
        }
        if found.is_empty() {
            found.push("no damage".to_owned());
        }
        (found.join("; "), unchecked)
    }
}

#[derive(Debug, Default, PartialEq)]
struct Checked {
    total: u64,
    whole: u64,
    lost: Vec<String>,
    unresolved: Vec<String>,
}

struct Offline(PathBuf);

impl Drop for Offline {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Offline {
    fn beside(w: &World) -> Offline {
        let mut id = [0; 16];
        SystemRng.fill_bytes(&mut id).unwrap();
        let root = std::env::temp_dir().join(format!("velmora-494-{}", hex(&id)));
        fs::create_dir(&root).unwrap();
        let offline = Offline(root);
        offline.hold(&[KEK_1]);
        offline.providers(&[w.usenet.addr().port()]);
        offline
    }

    fn hold(&self, versions: &[KekVersion]) {
        let line = |(v, key): &KekVersion| format!("VELMORA_KEK_{v}={}\n", STANDARD.encode(key));
        let ring: String = versions.iter().map(line).collect();
        fs::write(self.0.join("keys"), ring).unwrap();
    }

    fn providers(&self, ports: &[u16]) {
        let entry = |port: &u16| {
            format!(
                "[[providers]]\nhost = \"127.0.0.1\"\nport = {port}\ntls = false\nmax_conns = 1\n"
            )
        };
        let text: String = ports.iter().map(entry).collect();
        fs::write(self.0.join("providers.toml"), text).unwrap();
    }

    fn seal(&self, w: &World) -> std::result::Result<Vec<kit::Extent>, kit::Error> {
        let safety = &w.rig.bridge.safety;
        let kek = &w.rig.bridge.kek;
        let entries = kit::build_entries(
            safety.keys().into_iter().filter(|k| k.starts_with("m/")),
            |name| Ok(safety.stored(name).map(|blob| blob.bytes)),
            kek,
            &kit::BuildAnnotations::default(),
        )?;
        let mut index = Cursor::new(Vec::new());
        kit::write_index(&mut index, "kit-494", kek, &entries)?;
        let index = index.into_inner();
        let manifest = json!({
            "format_version": 1,
            "kit_id": "kit-494",
            "built_at": "2026-01-01T00:00:00Z",
            "source_counts": {},
            "tool_version": "test",
            "files": [{ "path": "index.vki", "bytes": index.len(), "sha256": hex(&sha256(&index)) }],
        })
        .to_string();
        let digest = hex(&sha256(manifest.as_bytes()));
        fs::write(self.0.join("index.vki"), index).unwrap();
        fs::write(self.0.join("manifest.json"), manifest).unwrap();
        fs::write(self.0.join("manifest.json.sha256"), digest).unwrap();
        let extents = entries.into_iter().filter_map(|e| match e {
            kit::Entry::Extent(extent) => Some(extent),
            _ => None,
        });
        Ok(extents.collect())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_velmora-recover"));
        command
            .current_dir(&self.0)
            .args(["--kit", ".", "--kek-file", "keys"])
            .args(args);
        command
    }

    async fn run(&self, args: &[&str]) -> String {
        let mut command = self.command(args);
        let done = tokio::task::spawn_blocking(move || command.output());
        let done = done.await.unwrap().unwrap();
        let mut out = String::new();
        for line in String::from_utf8(done.stdout).unwrap().lines() {
            let line: Value = serde_json::from_str(line).unwrap();
            let Some(key) = line["key"].as_str() else {
                continue;
            };
            let said = match (&line["error"], &line["recoverable"], &line["result"]) {
                (Value::String(error), ..) => error.clone(),
                (_, Value::Bool(yes), _) => format!("recoverable {yes}"),
                (.., result) if result["unmapped"] == true => "restored beside".to_owned(),
                _ => "restored".to_owned(),
            };
            out += &format!("/{}/{key}: {said}\n", line["bucket"].as_str().unwrap());
        }
        let last = String::from_utf8(done.stderr).unwrap();
        out + &format!("exit {} {last}", done.status.code().unwrap())
    }

    async fn restore(&self, bucket: &str) -> String {
        let mut args = RESTORE_VAULT;
        args[2] = bucket;
        self.run(&args).await
    }

    fn files(&self) -> String {
        let mut out = String::new();
        self.walk(Path::new("out"), &mut out);
        out
    }

    fn walk(&self, dir: &Path, out: &mut String) {
        let Ok(entries) = fs::read_dir(self.0.join(dir)) else {
            return;
        };
        let mut paths: Vec<_> = entries.map(|e| dir.join(e.unwrap().file_name())).collect();
        paths.sort();
        for path in paths {
            let shown = path.strip_prefix("out").unwrap().display().to_string();
            let meta = fs::metadata(self.0.join(&path)).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            if meta.is_dir() {
                assert_eq!(mode, 0o700, "{shown}");
                self.walk(&path, out);
            } else if shown.starts_with(".velmora-recover-parts") {
                *out += &format!("{mode:o} unfinished, {} bytes\n", meta.len());
            } else if !shown.starts_with(".velmora-recover") && !shown.ends_with("INDEX.tsv") {
                let bytes = fs::read(self.0.join(&path)).unwrap();
                *out += &format!("{mode:o} {shown} = {}\n", named(&bytes));
            }
        }
    }
}

const NO_PLAN: &str = "object is not recoverable: extent has no usable Usenet plan";
const MISSING: &str = "article missing or corrupt after retries and parity recovery";
const SOME_FAILED: &str = "recovery failed: one or more objects could not be recovered\n";
const BOTH_RESTORED: &str = "/vault/album.bin: restored\n/vault/plan.txt: restored\nexit 0 ";
const RESTORE_VAULT: [&str; 7] = [
    "get",
    "--bucket",
    "vault",
    "--providers",
    "providers.toml",
    "--out",
    "out",
];

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn posting_resumes_after_the_catalogue_is_lost_partway() {
    let mut w = World::unarchived().await;
    w.posts_left(2);
    w.post().await;
    assert_eq!(w.usenet.posted_count().await, 2);

    w.lose_catalogue().await;
    assert_eq!(w.replay_and_reopen().await, "no damage");
    w.reissue_keys().await;
    assert_eq!(w.view().await, FROM_RECORDS);

    // Enough only if the two posted articles are not sent again.
    w.posts_left(5);
    w.post_verify_and_release().await;
    assert_eq!(w.usenet.posted_count().await, 7);
    w.lose_protected_copies();
    assert_eq!(w.view().await, FROM_RECORDS);
}

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn files_whose_only_copy_is_lost_before_posting_are_named() {
    let mut w = World::unarchived().await;
    w.lose_protected_copies();
    assert_eq!(
        w.view().await,
        "\
owner: vault rw, shelf rw, empty rw
reader: vault ro, shelf none, empty none
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: 503 ServiceUnavailable [503 ServiceUnavailable]
/vault/plan.txt: 503 ServiceUnavailable [503 ServiceUnavailable] [503 ServiceUnavailable]
/vault/gone.txt: 404 NoSuchKey [deleted] [503 ServiceUnavailable]
/shelf/note.txt: 503 ServiceUnavailable [503 ServiceUnavailable]
/shelf/trash.txt: 404 NoSuchKey
"
    );

    w.lose_catalogue().await;
    assert_eq!(
        w.replay_and_reopen().await,
        "not restored /vault/plan.txt; not restored /shelf/note.txt; \
         no bytes for /vault/album.bin; no bytes for /vault/plan.txt; no bytes for /shelf/note.txt"
    );
    w.reissue_keys().await;
    assert_eq!(
        w.view().await,
        "\
owner: vault rw, shelf rw, empty none
reader: vault ro, shelf none, empty none
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: 503 ServiceUnavailable [503 ServiceUnavailable]
/vault/plan.txt: 503 ServiceUnavailable [503 ServiceUnavailable]
/vault/gone.txt: 404 NoSuchKey
/shelf/note.txt: 503 ServiceUnavailable [503 ServiceUnavailable]
/shelf/trash.txt: 404 NoSuchKey
"
    );

    let tool = Offline::beside(&w);
    tool.seal(&w).unwrap();
    assert_eq!(
        tool.run(&["ls"]).await,
        "\
/shelf/note.txt: recoverable false
/vault/album.bin: recoverable false
/vault/plan.txt: recoverable false
exit 0 "
    );
    assert_eq!(
        tool.restore("vault").await,
        format!("/vault/album.bin: {NO_PLAN}\n/vault/plan.txt: {NO_PLAN}\nexit 1 {SOME_FAILED}")
    );
    assert_eq!(tool.files(), "");
}

async fn album_lost_partway_through_posting() -> World {
    let w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.posts_left(2);
    w.post().await;
    w.lose_protected_copies();
    w
}

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn a_file_lost_partway_through_posting_never_reads_as_whole() {
    let mut w = album_lost_partway_through_posting().await;
    let cut_off = "cut off after 1048576 bytes";
    assert_eq!(w.get("/vault/album.bin").await, cut_off);
    w.lose_catalogue().await;
    w.replay_and_reopen().await;
    w.issue(OWNER, &[("vault", Perm::Rw)]).await;
    assert_eq!(w.get("/vault/album.bin").await, cut_off);

    let tool = Offline::beside(&w);
    tool.seal(&w).unwrap();
    assert_eq!(
        tool.restore("vault").await,
        format!("/vault/album.bin: {MISSING}\nexit 1 {SOME_FAILED}")
    );
    assert_eq!(tool.files(), "600 unfinished, 1048576 bytes\n");
}

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_never_ends_clean_with_an_extent_unchecked() {
    let unchecked = |n| ("no damage".to_owned(), Some(n));
    let mut w = album_lost_partway_through_posting().await;
    w.lose_catalogue().await;
    assert_eq!(w.replay(0).await, unchecked(3));

    // From here on no record of the album is read again.
    let later = w.rig.bridge.clock.now().0;
    assert_eq!(w.replay(later).await, unchecked(3));

    let mut w = World::unarchived().await;
    w.lose_catalogue().await;
    assert_eq!(w.replay(0).await, unchecked(0));
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_counts_missing_held_copies_of_live_extents_as_unchecked() {
    let mut w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.posts_left(2);
    w.post().await;
    let point = w.rig.bridge.clock.now().0 + 1_000;
    w.lose_protected_copies();
    w.bridge().cfg.maintenance = Maintenance::Restore;

    let mut req = json!({ "since_ms": point, "margin_ms": 0 });
    let mut held_missing = 0u64;
    let unchecked = loop {
        let resp = w.admin(Method::Post, "/restore", req).await;
        let step: Value = serde_json::from_slice(&resp.expect(200).body).unwrap();
        held_missing += step["held_missing_total"].as_u64().unwrap();
        if step["next"].is_null() {
            break step["unchecked_total"].as_u64();
        }
        req = json!({ "cursor": step["next"] });
    };
    assert_eq!((held_missing, unchecked), (3, Some(3)));
    assert_eq!(
        w.get("/vault/album.bin").await,
        "cut off after 1048576 bytes"
    );
    assert_eq!(w.replay(0).await, ("no damage".to_owned(), Some(3)));
}

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_reports_a_file_lost_partway_through_posting() {
    let mut w = album_lost_partway_through_posting().await;
    w.lose_catalogue().await;
    assert_eq!(w.replay_and_reopen().await, "no bytes for /vault/album.bin");
}

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn a_lost_file_is_named_before_reopening_also_after_a_later_cutoff() {
    let mut w = album_lost_partway_through_posting().await;
    w.lose_catalogue().await;
    w.replay(0).await;
    w.replay(w.rig.bridge.clock.now().0).await;
    let named = Checked {
        total: 3,
        whole: 1,
        lost: vec!["no bytes for /vault/album.bin".to_owned()],
        unresolved: Vec::new(),
    };
    assert_eq!(w.check().await, named);
    assert_eq!(w.check().await, named);
    w.issue(OWNER, &[("vault", Perm::Rw)]).await;
    let put = w.call(Method::Put, "/vault/new", &[], &[], b"new").await;
    assert_eq!(put.status, 503);
}

/// Case 2.
#[tokio::test(flavor = "current_thread")]
async fn only_bytes_that_were_read_count_as_whole() {
    let mut w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.post().await;
    w.lose_protected_copies();
    w.lose_catalogue().await;
    assert_eq!(w.replay(0).await, ("no damage".to_owned(), Some(3)));
    let album = || vec!["no bytes for /vault/album.bin".to_owned()];
    let found = |whole, lost, unresolved| Checked {
        total: 3,
        whole,
        lost,
        unresolved,
    };
    assert_eq!(w.check().await, found(3, vec![], vec![]));

    // The server still says that it has every article.
    w.usenet.set_body_gone(true).await;
    assert_eq!(w.check().await, found(0, album(), vec![]));

    // A second provider that never had them.
    let other = usenet_without_articles().await;
    let mut second = w.rig.bridge.cfg.providers[0].clone();
    second.id = "p1".to_owned();
    second.backbone = "beta".to_owned();
    second.port = other.addr().port();
    w.bridge().cfg.providers.push(second);
    w.seed_permits().await;
    assert_eq!(w.check().await, found(0, album(), vec![]));
    w.usenet.set_body_gone(false).await;
    assert_eq!(w.check().await, found(3, vec![], vec![]));

    // Until every provider has answered, nothing is a loss.
    w.usenet.set_body_gone(true).await;
    w.bridge().cfg.providers[1].enabled = false;
    assert_eq!(w.check().await, found(0, vec![], album()));
    w.bridge().cfg.providers[1].enabled = true;
    w.bridge().cfg.providers[1].port = 1;
    assert_eq!(w.check().await, found(0, vec![], album()));
    w.bridge().cfg.providers.clear();
    assert_eq!(w.check().await, found(0, vec![], album()));
}

/// Case 2.
#[tokio::test(flavor = "current_thread")]
async fn a_file_no_provider_could_be_asked_for_is_not_called_lost() {
    let mut w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.post().await;
    w.lose_protected_copies();
    w.lose_catalogue().await;
    w.replay(0).await;
    let db = &w.rig.bridge.catalog.sql.inner;
    db.fixture_script("UPDATE articles SET idx = idx + 100;")
        .unwrap();
    let unasked = Checked {
        total: 3,
        unresolved: vec!["no bytes for /vault/album.bin".to_owned()],
        ..Checked::default()
    };
    assert_eq!(w.check().await, unasked);
}

/// Case 2.
#[tokio::test(flavor = "current_thread")]
async fn a_posted_file_whose_plan_record_does_not_open_is_not_called_lost() {
    let mut w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.post().await;
    w.lose_protected_copies();
    let safety = &w.rig.bridge.safety.inner;
    let plans: Vec<String> = safety.keys();
    let plans = plans.iter().filter(|key| key.contains("m/art/"));
    let mut torn = 0;
    for key in plans {
        let was = safety.stored(key).unwrap();
        let garbage = b"not a sealed record".to_vec();
        let meta = BlobMeta {
            bucket: &was.bucket,
            extent: &was.extent,
            cipher_sha256: &sha256(&garbage),
        };
        safety.put(key, garbage.clone(), &meta).await.unwrap();
        torn += 1;
    }
    assert_ne!(torn, 0, "there were plans to tear");
    w.lose_catalogue().await;
    w.replay(0).await;
    let unknown = Checked {
        total: 3,
        unresolved: vec!["no bytes for /vault/album.bin".to_owned()],
        ..Checked::default()
    };
    assert_eq!(w.check().await, unknown);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_started_during_a_check_ends_it() {
    let mut w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.post().await;
    w.lose_protected_copies();
    w.lose_catalogue().await;
    w.replay(0).await;
    let again = json!({ "since_ms": 0, "margin_ms": 0 });
    let (check, replay) = tokio::join!(
        w.admin(Method::Post, "/restore/check", json!({})),
        w.admin(Method::Post, "/restore", again),
    );
    replay.expect(200);
    let said: Value = serde_json::from_slice(&check.body).unwrap();
    assert_eq!(check.status, 409, "{said}");
    let why = said["message"].as_str().unwrap();
    assert!(why.contains("during this check"), "{why}");
}

/// #642. The other extents would read as lost if they were read again.
#[tokio::test(flavor = "current_thread")]
async fn after_an_outage_only_the_unresolved_extents_are_read_again() {
    let mut w = World::empty().await;
    w.put("/vault/album.bin", "album").await;
    w.post().await;
    w.lose_protected_copies();
    w.lose_catalogue().await;
    w.replay(0).await;
    let other = usenet_without_articles().await;
    let mut second = w.rig.bridge.cfg.providers[0].clone();
    second.id = "p1".to_owned();
    second.backbone = "beta".to_owned();
    second.port = 1;
    w.bridge().cfg.providers.push(second);
    w.seed_permits().await;

    let mut hidden = w.album_articles(1);
    w.usenet.set_hidden(hidden.clone()).await;
    let first = w.check_step(json!({})).await;
    assert_eq!((&first["whole"], &first["lost"]), (&json!(2), &json!([])));
    let left = first["unresolved"][0]["extent"].as_str().unwrap();
    assert_eq!(first["again"]["only"], json!([left]));

    hidden = w.album_articles(0);
    hidden.extend(w.album_articles(2));
    w.usenet.set_hidden(hidden).await;
    w.bridge().cfg.providers[1].port = other.addr().port();
    w.rig.bridge.clock.advance_secs(3_600);
    let again = json!({ "cursor": first["again"] });
    let whole = json!({ "unchecked_total": 3, "whole": 1, "lost": [], "unresolved": [],
        "next": null, "again": null });
    assert_eq!(w.check_step(again.clone()).await, whole);
    let all = w.check_step(json!({})).await;
    assert_eq!(all["lost"].as_array().unwrap().len(), 2);

    // Reading again does not help while a provider is switched off.
    w.bridge().cfg.providers[1].enabled = false;
    let off = w.check_step(json!({})).await;
    assert_eq!(off["unresolved"].as_array().unwrap().len(), 2);
    assert_eq!(off["again"], Value::Null);

    // Nor for an extent whose plan is not whole.
    w.bridge().cfg.providers[1].enabled = true;
    let db = &w.rig.bridge.catalog.sql.inner;
    db.fixture_script("UPDATE articles SET idx = idx + 100;")
        .unwrap();
    let no_plan = w.check_step(json!({})).await;
    assert_eq!(no_plan["unresolved"].as_array().unwrap().len(), 3);
    assert_eq!(no_plan["again"], Value::Null);

    let many = json!({ "cursor": { "run_ms": again["cursor"]["run_ms"], "only": vec!["x"; 17] } });
    let many = w.admin(Method::Post, "/restore/check", many).await;
    assert_eq!(many.status, 400);
    w.replay(0).await;
    let late = w.admin(Method::Post, "/restore/check", again).await;
    assert_eq!(late.status, 409);
}

#[tokio::test(flavor = "current_thread")]
async fn a_check_belongs_to_the_last_replay_and_runs_only_after_it() {
    let mut w = World::empty().await;
    // More than one page.
    for n in 0..17 {
        w.put(&format!("/shelf/{n}"), "note-1").await;
    }
    w.post().await;
    let refused = |resp: &Resp, code: &str| {
        let said: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!((resp.status, &said["error"]), (409, &json!(code)));
    };
    let early = w.admin(Method::Post, "/restore/check", json!({})).await;
    refused(&early, "NotInMaintenance");
    w.lose_protected_copies();
    w.lose_catalogue().await;
    let early = w.admin(Method::Post, "/restore/check", json!({})).await;
    refused(&early, "OperationAborted");

    w.replay(0).await;
    let first = w.admin(Method::Post, "/restore/check", json!({})).await;
    let first: Value = serde_json::from_slice(&first.expect(200).body).unwrap();
    assert_eq!(
        (&first["unchecked_total"], &first["whole"]),
        (&json!(17), &json!(16))
    );
    let next = json!({ "cursor": first["next"] });
    let last = w.admin(Method::Post, "/restore/check", next.clone()).await;
    let last: Value = serde_json::from_slice(&last.expect(200).body).unwrap();
    assert_eq!(
        (&last["unchecked_total"], &last["whole"]),
        (&json!(17), &json!(1))
    );
    assert_eq!(last["next"], Value::Null);

    w.replay(0).await;
    let late = w.admin(Method::Post, "/restore/check", next).await;
    refused(&late, "OperationAborted");
}

/// Case 1.
#[tokio::test(flavor = "current_thread")]
async fn an_overwrite_lost_before_posting_leaves_the_older_file_and_is_named() {
    let mut w = World::empty().await;
    w.put("/vault/plan.txt", "plan-1").await;
    w.post_verify_and_release().await;
    w.put("/vault/plan.txt", "plan-2").await;
    w.lose_protected_copies();
    assert_eq!(w.get("/vault/plan.txt").await, "503 ServiceUnavailable");

    w.lose_catalogue().await;
    assert_eq!(w.replay_and_reopen().await, "not restored /vault/plan.txt");
    w.issue(OWNER, &[("vault", Perm::Rw)]).await;
    assert_eq!(w.get("/vault/plan.txt").await, "plan-1");
}

/// Case 2.
#[tokio::test(flavor = "current_thread")]
async fn every_file_survives_losing_its_protected_copy_after_posting() {
    let mut w = World::unarchived().await;
    w.post().await;
    w.lose_protected_copies();
    assert_eq!(w.view().await, EVERYTHING);
    w.post_verify_and_release().await;
    assert_eq!(w.view().await, EVERYTHING);

    w.lose_catalogue().await;
    assert_eq!(w.replay_and_reopen().await, "no damage");
    w.reissue_keys().await;
    assert_eq!(w.view().await, FROM_RECORDS);

    let tool = Offline::beside(&w);
    tool.seal(&w).unwrap();
    assert_eq!(tool.restore("vault").await, BOTH_RESTORED);
    assert_eq!(
        tool.restore("shelf").await,
        "/shelf/note.txt: restored\nexit 0 "
    );
    assert_eq!(
        tool.files(),
        "600 shelf/note.txt = note-2\n600 vault/album.bin = album\n600 vault/plan.txt = plan-2\n"
    );
}

/// Case 3.
#[tokio::test(flavor = "current_thread")]
async fn a_download_cut_off_in_the_service_is_never_a_short_file() {
    let mut w = World::unarchived().await;
    w.post_verify_and_release().await;
    w.lose_protected_copies();
    w.lose_catalogue().await;
    assert_eq!(w.replay_and_reopen().await, "no damage");
    w.reissue_keys().await;

    w.usenet.drop_next_bodies(1).await;
    assert_eq!(w.get("/vault/album.bin").await, "album");
    w.lose_cache();
    w.usenet.set_hidden(w.album_articles(2)).await;
    assert_eq!(
        w.get("/vault/album.bin").await,
        "cut off after 2097152 bytes"
    );
    w.usenet.set_hidden([]).await;
    assert_eq!(w.view().await, FROM_RECORDS);
}

/// Case 3.
#[tokio::test(flavor = "current_thread")]
async fn a_killed_restore_goes_on_from_the_last_whole_extent() {
    let w = World::unarchived().await;
    w.post_verify_and_release().await;
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let usenet = w.usenet.addr().port();
    let tool = Offline::beside(&w);
    tool.providers(&[usenet, silent.local_addr().unwrap().port()]);
    tool.seal(&w).unwrap();

    // It asks for the second extent once the first is on disk.
    w.usenet.set_hidden(w.album_articles(1)).await;
    let mut child = tool
        .command(&RESTORE_VAULT)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let asked = tokio::time::timeout(HOLD_TIMEOUT, silent.accept()).await;
    let _held = asked.expect("the tool asks the silent server").unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(tool.files(), "600 unfinished, 1048576 bytes\n");

    tool.providers(&[usenet]);
    assert_eq!(
        tool.restore("vault").await,
        format!("/vault/album.bin: {MISSING}\n/vault/plan.txt: restored\nexit 1 {SOME_FAILED}")
    );
    assert_eq!(
        tool.files(),
        "600 unfinished, 1048576 bytes\n600 vault/plan.txt = plan-2\n"
    );

    w.usenet.set_hidden(w.album_articles(0)).await;
    assert_eq!(tool.restore("vault").await, BOTH_RESTORED);
    assert_eq!(
        tool.files(),
        "600 vault/album.bin = album\n600 vault/plan.txt = plan-2\n"
    );
}

/// Case 3.
#[tokio::test(flavor = "current_thread")]
async fn a_restore_resumed_from_a_newer_kit_does_not_mix_versions() {
    let w = World::unarchived().await;
    w.post_verify_and_release().await;
    let tool = Offline::beside(&w);
    tool.seal(&w).unwrap();
    w.usenet.set_hidden(w.album_articles(1)).await;
    assert_eq!(
        tool.restore("vault").await,
        format!("/vault/album.bin: {MISSING}\n/vault/plan.txt: restored\nexit 1 {SOME_FAILED}")
    );
    w.usenet.set_hidden([]).await;

    w.put("/vault/album.bin", "plan-1").await;
    w.put("/vault/plan.txt", "plan-3").await;
    w.post_verify_and_release().await;
    tool.seal(&w).unwrap();
    assert_eq!(
        tool.restore("vault").await,
        "/vault/album.bin: restored\n/vault/plan.txt: restored beside\nexit 0 "
    );
    assert_eq!(
        tool.files(),
        "\
600 unfinished, 1048576 bytes
600 _unmapped/vault/%70%6C%61%6E%2E%74%78%74 = plan-3
600 vault/album.bin = plan-1
600 vault/plan.txt = plan-2
"
    );
}

/// Case 3.
#[tokio::test(flavor = "current_thread")]
async fn a_short_download_folder_restores_only_whole_files() {
    let w = World::unarchived().await;
    w.post_verify_and_release().await;
    let tool = Offline::beside(&w);
    let extents = tool.seal(&w).unwrap();
    fs::create_dir(tool.0.join("downloads")).unwrap();
    let cut_short = w.album_articles(2);
    let mut short = None;
    for extent in &extents {
        let pinned = w.rig.bridge.safety.stored(&format!("x/{}", extent.id));
        let sealed = pinned.unwrap().bytes;
        for (span, article) in article_spans(extent.cipher_size)
            .iter()
            .zip(&extent.articles)
        {
            let name = article.yenc_name.as_ref().unwrap();
            let payload = &sealed[span.start as usize..][..span.len as usize];
            let file = tool.0.join("downloads").join(name);
            fs::write(&file, payload).unwrap();
            if cut_short.contains(&article.message_id) {
                short = Some((file, payload.to_vec()));
            }
        }
    }
    let (file, payload) = short.unwrap();
    fs::write(&file, &payload[..payload.len() / 2]).unwrap();

    let args = [
        "decrypt",
        "--bucket",
        "vault",
        "--from-dir",
        "downloads",
        "--out",
        "out",
    ];
    assert_eq!(
        tool.run(&args).await,
        format!("/vault/album.bin: {MISSING}\n/vault/plan.txt: restored\nexit 1 {SOME_FAILED}")
    );
    assert_eq!(
        tool.files(),
        "600 unfinished, 2097152 bytes\n600 vault/plan.txt = plan-2\n"
    );
    fs::write(&file, &payload).unwrap();
    assert_eq!(tool.run(&args).await, BOTH_RESTORED);
    assert_eq!(
        tool.files(),
        "600 vault/album.bin = album\n600 vault/plan.txt = plan-2\n"
    );
}

/// Case 4.
#[tokio::test(flavor = "current_thread")]
async fn the_catalogue_comes_back_only_once_its_keys_do() {
    let mut w = World::unarchived().await;
    w.post_verify_and_release().await;
    w.lose_protected_copies();
    w.lose_catalogue().await;
    w.hold(&[WRONG_KEK]);
    assert_eq!(w.replay_and_reopen().await, "9 unreadable records");
    assert_eq!(w.texts("SELECT name FROM buckets"), [""; 0]);

    w.hold(&[KEK_1]);
    assert_eq!(w.replay_and_reopen().await, "no damage");
    assert_eq!(
        w.view().await,
        "\
owner: vault refused, shelf refused, empty refused
reader: vault refused, shelf refused, empty refused
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: 403 InvalidAccessKeyId
/vault/plan.txt: 403 InvalidAccessKeyId
/vault/gone.txt: 403 InvalidAccessKeyId
/shelf/note.txt: 403 InvalidAccessKeyId
/shelf/trash.txt: 403 InvalidAccessKeyId
"
    );
    w.reissue_keys().await;
    assert_eq!(w.view().await, FROM_RECORDS);
}

async fn changed_after_key_rotation() -> World {
    let mut w = World::unarchived().await;
    w.post_verify_and_release().await;
    w.hold(&[KEK_1, KEK_2]);
    w.put("/vault/plan.txt", "plan-3").await;
    w.delete("/shelf/note.txt").await;
    w.revoke(READER).await;
    w.post_verify_and_release().await;
    w
}

/// Case 4.
#[tokio::test(flavor = "current_thread")]
async fn with_only_the_older_key_the_files_are_as_of_the_rotation() {
    let mut w = changed_after_key_rotation().await;
    w.lose_catalogue().await;
    w.hold(&[KEK_1]);
    assert_eq!(w.replay_and_reopen().await, "2 unreadable records");
    let owned = [("vault", Perm::Rw), ("shelf", Perm::Rw)];
    w.issue(OWNER, &owned).await;
    assert_eq!(
        w.view().await,
        "\
owner: vault rw, shelf rw, empty none
reader: vault refused, shelf refused, empty refused
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: album [album]
/vault/plan.txt: plan-2 [plan-2]
/vault/gone.txt: 404 NoSuchKey
/shelf/note.txt: note-2 [note-2]
/shelf/trash.txt: 404 NoSuchKey
"
    );
    let sealed = Offline::beside(&w).seal(&w);
    assert_eq!(sealed.err(), Some(kit::Error::MissingKek(2)));

    w.hold(&[KEK_1, KEK_2]);
    assert_eq!(w.replay_and_reopen().await, "no damage");
    assert_eq!(
        w.view().await,
        "\
owner: vault rw, shelf rw, empty none
reader: vault refused, shelf refused, empty refused
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: album [album]
/vault/plan.txt: plan-3 [plan-3]
/vault/gone.txt: 404 NoSuchKey
/shelf/note.txt: 404 NoSuchKey
/shelf/trash.txt: 404 NoSuchKey
"
    );
}

/// Case 4.
#[tokio::test(flavor = "current_thread")]
async fn the_tool_restores_nothing_until_it_has_every_key() {
    let w = changed_after_key_rotation().await;
    let tool = Offline::beside(&w);
    tool.seal(&w).unwrap();
    tool.hold(&[KEK_1]);
    assert_eq!(
        tool.restore("vault").await,
        "exit 1 recovery failed: kit index authentication or format check failed\n"
    );
    tool.hold(&[KEK_2]);
    let refused = tool.restore("vault").await;
    assert!(
        refused.ends_with(&format!("exit 1 {SOME_FAILED}")),
        "{refused}"
    );
    assert_eq!(tool.files(), "");
    tool.hold(&[KEK_1, KEK_2]);
    assert_eq!(tool.restore("vault").await, BOTH_RESTORED);
    assert_eq!(
        tool.files(),
        "600 vault/album.bin = album\n600 vault/plan.txt = plan-3\n"
    );
}

/// Case 4.
#[tokio::test(flavor = "current_thread")]
async fn the_tool_names_the_key_version_it_lacks() {
    let w = changed_after_key_rotation().await;
    let tool = Offline::beside(&w);
    tool.seal(&w).unwrap();
    for (keys, why) in [
        (&[KEK_2][..], "the key file has no KEK version 1"),
        (&[WRONG_KEK, KEK_2], "bucket data key authentication failed"),
    ] {
        tool.hold(keys);
        assert_eq!(
            tool.restore("vault").await,
            format!("/vault/album.bin: {why}\n/vault/plan.txt: {why}\nexit 1 {SOME_FAILED}")
        );
        assert_eq!(tool.files(), "");
    }
}

async fn world_and_catalogue_from_before_its_files() -> (World, TestSql) {
    let w = World::empty().await;
    let scratch = Offline::beside(&w);
    let file = scratch.0.join("catalogue.db").display().to_string();
    let file = [SqlValue::Text(file)];
    let db = &w.rig.bridge.catalog.sql.inner;
    db.fixture_query_now("VACUUM INTO ?1", &file).unwrap();

    let copy = TestSql::Sqlite(Box::new(RusqliteSql::open_in_memory().unwrap()));
    let run = |sql: &str| copy.fixture_script(sql).unwrap();
    run("PRAGMA foreign_keys = OFF");
    copy.fixture_query_now("ATTACH ?1 AS file", &file).unwrap();
    let schema = "SELECT type, name, sql FROM file.sqlite_master \
                  WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type != 'table'";
    for row in copy.fixture_query_now(schema, &[]).unwrap() {
        let [SqlValue::Text(kind), SqlValue::Text(name), SqlValue::Text(sql)] = &row[..] else {
            panic!("a schema row is text");
        };
        run(sql);
        if kind == "table" {
            run(&format!(
                "INSERT INTO main.{name} SELECT * FROM file.{name}"
            ));
        }
    }
    run("DETACH file; PRAGMA foreign_keys = ON");

    w.store_files().await;
    w.revoke(REVOKED).await;
    w.post_verify_and_release().await;
    w.lose_protected_copies();
    assert_eq!(w.view().await, EVERYTHING);
    (w, copy)
}

/// Case 4.
#[tokio::test(flavor = "current_thread")]
async fn an_older_catalogue_and_the_records_give_everything_back() {
    let (mut w, copy) = world_and_catalogue_from_before_its_files().await;
    w.replace_catalogue(copy).await;
    let refused = "\nrevoked: vault refused, shelf refused, empty refused\n";
    let view = w.view().await;
    assert!(view.contains(refused), "{view}");

    w.hold(&[WRONG_KEK]);
    assert_eq!(w.replay_and_reopen().await, "9 unreadable records");
    assert_eq!(
        w.view().await,
        "\
owner: vault InternalError, shelf InternalError, empty InternalError
reader: vault InternalError, shelf InternalError, empty InternalError
revoked: vault refused, shelf refused, empty refused
/vault/album.bin: 500 InternalError
/vault/plan.txt: 500 InternalError
/vault/gone.txt: 500 InternalError
/shelf/note.txt: 500 InternalError
/shelf/trash.txt: 500 InternalError
"
    );

    w.hold(&[KEK_1]);
    // Three of the album, one of each other listed version, kept ones too.
    assert_eq!(w.replay(0).await, ("no damage".to_owned(), Some(7)));
    w.bridge().cfg.maintenance = Maintenance::Off;
    assert_eq!(w.view().await, EVERYTHING);
}

#[tokio::test(flavor = "current_thread")]
async fn a_revoked_key_stays_refused_if_maintenance_ends_before_the_replay() {
    let (mut w, copy) = world_and_catalogue_from_before_its_files().await;
    w.replace_catalogue(copy).await;
    w.bridge().cfg.maintenance = Maintenance::Off;
    let view = w.view().await;
    assert!(view.contains("\nrevoked: vault refused"), "{view}");
}
