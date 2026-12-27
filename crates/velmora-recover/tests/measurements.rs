//! What `get` says it measured, against the requests a synthetic server saw,
//! the time outside the tool and the SHA-256 of the files on disk.
#![cfg(feature = "recovery-cli")]

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Cursor, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use velmora::{
    rng::{FillRandom, SystemRng},
    yenc,
};
use velmora_bridge::{
    crypto,
    testkit::TestKek,
    types::{BucketId, ExtentId},
};
use velmora_kit as kit;
use velmora_recover::catalogue::hex;

const KEK: [u8; 32] = [0x41; 32];
/// Each file is a list of extents, and each extent is one article.
const FILES: [(&str, &[usize]); 4] = [
    ("album.bin", &[70_000, 50_000]),
    ("empty.txt", &[]),
    ("notes/plan.txt", &[1_234]),
    ("photo.bin", &[90_000]),
];

#[derive(Clone, Copy)]
enum Fault {
    Missing,
    OtherBytes,
    Slow(Duration),
}

#[derive(Default)]
struct Spool {
    bodies: HashMap<String, Vec<u8>>,
    /// Used up one per request, in order.
    faults: HashMap<String, Vec<Fault>>,
    requests: Vec<String>,
}

fn serve(stream: TcpStream, spool: &Mutex<Spool>) -> std::io::Result<()> {
    let mut lines = BufReader::new(stream.try_clone()?);
    let mut out = stream;
    out.write_all(b"201 synthetic\r\n")?;
    let mut line = String::new();
    while lines.read_line(&mut line)? > 0 {
        let asked = line
            .trim_end()
            .strip_prefix("BODY <")
            .and_then(|id| id.strip_suffix('>'));
        if let Some(id) = asked {
            let (fault, mut payload) = {
                let mut spool = spool.lock().unwrap();
                spool.requests.push(id.to_owned());
                let faults = spool.faults.get_mut(id).filter(|left| !left.is_empty());
                let fault = faults.map(|left| left.remove(0));
                (fault, spool.bodies[id].clone())
            };
            match fault {
                Some(Fault::Missing) => {
                    out.write_all(b"430 no such article\r\n")?;
                    line.clear();
                    continue;
                }
                Some(Fault::OtherBytes) => payload[0] ^= 1,
                Some(Fault::Slow(time)) => std::thread::sleep(time),
                None => (),
            }
            let mut wire = Vec::new();
            let name = yenc::SegmentParams::single("opaque.bin");
            yenc::encode_segment_vec(&mut wire, &name, &payload).unwrap();
            let mut reply = format!("222 0 <{id}>\r\n").into_bytes();
            for row in wire.split_inclusive(|b| *b == b'\n') {
                if row[0] == b'.' {
                    reply.push(b'.');
                }
                reply.extend_from_slice(row);
            }
            reply.extend_from_slice(b".\r\n");
            out.write_all(&reply)?;
        } else {
            out.write_all(b"201 synthetic\r\n")?;
        }
        line.clear();
    }
    Ok(())
}

fn random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    SystemRng.fill_bytes(&mut bytes).unwrap();
    bytes
}

fn article(key: &str, extent: usize) -> String {
    format!("{}-{extent}@example.invalid", key.replace('/', "-"))
}

struct Fixture {
    root: PathBuf,
    spool: Arc<Mutex<Spool>>,
    /// The SHA-256 of each file before it was sealed.
    sealed: Vec<(String, String)>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

impl Fixture {
    fn new() -> Fixture {
        let root = std::env::temp_dir().join(format!("velmora-measure-{}", hex(&random(16))));
        fs::create_dir(&root).unwrap();
        let mut fixture = Fixture {
            root,
            spool: Arc::default(),
            sealed: Vec::new(),
        };
        fixture.seal();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let providers = format!(
            "[[providers]]\nhost = \"127.0.0.1\"\nport = {port}\ntls = false\nmax_conns = 1\n"
        );
        fs::write(fixture.root.join("providers.toml"), providers).unwrap();
        let spool = Arc::clone(&fixture.spool);
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let spool = Arc::clone(&spool);
                // The tool drops a connection after an article fails.
                std::thread::spawn(move || drop(serve(stream, &spool)));
            }
        });
        fixture
    }

    fn seal(&mut self) {
        let bucket = BucketId::new("b_measure");
        let kek = TestKek::with_versions(1, &[(1, KEK)]);
        let bdk = crypto::DataKey::from_bytes([0x42; 32]);
        let (_, wrapped) = crypto::wrap_bdk(&kek, &bucket, &bdk, &mut SystemRng).unwrap();
        let mut entries = vec![kit::Entry::Bucket(kit::Bucket {
            id: bucket.as_str().into(),
            name: "vault".into(),
            bdk_wrapped: wrapped.to_vec(),
            kek_version: 1,
        })];
        let mut extents = Vec::new();
        for (key, sizes) in FILES {
            let mut whole = Vec::new();
            let mut placed = Vec::new();
            for (n, size) in sizes.iter().enumerate() {
                let id = ExtentId::new(format!("x_{}", article(key, n)));
                let plain = random(*size);
                let sealed =
                    crypto::seal_extent(&bdk, &bucket, &id, &plain, &mut SystemRng).unwrap();
                placed.push(json!({
                    "id": id.as_str(), "plain_offset": whole.len(), "plain_size": size,
                }));
                whole.extend_from_slice(&plain);
                extents.push(kit::Entry::Extent(kit::Extent {
                    id: id.as_str().into(),
                    bucket_id: bucket.as_str().into(),
                    plain_size: *size as u64,
                    cipher_size: sealed.ciphertext.len() as u64,
                    media_header: sealed.media_header.to_vec(),
                    wrapped_file_key: sealed.wrapped_file_key.to_vec(),
                    plain_md5: sealed.plain_md5.to_vec(),
                    plain_sha256: sealed.plain_sha256.to_vec(),
                    cipher_sha256: sealed.cipher_sha256.to_vec(),
                    plan_rev: Some(1),
                    parity: None,
                    verified: None,
                    articles: vec![kit::Article {
                        message_id: article(key, n),
                        newsgroup: "alt.test".into(),
                        payload_sha256: sealed.cipher_sha256.to_vec(),
                        yenc_name: Some("opaque.bin".into()),
                    }],
                }));
                let mut spool = self.spool.lock().unwrap();
                spool.bodies.insert(article(key, n), sealed.ciphertext);
            }
            let object = json!({
                "bucket_id": bucket.as_str(), "key": key, "generation_id": format!("g_{key}"),
                "size": whole.len(), "etag": hex(&md5::compute(&whole).0), "content_type": null,
                "headers": {}, "checksum": null, "user_meta": {}, "extents": placed,
            });
            entries.push(kit::Entry::Object(serde_json::from_value(object).unwrap()));
            let digest = hex(&Sha256::digest(&whole));
            self.sealed.push((key.to_owned(), digest));
        }
        entries.extend(extents);

        let mut index = Cursor::new(Vec::new());
        kit::write_index(&mut index, "measure", &kek, &entries).unwrap();
        let index = index.into_inner();
        let manifest = json!({
            "format_version": 1, "kit_id": "measure", "built_at": "2026-01-01T00:00:00Z",
            "source_counts": {}, "tool_version": "test",
            "files": [{
                "path": "index.vki", "bytes": index.len(), "sha256": hex(&Sha256::digest(&index)),
            }],
        })
        .to_string();
        let digest = hex(&Sha256::digest(&manifest));
        fs::write(self.root.join("index.vki"), index).unwrap();
        fs::write(self.root.join("manifest.json"), manifest).unwrap();
        fs::write(self.root.join("manifest.json.sha256"), digest).unwrap();
        fs::write(self.root.join("key"), KEK).unwrap();
    }

    fn fail(&self, id: &str, faults: &[Fault]) {
        let mut spool = self.spool.lock().unwrap();
        spool.faults.insert(id.to_owned(), faults.to_vec());
    }

    fn cipher_bytes(&self, ids: &[String]) -> usize {
        let spool = self.spool.lock().unwrap();
        ids.iter().map(|id| spool.bodies[id].len()).sum()
    }

    fn get(&self, out: &str) -> Run {
        self.get_with(out, &[])
    }

    #[expect(clippy::disallowed_methods, clippy::disallowed_types)]
    fn get_with(&self, out: &str, more: &[&str]) -> Run {
        self.spool.lock().unwrap().requests.clear();
        let started = Instant::now();
        let done = Command::new(env!("CARGO_BIN_EXE_velmora-recover"))
            .current_dir(&self.root)
            .args(["--kit", ".", "--kek-file", "key", "get", "--bucket"])
            .args(["vault", "--providers", "providers.toml", "--out", out])
            .args(more)
            .output()
            .unwrap();
        let outside = started.elapsed();
        let last = String::from_utf8(done.stdout).unwrap();
        let mut last: Value = serde_json::from_str(last.lines().last().unwrap()).unwrap();
        let elapsed = last["run"]["elapsed_ms"].take().as_u64();
        Run {
            exit: done.status.code().unwrap(),
            last,
            elapsed: Duration::from_millis(elapsed.expect("the time is recorded")),
            outside,
            requests: self.spool.lock().unwrap().requests.clone(),
        }
    }

    /// The SHA-256 of every restored file, read back from disk.
    fn on_disk(&self, out: &str) -> Vec<(String, String)> {
        let vault = self.root.join(out).join("vault");
        let read = |key: &str| fs::read(vault.join(Path::new(key)));
        let found = FILES.iter().filter_map(|(key, _)| {
            let bytes = read(key).ok()?;
            Some(((*key).to_owned(), hex(&Sha256::digest(bytes))))
        });
        found.collect()
    }
}

#[expect(clippy::disallowed_types)]
struct Run {
    exit: i32,
    last: Value,
    elapsed: Duration,
    outside: Duration,
    requests: Vec<String>,
}

fn every_article() -> Vec<String> {
    let each = |(key, sizes): &(&str, &[usize])| {
        let key = (*key).to_owned();
        (0..sizes.len()).map(move |n| article(&key, n))
    };
    FILES.iter().flat_map(each).collect()
}

#[test]
fn a_clean_restore_reports_its_time_and_retries_and_the_files_match() {
    let kit = Fixture::new();
    let slow = Duration::from_millis(300);
    kit.fail(&article("album.bin", 1), &[Fault::Missing]);
    kit.fail(&article("notes/plan.txt", 0), &[Fault::Slow(slow)]);
    kit.fail(&article("photo.bin", 0), &[Fault::OtherBytes]);

    let run = kit.get("clean");
    assert_eq!(run.exit, 0);
    assert_eq!(kit.on_disk("clean"), kit.sealed);
    assert_eq!(run.requests.len(), 6, "{:?}", run.requests);
    assert_eq!(
        run.last,
        json!({"recovered": 4, "failed": 0, "unmapped": 0, "run": {
            "covers_selection": true,
            "elapsed_ms": null,
            "attempts": 6,
            "retries": 2,
            "article_bytes": kit.cipher_bytes(&every_article()),
            "reused_extents": 0,
        }})
    );
    assert!(
        slow <= run.elapsed && run.elapsed <= run.outside,
        "{slow:?} <= {:?} <= {:?}",
        run.elapsed,
        run.outside
    );
}

#[test]
fn a_partial_restore_and_its_resume_never_stand_for_the_whole() {
    let kit = Fixture::new();
    let lost = article("album.bin", 1);
    kit.fail(&lost, &[Fault::Missing, Fault::Missing]);

    let partial = kit.get("out");
    assert_eq!(partial.exit, 1);
    assert_eq!(kit.on_disk("out"), kit.sealed[1..]);
    assert_eq!(partial.requests.len(), 5, "{:?}", partial.requests);
    let mut arrived = every_article();
    arrived.retain(|id| *id != lost);
    assert_eq!(
        partial.last,
        json!({"recovered": 3, "failed": 1, "unmapped": 0, "run": {
            "covers_selection": false,
            "elapsed_ms": null,
            "attempts": 5,
            "retries": 1,
            "article_bytes": kit.cipher_bytes(&arrived),
            "reused_extents": 0,
        }})
    );

    // Every file is right now, but this run fetched one article of four.
    let resumed = kit.get("out");
    assert_eq!(resumed.exit, 0);
    assert_eq!(kit.on_disk("out"), kit.sealed);
    assert_eq!(resumed.requests, [lost.as_str()]);
    assert_eq!(
        resumed.last,
        json!({"recovered": 4, "failed": 0, "unmapped": 0, "run": {
            "covers_selection": false,
            "elapsed_ms": null,
            "attempts": 1,
            "retries": 0,
            "article_bytes": kit.cipher_bytes(&[lost]),
            "reused_extents": 3,
        }})
    );

    let clean = kit.get("clean");
    assert_eq!(kit.on_disk("clean"), kit.sealed);
    assert_eq!(clean.requests, every_article());
    assert_eq!(clean.last["run"]["covers_selection"], true);
}

#[test]
fn an_object_without_extents_counts_only_for_the_run_that_wrote_it() {
    let kit = Fixture::new();
    let only = ["--key", "empty.txt"];
    let last = |covers: bool| {
        json!({"recovered": 1, "failed": 0, "unmapped": 0, "run": {
            "covers_selection": covers,
            "elapsed_ms": null,
            "attempts": 0,
            "retries": 0,
            "article_bytes": 0,
            "reused_extents": 0,
        }})
    };
    assert_eq!(kit.get_with("out", &only).last, last(true));
    assert_eq!(kit.on_disk("out"), kit.sealed[1..2]);
    assert_eq!(kit.get_with("out", &only).last, last(false));

    // Every article is fetched here, but the empty file was already there.
    let rest = kit.get("out");
    assert_eq!(rest.requests, every_article());
    assert_eq!(rest.last["recovered"], 4);
    assert_eq!(rest.last["run"]["reused_extents"], 0);
    assert_eq!(rest.last["run"]["covers_selection"], false);
}

#[test]
fn a_try_counts_even_when_no_provider_accepts_a_connection() {
    let kit = Fixture::new();
    let dead = "[[providers]]\nhost = \"127.0.0.1\"\nport = 1\ntls = false\nmax_conns = 1\n";
    fs::write(kit.root.join("providers.toml"), dead).unwrap();

    // Two tries for the first article of each file that has one.
    let run = kit.get("out");
    assert_eq!(run.exit, 1);
    assert!(run.requests.is_empty(), "{:?}", run.requests);
    assert_eq!(
        run.last,
        json!({"recovered": 1, "failed": 3, "unmapped": 0, "run": {
            "covers_selection": false,
            "elapsed_ms": null,
            "attempts": 6,
            "retries": 3,
            "article_bytes": 0,
            "reused_extents": 0,
        }})
    );
}
