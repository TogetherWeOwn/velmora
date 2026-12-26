//! The network is replaced by [`Mem`], an in-memory [`Transport`]. Its
//! `read` hands bytes over the way `worker::Socket` (worker 0.8.7) does:
//! the runtime delivers a chunk, the chunk is copied into a `Vec`, the
//! caller's buffer takes what fits and the rest is split off into a new
//! `Vec` for the next call. `write_all` copies the bytes once, as the
//! socket does into a `Uint8Array`. No TLS is involved: the in-Worker TLS
//! of a proxied provider is not part of this benchmark.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_lossless,
    )
)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use velmora::nntp::{NntpClient, NntpConfig, PostOutcome};
use velmora::rng::FillRandom;
use velmora::transport::Transport;
use velmora_bridge::crypto::{open_range, seal_extent, DataKey, SealedExtent};
use velmora_bridge::fetch::{bench_check_payload, bench_place_payload};
use velmora_bridge::plan::plan_seeded;
use velmora_bridge::post::bench_render_article;
use velmora_bridge::{ArticleRow, BucketId, ExtentId, ExtentRow, ExtentState, SafetyState, UnixMs};

/// A fixed xorshift stream. The benchmark needs the same bytes on every
/// run, not secrecy: nothing sealed here leaves the process.
pub struct FixedRng(u64);

impl FillRandom for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> velmora::error::Result<()> {
        for b in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0.to_le_bytes()[4];
        }
        Ok(())
    }
}

fn now<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("the in-memory transport never waits"),
    }
}

pub struct Mem<'a> {
    script: &'a [u8],
    chunk: usize,
    held: Vec<u8>,
    sent: Vec<u8>,
    sent_total: usize,
    wire: Option<Vec<u8>>,
}

impl<'a> Mem<'a> {
    pub fn new(script: &'a [u8], chunk: usize) -> Self {
        Mem {
            script,
            chunk: chunk.max(1),
            held: Vec::new(),
            sent: Vec::new(),
            sent_total: 0,
            wire: None,
        }
    }

    pub fn recording(script: &'a [u8], chunk: usize) -> Self {
        Mem {
            wire: Some(Vec::new()),
            ..Mem::new(script, chunk)
        }
    }

    pub fn wire(&self) -> &[u8] {
        self.wire.as_deref().unwrap_or_default()
    }
}

impl Transport for Mem<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut data = match self.held.is_empty() {
            false => std::mem::take(&mut self.held),
            true => {
                let n = self.chunk.min(self.script.len());
                let (head, rest) = self.script.split_at(n);
                self.script = rest;
                head.to_vec()
            }
        };
        let n = buf.len().min(data.len());
        self.held = data.split_off(n);
        buf[..n].copy_from_slice(&data);
        Ok(n)
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.sent.clear();
        self.sent.extend_from_slice(buf);
        self.sent_total += buf.len();
        if let Some(wire) = self.wire.as_mut() {
            wire.extend_from_slice(buf);
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn config() -> NntpConfig {
    NntpConfig {
        host: "bench.invalid".into(),
        port: 563,
        tls: true,
        allow_insecure_plaintext: false,
        username: None,
        password: None,
        timeout: Duration::from_secs(30),
        max_pipelined: 1,
        max_article_bytes: velmora::transport::MAX_ARTICLE_BYTES,
    }
}

const GREETING: &[u8] = b"200 bench\r\n200 reader\r\n";

pub struct Bench {
    bdk: DataKey,
    bucket: BucketId,
    plain: Vec<u8>,
    sealed: SealedExtent,
    extent: ExtentRow,
    rows: Vec<ArticleRow>,
    articles: Vec<Vec<u8>>,
    bodies: Vec<Vec<u8>>,
    post_script: Vec<u8>,
    body_script: Vec<u8>,
}

fn dot_stuff(body: &[u8], out: &mut Vec<u8>) {
    for line in body.split_inclusive(|&b| b == b'\n') {
        if line.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(line);
    }
}

impl Bench {
    pub fn new(plain_len: usize) -> Self {
        let mut rng = FixedRng(0x9E37_79B9_7F4A_7C15);
        let mut plain = vec![0u8; plain_len];
        rng.fill_bytes(&mut plain).expect("fixed rng fills plain");
        let bdk = DataKey::from_bytes([7u8; 32]);
        let bucket = BucketId::mint([1; 8]);
        let id = ExtentId::mint([2; 13]);
        let sealed = seal_extent(&bdk, &bucket, &id, &plain, &mut rng).expect("seal extent");
        let cipher = &sealed.ciphertext;
        let cipher_size = cipher.len() as u64;
        let (_, rows) = plan_seeded(
            &mut rng,
            1_800_000_000,
            &["alt.binaries.test"],
            &id,
            cipher_size,
            |span| {
                let start = usize::try_from(span.start).expect("span start fits in usize");
                let end = usize::try_from(span.start + span.len).expect("span end fits in usize");
                let payload = &cipher[start..end];
                Some(velmora_bridge::post::bench_sha256(payload))
            },
        )
        .expect("plan seeded articles");
        let extent = ExtentRow {
            id,
            bucket_id: bucket.clone(),
            generation_id: None,
            state: ExtentState::Committed,
            seq: Some(0),
            plain_offset: Some(0),
            plain_size: plain.len() as u64,
            cipher_size,
            media_header: sealed.media_header.to_vec(),
            key_mode: 1,
            wrapped_file_key: Some(sealed.wrapped_file_key.to_vec()),
            plain_md5: sealed.plain_md5,
            plain_sha256: sealed.plain_sha256,
            cipher_sha256: sealed.cipher_sha256,
            safety_state: SafetyState::Held,
            article_count: Some(u32::try_from(rows.len()).expect("article count fits in u32")),
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: UnixMs(0),
        };
        let total = u32::try_from(rows.len()).expect("article count fits in u32");
        let mut articles = Vec::new();
        let mut bodies = Vec::new();
        let mut post_script = GREETING.to_vec();
        let mut body_script = GREETING.to_vec();
        for row in &rows {
            let payload = payload_of(cipher, row);
            let article =
                bench_render_article(row, total, cipher_size, payload).expect("render article");
            let at = article
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("article header separator")
                + 4;
            let body = article[at..].to_vec();
            post_script.extend_from_slice(b"340 send\r\n240 posted\r\n");
            body_script
                .extend_from_slice(format!("222 0 <{}> body\r\n", row.message_id).as_bytes());
            dot_stuff(&body, &mut body_script);
            body_script.extend_from_slice(b".\r\n");
            articles.push(article);
            bodies.push(body);
        }
        Bench {
            bdk,
            bucket,
            plain,
            sealed,
            extent,
            rows,
            articles,
            bodies,
            post_script,
            body_script,
        }
    }

    pub fn plain_len(&self) -> usize {
        self.plain.len()
    }

    pub fn article_count(&self) -> usize {
        self.rows.len()
    }

    fn cipher(&self) -> &[u8] {
        &self.sealed.ciphertext
    }

    pub fn ingest(&self) -> u8 {
        let mut rng = FixedRng(1);
        let id = ExtentId::mint([3; 13]);
        let sealed =
            seal_extent(&self.bdk, &self.bucket, &id, &self.plain, &mut rng).expect("seal extent");
        sealed.cipher_sha256[0] ^ sealed.plain_md5[0] ^ sealed.plain_sha256[0]
    }

    pub fn post_load_check(&self) -> bool {
        velmora_bridge::post::bench_sha256(self.cipher()) == self.extent.cipher_sha256
    }

    pub fn post_payload_check(&self) -> bool {
        self.rows.iter().all(|row| {
            velmora_bridge::post::bench_sha256(payload_of(self.cipher(), row)) == row.payload_sha256
        })
    }

    pub fn post_render(&self) -> usize {
        let total = u32::try_from(self.rows.len()).expect("article count fits in u32");
        self.rows
            .iter()
            .map(|row| {
                let payload = payload_of(self.cipher(), row);
                bench_render_article(row, total, self.extent.cipher_size, payload)
                    .expect("render article")
                    .len()
            })
            .sum()
    }

    pub fn post_send(&self, chunk: usize) -> usize {
        now(async {
            let mem = Mem::new(&self.post_script, chunk);
            let mut client = NntpClient::connect(mem, &config())
                .await
                .expect("connect in-memory nntp");
            for (row, article) in self.rows.iter().zip(&self.articles) {
                let out = client
                    .post_article(&row.message_id, article)
                    .await
                    .expect("post article");
                assert!(matches!(out, PostOutcome::Posted));
            }
            self.articles.len()
        })
    }

    pub fn post(&self, chunk: usize) -> usize {
        assert!(self.post_load_check());
        let total = u32::try_from(self.rows.len()).expect("article count fits in u32");
        now(async {
            let mem = Mem::new(&self.post_script, chunk);
            let mut client = NntpClient::connect(mem, &config())
                .await
                .expect("connect in-memory nntp");
            let mut sent = 0;
            for row in &self.rows {
                let payload = payload_of(self.cipher(), row);
                assert!(velmora_bridge::post::bench_sha256(payload) == row.payload_sha256);
                let article = bench_render_article(row, total, self.extent.cipher_size, payload)
                    .expect("render article");
                let out = client
                    .post_article(&row.message_id, &article)
                    .await
                    .expect("post article");
                assert!(matches!(out, PostOutcome::Posted));
                sent += article.len();
            }
            sent
        })
    }

    pub fn verify_read(&self, chunk: usize) -> usize {
        now(async {
            let mem = Mem::new(&self.body_script, chunk);
            let mut client = NntpClient::connect(mem, &config())
                .await
                .expect("connect in-memory nntp");
            let mut wire = Vec::new();
            let mut read = 0;
            for row in &self.rows {
                wire.clear();
                client
                    .body_to(&row.message_id, &mut wire)
                    .await
                    .expect("read body");
                read += wire.len();
            }
            read
        })
    }

    pub fn verify_check(&self) -> usize {
        self.rows
            .iter()
            .zip(&self.bodies)
            .map(|(row, body)| {
                bench_check_payload(row, body)
                    .expect("verify payload")
                    .len()
            })
            .sum()
    }

    pub fn verify(&self, chunk: usize) -> usize {
        now(async {
            let mem = Mem::new(&self.body_script, chunk);
            let mut client = NntpClient::connect(mem, &config())
                .await
                .expect("connect in-memory nntp");
            let mut wire = Vec::new();
            let mut good = 0;
            for row in &self.rows {
                wire.clear();
                client
                    .body_to(&row.message_id, &mut wire)
                    .await
                    .expect("read body");
                good += bench_check_payload(row, &wire)
                    .expect("verify payload")
                    .len();
            }
            good
        })
    }

    pub fn bodies(&self, chunk: usize) -> Vec<u8> {
        now(async {
            let mem = Mem::new(&self.body_script, chunk);
            let mut client = NntpClient::connect(mem, &config())
                .await
                .expect("connect in-memory nntp");
            let mut all = Vec::new();
            let mut wire = Vec::new();
            for row in &self.rows {
                wire.clear();
                client
                    .body_to(&row.message_id, &mut wire)
                    .await
                    .expect("read body");
                all.extend_from_slice(&(wire.len() as u64).to_be_bytes());
                all.extend_from_slice(&wire);
            }
            all
        })
    }

    pub fn cold_fetch(&self, chunk: usize) -> Vec<u8> {
        let mut cipher = vec![0u8; self.cipher().len()];
        now(async {
            let mem = Mem::new(&self.body_script, chunk);
            let mut client = NntpClient::connect(mem, &config())
                .await
                .expect("connect in-memory nntp");
            let mut wire = Vec::new();
            for row in &self.rows {
                wire.clear();
                client
                    .body_to(&row.message_id, &mut wire)
                    .await
                    .expect("read body");
                let start = usize::try_from(row.cipher_offset).expect("cipher offset fits usize");
                let len = usize::try_from(row.cipher_len).expect("cipher len fits usize");
                let place = &mut cipher[start..start + len];
                assert!(bench_place_payload(row, &wire, place));
            }
        });
        assert!(velmora_bridge::post::bench_sha256(&cipher) == self.extent.cipher_sha256);
        cipher
    }

    pub fn open(&self, cipher: &[u8]) -> Vec<u8> {
        let mut plain = vec![0u8; self.plain.len()];
        let n = open_range(
            &self.bdk,
            &self.bucket,
            &self.extent,
            0,
            cipher,
            0,
            &mut plain,
        )
        .expect("open extent range");
        assert_eq!(n, plain.len());
        plain
    }

    pub fn cold(&self, chunk: usize) -> u8 {
        let cipher = self.cold_fetch(chunk);
        let plain = self.open(&cipher);
        plain[plain.len() / 2]
    }

    pub fn cold_open(&self) -> u8 {
        let plain = self.open(self.cipher());
        plain[plain.len() / 2]
    }
}

pub const FINGERPRINT: u32 = 0x2e00_38fe;

pub fn fingerprint() -> u32 {
    use velmora::yenc::{encode_body, encode_body_vec};
    use velmora_bridge::post::bench_sha256 as sha256;

    // FIPS 180-4, "abc"; then a length that takes the multi-block path.
    assert_eq!(
        sha256(b"abc")[..4],
        [0xba, 0x78, 0x16, 0xbf],
        "SHA-256 known answer"
    );
    let bench = Bench::new(1_700_000);
    let mut all = Vec::new();
    all.extend_from_slice(bench.cipher());
    all.extend_from_slice(&bench.sealed.cipher_sha256);
    all.extend_from_slice(&bench.sealed.plain_sha256);
    all.extend_from_slice(&bench.sealed.plain_md5);
    for (row, article) in bench.rows.iter().zip(&bench.articles) {
        let payload = payload_of(bench.cipher(), row);
        assert_eq!(sha256(payload), row.payload_sha256);
        let (mut fast, mut reference) = (Vec::new(), Vec::new());
        let crc = encode_body_vec(&mut fast, payload);
        assert_eq!(
            encode_body(&mut reference, payload).expect("encode yenc"),
            crc
        );
        assert!(fast == reference, "yEnc encoders differ");
        all.extend_from_slice(article);
    }
    let mut rng = FixedRng(3);
    for len in (0..400).chain([4095, 4096, 4097, 8191, 70_001]) {
        let mut data = vec![0u8; len];
        rng.fill_bytes(&mut data).expect("fixed rng fills data");
        for dense in [false, true] {
            if dense {
                for b in data.iter_mut().step_by(3) {
                    *b = [214, 224, 227, 19][usize::from(*b) % 4];
                }
            }
            let (mut fast, mut reference) = (Vec::new(), Vec::new());
            let crc = encode_body_vec(&mut fast, &data);
            assert_eq!(
                encode_body(&mut reference, &data).expect("encode yenc"),
                crc
            );
            assert!(fast == reference, "yEnc encoders differ at {len} bytes");
            all.extend_from_slice(&fast);
        }
    }
    let mut rng = FixedRng(5);
    let mut roll = move || {
        let mut b = [0u8; 4];
        rng.fill_bytes(&mut b).expect("fixed rng fills roll");
        u32::from_le_bytes(b) as usize
    };
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..3000 {
        let mut body = Vec::new();
        let mut decoded = 0usize;
        for _ in 0..roll() % 5 {
            let len = roll() % 150;
            let line_at = body.len();
            let mut i = 0;
            while i < len {
                let r = roll();
                let b = match r % 9 {
                    0 | 1 => b'=',
                    2 => b'}',
                    _ => match r.to_le_bytes()[1] {
                        b'\n' | b'\r' => b'x',
                        b => b,
                    },
                };
                // No `=y` at the start of a line: that is a keyword line.
                body.push(if i == 1 && b == b'y' { b'z' } else { b });
                i += 1;
            }
            let mut at = line_at;
            while at < body.len() {
                at += if body[at] == b'=' { 2 } else { 1 };
                decoded += 1;
            }
            body.extend_from_slice(b"\r\n");
        }
        let declared = match roll() % 2 {
            0 => decoded,
            _ => decoded.saturating_sub(roll() % 40),
        };
        let dst_len = (declared + 16).saturating_sub(roll() % 33);
        let mut article = format!("=ybegin line=128 size={declared} name=t\r\n").into_bytes();
        article.extend_from_slice(&body);
        article.extend_from_slice(b"=yend\r\n");
        let mut dst = vec![0xA5u8; dst_len];
        match velmora::yenc::decode_part_to("<m@x>", &article, &mut dst) {
            Ok(part) => {
                accepted += 1;
                all.extend_from_slice(&(part.written as u64).to_be_bytes());
            }
            Err(err) => {
                refused += 1;
                all.extend_from_slice(err.to_string().as_bytes());
            }
        }
        all.extend_from_slice(&dst);
    }
    assert!(
        accepted > 200 && refused > 200,
        "{accepted} accepted, {refused} refused"
    );
    let (mut good, mut bad) = (0, 0);
    for case in 0..400usize {
        let len = 1 + roll() % 3000;
        let mut data = vec![0u8; len];
        for b in data.iter_mut() {
            *b = match roll() % 4 {
                0 => [214, 224, 227, 19, 0, 10, 13, 61][roll() % 8],
                _ => roll().to_le_bytes()[0],
            };
        }
        let multipart = case % 2 == 1;
        let params = velmora::yenc::SegmentParams {
            name: "t".into(),
            part: if multipart { 2 } else { 1 },
            total: if multipart { 3 } else { 1 },
            begin: if multipart { 1001 } else { 1 },
            end: if multipart {
                1000 + len as u64
            } else {
                len as u64
            },
            file_size: if multipart {
                1000 + len as u64 + 7
            } else {
                len as u64
            },
        };
        let mut article = Vec::new();
        velmora::yenc::encode_segment_vec(&mut article, &params, &data)
            .expect("encode yenc segment");
        let wrong = case % 4 >= 2;
        if wrong {
            let tail = article.len() - 3;
            article[tail] = if article[tail] == b'0' { b'1' } else { b'0' };
        }
        const CANARY: usize = 32;
        let window = len + roll() % 17;
        let mut buf = vec![0x5Au8; CANARY + window + CANARY];
        let out =
            velmora::yenc::decode_part_to("<m@x>", &article, &mut buf[CANARY..CANARY + window]);
        assert!(
            buf[..CANARY]
                .iter()
                .chain(&buf[CANARY + window..])
                .all(|&b| b == 0x5A),
            "the decoder wrote outside its destination"
        );
        match out {
            Ok(part) => {
                assert!(!wrong, "a wrong checksum was accepted");
                assert!(
                    buf[CANARY..CANARY + part.written] == data[..],
                    "decoded bytes differ"
                );
                good += 1;
                all.extend_from_slice(&(part.written as u64).to_be_bytes());
            }
            Err(err) => {
                assert!(wrong, "a right part was refused: {err}");
                bad += 1;
                all.extend_from_slice(err.to_string().as_bytes());
            }
        }
        all.extend_from_slice(&buf);
    }
    assert!(good > 100 && bad > 100, "{good} accepted, {bad} refused");
    for _ in 0..200usize {
        let len = 17 + roll() % 3000;
        let data: Vec<u8> = (0..len).map(|_| roll().to_le_bytes()[0]).collect();
        let params = velmora::yenc::SegmentParams {
            name: "t".into(),
            part: 2,
            total: 3,
            begin: 1001,
            end: 1000 + len as u64,
            file_size: 1000 + len as u64 + 7,
        };
        let mut article = Vec::new();
        velmora::yenc::encode_segment_vec(&mut article, &params, &data)
            .expect("encode yenc segment");
        const CANARY: usize = 32;
        let window = len - 1 - roll() % 16;
        let mut buf = vec![0x5Au8; CANARY + window + CANARY];
        let out =
            velmora::yenc::decode_part_to("<m@x>", &article, &mut buf[CANARY..CANARY + window]);
        assert!(out.is_err(), "a part longer than its window was accepted");
        assert!(
            buf[..CANARY]
                .iter()
                .chain(&buf[CANARY + window..])
                .all(|&b| b == 0x5A),
            "the decoder wrote outside its destination"
        );
    }
    let mut posts: Vec<Vec<u8>> = bench.articles.clone();
    posts.push(b".\r\n..\r\n.x\r\nend".to_vec());
    posts.push(b"a\r\n.\r\n.\r\n.".to_vec());
    let refused_posts = [b"a\rb".to_vec(), b"a\nb".to_vec(), b"a\r\nb\r".to_vec()];
    let mut script = GREETING.to_vec();
    for _ in 0..posts.len() + refused_posts.len() {
        script.extend_from_slice(b"340 send\r\n240 posted\r\n");
    }
    let wire = now(async {
        let mut client = NntpClient::connect(Mem::recording(&script, 4096), &config())
            .await
            .expect("connect recording nntp");
        for (i, article) in posts.iter().enumerate() {
            let out = client
                .post_article(&format!("p{i}.m1@bench.invalid"), article)
                .await
                .expect("post article");
            assert!(matches!(out, PostOutcome::Posted));
        }
        for (i, article) in refused_posts.iter().enumerate() {
            match client
                .post_article(&format!("r{i}.m1@bench.invalid"), article)
                .await
            {
                Ok(_) => panic!("an article with a bare CR or LF was sent"),
                Err(err) => all.extend_from_slice(err.to_string().as_bytes()),
            }
        }
        client.into_inner().wire().to_vec()
    });
    for stuffed in [
        &b"..\r\n...\r\n..x\r\nend\r\n.\r\n"[..],
        b"a\r\n..\r\n..\r\n..\r\n.\r\n",
    ] {
        assert!(
            wire.windows(stuffed.len()).any(|w| w == stuffed),
            "an article is not dot-stuffed on the wire"
        );
    }
    all.extend_from_slice(&wire);
    let bodies = bench.bodies(65536);
    for chunk in [1, 7, 4096] {
        assert!(
            bench.bodies(chunk) == bodies,
            "BODY bytes differ at {chunk}-byte reads"
        );
    }
    all.extend_from_slice(&bodies);
    for chunk in [1, 7, 4096, 65536] {
        let cipher = bench.cold_fetch(chunk);
        assert!(cipher == bench.cipher(), "read back differs");
        assert!(
            bench.open(&cipher) == bench.plain,
            "opened plaintext differs"
        );
    }
    let d = sha256(&all);
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

fn payload_of<'a>(cipher: &'a [u8], row: &ArticleRow) -> &'a [u8] {
    let start = usize::try_from(row.cipher_offset).expect("cipher offset fits usize");
    let len = usize::try_from(row.cipher_len).expect("cipher len fits usize");
    &cipher[start..start + len]
}

#[cfg(target_arch = "wasm32")]
mod exports {
    use super::Bench;
    use std::cell::RefCell;

    thread_local! {
        static BENCH: RefCell<Option<Bench>> = const { RefCell::new(None) };
    }

    fn with<R>(f: impl FnOnce(&Bench) -> R) -> R {
        BENCH.with(|b| f(b.borrow().as_ref().expect("call setup first")))
    }

    fn to_u32(n: usize) -> u32 {
        u32::try_from(n).expect("wasm32 usize fits in u32")
    }

    #[no_mangle]
    pub extern "C" fn setup(plain_len: u32) -> u32 {
        let bench = Bench::new(plain_len as usize);
        let n = to_u32(bench.article_count());
        BENCH.with(|b| *b.borrow_mut() = Some(bench));
        n
    }

    #[no_mangle]
    pub extern "C" fn selfcheck() -> u32 {
        u32::from(super::fingerprint() == super::FINGERPRINT)
    }

    #[no_mangle]
    pub extern "C" fn simd128() -> u32 {
        u32::from(cfg!(target_feature = "simd128"))
    }

    #[no_mangle]
    pub extern "C" fn ingest() -> u32 {
        with(|b| u32::from(b.ingest()))
    }

    #[no_mangle]
    pub extern "C" fn post_load_check() -> u32 {
        with(|b| u32::from(b.post_load_check()))
    }

    #[no_mangle]
    pub extern "C" fn post_payload_check() -> u32 {
        with(|b| u32::from(b.post_payload_check()))
    }

    #[no_mangle]
    pub extern "C" fn post_render() -> u32 {
        with(|b| to_u32(b.post_render()))
    }

    #[no_mangle]
    pub extern "C" fn post_send(chunk: u32) -> u32 {
        with(|b| to_u32(b.post_send(chunk as usize)))
    }

    #[no_mangle]
    pub extern "C" fn post(chunk: u32) -> u32 {
        with(|b| to_u32(b.post(chunk as usize)))
    }

    #[no_mangle]
    pub extern "C" fn verify_read(chunk: u32) -> u32 {
        with(|b| to_u32(b.verify_read(chunk as usize)))
    }

    #[no_mangle]
    pub extern "C" fn verify_check() -> u32 {
        with(|b| to_u32(b.verify_check()))
    }

    #[no_mangle]
    pub extern "C" fn verify(chunk: u32) -> u32 {
        with(|b| to_u32(b.verify(chunk as usize)))
    }

    #[no_mangle]
    pub extern "C" fn cold(chunk: u32) -> u32 {
        with(|b| u32::from(b.cold(chunk as usize)))
    }

    #[no_mangle]
    pub extern "C" fn cold_open() -> u32 {
        with(|b| u32::from(b.cold_open()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_pinned() {
        assert_eq!(fingerprint(), FINGERPRINT, "{:#010x}", fingerprint());
    }

    #[test]
    fn every_stage_runs_and_round_trips() {
        let bench = Bench::new(1_700_000);
        assert_eq!(bench.article_count(), 3);
        bench.ingest();
        assert!(bench.post_load_check());
        assert!(bench.post_payload_check());
        let rendered: usize = bench.articles.iter().map(Vec::len).sum();
        assert_eq!(bench.post_render(), rendered);
        assert_eq!(bench.post_send(4096), 3);
        assert_eq!(bench.post(65536), rendered);
        for chunk in [1, 7, 4096, 65536, usize::MAX] {
            let read = bench.verify_read(chunk);
            assert_eq!(read, bench.bodies.iter().map(Vec::len).sum::<usize>());
            assert_eq!(bench.verify(chunk), bench.cipher().len());
            let cipher = bench.cold_fetch(chunk);
            assert_eq!(cipher, bench.cipher());
            assert_eq!(bench.open(&cipher), bench.plain);
        }
        assert_eq!(bench.verify_check(), bench.cipher().len());
        bench.cold_open();
    }
}
