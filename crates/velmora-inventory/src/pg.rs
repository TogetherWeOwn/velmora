use crate::parse::{feed_check_buf, packed_check};
use crate::pg_wire::{PgWireConn, WireError};
use crate::types::{
    fail, is_safe_int, require, BucketAttrs, BucketRef, CatalogueData, CleanupInfo, DigestBlob,
    Failure, FloorAttrs, GenerationMeta, GrantAttrs, KeyAttrs, OpenUpload, PgPlan, PieceAttrs,
    PieceContent, PlacementAttrs, RevocationAttrs, VersionAttrs, WriteIntent, WRAPPED,
};
use futures_util::StreamExt;
use native_tls::{Certificate, Protocol, TlsConnector};
use postgres_native_tls::MakeTlsConnector;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
use std::pin::pin;
use std::time::{Duration, Instant};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config, NoTls};

#[derive(Clone, Debug)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub dbname: String,
    pub user: String,
    pub password: Option<String>,
    pub sslmode: Option<String>,
    pub sslrootcert: Option<String>,
    pub connect_timeout: u64,
    pub schema: String,
}

pub fn pg_settings(path: &Path, role: &str) -> Result<PgConfig, Failure> {
    let mut raw_buf = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let file = opts
            .open(path)
            .map_err(|_| fail("Postgres env file cannot be opened"))?;
        let meta = file
            .metadata()
            .map_err(|_| fail("Postgres env file metadata unreadable"))?;
        // Safety: geteuid has no preconditions and returns the caller's effective UID.
        let euid = unsafe { libc::geteuid() };
        require(
            meta.is_file() && meta.uid() == euid && (meta.mode() & 0o7777) == 0o600,
            "Postgres env file must be owned by the caller with mode 0600",
        )?;
        file.take(65_537)
            .read_to_end(&mut raw_buf)
            .map_err(|_| fail("Postgres env file cannot be read"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, &mut raw_buf);
        return Err(fail("Postgres env file permission check requires Unix"));
    }

    require(
        raw_buf.len() <= 65_536 && !raw_buf.contains(&0),
        "invalid Postgres env file size or encoding",
    )?;
    let raw = std::str::from_utf8(&raw_buf)
        .map_err(|_| fail("invalid Postgres env file size or encoding"))?;

    let allowed = [
        "PGHOST",
        "PGPORT",
        "PGDATABASE",
        "PGUSER",
        "PGPASSWORD",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGCONNECT_TIMEOUT",
        "PGSCHEMA",
        "PGLOCKKEY",
        "PGMIGRATELOCKKEY",
        "PGBRANCHID",
    ];
    let mut values: FxHashMap<&str, &str> = FxHashMap::default();
    for line in raw.split('\n') {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(fail("invalid Postgres env assignment"));
        };
        require(
            allowed.contains(&name) && !values.contains_key(name) && !value.contains('\r'),
            "invalid Postgres env assignment",
        )?;
        values.insert(name, value);
    }

    let branch = values.get("PGBRANCHID").copied();
    if let Some(b) = branch {
        require(
            (1..=63).contains(&b.len())
                && b.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "invalid PGBRANCHID",
        )?;
    }

    let user = values.get("PGUSER").copied().unwrap_or("");
    let user_ok = user == role
        || branch
            .map(|b| user == format!("{role}.{b}"))
            .unwrap_or(false);
    require(
        user_ok,
        &format!("PGUSER must name {role} with no suffix or the configured PGBRANCHID"),
    )?;

    let host = values.get("PGHOST").copied().unwrap_or("");
    let dbname = values.get("PGDATABASE").copied().unwrap_or("");
    require(
        !host.is_empty()
            && !dbname.is_empty()
            && dbname
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')),
        "literal PGHOST and PGDATABASE required",
    )?;

    let schema = values.get("PGSCHEMA").copied().unwrap_or("public");
    let schema_ok = !schema.is_empty()
        && schema.len() <= 63
        && schema.as_bytes()[0].is_ascii_lowercase()
        && schema
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !schema.starts_with("pg_")
        && schema != "information_schema";
    require(schema_ok, "invalid PGSCHEMA")?;

    let lock_str = values
        .get("PGLOCKKEY")
        .copied()
        .unwrap_or(if schema == "public" { "7413000001" } else { "" });
    let lock_digits = lock_str.strip_prefix('-').unwrap_or(lock_str);
    require(
        (1..=19).contains(&lock_digits.len()) && lock_digits.bytes().all(|c| c.is_ascii_digit()),
        "invalid or missing Postgres lock key",
    )?;
    let lock: i64 = lock_str
        .parse()
        .map_err(|_| fail("invalid or missing Postgres lock key"))?;
    require(
        (schema == "public") == (lock == 7_413_000_001),
        "public and test schemas must use different lock keys",
    )?;

    let sslmode = values.get("PGSSLMODE").copied().map(str::to_owned);
    require(
        !host.contains(',')
            && (host.starts_with('/')
                || matches!(host, "localhost" | "127.0.0.1" | "::1")
                || sslmode.as_deref() == Some("verify-full")),
        "one Postgres host required; remote connections require verify-full TLS",
    )?;
    // libpq checks these on a socket too, where it then ignores them. `system` needs verify-full.
    require(
        matches!(
            sslmode.as_deref(),
            None | Some("disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full")
        ) && values.get("PGSSLROOTCERT") != Some(&"system"),
        "the native reader leaves this PGSSLMODE or PGSSLROOTCERT to psql",
    )?;
    // psql trusts only its root file and honours the revocation list beside it. This reader takes
    // the root file it is given and no list, so it leaves the other two cases to psql.
    if !host.starts_with('/') && sslmode.as_deref() == Some("verify-full") {
        require(
            values.get("PGSSLROOTCERT").is_some_and(|p| !p.is_empty()),
            "the native reader needs PGSSLROOTCERT for verify-full TLS",
        )?;
        let revocations = std::env::var_os("HOME").map(|home| {
            Path::new(&home)
                .join(".postgresql/root.crl")
                .symlink_metadata()
        });
        require(
            matches!(revocations, Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound),
            "the native reader does not read psql's revocation list",
        )?;
    }

    let port: u16 = values
        .get("PGPORT")
        .copied()
        .unwrap_or("5432")
        .parse()
        .map_err(|_| fail("invalid PGPORT"))?;
    let connect_timeout: u64 = values
        .get("PGCONNECT_TIMEOUT")
        .copied()
        .unwrap_or("10")
        .parse()
        .map_err(|_| fail("invalid PGCONNECT_TIMEOUT"))?;

    Ok(PgConfig {
        host: host.to_owned(),
        port,
        dbname: dbname.to_owned(),
        user: user.to_owned(),
        password: values.get("PGPASSWORD").copied().map(str::to_owned),
        sslmode,
        sslrootcert: values.get("PGSSLROOTCERT").copied().map(str::to_owned),
        connect_timeout,
        schema: schema.to_owned(),
    })
}

fn build_tls_connector(
    sslmode: &str,
    sslrootcert: Option<&str>,
) -> Result<MakeTlsConnector, Failure> {
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    if sslmode != "verify-full" {
        return Err(fail("unsupported PGSSLMODE"));
    }
    if let Some(cert_path) = sslrootcert {
        let pem = std::fs::read(cert_path)
            .map_err(|_| fail("catalogue read failed (TLS root cert unreadable)"))?;
        builder.disable_built_in_roots(true);
        let text = std::str::from_utf8(&pem)
            .map_err(|_| fail("catalogue read failed (TLS root cert invalid)"))?;
        let mut added = 0usize;
        let mut rest = text;
        while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
            let after_begin = &rest[begin..];
            let Some(end_idx) = after_begin.find("-----END CERTIFICATE-----") else {
                return Err(fail("catalogue read failed (TLS root cert invalid)"));
            };
            let end_pos = end_idx + "-----END CERTIFICATE-----".len();
            let block = &after_begin[..end_pos];
            let cert = Certificate::from_pem(block.as_bytes())
                .map_err(|_| fail("catalogue read failed (TLS root cert invalid)"))?;
            builder.add_root_certificate(cert);
            added += 1;
            rest = &after_begin[end_pos..];
        }
        require(
            added > 0,
            "catalogue read failed (TLS root cert contains no certificates)",
        )?;
    }
    let tls = builder
        .build()
        .map_err(|_| fail("catalogue read failed (TLS setup failed)"))?;
    Ok(MakeTlsConnector::new(tls))
}

/// The most this reader waits for one login, whatever PGCONNECT_TIMEOUT allows.
const SETUP_CAP: Duration = Duration::from_secs(2);

/// When a connection opened now must have reached its first ReadyForQuery: after half of
/// PGCONNECT_TIMEOUT, at most `SETUP_CAP`. A refusal here sends the comparison to psql, which then
/// waits its own full PGCONNECT_TIMEOUT. psql also handles 0, which means no limit there, and
/// values past its integer range, which are errors there.
fn setup_deadline(cfg: &PgConfig) -> Result<Instant, Failure> {
    require(
        (1..=i32::MAX as u64).contains(&cfg.connect_timeout),
        "the native reader needs a positive PGCONNECT_TIMEOUT",
    )?;
    Ok(Instant::now() + (Duration::from_secs(cfg.connect_timeout) / 2).min(SETUP_CAP))
}

async fn connect_pg(cfg: &PgConfig) -> Result<Client, Failure> {
    let mut pg = Config::new();
    pg.host(&cfg.host);
    pg.port(cfg.port);
    pg.dbname(&cfg.dbname);
    pg.user(&cfg.user);
    if let Some(ref pw) = cfg.password {
        pg.password(pw);
    }

    let mode = cfg
        .sslmode
        .as_deref()
        .unwrap_or(if cfg.host.starts_with('/') {
            "disable"
        } else {
            "prefer"
        });
    if !cfg.host.starts_with('/') && !matches!(mode, "disable" | "prefer" | "allow" | "verify-full")
    {
        return Err(fail("unsupported PGSSLMODE"));
    }
    let use_tls = !cfg.host.starts_with('/') && mode == "verify-full";
    if use_tls {
        pg.ssl_mode(SslMode::Require);
        let tls = build_tls_connector(mode, cfg.sslrootcert.as_deref())?;
        let (client, conn) = pg
            .connect(tls)
            .await
            .map_err(|_| fail("catalogue read failed (connect error)"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(client)
    } else {
        pg.ssl_mode(SslMode::Disable);
        let (client, conn) = pg
            .connect(NoTls)
            .await
            .map_err(|_| fail("catalogue read failed (connect error)"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(client)
    }
}

async fn drain_copy(client: &Client, query: &str, init_cap: usize) -> Result<Vec<u8>, Failure> {
    let stream = client
        .copy_out(query)
        .await
        .map_err(|_| fail("catalogue read failed (query error)"))?;
    let mut stream = pin!(stream);
    let mut buf = Vec::with_capacity(init_cap);
    while let Some(item) = stream.next().await {
        let chunk = item.map_err(|_| fail("catalogue read failed (stream error)"))?;
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub type PlanEntry = (usize, [u8; 16], bool);

pub struct PgRawBuffers {
    pub extents_parts: Vec<Vec<u8>>,
    pub articles_raw: Option<Vec<u8>>,
    pub articles_plans: Option<FxHashMap<String, PlanEntry>>,
    pub generations: Vec<u8>,
    pub objects: Vec<u8>,
    pub placements: Vec<u8>,
    pub buckets: Vec<u8>,
    pub access_keys: Vec<u8>,
    pub grants: Vec<u8>,
    pub revocations: Vec<u8>,
    pub floors: Vec<u8>,
    pub write_intents: Vec<u8>,
    pub open_uploads: Vec<u8>,
    pub cleanup: Vec<u8>,
}

const Q_EXTENTS_COLS: &str = "SELECT id::text, bucket_id::text, state::text, safety_state::text, \
    plain_size::bigint, cipher_size::bigint, media_header::bytea, key_mode::bigint, \
    wrapped_file_key::bytea, plain_md5::bytea, plain_sha256::bytea, cipher_sha256::bytea, \
    plan_rev::bigint, article_count::bigint, plan::bytea, parity::bytea, \
    (posted_at IS NOT NULL)::boolean, created_at::bigint FROM extents";
const Q_ARTICLES_COLS: &str =
    "SELECT extent_id::text, idx::bigint, message_id::text, newsgroup::text, \
    headers::bytea, cipher_offset::bigint, cipher_len::bigint, payload_sha256::bytea, \
    yenc_name::text, (state = 'posted')::boolean FROM articles";
const Q_GENERATIONS_DIRECT: &str = "COPY (SELECT id::text, bucket_id::text, key::text, state::text, \
    versioned::bigint, (delete_marker = 1)::boolean, size::bigint, etag::text, \
    extent_count::bigint, created_at::bigint, content_json::text, user_meta_json::text, \
    checksum_json::text, retired_at::bigint, deleted_by::text FROM generations) TO STDOUT (FORMAT binary)";
const Q_OBJECTS_DIRECT: &str = "COPY (SELECT bucket_id::text, key::text, generation_id::text FROM objects) TO STDOUT (FORMAT binary)";
const Q_PLACEMENTS: &str = "COPY (SELECT generation_id::text, seq::bigint, extent_id::text, \
    plain_offset::bigint FROM generation_extents) TO STDOUT (FORMAT binary)";
const Q_BUCKETS: &str = "COPY (SELECT b.id::text, b.owner::text, b.name::text, v.status::text, \
    b.bdk_wrapped::bytea, b.kek_version::bigint, (b.disposable <> 0)::boolean, \
    b.created_at::bigint FROM buckets b LEFT JOIN bucket_versioning v ON v.bucket_id = b.id) \
    TO STDOUT (FORMAT binary)";
const Q_ACCESS_KEYS: &str = "COPY (SELECT access_key_id::text, principal::text, status::text, \
    secret_wrapped::bytea, kek_version::bigint, created_at::bigint FROM access_keys) \
    TO STDOUT (FORMAT binary)";
const Q_GRANTS: &str =
    "COPY (SELECT access_key_id::text, bucket_id::text, perm::text FROM grants) \
    TO STDOUT (FORMAT binary)";
const Q_REVOCATIONS: &str =
    "COPY (SELECT access_key_id::text, revoked_at_ms::bigint FROM mgmt_keys \
    WHERE revoked_at_ms IS NOT NULL) TO STDOUT (FORMAT binary)";
const Q_FLOORS: &str = "COPY (SELECT bucket_id::text, key::text, floor_id::text, \
    (unpublished <> 0)::boolean FROM key_floors) TO STDOUT (FORMAT binary)";
const Q_WRITE_INTENTS: &str =
    "COPY (SELECT write_id::text, generation_id::text FROM write_intents) \
    TO STDOUT (FORMAT binary)";
const Q_OPEN_UPLOADS: &str =
    "COPY (SELECT p.extent_id::text, (e.bucket_id = u.bucket_id)::boolean \
    FROM (SELECT upload_id, extent_id FROM upload_parts \
          UNION ALL SELECT upload_id, extent_id FROM upload_part_extents) p \
    JOIN uploads u ON u.id = p.upload_id JOIN extents e ON e.id = p.extent_id \
    WHERE u.state = 'open') TO STDOUT (FORMAT binary)";
const Q_CLEANUP: &str = "COPY (WITH gc_agg AS (\
    SELECT extent_id, \
      bool_or(action = 'delete_safety' AND done_at IS NULL) AS safety_queued, \
      bool_or(action = 'shred_key' AND done_at IS NULL) AS shred_queued, \
      bool_or(action = 'shred_key' AND done_at IS NOT NULL) AS shred_done \
    FROM gc GROUP BY extent_id) \
    SELECT e.id::text, g.safety_queued::boolean, g.shred_queued::boolean, \
      (e.wrapped_file_key IS NULL AND g.shred_done)::boolean, \
      (CASE WHEN EXISTS (SELECT 1 FROM upload_parts sp WHERE sp.extent_id = e.id) \
       THEN EXISTS (SELECT 1 FROM upload_parts sp JOIN uploads su ON su.id = sp.upload_id \
                    JOIN key_floors sf ON sf.bucket_id = su.bucket_id AND sf.key = su.key \
                    WHERE sp.extent_id = e.id AND sf.unpublished <> 0) \
       ELSE EXISTS (SELECT 1 FROM uploads du JOIN key_floors df ON df.bucket_id = du.bucket_id AND df.key = du.key \
                    WHERE du.bucket_id = e.bucket_id AND df.unpublished <> 0) END)::boolean \
    FROM extents e JOIN gc_agg g ON g.extent_id = e.id \
    WHERE e.state = 'staged' AND e.generation_id IS NULL) TO STDOUT (FORMAT binary)";

struct SmallRaw {
    buckets: Vec<u8>,
    access_keys: Vec<u8>,
    grants: Vec<u8>,
    revocations: Vec<u8>,
    floors: Vec<u8>,
    write_intents: Vec<u8>,
    open_uploads: Vec<u8>,
    cleanup: Vec<u8>,
}

struct OwnedArticle {
    idx: i64,
    message_id: String,
    newsgroup: String,
    headers: Vec<u8>,
    cipher_offset: i64,
    cipher_len: i64,
    payload_sha256: Vec<u8>,
    yenc_name: Option<String>,
    posted: bool,
}

#[derive(Default)]
struct StreamArticlePart {
    complete: FxHashMap<String, PlanEntry>,
    edge_rows: FxHashMap<String, Vec<OwnedArticle>>,
    redo: FxHashSet<String>,
}

#[inline]
fn feed_owned_article(buf: &mut Vec<u8>, a: &OwnedArticle) {
    feed_check_buf(buf, a.message_id.as_bytes());
    feed_check_buf(buf, a.newsgroup.as_bytes());
    feed_check_buf(buf, &a.headers);
    feed_check_buf(buf, a.yenc_name.as_deref().unwrap_or("").as_bytes());
    feed_check_buf(buf, &a.payload_sha256);
    feed_check_buf(buf, &(a.cipher_offset as u64).to_be_bytes());
    feed_check_buf(buf, &(a.cipher_len as u64).to_be_bytes());
}

fn hash_owned_articles(eid: &str, rows: &mut [OwnedArticle], hash_buf: &mut Vec<u8>) -> PlanEntry {
    if !rows.windows(2).all(|w| w[0].idx <= w[1].idx) {
        rows.sort_by_key(|a| a.idx);
    }
    hash_buf.clear();
    hash_buf.extend_from_slice(b"velmora article plan v1 check");
    feed_check_buf(hash_buf, eid.as_bytes());
    let mut posted = false;
    for a in rows.iter() {
        posted |= a.posted;
        feed_owned_article(hash_buf, a);
    }
    let full = Sha256::digest(&*hash_buf);
    let mut chk = [0u8; 16];
    chk.copy_from_slice(&full[..16]);
    (rows.len(), chk, posted)
}

// Parse one binary COPY row of articles directly from wire payload and stream-hash into `part`.
fn stream_articles_copy(
    conn: &mut PgWireConn,
    sql: &str,
    keep_edges: bool,
) -> Result<StreamArticlePart, Failure> {
    let mut part = StreamArticlePart::default();
    let mut cur_eid: Option<String> = None;
    let mut is_first_group = true;
    let mut cur_last_idx = i64::MIN;
    let mut cur_count = 0usize;
    let mut cur_posted = false;
    let mut cur_buffering = keep_edges;
    let mut cur_rows: Vec<OwnedArticle> = Vec::with_capacity(16);
    let mut hash_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut carry: Vec<u8> = Vec::new();

    let flush_group = |eid: String,
                       is_first: bool,
                       is_last: bool,
                       buffering: bool,
                       count: usize,
                       posted: bool,
                       rows: &mut Vec<OwnedArticle>,
                       hbuf: &mut Vec<u8>,
                       part: &mut StreamArticlePart| {
        if buffering || (keep_edges && (is_first || is_last)) {
            if !rows.is_empty() {
                part.edge_rows.entry(eid).or_default().append(rows);
            } else if count > 0 {
                // Edge group was already streamed; mark for exact redo if split.
                part.redo.insert(eid);
            }
            return;
        }
        if part.complete.contains_key(&eid) || part.edge_rows.contains_key(&eid) {
            part.complete.remove(&eid);
            part.redo.insert(eid);
            return;
        }
        let full = Sha256::digest(&*hbuf);
        let mut chk = [0u8; 16];
        chk.copy_from_slice(&full[..16]);
        part.complete.insert(eid, (count, chk, posted));
    };

    // Parses as many complete 10-column rows as available in `buf`, returning bytes consumed.
    let mut process_row = |cur: &mut BinCursor<'_>| -> Result<(), Failure> {
        let eid = cur.read_str()?;
        let idx = cur.read_i64()?;
        let message_id = cur.read_str()?;
        let newsgroup = cur.read_str()?;
        let headers = cur.read_bytes()?;
        let cipher_offset = cur.read_i64()?;
        let cipher_len = cur.read_i64()?;
        let payload_sha256 = cur.read_bytes()?;
        let yenc_name = cur.read_opt_str()?;
        let posted = cur.read_bool()?;

        if cur_eid.as_deref() != Some(eid) {
            if let Some(prev) = cur_eid.take() {
                flush_group(
                    prev,
                    is_first_group,
                    false,
                    cur_buffering,
                    cur_count,
                    cur_posted,
                    &mut cur_rows,
                    &mut hash_buf,
                    &mut part,
                );
                is_first_group = false;
            }
            let already_seen = part.complete.contains_key(eid)
                || part.edge_rows.contains_key(eid)
                || part.redo.contains(eid);
            if already_seen {
                part.complete.remove(eid);
                part.edge_rows.remove(eid);
                part.redo.insert(eid.to_owned());
            }
            cur_eid = Some(eid.to_owned());
            cur_last_idx = i64::MIN;
            cur_count = 0;
            cur_posted = false;
            cur_rows.clear();
            cur_buffering = keep_edges && is_first_group;
            if !cur_buffering && !already_seen {
                hash_buf.clear();
                hash_buf.extend_from_slice(b"velmora article plan v1 check");
                feed_check_buf(&mut hash_buf, eid.as_bytes());
            }
        }

        if part.redo.contains(eid) {
            return Ok(());
        }
        if cur_buffering {
            cur_rows.push(OwnedArticle {
                idx,
                message_id: message_id.to_owned(),
                newsgroup: newsgroup.to_owned(),
                headers: headers.to_vec(),
                cipher_offset,
                cipher_len,
                payload_sha256: payload_sha256.to_vec(),
                yenc_name: yenc_name.map(str::to_owned),
                posted,
            });
            return Ok(());
        }
        if idx < cur_last_idx {
            part.redo.insert(eid.to_owned());
            return Ok(());
        }
        cur_last_idx = idx;
        cur_count += 1;
        cur_posted |= posted;
        feed_check_buf(&mut hash_buf, message_id.as_bytes());
        feed_check_buf(&mut hash_buf, newsgroup.as_bytes());
        feed_check_buf(&mut hash_buf, headers);
        feed_check_buf(&mut hash_buf, yenc_name.unwrap_or("").as_bytes());
        feed_check_buf(&mut hash_buf, payload_sha256);
        feed_check_buf(&mut hash_buf, &(cipher_offset as u64).to_be_bytes());
        feed_check_buf(&mut hash_buf, &(cipher_len as u64).to_be_bytes());
        Ok(())
    };

    conn.copy_out_rows(sql, |chunk| {
        if carry.is_empty() {
            let mut cur = BinCursor::raw(chunk);
            while cur.has_more() {
                let save = cur.pos;
                // PostgreSQL binary COPY sends one complete row per CopyData frame;
                // try direct decode first and fall back to carry only if truncated.
                if cur.pos + 2 <= cur.data.len() {
                    let ncols = i16::from_be_bytes([cur.data[cur.pos], cur.data[cur.pos + 1]]);
                    if ncols == -1 {
                        break;
                    }
                    if ncols == 10 {
                        cur.pos += 2;
                        if process_row(&mut cur).is_ok() {
                            continue;
                        }
                        cur.pos = save;
                    }
                }
                match cur.try_next_row_complete(10) {
                    Ok(Some(true)) => process_row(&mut cur)?,
                    Ok(Some(false)) => break,
                    Ok(None) => {
                        carry.extend_from_slice(&chunk[save..]);
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        } else {
            carry.extend_from_slice(chunk);
            let mut consumed = 0usize;
            {
                let mut cur = BinCursor::raw(&carry);
                while cur.has_more() {
                    let save = cur.pos;
                    match cur.try_next_row_complete(10) {
                        Ok(Some(true)) => {
                            process_row(&mut cur)?;
                            consumed = cur.pos;
                        }
                        Ok(Some(false)) => {
                            consumed = cur.pos;
                            break;
                        }
                        Ok(None) => {
                            consumed = save;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            if consumed == carry.len() {
                carry.clear();
            } else if consumed > 0 {
                carry.drain(..consumed);
            }
        }
        Ok(())
    })?;

    if let Some(prev) = cur_eid.take() {
        flush_group(
            prev,
            is_first_group,
            true,
            cur_buffering,
            cur_count,
            cur_posted,
            &mut cur_rows,
            &mut hash_buf,
            &mut part,
        );
    }
    Ok(part)
}

fn drain_small_wire(conn: &mut PgWireConn) -> Result<SmallRaw, Failure> {
    Ok(SmallRaw {
        buckets: conn.copy_out_raw(Q_BUCKETS, 4096)?,
        access_keys: conn.copy_out_raw(Q_ACCESS_KEYS, 4096)?,
        grants: conn.copy_out_raw(Q_GRANTS, 4096)?,
        revocations: conn.copy_out_raw(Q_REVOCATIONS, 1024)?,
        floors: conn.copy_out_raw(Q_FLOORS, 4096)?,
        write_intents: conn.copy_out_raw(Q_WRITE_INTENTS, 1024)?,
        open_uploads: conn.copy_out_raw(Q_OPEN_UPLOADS, 1024)?,
        cleanup: conn.copy_out_raw(Q_CLEANUP, 1024)?,
    })
}

fn attach_wire_snapshot(cfg: &PgConfig, snap_id: &str) -> Result<PgWireConn, Failure> {
    let mut c = match PgWireConn::connect(cfg, setup_deadline(cfg)?) {
        Ok(c) => c,
        Err(WireError::Fatal(e)) => return Err(e),
        Err(WireError::Fallback) => return Err(fail("catalogue read failed (wire auth mismatch)")),
    };
    let init = format!(
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n\
         SET TRANSACTION SNAPSHOT '{}';\n\
         SET LOCAL search_path TO \"{}\";",
        snap_id.replace('\'', "''"),
        cfg.schema
    );
    c.exec_batch(&init)?;
    Ok(c)
}

fn merge_article_parts(
    mut p1: StreamArticlePart,
    p2: Option<StreamArticlePart>,
    conn: &mut PgWireConn,
) -> Result<FxHashMap<String, PlanEntry>, Failure> {
    let mut out = p1.complete;
    let mut edge = p1.edge_rows;
    let mut redo = p1.redo;

    if let Some(p2) = p2 {
        out.reserve(p2.complete.len() + edge.len() + p2.edge_rows.len());
        for (eid, entry) in p2.complete {
            if out.contains_key(&eid) || edge.contains_key(&eid) {
                out.remove(&eid);
                edge.remove(&eid);
                redo.insert(eid);
            } else {
                out.insert(eid, entry);
            }
        }
        for (eid, mut rows) in p2.edge_rows {
            if out.contains_key(&eid) {
                out.remove(&eid);
                redo.insert(eid);
            } else {
                edge.entry(eid).or_default().append(&mut rows);
            }
        }
        redo.extend(p2.redo);
    }

    let mut hash_buf = Vec::with_capacity(4096);
    for (eid, mut rows) in edge {
        if redo.contains(&eid) {
            continue;
        }
        let entry = hash_owned_articles(&eid, &mut rows, &mut hash_buf);
        out.insert(eid, entry);
    }

    if !redo.is_empty() {
        let mut list = String::new();
        for (i, eid) in redo.iter().enumerate() {
            if i > 0 {
                list.push(',');
            }
            list.push('\'');
            list.push_str(&eid.replace('\'', "''"));
            list.push('\'');
        }
        let q = format!(
            "COPY ({Q_ARTICLES_COLS} WHERE extent_id IN ({list}) ORDER BY extent_id, idx) TO STDOUT (FORMAT binary)"
        );
        let raw = conn.copy_out_raw(&q, 65536)?;
        let exact = decode_articles_plans_fallback(&raw)?;
        for (eid, entry) in exact {
            out.insert(eid.to_owned(), entry);
        }
    }
    p1.edge_rows = FxHashMap::default();
    Ok(out)
}

fn fetch_raw_buffers_wire(
    cfg: &PgConfig,
    use_parallel: bool,
    deadline: Instant,
) -> Result<PgRawBuffers, WireError> {
    let mut c1 = PgWireConn::connect(cfg, deadline)?;
    let begin = format!(
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSET LOCAL search_path TO \"{}\";",
        cfg.schema
    );
    c1.exec_batch(&begin)?;

    if !use_parallel {
        let s = drain_small_wire(&mut c1)?;
        let q_ext = format!("COPY ({Q_EXTENTS_COLS}) TO STDOUT (FORMAT binary)");
        let ext = c1.copy_out_raw(&q_ext, 1024 * 1024)?;
        let q_art = format!("COPY ({Q_ARTICLES_COLS}) TO STDOUT (FORMAT binary)");
        let art_part = stream_articles_copy(&mut c1, &q_art, false)?;
        let plans = merge_article_parts(art_part, None, &mut c1)?;
        let gens = c1.copy_out_raw(Q_GENERATIONS_DIRECT, 512 * 1024)?;
        let objs = c1.copy_out_raw(Q_OBJECTS_DIRECT, 128 * 1024)?;
        let plc = c1.copy_out_raw(Q_PLACEMENTS, 512 * 1024)?;
        let _ = c1.exec_batch("COMMIT;");
        return Ok(PgRawBuffers {
            extents_parts: vec![ext],
            articles_raw: None,
            articles_plans: Some(plans),
            generations: gens,
            objects: objs,
            placements: plc,
            buckets: s.buckets,
            access_keys: s.access_keys,
            grants: s.grants,
            revocations: s.revocations,
            floors: s.floors,
            write_intents: s.write_intents,
            open_uploads: s.open_uploads,
            cleanup: s.cleanup,
        });
    }

    let snap_row = c1.query_one_row(
        "SELECT pg_export_snapshot()::text, \
         (pg_relation_size('extents'::regclass) / 8192)::bigint, \
         (pg_relation_size('articles'::regclass) / 8192)::bigint, \
         pg_relation_size('generations'::regclass)::bigint, \
         pg_relation_size('objects'::regclass)::bigint, \
         pg_relation_size('generation_extents'::regclass)::bigint",
    );
    let Ok(row) = snap_row else {
        let s = drain_small_wire(&mut c1)?;
        let q_ext = format!("COPY ({Q_EXTENTS_COLS}) TO STDOUT (FORMAT binary)");
        let ext = c1.copy_out_raw(&q_ext, 1024 * 1024)?;
        let q_art = format!("COPY ({Q_ARTICLES_COLS}) TO STDOUT (FORMAT binary)");
        let art_part = stream_articles_copy(&mut c1, &q_art, false)?;
        let plans = merge_article_parts(art_part, None, &mut c1)?;
        let gens = c1.copy_out_raw(Q_GENERATIONS_DIRECT, 512 * 1024)?;
        let objs = c1.copy_out_raw(Q_OBJECTS_DIRECT, 128 * 1024)?;
        let plc = c1.copy_out_raw(Q_PLACEMENTS, 512 * 1024)?;
        let _ = c1.exec_batch("COMMIT;");
        return Ok(PgRawBuffers {
            extents_parts: vec![ext],
            articles_raw: None,
            articles_plans: Some(plans),
            generations: gens,
            objects: objs,
            placements: plc,
            buckets: s.buckets,
            access_keys: s.access_keys,
            grants: s.grants,
            revocations: s.revocations,
            floors: s.floors,
            write_intents: s.write_intents,
            open_uploads: s.open_uploads,
            cleanup: s.cleanup,
        });
    };
    if row.len() < 6 {
        return Err(fail("catalogue read failed (bad snapshot query)").into());
    }
    let snap_id = row[0].as_str();
    let ext_pages: i64 = row[1].parse().unwrap_or(0);
    let art_pages: i64 = row[2].parse().unwrap_or(0);
    let gen_cap = (row[3].parse::<usize>().unwrap_or(0) * 5 / 4).max(256 * 1024);
    let obj_cap = (row[4].parse::<usize>().unwrap_or(0) * 5 / 4).max(64 * 1024);
    let plc_cap = (row[5].parse::<usize>().unwrap_or(0) * 5 / 4).max(256 * 1024);
    let ext_cap = ((ext_pages.max(1) as usize) * 8192).max(256 * 1024);

    if ext_pages >= 256 {
        let emid = ext_pages / 2;
        let qe1 = format!(
            "COPY ({Q_EXTENTS_COLS} WHERE ctid < '({emid},0)'::tid) TO STDOUT (FORMAT binary)"
        );
        let qe2 = format!(
            "COPY ({Q_EXTENTS_COLS} WHERE ctid >= '({emid},0)'::tid) TO STDOUT (FORMAT binary)"
        );
        let split_art = art_pages >= 128;
        let amid = art_pages / 2;
        let qa1 = if split_art {
            format!(
                "COPY ({Q_ARTICLES_COLS} WHERE ctid < '({amid},0)'::tid) TO STDOUT (FORMAT binary)"
            )
        } else {
            format!("COPY ({Q_ARTICLES_COLS}) TO STDOUT (FORMAT binary)")
        };
        let qa2 = format!(
            "COPY ({Q_ARTICLES_COLS} WHERE ctid >= '({amid},0)'::tid) TO STDOUT (FORMAT binary)"
        );

        let (r1, r2, r3, r4) = std::thread::scope(|s| {
            let h2 = s.spawn(|| -> Result<Vec<u8>, Failure> {
                let mut c = attach_wire_snapshot(cfg, snap_id)?;
                let b = c.copy_out_raw(&qe2, ext_cap / 2 + 256 * 1024)?;
                let _ = c.exec_batch("COMMIT;");
                Ok(b)
            });
            let h3 = s.spawn(|| -> Result<(StreamArticlePart, Vec<u8>), Failure> {
                let mut c = attach_wire_snapshot(cfg, snap_id)?;
                let ap = stream_articles_copy(&mut c, &qa1, split_art)?;
                let g = c.copy_out_raw(Q_GENERATIONS_DIRECT, gen_cap)?;
                let _ = c.exec_batch("COMMIT;");
                Ok((ap, g))
            });
            let h4 = s.spawn(
                || -> Result<(Option<StreamArticlePart>, Vec<u8>), Failure> {
                    let mut c = attach_wire_snapshot(cfg, snap_id)?;
                    let ap2 = if split_art {
                        Some(stream_articles_copy(&mut c, &qa2, true)?)
                    } else {
                        None
                    };
                    let p = c.copy_out_raw(Q_PLACEMENTS, plc_cap)?;
                    let _ = c.exec_batch("COMMIT;");
                    Ok((ap2, p))
                },
            );
            let local = (|| -> Result<(SmallRaw, Vec<u8>, Vec<u8>), Failure> {
                let sm = drain_small_wire(&mut c1)?;
                let e1 = c1.copy_out_raw(&qe1, ext_cap / 2 + 256 * 1024)?;
                let o = c1.copy_out_raw(Q_OBJECTS_DIRECT, obj_cap)?;
                Ok((sm, e1, o))
            })();
            (
                local,
                h2.join()
                    .unwrap_or_else(|_| Err(fail("catalogue worker panic"))),
                h3.join()
                    .unwrap_or_else(|_| Err(fail("catalogue worker panic"))),
                h4.join()
                    .unwrap_or_else(|_| Err(fail("catalogue worker panic"))),
            )
        });
        let (sm, e1, objs) = r1?;
        let e2 = r2?;
        let (ap1, gens) = r3?;
        let (ap2, plc) = r4?;
        let plans = merge_article_parts(ap1, ap2, &mut c1)?;
        let _ = c1.exec_batch("COMMIT;");
        Ok(PgRawBuffers {
            extents_parts: vec![e1, e2],
            articles_raw: None,
            articles_plans: Some(plans),
            generations: gens,
            objects: objs,
            placements: plc,
            buckets: sm.buckets,
            access_keys: sm.access_keys,
            grants: sm.grants,
            revocations: sm.revocations,
            floors: sm.floors,
            write_intents: sm.write_intents,
            open_uploads: sm.open_uploads,
            cleanup: sm.cleanup,
        })
    } else {
        let q_ext = format!("COPY ({Q_EXTENTS_COLS}) TO STDOUT (FORMAT binary)");
        let q_art = format!("COPY ({Q_ARTICLES_COLS}) TO STDOUT (FORMAT binary)");
        let (r1, r2, r3) = std::thread::scope(|s| {
            let h2 = s.spawn(|| -> Result<StreamArticlePart, Failure> {
                let mut c = attach_wire_snapshot(cfg, snap_id)?;
                let ap = stream_articles_copy(&mut c, &q_art, false)?;
                let _ = c.exec_batch("COMMIT;");
                Ok(ap)
            });
            type GenObjPlc = (Vec<u8>, Vec<u8>, Vec<u8>);
            let h3 = s.spawn(|| -> Result<GenObjPlc, Failure> {
                let mut c = attach_wire_snapshot(cfg, snap_id)?;
                let g = c.copy_out_raw(Q_GENERATIONS_DIRECT, gen_cap)?;
                let o = c.copy_out_raw(Q_OBJECTS_DIRECT, obj_cap)?;
                let p = c.copy_out_raw(Q_PLACEMENTS, plc_cap)?;
                let _ = c.exec_batch("COMMIT;");
                Ok((g, o, p))
            });
            let local = (|| -> Result<(SmallRaw, Vec<u8>), Failure> {
                let sm = drain_small_wire(&mut c1)?;
                let ext = c1.copy_out_raw(&q_ext, ext_cap + 128 * 1024)?;
                Ok((sm, ext))
            })();
            (
                local,
                h2.join()
                    .unwrap_or_else(|_| Err(fail("catalogue worker panic"))),
                h3.join()
                    .unwrap_or_else(|_| Err(fail("catalogue worker panic"))),
            )
        });
        let (sm, ext) = r1?;
        let ap1 = r2?;
        let (gens, objs, plc) = r3?;
        let plans = merge_article_parts(ap1, None, &mut c1)?;
        let _ = c1.exec_batch("COMMIT;");
        Ok(PgRawBuffers {
            extents_parts: vec![ext],
            articles_raw: None,
            articles_plans: Some(plans),
            generations: gens,
            objects: objs,
            placements: plc,
            buckets: sm.buckets,
            access_keys: sm.access_keys,
            grants: sm.grants,
            revocations: sm.revocations,
            floors: sm.floors,
            write_intents: sm.write_intents,
            open_uploads: sm.open_uploads,
            cleanup: sm.cleanup,
        })
    }
}

async fn drain_small_tables(client: &Client) -> Result<SmallRaw, Failure> {
    Ok(SmallRaw {
        buckets: drain_copy(client, Q_BUCKETS, 4096).await?,
        access_keys: drain_copy(client, Q_ACCESS_KEYS, 4096).await?,
        grants: drain_copy(client, Q_GRANTS, 4096).await?,
        revocations: drain_copy(client, Q_REVOCATIONS, 1024).await?,
        floors: drain_copy(client, Q_FLOORS, 4096).await?,
        write_intents: drain_copy(client, Q_WRITE_INTENTS, 1024).await?,
        open_uploads: drain_copy(client, Q_OPEN_UPLOADS, 1024).await?,
        cleanup: drain_copy(client, Q_CLEANUP, 1024).await?,
    })
}

fn fetch_raw_buffers_tokio(cfg: &PgConfig, deadline: Instant) -> Result<PgRawBuffers, Failure> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| fail("catalogue read failed (runtime init)"))?;
    let raw = rt.block_on(async {
        // The limit of tokio-postgres covers only the socket: this one also covers TLS and login.
        let client = tokio::time::timeout_at(deadline.into(), connect_pg(cfg))
            .await
            .map_err(|_| fail("catalogue read failed (login timed out)"))??;
        let begin = format!(
            "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSET LOCAL search_path TO \"{}\";",
            cfg.schema
        );
        client
            .batch_execute(&begin)
            .await
            .map_err(|_| fail("catalogue read failed (transaction start)"))?;
        let s = drain_small_tables(&client).await?;
        let q_ext = format!("COPY ({Q_EXTENTS_COLS}) TO STDOUT (FORMAT binary)");
        let q_art = format!("COPY ({Q_ARTICLES_COLS}) TO STDOUT (FORMAT binary)");
        let ext = drain_copy(&client, &q_ext, 1024 * 1024).await?;
        let art = drain_copy(&client, &q_art, 512 * 1024).await?;
        let gens = drain_copy(&client, Q_GENERATIONS_DIRECT, 512 * 1024).await?;
        let objs = drain_copy(&client, Q_OBJECTS_DIRECT, 128 * 1024).await?;
        let plc = drain_copy(&client, Q_PLACEMENTS, 512 * 1024).await?;
        let _ = client.batch_execute("COMMIT;").await;
        Ok(PgRawBuffers {
            extents_parts: vec![ext],
            articles_raw: Some(art),
            articles_plans: None,
            generations: gens,
            objects: objs,
            placements: plc,
            buckets: s.buckets,
            access_keys: s.access_keys,
            grants: s.grants,
            revocations: s.revocations,
            floors: s.floors,
            write_intents: s.write_intents,
            open_uploads: s.open_uploads,
            cleanup: s.cleanup,
        })
    });
    // Dropping the runtime would wait for a name lookup that outlived the deadline.
    rt.shutdown_background();
    raw
}

pub fn fetch_raw_buffers(cfg: &PgConfig, use_parallel: bool) -> Result<PgRawBuffers, Failure> {
    // One deadline for both: the second reader continues the first one's login.
    let deadline = setup_deadline(cfg)?;
    match fetch_raw_buffers_wire(cfg, use_parallel, deadline) {
        Ok(raw) => Ok(raw),
        Err(WireError::Fallback) => fetch_raw_buffers_tokio(cfg, deadline),
        Err(WireError::Fatal(e)) => Err(e),
    }
}

struct BinCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinCursor<'a> {
    fn new(data: &'a [u8]) -> Result<Self, Failure> {
        if data.len() < 19 || &data[..11] != b"PGCOPY\n\xff\r\n\0" {
            return Err(fail("catalogue read failed (bad binary copy header)"));
        }
        let ext_len = u32::from_be_bytes([data[15], data[16], data[17], data[18]]) as usize;
        let pos = 19 + ext_len;
        if pos > data.len() {
            return Err(fail("catalogue read failed (truncated header)"));
        }
        Ok(Self { data, pos })
    }

    fn raw(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    fn has_more(&self) -> bool {
        self.pos < self.data.len()
    }

    // Checks if a full row of `expected_cols` is present in `self.data[self.pos..]`.
    #[inline]
    fn try_next_row_complete(&mut self, expected_cols: i16) -> Result<Option<bool>, Failure> {
        if self.pos + 2 > self.data.len() {
            return Ok(None);
        }
        let ncols = i16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        if ncols == -1 {
            self.pos += 2;
            return Ok(Some(false));
        }
        if ncols != expected_cols {
            return Err(fail("catalogue read failed (unexpected column count)"));
        }
        let mut p = self.pos + 2;
        for _ in 0..expected_cols {
            if p + 4 > self.data.len() {
                return Ok(None);
            }
            let fl = i32::from_be_bytes([
                self.data[p],
                self.data[p + 1],
                self.data[p + 2],
                self.data[p + 3],
            ]);
            p += 4;
            if fl >= 0 {
                let n = fl as usize;
                if p + n > self.data.len() {
                    return Ok(None);
                }
                p += n;
            } else if fl != -1 {
                return Err(fail("catalogue read failed (negative field len)"));
            }
        }
        self.pos += 2;
        Ok(Some(true))
    }

    #[inline]
    fn next_row(&mut self, expected_cols: i16) -> Result<bool, Failure> {
        if self.pos + 2 > self.data.len() {
            return Err(fail("catalogue read failed (truncated tuple)"));
        }
        let ncols = i16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        if ncols == -1 {
            return Ok(false);
        }
        if ncols != expected_cols {
            return Err(fail("catalogue read failed (unexpected column count)"));
        }
        Ok(true)
    }

    #[inline]
    fn read_opt_bytes(&mut self) -> Result<Option<&'a [u8]>, Failure> {
        if self.pos + 4 > self.data.len() {
            return Err(fail("catalogue read failed (truncated field len)"));
        }
        let len = i32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        if len == -1 {
            return Ok(None);
        }
        if len < 0 {
            return Err(fail("catalogue read failed (negative field len)"));
        }
        let n = len as usize;
        if self.pos + n > self.data.len() {
            return Err(fail("catalogue read failed (truncated field bytes)"));
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(Some(slice))
    }

    #[inline]
    fn read_bytes(&mut self) -> Result<&'a [u8], Failure> {
        self.read_opt_bytes()?
            .ok_or_else(|| fail("catalogue read failed (unexpected null bytes)"))
    }

    #[inline]
    fn read_opt_str(&mut self) -> Result<Option<&'a str>, Failure> {
        match self.read_opt_bytes()? {
            None => Ok(None),
            Some(b) => {
                Ok(Some(std::str::from_utf8(b).map_err(|_| {
                    fail("catalogue read failed (invalid utf8)")
                })?))
            }
        }
    }

    #[inline]
    fn read_str(&mut self) -> Result<&'a str, Failure> {
        self.read_opt_str()?
            .ok_or_else(|| fail("catalogue read failed (unexpected null text)"))
    }

    #[inline]
    fn read_opt_i64(&mut self) -> Result<Option<i64>, Failure> {
        match self.read_opt_bytes()? {
            None => Ok(None),
            Some(b) => {
                if b.len() != 8 {
                    return Err(fail("catalogue read failed (bad int8 width)"));
                }
                let v = i64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                // Every integer column passes here, so none skips the rule of pg_inventory.py.
                require(
                    is_safe_int(v),
                    "catalogue read failed (integer out of range)",
                )?;
                Ok(Some(v))
            }
        }
    }

    #[inline]
    fn read_i64(&mut self) -> Result<i64, Failure> {
        self.read_opt_i64()?
            .ok_or_else(|| fail("catalogue read failed (unexpected null int8)"))
    }

    #[inline]
    fn read_bool(&mut self) -> Result<bool, Failure> {
        let b = self.read_bytes()?;
        if b.len() != 1 {
            return Err(fail("catalogue read failed (bad bool width)"));
        }
        Ok(b[0] != 0)
    }
}

struct BorrowedArticle<'a> {
    idx: i64,
    message_id: &'a str,
    newsgroup: &'a str,
    headers: &'a [u8],
    cipher_offset: i64,
    cipher_len: i64,
    payload_sha256: &'a [u8],
    yenc_name: Option<&'a str>,
    posted: bool,
}

type PlanMap<'a> = FxHashMap<&'a str, PlanEntry>;

fn decode_articles_plans_fallback<'a>(data: &'a [u8]) -> Result<PlanMap<'a>, Failure> {
    let mut cur = BinCursor::new(data)?;
    let mut by_extent: FxHashMap<&'a str, Vec<BorrowedArticle<'a>>> = FxHashMap::default();
    while cur.next_row(10)? {
        let eid = cur.read_str()?;
        let row = BorrowedArticle {
            idx: cur.read_i64()?,
            message_id: cur.read_str()?,
            newsgroup: cur.read_str()?,
            headers: cur.read_bytes()?,
            cipher_offset: cur.read_i64()?,
            cipher_len: cur.read_i64()?,
            payload_sha256: cur.read_bytes()?,
            yenc_name: cur.read_opt_str()?,
            posted: cur.read_bool()?,
        };
        by_extent.entry(eid).or_default().push(row);
    }

    let vec_pairs: Vec<(&'a str, Vec<BorrowedArticle<'a>>)> = by_extent.into_iter().collect();
    let hash_one = |(eid, mut rows): (&'a str, Vec<BorrowedArticle<'a>>)| {
        if !rows.windows(2).all(|w| w[0].idx <= w[1].idx) {
            rows.sort_by_key(|a| a.idx);
        }
        let mut posted = false;
        let mut buf = Vec::with_capacity(rows.len() * 256 + 64);
        buf.extend_from_slice(b"velmora article plan v1 check");
        feed_check_buf(&mut buf, eid.as_bytes());
        for a in &rows {
            posted |= a.posted;
            feed_check_buf(&mut buf, a.message_id.as_bytes());
            feed_check_buf(&mut buf, a.newsgroup.as_bytes());
            feed_check_buf(&mut buf, a.headers);
            feed_check_buf(&mut buf, a.yenc_name.unwrap_or("").as_bytes());
            feed_check_buf(&mut buf, a.payload_sha256);
            feed_check_buf(&mut buf, &(a.cipher_offset as u64).to_be_bytes());
            feed_check_buf(&mut buf, &(a.cipher_len as u64).to_be_bytes());
        }
        let full = Sha256::digest(&buf);
        let mut chk = [0u8; 16];
        chk.copy_from_slice(&full[..16]);
        (eid, (rows.len(), chk, posted))
    };

    let out = if vec_pairs.len() >= 128 {
        vec_pairs.into_par_iter().map(hash_one).collect()
    } else {
        vec_pairs.into_iter().map(hash_one).collect()
    };
    Ok(out)
}

enum UnpackedPlansRef<'a> {
    Owned(&'a FxHashMap<String, PlanEntry>),
    Borrowed(PlanMap<'a>),
}

impl<'a> UnpackedPlansRef<'a> {
    #[inline]
    fn get(&self, eid: &str) -> Option<&PlanEntry> {
        match self {
            UnpackedPlansRef::Owned(m) => m.get(eid),
            UnpackedPlansRef::Borrowed(m) => m.get(eid),
        }
    }
}

type PieceRow<'a> = ((Cow<'a, str>, Cow<'a, str>, Cow<'a, str>), PieceAttrs<'a>);
type VersionRow<'a> = (
    (Cow<'a, str>, Cow<'a, str>, Cow<'a, str>, Cow<'a, str>),
    VersionAttrs<'a>,
);

struct ExtPartDecoded<'a> {
    pieces: Vec<PieceRow<'a>>,
    plans: Vec<(&'a str, PgPlan)>,
    content_ids: Vec<&'a str>,
    content: Vec<PieceContent<'a>>,
}

fn decode_extents_part<'a>(
    data: &'a [u8],
    bucket_map: &FxHashMap<&'a str, (&'a str, &'a str)>,
    unpacked_plans: &UnpackedPlansRef<'a>,
) -> Result<ExtPartDecoded<'a>, Failure> {
    let mut cur = BinCursor::new(data)?;
    let est = data.len() / 360;
    let mut pieces = Vec::with_capacity(est);
    let mut plans = Vec::new();
    let mut content_ids = Vec::with_capacity(est);
    let mut content = Vec::with_capacity(est);

    while cur.next_row(18)? {
        let id = cur.read_str()?;
        let bucket_id = cur.read_str()?;
        let state = cur.read_str()?;
        let safety_state = cur.read_str()?;
        let plain_size = cur.read_i64()?;
        let cipher_size = cur.read_i64()?;
        let media_header = cur.read_bytes()?;
        let key_mode = cur.read_i64()?;
        let wrapped_file_key = cur.read_opt_bytes()?;
        let plain_md5 = cur.read_bytes()?;
        let plain_sha256 = cur.read_bytes()?;
        let cipher_sha256 = cur.read_bytes()?;
        let plan_rev = cur.read_i64()?;
        let article_count = cur.read_opt_i64()?;
        let plan_bytes = cur.read_opt_bytes()?;
        let parity_bytes = cur.read_opt_bytes()?;
        let posted = cur.read_bool()?;
        let created_at = cur.read_i64()?;

        let unpacked = unpacked_plans.get(id);
        let art_count = if plan_bytes.is_some() {
            article_count.unwrap_or(0)
        } else {
            unpacked.map(|(n, _, _)| *n as i64).unwrap_or(0)
        };
        let wrapped_key = wrapped_file_key.is_some_and(|w| w.len() == WRAPPED);
        let &(owner, bname) = bucket_map.get(bucket_id).ok_or_else(|| dangling("piece"))?;
        pieces.push((
            (
                Cow::Borrowed(owner),
                Cow::Borrowed(bname),
                Cow::Borrowed(id),
            ),
            PieceAttrs {
                state: Cow::Borrowed(state),
                protection: Cow::Borrowed(safety_state),
                plain_size,
                cipher_size,
                articles: art_count,
                wrapped_key,
                at: created_at,
            },
        ));

        if let Some(pb) = plan_bytes {
            let seeded = pb.first() == Some(&1);
            let packed_blob = if seeded {
                DigestBlob::Sha256(Sha256::digest(pb).into())
            } else {
                DigestBlob::Absent
            };
            let parity_blob = if seeded {
                match parity_bytes {
                    None => DigestBlob::Absent,
                    Some(b) => DigestBlob::Sha256(Sha256::digest(b).into()),
                }
            } else {
                DigestBlob::Absent
            };
            plans.push((
                id,
                PgPlan {
                    rev: plan_rev,
                    check: packed_check(pb),
                    packed: packed_blob,
                    parity: parity_blob,
                    posted,
                },
            ));
        } else if let Some(&(_, chk, any_posted)) = unpacked {
            plans.push((
                id,
                PgPlan {
                    rev: plan_rev,
                    check: Some(chk),
                    packed: DigestBlob::Absent,
                    parity: DigestBlob::Absent,
                    posted: any_posted,
                },
            ));
        }

        content_ids.push(id);
        content.push(PieceContent {
            owner: Some(owner),
            media_header,
            wrapped_file_key,
            plain_md5,
            plain_sha256,
            cipher_sha256,
            plain_size,
            cipher_size,
            key_mode,
        });
    }

    Ok(ExtPartDecoded {
        pieces,
        plans,
        content_ids,
        content,
    })
}

/// pg_inventory.py joins each row to the row it names and refuses a snapshot whose closing counts
/// then differ. A row that names nothing is that difference.
fn dangling(table: &str) -> Failure {
    fail(format!("{table}: a row names a row the snapshot lacks"))
}

pub fn decode_catalogue<'a>(raw: &'a PgRawBuffers) -> Result<CatalogueData<'a>, Failure> {
    let mut cat = CatalogueData::default();
    let mut bucket_map: FxHashMap<&'a str, (&'a str, &'a str)> = FxHashMap::default();
    {
        let mut cur = BinCursor::new(&raw.buckets)?;
        while cur.next_row(8)? {
            let id = cur.read_str()?;
            let owner = cur.read_str()?;
            let name = cur.read_str()?;
            let versioning = cur.read_opt_str()?;
            let bdk = cur.read_bytes()?;
            let kek_version = cur.read_i64()?;
            let disposable = cur.read_bool()?;
            let created_at = cur.read_i64()?;
            cat.core.bucket.push((
                (Cow::Borrowed(owner), Cow::Borrowed(name)),
                BucketAttrs {
                    versioning: versioning.map(Cow::Borrowed),
                    wrapped_key: bdk.len() == WRAPPED,
                    kek_version,
                    disposable,
                    at: created_at,
                },
            ));
            bucket_map.insert(id, (owner, name));
            cat.bucket_ref.push(BucketRef {
                id,
                account: owner,
                bucket: name,
                key_bytes: bdk,
                kek_version,
                disposable,
                at: created_at,
            });
        }
    }

    let mut key_status: FxHashMap<&'a str, &'a str> = FxHashMap::default();
    {
        let mut cur = BinCursor::new(&raw.access_keys)?;
        while cur.next_row(6)? {
            let akid = cur.read_str()?;
            let principal = cur.read_str()?;
            let status = cur.read_str()?;
            let secret_wrapped = cur.read_bytes()?;
            let kek_version = cur.read_i64()?;
            let created_at = cur.read_i64()?;
            // crypto.rs bind_prefixes: a key's path limits stand before its wrap, up to a zero byte.
            let wrap = match memchr::memchr(0, secret_wrapped) {
                Some(end) if secret_wrapped.starts_with(b"\x02{\"") => &secret_wrapped[end + 1..],
                _ => secret_wrapped,
            };
            let wrapped_secret = wrap.first() == Some(&1) && {
                let n = wrap.len();
                if akid.starts_with("ASVL") {
                    (82..=1065).contains(&n)
                } else if akid.starts_with("AKVL")
                    || akid.starts_with("AIVL")
                    || akid.starts_with("APVL")
                {
                    n == 81
                } else {
                    (42..=1065).contains(&n)
                }
            };
            key_status.insert(akid, status);
            cat.core.key.push((
                (Cow::Borrowed(akid), Cow::Borrowed(principal)),
                KeyAttrs {
                    status: Cow::Borrowed(status),
                    wrapped_secret,
                    kek_version,
                    at: created_at,
                },
            ));
        }
    }

    {
        let mut cur = BinCursor::new(&raw.grants)?;
        while cur.next_row(3)? {
            let akid = cur.read_str()?;
            let bucket_id = cur.read_str()?;
            let perm = cur.read_str()?;
            let ks = *key_status.get(akid).ok_or_else(|| dangling("grant"))?;
            let &(owner, bname) = bucket_map.get(bucket_id).ok_or_else(|| dangling("grant"))?;
            cat.core.grant.push((
                (
                    Cow::Borrowed(akid),
                    Cow::Borrowed(owner),
                    Cow::Borrowed(bname),
                ),
                GrantAttrs {
                    perm: Cow::Borrowed(perm),
                    key_status: Cow::Borrowed(ks),
                },
            ));
        }
    }

    {
        let mut cur = BinCursor::new(&raw.revocations)?;
        while cur.next_row(2)? {
            let akid = cur.read_str()?;
            let revoked_at = cur.read_i64()?;
            cat.core
                .revocation
                .push((Cow::Borrowed(akid), RevocationAttrs { at: revoked_at }));
        }
    }

    {
        let mut cur = BinCursor::new(&raw.floors)?;
        while cur.next_row(4)? {
            let bucket_id = cur.read_str()?;
            let key = cur.read_str()?;
            let floor_id = cur.read_str()?;
            let unpublished = cur.read_bool()?;
            let &(owner, bname) = bucket_map.get(bucket_id).ok_or_else(|| dangling("floor"))?;
            cat.core.floor.push((
                (
                    Cow::Borrowed(owner),
                    Cow::Borrowed(bname),
                    Cow::Borrowed(key),
                ),
                FloorAttrs {
                    floor: Cow::Borrowed(floor_id),
                    unpublished,
                },
            ));
        }
    }

    {
        let mut cur = BinCursor::new(&raw.write_intents)?;
        while cur.next_row(2)? {
            cat.write_intent.push(WriteIntent {
                write: cur.read_str()?,
                generation: cur.read_opt_str()?,
            });
        }
    }

    {
        let mut cur = BinCursor::new(&raw.open_uploads)?;
        while cur.next_row(2)? {
            cat.open_upload.push(OpenUpload {
                extent_id: cur.read_str()?,
                own: cur.read_bool()?,
            });
        }
    }

    {
        let mut cur = BinCursor::new(&raw.cleanup)?;
        while cur.next_row(5)? {
            cat.cleanup.push(CleanupInfo {
                extent_id: cur.read_str()?,
                safety_queued: cur.read_bool()?,
                shred_queued: cur.read_bool()?,
                shredded: cur.read_bool()?,
                marked: cur.read_bool()?,
            });
        }
    }

    let unpacked_plans = match raw.articles_plans {
        Some(ref m) => UnpackedPlansRef::Owned(m),
        None => {
            let bytes = raw.articles_raw.as_deref().unwrap_or(&[]);
            UnpackedPlansRef::Borrowed(decode_articles_plans_fallback(bytes)?)
        }
    };

    let (gens_res, (ext_res, raw_places_res)) = rayon::join(
        || -> Result<(Vec<VersionRow<'a>>, Vec<GenerationMeta<'a>>), Failure> {
            let mut obj_cur = BinCursor::new(&raw.objects)?;
            let mut cur_objs: FxHashSet<(&'a str, &'a str, &'a str)> = FxHashSet::default();
            cur_objs.reserve(raw.objects.len() / 64);
            while obj_cur.next_row(3)? {
                let b = obj_cur.read_str()?;
                let k = obj_cur.read_str()?;
                let g = obj_cur.read_str()?;
                cur_objs.insert((b, k, g));
            }

            let mut cur = BinCursor::new(&raw.generations)?;
            let est = raw.generations.len() / 220;
            let mut versions = Vec::with_capacity(est);
            let mut gmeta: Vec<GenerationMeta<'a>> = Vec::with_capacity(est);
            while cur.next_row(15)? {
                let id = cur.read_str()?;
                let bucket_id = cur.read_str()?;
                let key = cur.read_str()?;
                let state = cur.read_str()?;
                let versioned = cur.read_i64()?;
                let delete_marker = cur.read_bool()?;
                let current = cur_objs.contains(&(bucket_id, key, id));
                let size = cur.read_i64()?;
                let etag = cur.read_str()?;
                let extent_count = cur.read_i64()?;
                let created_at = cur.read_i64()?;
                let content_json = cur.read_str()?;
                let user_meta_json = cur.read_str()?;
                let checksum_json = cur.read_opt_str()?;
                let retired_at = cur.read_opt_i64()?;
                let deleted_by = cur.read_opt_str()?;
                let &(owner, bname) = bucket_map
                    .get(bucket_id)
                    .ok_or_else(|| dangling("version"))?;
                versions.push((
                    (
                        Cow::Borrowed(owner),
                        Cow::Borrowed(bname),
                        Cow::Borrowed(key),
                        Cow::Borrowed(id),
                    ),
                    VersionAttrs {
                        state: Cow::Borrowed(state),
                        versioned,
                        delete_marker,
                        current,
                        size,
                        etag: Cow::Borrowed(etag),
                        pieces: extent_count,
                        at: created_at,
                    },
                ));
                gmeta.push(GenerationMeta {
                    content_json,
                    user_meta_json,
                    checksum_json,
                    retired_at,
                    deleted_by,
                });
            }
            Ok((versions, gmeta))
        },
        || {
            rayon::join(
                || -> Result<Vec<ExtPartDecoded<'a>>, Failure> {
                    if raw.extents_parts.len() > 1 {
                        raw.extents_parts
                            .par_iter()
                            .map(|p| decode_extents_part(p, &bucket_map, &unpacked_plans))
                            .collect()
                    } else {
                        raw.extents_parts
                            .iter()
                            .map(|p| decode_extents_part(p, &bucket_map, &unpacked_plans))
                            .collect()
                    }
                },
                || -> Result<Vec<(&'a str, i64, &'a str, i64)>, Failure> {
                    let mut cur = BinCursor::new(&raw.placements)?;
                    let mut out = Vec::with_capacity(raw.placements.len() / 85);
                    while cur.next_row(4)? {
                        out.push((
                            cur.read_str()?,
                            cur.read_i64()?,
                            cur.read_str()?,
                            cur.read_i64()?,
                        ));
                    }
                    Ok(out)
                },
            )
        },
    );

    let (versions, gmeta) = gens_res?;
    let ext_parts = ext_res?;
    let raw_places = raw_places_res?;
    cat.core.version = versions;
    cat.generation_meta = gmeta;

    let total_ext: usize = ext_parts.iter().map(|p| p.content.len()).sum();
    cat.content.reserve(total_ext);
    cat.piece_idx.reserve(total_ext);
    cat.core.piece.reserve(total_ext);
    for mut part in ext_parts {
        cat.core.piece.append(&mut part.pieces);
        cat.plan.append(&mut part.plans);
        let base = cat.content.len();
        for (i, eid) in part.content_ids.into_iter().enumerate() {
            cat.piece_idx.insert(eid, (base + i) as u32);
        }
        cat.content.append(&mut part.content);
    }

    if raw_places.len() >= 2048 {
        let piece_idx = &cat.piece_idx;
        let content = &cat.content;
        cat.core.placement = raw_places
            .into_par_iter()
            .map(|(gid, seq, eid, plain_offset)| {
                let &idx = piece_idx.get(eid).ok_or_else(|| dangling("placement"))?;
                Ok((
                    (Cow::Borrowed(gid), seq),
                    PlacementAttrs {
                        piece: Cow::Borrowed(eid),
                        offset: plain_offset,
                        size: content[idx as usize].plain_size,
                    },
                ))
            })
            .collect::<Result<_, Failure>>()?;
    } else {
        cat.core.placement.reserve(raw_places.len());
        for (gid, seq, eid, plain_offset) in raw_places {
            let &idx = cat
                .piece_idx
                .get(eid)
                .ok_or_else(|| dangling("placement"))?;
            cat.core.placement.push((
                (Cow::Borrowed(gid), seq),
                PlacementAttrs {
                    piece: Cow::Borrowed(eid),
                    offset: plain_offset,
                    size: cat.content[idx as usize].plain_size,
                },
            ));
        }
    }

    Ok(cat)
}
