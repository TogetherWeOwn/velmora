use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};

use crate::fixtures::Article;

#[derive(Clone, Debug)]
pub struct UserConfig {
    pub password: String,
    pub max_connections: usize,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub users: HashMap<String, UserConfig>,
    pub articles: Vec<Article>,
    pub group: String,
    pub require_auth: bool,
    pub missing_ids: HashSet<String>,
    pub posting_allowed: bool,
    pub slow_bytes_per_sec: Option<u64>,
    pub latency_ms: u64,
    pub paced_bytes_per_sec: Option<u64>,
    pub drop_after_bytes: HashMap<String, usize>,
}

impl ServerConfig {
    pub fn for_test() -> Self {
        let articles = crate::fixtures::default_corpus();
        let mut users = HashMap::new();
        users.insert(
            "testuser".to_string(),
            UserConfig {
                password: "testpass".to_string(),
                max_connections: 2,
            },
        );
        users.insert(
            "otheruser".to_string(),
            UserConfig {
                password: "otherpass".to_string(),
                max_connections: 8,
            },
        );
        Self {
            users,
            articles,
            group: "alt.binaries.nntune.test".to_string(),
            require_auth: true,
            missing_ids: crate::fixtures::always_missing_ids().into_iter().collect(),
            posting_allowed: true,
            slow_bytes_per_sec: None,
            latency_ms: 0,
            paced_bytes_per_sec: None,
            drop_after_bytes: HashMap::new(),
        }
    }
}

struct Spool {
    posted: Vec<Article>,
    hidden: HashSet<String>,
    next_number: u32,
    posting_allowed: bool,
    drop_posts: usize,
    discard_posts: usize,
    drop_bodies: usize,
    drop_stats: usize,
    drop_logins: usize,
    stat_lag: bool,
    head_reply: Option<u16>,
    head_requests: usize,
    body_gone: bool,
    late_bodies: usize,
    limit_482: bool,
    limit_reply: Option<String>,
    reported_size: Option<i64>,
    size_carried: bool,
    over_empty: bool,
}

struct Shared {
    config: ServerConfig,
    spool: Mutex<Spool>,
    active: Mutex<HashMap<String, usize>>,
}

impl Shared {
    fn new(config: ServerConfig) -> Self {
        let next_number = config
            .articles
            .iter()
            .map(|a| a.number)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let spool = Spool {
            posted: Vec::new(),
            hidden: config.missing_ids.clone(),
            next_number,
            posting_allowed: config.posting_allowed,
            drop_posts: 0,
            discard_posts: 0,
            drop_bodies: 0,
            drop_stats: 0,
            drop_logins: 0,
            stat_lag: false,
            head_reply: None,
            head_requests: 0,
            body_gone: false,
            late_bodies: 0,
            limit_482: false,
            limit_reply: None,
            reported_size: None,
            size_carried: false,
            over_empty: false,
        };
        Self {
            config,
            spool: Mutex::new(spool),
            active: Mutex::new(HashMap::new()),
        }
    }
}

fn normalize_id(id: &str) -> String {
    let id = id.trim();
    if id.starts_with('<') {
        id.to_string()
    } else {
        format!("<{id}>")
    }
}

pub struct TestNntpServer {
    addr: SocketAddr,
    _task: tokio::task::JoinHandle<()>,
    // Signalled on drop so already-open sessions close too, not just the
    // accept loop (aborting the accept task alone detaches session tasks).
    shutdown: watch::Sender<bool>,
    shared: Arc<Shared>,
}

impl TestNntpServer {
    pub async fn spawn_for_test() -> Self {
        Self::spawn(ServerConfig::for_test()).await
    }

    pub async fn spawn(config: ServerConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test nntp");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(Shared::new(config));
        let task = tokio::spawn(serve_with_shutdown(
            listener,
            Arc::clone(&shared),
            shutdown_rx,
        ));
        Self {
            addr,
            _task: task,
            shutdown,
            shared,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn posted_count(&self) -> usize {
        self.shared.spool.lock().await.posted.len()
    }

    pub async fn posted_ids(&self) -> Vec<String> {
        self.shared
            .spool
            .lock()
            .await
            .posted
            .iter()
            .map(|a| a.message_id.clone())
            .collect()
    }

    pub async fn posted_count_for(&self, ids: &[&str]) -> usize {
        let spool = self.shared.spool.lock().await;
        ids.iter()
            .filter(|id| {
                let want = normalize_id(id);
                spool.posted.iter().any(|a| a.message_id == want)
            })
            .count()
    }

    pub async fn is_stored(&self, id: &str) -> bool {
        let want = normalize_id(id);
        let spool = self.shared.spool.lock().await;
        self.shared
            .config
            .articles
            .iter()
            .any(|a| a.message_id == want)
            || spool.posted.iter().any(|a| a.message_id == want)
    }

    pub async fn replace_posted_body(&self, id: &str, body: &[u8]) -> bool {
        let id = normalize_id(id);
        let mut spool = self.shared.spool.lock().await;
        let Some(article) = spool.posted.iter_mut().find(|a| a.message_id == id) else {
            return false;
        };
        let Some(headers) = article.raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        article.raw.truncate(headers + 4);
        article.raw.extend_from_slice(body);
        true
    }

    pub async fn hide(&self, id: &str) {
        self.shared
            .spool
            .lock()
            .await
            .hidden
            .insert(normalize_id(id));
    }

    pub async fn unhide(&self, id: &str) {
        self.shared
            .spool
            .lock()
            .await
            .hidden
            .remove(&normalize_id(id));
    }

    pub async fn set_hidden(&self, ids: impl IntoIterator<Item = String>) {
        let mut spool = self.shared.spool.lock().await;
        spool.hidden = ids.into_iter().map(|id| normalize_id(&id)).collect();
    }

    pub async fn hidden_ids(&self) -> HashSet<String> {
        self.shared.spool.lock().await.hidden.clone()
    }

    pub async fn is_hidden(&self, id: &str) -> bool {
        self.shared
            .spool
            .lock()
            .await
            .hidden
            .contains(&normalize_id(id))
    }

    pub async fn set_posting_allowed(&self, allowed: bool) {
        self.shared.spool.lock().await.posting_allowed = allowed;
    }

    pub async fn drop_next_posts(&self, n: usize) {
        self.shared.spool.lock().await.drop_posts = n;
    }

    pub async fn discard_next_posts(&self, n: usize) {
        self.shared.spool.lock().await.discard_posts = n;
    }

    pub async fn drop_next_bodies(&self, n: usize) {
        self.shared.spool.lock().await.drop_bodies = n;
    }

    pub async fn drop_next_logins(&self, n: usize) {
        self.shared.spool.lock().await.drop_logins = n;
    }

    pub async fn drop_next_stats(&self, n: usize) {
        self.shared.spool.lock().await.drop_stats = n;
    }

    pub async fn set_stat_lag(&self, lag: bool) {
        self.shared.spool.lock().await.stat_lag = lag;
    }

    pub async fn set_head_reply(&self, code: u16) {
        self.shared.spool.lock().await.head_reply = Some(code);
    }

    pub async fn head_requests(&self) -> usize {
        self.shared.spool.lock().await.head_requests
    }

    /// Whether the size in `HEAD` is given as `X-Received-Bytes:`, the
    /// header that travels with an article, and not as `Bytes:`.
    pub async fn set_size_carried(&self, on: bool) {
        self.shared.spool.lock().await.size_carried = on;
    }

    pub async fn set_over_empty(&self, on: bool) {
        self.shared.spool.lock().await.over_empty = on;
    }

    pub async fn set_reported_size(&self, difference: Option<i64>) {
        self.shared.spool.lock().await.reported_size = difference;
    }

    pub async fn late_for_next_bodies(&self, n: usize) {
        self.shared.spool.lock().await.late_bodies = n;
    }

    pub async fn set_body_gone(&self, gone: bool) {
        self.shared.spool.lock().await.body_gone = gone;
    }

    /// While set, a login over the per-user connection cap is answered
    /// `482` (as some providers do) instead of `502`.
    pub async fn set_limit_reply_482(&self, on: bool) {
        self.shared.spool.lock().await.limit_482 = on;
    }

    pub async fn set_limit_reply(&self, line: Option<&str>) {
        self.shared.spool.lock().await.limit_reply = line.map(str::to_string);
    }
}

impl Drop for TestNntpServer {
    fn drop(&mut self) {
        // Dropping a JoinHandle alone detaches; abort is required.
        let _ = self.shutdown.send(true);
        self._task.abort();
    }
}

pub async fn serve(listener: TcpListener, config: ServerConfig) {
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let shared = Arc::new(Shared::new(config));
    serve_with_shutdown(listener, shared, shutdown_rx).await;
}

async fn serve_with_shutdown(
    listener: TcpListener,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let (stream, _) = tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok(v) => v,
                Err(_) => break,
            },
        };
        let shared = Arc::clone(&shared);
        let session_shutdown = shutdown.clone();
        tokio::spawn(async move {
            handle_connection(stream, shared, session_shutdown).await;
        });
    }
}

async fn handle_connection(
    stream: TcpStream,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Else each reply sent in two writes waits 40 ms for a delayed ACK.
    let _ = stream.set_nodelay(true);
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);
    let mut authed: Option<String> = None;
    let mut pending_user: Option<String> = None;
    let mut held_user: Option<String> = None;

    let _ = writer
        .write_all(b"200 fake-nntp.test NNTune synthetic server ready\r\n")
        .await;

    let mut buf = String::new();
    // Group selected by a successful GROUP (RFC 3977 s5.1): XOVER with a
    // range requires one, otherwise the server answers 412.
    let mut selected: Option<String> = None;
    loop {
        buf.clear();
        let read = tokio::select! {
            _ = shutdown.changed() => break,
            read = lines.read_line(&mut buf) => read,
        };
        let n = match read {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let _ = n;
        let line = buf.trim_end_matches(['\r', '\n']).to_string();
        if line.is_empty() {
            continue;
        }
        let (cmd, arg) = split_cmd(&line);

        match cmd.as_str() {
            "CAPABILITIES" => {
                let _ = writer
                    .write_all(b"101 Capability list follows\r\nVERSION 2\r\nREADER\r\nAUTHINFO USER\r\n.\r\n")
                    .await;
            }
            "MODE" => {
                let _ = writer.write_all(b"200 Reader mode\r\n").await;
            }
            "AUTHINFO" => {
                // RFC 4643: AUTHINFO after successful authentication gets 502,
                // and must not consume another connection-cap slot.
                if authed.is_some() {
                    let _ = writer.write_all(b"502 Command unavailable\r\n").await;
                    continue;
                }
                {
                    let mut spool = shared.spool.lock().await;
                    if spool.drop_logins > 0 {
                        spool.drop_logins -= 1;
                        break;
                    }
                }
                let upper = arg.to_ascii_uppercase();
                if upper.starts_with("USER ") {
                    let user = arg[5..].trim().to_string();
                    pending_user = Some(user);
                    let _ = writer.write_all(b"381 Password required\r\n").await;
                } else if upper.starts_with("PASS ") {
                    let pass = arg[5..].trim();
                    // RFC 4643 s2.3.2: PASS with no preceding USER is out
                    // of sequence (482), not a credential failure (481).
                    let Some(user) = pending_user.clone() else {
                        let _ = writer
                            .write_all(b"482 Authentication commands issued out of sequence\r\n")
                            .await;
                        continue;
                    };
                    let ok = shared
                        .config
                        .users
                        .get(&user)
                        .map(|u| u.password == pass)
                        .unwrap_or(false);
                    if !ok {
                        pending_user = None;
                        let _ = writer.write_all(b"481 Authentication failed\r\n").await;
                        continue;
                    }
                    let max = shared
                        .config
                        .users
                        .get(&user)
                        .map(|u| u.max_connections)
                        .unwrap_or(0);
                    let mut active = shared.active.lock().await;
                    let count = active.get(&user).copied().unwrap_or(0);
                    if count >= max {
                        drop(active);
                        let reply = {
                            let spool = shared.spool.lock().await;
                            match (&spool.limit_reply, spool.limit_482) {
                                (Some(line), _) => format!("{line}\r\n"),
                                (None, true) => "482 Too many connections for user\r\n".into(),
                                (None, false) => "502 Too many connections for user\r\n".into(),
                            }
                        };
                        let _ = writer.write_all(reply.as_bytes()).await;
                        break;
                    }
                    active.insert(user.clone(), count + 1);
                    drop(active);
                    authed = Some(user.clone());
                    held_user = Some(user);
                    pending_user = None;
                    let _ = writer.write_all(b"281 Authentication accepted\r\n").await;
                } else {
                    let _ = writer.write_all(b"500 Unknown AUTHINFO variant\r\n").await;
                }
            }
            "GROUP" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                let g = if arg.is_empty() {
                    shared.config.group.clone()
                } else {
                    arg.clone()
                };
                let spool = shared.spool.lock().await;
                // RFC 3977 s3.1.2: a group that is neither the configured
                // group nor carried by any stored article does not exist.
                // Stored, not visible: a group whose articles are all hidden
                // is still available, just empty (`211 0 0 0` below).
                let known = g == shared.config.group
                    || shared.config.articles.iter().any(|a| a.group == g)
                    || spool.posted.iter().any(|a| a.group == g);
                if !known {
                    drop(spool);
                    let _ = writer.write_all(b"411 No such newsgroup\r\n").await;
                    continue;
                }
                let mut count = 0;
                let (mut low, mut high) = (u32::MAX, 0u32);
                for a in visible_iter(&shared.config, &spool) {
                    if a.group == g {
                        count += 1;
                        low = low.min(a.number);
                        high = high.max(a.number);
                    }
                }
                drop(spool);
                let (low, high) = if count == 0 { (0, 0) } else { (low, high) };
                let _ = writer
                    .write_all(format!("211 {count} {low} {high} {g}\r\n").as_bytes())
                    .await;
                selected = Some(g);
            }
            "LIST" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                // RFC 3977 §7.6.3: `group high low status` (high first), one
                // line per group. Advertise the configured group plus every
                // group carried by stored articles (fixtures or spool), so a
                // group introduced by POST is discoverable. Bounds cover
                // visible articles only, matching GROUP (a fully-hidden group
                // reports 0 0).
                let spool = shared.spool.lock().await;
                let mut names: Vec<String> = shared
                    .config
                    .articles
                    .iter()
                    .chain(spool.posted.iter())
                    .map(|a| a.group.clone())
                    .collect();
                names.push(shared.config.group.clone());
                names.sort();
                names.dedup();
                let mut out = String::from("215 List follows\r\n");
                for name in &names {
                    let (low, high) = visible_iter(&shared.config, &spool)
                        .filter(|a| &a.group == name)
                        .map(|a| a.number)
                        .fold((u32::MAX, 0u32), |(lo, hi), n| (lo.min(n), hi.max(n)));
                    let (low, high) = if low == u32::MAX { (0, 0) } else { (low, high) };
                    out.push_str(&format!("{name} {high} {low} y\r\n"));
                }
                drop(spool);
                out.push_str(".\r\n");
                let _ = writer.write_all(out.as_bytes()).await;
            }
            "XOVER" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                // RFC 3977 s8.3.2: collect matches first. A range that
                // matches nothing (including a reversed range) gets 423; a
                // range with no selected group gets 412; an unparseable
                // range gets 501. Only then is 224 written.
                let range = parse_xover_arg(&arg);
                if matches!(range, XoverRange::Invalid) {
                    let _ = writer
                        .write_all(b"501 Syntax error in XOVER range\r\n")
                        .await;
                    continue;
                }
                let group = match (&range, &selected) {
                    (XoverRange::All, _) => None,
                    (_, Some(g)) => Some(g.clone()),
                    (_, None) => {
                        let _ = writer.write_all(b"412 No newsgroup selected\r\n").await;
                        continue;
                    }
                };
                let spool = shared.spool.lock().await;
                let matches: Vec<Article> = visible_iter(&shared.config, &spool)
                    .filter(|a| {
                        if let Some(g) = group.as_deref() {
                            if a.group != g {
                                return false;
                            }
                        }
                        xover_range_matches(&range, a.number)
                    })
                    .cloned()
                    .collect();
                drop(spool);
                if !matches!(range, XoverRange::All) && matches.is_empty() {
                    let _ = writer.write_all(b"423 No articles in that range\r\n").await;
                    continue;
                }
                let _ = writer.write_all(b"224 Overview follows\r\n").await;
                for a in matches {
                    let overview = format!(
                        "{}\t{}\t{}\t{}\t{}\t\t0\t0\r\n",
                        a.number, a.subject, a.from, a.date, a.message_id
                    );
                    let write = tokio::select! {
                        _ = shutdown.changed() => None,
                        res = writer.write_all(overview.as_bytes()) => Some(res),
                    };
                    match write {
                        Some(Ok(())) => {}
                        _ => break,
                    }
                    if *shutdown.borrow() {
                        break;
                    }
                }
                if *shutdown.borrow() {
                    break;
                }
                let _ = writer.write_all(b".\r\n").await;
            }
            "ARTICLE" | "BODY" | "HEAD" | "STAT" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                if cmd == "HEAD" {
                    let reply = {
                        let mut spool = shared.spool.lock().await;
                        spool.head_requests += 1;
                        spool.head_reply
                    };
                    if let Some(code) = reply {
                        let _ = writer
                            .write_all(format!("{code} Test reply\r\n").as_bytes())
                            .await;
                        continue;
                    }
                }
                let article = if arg.is_empty() {
                    None
                } else if arg.starts_with('<') || arg.parse::<u32>().is_err() {
                    find_visible_by_id(&shared, &normalize_id(&arg)).await
                } else {
                    let n: u32 = arg.parse().unwrap_or(0);
                    find_visible_by_number(&shared, n).await
                };
                let Some(article) = article else {
                    if cmd.as_str() == "STAT" {
                        let mut spool = shared.spool.lock().await;
                        if spool.drop_stats > 0 {
                            spool.drop_stats -= 1;
                            break;
                        }
                    }
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                    continue;
                };
                if shared.config.latency_ms > 0 {
                    let aborted = tokio::select! {
                        _ = shutdown.changed() => true,
                        _ = tokio::time::sleep(Duration::from_millis(shared.config.latency_ms)) => false,
                    };
                    if aborted || *shutdown.borrow() {
                        break;
                    }
                }
                let code = match cmd.as_str() {
                    "ARTICLE" => 220,
                    "BODY" => 222,
                    "HEAD" => 221,
                    _ => 223,
                };
                let head_end = find_header_end(&article.raw);
                let payload: &[u8] = match cmd.as_str() {
                    "BODY" => &article.raw[head_end..],
                    "HEAD" => &article.raw[..head_end],
                    _ => &article.raw,
                };
                let header_line = format!("{code} {} {}\r\n", article.number, article.message_id);
                let sized_head: Vec<u8>;
                let mut payload = payload;
                {
                    let mut spool = shared.spool.lock().await;
                    if let (Some(d), "HEAD") = (spool.reported_size, cmd.as_str()) {
                        let size = reported_article_size(article.raw.len(), d);
                        let stored = payload.strip_suffix(b"\r\n").unwrap_or(payload);
                        let name = match spool.size_carried {
                            true => "X-Received-Bytes",
                            false => "Bytes",
                        };
                        sized_head = [stored, format!("{name}: {size}\r\n").as_bytes()].concat();
                        payload = &sized_head;
                    }
                    if cmd.as_str() == "STAT" && spool.drop_stats > 0 {
                        spool.drop_stats -= 1;
                        break;
                    }
                    if cmd.as_str() == "STAT"
                        && spool.stat_lag
                        && spool
                            .posted
                            .iter()
                            .any(|a| a.message_id == article.message_id)
                    {
                        drop(spool);
                        let _ = writer.write_all(b"430 No such article\r\n").await;
                        continue;
                    }
                    if cmd.as_str() == "BODY" && spool.late_bodies > 0 {
                        spool.late_bodies -= 1;
                        drop(spool);
                        let _ = writer.write_all(b"430 No such article\r\n").await;
                        continue;
                    }
                    if cmd.as_str() == "BODY"
                        && spool.body_gone
                        && spool
                            .posted
                            .iter()
                            .any(|a| a.message_id == article.message_id)
                    {
                        drop(spool);
                        let _ = writer.write_all(b"430 No such article\r\n").await;
                        continue;
                    }
                    if cmd.as_str() == "BODY" && spool.drop_bodies > 0 {
                        spool.drop_bodies -= 1;
                        drop(spool);
                        let _ = writer.write_all(header_line.as_bytes()).await;
                        let _ = writer.write_all(&payload[..payload.len() / 2]).await;
                        break;
                    }
                }
                if let Some(&cut) = shared.config.drop_after_bytes.get(&article.message_id) {
                    let _ = writer.write_all(header_line.as_bytes()).await;
                    let cut = cut.min(payload.len());
                    let _ = writer.write_all(&payload[..cut]).await;
                    break;
                }
                let _ = writer.write_all(header_line.as_bytes()).await;
                if cmd.as_str() == "STAT" {
                    continue;
                }
                if let Some(bps) = shared.config.slow_bytes_per_sec {
                    if !write_throttled(&mut writer, payload, bps, &mut shutdown).await {
                        break;
                    }
                } else if let Some(bps) = shared.config.paced_bytes_per_sec {
                    if !write_paced(&mut writer, payload, bps, &mut shutdown).await {
                        break;
                    }
                } else {
                    let stuffed = dot_stuff(payload);
                    let _ = writer.write_all(&stuffed).await;
                }
                if *shutdown.borrow() {
                    break;
                }
                let _ = writer.write_all(b".\r\n").await;
            }
            "POST" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                if !shared.spool.lock().await.posting_allowed {
                    let _ = writer.write_all(b"440 Posting not allowed\r\n").await;
                    continue;
                }
                let _ = writer.write_all(b"340 Send article\r\n").await;
                match read_post_block(&mut lines, &mut shutdown).await {
                    PostBody::Complete(raw) => {
                        {
                            let mut spool = shared.spool.lock().await;
                            if spool.discard_posts > 0 {
                                spool.discard_posts -= 1;
                                drop(spool);
                                let _ = writer.write_all(b"240 Article posted\r\n").await;
                                continue;
                            }
                        }
                        let reply =
                            store_posted(&shared, authed.as_deref().unwrap_or("poster"), &raw)
                                .await;
                        {
                            let mut spool = shared.spool.lock().await;
                            if spool.drop_posts > 0 {
                                spool.drop_posts -= 1;
                                break;
                            }
                        }
                        let _ = writer.write_all(reply.as_bytes()).await;
                    }
                    PostBody::Empty => {
                        let _ = writer.write_all(b"441 Posting failed\r\n").await;
                    }
                    PostBody::TooBig | PostBody::Aborted => {
                        if *shutdown.borrow() {
                            break;
                        }
                        let _ = writer.write_all(b"441 Posting failed\r\n").await;
                    }
                }
            }
            "HDR" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                let reported = shared.spool.lock().await.reported_size;
                let (field, id) = arg.split_once(' ').unwrap_or((arg.as_str(), ""));
                let Some(d) = reported.filter(|_| field.eq_ignore_ascii_case(":bytes")) else {
                    let _ = writer.write_all(b"500 Unknown command\r\n").await;
                    continue;
                };
                let Some(article) = find_visible_by_id(&shared, &normalize_id(id)).await else {
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                    continue;
                };
                let size = reported_article_size(article.raw.len(), d);
                let answer = format!("225 Header information follows\r\n0 {size}\r\n.\r\n");
                let _ = writer.write_all(answer.as_bytes()).await;
            }
            "OVER" => {
                if !check_auth(&shared.config, &authed, &mut writer).await {
                    continue;
                }
                let (reported, empty) = {
                    let spool = shared.spool.lock().await;
                    (spool.reported_size, spool.over_empty)
                };
                let Some(d) = reported.filter(|_| arg.starts_with('<')) else {
                    let _ = writer.write_all(b"500 Unknown command\r\n").await;
                    continue;
                };
                if empty {
                    let _ = writer
                        .write_all(b"224 Overview information follows\r\n.\r\n")
                        .await;
                    continue;
                }
                let Some(article) = find_visible_by_id(&shared, &normalize_id(&arg)).await else {
                    let _ = writer.write_all(b"430 No such article\r\n").await;
                    continue;
                };
                let size = reported_article_size(article.raw.len(), d);
                let answer = format!(
                    "224 Overview information follows\r\n0\tsubject\tfrom\tdate\t{}\t\t{size}\t1\r\n.\r\n",
                    article.message_id
                );
                let _ = writer.write_all(answer.as_bytes()).await;
            }
            "QUIT" => {
                let _ = writer.write_all(b"205 Bye\r\n").await;
                break;
            }
            _ => {
                let _ = writer.write_all(b"500 Unknown command\r\n").await;
            }
        }
    }

    if let Some(user) = held_user {
        let mut active = shared.active.lock().await;
        if let Some(c) = active.get_mut(&user) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                active.remove(&user);
            }
        }
    }
}

async fn check_auth(
    config: &ServerConfig,
    authed: &Option<String>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
) -> bool {
    if config.require_auth && authed.is_none() {
        // RFC 4643 s2.3.1: authentication is required (480); 481 means the
        // credentials that were presented were rejected.
        let _ = writer.write_all(b"480 Authentication required\r\n").await;
        return false;
    }
    true
}

fn split_cmd(line: &str) -> (String, String) {
    match line.find(' ') {
        Some(i) => (
            line[..i].to_ascii_uppercase(),
            line[i + 1..].trim().to_string(),
        ),
        None => (line.to_ascii_uppercase(), String::new()),
    }
}

fn visible_iter<'a>(
    config: &'a ServerConfig,
    spool: &'a Spool,
) -> impl Iterator<Item = &'a Article> {
    config
        .articles
        .iter()
        .filter(|a| !spool.posted.iter().any(|p| p.message_id == a.message_id))
        .chain(spool.posted.iter())
        .filter(|a| !spool.hidden.contains(&a.message_id))
}

async fn find_visible_by_id(shared: &Arc<Shared>, id: &str) -> Option<Article> {
    let spool = shared.spool.lock().await;
    if spool.hidden.contains(id) {
        return None;
    }
    if let Some(a) = spool.posted.iter().find(|a| a.message_id == id) {
        return Some(a.clone());
    }
    shared
        .config
        .articles
        .iter()
        .find(|a| a.message_id == id)
        .cloned()
}

async fn find_visible_by_number(shared: &Arc<Shared>, n: u32) -> Option<Article> {
    let spool = shared.spool.lock().await;
    let found = visible_iter(&shared.config, &spool)
        .find(|a| a.number == n)
        .cloned();
    found
}

enum PostBody {
    Complete(Vec<u8>),
    Empty,
    TooBig,
    Aborted,
}

const MAX_POST_BYTES: usize = 8 * 1024 * 1024;

/// Byte-oriented (`read_until`): posted bodies (yEnc) are arbitrary bytes and
/// must never be decoded as UTF-8 mid-transfer — `read_line` would fail
/// closed on non-UTF-8 payloads and drop the session.
async fn read_post_block(
    lines: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    shutdown: &mut watch::Receiver<bool>,
) -> PostBody {
    let mut out = Vec::new();
    let mut line = Vec::new();
    let mut lines_seen = 0usize;
    let mut over_cap = false;
    loop {
        line.clear();
        let read = tokio::select! {
            _ = shutdown.changed() => return PostBody::Aborted,
            read = lines.read_until(b'\n', &mut line) => read,
        };
        match read {
            Ok(0) => return PostBody::Aborted,
            Ok(_) => {}
            Err(_) => return PostBody::Aborted,
        }
        if line.ends_with(b"\n") {
            line.pop();
            if line.ends_with(b"\r") {
                line.pop();
            }
        }
        if line == b"." {
            break;
        }
        let start = usize::from(line.first() == Some(&b'.'));
        lines_seen += 1;
        if over_cap {
            continue;
        }
        if out.len() + line.len() - start + 2 > MAX_POST_BYTES {
            over_cap = true;
            continue;
        }
        out.extend_from_slice(&line[start..]);
        out.extend_from_slice(b"\r\n");
    }
    if lines_seen == 0 {
        PostBody::Empty
    } else if over_cap {
        PostBody::TooBig
    } else {
        PostBody::Complete(out)
    }
}

fn header_field(head: &str, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in head.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(ref mut f) = found {
                f.push(' ');
                f.push_str(line.trim());
            }
            continue;
        }
        if found.is_some() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                found = Some(v.trim().to_string());
            }
        }
    }
    found
}

async fn store_posted(shared: &Arc<Shared>, poster: &str, raw: &[u8]) -> String {
    let head_end = find_header_end(raw);
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let body = &raw[head_end..];
    let mut spool = shared.spool.lock().await;
    let (generated_id, message_id) = match header_field(&head, "message-id") {
        Some(id) => (false, normalize_id(&id)),
        None => (true, format!("<posted-{}@nntune.test>", spool.next_number)),
    };
    let in_corpus = shared
        .config
        .articles
        .iter()
        .any(|a| a.message_id == message_id);
    let in_spool = spool.posted.iter().any(|a| a.message_id == message_id);
    if !spool.hidden.contains(&message_id) && (in_corpus || in_spool) {
        return format!("435 Duplicate article {message_id}\r\n");
    }
    spool.posted.retain(|a| a.message_id != message_id);
    spool.hidden.remove(&message_id);
    let group = header_field(&head, "newsgroups")
        .as_deref()
        .and_then(|g| {
            g.split(|c: char| c == ',' || c.is_whitespace())
                .find(|s| !s.is_empty())
        })
        .map(|s| s.to_string())
        .unwrap_or_else(|| shared.config.group.clone());
    let raw: Vec<u8> = if generated_id && raw[..head_end].ends_with(b"\r\n\r\n") {
        let mut fixed = Vec::with_capacity(raw.len() + message_id.len() + 16);
        fixed.extend_from_slice(&raw[..head_end - 2]);
        fixed.extend_from_slice(format!("Message-ID: {message_id}\r\n").as_bytes());
        fixed.extend_from_slice(b"\r\n");
        fixed.extend_from_slice(&raw[head_end..]);
        fixed
    } else {
        raw.to_vec()
    };
    let article = Article {
        number: spool.next_number,
        message_id: message_id.clone(),
        group,
        subject: header_field(&head, "subject").unwrap_or_else(|| "(posted article)".to_string()),
        from: header_field(&head, "from").unwrap_or_else(|| format!("{poster}@nntune.test")),
        date: header_field(&head, "date")
            .unwrap_or_else(|| "Mon, 13 Oct 2026 00:00:00 +0000".to_string()),
        raw,
        payload: body.to_vec(),
    };
    spool.next_number = spool.next_number.saturating_add(1);
    spool.posted.push(article);
    format!("240 Article received {message_id}\r\n")
}

fn find_header_end(raw: &[u8]) -> usize {
    for i in 0..raw.len().saturating_sub(3) {
        if &raw[i..i + 4] == b"\r\n\r\n" {
            return i + 4;
        }
    }
    raw.len()
}

fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut start = 0usize;
    loop {
        let rel = find_crlf(&data[start..]);
        match rel {
            Some(pos) => {
                let line = &data[start..start + pos];
                if line.first() == Some(&b'.') {
                    out.push(b'.');
                }
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
                start += pos + 2;
            }
            None => {
                let line = &data[start..];
                if !line.is_empty() {
                    if line.first() == Some(&b'.') {
                        out.push(b'.');
                    }
                    out.extend_from_slice(line);
                    out.extend_from_slice(b"\r\n");
                }
                break;
            }
        }
    }
    out
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

async fn write_paced(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
    bytes_per_sec: u64,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let chunk = usize::try_from(bytes_per_sec / 50)
        .unwrap_or(usize::MAX)
        .clamp(1, 16 * 1024);
    let bps = bytes_per_sec.max(1) as f64;
    let stuffed = dot_stuff(data);
    let began = tokio::time::Instant::now();
    let mut offset = 0;
    while offset < stuffed.len() {
        if *shutdown.borrow() {
            return false;
        }
        let end = (offset + chunk).min(stuffed.len());
        let wrote = tokio::select! {
            _ = shutdown.changed() => return false,
            res = writer.write_all(&stuffed[offset..end]) => res,
        };
        if wrote.is_err() {
            return false;
        }
        offset = end;
        let due = began + Duration::from_secs_f64(offset as f64 / bps);
        let aborted = tokio::select! {
            _ = shutdown.changed() => true,
            _ = tokio::time::sleep_until(due) => false,
        };
        if aborted {
            return false;
        }
    }
    true
}

fn reported_article_size(raw_len: usize, delta: i64) -> i64 {
    i64::try_from(raw_len)
        .unwrap_or(i64::MAX)
        .saturating_add(delta)
        .max(0)
}

async fn write_throttled(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    data: &[u8],
    bytes_per_sec: u64,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let bps = usize::try_from(bytes_per_sec.max(1)).unwrap_or(usize::MAX);
    let stuffed = dot_stuff(data);
    let mut offset = 0;
    while offset < stuffed.len() {
        if *shutdown.borrow() {
            return false;
        }
        let end = (offset + bps).min(stuffed.len());
        let wrote = tokio::select! {
            _ = shutdown.changed() => return false,
            res = writer.write_all(&stuffed[offset..end]) => res,
        };
        if wrote.is_err() {
            return false;
        }
        if *shutdown.borrow() {
            return false;
        }
        offset = end;
        if offset < stuffed.len() {
            let aborted = tokio::select! {
                _ = shutdown.changed() => true,
                _ = tokio::time::sleep(Duration::from_secs(1)) => false,
            };
            if aborted || *shutdown.borrow() {
                return false;
            }
        }
    }
    true
}

enum XoverRange {
    All,
    Span(u32, u32),
    Invalid,
}

fn parse_xover_arg(arg: &str) -> XoverRange {
    let Some(token) = arg.split_whitespace().next() else {
        return XoverRange::All;
    };
    if token.is_empty() {
        return XoverRange::All;
    }
    if let Some((start_s, end_s)) = token.split_once('-') {
        if start_s.is_empty() && end_s.is_empty() {
            return XoverRange::Invalid;
        }
        if start_s.is_empty() {
            return end_s
                .parse()
                .map(|end| XoverRange::Span(1, end))
                .unwrap_or(XoverRange::Invalid);
        }
        let Ok(start): Result<u32, _> = start_s.parse() else {
            return XoverRange::Invalid;
        };
        if end_s.is_empty() {
            return XoverRange::Span(start, u32::MAX);
        }
        return end_s
            .parse()
            .map(|end| XoverRange::Span(start, end))
            .unwrap_or(XoverRange::Invalid);
    }
    token
        .parse()
        .map(|n| XoverRange::Span(n, n))
        .unwrap_or(XoverRange::Invalid)
}

fn xover_range_matches(range: &XoverRange, number: u32) -> bool {
    match range {
        XoverRange::All => true,
        XoverRange::Span(lo, hi) => number >= *lo && number <= *hi,
        XoverRange::Invalid => false,
    }
}
