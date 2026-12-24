//! Opening the catalogue connection against a server that stops answering at each step of a login.
//!
//! Both readers are driven through `fetch_raw_buffers`: the engine's own, and tokio-postgres, which
//! takes over when the server asks for a password method the first does not speak. The server here
//! asks for MD5 on its first connection to bring that about.
#![cfg(target_os = "linux")]

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509Name, X509};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};
use velmora_inventory::pg::{fetch_raw_buffers, PgConfig};

/// PGCONNECT_TIMEOUT=1 allows a login half a second.
const TIMEOUT_SECS: u64 = 1;
/// For the cases whose login must get through on a busy machine: it allows 2 s.
const LOGIN_TIMEOUT_SECS: u64 = 4;
/// Longer than those 2 s, so a login limit left on a query would cut it.
const SLOW_QUERY: Duration = Duration::from_millis(2500);

const AUTH_OK: &[u8] = b"R\0\0\0\x08\0\0\0\0";
const AUTH_MD5: &[u8] = b"R\0\0\0\x0c\0\0\0\x05salt";
const AUTH_SCRAM: &[u8] = b"R\0\0\0\x17\0\0\0\x0aSCRAM-SHA-256\0\0";
const READY: &[u8] = b"Z\0\0\0\x05I";
const ERROR: &[u8] = b"E\0\0\0\x1dSERROR\0VERROR\0C57014\0Mno\0\0";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Net {
    Tcp,
    Unix,
    VerifyFull,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reader {
    Own,
    Tokio,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stop {
    /// Accepts the connection and never reads or sends a byte, not even for a TLS request.
    Accept,
    /// Agrees to TLS, then never answers the handshake.
    Handshake,
    /// Reads the startup message (inside TLS, if any) and never answers it.
    Startup,
    /// Accepts the login and never says it is ready.
    Ready,
    /// Sends one byte of an endless notice every 50 ms: no single read ever waits long.
    Drip,
    /// Asks for SCRAM and then declares the login good without its own proof.
    HalfScram,
    /// Logs in at once and answers the first query, with an error, after `SLOW_QUERY`.
    Query,
}

trait Io: Read + Write + Send {}
impl<T: Read + Write + Send> Io for T {}

struct Certificate {
    acceptor: native_tls::TlsAcceptor,
    root: PathBuf,
}

fn certificate(dir: &std::path::Path) -> Certificate {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    let (from, to) = (Asn1Time::days_from_now(0), Asn1Time::days_from_now(1));
    cert.set_not_before(&from.unwrap()).unwrap();
    cert.set_not_after(&to.unwrap()).unwrap();
    cert.append_extension(BasicConstraints::new().ca().build().unwrap())
        .unwrap();
    let names = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&cert.x509v3_context(None, None))
        .unwrap();
    cert.append_extension(names).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let pem = cert.build().to_pem().unwrap();
    let root = dir.join("root.crt");
    std::fs::write(&root, &pem).unwrap();
    let key = key.private_key_to_pem_pkcs8().unwrap();
    let identity = native_tls::Identity::from_pkcs8(&pem, &key).unwrap();
    Certificate {
        acceptor: native_tls::TlsAcceptor::new(identity).unwrap(),
        root,
    }
}

fn startup(io: &mut dyn Io) {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize - 4];
    io.read_exact(&mut body).unwrap();
}

fn message(io: &mut dyn Io) -> Option<u8> {
    let mut tag = [0u8; 1];
    io.read_exact(&mut tag).ok()?;
    startup(io);
    Some(tag[0])
}

fn hold() -> ! {
    loop {
        sleep(Duration::from_secs(60));
    }
}

/// One connection. `queries` counts what a client asked after it took itself to be logged in.
fn serve(mut io: Box<dyn Io>, stop: Stop, queries: &AtomicUsize) {
    if stop == Stop::Accept {
        hold();
    }
    startup(&mut *io);
    match stop {
        Stop::Accept | Stop::Handshake | Stop::Startup => hold(),
        Stop::Ready => {
            io.write_all(AUTH_OK).unwrap();
            hold()
        }
        Stop::Drip => {
            io.write_all(b"N\0\x01\0\0").unwrap();
            while io.write_all(b"x").and_then(|()| io.flush()).is_ok() {
                sleep(Duration::from_millis(50));
            }
        }
        Stop::HalfScram => {
            io.write_all(AUTH_SCRAM).unwrap();
            assert_eq!(message(&mut *io), Some(b'p'));
            let _ = io.write_all(&[AUTH_OK, READY].concat());
            if message(&mut *io) == Some(b'Q') {
                queries.fetch_add(1, Ordering::SeqCst);
            }
        }
        Stop::Query => {
            io.write_all(&[AUTH_OK, READY].concat()).unwrap();
            message(&mut *io);
            queries.fetch_add(1, Ordering::SeqCst);
            sleep(SLOW_QUERY);
            io.write_all(&[ERROR, READY].concat()).unwrap();
            hold()
        }
    }
}

struct Outcome {
    error: String,
    took: Duration,
    queries: usize,
}

fn read_from(net: Net, reader: Reader, stop: Stop) -> Outcome {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let run = RUNS.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("vinv-{}-{run}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = PgConfig {
        host: "localhost".into(),
        port: 5432,
        dbname: "d".into(),
        user: "kofra_ro".into(),
        password: Some("synthetic".into()),
        sslmode: None,
        sslrootcert: None,
        connect_timeout: match stop {
            Stop::Query | Stop::HalfScram => LOGIN_TIMEOUT_SECS,
            _ => TIMEOUT_SECS,
        },
        schema: "public".into(),
    };
    let queries = Arc::new(AtomicUsize::new(0));
    let count = queries.clone();
    // What each connection meets: the first of a tokio case only sends the reader there.
    let answer = move |n: usize, mut io: Box<dyn Io>| {
        if reader == Reader::Tokio && n == 0 {
            startup(&mut *io);
            io.write_all(AUTH_MD5).unwrap();
            hold()
        }
        serve(io, stop, &count);
    };
    if net == Net::Unix {
        let listener = UnixListener::bind(dir.join(".s.PGSQL.5432")).unwrap();
        cfg.host = dir.to_str().unwrap().into();
        spawn(move || {
            for (n, conn) in listener.incoming().enumerate() {
                let (answer, conn) = (answer.clone(), conn.unwrap());
                spawn(move || answer(n, Box::new(conn)));
            }
        });
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.port = listener.local_addr().unwrap().port();
        let tls = (net == Net::VerifyFull).then(|| Arc::new(certificate(&dir)));
        if let Some(tls) = &tls {
            cfg.sslmode = Some("verify-full".into());
            cfg.sslrootcert = Some(tls.root.to_str().unwrap().into());
        }
        spawn(move || {
            for (n, conn) in listener.incoming().enumerate() {
                let (answer, tls, mut conn) = (answer.clone(), tls.clone(), conn.unwrap());
                spawn(move || {
                    let Some(tls) = tls else {
                        return answer(n, Box::new(conn));
                    };
                    let first = reader == Reader::Tokio && n == 0;
                    if stop == Stop::Accept && !first {
                        hold();
                    }
                    startup(&mut conn);
                    conn.write_all(b"S").unwrap();
                    if stop == Stop::Handshake && !first {
                        hold();
                    }
                    answer(n, Box::new(tls.acceptor.accept(conn).unwrap()));
                });
            }
        });
    }

    let (tx, rx) = mpsc::channel();
    let start = Instant::now();
    spawn(move || tx.send(fetch_raw_buffers(&cfg, false).err().map(|e| e.to_string())));
    let result = rx.recv_timeout(Duration::from_secs(8));
    let took = start.elapsed();
    let _ = std::fs::remove_dir_all(&dir);
    Outcome {
        error: result
            .unwrap_or_else(|_| panic!("{net:?} {reader:?} {stop:?}: still waiting after {took:?}"))
            .expect("this server never serves a catalogue"),
        took,
        queries: queries.load(Ordering::SeqCst),
    }
}

/// Runs the cases at once and names every one that fails, so one hang does not hide the others.
fn all(cases: Vec<(Net, Reader, Stop)>, check: fn(&Outcome) -> bool) {
    let runs: Vec<_> = cases
        .into_iter()
        .map(|c| (c, spawn(move || read_from(c.0, c.1, c.2))))
        .collect();
    let mut failed = Vec::new();
    for (case, run) in runs {
        match run.join() {
            Ok(o) if check(&o) => {}
            Ok(o) => failed.push(format!(
                "{case:?}: {} after {:?}, {} queries",
                o.error, o.took, o.queries
            )),
            Err(_) => failed.push(format!("{case:?}: hung")),
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

const NETS: [Net; 3] = [Net::Tcp, Net::Unix, Net::VerifyFull];
const READERS: [Reader; 2] = [Reader::Own, Reader::Tokio];

#[test]
fn a_server_that_stops_answering_during_login_is_left_at_the_limit() {
    let mut cases = Vec::new();
    for reader in READERS {
        for net in NETS {
            for stop in [Stop::Accept, Stop::Startup, Stop::Ready, Stop::Drip] {
                cases.push((net, reader, stop));
            }
        }
        cases.push((Net::VerifyFull, reader, Stop::Handshake));
    }
    all(cases, |o| {
        o.queries == 0
            && o.took >= Duration::from_millis(400)
            && o.took < Duration::from_secs(TIMEOUT_SECS)
    });
}

#[test]
fn a_query_after_login_may_outlast_the_login_limit() {
    let cases = NETS
        .iter()
        .flat_map(|&n| READERS.map(|r| (n, r, Stop::Query)));
    all(cases.collect(), |o| {
        o.queries == 1
            && o.took >= SLOW_QUERY
            && ["query error", "transaction start"]
                .iter()
                .any(|e| o.error.contains(e))
    });
}

#[test]
fn a_server_that_skips_its_half_of_scram_is_sent_no_query() {
    let cases = NETS
        .iter()
        .flat_map(|&n| READERS.map(|r| (n, r, Stop::HalfScram)));
    all(cases.collect(), |o| {
        o.queries == 0
            && ["scram incomplete", "connect error"]
                .iter()
                .any(|e| o.error.contains(e))
    });
}

#[test]
fn a_unix_socket_with_a_full_backlog_does_not_block() {
    let dir = std::env::temp_dir().join(format!("vinv-{}-full", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = socket2::SockAddr::unix(dir.join(".s.PGSQL.5432")).unwrap();
    let socket = || {
        let s = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        s.set_nonblocking(true).unwrap();
        s
    };
    let listener = socket();
    listener.bind(&path).unwrap();
    listener.listen(0).unwrap();
    let mut waiting: Vec<UnixStream> = Vec::new();
    loop {
        let s = socket();
        if s.connect(&path).is_err() {
            break;
        }
        waiting.push(s.into());
    }
    let cfg = PgConfig {
        host: dir.to_str().unwrap().into(),
        port: 5432,
        dbname: "d".into(),
        user: "kofra_ro".into(),
        password: None,
        sslmode: None,
        sslrootcert: None,
        connect_timeout: TIMEOUT_SECS,
        schema: "public".into(),
    };
    let (tx, rx) = mpsc::channel();
    spawn(move || tx.send(fetch_raw_buffers(&cfg, false).is_err()));
    let refused = rx.recv_timeout(Duration::from_secs(TIMEOUT_SECS));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(refused, Ok(true));
}

#[test]
fn psql_keeps_the_timeouts_this_reader_does_not_share() {
    for connect_timeout in [0, 1 << 31, u64::MAX] {
        let cfg = PgConfig {
            host: "/none".into(),
            port: 5432,
            dbname: "d".into(),
            user: "kofra_ro".into(),
            password: None,
            sslmode: None,
            sslrootcert: None,
            connect_timeout,
            schema: "public".into(),
        };
        let error = fetch_raw_buffers(&cfg, false).err().unwrap().to_string();
        assert!(error.contains("PGCONNECT_TIMEOUT"), "{error}");
    }
}
