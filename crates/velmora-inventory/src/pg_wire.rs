use crate::pg::PgConfig;
use crate::types::{fail, Failure};
use native_tls::{Certificate, Protocol, TlsConnector, TlsStream};
use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub enum WireError {
    Fallback,
    Fatal(Failure),
}

impl From<Failure> for WireError {
    fn from(f: Failure) -> Self {
        WireError::Fatal(f)
    }
}

enum Transport {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Read for Transport {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Transport::Unix(s) => s.read(buf),
            Transport::Tcp(s) => s.read(buf),
            Transport::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Transport {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Transport::Unix(s) => s.write(buf),
            Transport::Tcp(s) => s.write(buf),
            Transport::Tls(s) => s.write(buf),
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Transport::Unix(s) => s.flush(),
            Transport::Tcp(s) => s.flush(),
            Transport::Tls(s) => s.flush(),
        }
    }
}

fn open_transport(cfg: &PgConfig) -> Result<Transport, WireError> {
    if cfg.host.starts_with('/') {
        #[cfg(unix)]
        {
            let sock = format!("{}/.s.PGSQL.{}", cfg.host, cfg.port);
            let s = UnixStream::connect(&sock)
                .map_err(|_| fail("catalogue read failed (connect error)"))?;
            return Ok(Transport::Unix(s));
        }
        #[cfg(not(unix))]
        return Err(WireError::Fallback);
    }

    let timeout = Duration::from_secs(cfg.connect_timeout);
    let addrs: Vec<_> = (cfg.host.as_str(), cfg.port)
        .to_socket_addrs()
        .map_err(|_| fail("catalogue read failed (connect error)"))?
        .collect();
    let mut tcp = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, timeout) {
            tcp = Some(s);
            break;
        }
    }
    let mut tcp = tcp.ok_or_else(|| fail("catalogue read failed (connect error)"))?;
    let _ = tcp.set_nodelay(true);

    let mode = cfg.sslmode.as_deref().unwrap_or("prefer");
    if !matches!(mode, "disable" | "prefer" | "allow" | "verify-full") {
        return Err(fail("unsupported PGSSLMODE").into());
    }
    if mode != "verify-full" {
        return Ok(Transport::Tcp(tcp));
    }

    // PostgreSQL SSLRequest message: length 8, code 80877103.
    let mut req = [0u8; 8];
    req[..4].copy_from_slice(&8u32.to_be_bytes());
    req[4..8].copy_from_slice(&80877103u32.to_be_bytes());
    tcp.write_all(&req)
        .map_err(|_| fail("catalogue read failed (tls request)"))?;
    let mut resp = [0u8; 1];
    tcp.read_exact(&mut resp)
        .map_err(|_| fail("catalogue read failed (tls response)"))?;
    if resp[0] != b'S' {
        return Err(fail("catalogue read failed (server refused tls)").into());
    }

    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    if let Some(ref root) = cfg.sslrootcert {
        let pem = std::fs::read(root)
            .map_err(|_| fail("catalogue read failed (sslrootcert cannot be read)"))?;
        builder.disable_built_in_roots(true);
        let text = std::str::from_utf8(&pem)
            .map_err(|_| fail("catalogue read failed (invalid sslrootcert)"))?;
        let mut added = 0usize;
        let mut rest = text;
        while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
            let after_begin = &rest[begin..];
            let Some(end_pos) = after_begin.find("-----END CERTIFICATE-----") else {
                return Err(fail("catalogue read failed (invalid sslrootcert)").into());
            };
            let block = &after_begin[..end_pos + "-----END CERTIFICATE-----".len()];
            let cert = Certificate::from_pem(block.as_bytes())
                .map_err(|_| fail("catalogue read failed (invalid sslrootcert)"))?;
            builder.add_root_certificate(cert);
            added += 1;
            rest = &after_begin[end_pos + "-----END CERTIFICATE-----".len()..];
        }
        if added == 0 {
            return Err(fail("catalogue read failed (invalid sslrootcert)").into());
        }
    }
    let connector = builder
        .build()
        .map_err(|_| fail("catalogue read failed (tls init)"))?;
    let tls = connector
        .connect(&cfg.host, tcp)
        .map_err(|_| fail("catalogue read failed (tls handshake)"))?;
    Ok(Transport::Tls(Box::new(tls)))
}

pub struct PgWireConn {
    io: Transport,
    rx: Vec<u8>,
    pos: usize,
    end: usize,
}

impl PgWireConn {
    pub fn connect(cfg: &PgConfig) -> Result<Self, WireError> {
        let mut io = open_transport(cfg)?;
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&196608u32.to_be_bytes());
        body.extend_from_slice(b"user\0");
        body.extend_from_slice(cfg.user.as_bytes());
        body.push(0);
        body.extend_from_slice(b"database\0");
        body.extend_from_slice(cfg.dbname.as_bytes());
        body.extend_from_slice(b"\0\0");
        let len = (body.len() + 4) as u32;
        io.write_all(&len.to_be_bytes())
            .and_then(|_| io.write_all(&body))
            .and_then(|_| io.flush())
            .map_err(|_| fail("catalogue read failed (startup write)"))?;

        let mut conn = Self {
            io,
            rx: vec![0u8; 256 * 1024],
            pos: 0,
            end: 0,
        };
        conn.authenticate(cfg)?;
        Ok(conn)
    }

    #[inline]
    fn ensure(&mut self, n: usize) -> Result<(), Failure> {
        if self.end - self.pos >= n {
            return Ok(());
        }
        let rem = self.end - self.pos;
        if rem > 0 {
            self.rx.copy_within(self.pos..self.end, 0);
        }
        self.pos = 0;
        self.end = rem;
        if self.rx.len() < n {
            self.rx.resize(n.next_power_of_two(), 0);
        }
        while self.end < n {
            match self.io.read(&mut self.rx[self.end..]) {
                Ok(0) => return Err(fail("catalogue read failed (unexpected eof)")),
                Ok(k) => self.end += k,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(fail("catalogue read failed (socket read error)")),
            }
        }
        Ok(())
    }

    #[inline]
    fn read_msg(&mut self) -> Result<(u8, usize), Failure> {
        self.ensure(5)?;
        let tag = self.rx[self.pos];
        let len = u32::from_be_bytes([
            self.rx[self.pos + 1],
            self.rx[self.pos + 2],
            self.rx[self.pos + 3],
            self.rx[self.pos + 4],
        ]) as usize;
        if len < 4 {
            return Err(fail("catalogue read failed (bad wire frame length)"));
        }
        self.pos += 5;
        let plen = len - 4;
        self.ensure(plen)?;
        Ok((tag, plen))
    }

    fn send_tagged(&mut self, tag: u8, payload: &[u8]) -> Result<(), Failure> {
        let len = (payload.len() + 4) as u32;
        let mut frame = Vec::with_capacity(payload.len() + 5);
        frame.push(tag);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        self.io
            .write_all(&frame)
            .and_then(|_| self.io.flush())
            .map_err(|_| fail("catalogue read failed (socket write error)"))
    }

    fn authenticate(&mut self, cfg: &PgConfig) -> Result<(), WireError> {
        let mut scram_state: Option<ScramSha256> = None;
        loop {
            let (tag, plen) = self.read_msg()?;
            let start = self.pos;
            self.pos += plen;
            match tag {
                b'R' => {
                    if plen < 4 {
                        return Err(fail("catalogue read failed (bad auth message)").into());
                    }
                    let code = u32::from_be_bytes([
                        self.rx[start],
                        self.rx[start + 1],
                        self.rx[start + 2],
                        self.rx[start + 3],
                    ]);
                    match code {
                        // As libpq: a server that skips its half of SCRAM has not proved itself.
                        0 if scram_state.is_some() => {
                            return Err(fail("catalogue read failed (scram incomplete)").into());
                        }
                        0 => {}
                        3 => {
                            let Some(pw) = cfg.password.as_deref() else {
                                return Err(fail("catalogue read failed (missing password)").into());
                            };
                            let mut payload = Vec::with_capacity(pw.len() + 1);
                            payload.extend_from_slice(pw.as_bytes());
                            payload.push(0);
                            self.send_tagged(b'p', &payload)?;
                        }
                        10 => {
                            let mechs = &self.rx[start + 4..start + plen];
                            if !mechs.windows(13).any(|w| w == b"SCRAM-SHA-256") {
                                return Err(WireError::Fallback);
                            }
                            let Some(pw) = cfg.password.as_deref() else {
                                return Err(fail("catalogue read failed (missing password)").into());
                            };
                            let scram =
                                ScramSha256::new(pw.as_bytes(), ChannelBinding::unsupported());
                            let msg = scram.message();
                            let mut payload = Vec::with_capacity(20 + msg.len());
                            payload.extend_from_slice(b"SCRAM-SHA-256\0");
                            payload.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                            payload.extend_from_slice(msg);
                            self.send_tagged(b'p', &payload)?;
                            scram_state = Some(scram);
                        }
                        11 => {
                            let Some(mut scram) = scram_state.take() else {
                                return Err(WireError::Fallback);
                            };
                            let s_first = &self.rx[start + 4..start + plen];
                            scram
                                .update(s_first)
                                .map_err(|_| fail("catalogue read failed (scram challenge)"))?;
                            self.send_tagged(b'p', scram.message())?;
                            scram_state = Some(scram);
                        }
                        12 => {
                            if let Some(mut scram) = scram_state.take() {
                                let s_final = &self.rx[start + 4..start + plen];
                                scram
                                    .finish(s_final)
                                    .map_err(|_| fail("catalogue read failed (scram verify)"))?;
                            }
                        }
                        _ => return Err(WireError::Fallback),
                    }
                }
                b'Z' => return Ok(()),
                b'E' => return Err(fail("catalogue read failed (auth error)").into()),
                _ => {}
            }
        }
    }

    pub fn send_simple_query(&mut self, sql: &str) -> Result<(), Failure> {
        let len = (sql.len() + 5) as u32;
        let mut frame = Vec::with_capacity(sql.len() + 6);
        frame.push(b'Q');
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(sql.as_bytes());
        frame.push(0);
        self.io
            .write_all(&frame)
            .and_then(|_| self.io.flush())
            .map_err(|_| fail("catalogue read failed (query write)"))
    }

    pub fn exec_batch(&mut self, sql: &str) -> Result<(), Failure> {
        self.send_simple_query(sql)?;
        loop {
            let (tag, plen) = self.read_msg()?;
            self.pos += plen;
            match tag {
                b'Z' => return Ok(()),
                b'E' => return Err(fail("catalogue read failed (query error)")),
                _ => {}
            }
        }
    }

    pub fn query_one_row(&mut self, sql: &str) -> Result<Vec<String>, Failure> {
        self.send_simple_query(sql)?;
        let mut out = Vec::new();
        loop {
            let (tag, plen) = self.read_msg()?;
            let start = self.pos;
            self.pos += plen;
            match tag {
                b'D' => {
                    let b = &self.rx[start..start + plen];
                    if b.len() < 2 {
                        return Err(fail("catalogue read failed (bad data row)"));
                    }
                    let ncols = u16::from_be_bytes([b[0], b[1]]) as usize;
                    let mut off = 2;
                    for _ in 0..ncols {
                        if off + 4 > b.len() {
                            return Err(fail("catalogue read failed (bad col len)"));
                        }
                        let fl = i32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
                        off += 4;
                        if fl < 0 {
                            out.push(String::new());
                        } else {
                            let n = fl as usize;
                            if off + n > b.len() {
                                return Err(fail("catalogue read failed (truncated col)"));
                            }
                            let s = std::str::from_utf8(&b[off..off + n])
                                .map_err(|_| fail("catalogue read failed (bad utf8)"))?;
                            out.push(s.to_owned());
                            off += n;
                        }
                    }
                }
                b'Z' => return Ok(out),
                b'E' => return Err(fail("catalogue read failed (query error)")),
                _ => {}
            }
        }
    }

    pub fn copy_out_raw(&mut self, sql: &str, init_cap: usize) -> Result<Vec<u8>, Failure> {
        self.send_simple_query(sql)?;
        let mut out = Vec::with_capacity(init_cap);
        loop {
            let (tag, plen) = self.read_msg()?;
            let start = self.pos;
            self.pos += plen;
            match tag {
                b'd' => out.extend_from_slice(&self.rx[start..start + plen]),
                b'Z' => return Ok(out),
                b'E' => return Err(fail("catalogue read failed (copy error)")),
                _ => {}
            }
        }
    }

    // Streams binary COPY row payloads directly from the socket buffer with zero full-table copy.
    pub fn copy_out_rows<F>(&mut self, sql: &str, mut on_row: F) -> Result<(), Failure>
    where
        F: FnMut(&[u8]) -> Result<(), Failure>,
    {
        self.send_simple_query(sql)?;
        let mut saw_header = false;
        let mut carry: Vec<u8> = Vec::new();
        loop {
            let (tag, plen) = self.read_msg()?;
            let start = self.pos;
            self.pos += plen;
            match tag {
                b'd' => {
                    let mut chunk = &self.rx[start..start + plen];
                    if !saw_header {
                        if !carry.is_empty() || chunk.len() < 19 {
                            carry.extend_from_slice(chunk);
                            if carry.len() < 19 {
                                continue;
                            }
                            if &carry[..11] != b"PGCOPY\n\xff\r\n\0" {
                                return Err(fail("catalogue read failed (bad binary copy header)"));
                            }
                            let ext =
                                u32::from_be_bytes([carry[15], carry[16], carry[17], carry[18]])
                                    as usize;
                            if carry.len() < 19 + ext {
                                continue;
                            }
                            saw_header = true;
                            let rem = carry[19 + ext..].to_vec();
                            carry.clear();
                            if !rem.is_empty() && rem != [0xff, 0xff] {
                                on_row(&rem)?;
                            }
                            continue;
                        }
                        if &chunk[..11] != b"PGCOPY\n\xff\r\n\0" {
                            return Err(fail("catalogue read failed (bad binary copy header)"));
                        }
                        let ext = u32::from_be_bytes([chunk[15], chunk[16], chunk[17], chunk[18]])
                            as usize;
                        if chunk.len() < 19 + ext {
                            carry.extend_from_slice(chunk);
                            continue;
                        }
                        saw_header = true;
                        chunk = &chunk[19 + ext..];
                        if chunk.is_empty() {
                            continue;
                        }
                    }
                    if chunk.len() == 2 && chunk == [0xff, 0xff] {
                        continue;
                    }
                    on_row(chunk)?;
                }
                b'Z' => return Ok(()),
                b'E' => return Err(fail("catalogue read failed (copy error)")),
                _ => {}
            }
        }
    }
}
