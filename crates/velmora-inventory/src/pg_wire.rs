use crate::pg::PgConfig;
use crate::types::{fail, Failure};
use base64::Engine;
use native_tls::{Certificate, TlsConnector, TlsStream};
use sha2::{Digest, Sha256};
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

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut hi = Sha256::new();
    hi.update(ipad);
    hi.update(msg);
    let inner = hi.finalize();
    let mut ho = Sha256::new();
    ho.update(opad);
    ho.update(inner);
    ho.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &msg);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

fn make_nonce() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut h = Sha256::new();
    h.update(now.to_be_bytes());
    h.update(pid.to_be_bytes());
    let tid = format!("{:?}", std::thread::current().id());
    h.update(tid.as_bytes());
    let d = h.finalize();
    base64::engine::general_purpose::STANDARD.encode(&d[..18])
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
    let use_tls = matches!(mode, "require" | "verify-ca" | "verify-full");
    if !use_tls {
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
    if let Some(ref root) = cfg.sslrootcert {
        let pem = std::fs::read(root)
            .map_err(|_| fail("catalogue read failed (sslrootcert cannot be read)"))?;
        let cert = Certificate::from_pem(&pem)
            .map_err(|_| fail("catalogue read failed (invalid sslrootcert)"))?;
        builder.add_root_certificate(cert);
    }
    if mode == "require" {
        builder.danger_accept_invalid_certs(true);
        builder.danger_accept_invalid_hostnames(true);
    } else if mode == "verify-ca" {
        builder.danger_accept_invalid_hostnames(true);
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
        let mut scram_state: Option<(String, String, [u8; 32])> = None;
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
                        0 => {}
                        3 => {
                            let pw = cfg.password.as_deref().unwrap_or("");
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
                            let c_nonce = make_nonce();
                            let c_first_bare = format!("n=,r={c_nonce}");
                            let c_first = format!("n,,{c_first_bare}");
                            let mut payload = Vec::with_capacity(64 + c_first.len());
                            payload.extend_from_slice(b"SCRAM-SHA-256\0");
                            payload.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
                            payload.extend_from_slice(c_first.as_bytes());
                            self.send_tagged(b'p', &payload)?;
                            scram_state = Some((c_nonce, c_first_bare, [0u8; 32]));
                        }
                        11 => {
                            let Some((c_nonce, c_first_bare, _)) = scram_state.take() else {
                                return Err(WireError::Fallback);
                            };
                            let s_first = std::str::from_utf8(&self.rx[start + 4..start + plen])
                                .map_err(|_| fail("catalogue read failed (scram utf8)"))?
                                .to_owned();
                            let mut r_val = None;
                            let mut s_val = None;
                            let mut i_val = None;
                            for part in s_first.split(',') {
                                if let Some(v) = part.strip_prefix("r=") {
                                    r_val = Some(v);
                                } else if let Some(v) = part.strip_prefix("s=") {
                                    s_val = Some(v);
                                } else if let Some(v) = part.strip_prefix("i=") {
                                    i_val = v.parse::<u32>().ok();
                                }
                            }
                            let (Some(srv_nonce), Some(salt_b64), Some(iters)) =
                                (r_val, s_val, i_val)
                            else {
                                return Err(
                                    fail("catalogue read failed (bad scram challenge)").into()
                                );
                            };
                            if !srv_nonce.starts_with(&c_nonce) || iters == 0 {
                                return Err(fail("catalogue read failed (bad scram nonce)").into());
                            }
                            let salt =
                                base64::engine::general_purpose::STANDARD
                                    .decode(salt_b64)
                                    .map_err(|_| fail("catalogue read failed (bad scram salt)"))?;
                            let pw = cfg.password.as_deref().unwrap_or("");
                            let salted = pbkdf2_hmac_sha256(pw.as_bytes(), &salt, iters);
                            let client_key = hmac_sha256(&salted, b"Client Key");
                            let stored_key: [u8; 32] = Sha256::digest(client_key).into();
                            let c_final_no_proof = format!("c=biws,r={srv_nonce}");
                            let auth_msg = format!("{c_first_bare},{s_first},{c_final_no_proof}");
                            let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
                            let mut proof = [0u8; 32];
                            for i in 0..32 {
                                proof[i] = client_key[i] ^ client_sig[i];
                            }
                            let proof_b64 = base64::engine::general_purpose::STANDARD.encode(proof);
                            let server_key = hmac_sha256(&salted, b"Server Key");
                            let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
                            let c_final = format!("{c_final_no_proof},p={proof_b64}");
                            self.send_tagged(b'p', c_final.as_bytes())?;
                            scram_state = Some((c_nonce, c_first_bare, server_sig));
                        }
                        12 => {
                            if let Some((_, _, expected_sig)) = scram_state.take() {
                                let s_final =
                                    std::str::from_utf8(&self.rx[start + 4..start + plen])
                                        .map_err(|_| fail("catalogue read failed (scram final)"))?;
                                let want = format!(
                                    "v={}",
                                    base64::engine::general_purpose::STANDARD.encode(expected_sig)
                                );
                                if s_final != want {
                                    return Err(fail("catalogue read failed (scram verify)").into());
                                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scram_sha256_matches_rfc7677_vector() {
        let salt = base64::engine::general_purpose::STANDARD
            .decode("W22ZaJ0SNY7soEsUEjb6gQ==")
            .expect("valid rfc7677 salt");
        let salted = pbkdf2_hmac_sha256(b"pencil", &salt, 4096);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key: [u8; 32] = Sha256::digest(client_key).into();
        let auth_msg = concat!(
            "n=user,r=rOprNGfwEbeRWgbNEkqO,",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,",
            "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,",
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
        );
        let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_sig[i];
        }
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(proof),
            "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        let server_key = hmac_sha256(&salted, b"Server Key");
        let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes());
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(server_sig),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
    }
}
