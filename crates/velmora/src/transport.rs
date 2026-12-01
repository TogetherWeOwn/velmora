//! Portable NNTP transport abstraction.
//!
//! This module uses [`Transport`] as a byte pipe rather than accessing the
//! network or clock directly. Every implementation enforces the configured
//! per-operation timeout, reporting expiry as [`io::ErrorKind::TimedOut`].
//!
//! - Native (tokio + rustls): [`crate::transports::tokio_tls`] (feature
//!   `native-tls`).
//! - Cloudflare Workers (`connect()` socket): [`crate::transports::worker_socket`]
//!   (feature `worker-transport`, wasm32 only).
//! - Tests: implement [`Transport`] over an in-memory script.
//!
//! [`BufferedTransport`] adds CRLF line framing and NNTP dot-block reading on
//! top of any [`Transport`].

use std::io;

/// Byte pipe underlying the NNTP client.
///
/// # Timeouts
///
/// Every method must enforce the connection's read/write timeout and report
/// expiry as an [`io::Error`] with kind [`io::ErrorKind::TimedOut`]. The core
/// protocol code owns no timers so it stays portable across tokio (native)
/// and Workers (where [`worker::Delay`](https://docs.rs/worker) backs the
/// timeout) runtimes.
pub trait Transport {
    /// Read up to `buf.len()` bytes; returns the byte count (`0` on EOF).
    /// Must enforce the read timeout.
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + 'a;

    /// Write the whole buffer; must enforce the write timeout.
    fn write_all<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> impl std::future::Future<Output = io::Result<()>> + 'a;

    /// Shut down the connection (NNTP `QUIT` should already have been sent).
    fn shutdown<'a>(&'a mut self) -> impl std::future::Future<Output = io::Result<()>> + 'a;
}

/// Maximum accepted length of one server line (protects the line buffer from
/// unbounded growth on a hostile or broken server).
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Default maximum decoded wire bytes in a single article/dot-block (v1 parity).
pub const MAX_ARTICLE_BYTES: usize = 64 * 1024 * 1024;

/// Message of the [`io::Error`] a dot-block read returns when the article
/// exceeds the configured byte limit. Callers classify that error with
/// [`is_article_limit_error`] instead of treating it as a connection or
/// provider failure: the article is simply too large to hand back.
pub const ARTICLE_LIMIT_ERROR: &str = "NNTP article exceeds byte limit";

/// Whether `error` is the article-byte-limit refusal above. The
/// connection that produced it has been invalidated (the dot-block was
/// abandoned mid-stream) and cannot be reused.
pub fn is_article_limit_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData && error.to_string() == ARTICLE_LIMIT_ERROR
}

/// CRLF line framing and NNTP dot-block reading over any [`Transport`].
pub struct BufferedTransport<T: Transport> {
    inner: T,
    /// Bytes received and not yet handed out start at `head`; everything
    /// before it is consumed and is dropped at the next read.
    buf: Vec<u8>,
    head: usize,
    /// Landing area for one transport read. A read that is cancelled
    /// mid-flight leaves `buf` exactly as it was.
    chunk: Vec<u8>,
    max_article_bytes: usize,
    usable: bool,
}

/// Bytes asked of the transport per read. A whole article body arrives in
/// a few reads instead of one per 4 KiB, which matters where every read is
/// a call out of the runtime (a Workers socket).
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Cleans up a cancelled or failed collected or discarded dot-block read.
/// For a collected read, the guard also restores the original output prefix.
/// The guard is created on the first poll and disarmed only after the
/// terminator, so dropping an unpolled future leaves the stream untouched.
struct DotBlockCancelGuard<'a, T: Transport> {
    transport: &'a mut BufferedTransport<T>,
    out: Option<(&'a mut Vec<u8>, usize)>,
    armed: bool,
}

impl<T: Transport> Drop for DotBlockCancelGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            if let Some((out, start)) = &mut self.out {
                out.truncate(*start);
            }
            self.transport.invalidate();
        }
    }
}

/// Poisons the connection if the awaiting future is dropped mid-operation.
///
/// Every NNTP exchange suspends only inside `read_line`, `write_line`,
/// `write_dot_block` or `read_dot_block`, so arming this guard around the
/// inner await of the first three (the dot-block read has its own guard)
/// makes an interrupted exchange unusable synchronously on drop: an outer
/// timeout/select that destroys the operation future can no longer leave a
/// borrowed client marked usable with a reply or article still in flight.
/// Poisoning only prevents reuse; it is not physical-close evidence and
/// performs no shutdown. The guard is created inside the async body, so
/// dropping the future before its first poll runs no code and leaves the
/// connection untouched. Completed operations disarm it; their error paths
/// invalidate explicitly where required.
struct InvalidateOnDrop<'a, T: Transport> {
    transport: &'a mut BufferedTransport<T>,
    armed: bool,
}

impl<T: Transport> Drop for InvalidateOnDrop<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.transport.invalidate();
        }
    }
}

impl<T: Transport> DotBlockCancelGuard<'_, T> {
    async fn run(&mut self) -> io::Result<()> {
        let mut remaining = self.transport.max_article_bytes;
        loop {
            // The cancel guard already covers this await: an error or a
            // dropped future rolls `out` back and poisons the connection.
            let range = self.transport.next_line().await?;
            let line = &self.transport.buf[range];
            if line == b"." {
                return Ok(());
            }
            let content = if line.starts_with(b"..") {
                &line[1..]
            } else {
                line
            };
            let Some(next) = remaining.checked_sub(content.len() + 2) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ARTICLE_LIMIT_ERROR,
                ));
            };
            remaining = next;
            if let Some((out, _)) = &mut self.out {
                out.extend_from_slice(content);
                out.extend_from_slice(b"\r\n");
            }
        }
    }
}

impl<T: Transport> BufferedTransport<T> {
    /// Wraps a connected transport (the server greeting is still unread).
    pub fn new(inner: T) -> Self {
        Self::with_article_limit(inner, MAX_ARTICLE_BYTES)
    }

    /// Wraps a transport with a per-dot-block byte limit, clamped to the hard
    /// [`MAX_ARTICLE_BYTES`] ceiling. Zero permits only empty dot-blocks.
    pub fn with_article_limit(inner: T, max_article_bytes: usize) -> Self {
        BufferedTransport {
            inner,
            buf: Vec::with_capacity(4096),
            head: 0,
            chunk: vec![0u8; READ_CHUNK_BYTES],
            max_article_bytes: max_article_bytes.min(MAX_ARTICLE_BYTES),
            usable: true,
        }
    }

    /// Prevents reuse after reply framing or a pipeline is no longer aligned.
    pub(crate) fn invalidate(&mut self) {
        self.usable = false;
        self.buf.clear();
        self.head = 0;
    }

    /// The effective per-dot-block receive cap in bytes (already clamped to
    /// [`MAX_ARTICLE_BYTES`]). Callers admitting outbound work against a
    /// readback bound use this, not the hard ceiling.
    pub fn max_article_bytes(&self) -> usize {
        self.max_article_bytes
    }

    fn ensure_usable(&self) -> io::Result<()> {
        if self.usable {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "NNTP connection is unusable; reconnect before retrying",
            ))
        }
    }

    /// Returns the wrapped transport.
    pub fn into_inner(self) -> T {
        self.inner
    }

    /// Shuts the wrapped transport down.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }

    /// Reads one CRLF-terminated server line, returned WITHOUT the terminator.
    /// Bare-LF line endings are tolerated. Dropping the returned future after
    /// it has been polled poisons the connection (an `InvalidateOnDrop` guard);
    /// dropping it before the first poll leaves the connection untouched.
    pub async fn read_line(&mut self) -> io::Result<Vec<u8>> {
        self.ensure_usable()?;
        let mut guard = InvalidateOnDrop {
            transport: self,
            armed: true,
        };
        let result = guard.transport.read_line_inner().await;
        guard.armed = false;
        if result.is_err() {
            guard.transport.invalidate();
        }
        result
    }

    async fn read_line_inner(&mut self) -> io::Result<Vec<u8>> {
        let range = self.next_line().await?;
        Ok(self.buf[range].to_vec())
    }

    /// Receives up to the next line end and returns where the line (without
    /// its CRLF or bare-LF terminator) sits in `buf`. The line is consumed;
    /// its bytes stay in place until the next call that has to read.
    async fn next_line(&mut self) -> io::Result<std::ops::Range<usize>> {
        // Pending bytes already searched for a line end.
        let mut searched = 0usize;
        loop {
            let pending = &self.buf[self.head..];
            if let Some(found) = memchr::memchr(b'\n', &pending[searched..]) {
                let pos = searched + found;
                if pos >= MAX_LINE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "NNTP line exceeds 16 KiB",
                    ));
                }
                let start = self.head;
                let mut end = start + pos;
                self.head = end + 1;
                if end > start && self.buf[end - 1] == b'\r' {
                    end -= 1;
                }
                return Ok(start..end);
            }
            if pending.len() >= MAX_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NNTP line exceeds 16 KiB",
                ));
            }
            searched = pending.len();
            // Drop the consumed prefix: what stays is one partial line.
            if self.head > 0 {
                self.buf.drain(..self.head);
                self.head = 0;
            }
            let n = self.inner.read(&mut self.chunk).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "NNTP connection closed mid-line",
                    ));
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "NNTP connection closed without CRLF",
                ));
            }
            self.buf.extend_from_slice(&self.chunk[..n]);
        }
    }

    /// Reads an NNTP multi-line (dot-terminated) data block into `out`,
    /// performing dot-unstuffing (`..X` → `.X`). The terminating lone `.`
    /// line is consumed and not written. The limit counts appended bytes,
    /// including CRLF, not pre-existing contents. On failure, partial output is
    /// rolled back and this connection cannot be reused. Dropping the returned
    /// future after it has been polled performs the same rollback and
    /// poisoning; dropping before the first poll runs no code and leaves the
    /// connection untouched.
    pub async fn read_dot_block(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.consume_dot_block(Some(out)).await
    }

    /// Consumes a complete bounded dot-block without collecting its contents.
    /// Like a collected read, an error or cancellation invalidates the stream.
    pub(crate) async fn discard_dot_block(&mut self) -> io::Result<()> {
        self.consume_dot_block(None).await
    }

    async fn consume_dot_block(&mut self, out: Option<&mut Vec<u8>>) -> io::Result<()> {
        self.ensure_usable()?;
        let out = out.map(|buffer| {
            let start = buffer.len();
            (buffer, start)
        });
        let mut guard = DotBlockCancelGuard {
            transport: self,
            out,
            armed: true,
        };
        let result = guard.run().await;
        if result.is_ok() {
            guard.armed = false;
        }
        // On `Err` the guard stays armed so its `Drop` performs the same
        // truncate + invalidate as cancellation. On `Ok` it is disarmed, so
        // completed output and connection usability are retained.
        result
    }

    /// Sends an NNTP dot-block (POST article bytes): dot-stuffs every line
    /// that starts with `.` (including a leading `.` on the very first line
    /// — the yEnc layer never sees this framing concern), appends CRLF when
    /// the data does not end with one, then sends the `.` terminator line.
    ///
    /// Fails closed on framing-breaking input: a bare CR or LF outside a
    /// CRLF pair is refused with [`io::ErrorKind::InvalidInput`] *before*
    /// any byte is written, so a refused block leaves the connection usable.
    /// A write failure mid-block invalidates the connection instead: the
    /// server state is then unknown and the caller must reconnect. Dropping
    /// the returned future while the write is in flight invalidates it the
    /// same way (an `InvalidateOnDrop` guard). The stuffed block is assembled in
    /// one buffer (about one article) and sent with a single `write_all`.
    pub async fn write_dot_block(&mut self, data: &[u8]) -> io::Result<()> {
        self.ensure_usable()?;
        // Fail closed before any byte is written, so callers that validate
        // up front (like the POST path) and callers that rely on this check
        // agree: a refused block never reaches the wire.
        check_dot_block_framing(data)?;
        // The framing check above leaves only CRLF line ends, so a `.`
        // starts a line exactly when it is the first byte or follows an
        // LF. Everything between two such dots is copied in one piece.
        let mut stuffed = Vec::with_capacity(data.len() + 64);
        let mut copied = 0usize;
        for at in memchr::memchr_iter(b'.', data) {
            if at == 0 || data[at - 1] == b'\n' {
                stuffed.extend_from_slice(&data[copied..=at]);
                stuffed.push(b'.');
                copied = at + 1;
            }
        }
        stuffed.extend_from_slice(&data[copied..]);
        if !stuffed.ends_with(b"\r\n") {
            stuffed.extend_from_slice(b"\r\n");
        }
        stuffed.extend_from_slice(b".\r\n");
        let mut guard = InvalidateOnDrop {
            transport: self,
            armed: true,
        };
        let result = guard.transport.inner.write_all(&stuffed).await;
        guard.armed = false;
        if result.is_err() {
            guard.transport.invalidate();
        }
        result
    }

    /// Sends one protocol line (appends CRLF) in a single write, so one
    /// command is always one packet on the wire. Dropping the returned future
    /// while the write is in flight poisons the connection (see
    /// `InvalidateOnDrop` guard): the server may already hold part or all of the
    /// command, so the stream is no longer at a known boundary.
    pub async fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        self.write_lines(std::iter::once(line)).await
    }

    /// Frame a command pipeline and write it in one transport operation.
    pub(crate) async fn write_lines(
        &mut self,
        lines: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> io::Result<()> {
        self.ensure_usable()?;
        let mut framed = Vec::new();
        for line in lines {
            let line = line.as_ref();
            if line.contains(&b'\r') || line.contains(&b'\n') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NNTP command contains a line break",
                ));
            }
            framed.reserve(line.len() + 2);
            framed.extend_from_slice(line);
            framed.extend_from_slice(b"\r\n");
        }
        let mut guard = InvalidateOnDrop {
            transport: self,
            armed: true,
        };
        let result = guard.transport.inner.write_all(&framed).await;
        guard.armed = false;
        if result.is_err() {
            guard.transport.invalidate();
        }
        result
    }
}

/// Validates dot-block input framing without writing anything: every CR
/// must be part of a CRLF pair and every LF must follow a CR. A violation
/// is [`io::ErrorKind::InvalidInput`]; valid input leaves the connection
/// untouched, so callers can fail closed before their first write (the POST
/// path validates ahead of the `POST` command, keeping the server out of
/// send-article state on a refusal).
pub(crate) fn check_dot_block_framing(data: &[u8]) -> io::Result<()> {
    if crlf_framing_is_clean(data) {
        return Ok(());
    }
    // Something is off: walk the bytes to name the first violation.
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\r' => {
                if data.get(i + 1) != Some(&b'\n') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "NNTP dot-block holds a bare CR outside CRLF",
                    ));
                }
                i += 2;
            }
            b'\n' => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NNTP dot-block holds a bare LF outside CRLF",
                ));
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Whether every CR in `data` is followed by an LF and every LF follows a
/// CR, found with vector scans instead of a byte walk.
///
/// Each LF is checked for the CR right before it. Those CRs are all
/// different bytes, so when the total CR count equals the LF count there is
/// no CR left over that an LF does not follow.
pub(crate) fn crlf_framing_is_clean(data: &[u8]) -> bool {
    let mut line_ends = 0usize;
    for at in memchr::memchr_iter(b'\n', data) {
        if at == 0 || data[at - 1] != b'\r' {
            return false;
        }
        line_ends += 1;
    }
    memchr::memchr_iter(b'\r', data).count() == line_ends
}
