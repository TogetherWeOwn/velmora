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

pub const MAX_LINE_BYTES: usize = 16 * 1024;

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

pub struct BufferedTransport<T: Transport> {
    inner: T,
    buf: Vec<u8>,
    head: usize,
    chunk: Vec<u8>,
    max_article_bytes: usize,
    usable: bool,
}

/// Bytes asked of the transport per read. A whole article body arrives in
/// a few reads instead of one per 4 KiB, which matters where every read is
/// a call out of the runtime (a Workers socket).
const READ_CHUNK_BYTES: usize = 64 * 1024;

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

    pub fn into_inner(self) -> T {
        self.inner
    }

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

    async fn next_line(&mut self) -> io::Result<std::ops::Range<usize>> {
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
        check_dot_block_framing(data)?;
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
        self.ensure_usable()?;
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NNTP command contains a line break",
            ));
        }
        let mut framed = Vec::with_capacity(line.len() + 2);
        framed.extend_from_slice(line);
        framed.extend_from_slice(b"\r\n");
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

pub(crate) fn check_dot_block_framing(data: &[u8]) -> io::Result<()> {
    if crlf_framing_is_clean(data) {
        return Ok(());
    }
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
