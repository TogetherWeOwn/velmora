use std::io::{self, BufRead, Read};

use velmora::nzb::{Limits, Parser, MAX_SEGMENT_TEXT_BYTES};

fn doc_with_segment_text(inner: &str) -> Vec<u8> {
    format!(
        "<nzb><file poster=\"p\" date=\"1\" subject=\"s\"><segments>\
         <segment bytes=\"1\" number=\"1\">{inner}</segment>\
         </segments></file></nzb>"
    )
    .into_bytes()
}

struct Chunked<R> {
    inner: R,
    cap: usize,
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let bytes = self.inner.fill_buf()?;
        let n = bytes.len().min(out.len()).min(self.cap);
        out[..n].copy_from_slice(&bytes[..n]);
        self.inner.consume(n);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Chunked<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let bytes = self.inner.fill_buf()?;
        Ok(&bytes[..bytes.len().min(self.cap)])
    }

    fn consume(&mut self, amount: usize) {
        self.inner.consume(amount);
    }
}

fn over_cap_text() -> String {
    "a".repeat(MAX_SEGMENT_TEXT_BYTES + 1)
}

#[test]
fn max_plus_one_segment_text_rejects_with_exact_message() {
    let xml = doc_with_segment_text(&over_cap_text());
    let err = Parser::with_default_limits()
        .unwrap()
        .parse(xml.as_slice())
        .unwrap_err();
    assert!(
        err.to_string().contains("segment text is too large"),
        "expected segment-text cap message, got: {err}"
    );
    let err = Parser::new(Limits::default())
        .unwrap()
        .parse(xml.as_slice())
        .unwrap_err();
    assert!(
        err.to_string().contains("segment text is too large"),
        "expected segment-text cap message via Limits::default, got: {err}"
    );
}

#[test]
fn over_cap_text_split_across_64kib_chunks_still_rejects() {
    let xml = doc_with_segment_text(&over_cap_text());
    let chunked = Chunked {
        inner: xml.as_slice(),
        cap: 64 * 1024,
    };
    let err = Parser::with_default_limits()
        .unwrap()
        .parse(chunked)
        .unwrap_err();
    assert!(
        err.to_string().contains("segment text is too large"),
        "chunked transport must not bypass the accumulation cap, got: {err}"
    );
}

#[test]
fn over_cap_text_split_across_two_events_still_rejects() {
    let half = MAX_SEGMENT_TEXT_BYTES / 2;
    let first = "a".repeat(half);
    let second = "a".repeat(MAX_SEGMENT_TEXT_BYTES + 1 - half);
    assert!(first.len() < MAX_SEGMENT_TEXT_BYTES);
    assert!(second.len() < MAX_SEGMENT_TEXT_BYTES);
    let xml = doc_with_segment_text(&format!("<![CDATA[{first}]]>{second}"));
    let err = Parser::with_default_limits()
        .unwrap()
        .parse(xml.as_slice())
        .unwrap_err();
    assert!(
        err.to_string().contains("segment text is too large"),
        "split-event accumulation must hit the cap, got: {err}"
    );
}

#[test]
fn small_valid_nzb_parses() {
    let parser = Parser::with_default_limits().unwrap();
    for (inner, expected_id) in [
        ("seg-1@example.com", "seg-1@example.com"),
        ("alt-<![CDATA[seg-1@example.com]]>", "alt-seg-1@example.com"),
    ] {
        let xml = doc_with_segment_text(inner);
        let doc = parser.parse(xml.as_slice()).unwrap();
        assert_eq!(doc.files.len(), 1);
        assert_eq!(doc.files[0].segments.len(), 1);
        assert_eq!(doc.files[0].segments[0].message_id, expected_id);
    }
}
