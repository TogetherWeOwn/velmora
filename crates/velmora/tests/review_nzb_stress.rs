use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use velmora::nzb::{EncodedBytes, Parser};

const STRESS_TIME_BOUND: Duration = Duration::from_millis(600);

const BYTES_PER_SEGMENT: i64 = 1 << 20;

const LARGE_FILES: usize = 64;
const LARGE_SEGMENTS_PER_FILE: usize = 1024;

fn message_id(file: usize, segment: usize) -> String {
    format!("msg-{file}-{segment}@stress.example.com")
}

fn build_corpus(files: usize, segments_per_file: usize) -> Vec<u8> {
    let mut xml = String::from("<nzb>");
    for f in 0..files {
        xml.push_str(&format!(
            "<file poster=\"p\" date=\"1700000000\" subject=\"stress vol{f} (1/1)\"><segments>"
        ));
        for s in 0..segments_per_file {
            let number = s + 1;
            let id = message_id(f, s);
            xml.push_str(&format!(
                "<segment bytes=\"{BYTES_PER_SEGMENT}\" number=\"{number}\">{id}</segment>"
            ));
        }
        xml.push_str("</segments></file>");
    }
    xml.push_str("</nzb>");
    xml.into_bytes()
}

fn expected_digest(files: usize, segments_per_file: usize) -> [u8; 32] {
    let mut ids: Vec<String> = (0..files)
        .flat_map(|f| (0..segments_per_file).map(move |s| message_id(f, s)))
        .collect();
    ids.sort();
    let mut hash = Sha256::new();
    for id in &ids {
        hash.update((id.len() as u32).to_be_bytes());
        hash.update(id.as_bytes());
    }
    hash.finalize().into()
}

fn parse_timed(xml: &[u8]) -> (velmora::nzb::Document, Duration) {
    let started = Instant::now();
    let doc = Parser::with_default_limits()
        .unwrap()
        .parse(xml)
        .expect("stress corpus parses within default limits");
    (doc, started.elapsed())
}

fn parse_best_of(xml: &[u8], runs: usize) -> Duration {
    (0..runs)
        .map(|_| parse_timed(xml).1)
        .min()
        .expect("at least one run")
}

#[test]
fn stress_corpus_at_encoded_bytes_cap_parses_under_time_bound() {
    let xml = build_corpus(LARGE_FILES, LARGE_SEGMENTS_PER_FILE);
    assert!(
        (xml.len() as u64) < velmora::nzb::MAX_DOCUMENT_BYTES,
        "corpus XML {} bytes must stay under the document bound",
        xml.len()
    );
    let (doc, elapsed) = parse_timed(&xml);
    assert_eq!(doc.files.len(), LARGE_FILES);
    assert!(doc
        .files
        .iter()
        .all(|f| f.segments.len() == LARGE_SEGMENTS_PER_FILE));
    let declared = EncodedBytes::from_declared(
        (LARGE_FILES * LARGE_SEGMENTS_PER_FILE) as u64 * BYTES_PER_SEGMENT as u64,
    );
    assert_eq!(declared, velmora::nzb::MAX_ENCODED_BYTES);
    assert_eq!(doc.encoded_bytes, declared);
    let ids: usize = doc.files.iter().map(|f| f.segments.len()).sum();
    assert_eq!(ids, LARGE_FILES * LARGE_SEGMENTS_PER_FILE);
    assert_eq!(
        doc.segment_digest,
        expected_digest(LARGE_FILES, LARGE_SEGMENTS_PER_FILE),
        "digest must cover every one of the {ids} IDs, in sorted order"
    );
    assert_ne!(
        doc.segment_digest,
        expected_digest(1, 2048),
        "different corpora must not collapse to the same digest"
    );
    assert!(
        elapsed <= STRESS_TIME_BOUND,
        "stress parse took {elapsed:?}, bound is {STRESS_TIME_BOUND:?} ({} KiB XML, {} segments)",
        xml.len() / 1024,
        ids,
    );
}

#[test]
fn parse_time_scales_sub_quadratically_with_segment_count() {
    let small = build_corpus(LARGE_FILES, LARGE_SEGMENTS_PER_FILE / 4);
    let large = build_corpus(LARGE_FILES, LARGE_SEGMENTS_PER_FILE);
    let small_time = parse_best_of(&small, 3);
    let large_time = parse_best_of(&large, 3);
    let ratio = large_time.as_secs_f64() / small_time.as_secs_f64();
    assert!(
        ratio < 8.0,
        "4x the segments cost {ratio:.2}x the time (small {small_time:?}, large {large_time:?}); \
         expected near-linear (~4x), quadratic would be ~16x"
    );
}

#[test]
fn single_file_two_gib_declared_parses_under_time_bound() {
    let xml = build_corpus(1, 2048);
    let (doc, elapsed) = parse_timed(&xml);
    assert_eq!(doc.files.len(), 1);
    assert_eq!(doc.files[0].segments.len(), 2048);
    assert_eq!(
        doc.encoded_bytes,
        EncodedBytes::from_declared(2048 * BYTES_PER_SEGMENT as u64)
    );
    assert_eq!(doc.segment_digest, expected_digest(1, 2048));
    assert!(
        elapsed <= STRESS_TIME_BOUND,
        "stress parse took {elapsed:?}, bound is {STRESS_TIME_BOUND:?}"
    );
}
