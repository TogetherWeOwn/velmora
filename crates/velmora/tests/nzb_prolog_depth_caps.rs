use velmora::error::Error;
use velmora::nzb::{parse, MAX_METADATA_DEPTH, MAX_PROLOG_BYTES};

const PROLOG_CAP: u64 = 4096;
const DEPTH_CAP: usize = 64;

const FILE_BODY: &str = "<file poster=\"p\" date=\"1\" subject=\"s\"><segments>\
     <segment bytes=\"1\" number=\"1\">a@b</segment>\
     </segments></file>";

const ROOT_OPEN: &str = "<nzb>";
const ROOT_CLOSE: &str = "</nzb>";

fn doc_with_comment_fill(fill: usize) -> Vec<u8> {
    let mut doc = String::with_capacity(fill + 256);
    doc.push_str("<!--");
    doc.push_str(&"X".repeat(fill));
    doc.push_str("-->");
    doc.push_str(ROOT_OPEN);
    doc.push_str(FILE_BODY);
    doc.push_str(ROOT_CLOSE);
    doc.into_bytes()
}

fn nesting(depth: usize) -> String {
    let mut s = String::new();
    for i in 0..depth {
        s.push_str(&format!("<m{i}>"));
    }
    s.push('x');
    for i in (0..depth).rev() {
        s.push_str(&format!("</m{i}>"));
    }
    s
}

fn doc_with_head_inner(inner: &str) -> Vec<u8> {
    format!("<nzb><head>{inner}</head>{FILE_BODY}</nzb>").into_bytes()
}

fn expect_bounds(err: Error, bound: &str, limit: i64) {
    match err {
        Error::Bounds {
            bound: got,
            limit: got_limit,
        } => {
            assert_eq!(got, bound, "wrong bound name: {got:?}");
            assert_eq!(got_limit, limit, "wrong bound limit: {got_limit}");
        }
        other => panic!("expected Bounds({bound:?}/{limit}), got {other:?}"),
    }
}

#[test]
fn bounds_are_pinned() {
    assert_eq!(PROLOG_CAP, 4096, "local prolog literal must be 4096");
    assert_eq!(DEPTH_CAP, 64, "local depth literal must be 64");
    assert_eq!(
        MAX_PROLOG_BYTES, PROLOG_CAP,
        "crate prolog cap moved; this pin exists to catch exactly that"
    );
    assert_eq!(
        MAX_METADATA_DEPTH, DEPTH_CAP,
        "crate metadata-depth cap moved; this pin exists to catch exactly that"
    );
}

#[test]
fn prolog_over_bound_is_rejected_with_bounds() {
    let fill = PROLOG_CAP as usize - 12 + 1;
    assert_eq!(fill + 12, 4097);
    let err = parse(&doc_with_comment_fill(fill)).unwrap_err();
    expect_bounds(err, "XML prolog bytes", PROLOG_CAP as i64);
}

#[test]
fn prolog_at_bound_parses() {
    let fill = PROLOG_CAP as usize - 12;
    assert_eq!(fill + 12, 4096);
    let doc = parse(&doc_with_comment_fill(fill)).expect("at-bound prolog must parse");
    assert_eq!(doc.files.len(), 1);
    assert_eq!(doc.files[0].segments[0].message_id, "a@b");

    let xml = format!(
        r#"<!--{}--><nzb>{FILE_BODY}
        <file poster="p" date="2" subject="alpha"><segments>
        <segment bytes="2" number="1">c@d</segment>
        </segments></file></nzb>"#,
        "X".repeat(fill)
    );
    let doc = parse(xml.as_bytes()).expect("both files must parse at the prolog bound");
    let files: Vec<_> = doc
        .files
        .iter()
        .map(|file| {
            (
                file.ordinal,
                file.subject.as_str(),
                file.segments[0].message_id.as_str(),
            )
        })
        .collect();
    assert_eq!(files, [(0, "s", "a@b"), (1, "alpha", "c@d")]);
}

#[test]
fn metadata_65_deep_is_rejected_with_bounds() {
    let err = parse(&doc_with_head_inner(&nesting(DEPTH_CAP + 1))).unwrap_err();
    expect_bounds(err, "metadata nesting depth", DEPTH_CAP as i64);
}

#[test]
fn metadata_64_deep_passes() {
    let doc =
        parse(&doc_with_head_inner(&nesting(DEPTH_CAP))).expect("64-deep metadata must parse");
    assert_eq!(doc.files.len(), 1);
    assert!(!doc.has_password);
}

#[test]
fn metadata_leaf_depth_is_independent_of_empty_spelling() {
    for password_depth in [None, Some(1), Some(2), Some(DEPTH_CAP), Some(DEPTH_CAP + 1)] {
        for leaf_depth in [DEPTH_CAP, DEPTH_CAP + 1] {
            for empty in [false, true] {
                let mut inner = String::new();
                for depth in 1..leaf_depth {
                    inner.push_str(if password_depth == Some(depth) {
                        "<meta type=\"password\">"
                    } else {
                        "<m>"
                    });
                }
                let leaf = if password_depth == Some(leaf_depth) {
                    "meta type=\"password\""
                } else {
                    "m"
                };
                if empty {
                    inner.push_str(&format!("<{leaf}/>"));
                } else {
                    let name = leaf.split_whitespace().next().unwrap();
                    inner.push_str(&format!("<{leaf}></{name}>"));
                }
                for depth in (1..leaf_depth).rev() {
                    inner.push_str(if password_depth == Some(depth) {
                        "</meta>"
                    } else {
                        "</m>"
                    });
                }
                let result = parse(&doc_with_head_inner(&inner));
                if leaf_depth == DEPTH_CAP {
                    let doc = result.expect("at-limit metadata must parse");
                    assert_eq!(doc.files.len(), 1);
                    assert_eq!(
                        doc.has_password,
                        password_depth.is_some_and(|depth| depth <= leaf_depth)
                    );
                } else {
                    expect_bounds(
                        result.expect_err("over-limit metadata must be rejected"),
                        "metadata nesting depth",
                        DEPTH_CAP as i64,
                    );
                }
            }
        }
    }
}

#[test]
fn doctype_is_rejected_as_directives_not_allowed() {
    let mut xml = b"<!DOCTYPE nzb>".to_vec();
    xml.extend_from_slice(b"<nzb>");
    xml.extend_from_slice(FILE_BODY.as_bytes());
    xml.extend_from_slice(ROOT_CLOSE.as_bytes());
    let err = parse(&xml).unwrap_err();
    match err {
        Error::Malformed(msg) => assert!(
            msg.contains("directives are not allowed"),
            "want directives-not-allowed rejection, got: {msg}"
        ),
        other => panic!("expected Malformed directives rejection, got {other:?}"),
    }
}
