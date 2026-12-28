//! What pg_inventory.py refuses, the engine must refuse too: only then does Python decide.

use serde_json::{json, Value};
use velmora_inventory::parse::{read_ledger, read_offsite, read_records};
use velmora_inventory::pg::{decode_catalogue, PgRawBuffers};

const SAFE: i64 = (1 << 53) - 1;
const GID: &str = "g_00000000000000000000000000001";

#[derive(Clone, Copy)]
enum Field<'a> {
    Int(i64),
    Text(&'a str),
    Bytes(&'a [u8]),
    Bool,
    Null,
}
use Field::{Bool, Bytes, Int, Null, Text};

/// One row for each query of src/pg.rs that reads an integer, in the order of its columns.
fn rows<'a>() -> [(&'static str, Vec<Field<'a>>); 7] {
    let (t, i) = (Text("x"), Int(1));
    [
        ("buckets", vec![t, t, t, Null, t, i, Bool, i]),
        ("access_keys", vec![t, t, t, t, i, i]),
        ("revocations", vec![t, i]),
        (
            "generations",
            vec![t, t, t, t, i, Bool, i, t, i, i, t, t, Null, i, Null],
        ),
        ("placements", vec![t, i, t, i]),
        (
            "extents",
            vec![
                t, t, t, t, i, i, t, i, t, t, t, t, i, i, Null, Null, Bool, i,
            ],
        ),
        ("articles", vec![t, i, t, t, t, i, i, t, Null, Bool]),
    ]
}

/// The binary COPY output of these rows.
fn copy(row: Option<&[Field]>) -> Vec<u8> {
    let mut out = b"PGCOPY\n\xff\r\n\0".to_vec();
    out.extend([0; 8]);
    if let Some(row) = row {
        out.extend((row.len() as i16).to_be_bytes());
        for field in row {
            let bytes = match field {
                Int(v) => v.to_be_bytes().to_vec(),
                Text(v) => v.as_bytes().to_vec(),
                Bytes(v) => v.to_vec(),
                Bool => vec![0],
                Null => {
                    out.extend((-1i32).to_be_bytes());
                    continue;
                }
            };
            out.extend((bytes.len() as i32).to_be_bytes());
            out.extend(bytes);
        }
    }
    out.extend((-1i16).to_be_bytes());
    out
}

fn buffers(rows: &[(&str, Vec<Field>)]) -> PgRawBuffers {
    let table = |name| copy(rows.iter().find(|(n, _)| *n == name).map(|(_, r)| &**r));
    PgRawBuffers {
        extents_parts: vec![table("extents")],
        articles_raw: Some(table("articles")),
        articles_plans: None,
        generations: table("generations"),
        objects: copy(None),
        placements: table("placements"),
        buckets: table("buckets"),
        access_keys: table("access_keys"),
        grants: copy(None),
        revocations: table("revocations"),
        floors: copy(None),
        write_intents: copy(None),
        open_uploads: copy(None),
        cleanup: copy(None),
    }
}

fn decodes(rows: &[(&str, Vec<Field>)]) -> bool {
    decode_catalogue(&buffers(rows)).is_ok()
}

#[test]
fn a_catalogue_integer_past_pythons_range_is_refused_in_every_column() {
    assert!(decodes(&rows()));
    let mut columns = 0;
    for (t, (table, row)) in rows().iter().enumerate() {
        for c in (0..row.len()).filter(|&c| matches!(row[c], Int(_))) {
            columns += 1;
            for (value, accepted) in [
                (SAFE, true),
                (-SAFE, true),
                (SAFE + 1, false),
                (-SAFE - 1, false),
                (i64::MAX, false),
                (i64::MIN, false),
            ] {
                let mut changed = rows();
                changed[t].1[c] = Int(value);
                assert_eq!(decodes(&changed), accepted, "{table} {c}: {value}");
            }
        }
    }
    // A cast of a named column, not of the size of a table.
    let source = include_str!("../src/pg.rs");
    let casts = source.match_indices("::bigint");
    let read = casts.filter(|(at, _)| source.as_bytes()[at - 1] != b')');
    assert_eq!(columns, read.count(), "a query reads another integer");
}

/// crypto.rs bind_prefixes puts a key's path limits before its wrap, up to the first zero byte.
#[test]
fn a_key_is_wrapped_whether_or_not_path_limits_stand_before_it() {
    const LIMITS: &[u8] = b"\x02{\"b_1\":\"reports/\"}\0";
    let unended = &LIMITS[..LIMITS.len() - 1];
    let wrapped = |id: &str, start: &[u8], size: usize| {
        let mut wrap = vec![1, 0];
        wrap.resize(size, 5);
        let stored = [start, &wrap].concat();
        let mut changed = rows();
        changed[1].1[0] = Text(id);
        changed[1].1[3] = Bytes(&stored);
        let raw = buffers(&changed);
        let catalogue = decode_catalogue(&raw).ok().unwrap();
        catalogue.core.key[0].1.wrapped_secret
    };
    for (id, least, most) in [
        ("AKVL1", 81, 81),
        ("AIVL1", 81, 81),
        ("APVL1", 81, 81),
        ("ASVL1", 82, 1065),
        ("AKID1", 42, 1065),
    ] {
        for size in [least, most] {
            for start in [&b""[..], LIMITS, b"\x02{\"\0"] {
                assert!(wrapped(id, start, size), "{id} {start:?} {size}");
            }
            for start in [
                unended,
                &[LIMITS, b"\0"].concat(),
                &[LIMITS, LIMITS].concat(),
                b"\x02{\0",
                b"\x02[\"\0",
                b"\x03{\"\0",
                b"\x02",
            ] {
                assert!(!wrapped(id, start, size), "{id} {start:?} {size}");
            }
        }
        for size in [0, least - 1, most + 1] {
            for start in [&b""[..], LIMITS] {
                assert!(!wrapped(id, start, size), "{id} {start:?} {size}");
            }
        }
    }
}

type Listing = (&'static str, Vec<String>, fn(&[u8]) -> bool);

fn listings() -> [Listing; 3] {
    let lines = |rows: [Value; 3]| rows.iter().map(Value::to_string).collect();
    [
        (
            "ledger",
            lines([
                json!({"format": "velmora-inventory-ledger/1", "cutoff_ms": 1}),
                json!({"kind": "revocation", "id": ["k"], "attrs": {"at": 1}}),
                json!({"end": {"bucket": 0, "key": 0, "grant": 0, "revocation": 1, "version": 0, "placement": 0,
                               "piece": 0, "floor": 0}}),
            ]),
            |data| read_ledger(data).is_ok(),
        ),
        (
            "records",
            lines([
                json!({"format": "velmora-recovery-listing/2", "cutoff_ms": 1}),
                json!({"name": "m/rk/k", "record": {"v": 1, "access_key_id": "k", "revoked_at": 1}}),
                json!({"end": {"generation": 0, "tombstone": 0, "segment": 0, "plan": 0, "revocation": 1}}),
            ]),
            |data| read_records(data).is_ok(),
        ),
        (
            "off-site",
            lines([
                json!({"format": "velmora-offsite-names/1", "cutoff_ms": 1}),
                json!({"name": "m/rk/k"}),
                json!({"end": {"name": 1}}),
            ]),
            |data| read_offsite(data).is_ok(),
        ),
    ]
}

#[test]
fn only_the_white_space_python_takes_is_taken() {
    for (what, lines, accepts) in listings() {
        assert!(accepts(lines.join("\n").as_bytes()), "{what}");
        assert!(accepts(lines.join("\r\n").as_bytes()), "{what}: CRLF");
        for at in 0..lines.len() {
            let with = |line: String| {
                let mut changed = lines.clone();
                changed[at] = line;
                accepts((changed.join("\n") + "\n").as_bytes())
            };
            let line = &lines[at];
            for space in [" ", "\t", " \t \r"] {
                assert!(with(format!("{line}{space}")), "{what} {at}: {space:?}");
            }
            assert!(with(format!("\n \t\n  {line}")), "{what} {at}");
            assert!(
                !with(line.replacen(':', ":\r", 1)),
                "{what} {at}: a carriage return ends the line"
            );
            for space in [
                '\r', '\u{b}', '\u{c}', '\u{85}', '\u{a0}', '\u{2028}', '\u{3000}',
            ] {
                assert!(!with(format!("{space}{line}")), "{what} {at}: {space:?}");
                let after = with(format!("{line}{space} "));
                assert!(!after, "{what} {at}: {space:?} after");
            }
        }
    }
}

/// Whether a format 2 listing of this one record is read.
fn takes(name: &str, record: &Value) -> bool {
    let kind = |yes: bool| i32::from(yes);
    let (plan, tombstone) = (name.starts_with("m/art/"), name.starts_with("m/del/"));
    let lines = [
        json!({"format": "velmora-recovery-listing/2", "cutoff_ms": 1}),
        json!({"name": name, "record": record}),
        json!({"end": {"generation": kind(!plan && !tombstone), "tombstone": kind(tombstone), "segment": 0,
                       "plan": kind(plan), "revocation": 0}}),
    ];
    read_records(lines.map(|l| l.to_string()).join("\n").as_bytes()).is_ok()
}

#[test]
fn a_head_whose_piece_counts_pass_u32_is_refused() {
    let head = |counts: &[u64]| {
        let mut seq = 0;
        let segments: Vec<Value> = counts
            .iter()
            .map(|count| {
                let entry = json!({"seq": seq, "count": count, "plain_offset": 0, "plain_size": 0,
                                   "sha256": format!("{}=", "A".repeat(43))});
                seq += count;
                entry
            })
            .collect();
        json!({"v": 2, "set": "s_1", "segments": segments,
               "bucket": {"id": "b", "name": "n", "owner": "o", "bdk_wrapped": "", "kek_version": 1,
                          "disposable": false, "created_at": 1},
               "generation": {"id": GID, "key": "k", "size": 0, "etag": "", "checksum_json": null,
                              "content_json": "{}", "user_meta_json": "{}", "created_at": 1}})
    };
    let name = format!("m/{GID}");
    const MAX: u64 = u32::MAX as u64;
    for (counts, accepted) in [
        (&[MAX][..], true),
        (&[MAX - 1, 1], true),
        (&[MAX, 1], false),
        (&[1, MAX], false),
        (&[1 << 31, 1 << 31], false),
    ] {
        assert_eq!(takes(&name, &head(counts)), accepted, "{counts:?}");
    }
}

#[test]
fn a_plan_form_that_is_null_is_refused() {
    let plan = json!({"v": 1, "extent_id": "x_1", "plan_rev": 0, "articles": []});
    assert!(takes("m/art/x_1", &plan));
    for form in ["packed", "parity"] {
        for (value, accepted) in [
            (json!("AQ=="), true),
            (json!(""), true),
            (json!(null), false),
        ] {
            let mut changed = plan.clone();
            changed[form] = value.clone();
            assert_eq!(takes("m/art/x_1", &changed), accepted, "{form}: {value}");
        }
    }
}

/// recovery.rs HeldTombstone: version 2 has exactly two fields more than version 1.
#[test]
fn a_tombstone_has_the_fields_of_its_version() {
    let name = format!("m/del/{GID}");
    let first = json!({"v": 1, "id": GID, "bucket_id": "b", "key": "k", "deleted_at": 1});
    let mut held = first.clone();
    held["v"] = json!(2);
    held["generation"] = json!(GID);
    held["void"] = json!(false);
    let with = |record: &Value, field: &str, value: Value| {
        let mut changed = record.clone();
        changed[field] = value;
        takes(&name, &changed)
    };
    assert!(takes(&name, &first));
    assert!(takes(&name, &held));
    assert!(with(&held, "void", json!(true)));
    for (record, versions) in [(&first, [0, 2, 3]), (&held, [0, 1, 3])] {
        for v in versions {
            assert!(!with(record, "v", json!(v)), "{record} as version {v}");
        }
        assert!(!with(record, "other", json!(1)));
        for field in record.as_object().unwrap().keys() {
            let mut changed = record.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(!takes(&name, &changed), "{record} without {field}");
        }
    }
    for value in [json!(null), json!(0), json!("false")] {
        assert!(!with(&held, "void", value.clone()), "void {value}");
        assert!(!with(&first, "void", value));
    }
    for value in [json!(null), json!(0), json!([])] {
        assert!(
            !with(&held, "generation", value.clone()),
            "generation {value}"
        );
    }
    assert!(!with(&first, "generation", json!(GID)));
    // GenerationId::parse, whether or not the record is void.
    let (zeros, letters) = ("0".repeat(29), "a".repeat(29));
    for void in [false, true] {
        held["void"] = json!(void);
        for id in [format!("g_{zeros}"), format!("g_{letters}")] {
            assert!(with(&held, "generation", json!(id)), "{id}");
        }
        for id in [
            String::new(),
            zeros.clone(),
            format!("x_{zeros}"),
            format!("G_{zeros}"),
            format!("g_{}", &zeros[1..]),
            format!("g_{zeros}0"),
            format!("g_{zeros}\n"),
            format!("g_{}", letters.to_uppercase()),
            format!("g_{}g", &zeros[1..]),
            format!("g_{}\u{e9}", &zeros[2..]),
        ] {
            assert!(!with(&held, "generation", json!(id)), "{id:?}");
        }
    }
}
