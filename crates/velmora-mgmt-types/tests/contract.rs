use std::collections::HashSet;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use velmora_mgmt_types::codes::{Code, ErrorBody, KofraMapping, TenancyMapping};
use velmora_mgmt_types::examples::{Example, BUCKET, EXAMPLES, KEY, TENANT};
use velmora_mgmt_types::idem::{fingerprint, TokenClass};
use velmora_mgmt_types::ids::{self, MAX_SAFE_INTEGER};
use velmora_mgmt_types::position::{
    Day, DayPosition, EventPosition, KeyPosition, NamePosition, ObjectPosition,
};
use velmora_mgmt_types::query::{self, BucketQuery, KeyQuery, List, UsageDaysQuery};
use velmora_mgmt_types::wire::*;
use velmora_mgmt_types::{headers, paths, Validate};

fn round_trip<T: DeserializeOwned + Serialize>(json: &str) -> T {
    let typed: T = serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {json}"));
    let back = serde_json::to_value(&typed).unwrap();
    let want: Value = serde_json::from_str(json).unwrap();
    assert_eq!(back, want, "{json}");
    typed
}

fn request<T: DeserializeOwned + Serialize + Validate>(json: &str) {
    round_trip::<T>(json);
    parse_request::<T>(json.as_bytes()).unwrap_or_else(|c| panic!("{}: {json}", c.as_str()));
}

fn check_request(ex: &Example) {
    let body = || {
        ex.request
            .unwrap_or_else(|| panic!("{} fixture requires a request body", ex.call))
    };
    match ex.call {
        "Tenancy::create_tenant" => request::<TenantCreate>(body()),
        "Tenancy::create_principal" => request::<PrincipalCreate>(body()),
        "restore_tenant" => request::<TenantRestore>(body()),
        "create_bucket" => request::<BucketCreate>(body()),
        "create_key" => request::<KeyCreate>(body()),
        "update_key" => request::<KeyUpdate>(body()),
        "objects" => request::<ObjectList>(body()),
        "presign" => request::<Presign>(body()),
        other => assert!(ex.request.is_none(), "no request type for {other}"),
    }
}

fn check_answer(ex: &Example) {
    let Some(json) = ex.answer else {
        assert_eq!(ex.status, 204, "{}", ex.call);
        return;
    };
    match ex.call {
        "Tenancy::create_tenant" | "tenant" | "delete_tenant" | "restore_tenant" => {
            round_trip::<Tenant>(json);
        }
        "Tenancy::create_principal" => {
            round_trip::<Principal>(json);
        }
        "tenant_reach" => {
            round_trip::<Reach>(json);
        }
        "buckets" | "(name lookup)" => {
            round_trip::<Page<Bucket>>(json);
        }
        "bucket" | "create_bucket" => {
            round_trip::<Bucket>(json);
        }
        "keys" => {
            round_trip::<Page<Key>>(json);
        }
        "key" | "update_key" => {
            round_trip::<Key>(json);
        }
        "create_key" => {
            let k = round_trip::<KeyCreated>(json);
            assert!(k.secret_access_key.is_some());
        }
        "usage" => {
            let usage = round_trip::<Usage>(json);
            assert!(
                usage.open_uploads.is_none(),
                "not metered in the initial release"
            );
        }
        "usage_days" => {
            let p = round_trip::<Page<UsageDay>>(json);
            assert!(!p.items.is_empty(), "usage_days example must return a day");
            let (_, query) = ex.path.split_once('?').unwrap();
            let after_day = UsageDaysQuery::parse(query).unwrap().after_day.unwrap();
            for pair in p.items.windows(2) {
                assert!(pair[0].day < pair[1].day);
            }
            for item in &p.items {
                assert!(item.day > after_day);
                assert!(
                    item.peak_stored_bytes_measured.is_some(),
                    "usage_days example must declare peak_stored_bytes_measured"
                );
                assert!(
                    item.uploaded_bytes_measured.is_some(),
                    "usage_days example must declare uploaded_bytes_measured"
                );
                if item.peak_stored_bytes_measured == Some(false) {
                    assert_eq!(
                        item.peak_stored_bytes, 0,
                        "unmeasured peak_stored_bytes placeholder must be 0"
                    );
                }
                if item.uploaded_bytes_measured == Some(false) {
                    assert_eq!(
                        item.uploaded_bytes, 0,
                        "unmeasured uploaded_bytes placeholder must be 0"
                    );
                }
            }
            let expected_next = DayPosition {
                day: p.items.last().unwrap().day,
            }
            .encode();
            assert_eq!(p.next.as_deref(), Some(expected_next.as_str()));
            DayPosition::parse(p.next.as_deref().unwrap()).unwrap();
        }
        "usage_buckets" => {
            round_trip::<Page<BucketUsage>>(json);
        }
        "events" => {
            let p = round_trip::<EventPage>(json);
            EventPosition::parse(&p.position).unwrap();
            for e in &p.items {
                assert!(ids::valid_event_type(&e.kind));
                assert!(EVENT_TYPES.contains(&e.kind.as_str()));
            }
        }
        "objects" => {
            let p = round_trip::<ObjectPage>(json);
            ObjectPosition::parse(p.next.as_deref().unwrap()).unwrap();
        }
        "presign" => {
            round_trip::<Presigned>(json);
        }
        other => panic!("no answer type for {other}"),
    }
}

fn built_path(ex: &Example) -> String {
    let list = |limit| List { after: None, limit };
    match ex.call {
        "Tenancy::create_tenant" => paths::tenants(),
        "Tenancy::create_principal" => paths::principals(TENANT).unwrap(),
        "tenant" => paths::tenant(TENANT).unwrap(),
        "tenant_reach" => paths::tenant_reach(TENANT).unwrap(),
        "delete_tenant" => paths::tenant_delete(TENANT, 30).unwrap(),
        "restore_tenant" => paths::tenant_restore(TENANT).unwrap(),
        "buckets" => paths::with_query(
            paths::buckets(TENANT).unwrap(),
            &BucketQuery::Page(list(100)).to_query(),
        ),
        "(name lookup)" => paths::with_query(
            paths::buckets(TENANT).unwrap(),
            &BucketQuery::Names(vec!["photos".into(), "gone".into()]).to_query(),
        ),
        "bucket" | "delete_bucket" => paths::bucket(TENANT, BUCKET).unwrap(),
        "create_bucket" => paths::buckets(TENANT).unwrap(),
        "keys" => paths::with_query(
            paths::keys(TENANT).unwrap(),
            &KeyQuery {
                kind: Some(KeyKind::S3),
                list: list(100),
            }
            .to_query(),
        ),
        "key" | "update_key" | "revoke_key" => paths::key(TENANT, KEY).unwrap(),
        "create_key" => paths::keys(TENANT).unwrap(),
        "usage" => paths::usage(TENANT).unwrap(),
        "usage_days" => paths::with_query(
            paths::usage_days(TENANT).unwrap(),
            &UsageDaysQuery {
                after_day: velmora_mgmt_types::position::Day::new(2026, 11, 20),
                list: list(1),
            }
            .to_query(),
        ),
        "usage_buckets" => {
            paths::with_query(paths::usage_buckets(TENANT).unwrap(), &list(100).to_query())
        }
        "events" => paths::with_query(
            paths::events(TENANT).unwrap(),
            &List {
                after: Some(EventPosition { epoch: 1, seq: 40 }.encode()),
                limit: 100,
            }
            .to_query(),
        ),
        "objects" => paths::objects_list(TENANT).unwrap(),
        "presign" => paths::objects_presign(TENANT).unwrap(),
        other => panic!("no path for {other}"),
    }
}

fn writes(call: &str) -> bool {
    matches!(
        call,
        "Tenancy::create_tenant"
            | "Tenancy::create_principal"
            | "delete_tenant"
            | "restore_tenant"
            | "create_bucket"
            | "delete_bucket"
            | "create_key"
            | "update_key"
            | "revoke_key"
    )
}

#[test]
fn every_example_parses_into_its_types_and_back() {
    assert_eq!(EXAMPLES.len(), 22, "21 calls and the name lookup");
    let names: HashSet<&str> = EXAMPLES.iter().map(|e| e.call).collect();
    assert_eq!(names.len(), EXAMPLES.len(), "one example per call");
    for ex in EXAMPLES {
        check_request(ex);
        check_answer(ex);
        assert_eq!(built_path(ex), ex.path, "{}", ex.call);
        assert!(ex.path.starts_with(paths::PREFIX));
        assert!(
            ex.idempotency_key.is_some() == writes(ex.call),
            "{}: Idempotency-Key on every write, and only there",
            ex.call
        );
        if let Some(k) = ex.idempotency_key {
            assert!(ids::valid_idempotency_key(k));
        }
        if let Some(a) = ex.acting {
            assert!(ids::valid_owner_ref(a));
        }
        let acting = (writes(ex.call) && !ex.call.starts_with("Tenancy::"))
            || matches!(ex.call, "objects" | "presign");
        assert_eq!(ex.acting.is_some(), acting, "{}", ex.call);
    }
}

#[test]
fn object_list_examples_mark_the_last_entry_in_byte_order() {
    for ex in EXAMPLES
        .iter()
        .filter(|ex| ex.path.ends_with("/objects/list"))
    {
        let page: ObjectPage = serde_json::from_str(ex.answer.unwrap()).unwrap();
        if let Some(next) = page.next {
            let (entry, is_prefix) = page
                .objects
                .iter()
                .map(|object| (object.key.as_str(), false))
                .chain(page.prefixes.iter().map(|prefix| (prefix.as_str(), true)))
                .max_by_key(|(entry, _)| entry.as_bytes())
                .unwrap_or_else(|| panic!("{}: next on an empty page", ex.path));
            let last = if is_prefix {
                ObjectPosition::Prefix(entry.into())
            } else {
                ObjectPosition::Key(entry.into())
            };
            assert_eq!(next, last.encode(), "{}", ex.path);
        }
    }
}

#[test]
fn the_confirmed_token_is_used_where_the_contract_says() {
    for ex in EXAMPLES {
        let confirmed = matches!(
            ex.call,
            "Tenancy::create_tenant"
                | "Tenancy::create_principal"
                | "delete_tenant"
                | "restore_tenant"
                | "delete_bucket"
                | "update_key"
        );
        assert_eq!(ex.token == TokenClass::Confirmed, confirmed, "{}", ex.call);
    }
}

type Parse = fn(&[u8]) -> Result<(), Code>;

#[test]
fn a_request_refuses_unknown_fields() {
    let bad: &[(&str, Parse)] = &[
        (
            r#"{"external_ref":"ws_1","jurisdiction":"us","role":"owner"}"#,
            |b| parse_request::<TenantCreate>(b).map(|_| ()),
        ),
        (
            r#"{"external_ref":"ws_1","jurisdiction":"us","limits":{"storage_bytes":null,"upload_24h_bytes":null,"download_allowance_bytes":null,"active_keys":20,"x":1}}"#,
            |b| parse_request::<TenantCreate>(b).map(|_| ()),
        ),
        (r#"{"owner_ref":"u1","grants":[],"role":"admin"}"#, |b| {
            parse_request::<PrincipalCreate>(b).map(|_| ())
        }),
        (r#"{"deletion_seq":7,"force":true}"#, |b| {
            parse_request::<TenantRestore>(b).map(|_| ())
        }),
        (r#"{"name":"photos","public":true}"#, |b| {
            parse_request::<BucketCreate>(b).map(|_| ())
        }),
        (r#"{"kind":"s3","grants":[],"secret":"x"}"#, |b| {
            parse_request::<KeyCreate>(b).map(|_| ())
        }),
        (r#"{"name":"a","if_seq":1,"status":"active"}"#, |b| {
            parse_request::<KeyUpdate>(b).map(|_| ())
        }),
        (
            r#"{"bucket_id":"b_00aa11bb22cc33dd","limit":1,"versions":true}"#,
            |b| parse_request::<ObjectList>(b).map(|_| ()),
        ),
        (
            r#"{"bucket_id":"b_00aa11bb22cc33dd","key":"a","op":"GetObject","expires_s":60,"url":"x"}"#,
            |b| parse_request::<Presign>(b).map(|_| ()),
        ),
        (
            r#"{"owner_ref":"u1","grants":[{"bucket_id":"b_00aa11bb22cc33dd","access":"ro","x":1}]}"#,
            |b| parse_request::<PrincipalCreate>(b).map(|_| ()),
        ),
    ];
    for (json, parse) in bad {
        assert_eq!(parse(json.as_bytes()), Err(Code::BadRequest), "{json}");
    }
}

#[test]
fn an_answer_takes_a_field_it_does_not_know() {
    let json = r#"{"id":"b_00aa11bb22cc33dd","name":"photos","created_at_ms":1,"stored_bytes":0,"object_count":0,"region":"x"}"#;
    let b: Bucket = serde_json::from_str(json).unwrap();
    assert_eq!(b.name, "photos");
}

#[test]
fn a_usage_day_tells_measured_zero_placeholder_and_unknown_apart() {
    let statuses = [
        (
            Day::new(2026, 11, 21).unwrap(),
            "2026-11-21",
            DayStatus::Final,
            "final",
            7_u64,
            3_u64,
        ),
        (
            Day::new(2026, 12, 1).unwrap(),
            "2026-12-01",
            DayStatus::Provisional,
            "provisional",
            42_u64,
            9_u64,
        ),
        (
            Day::new(2026, 11, 28).unwrap(),
            "2026-11-28",
            DayStatus::UnderReview,
            "under_review",
            0_u64,
            0_u64,
        ),
    ];
    let flags = [None, Some(false), Some(true)];
    for (day, day_wire, status, status_wire, downloaded_bytes, requests_approx) in statuses {
        let mut seen_days: Vec<UsageDay> = Vec::new();
        let mut seen_wire: Vec<Value> = Vec::new();
        for peak in flags {
            for uploaded in flags {
                let mut raw = Map::new();
                raw.insert("day".into(), json!(day_wire));
                raw.insert("status".into(), json!(status_wire));
                raw.insert("peak_stored_bytes".into(), json!(0));
                if let Some(measured) = peak {
                    raw.insert("peak_stored_bytes_measured".into(), json!(measured));
                }
                raw.insert("uploaded_bytes".into(), json!(0));
                if let Some(measured) = uploaded {
                    raw.insert("uploaded_bytes_measured".into(), json!(measured));
                }
                raw.insert("downloaded_bytes".into(), json!(downloaded_bytes));
                raw.insert("requests_approx".into(), json!(requests_approx));
                let wire_value = Value::Object(raw);
                let expected = UsageDay {
                    day,
                    status,
                    peak_stored_bytes: 0,
                    peak_stored_bytes_measured: peak,
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: uploaded,
                    downloaded_bytes,
                    requests_approx,
                };
                let parsed = round_trip::<UsageDay>(&wire_value.to_string());
                assert_eq!(parsed, expected);

                let encoded = serde_json::to_value(&expected).unwrap();
                let obj = encoded.as_object().unwrap();
                assert_eq!(obj["day"], json!(day_wire));
                assert_eq!(obj["status"], json!(status_wire));
                assert_eq!(obj["peak_stored_bytes"], json!(0));
                assert_eq!(obj["uploaded_bytes"], json!(0));
                assert_eq!(obj["downloaded_bytes"], json!(downloaded_bytes));
                assert_eq!(obj["requests_approx"], json!(requests_approx));
                assert_eq!(
                    obj.get("peak_stored_bytes_measured"),
                    peak.map(Value::Bool).as_ref()
                );
                assert_eq!(
                    obj.get("uploaded_bytes_measured"),
                    uploaded.map(Value::Bool).as_ref()
                );

                assert!(!seen_days.contains(&parsed));
                assert!(!seen_wire.contains(&encoded));
                seen_days.push(parsed);
                seen_wire.push(encoded);
            }
        }
        assert_eq!(seen_days.len(), 9);
        assert_eq!(seen_wire.len(), 9);
    }
}

#[test]
fn a_usage_day_page_round_trips_historical_and_current_days_with_mixed_measurements() {
    let historical_json = json!({
        "items": [
            {
                "day": "2026-11-28",
                "status": "under_review",
                "peak_stored_bytes": 52_428_800_u64,
                "peak_stored_bytes_measured": true,
                "uploaded_bytes": 0,
                "uploaded_bytes_measured": false,
                "downloaded_bytes": 19,
                "requests_approx": 4
            },
            {
                "day": "2026-11-29",
                "status": "final",
                "peak_stored_bytes": 0,
                "peak_stored_bytes_measured": true,
                "uploaded_bytes": 0,
                "downloaded_bytes": 0,
                "requests_approx": 0
            },
            {
                "day": "2026-11-30",
                "status": "final",
                "peak_stored_bytes": 0,
                "uploaded_bytes": 1_048_576_u64,
                "uploaded_bytes_measured": true,
                "downloaded_bytes": 23,
                "requests_approx": 2
            }
        ],
        "next": "d2026-11-30"
    });
    let historical = round_trip::<Page<UsageDay>>(&historical_json.to_string());
    assert_eq!(
        historical,
        Page {
            items: vec![
                UsageDay {
                    day: Day::new(2026, 11, 28).unwrap(),
                    status: DayStatus::UnderReview,
                    peak_stored_bytes: 52_428_800,
                    peak_stored_bytes_measured: Some(true),
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: Some(false),
                    downloaded_bytes: 19,
                    requests_approx: 4,
                },
                UsageDay {
                    day: Day::new(2026, 11, 29).unwrap(),
                    status: DayStatus::Final,
                    peak_stored_bytes: 0,
                    peak_stored_bytes_measured: Some(true),
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: None,
                    downloaded_bytes: 0,
                    requests_approx: 0,
                },
                UsageDay {
                    day: Day::new(2026, 11, 30).unwrap(),
                    status: DayStatus::Final,
                    peak_stored_bytes: 0,
                    peak_stored_bytes_measured: None,
                    uploaded_bytes: 1_048_576,
                    uploaded_bytes_measured: Some(true),
                    downloaded_bytes: 23,
                    requests_approx: 2,
                },
            ],
            next: Some("d2026-11-30".into()),
        }
    );
    assert_eq!(
        DayPosition::parse(historical.next.as_deref().unwrap()),
        Ok(DayPosition {
            day: Day::new(2026, 11, 30).unwrap(),
        })
    );

    let current_json = json!({
        "items": [
            {
                "day": "2026-11-30",
                "status": "final",
                "peak_stored_bytes": 0,
                "peak_stored_bytes_measured": false,
                "uploaded_bytes": 0,
                "uploaded_bytes_measured": false,
                "downloaded_bytes": 23,
                "requests_approx": 2
            },
            {
                "day": "2026-12-01",
                "status": "provisional",
                "peak_stored_bytes": 8_192,
                "peak_stored_bytes_measured": true,
                "uploaded_bytes": 0,
                "uploaded_bytes_measured": true,
                "downloaded_bytes": 512,
                "requests_approx": 11
            }
        ],
        "next": null
    });
    let current = round_trip::<Page<UsageDay>>(&current_json.to_string());
    assert_eq!(
        current,
        Page {
            items: vec![
                UsageDay {
                    day: Day::new(2026, 11, 30).unwrap(),
                    status: DayStatus::Final,
                    peak_stored_bytes: 0,
                    peak_stored_bytes_measured: Some(false),
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: Some(false),
                    downloaded_bytes: 23,
                    requests_approx: 2,
                },
                UsageDay {
                    day: Day::new(2026, 12, 1).unwrap(),
                    status: DayStatus::Provisional,
                    peak_stored_bytes: 8_192,
                    peak_stored_bytes_measured: Some(true),
                    uploaded_bytes: 0,
                    uploaded_bytes_measured: Some(true),
                    downloaded_bytes: 512,
                    requests_approx: 11,
                },
            ],
            next: None,
        }
    );
}

#[test]
fn a_usage_day_preserves_wire_compatibility_for_unknown_null_and_invalid_fields() {
    let final_with_extra = r#"{"day":"2026-11-21","status":"final","peak_stored_bytes":4096,"peak_stored_bytes_measured":true,"uploaded_bytes":0,"downloaded_bytes":7,"requests_approx":3,"storage_class":"standard"}"#;
    let parsed_final: UsageDay = serde_json::from_str(final_with_extra).unwrap();
    assert_eq!(
        parsed_final,
        UsageDay {
            day: Day::new(2026, 11, 21).unwrap(),
            status: DayStatus::Final,
            peak_stored_bytes: 4096,
            peak_stored_bytes_measured: Some(true),
            uploaded_bytes: 0,
            uploaded_bytes_measured: None,
            downloaded_bytes: 7,
            requests_approx: 3,
        }
    );

    let provisional_with_extra = r#"{"day":"2026-12-01","status":"provisional","peak_stored_bytes":0,"uploaded_bytes":0,"uploaded_bytes_measured":false,"downloaded_bytes":11,"requests_approx":5,"meter_version":2}"#;
    let parsed_provisional: UsageDay = serde_json::from_str(provisional_with_extra).unwrap();
    assert_eq!(
        parsed_provisional,
        UsageDay {
            day: Day::new(2026, 12, 1).unwrap(),
            status: DayStatus::Provisional,
            peak_stored_bytes: 0,
            peak_stored_bytes_measured: None,
            uploaded_bytes: 0,
            uploaded_bytes_measured: Some(false),
            downloaded_bytes: 11,
            requests_approx: 5,
        }
    );

    for (status_wire, status, day_wire, day) in [
        (
            "final",
            DayStatus::Final,
            "2026-11-21",
            Day::new(2026, 11, 21).unwrap(),
        ),
        (
            "provisional",
            DayStatus::Provisional,
            "2026-12-01",
            Day::new(2026, 12, 1).unwrap(),
        ),
    ] {
        for (peak_wire, uploaded_wire, want_peak, want_uploaded) in [
            (Value::Null, Value::Null, None, None),
            (Value::Null, Value::Bool(true), None, Some(true)),
            (Value::Bool(false), Value::Null, Some(false), None),
        ] {
            let input = json!({
                "day": day_wire,
                "status": status_wire,
                "peak_stored_bytes": 0,
                "peak_stored_bytes_measured": peak_wire,
                "uploaded_bytes": 0,
                "uploaded_bytes_measured": uploaded_wire,
                "downloaded_bytes": 7,
                "requests_approx": 3
            });
            let parsed: UsageDay = serde_json::from_value(input).unwrap();
            assert_eq!(parsed.day, day);
            assert_eq!(parsed.status, status);
            assert_eq!(parsed.peak_stored_bytes_measured, want_peak);
            assert_eq!(parsed.uploaded_bytes_measured, want_uploaded);
            let encoded = serde_json::to_value(&parsed).unwrap();
            let obj = encoded.as_object().unwrap();
            assert_eq!(
                obj.get("peak_stored_bytes_measured"),
                want_peak.map(Value::Bool).as_ref()
            );
            assert_eq!(
                obj.get("uploaded_bytes_measured"),
                want_uploaded.map(Value::Bool).as_ref()
            );
        }
    }

    for bad in [
        r#"{"day":"2026-11-21","status":"final","peak_stored_bytes":null,"peak_stored_bytes_measured":false,"uploaded_bytes":0,"uploaded_bytes_measured":false,"downloaded_bytes":7,"requests_approx":3}"#,
        r#"{"day":"2026-11-21","status":"final","peak_stored_bytes":0,"peak_stored_bytes_measured":false,"uploaded_bytes":null,"uploaded_bytes_measured":false,"downloaded_bytes":7,"requests_approx":3}"#,
        r#"{"day":"2026-11-21","status":"final","peak_stored_bytes":0,"peak_stored_bytes_measured":"false","uploaded_bytes":0,"downloaded_bytes":7,"requests_approx":3}"#,
        r#"{"day":"2026-11-21","status":"final","peak_stored_bytes":0,"peak_stored_bytes_measured":0,"uploaded_bytes":0,"downloaded_bytes":7,"requests_approx":3}"#,
        r#"{"day":"2026-11-21","status":"provisional","peak_stored_bytes":0,"uploaded_bytes":0,"uploaded_bytes_measured":"true","downloaded_bytes":7,"requests_approx":3}"#,
        r#"{"day":"2026-11-21","status":"provisional","peak_stored_bytes":0,"uploaded_bytes":0,"uploaded_bytes_measured":1,"downloaded_bytes":7,"requests_approx":3}"#,
        r#"{"day":"2026-11-21","status":"open","peak_stored_bytes":0,"uploaded_bytes":0,"downloaded_bytes":7,"requests_approx":3}"#,
    ] {
        assert!(serde_json::from_str::<UsageDay>(bad).is_err(), "{bad}");
    }
}

#[test]
fn request_checks() {
    let tc = |j: &str| parse_request::<TenantCreate>(j.as_bytes()).map(|_| ());
    let longest = "w".repeat(ids::MAX_EXTERNAL_REF_BYTES);
    assert!(ids::valid_external_ref(&longest));
    assert!(!ids::valid_external_ref(&format!("{longest}w")));
    assert!(ids::valid_idempotency_key(&format!(
        "{longest}/{}",
        "u".repeat(128)
    )));
    assert_eq!(
        tc(r#"{"external_ref":"ws 1","jurisdiction":"us"}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        tc(r#"{"external_ref":"ws_1","jurisdiction":"US"}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(tc(r#"{"external_ref":"ws_1"}"#), Ok(()));
    let absent: TenantCreate = parse_request(br#"{"external_ref":"ws_1"}"#).unwrap();
    assert_eq!(absent.jurisdiction, None);
    let none: TenantCreate =
        parse_request(br#"{"external_ref":"ws_1","jurisdiction":"none"}"#).unwrap();
    assert_eq!(
        none.jurisdiction.as_deref(),
        Some(velmora_mgmt_types::wire::JURISDICTION_NONE)
    );
    assert_eq!(
        serde_json::to_string(&absent).unwrap(),
        r#"{"external_ref":"ws_1"}"#,
        "kofra-api's create body carries no jurisdiction"
    );
    assert_eq!(
        tc(r#"{"external_ref":"ws_1","jurisdiction":"us","rate_class":"a b"}"#),
        Err(Code::BadRequest)
    );
    let over = MAX_SAFE_INTEGER + 1;
    assert_eq!(
        tc(&format!(
            r#"{{"external_ref":"ws_1","jurisdiction":"eu","limits":{{"storage_bytes":{over},"upload_24h_bytes":null,"download_allowance_bytes":null,"active_keys":20}}}}"#
        )),
        Err(Code::BadRequest)
    );
    assert_eq!(
        tc(
            r#"{"external_ref":"ws_1","jurisdiction":"eu","limits":{"storage_bytes":-1,"active_keys":20}}"#
        ),
        Err(Code::BadRequest)
    );
    assert_eq!(tc("not json"), Err(Code::BadRequest));
    let unpadded = r#"{"external_ref":"ws_1"}"#;
    let at_limit = format!(
        "{unpadded}{}",
        " ".repeat(MAX_REQUEST_BYTES - unpadded.len())
    );
    assert_eq!(at_limit.len(), MAX_REQUEST_BYTES);
    assert_eq!(tc(&at_limit), Ok(()));
    assert_eq!(tc(&format!("{at_limit} ")), Err(Code::BadRequest));

    let restore = |n: u64| {
        parse_request::<TenantRestore>(format!(r#"{{"deletion_seq":{n}}}"#).as_bytes()).map(|_| ())
    };
    assert_eq!(restore(MAX_SAFE_INTEGER), Ok(()));
    assert_eq!(restore(MAX_SAFE_INTEGER + 1), Err(Code::BadRequest));

    let bucket = |n: &str| {
        parse_request::<BucketCreate>(format!(r#"{{"name":"{n}"}}"#).as_bytes()).map(|_| ())
    };
    assert_eq!(bucket("photos"), Ok(()));
    for bad in [
        "ab",
        "Photos",
        "-photos",
        "photos-",
        "pho.tos",
        "pho_tos",
        &"a".repeat(64),
    ] {
        assert_eq!(bucket(bad), Err(Code::BadRequest), "{bad}");
    }

    let ku = |j: &str| parse_request::<KeyUpdate>(j.as_bytes()).map(|_| ());
    assert_eq!(
        ku(r#"{"if_seq":3}"#),
        Err(Code::BadRequest),
        "an update that changes nothing"
    );
    assert_eq!(ku(r#"{"name":"x","if_seq":3}"#), Ok(()));
    assert_eq!(ku(r#"{"name":"","if_seq":3}"#), Err(Code::BadRequest));
    assert_eq!(
        ku(&format!(r#"{{"name":"{}","if_seq":3}}"#, "é".repeat(64))),
        Ok(())
    );
    assert_eq!(
        ku(&format!(r#"{{"name":"{}","if_seq":3}}"#, "é".repeat(65))),
        Err(Code::BadRequest)
    );
    assert_eq!(
        ku(r#"{"name":"a\u0007","if_seq":3}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        ku(r#"{"grants":[],"if_seq":3}"#),
        Ok(()),
        "a narrowing to nothing"
    );

    let kc = |j: &str| parse_request::<KeyCreate>(j.as_bytes()).map(|_| ());
    assert_eq!(
        kc(r#"{"kind":"app_password","grants":[]}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        kc(r#"{"kind":"internal","grants":[]}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        kc(r#"{"kind":"principal","grants":[]}"#),
        Err(Code::BadRequest)
    );

    let ol = |j: &str| parse_request::<ObjectList>(j.as_bytes()).map(|_| ());
    assert_eq!(
        ol(r#"{"bucket_id":"b_00aa11bb22cc33dd","limit":0}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        ol(r#"{"bucket_id":"b_00aa11bb22cc33dd","limit":1001}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        ol(r#"{"bucket_id":"photos","limit":1}"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        ol(r#"{"bucket_id":"b_00aa11bb22cc33dd","limit":1,"after":"x"}"#),
        Err(Code::InvalidPosition)
    );
    assert_eq!(
        ol(r#"{"bucket_id":"b_00aa11bb22cc33dd","limit":1,"after":"ka"}"#),
        Ok(())
    );

    let ps = |s: u32| {
        parse_request::<Presign>(
            format!(
                r#"{{"bucket_id":"b_00aa11bb22cc33dd","key":"a","op":"GetObject","expires_s":{s}}}"#
            )
            .as_bytes(),
        )
        .map(|_| ())
    };
    assert_eq!(ps(1), Ok(()));
    assert_eq!(ps(900), Ok(()));
    assert_eq!(ps(0), Err(Code::BadRequest));
    assert_eq!(ps(901), Err(Code::BadRequest));
    // Each op takes its own fields and refuses the others.
    let op = |fields: &str| {
        parse_request::<Presign>(
            format!(r#"{{"bucket_id":"b_00aa11bb22cc33dd","expires_s":60,{fields}}}"#).as_bytes(),
        )
        .map(|_| ())
    };
    for (fields, ok) in [
        (r#""op":"GetObject","key":"a""#, true),
        (r#""op":"PutObject","key":"a/""#, true),
        (r#""op":"CreateMultipart","key":"a""#, true),
        (
            r#""op":"UploadPart","key":"a","upload_id":"u~1+/","part_number":10000"#,
            true,
        ),
        (
            r#""op":"CompleteMultipart","key":"a","upload_id":"u""#,
            true,
        ),
        (r#""op":"AbortMultipart","key":"a","upload_id":"u""#, true),
        (r#""op":"DeleteObjects""#, true),
        (r#""op":"GetObject""#, false),
        (r#""op":"PutObject""#, false),
        (r#""op":"PutObject","key":"a","upload_id":"u""#, false),
        (r#""op":"PutObject","key":"a","part_number":1"#, false),
        (r#""op":"DeleteObjects","key":"a""#, false),
        (r#""op":"UploadPart","key":"a","upload_id":"u""#, false),
        (
            r#""op":"UploadPart","key":"a","upload_id":"u","part_number":0"#,
            false,
        ),
        (
            r#""op":"UploadPart","key":"a","upload_id":"u","part_number":10001"#,
            false,
        ),
        (r#""op":"UploadPart","key":"a","part_number":1"#, false),
        (
            r#""op":"CompleteMultipart","key":"a","upload_id":"u","part_number":1"#,
            false,
        ),
        (r#""op":"AbortMultipart","key":"a","upload_id":"""#, false),
        (
            r#""op":"AbortMultipart","key":"a","upload_id":"a=b""#,
            false,
        ),
        (
            r#""op":"AbortMultipart","key":"a","upload_id":"a&b""#,
            false,
        ),
        (
            r#""op":"AbortMultipart","key":"a","upload_id":"a b""#,
            false,
        ),
    ] {
        let want = if ok { Ok(()) } else { Err(Code::BadRequest) };
        assert_eq!(op(fields), want, "{fields}");
    }
    assert_eq!(
        op(&format!(
            r#""op":"AbortMultipart","key":"a","upload_id":"{}""#,
            "u".repeat(257)
        )),
        Err(Code::BadRequest)
    );
}

#[test]
fn grant_lists() {
    let pc = |grants: &str| {
        parse_request::<PrincipalCreate>(
            format!(r#"{{"owner_ref":"usr_1","grants":{grants}}}"#).as_bytes(),
        )
        .map(|_| ())
    };
    assert_eq!(
        pc(r#"[{"bucket_id":"b_00aa11bb22cc33dd","access":"rw"}]"#),
        Ok(())
    );
    for field in [
        r#""prefix":"a/""#,
        r#""expires_at_ms":1"#,
        r#""ip_list":["10.0.0.0/8"]"#,
    ] {
        assert_eq!(
            pc(&format!(
                r#"[{{"bucket_id":"b_00aa11bb22cc33dd","access":"ro",{field}}}]"#
            )),
            Err(Code::GrantLimitsNotServed),
            "{field}"
        );
    }
    assert_eq!(
        pc(r#"[{"bucket_id":"b_00aa11bb22cc33dd","access":"rx"}]"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        pc(r#"[{"bucket_id":"photos","access":"ro"}]"#),
        Err(Code::BadRequest)
    );
    assert_eq!(
        pc(
            r#"[{"bucket_id":"b_00aa11bb22cc33dd","access":"ro"},{"bucket_id":"b_00aa11bb22cc33dd","access":"rw"}]"#
        ),
        Err(Code::BadRequest),
        "one grant per bucket"
    );
    let n_grants = |n: usize| {
        let g: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"bucket_id":"b_{i:016x}","access":"ro"}}"#))
            .collect();
        format!("[{}]", g.join(","))
    };
    assert_eq!(pc(&n_grants(MAX_GRANTS)), Ok(()));
    assert_eq!(pc(&n_grants(MAX_GRANTS + 1)), Err(Code::GrantLimitReached));
}

#[test]
fn the_largest_key_fits_the_stored_answer() {
    let grants = (0..MAX_GRANTS)
        .map(|i| Grant {
            prefix: None,
            bucket_id: format!("b_{i:016x}"),
            bucket_name: Some(format!("{}{i:02}", "a".repeat(61))),
            access: Access::Rw,
        })
        .collect();
    let key = Key {
        id: "A".repeat(ids::MAX_KEY_ID_BYTES),
        kind: KeyKind::S3,
        name: Some("\u{10FFFF}".repeat(ids::MAX_KEY_NAME_CHARS)),
        status: KeyStatus::Active,
        grants,
        created_at_ms: MAX_SAFE_INTEGER,
        last_used_at_ms: Some(MAX_SAFE_INTEGER),
        seq: MAX_SAFE_INTEGER,
    };
    let stored = KeyCreated {
        scope: None,
        key,
        secret_access_key: None,
    };
    let bytes = serde_json::to_vec(&stored).unwrap();
    assert!(
        bytes.len() <= MAX_STORED_ANSWER_BYTES,
        "{} bytes",
        bytes.len()
    );
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["secret_access_key"], Value::Null);
}

#[test]
fn debug_never_shows_a_secret_or_a_url() {
    let ex = EXAMPLES.iter().find(|e| e.call == "create_key").unwrap();
    let k: KeyCreated = serde_json::from_str(ex.answer.unwrap()).unwrap();
    let secret = k.secret_access_key.clone().unwrap();
    assert!(!format!("{k:?}").contains(&secret));
    let ex = EXAMPLES.iter().find(|e| e.call == "presign").unwrap();
    let p: Presigned = serde_json::from_str(ex.answer.unwrap()).unwrap();
    assert!(!format!("{p:?}").contains(&p.url));
}

#[test]
fn the_key_update_fingerprint_leaves_out_if_seq() {
    let a: KeyUpdate = serde_json::from_str(
        r#"{"grants":[{"bucket_id":"b_00aa11bb22cc33dd","access":"rw"}],"if_seq":12}"#,
    )
    .unwrap();
    let b: KeyUpdate = serde_json::from_str(
        r#"{ "if_seq": 13, "grants": [ {"access":"rw", "bucket_id":"b_00aa11bb22cc33dd"} ] }"#,
    )
    .unwrap();
    assert_eq!(a.fingerprint_body(), b.fingerprint_body());
    assert_eq!(
        a.fingerprint_body(),
        br#"{"grants":[{"bucket_id":"b_00aa11bb22cc33dd","access":"rw"}]}"#
    );
    let path = paths::key(TENANT, KEY).unwrap();
    let f = |u: &KeyUpdate| {
        fingerprint(
            TokenClass::Confirmed,
            "PATCH",
            &path,
            Some("usr_1"),
            &u.fingerprint_body(),
        )
    };
    assert_eq!(f(&a), f(&b));
    let renamed = KeyUpdate {
        name: Some("x".into()),
        ..a.clone()
    };
    assert_ne!(f(&renamed), f(&a));
    let narrowed = KeyUpdate {
        grants: Some(vec![GrantIn::new(BUCKET, Access::Ro)]),
        ..a.clone()
    };
    assert_ne!(f(&narrowed), f(&a));
    let two = |first: &str, second: &str| -> KeyUpdate {
        serde_json::from_str(&format!(
            r#"{{"grants":[{{"bucket_id":"{first}","access":"rw"}},{{"bucket_id":"{second}","access":"ro"}}],"if_seq":1}}"#
        ))
        .unwrap()
    };
    let (x, y) = ("b_0000000000000001", "b_0000000000000002");
    let swapped: KeyUpdate = serde_json::from_str(&format!(
        r#"{{"grants":[{{"bucket_id":"{y}","access":"ro"}},{{"bucket_id":"{x}","access":"rw"}}],"if_seq":1}}"#
    ))
    .unwrap();
    assert_eq!(f(&two(x, y)), f(&swapped));
    assert_eq!(
        swapped.fingerprint_body(),
        format!(
            r#"{{"grants":[{{"bucket_id":"{x}","access":"rw"}},{{"bucket_id":"{y}","access":"ro"}}]}}"#
        )
        .into_bytes()
    );
    assert_ne!(
        f(&two(x, y)),
        f(&two(y, x)),
        "access moved to the other bucket"
    );
}

#[test]
fn the_code_table() {
    let mut seen = HashSet::new();
    for c in Code::ALL {
        let s = c.as_str();
        assert!(seen.insert(s), "{s} twice");
        assert!(
            s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{s}"
        );
        assert_eq!(Code::parse(s), Some(c));
        assert_eq!(c.body().known(), Some(c));
        let body = serde_json::to_string(&c.body()).unwrap();
        assert_eq!(body, format!(r#"{{"code":"{s}"}}"#));
    }
    assert_eq!(Code::parse("rate_limited"), None);
    let status = |s: &str| Code::parse(s).unwrap().status();
    for (codes, want) in [
        (
            &[
                "bad_request",
                "grant_limits_not_served",
                "jurisdiction_not_served",
                "limits_not_served",
                "rate_class_not_served",
                "idempotency_key_required",
                "invalid_position",
            ][..],
            400,
        ),
        (&["unauthenticated"][..], 401),
        (
            &[
                "insufficient_scope",
                "internal_key_refused",
                "acting_principal_unknown",
                "acting_principal_inactive",
                "grant_not_held",
                "actor_not_permitted",
            ][..],
            403,
        ),
        (
            &[
                "not_found",
                "tenant_not_found",
                "principal_not_found",
                "bucket_not_found",
                "key_not_found",
            ][..],
            404,
        ),
        (&["method_not_allowed"][..], 405),
        (
            &[
                "bucket_already_exists",
                "bucket_not_empty",
                "key_limit_reached",
                "bucket_limit_reached",
                "upload_limit_reached",
                "grant_limit_reached",
                "feed_reset",
                "deletion_already_requested",
                "deletion_not_requested",
                "deletion_final",
                "deletion_replayed",
                "tenant_read_only",
                "tenant_unavailable",
                "tenant_restoring",
                "key_changed",
                "principal_exists",
                "key_moved",
                "external_ref_retired",
                "idempotency_key_in_use",
            ][..],
            409,
        ),
        (&["idempotency_key_reused"][..], 422),
        (&["cap_reached"][..], 429),
        (&["internal_error"][..], 500),
        (&["service_unavailable"][..], 503),
    ] {
        for c in codes {
            assert_eq!(status(c), want, "{c}");
        }
    }
    let retry: HashSet<&str> = Code::ALL
        .into_iter()
        .filter(|c| c.retry_after())
        .map(Code::as_str)
        .collect();
    assert_eq!(
        retry,
        HashSet::from([
            "tenant_restoring",
            "key_moved",
            "idempotency_key_in_use",
            "cap_reached",
            "service_unavailable"
        ])
    );
}

#[test]
fn the_kofra_api_mapping() {
    use KofraMapping as K;
    for c in [
        "bad_request",
        "grant_limits_not_served",
        "jurisdiction_not_served",
        "limits_not_served",
        "rate_class_not_served",
        "idempotency_key_required",
        "unauthenticated",
        "insufficient_scope",
        "internal_key_refused",
        "acting_principal_unknown",
        "acting_principal_inactive",
        "not_found",
        "method_not_allowed",
        "tenant_not_found",
        "principal_not_found",
        "principal_exists",
        "internal_error",
    ] {
        assert_eq!(Code::parse(c).unwrap().kofra(), K::Upstream, "{c}");
    }
    let m = |c: &str| Code::parse(c).unwrap().kofra();
    assert_eq!(m("invalid_position"), K::InvalidCursor);
    assert_eq!(m("grant_not_held"), K::GrantNotHeld);
    assert_eq!(m("deletion_replayed"), K::IdempotencyKeyReused);
    assert_eq!(m("idempotency_key_reused"), K::IdempotencyKeyReused);
    assert_eq!(m("tenant_read_only"), K::AccountReadOnly);
    assert_eq!(m("tenant_unavailable"), K::AccountUnavailable);
    assert_eq!(m("actor_not_permitted"), K::DeletionNotCancellable);
    assert_eq!(m("key_changed"), K::RereadKey);
    assert_eq!(m("external_ref_retired"), K::TenancyGone);
    assert_eq!(m("idempotency_key_in_use"), K::IdempotencyKeyInUse);
    assert_eq!(m("cap_reached"), K::Busy);
    assert_eq!(m("bucket_limit_reached"), K::BucketLimitReached);
    assert_eq!(m("upload_limit_reached"), K::UploadLimitReached);
    assert_eq!(m("key_limit_reached"), K::KeyLimitReached);
    for c in [
        Code::BucketLimitReached,
        Code::UploadLimitReached,
        Code::KeyLimitReached,
    ] {
        assert_eq!(c.status(), 409, "{}", c.as_str());
        assert!(!c.retry_after(), "{}", c.as_str());
        assert_eq!(c.tenancy(), TenancyMapping::RetryAndPage, "{}", c.as_str());
    }
    for c in ["tenant_restoring", "key_moved", "service_unavailable"] {
        assert_eq!(m(c), K::Unavailable, "{c}");
    }
    for c in Code::ALL.into_iter().filter(|c| c.retry_after()) {
        assert!(
            matches!(c.kofra(), K::Unavailable | K::Busy | K::IdempotencyKeyInUse),
            "{}",
            c.as_str()
        );
    }
    assert_eq!(Code::ExternalRefRetired.tenancy(), TenancyMapping::Gone);
    assert_eq!(
        Code::IdempotencyKeyReused.tenancy(),
        TenancyMapping::RetryAndPage
    );
    for c in [
        Code::CapReached,
        Code::ServiceUnavailable,
        Code::IdempotencyKeyInUse,
        Code::TenantRestoring,
    ] {
        assert_eq!(c.tenancy(), TenancyMapping::Retry, "{}", c.as_str());
    }
    for c in Code::ALL.into_iter().filter(|c| c.kofra() == K::Upstream) {
        assert_eq!(c.tenancy(), TenancyMapping::RetryAndPage, "{}", c.as_str());
    }
}

#[test]
fn initial_release_deferred_routes_are_not_found() {
    assert_eq!(
        paths::NOT_SERVED,
        &[
            ("POST", "/v1/tenants/{t}/principals"),
            ("GET", "/v1/tenants/{t}/reach"),
            ("DELETE", "/v1/tenants/{t}"),
            ("POST", "/v1/tenants/{t}/restore"),
            ("GET", "/v1/tenants/{t}/events"),
        ],
    );
    assert_eq!(Code::NotFound.as_str(), "not_found");
    assert_eq!(Code::NotFound.status(), 404);
}

#[test]
fn tenant_and_bucket_ids_refuse_wrong_shape() {
    for bad in [
        "t_0123456789abcdef0",
        "b_0123456789abcdef",
        "0123456789abcdef",
        "t_0123456789abcdeg",
    ] {
        assert!(!ids::valid_tenant_id(bad), "accepted {bad}");
    }
    for bad in [
        "b_0123456789abcdef0",
        "t_0123456789abcdef",
        "0123456789abcdef",
        "b_0123456789abcdeg",
    ] {
        assert!(!ids::valid_bucket_id(bad), "accepted {bad}");
    }
}

#[test]
fn id_and_header_forms() {
    assert!(ids::valid_tenant_id(TENANT));
    assert!(
        !ids::valid_tenant_id(ids::TENANT_ZERO),
        "tenant 0 is not a tenant of this plane"
    );
    assert!(!ids::valid_tenant_id("t_1A2B3C4D5E6F7A8B"));
    assert!(!ids::valid_tenant_id("t_1a2b3c4d5e6f7a8"));
    assert!(ids::valid_bucket_id(BUCKET));
    assert!(!ids::valid_bucket_id("photos"));
    assert!(ids::valid_key_id(KEY));
    assert!(!ids::valid_key_id(&"A".repeat(129)));
    assert!(!ids::valid_key_id("AK-1"));
    assert!(ids::valid_principal_id("p_4f2a9c1d0e7b6a35"));
    assert!(!ids::valid_principal_id("p/1"));
    assert!(ids::valid_owner_ref("usr_01JD2Q9A7M"));
    assert!(ids::valid_owner_ref("org:team-1"));
    assert!(ids::valid_owner_ref(&"a".repeat(128)));
    assert!(!ids::valid_owner_ref(&"a".repeat(129)));
    for bad in ["", "a b", "a/b", "a@b", "é"] {
        assert!(!ids::valid_owner_ref(bad), "{bad:?}");
    }
    assert!(ids::valid_idempotency_key("ws_01JD2Q8V5X/usr_01JD2Q9A7M"));
    assert!(ids::valid_idempotency_key(&"~".repeat(255)));
    for bad in [
        String::new(),
        "a b".into(),
        "a\tb".into(),
        "é".into(),
        "a".repeat(256),
    ] {
        assert!(!ids::valid_idempotency_key(&bad), "{bad:?}");
    }
    for t in EVENT_TYPES {
        assert!(ids::valid_event_type(t), "{t}");
    }
    for bad in [
        "bucket",
        "bucket.",
        ".x",
        "bucket..created",
        "Bucket.created",
        "bucket.created2",
    ] {
        assert!(!ids::valid_event_type(bad), "{bad}");
    }
    assert_eq!(headers::ACTING_OWNER_REF, "Kofra-Acting-Owner-Ref");
    assert_eq!(headers::IDEMPOTENCY_KEY, "Idempotency-Key");
}

#[test]
fn positions_of_the_lists() {
    let positions = [
        NamePosition {
            name: "photos".into(),
        }
        .encode(),
        KeyPosition {
            created_ms: 1_763_800_300_000,
            id: KEY.into(),
        }
        .encode(),
        DayPosition {
            day: velmora_mgmt_types::position::Day::new(2026, 11, 21).unwrap(),
        }
        .encode(),
        EventPosition { epoch: 1, seq: 41 }.encode(),
    ];
    for p in positions {
        let q = List {
            after: Some(p.clone()),
            limit: 5,
        }
        .to_query();
        assert_eq!(List::parse(&q).unwrap().after, Some(p));
    }
    assert_eq!(query::DEFAULT_LIMIT, 100);
    assert_eq!(query::LIMITS, 1..=1000);
}

#[test]
fn the_code_table_literally() {
    use KofraMapping as K;
    use TenancyMapping as TM;
    let table: [(&str, u16, bool, KofraMapping, TenancyMapping); 43] = [
        ("bad_request", 400, false, K::Upstream, TM::RetryAndPage),
        (
            "grant_limits_not_served",
            400,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "jurisdiction_not_served",
            400,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "limits_not_served",
            400,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "rate_class_not_served",
            400,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "idempotency_key_required",
            400,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "invalid_position",
            400,
            false,
            K::InvalidCursor,
            TM::RetryAndPage,
        ),
        ("unauthenticated", 401, false, K::Upstream, TM::RetryAndPage),
        (
            "insufficient_scope",
            403,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "internal_key_refused",
            403,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "acting_principal_unknown",
            403,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "acting_principal_inactive",
            403,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "grant_not_held",
            403,
            false,
            K::GrantNotHeld,
            TM::RetryAndPage,
        ),
        ("not_found", 404, false, K::Upstream, TM::RetryAndPage),
        (
            "method_not_allowed",
            405,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "tenant_not_found",
            404,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "principal_not_found",
            404,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "bucket_not_found",
            404,
            false,
            K::BucketNotFound,
            TM::RetryAndPage,
        ),
        (
            "key_not_found",
            404,
            false,
            K::KeyNotFound,
            TM::RetryAndPage,
        ),
        (
            "bucket_already_exists",
            409,
            false,
            K::BucketAlreadyExists,
            TM::RetryAndPage,
        ),
        (
            "bucket_not_empty",
            409,
            false,
            K::BucketNotEmpty,
            TM::RetryAndPage,
        ),
        (
            "key_limit_reached",
            409,
            false,
            K::KeyLimitReached,
            TM::RetryAndPage,
        ),
        (
            "bucket_limit_reached",
            409,
            false,
            K::BucketLimitReached,
            TM::RetryAndPage,
        ),
        (
            "upload_limit_reached",
            409,
            false,
            K::UploadLimitReached,
            TM::RetryAndPage,
        ),
        (
            "grant_limit_reached",
            409,
            false,
            K::GrantLimitReached,
            TM::RetryAndPage,
        ),
        ("feed_reset", 409, false, K::FeedReset, TM::RetryAndPage),
        (
            "deletion_already_requested",
            409,
            false,
            K::DeletionAlreadyRequested,
            TM::RetryAndPage,
        ),
        (
            "deletion_not_requested",
            409,
            false,
            K::DeletionNotRequested,
            TM::RetryAndPage,
        ),
        (
            "deletion_final",
            409,
            false,
            K::DeletionFinal,
            TM::RetryAndPage,
        ),
        (
            "deletion_replayed",
            409,
            false,
            K::IdempotencyKeyReused,
            TM::RetryAndPage,
        ),
        (
            "tenant_read_only",
            409,
            false,
            K::AccountReadOnly,
            TM::RetryAndPage,
        ),
        (
            "tenant_unavailable",
            409,
            false,
            K::AccountUnavailable,
            TM::RetryAndPage,
        ),
        ("tenant_restoring", 409, true, K::Unavailable, TM::Retry),
        ("key_changed", 409, false, K::RereadKey, TM::RetryAndPage),
        (
            "principal_exists",
            409,
            false,
            K::Upstream,
            TM::RetryAndPage,
        ),
        (
            "actor_not_permitted",
            403,
            false,
            K::DeletionNotCancellable,
            TM::RetryAndPage,
        ),
        ("key_moved", 409, true, K::Unavailable, TM::Retry),
        ("external_ref_retired", 409, false, K::TenancyGone, TM::Gone),
        (
            "idempotency_key_in_use",
            409,
            true,
            K::IdempotencyKeyInUse,
            TM::Retry,
        ),
        (
            "idempotency_key_reused",
            422,
            false,
            K::IdempotencyKeyReused,
            TM::RetryAndPage,
        ),
        ("cap_reached", 429, true, K::Busy, TM::Retry),
        ("service_unavailable", 503, true, K::Unavailable, TM::Retry),
        ("internal_error", 500, false, K::Upstream, TM::RetryAndPage),
    ];
    for (i, (name, status, retry_after, kofra, tenancy)) in table.into_iter().enumerate() {
        let c = Code::ALL[i];
        assert_eq!(c.as_str(), name);
        assert_eq!(c.status(), status, "{name}");
        assert_eq!(c.retry_after(), retry_after, "{name}");
        assert_eq!(c.kofra(), kofra, "{name}");
        assert_eq!(c.tenancy(), tenancy, "{name}");
        assert_eq!(c.body().kofra(), kofra, "{name}");
        assert_eq!(c.body().tenancy(), tenancy, "{name}");
    }
    let unknown = ErrorBody {
        code: "rate_limited".into(),
    };
    assert_eq!(unknown.kofra(), K::Upstream);
    assert_eq!(unknown.tenancy(), TM::RetryAndPage);
}

#[test]
fn the_event_types_are_the_contracts() {
    assert_eq!(
        EVENT_TYPES,
        [
            "bucket.created",
            "bucket.deleted",
            "key.created",
            "key.updated",
            "key.disabled",
            "key.revoked",
            "principal.created",
            "principal.updated",
            "principal.revoked",
            "tenant.suspended",
            "tenant.resumed",
            "tenant.deletion_scheduled",
            "tenant.deletion_cancelled",
            "presign.write",
            "presign.read_hour",
            "presign.refused",
        ]
    );
}
