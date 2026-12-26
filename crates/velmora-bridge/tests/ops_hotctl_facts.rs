mod service_support;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use serde_json::Value;
use service_support::*;
use velmora_bridge::config::{GcMode, HotCtlConfig, HotCtlMode};
use velmora_bridge::hotctl::{self, Counters, Inputs, Params, Reason, Signals, State, Step};
use velmora_bridge::types::{HotShape, UnixMs};
use velmora_bridge::{Catalog, Method};

const GIB: u64 = 1 << 30;
const HOUR_MS: i64 = 3_600_000;

fn facts_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../workers/s3-bridge/ops/FACTS.generated.md")
}

fn wrangler_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../workers/s3-bridge/wrangler.toml")
}

fn load_hotctl_contract() -> Value {
    let text = std::fs::read_to_string(facts_path()).expect("read ops/FACTS.generated.md");
    let marker = "```json hotctl-contract\n";
    let start = text
        .find(marker)
        .expect("missing hotctl-contract block in FACTS.generated.md")
        + marker.len();
    let end = text[start..]
        .find("\n```")
        .expect("unterminated hotctl-contract block");
    serde_json::from_str(&text[start..start + end]).expect("parse hotctl-contract JSON")
}

fn shadow_params() -> Params {
    Params {
        fixed_cap: 100 * GIB,
        config: HotCtlConfig {
            mode: HotCtlMode::Shadow,
            min_bytes: 10 * GIB,
            max_bytes: Some(100 * GIB),
            ..HotCtlConfig::default()
        },
    }
}

async fn admin_status(rig: &Rig) -> Value {
    let token = rig.bridge.cfg.admin_token.expose().to_string();
    let resp = rig
        .send(Req {
            method: Method::Get,
            target: "/_admin/status".to_string(),
            headers: vec![
                ("host".to_string(), HOST.to_string()),
                ("authorization".to_string(), format!("Bearer {token}")),
            ],
            body: Vec::new(),
        })
        .await;
    assert_eq!(resp.status, 200);
    serde_json::from_slice(&resp.body).expect("parse /_admin/status")
}

#[test]
fn first_ever_shadow_decision_matches_generated_contract() {
    let contract = load_hotctl_contract();
    let p = shadow_params();
    let now = UnixMs(1_700_000_000_000);
    let shape = HotShape {
        evictable_bytes: 100 * GIB,
        never_read_bytes: 0,
        oldest_read_at: Some(UnixMs(now.0 - 24 * HOUR_MS)),
    };
    let d = hotctl::decide(
        Inputs {
            now,
            signals: Some(Signals {
                shape,
                counters: Counters::NONE,
            }),
        },
        &State::default(),
        &p,
    );

    let first = &contract["first_ever_shadow"];
    assert_eq!(d.reason.as_str(), first["reason"].as_str().unwrap());
    assert_eq!(d.step.as_str(), first["step"].as_str().unwrap());
    assert_eq!(p.fixed_cap, first["cap_after"].as_u64().unwrap());
    assert!(d.next.sample.is_some());
}

#[test]
fn return_from_fixed_to_shadow_fails_the_505_hold_err_claim() {
    // Reproduces PR #505: after steady shadow traffic and a 72h fixed gap,
    // returning to shadow keeps the stored sample and emits idle/shrink, not hold_err.
    let contract = load_hotctl_contract();
    let p = shadow_params();
    let mut now = UnixMs(1_700_000_000_000);
    let mut counters = Counters::NONE;
    let mut state = State::default();

    let shape_at = |t: UnixMs| HotShape {
        evictable_bytes: 100 * GIB,
        never_read_bytes: 0,
        oldest_read_at: Some(UnixMs(t.0 - 24 * HOUR_MS)),
    };

    let mut d = hotctl::decide(
        Inputs {
            now,
            signals: Some(Signals {
                shape: shape_at(now),
                counters,
            }),
        },
        &state,
        &p,
    );
    assert_eq!(d.reason, Reason::HoldErr);
    state = d.next;

    let hit_per_hour = (300u64 * 96 / 100) * hotctl::EXTENT_BYTES / 24;
    let miss_per_hour = (300u64 * 4 / 100) * hotctl::EXTENT_BYTES / 24;
    for _ in 0..48 {
        now = UnixMs(now.0 + HOUR_MS);
        counters.hit += hit_per_hour;
        counters.miss[3] += miss_per_hour;
        d = hotctl::decide(
            Inputs {
                now,
                signals: Some(Signals {
                    shape: shape_at(now),
                    counters,
                }),
            },
            &state,
            &p,
        );
        state = d.next;
    }

    let fixed_p = Params {
        config: HotCtlConfig {
            mode: HotCtlMode::Fixed,
            ..p.config
        },
        ..p
    };
    let fixed_d = hotctl::decide(
        Inputs {
            now: UnixMs(now.0 + 36 * HOUR_MS),
            signals: Some(Signals {
                shape: shape_at(UnixMs(now.0 + 36 * HOUR_MS)),
                counters,
            }),
        },
        &state,
        &fixed_p,
    );
    assert_eq!(fixed_d.next, state);
    assert!(contract["fixed_preserves_meta_sample"].as_bool().unwrap());

    now = UnixMs(now.0 + 72 * HOUR_MS);
    let after = hotctl::decide(
        Inputs {
            now,
            signals: Some(Signals {
                shape: shape_at(now),
                counters,
            }),
        },
        &state,
        &p,
    );

    let expected = &contract["return_from_fixed_after_72h_300_rpd"];
    assert_ne!(after.reason, Reason::HoldErr);
    assert_eq!(after.reason.as_str(), expected["reason"].as_str().unwrap());
    assert_eq!(after.step.as_str(), expected["step"].as_str().unwrap());
    assert_eq!(after.target, expected["target"].as_u64().unwrap());
    assert_eq!(p.fixed_cap, expected["cap_after"].as_u64().unwrap());
}

#[test]
fn failed_counter_flush_produces_hold_unsure_matching_contract() {
    let contract = load_hotctl_contract();
    let p = shadow_params();
    let now = UnixMs(1_700_000_000_000);
    let shape = HotShape {
        evictable_bytes: 100 * GIB,
        never_read_bytes: 0,
        oldest_read_at: Some(UnixMs(now.0 - 24 * HOUR_MS)),
    };
    let base = hotctl::decide(
        Inputs {
            now,
            signals: Some(Signals {
                shape,
                counters: Counters::NONE,
            }),
        },
        &State::default(),
        &p,
    );
    let mut next_counters = Counters::NONE;
    next_counters.unsure = 1;
    let unsure = hotctl::decide(
        Inputs {
            now: UnixMs(now.0 + HOUR_MS),
            signals: Some(Signals {
                shape,
                counters: next_counters,
            }),
        },
        &base.next,
        &p,
    );
    assert_eq!(
        unsure.reason.as_str(),
        contract["failed_flush_next_reason"].as_str().unwrap()
    );
    assert_eq!(unsure.step, Step::Hold);
}

#[tokio::test(flavor = "current_thread")]
async fn bridge_fixed_mode_preserves_meta_and_held_copies_count_as_hits() {
    let contract = load_hotctl_contract();
    let mut cfg = config(Vec::new());
    cfg.gc_mode = GcMode::Off;
    cfg.hot_cap_bytes = 100 * GIB;
    cfg.hot_ctl.mode = HotCtlMode::Shadow;
    cfg.hot_ctl.min_bytes = 10 * GIB;
    cfg.hot_ctl.max_bytes = Some(100 * GIB);
    cfg.safety_min_age_secs = contract["prod_safety_min_age_secs"].as_u64().unwrap() as u32;

    let mut rig = rig_with_selected(NoNntp, cfg);
    rig.bridge
        .catalog
        .set_evict_rule_seen(&rig.bridge.rule_fingerprint())
        .await
        .unwrap();
    let (bucket, signer) = rig.standard("hot-contract").await;

    let put = rig
        .call(
            &signer,
            Method::Put,
            &format!("/{}/obj", bucket.name),
            &[],
            &[],
            &vec![b'a'; 1024],
        )
        .await;
    assert_eq!(put.status, 200);

    // First shadow dispatch records baseline sample (hold_err) and 0 evictable bytes.
    rig.bridge
        .clock
        .advance_ms(velmora_bridge::jobs::EVICT_CHECK_SECS as i64 * 1000 + 1);
    rig.bridge.dispatch().await.unwrap();
    let st_before = admin_status(&rig).await;
    assert_eq!(st_before["hot"]["evictable_bytes"], 0);
    assert!(st_before["hot"]["pinned_bytes"].as_u64().unwrap() > 0);
    assert!(!contract["held_safety_copies_in_evictable_bytes"]
        .as_bool()
        .unwrap());

    // Read the held safety copy in shadow mode with a background flush spawner.
    let _ = velmora_bridge::testkit::take_hot_counters();
    let tasks = Rc::new(RefCell::new(Vec::new()));
    let spawner: velmora_bridge::ingress::Spawner = {
        let tasks = Rc::clone(&tasks);
        Rc::new(move |task| tasks.borrow_mut().push(task))
    };
    let req = signer
        .sign(
            rig.now(),
            Method::Get,
            &format!("/{}/obj", bucket.name),
            &[],
            &[],
            Vec::new(),
        )
        .into_request();
    let resp = Rc::clone(&rig.bridge)
        .handle_observed_with_background(req, &mut Default::default(), Some(spawner))
        .await;
    Resp::collect(resp).await.expect(200);
    let queued: Vec<_> = tasks.borrow_mut().drain(..).collect();
    for task in queued {
        task.await;
    }
    let pending = velmora_bridge::testkit::take_hot_counters();
    if pending.hit > 0 {
        rig.bridge.catalog.hot_counters_add(&pending).await.unwrap();
    }
    let stored_hit = rig
        .bridge
        .catalog
        .hot_ctl_load(&[hotctl::HIT_KEY])
        .await
        .unwrap()[0]
        .unwrap_or(0);
    assert!(
        stored_hit > 0,
        "held safety copy read did not increment hotc_hit"
    );
    assert!(contract["held_safety_copies_counted_as_hits"]
        .as_bool()
        .unwrap());

    let sample_before = rig
        .bridge
        .catalog
        .hot_ctl_load(&["hot_ctl_sample_at"])
        .await
        .unwrap();
    assert!(sample_before[0].is_some());

    // Switch to fixed mode and dispatch after 72h: stored sample stays untouched.
    rig.bridge.clock.advance_ms(72 * HOUR_MS);
    Rc::get_mut(&mut rig.bridge)
        .expect("unique bridge")
        .cfg
        .hot_ctl
        .mode = HotCtlMode::Fixed;
    rig.bridge.dispatch().await.unwrap();
    let sample_after_fixed = rig
        .bridge
        .catalog
        .hot_ctl_load(&["hot_ctl_sample_at"])
        .await
        .unwrap();
    assert_eq!(sample_after_fixed, sample_before);

    // Switch back to shadow: first dispatch does not emit hold_err.
    Rc::get_mut(&mut rig.bridge)
        .expect("unique bridge")
        .cfg
        .hot_ctl
        .mode = HotCtlMode::Shadow;
    rig.bridge
        .clock
        .advance_ms(velmora_bridge::jobs::EVICT_CHECK_SECS as i64 * 1000 + 1);
    rig.bridge.dispatch().await.unwrap();
    let st_after = admin_status(&rig).await;
    assert_ne!(st_after["hot"]["ctl"]["reason"].as_str(), Some("hold_err"));
}

#[test]
fn wrangler_safety_min_age_and_observability_match_generated_facts() {
    let contract = load_hotctl_contract();
    let wrangler = std::fs::read_to_string(wrangler_path()).expect("read wrangler.toml");
    let expected_age = format!(
        "SAFETY_MIN_AGE_SECS = \"{}\"",
        contract["prod_safety_min_age_secs"].as_u64().unwrap()
    );
    assert!(
        wrangler.contains(&expected_age),
        "wrangler.toml does not contain {expected_age}"
    );
    let expected_logs = format!(
        "[observability.logs]\nenabled = {}",
        contract["observability_logs_enabled"].as_bool().unwrap()
    );
    assert!(
        wrangler.contains(&expected_logs),
        "wrangler.toml does not contain {expected_logs}"
    );
}
