//! The management plane is not reachable from the public side.
//!
//! The Worker hands a request to the management plane only when its
//! headers are [`Entry::Mgmt`] (`workers/s3-bridge/src/mgmt.rs`), which
//! only the named entrypoint `MgmtEntry` sets; the default entrypoint
//! deletes the marker (`test/entry.test.mjs`). Every other request goes to
//! the S3 handler. This test sends `/v1/...` and `/_admin/...` with a valid
//! management token of each class to every public host class, from the
//! edge and over a binding that names no entrypoint (as `SELF` or a
//! `STORAGE`-style binding does), with and without a forged marker, and
//! checks that each one is refused, never answered by the plane, and
//! changes nothing. The same token through the entry point is admitted.

mod service_support;

use service_support::*;
use sha2::{Digest, Sha256};
use velmora_bridge::config::{HostClass, S3Host};
use velmora_bridge::entry::{Entry, ENTRY_HEADER, MGMT};
use velmora_bridge::mgmt::gate::{admit, MgmtConfig, Plane, SWITCH};
use velmora_bridge::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::{Method, Secret, UnixMs};

const ADMIN: &str = "admin-token-fixture-admin-token-fixture";
const STANDARD: &str = "std-token-0123456789abcdef0123456789abcdef";
const CONFIRMED: &str = "conf-token-0123456789abcdef0123456789abcdef";
const CUSTOMER: &str = "s3.customer.test";

fn digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn mgmt_on() -> MgmtConfig {
    MgmtConfig::from_vars(|name| match name {
        SWITCH => Some("on".into()),
        STANDARD_HASHES => Some(digest(STANDARD)),
        CONFIRMED_HASHES => Some(digest(CONFIRMED)),
        _ => None,
    })
    .unwrap()
}

fn rig_two_hosts() -> Rig {
    let mut cfg = config(Vec::new());
    cfg.admin_token = Secret::new(ADMIN.to_string());
    cfg.s3_hosts = vec![S3Host {
        name: CUSTOMER.into(),
        class: HostClass::Customer,
    }];
    rig_with(NoNntp, cfg)
}

/// The headers the edge adds to a request from the Internet.
const EDGE: &[(&str, &str)] = &[
    ("cf-ray", "8f0000000000abcd-IAD"),
    ("cf-connecting-ip", "203.0.113.7"),
    ("x-forwarded-proto", "https"),
];

#[tokio::test(flavor = "current_thread")]
async fn v1_and_admin_with_a_valid_token_are_refused_on_every_public_path() {
    let rig = rig_two_hosts();
    let tenant = velmora_bridge::tenancy::create_tenant(
        &rig.bridge.catalog,
        &rig.bridge.safety,
        &rig.bridge.kek,
        "workspace-a",
        None,
        UnixMs(1),
    )
    .await
    .unwrap()
    .into_tenant()
    .id;
    let tenants_before = rig.count("tenants");
    let buckets_before = rig.count("buckets");
    let keys_before = rig.count("access_keys");
    let targets = [
        "/v1/tenants".to_string(),
        format!("/v1/tenants/{tenant}"),
        format!("/v1/tenants/{tenant}/buckets"),
        format!("/v1/tenants/{tenant}/keys"),
        format!("/v1/tenants/{tenant}/objects/presign"),
        "/_admin/keys".to_string(),
        "/_admin/buckets".to_string(),
        "/_admin/tenants".to_string(),
    ];
    // Every host the S3 surface answers on, a virtual-hosted name under
    // one, and a host it does not know (a workers.dev name or a stray
    // route both land here).
    let hosts = [
        HOST,
        CUSTOMER,
        "bkt-hosts.s3.test",
        "velmora-s3.example.workers.dev",
    ];
    let mut sent = 0;
    for host in hosts {
        for target in &targets {
            for method in [Method::Get, Method::Post, Method::Delete] {
                for token in [STANDARD, CONFIRMED] {
                    // From the edge with and without a forged marker, and
                    // over a binding that names no entrypoint (the default
                    // entrypoint has deleted any marker by then).
                    for (edge, forged) in [(true, false), (true, true), (false, false)] {
                        let mut headers = vec![
                            ("host".to_string(), host.to_string()),
                            ("authorization".to_string(), format!("Bearer {token}")),
                            (
                                "kofra-acting-owner-ref".to_string(),
                                "usr_01JD2Q9A7M".to_string(),
                            ),
                            ("content-type".to_string(), "application/json".to_string()),
                        ];
                        if edge {
                            headers
                                .extend(EDGE.iter().map(|(n, v)| (n.to_string(), v.to_string())));
                        }
                        if forged {
                            headers.push((ENTRY_HEADER.to_string(), MGMT.to_string()));
                        }
                        // The Worker's test: only `Entry::Mgmt` reaches the plane.
                        assert_ne!(Entry::of(&headers), Entry::Mgmt, "{host} {target}");
                        let body = if method == Method::Post {
                            br#"{"external_ref":"workspace-b"}"#.to_vec()
                        } else {
                            Vec::new()
                        };
                        let resp = rig
                            .send(Req {
                                method: method.clone(),
                                target: target.clone(),
                                headers,
                                body,
                            })
                            .await;
                        let what = format!("{method:?} {host}{target} edge={edge} forged={forged}");
                        // A refusal: 4xx, or `501 NotImplemented` for a
                        // POST that names no S3 operation.
                        assert!(
                            (400..500).contains(&resp.status) || resp.status == 501,
                            "{what}: {} {}",
                            resp.status,
                            resp.text()
                        );
                        // An S3 error document, never an answer of the plane.
                        assert!(!resp.text().contains("{\"code\""), "{what}");
                        assert!(resp.text().contains("<Error>"), "{what}: {}", resp.text());
                        sent += 1;
                    }
                }
            }
        }
    }
    assert_eq!(sent, 4 * 8 * 3 * 2 * 3);
    // Nothing was created or changed.
    assert_eq!(rig.count("tenants"), tenants_before);
    assert_eq!(rig.count("buckets"), buckets_before);
    assert_eq!(rig.count("access_keys"), keys_before);

    // The same tokens through the management entry point are admitted:
    // the refusals above are the public path's, not a bad token's.
    for token in [STANDARD, CONFIRMED] {
        let headers = vec![
            ("host".to_string(), "mgmt.internal".to_string()),
            (ENTRY_HEADER.to_string(), MGMT.to_string()),
            ("authorization".to_string(), format!("Bearer {token}")),
        ];
        assert_eq!(Entry::of(&headers), Entry::Mgmt);
        let req = Req {
            method: Method::Get,
            target: format!("/v1/tenants/{tenant}"),
            headers,
            body: Vec::new(),
        };
        let MgmtConfig::On(hashes) = mgmt_on() else {
            unreachable!()
        };
        let plane = Plane {
            catalog: &rig.bridge.catalog,
            safety: &rig.bridge.safety,
            maintenance: rig.bridge.cfg.maintenance,
            presign: None,
            meter: None,
        };
        let got = admit(&plane, &hashes, req.into_request()).await;
        assert!(got.is_ok(), "{token}");
    }
}

/// A marker that names the plane admits no access key, should a request
/// carrying it ever reach the S3 handler: a request validly signed with
/// the marker is refused, and nothing of the object is served.
#[tokio::test(flavor = "current_thread")]
async fn a_signed_s3_request_with_the_marker_admits_no_key() {
    let rig = rig_two_hosts();
    let (_, signer) = rig.standard("bkt-mgmt").await;
    rig.put(&signer, "bkt-mgmt", "a.txt", b"hello")
        .await
        .expect(200);
    let ok = rig
        .call(
            &signer,
            Method::Get,
            &path("bkt-mgmt", "a.txt"),
            &[],
            &[],
            b"",
        )
        .await;
    ok.expect(200);
    let marked = rig
        .call(
            &signer,
            Method::Get,
            &path("bkt-mgmt", "a.txt"),
            &[],
            &[(ENTRY_HEADER, MGMT)],
            b"",
        )
        .await;
    assert!((400..500).contains(&marked.status), "{}", marked.status);
    assert!(!marked.text().contains("hello"));
    // From the edge too.
    let marked = rig
        .call(
            &signer,
            Method::Get,
            &path("bkt-mgmt", "a.txt"),
            &[],
            &[(ENTRY_HEADER, MGMT), ("cf-ray", "8f0000000000abcd-IAD")],
            b"",
        )
        .await;
    assert!((400..500).contains(&marked.status), "{}", marked.status);
    assert!(!marked.text().contains("hello"));
}
