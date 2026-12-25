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
                        assert!(
                            (400..=499).contains(&resp.status) || resp.status == 501,
                            "{what}: {} {}",
                            resp.status,
                            resp.text()
                        );
                        assert!(!resp.text().contains("{\"code\""), "{what}");
                        assert!(resp.text().contains("<Error>"), "{what}: {}", resp.text());
                        sent += 1;
                    }
                }
            }
        }
    }
    assert_eq!(sent, 4 * 8 * 3 * 2 * 3);
    assert_eq!(rig.count("tenants"), tenants_before);
    assert_eq!(rig.count("buckets"), buckets_before);
    assert_eq!(rig.count("access_keys"), keys_before);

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
            grant_prefix_writes: false,
            presign: None,
            meter: None,
        };
        let got = admit(&plane, &hashes, req.into_request()).await;
        assert!(got.is_ok(), "{token}");
    }
}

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
    assert!((400..=499).contains(&marked.status), "{}", marked.status);
    assert!(!marked.text().contains("hello"));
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
    assert!((400..=499).contains(&marked.status), "{}", marked.status);
    assert!(!marked.text().contains("hello"));
}
