//! The NNTP TLS provider as the Worker builds it (wasm32): the hybrid
//! post-quantum group is offered first and works with the wasm RNG.
//!
//! Runs under `wasm-bindgen-test-runner` (Node), see the `rust-tls-pq-wasm`
//! CI job. Natively the same checks run as unit tests in `peer_tls` and
//! `x25519_mlkem768`.
#![cfg(all(
    target_arch = "wasm32",
    any(feature = "worker-pinned-tls", feature = "worker-socks5-tls")
))]

use rustls::NamedGroup;
use velmora::transports::peer_tls::nntp_crypto_provider;
use velmora::transports::x25519_mlkem768::X25519MLKEM768;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn x25519mlkem768_is_offered_first_and_x25519_stays() {
    let groups: Vec<NamedGroup> = nntp_crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(u16::from(groups[0]), 0x11ec);
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
}

#[wasm_bindgen_test]
fn the_hybrid_exchange_agrees_in_wasm() {
    let client = X25519MLKEM768.start().unwrap();
    assert_eq!(client.pub_key().len(), 1184 + 32);
    let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
    assert_eq!(server.pub_key.len(), 1088 + 32);
    let secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(secret.secret_bytes().len(), 64);
    assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
}
