//! X25519MLKEM768 (TLS group 0x11EC): the hybrid post-quantum key exchange
//! of draft-ietf-tls-ecdhe-mlkem, the one browsers and servers deploy.
//!
//! ML-KEM-768 (FIPS 203, the pure-Rust RustCrypto `ml-kem`) runs beside
//! ring's X25519, and both halves are concatenated with ML-KEM first:
//! client share `ek (1184) || x25519 (32)`, server share
//! `ciphertext (1088) || x25519 (32)`, secret `ml-kem (32) || x25519 (32)`.
//! Neither half needs aws-lc-rs, so the same group runs natively and in
//! wasm32 (Workers). Randomness comes from ring's `SystemRandom`, the
//! source the rest of the TLS stack already uses on both targets.
//!
//! The client also offers its X25519 half as a plain X25519 share
//! (`hybrid_component`), so a classic-only server completes in one round
//! trip without a HelloRetryRequest.

use ml_kem::array::Array;
use ml_kem::{ml_kem_768, Decapsulate, KeyExport};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

/// The hybrid group, for `CryptoProvider::kx_groups`.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

/// Fills the caller's buffer in place, so the secret randomness (the
/// ML-KEM seed or `m`) lives only where the caller wipes it.
fn fill_random(out: &mut [u8]) -> Result<(), Error> {
    SystemRandom::new()
        .fill(out)
        .map_err(|_| Error::FailedToGetRandomBytes)
}

/// `ml-kem secret || x25519 secret`; wipes the caller's ML-KEM secret.
fn combine(pq_secret: &mut ml_kem::SharedKey, classical: &[u8]) -> SharedSecret {
    let secret = SharedSecret::from([pq_secret.as_slice(), classical].concat());
    pq_secret.as_mut_slice().zeroize();
    secret
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = x25519().start()?;
        let mut seed = ml_kem::Seed::default();
        fill_random(&mut seed)?;
        // `from_seed` takes the seed by value; the key it builds keeps and
        // wipes that copy, and the buffer here is wiped at once.
        let dk = ml_kem_768::DecapsulationKey::from_seed(seed);
        seed.as_mut_slice().zeroize();
        let pub_key = [
            dk.encapsulation_key().to_bytes().as_slice(),
            classical.pub_key(),
        ]
        .concat();
        Ok(Box::new(Active {
            classical,
            dk,
            pub_key,
        }))
    }

    /// The server side: encapsulate to the client's ML-KEM key and answer
    /// its X25519 share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != EK_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ek, classical_share) = client_share.split_at(EK_LEN);
        let ek = Array::try_from(ek).map_err(|_| INVALID_KEY_SHARE)?;
        let ek = ml_kem_768::EncapsulationKey::new(&ek).map_err(|_| INVALID_KEY_SHARE)?;
        let classical = x25519().start_and_complete(classical_share)?;
        let mut m = ml_kem::B32::default();
        fill_random(&mut m)?;
        let (ct, mut pq_secret) = ek.encapsulate_deterministic(&m);
        m.as_mut_slice().zeroize();
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: [ct.as_slice(), &classical.pub_key].concat(),
            secret: combine(&mut pq_secret, classical.secret.secret_bytes()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    dk: ml_kem_768::DecapsulationKey,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != CT_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ct, classical_share) = server_share.split_at(CT_LEN);
        let ct = ml_kem_768::Ciphertext::try_from(ct).map_err(|_| INVALID_KEY_SHARE)?;
        // X25519 first: a bad classic share fails before any ML-KEM secret
        // exists.
        let Active { classical, dk, .. } = *self;
        let classical = classical.complete(classical_share)?;
        let mut pq_secret = dk.decapsulate(&ct);
        Ok(combine(&mut pq_secret, classical.secret_bytes()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        server_share: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(server_share)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ends_derive_the_same_64_byte_secret() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), EK_LEN + X25519_LEN);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), CT_LEN + X25519_LEN);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes().len(), 64);
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn the_x25519_half_is_the_offered_classic_share() {
        let client = X25519MLKEM768.start().unwrap();
        let (group, share) = client.hybrid_component().unwrap();
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(share, &client.pub_key()[EK_LEN..]);
        // A classic-only server answers that share with plain X25519.
        let server = x25519().start_and_complete(share).unwrap();
        let secret = client.complete_hybrid_component(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn malformed_shares_are_refused() {
        let client = X25519MLKEM768.start().unwrap();
        let share = client.pub_key().to_vec();
        for bad in [&share[..EK_LEN], &share[1..], &[][..]] {
            assert!(X25519MLKEM768.start_and_complete(bad).is_err());
        }
        assert!(client.complete(&[0; CT_LEN]).is_err());
        // An ML-KEM key whose coefficients are out of range fails the FIPS
        // 203 modulus check.
        let mut bad_ek = share.clone();
        bad_ek[..EK_LEN].fill(0xff);
        assert!(X25519MLKEM768.start_and_complete(&bad_ek).is_err());
    }

    #[test]
    fn tampered_ciphertext_gives_a_different_secret() {
        let client = X25519MLKEM768.start().unwrap();
        let mut server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        server.pub_key[0] ^= 1;
        // ML-KEM's implicit rejection: no error, but no agreement either.
        let secret = client.complete(&server.pub_key).unwrap();
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
    }
}
