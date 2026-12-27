//! **Concurrency.** PostgreSQL runs a batch at READ COMMITTED. The first
//! statement inserts the row (`ON CONFLICT (scope_sha256) DO UPDATE … WHERE`
//! the old row has expired). A second attempt of the same scope waits on the
//! first's uncommitted key; once that commits, its upsert changes nothing,
//! and the next statement, a guard on its own `rid`, sees the winner's row
//! and fails the batch. On SQLite a batch is one transaction on the single
//! connection the catalogue holds, so batches never interleave and the
//! second batch simply finds the committed row.

use sha2::{Digest, Sha256};
use velmora::rng::{FillRandom, SystemRng};

use crate::ports::Catalog;
use crate::types::{BridgeError, Result};

pub const RETENTION_MS: i64 = 24 * 60 * 60 * 1000;

pub const MAX_STORED_ANSWER_BYTES: usize = 16 * 1024;

pub const SWEEP_LIMIT: u32 = 16;

pub const MAX_SWEEP: u32 = 64;

const SCOPE_DOMAIN: &[u8] = b"velmora/mgmt-idem-scope/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope([u8; 32]);

impl Scope {
    pub fn new(tenant: &str, principal: Option<&str>, key_hash: &[u8; 32]) -> Scope {
        let mut marker = Vec::with_capacity(1 + principal.map_or(0, str::len));
        match principal {
            None => marker.push(0),
            Some(id) => {
                marker.push(1);
                marker.extend_from_slice(id.as_bytes());
            }
        }
        let mut h = Sha256::new();
        for field in [SCOPE_DOMAIN, tenant.as_bytes(), &marker, key_hash] {
            h.update((field.len() as u64).to_be_bytes());
            h.update(field);
        }
        Scope(h.finalize().into())
    }

    pub fn hex(&self) -> String {
        hex(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rid([u8; 16]);

impl Rid {
    pub fn random() -> Result<Rid> {
        let mut raw = [0u8; 16];
        SystemRng
            .fill_bytes(&mut raw)
            .map_err(|_| BridgeError::Crypto("rng"))?;
        Ok(Rid(raw))
    }

    #[doc(hidden)]
    pub fn from_bytes(raw: [u8; 16]) -> Rid {
        Rid(raw)
    }

    pub fn hex(&self) -> String {
        hex(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAnswer {
    status: u16,
    body: String,
}

impl StoredAnswer {
    pub fn new(status: u16, body: impl AsRef<str>) -> Result<StoredAnswer> {
        if !(200..=299).contains(&status) {
            return Err(BridgeError::Invalid("a stored answer is a 2xx answer"));
        }
        let Unique(value) = serde_json::from_str(body.as_ref())
            .map_err(|_| BridgeError::Invalid("a stored answer is JSON, each field once"))?;
        if holds_secret(&value) {
            return Err(BridgeError::Invalid("a stored answer never holds a secret"));
        }
        let body = serde_json::to_string(&value)
            .map_err(|_| BridgeError::Invalid("a stored answer is JSON"))?;
        if body.len() > MAX_STORED_ANSWER_BYTES {
            return Err(BridgeError::Invalid("a stored answer is at most 16 KiB"));
        }
        Ok(StoredAnswer { status, body })
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn body(&self) -> &str {
        &self.body
    }
}

#[expect(clippy::disallowed_types)]
struct Unique(serde_json::Value);

impl<'de> serde::Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(UniqueVisitor).map(Unique)
    }
}

struct UniqueVisitor;

impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
    #[expect(clippy::disallowed_types)]
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON in which no object names a field twice")
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| E::custom("a number JSON cannot hold"))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
        Ok(v.into())
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Unique(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(serde_json::Value::Array(items))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some((name, Unique(v))) = map.next_entry::<String, Unique>()? {
            if out.insert(name, v).is_some() {
                return Err(serde::de::Error::custom("a field named twice"));
            }
        }
        Ok(serde_json::Value::Object(out))
    }
}

#[expect(clippy::disallowed_types)]
fn holds_secret(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(name, v)| (name == "secret_access_key" && !v.is_null()) || holds_secret(v)),
        serde_json::Value::Array(items) => items.iter().any(holds_secret),
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdemRow {
    pub fingerprint: [u8; 32],
    pub answer: StoredAnswer,
}

#[derive(Clone, Debug)]
pub struct Once {
    pub scope: Scope,
    pub fingerprint: [u8; 32],
    pub rid: Rid,
    pub answer: StoredAnswer,
}

pub struct Effect(pub(crate) Vec<(&'static str, Vec<crate::ports::SqlValue>)>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnceOutcome {
    Applied,
    Replay(StoredAnswer),
    Reused,
    Refused,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admit {
    Fresh(Rid),
    Replay(StoredAnswer),
    Reused,
}

pub async fn admit<C: Catalog>(
    catalog: &C,
    scope: &Scope,
    fingerprint: &[u8; 32],
) -> Result<Admit> {
    Ok(match catalog.idem_find(scope).await? {
        None => Admit::Fresh(Rid::random()?),
        Some(row) if row.fingerprint == *fingerprint => Admit::Replay(row.answer),
        Some(_) => Admit::Reused,
    })
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0xf)] as char);
    }
    s
}

pub(crate) fn unhex32(s: &str) -> Option<[u8; 32]> {
    let raw = s.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (digit(raw[2 * i])? << 4) | digit(raw[2 * i + 1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_is_fixed() {
        // A change here orphans every stored row: it is a format change.
        // Computed independently: SHA-256 of the length-prefixed fields.
        let key = [7u8; 32];
        assert_eq!(
            Scope::new("t_1a2b3c4d5e6f7a8b", None, &key).hex(),
            "6d407f8b63236c06c1051cf29a71ab28867d2383a3592f4704d59c664afa57a5"
        );
    }

    #[test]
    fn every_scope_field_binds_the_scope() {
        let key = [7u8; 32];
        let base = Scope::new("t_1a2b3c4d5e6f7a8b", None, &key);
        for other in [
            Scope::new("t_1a2b3c4d5e6f7a8c", None, &key),
            Scope::new("t_1a2b3c4d5e6f7a8b", Some(""), &key),
            Scope::new("t_1a2b3c4d5e6f7a8b", Some("p_1"), &key),
            Scope::new("t_1a2b3c4d5e6f7a8b", None, &[8u8; 32]),
        ] {
            assert_ne!(other, base);
        }
    }

    #[test]
    fn a_stored_answer_is_a_small_2xx_json_without_a_secret() {
        assert!(StoredAnswer::new(201, r#"{"id":"b_1"}"#).is_ok());
        assert!(StoredAnswer::new(200, r#"{"id":"k_1","secret_access_key":null}"#).is_ok());
        for (status, body) in [
            (199, "{}".to_string()),
            (300, "{}".to_string()),
            (409, "{}".to_string()),
            (200, "not json".to_string()),
            (200, r#"{"secret_access_key":"s"}"#.to_string()),
            (200, r#"{"key":{"secret_access_key":"s"}}"#.to_string()),
            (200, r#"[{"secret_access_key":1}]"#.to_string()),
            (
                200,
                r#"{"secret_access_key":"LIVE","secret_access_key":null}"#.to_string(),
            ),
            (
                200,
                r#"{"key":{"secret_access_key":"LIVE","secret_access_key":null}}"#.to_string(),
            ),
            (
                200,
                format!(r#"{{"x":"{}"}}"#, "a".repeat(MAX_STORED_ANSWER_BYTES)),
            ),
        ] {
            assert!(StoredAnswer::new(status, body.clone()).is_err(), "{body}");
        }
        let edge = format!(
            r#"{{"x":"{}"}}"#,
            "a".repeat(MAX_STORED_ANSWER_BYTES - r#"{"x":""}"#.len())
        );
        assert_eq!(edge.len(), MAX_STORED_ANSWER_BYTES);
        assert!(StoredAnswer::new(200, edge).is_ok());
        let spaced = format!("{{\"x\":{}1}}", " ".repeat(MAX_STORED_ANSWER_BYTES));
        assert_eq!(StoredAnswer::new(200, spaced).unwrap().body(), r#"{"x":1}"#);
    }

    #[test]
    fn a_stored_answer_keeps_exactly_the_bytes_it_checked() {
        assert!(StoredAnswer::new(200, r#"{"id":"k","id":"k"}"#).is_err());
        assert!(StoredAnswer::new(200, r#"[{"a":{"b":1,"b":1}}]"#).is_err());
        let a = StoredAnswer::new(
            200,
            "{ \"id\" : \"k\",\n \"secret_access_key\" : null, \"n\": [1, 2.5, true] }",
        )
        .unwrap();
        #[expect(clippy::disallowed_types)]
        let value: serde_json::Value = serde_json::from_str(a.body()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"id": "k", "secret_access_key": null, "n": [1, 2.5, true]})
        );
        assert!(!a.body().contains(' '));
        assert_eq!(StoredAnswer::new(200, a.body()).unwrap(), a);
    }

    #[test]
    fn hex_round_trips() {
        let raw = [0xa5u8; 32];
        assert_eq!(unhex32(&hex(&raw)), Some(raw));
        assert_eq!(unhex32(&"A".repeat(64)), None);
        assert_eq!(unhex32(&"a".repeat(63)), None);
        assert_ne!(Rid::random().unwrap(), Rid::random().unwrap());
        assert_eq!(Rid::from_bytes([1; 16]).hex(), "01".repeat(16));
    }
}
