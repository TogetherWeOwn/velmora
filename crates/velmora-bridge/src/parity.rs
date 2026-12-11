use sha2::{Digest, Sha256};
use velmora::article::{obfuscate_article, render_obfuscated_headers};
use velmora::rng::FillRandom;
use velmora::rs::{shard_len, MAX_PARITY_ROW, MAX_PARITY_SHARDS};

use crate::articles::article_spans;
use crate::plan::{check_digest, put_groups, Reader, SeedRng, CHECK_LEN, SEED_LEN};
use crate::types::{ArticleRow, ArticleState, BridgeError, ExtentId, Result};

pub const TAG: u8 = 1;
pub const KIND_IN_EXTENT: u8 = 0;
pub const FIRST_REV: u16 = 1;

pub(crate) const ERR_PARITY: BridgeError = BridgeError::Invalid("parity addendum");

/// How many parity articles a new extent of `k` data articles gets: one
/// per six data articles, rounded up, and at least one.
///
/// Only the writer of a new addendum asks. What an extent has is in its
/// addendum.
pub fn parity_count(k: usize) -> usize {
    k.div_ceil(6).max(1)
}

pub fn new_rows(k: usize) -> Vec<u16> {
    (0..parity_count(k))
        .map_while(|row| u16::try_from(row).ok())
        .collect()
}

pub fn stripe_of(cipher_size: u64) -> Option<(u16, u32)> {
    let spans = article_spans(cipher_size);
    let k = u16::try_from(spans.len()).ok()?;
    let lens = spans.iter().map(|s| usize::try_from(s.len).ok());
    let len = shard_len(lens.collect::<Option<Vec<usize>>>()?)?;
    Some((k, u32::try_from(len).ok()?))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityPlan {
    pub rev: u16,
    pub shard_len: u32,
    pub rows: Vec<u16>,
    pub articles: Vec<ArticleRow>,
}

const STREAM_LABEL: &[u8; 23] = b"velmora parity plan, v1";

fn derive(
    seed: &[u8; SEED_LEN],
    planned_secs: i64,
    groups: &[&str],
    extent: &ExtentId,
    cipher_size: u64,
    (k, len): (u16, u32),
    rows: &[(u16, [u8; 32])],
) -> Result<Vec<ArticleRow>> {
    let mut out = Vec::with_capacity(rows.len());
    for ((slot, idx), (row, hash)) in (0u64..).zip(u32::from(k)..).zip(rows) {
        let mut rng = SeedRng::labelled(STREAM_LABEL, seed, u32::from(*row));
        let meta = obfuscate_article(&mut rng, planned_secs, groups).map_err(|_| ERR_PARITY)?;
        let headers = render_obfuscated_headers(&meta).map_err(|_| ERR_PARITY)?;
        let cipher_offset = slot
            .checked_mul(u64::from(len))
            .and_then(|at| at.checked_add(cipher_size))
            .ok_or(ERR_PARITY)?;
        out.push(ArticleRow {
            extent_id: extent.clone(),
            idx,
            message_id: meta.message_id,
            newsgroup: meta.newsgroup,
            headers,
            cipher_offset,
            cipher_len: u64::from(len),
            payload_sha256: *hash,
            yenc_name: Some(meta.yenc_name),
            state: ArticleState::Planned,
            provider_id: None,
            posted_at: None,
            reposted_at: None,
        });
    }
    Ok(out)
}

fn check_of(
    extent: &ExtentId,
    plan_check: &[u8; CHECK_LEN],
    rev: u16,
    (k, len): (u16, u32),
    rows: &[(u16, [u8; 32])],
    articles: &[ArticleRow],
) -> [u8; CHECK_LEN] {
    let mut h = Sha256::new();
    h.update(b"velmora parity addendum v1 check");
    let mut field = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    };
    field(extent.as_str().as_bytes());
    field(plan_check);
    field(&rev.to_be_bytes());
    field(&k.to_be_bytes());
    field(&len.to_be_bytes());
    for ((row, _), a) in rows.iter().zip(articles) {
        field(&row.to_be_bytes());
        field(a.message_id.as_bytes());
        field(a.newsgroup.as_bytes());
        field(&a.headers);
        field(a.yenc_name.as_deref().unwrap_or("").as_bytes());
        field(&a.payload_sha256);
        field(&a.cipher_len.to_be_bytes());
    }
    let full: [u8; 32] = h.finalize().into();
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(&full[..CHECK_LEN]);
    out
}

fn check_rows(rows: &[(u16, [u8; 32])]) -> Result<()> {
    let twice = |at: usize, row: u16| rows[..at].iter().any(|(other, _)| *other == row);
    let bad = rows
        .iter()
        .enumerate()
        .any(|(at, (row, _))| *row > MAX_PARITY_ROW || twice(at, *row));
    if rows.is_empty() || rows.len() > MAX_PARITY_SHARDS || bad {
        return Err(ERR_PARITY);
    }
    Ok(())
}

/// A new addendum for the `cipher_size`-byte extent `extent`, beside its
/// packed plan `plan`: the parity articles `rows` (row number and
/// SHA-256 of the parity shard each), their identifiers derived from a
/// fresh seed.
///
/// The addendum is expanded again before it is returned, so what is
/// handed out is what a reader will get. Fails for a plan that is not
/// packed and for a newsgroup list the form does not hold; such an
/// extent gets no parity.
pub fn build<R: FillRandom>(
    rng: &mut R,
    now_secs: i64,
    groups: &[&str],
    extent: &ExtentId,
    cipher_size: u64,
    plan: &[u8],
    rows: &[(u16, [u8; 32])],
) -> Result<Vec<u8>> {
    check_rows(rows)?;
    let stripe = stripe_of(cipher_size).ok_or(ERR_PARITY)?;
    let plan_check = check_digest(plan).ok_or(ERR_PARITY)?;
    let mut seed = [0u8; SEED_LEN];
    rng.fill_bytes(&mut seed).map_err(|_| ERR_PARITY)?;
    let articles = derive(&seed, now_secs, groups, extent, cipher_size, stripe, rows)?;
    let check = check_of(extent, &plan_check, FIRST_REV, stripe, rows, &articles);

    let mut out = Vec::with_capacity(64 + rows.len() * 34);
    out.push(TAG);
    out.push(KIND_IN_EXTENT);
    out.extend_from_slice(&FIRST_REV.to_be_bytes());
    out.extend_from_slice(&stripe.0.to_be_bytes());
    out.extend_from_slice(&stripe.1.to_be_bytes());
    out.extend_from_slice(&seed);
    out.extend_from_slice(&now_secs.to_be_bytes());
    out.extend_from_slice(&check);
    put_groups(&mut out, groups).map_err(|_| ERR_PARITY)?;
    out.push(u8::try_from(rows.len()).map_err(|_| ERR_PARITY)?);
    for (row, hash) in rows {
        out.extend_from_slice(&row.to_be_bytes());
        out.extend_from_slice(hash);
    }
    let again = expand(extent, cipher_size, plan, &out)?;
    if again.articles != articles {
        return Err(ERR_PARITY);
    }
    Ok(out)
}

pub fn expand(extent: &ExtentId, cipher_size: u64, plan: &[u8], blob: &[u8]) -> Result<ParityPlan> {
    parse(extent, cipher_size, plan, blob).map_err(|_| ERR_PARITY)
}

fn parse(extent: &ExtentId, cipher_size: u64, plan: &[u8], blob: &[u8]) -> Result<ParityPlan> {
    let mut r = Reader(blob);
    if r.u8()? != TAG || r.u8()? != KIND_IN_EXTENT {
        return Err(ERR_PARITY);
    }
    let rev = u16::from_be_bytes(r.array()?);
    let stripe = (u16::from_be_bytes(r.array()?), r.u32()?);
    if rev < FIRST_REV || stripe_of(cipher_size) != Some(stripe) {
        return Err(ERR_PARITY);
    }
    let seed: [u8; SEED_LEN] = r.array()?;
    let planned_secs = i64::from_be_bytes(r.array()?);
    let check: [u8; CHECK_LEN] = r.array()?;
    let groups = r.groups()?;
    let m = usize::from(r.u8()?);
    let (entries, rest) = r
        .take(m.checked_mul(34).ok_or(ERR_PARITY)?)?
        .as_chunks::<34>();
    r.end()?;
    if !rest.is_empty() {
        return Err(ERR_PARITY);
    }
    let mut rows = Vec::with_capacity(m);
    for entry in entries {
        let (row, hash) = entry.split_at(2);
        let row = u16::from_be_bytes(row.try_into().map_err(|_| ERR_PARITY)?);
        rows.push((row, hash.try_into().map_err(|_| ERR_PARITY)?));
    }
    check_rows(&rows)?;
    let articles = derive(
        &seed,
        planned_secs,
        &groups,
        extent,
        cipher_size,
        stripe,
        &rows,
    )?;
    let plan_check = check_digest(plan).ok_or(ERR_PARITY)?;
    if check_of(extent, &plan_check, rev, stripe, &rows, &articles) != check {
        return Err(ERR_PARITY);
    }
    Ok(ParityPlan {
        rev,
        shard_len: stripe.1,
        rows: rows.iter().map(|(row, _)| *row).collect(),
        articles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan;
    use crate::types::ByteSpan;

    const MIB: u64 = 1024 * 1024;
    const NOW: i64 = 1_800_000_000;
    const GROUPS: [&str; 1] = ["alt.binaries.test"];

    struct Counting(u8);

    impl FillRandom for Counting {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> velmora::Result<()> {
            for b in dest {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn cipher_size(plain: u64) -> u64 {
        velmora::media::ciphertext_size(plain).expect("fits")
    }

    fn hash_of(span: &ByteSpan) -> Option<[u8; 32]> {
        Some(Sha256::digest(span.start.to_be_bytes()).into())
    }

    fn refused<T>(result: Result<T>) -> bool {
        matches!(result, Err(BridgeError::Invalid("parity addendum")))
    }

    fn extent() -> ExtentId {
        ExtentId::new("0123456789abcdef0123456789abcdef")
    }

    fn data_plan(extent: &ExtentId, cipher: u64) -> Vec<u8> {
        plan::plan_seeded(&mut Counting(0), NOW, &GROUPS, extent, cipher, hash_of)
            .unwrap()
            .0
    }

    fn rows(m: u16) -> Vec<(u16, [u8; 32])> {
        (0..m)
            .map(|row| (row, Sha256::digest(row.to_be_bytes()).into()))
            .collect()
    }

    fn addendum(extent: &ExtentId, cipher: u64, m: u16) -> Vec<u8> {
        let plan = data_plan(extent, cipher);
        build(
            &mut Counting(100),
            NOW,
            &GROUPS,
            extent,
            cipher,
            &plan,
            &rows(m),
        )
        .unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn one_parity_article_per_six_data_articles_and_at_least_one() {
        for (k, m) in [(1, 1), (2, 1), (6, 1), (7, 2), (12, 2), (13, 3), (24, 4)] {
            assert_eq!(parity_count(k), m, "k = {k}");
            assert_eq!(new_rows(k), (0..m as u16).collect::<Vec<_>>());
        }
    }

    #[test]
    fn the_stripe_is_the_extents_articles_and_its_longest_one() {
        assert_eq!(stripe_of(0), None);
        assert_eq!(stripe_of(1), Some((1, 2)));
        assert_eq!(stripe_of(1000), Some((1, 1000)));
        let cipher = cipher_size(16 * MIB);
        let spans = article_spans(cipher);
        let longest = spans.iter().map(|s| s.len).max().unwrap();
        assert_eq!(spans.len(), 24);
        assert_eq!(
            stripe_of(cipher),
            Some((24, u32::try_from(longest + longest % 2).unwrap()))
        );
    }

    #[test]
    fn an_addendum_expands_to_articles_past_the_ciphertext() {
        let extent = extent();
        let cipher = cipher_size(16 * MIB);
        let (k, len) = stripe_of(cipher).unwrap();
        let blob = addendum(&extent, cipher, 4);
        let parity = expand(&extent, cipher, &data_plan(&extent, cipher), &blob).unwrap();

        assert_eq!(parity.rev, FIRST_REV);
        assert_eq!(parity.shard_len, len);
        assert_eq!(parity.rows, [0, 1, 2, 3]);
        assert_eq!(parity.articles.len(), 4);
        let data = plan::expand(&extent, cipher, &data_plan(&extent, cipher), None, None).unwrap();
        for (slot, (a, (_, hash))) in parity.articles.iter().zip(rows(4)).enumerate() {
            assert_eq!(a.extent_id, extent);
            assert_eq!(a.idx, u32::from(k) + slot as u32);
            assert_eq!(a.cipher_offset, cipher + slot as u64 * u64::from(len));
            assert_eq!(a.cipher_len, u64::from(len));
            assert_eq!(a.payload_sha256, hash);
            assert_eq!(a.newsgroup, GROUPS[0]);
            assert!(a.yenc_name.is_some());
            assert_eq!(a.state, ArticleState::Planned);
            assert!(data.iter().all(|d| d.message_id != a.message_id));
            assert!(parity.articles[..slot]
                .iter()
                .all(|b| b.message_id != a.message_id));
        }
    }

    /// The addendum of a fixed seed, byte for byte, and what it expands
    /// to. A change of the form or of the derivation shows here: a
    /// stored addendum would not expand to the articles that were posted.
    #[test]
    fn the_addendum_of_a_seed_is_pinned() {
        let extent = extent();
        let cipher = cipher_size(2 * MIB);
        assert_eq!(stripe_of(cipher), Some((3, 721_120)));
        let blob = addendum(&extent, cipher, 2);
        assert_eq!(hex(&blob), PINNED_ADDENDUM);
        let parity = expand(&extent, cipher, &data_plan(&extent, cipher), &blob).unwrap();
        let ids: Vec<&str> = parity
            .articles
            .iter()
            .map(|a| a.message_id.as_str())
            .collect();
        assert_eq!(ids, PINNED_MESSAGE_IDS);
        assert_eq!(
            hex(&Sha256::digest(&parity.articles[0].headers)),
            PINNED_HEADERS_SHA256
        );
        assert_eq!(
            parity.articles[1].yenc_name.as_deref(),
            Some(PINNED_YENC_NAME)
        );
    }

    #[test]
    fn a_parity_stream_is_not_a_data_stream() {
        use velmora::rng::FillRandom;
        let seed = [7u8; SEED_LEN];
        for at in [0u32, 1, 3, 65_535] {
            let (mut data, mut parity) = ([0u8; 96], [0u8; 96]);
            SeedRng::new(&seed, at).fill_bytes(&mut data).unwrap();
            SeedRng::labelled(STREAM_LABEL, &seed, at)
                .fill_bytes(&mut parity)
                .unwrap();
            assert_ne!(data, parity);
            assert!(data.chunks(32).all(|d| parity.chunks(32).all(|p| p != d)));
        }
    }

    const PINNED_ADDENDUM: &str = "010000010003000b00e06465666768696a6b6c6d6e6f70717273000000006b49d200a81bb8c9390606d319dd1b9e3795e7ac0111616c742e62696e61726965732e7465737402000096a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc70001b413f47d13ee2fe6c845b2ee141af81de858df4ec549a58b7970bb96645bc8d2";
    const PINNED_MESSAGE_IDS: [&str; 2] = [
        "3zxw84wh9oqblc256wgrr14ehv31gwm5@5wf59alx.fqs",
        "3t7efr1yi2rjz3rhwntshdfi9dvevp7x@kzrng8wz.5fx",
    ];
    const PINNED_HEADERS_SHA256: &str =
        "e9c6cf139d38069d59caf03c7a2e4afcf2aa9d360005147dd586550f2e58ca81";
    const PINNED_YENC_NAME: &str = "kcii56b6rc40";

    #[test]
    fn an_addendum_is_small() {
        let extent = extent();
        for (plain, m, bytes) in [(MIB, 1, 104), (8 * MIB, 2, 138), (16 * MIB, 4, 206)] {
            let cipher = cipher_size(plain);
            assert_eq!(
                parity_count(article_spans(cipher).len()),
                usize::from(m),
                "{plain} bytes"
            );
            assert_eq!(addendum(&extent, cipher, m).len(), bytes, "m = {m}");
        }
    }

    #[test]
    fn the_identifiers_of_a_row_do_not_depend_on_the_other_rows() {
        let extent = extent();
        let cipher = cipher_size(16 * MIB);
        let plan = data_plan(&extent, cipher);
        let all = rows(4);
        let some = [all[3], all[1]];
        let of = |rows: &[(u16, [u8; 32])]| {
            let blob = build(
                &mut Counting(100),
                NOW,
                &GROUPS,
                &extent,
                cipher,
                &plan,
                rows,
            );
            expand(&extent, cipher, &plan, &blob.unwrap()).unwrap()
        };
        let (all, some) = (of(&all), of(&some));
        assert_eq!(some.rows, [3, 1]);
        assert_eq!(some.articles[0].message_id, all.articles[3].message_id);
        assert_eq!(some.articles[1].headers, all.articles[1].headers);
        assert_eq!(some.articles[0].idx, all.articles[0].idx);
        assert_eq!(
            some.articles[0].cipher_offset,
            all.articles[0].cipher_offset
        );
    }

    #[test]
    fn an_addendum_of_another_extent_or_plan_is_refused() {
        let extent = extent();
        let cipher = cipher_size(2 * MIB);
        let plan = data_plan(&extent, cipher);
        let blob = addendum(&extent, cipher, 1);
        assert!(expand(&extent, cipher, &plan, &blob).is_ok());

        let other = ExtentId::new("fedcba9876543210fedcba9876543210");
        assert!(refused(expand(
            &other,
            cipher,
            &data_plan(&other, cipher),
            &blob
        )));
        let redrawn = plan::plan_seeded(&mut Counting(7), NOW, &GROUPS, &extent, cipher, hash_of)
            .unwrap()
            .0;
        assert!(refused(expand(&extent, cipher, &redrawn, &blob)));
        assert!(refused(expand(&extent, cipher, &[], &blob)));
        assert!(refused(expand(&extent, cipher, &blob, &blob)));
    }

    #[test]
    fn an_addendum_holds_beside_either_form_of_its_plan() {
        let extent = extent();
        let cipher = cipher_size(2 * MIB);
        let seeded = data_plan(&extent, cipher);
        let rows = plan::expand(&extent, cipher, &seeded, None, None).unwrap();
        let explicit = plan::pack_explicit(&extent, cipher, &rows).unwrap();
        assert_ne!(explicit, seeded);
        let blob = addendum(&extent, cipher, 1);
        assert_eq!(
            expand(&extent, cipher, &explicit, &blob).unwrap(),
            expand(&extent, cipher, &seeded, &blob).unwrap()
        );
    }

    #[test]
    fn an_addendum_of_another_stripe_is_refused() {
        let extent = extent();
        let cipher = cipher_size(2 * MIB);
        let blob = addendum(&extent, cipher, 1);
        for other in [
            cipher - 1,
            cipher + 1,
            cipher_size(MIB),
            cipher_size(4 * MIB),
        ] {
            assert!(
                refused(expand(&extent, other, &data_plan(&extent, other), &blob)),
                "{other} bytes"
            );
        }
        for at in 4..10 {
            let mut bad = blob.clone();
            bad[at] ^= 1;
            assert!(
                refused(expand(&extent, cipher, &data_plan(&extent, cipher), &bad)),
                "byte {at}"
            );
        }
    }

    #[test]
    fn rows_that_the_codec_does_not_take_are_refused() {
        let extent = extent();
        let cipher = cipher_size(2 * MIB);
        let plan = data_plan(&extent, cipher);
        let make = |rows: &[(u16, [u8; 32])]| {
            build(
                &mut Counting(100),
                NOW,
                &GROUPS,
                &extent,
                cipher,
                &plan,
                rows,
            )
        };
        let hash = [7u8; 32];
        assert!(refused(make(&[])));
        assert!(refused(make(&[(1, hash), (0, hash), (1, hash)])));
        assert!(refused(make(&[(MAX_PARITY_ROW + 1, hash)])));
        assert!(make(&[(MAX_PARITY_ROW, hash)]).is_ok());
        let many: Vec<(u16, [u8; 32])> =
            (0..=MAX_PARITY_SHARDS as u16).map(|r| (r, hash)).collect();
        assert!(refused(make(&many)));
        assert!(make(&many[1..]).is_ok());

        let blob = make(&[(0, hash), (1, hash)]).unwrap();
        let at = blob.len() - 2 * 34;
        let mut twice = blob.clone();
        twice[at + 34..at + 36].copy_from_slice(&0u16.to_be_bytes());
        assert!(refused(expand(&extent, cipher, &plan, &twice)));
        let mut none = blob[..at].to_vec();
        *none.last_mut().unwrap() = 0;
        assert!(refused(expand(&extent, cipher, &plan, &none)));
    }

    #[test]
    fn a_damaged_addendum_is_an_error() {
        let extent = extent();
        let cipher = cipher_size(2 * MIB);
        let plan = data_plan(&extent, cipher);
        let blob = addendum(&extent, cipher, 2);
        assert!(expand(&extent, cipher, &plan, &blob).is_ok());

        assert!(refused(expand(&extent, cipher, &plan, &[])));
        for len in 0..blob.len() {
            assert!(
                refused(expand(&extent, cipher, &plan, &blob[..len])),
                "{len} bytes"
            );
        }
        let mut long = blob.clone();
        long.push(0);
        assert!(refused(expand(&extent, cipher, &plan, &long)));
        for at in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[at] ^= 1 << bit;
                assert!(
                    refused(expand(&extent, cipher, &plan, &bad)),
                    "byte {at} bit {bit}"
                );
            }
        }
    }
}
