#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_lossless,
    )
)]

use std::sync::Mutex;

use sha2::{Digest, Sha256};
use velmora::article::{ARTICLE_PAYLOAD_BYTES, ARTICLE_ZERO_PAYLOAD_BYTES};
use velmora::media::ciphertext_size;
use velmora::par2::gf16;
use velmora::rs::{encode, reconstruct, DataShard, ParityShard};

pub const FINGERPRINT: &str = "b848b32868cb22045e77a67eadbc50c396e4421a0592d789d69bb75e9cedf5b0";

const GEOMETRIES: [(u64, usize); 4] = [(5, 1), (8 << 20, 2), (16 << 20, 3), (16 << 20, 4)];

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u16(&mut self) -> u16 {
        let bytes = self.next().to_le_bytes();
        u16::from_le_bytes([bytes[0], bytes[1]])
    }
}

fn stream(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = SplitMix(seed);
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
    out.truncate(len);
    out
}

fn article_lens(plain: u64) -> Vec<usize> {
    let Some(cipher) = ciphertext_size(plain) else {
        return Vec::new();
    };
    let mut lens = Vec::new();
    let mut start = 0u64;
    while start < cipher {
        let full = if start == 0 {
            ARTICLE_ZERO_PAYLOAD_BYTES
        } else {
            ARTICLE_PAYLOAD_BYTES
        };
        let len = full.min(cipher - start);
        lens.push(usize::try_from(len).expect("article len fits in usize"));
        start += len;
    }
    lens
}

fn stripe(seed: u64, lens: &[usize]) -> Vec<Vec<u8>> {
    lens.iter()
        .enumerate()
        .map(|(i, &len)| stream(seed + i as u64, len))
        .collect()
}

fn refs(data: &[Vec<u8>]) -> Vec<&[u8]> {
    data.iter().map(|d| d.as_slice()).collect()
}

fn round_trip(
    data: &[Vec<u8>],
    parity: &[Vec<u8>],
    lost: &[usize],
    lost_parity: &[usize],
) -> Option<Vec<Vec<u8>>> {
    let shards: Vec<DataShard<'_>> = data
        .iter()
        .enumerate()
        .map(|(i, d)| {
            if lost.contains(&i) {
                DataShard::Lost { len: d.len() }
            } else {
                DataShard::Present(d)
            }
        })
        .collect();
    let mut live = Vec::with_capacity(parity.len());
    for (j, bytes) in parity.iter().enumerate() {
        if lost_parity.contains(&j) {
            continue;
        }
        live.push(ParityShard {
            row: u16::try_from(j).ok()?,
            bytes,
        });
    }
    let rebuilt = reconstruct(&shards, &live).ok()?;
    if rebuilt.len() != lost.len() {
        return None;
    }
    for (index, bytes) in lost.iter().zip(&rebuilt) {
        if bytes != &data[*index] {
            return None;
        }
    }
    Some(rebuilt)
}

fn subsets_up_to(n: usize, max: usize) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new()];
    let mut at = 0;
    while at < out.len() {
        let current = out[at].clone();
        at += 1;
        if current.len() == max {
            continue;
        }
        let start = current.last().map_or(0, |&last| last + 1);
        for i in start..n {
            let mut next = current.clone();
            next.push(i);
            out.push(next);
        }
    }
    out
}

fn kernel_agrees() -> bool {
    let mut rng = SplitMix(0xC0FFEE);
    let mut lengths: Vec<usize> = (0..=40).collect();
    lengths.extend([255, 256, 257, 4_099, 360_560]);
    for words in lengths {
        let src: Vec<u16> = (0..words).map(|_| rng.next_u16()).collect();
        let start: Vec<u16> = (0..words).map(|_| rng.next_u16()).collect();
        for factor in [1u16, 2, 0x8000, 0xFFFF, rng.next_u16() | 1] {
            let mut fast = start.clone();
            gf16::madd(&mut fast, &src, factor);
            let mut slow = start.clone();
            gf16::madd_scalar(&mut slow, &src, &gf16::nibble_tables(factor));
            if fast != slow {
                return false;
            }
            let direct = src
                .iter()
                .zip(&start)
                .zip(&fast)
                .take(64)
                .all(|((&s, &d), &f)| f == d ^ gf16::mul(s, factor));
            if !direct {
                return false;
            }
        }
    }
    true
}

pub fn fingerprint() -> Option<String> {
    let mut hash = Sha256::new();
    for (at, (plain, m)) in GEOMETRIES.into_iter().enumerate() {
        let k = article_lens(plain).len();
        let rows: Vec<u16> = (0..u16::try_from(m).ok()?).collect();

        let small: Vec<usize> = (0..k)
            .map(|i| match i {
                _ if k == 1 => 69,
                0 => 1_456,
                _ if i == k - 1 => 897,
                _ => 1_408,
            })
            .collect();
        let data = stripe(1_000 + at as u64, &small);
        let parity = encode(&refs(&data), &rows).ok()?;
        for p in &parity {
            hash.update(p);
        }
        for pattern in subsets_up_to(k + m, m) {
            let lost: Vec<usize> = pattern.iter().copied().filter(|&i| i < k).collect();
            let lost_parity: Vec<usize> = pattern
                .iter()
                .filter(|&&i| i >= k)
                .map(|&i| i - k)
                .collect();
            for shard in round_trip(&data, &parity, &lost, &lost_parity)? {
                hash.update(&shard);
            }
        }

        let lens = article_lens(plain);
        let data = stripe(2_000 + at as u64, &lens);
        let parity = encode(&refs(&data), &rows).ok()?;
        for p in &parity {
            hash.update(p);
        }
        for t in 1..=m.min(k) {
            let first: Vec<usize> = (0..t).collect();
            let last: Vec<usize> = (k - t..k).collect();
            for lost in [first, last] {
                for shard in round_trip(&data, &parity, &lost, &[])? {
                    hash.update(&shard);
                }
            }
        }
    }
    Some(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

struct Bench {
    data: Vec<Vec<u8>>,
    rows: Vec<u16>,
    parity: Vec<Vec<u8>>,
}

static BENCH: Mutex<Option<Bench>> = Mutex::new(None);

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn selfcheck() -> u32 {
    u32::from(kernel_agrees() && fingerprint().as_deref() == Some(FINGERPRINT))
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn simd128() -> u32 {
    u32::from(cfg!(all(
        target_arch = "wasm32",
        target_feature = "simd128"
    )))
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn setup(plain_bytes: u32, parity: u32) -> u32 {
    let lens = article_lens(u64::from(plain_bytes));
    let data = stripe(42, &lens);
    let Ok(parity_rows) = u16::try_from(parity) else {
        return 0;
    };
    let rows: Vec<u16> = (0..parity_rows).collect();
    let Ok(shards) = encode(&refs(&data), &rows) else {
        return 0;
    };
    let Ok(articles) = u32::try_from(data.len()) else {
        return 0;
    };
    let Ok(mut bench) = BENCH.lock() else {
        return 0;
    };
    *bench = Some(Bench {
        data,
        rows,
        parity: shards,
    });
    articles
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn bench_encode() -> u32 {
    let Ok(bench) = BENCH.lock() else {
        return 0;
    };
    let Some(b) = bench.as_ref() else {
        return 0;
    };
    match encode(&refs(&b.data), &b.rows) {
        Ok(parity) => parity
            .iter()
            .map(|p| u32::try_from(p.len()).unwrap_or(u32::MAX))
            .sum(),
        Err(_) => 0,
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C" fn bench_decode(lost: u32) -> u32 {
    let Ok(bench) = BENCH.lock() else {
        return 0;
    };
    let Some(b) = bench.as_ref() else {
        return 0;
    };
    let lost = lost as usize;
    let shards: Vec<DataShard<'_>> = b
        .data
        .iter()
        .enumerate()
        .map(|(i, d)| {
            if i < lost {
                DataShard::Lost { len: d.len() }
            } else {
                DataShard::Present(d)
            }
        })
        .collect();
    let parity: Vec<ParityShard<'_>> = b
        .rows
        .iter()
        .zip(&b.parity)
        .map(|(&row, bytes)| ParityShard { row, bytes })
        .collect();
    match reconstruct(&shards, &parity) {
        Ok(rebuilt) => rebuilt
            .iter()
            .map(|r| u32::try_from(r.len()).unwrap_or(u32::MAX))
            .sum(),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_pinned() {
        assert_eq!(fingerprint().as_deref(), Some(FINGERPRINT));
    }

    #[test]
    fn selfcheck_passes_natively() {
        assert_eq!(selfcheck(), 1);
        assert_eq!(simd128(), 0);
    }

    #[test]
    fn bench_entry_points_work() {
        assert_eq!(setup(8 << 20, 2), 12);
        assert_eq!(bench_encode(), 2 * 721_120);
        assert_eq!(bench_decode(1), 721_120);
        assert_eq!(bench_decode(2), 721_120 + 721_072);
        assert_eq!(bench_decode(3), 0);
    }
}
