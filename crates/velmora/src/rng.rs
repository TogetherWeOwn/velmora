use std::io;

use crate::error::{Error, Result};

pub trait FillRandom {
    /// Appends exactly `dest.len()` random bytes to `dest`.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()>;
}

pub struct SystemRng;

impl FillRandom for SystemRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::getrandom(dest).map_err(|_| {
            Error::Io(io::Error::other(
                "CSPRNG failure: no random bytes available",
            ))
        })
    }
}

/// Uniform integer in `[0, bound)` via rejection sampling on `u64` — no
/// modulo bias, so newsgroup picks and jitter offsets are uniform over the
/// operator allow-list and the jitter window. `bound == 0` is a caller bug
/// and fails closed.
pub fn uniform_below<R: FillRandom>(rng: &mut R, bound: u64) -> Result<u64> {
    if bound == 0 {
        return Err(Error::Malformed(
            "RNG uniform bound must be non-zero".into(),
        ));
    }
    let limit = u64::MAX - (u64::MAX % bound) - 1;
    loop {
        let mut raw = [0u8; 8];
        rng.fill_bytes(&mut raw)?;
        let value = u64::from_le_bytes(raw);
        if value <= limit {
            return Ok(value % bound);
        }
    }
}

/// Fills `dest` with characters drawn uniformly from `alphabet` (1..=256
/// bytes long; shorter alphabets redraw via rejection so every character is
/// equally likely). An empty or over-long alphabet is a caller bug and fails
/// closed.
pub fn fill_alphabet<R: FillRandom>(rng: &mut R, dest: &mut [u8], alphabet: &[u8]) -> Result<()> {
    if alphabet.is_empty() || alphabet.len() > 256 {
        return Err(Error::Malformed(
            "RNG alphabet must hold 1 to 256 characters".into(),
        ));
    }
    let width = alphabet.len();
    let accept = 256 - (256 % width);
    let mut one = [0u8; 1];
    for slot in dest.iter_mut() {
        loop {
            rng.fill_bytes(&mut one)?;
            if (one[0] as usize) < accept {
                *slot = alphabet[(one[0] as usize) % width];
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Deterministic(u64);

    impl FillRandom for Deterministic {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            for chunk in dest.chunks_mut(8) {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                let v = self.0.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[test]
    fn uniform_below_covers_full_range_without_bias_shape() {
        let mut rng = Deterministic(0x12345678);
        assert_eq!(uniform_below(&mut rng, 1).unwrap(), 0);
        let mut seen = [false; 6];
        for _ in 0..600 {
            seen[uniform_below(&mut rng, 6).unwrap() as usize] = true;
        }
        assert!(seen.iter().all(|&s| s), "every value 0..6 must appear");
        assert!(uniform_below(&mut rng, 0).is_err());
    }

    #[test]
    fn fill_alphabet_uses_only_alphabet_bytes() {
        let mut rng = Deterministic(0xdeadbeef);
        let mut out = [0u8; 64];
        fill_alphabet(&mut rng, &mut out, b"ab").unwrap();
        assert!(out.iter().all(|&b| b == b'a' || b == b'b'));
        assert!(out.contains(&b'a') && out.contains(&b'b'));
        assert!(fill_alphabet(&mut rng, &mut out, b"").is_err());
    }
}
