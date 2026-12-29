//! Interop contract (PAR 2.0 as implemented by the reference tool the repair
//! path shells out to; behaviour re-stated here so the math below is reviewable
//! without it — no reference code is used, everything is written fresh):
//!
//! - The field is GF(2^16) defined by x^16 + x^12 + x^3 + x + 1. Doubling
//!   (`xtime`) reduces an overflowing bit 16 with `0x100B` (the polynomial
//!   without the x^16 term).
//! - Data slices are read as little-endian `u16` words (all supported targets
//!   are little-endian); a short last slice is zero-padded to the full slice
//!   size before it enters the matrix.
//! - Input slice `i` (0-based) carries the Vandermonde base `antilog[logbase]`,
//!   where `logbase` starts at 0 and skips every value with
//!   `gcd(65535, logbase) != 1` (full-order bases only, so distinct recovery
//!   exponents always give distinct factors).
//! - Recovery slice with exponent `e` is `sum_i data[i] * base[i]^e`. Exponent
//!   0 is therefore plain XOR parity.

use std::sync::OnceLock;

pub const FIELD_POLY_LOW: u16 = 0x100B;

pub const FIELD_GENERATOR: u32 = 0x1100B;

pub const FIELD_ORDER: u32 = 65_535;

fn log_table() -> &'static [u16; 65_536] {
    static LOG: OnceLock<[u16; 65_536]> = OnceLock::new();
    LOG.get_or_init(|| {
        let mut log = [0u16; 65_536];
        let mut b: u32 = 1;
        for l in 0..u16::MAX {
            log[usize::try_from(b).expect("GF16 element fits in table")] = l;
            b <<= 1;
            if b & 0x1_0000 != 0 {
                b ^= FIELD_GENERATOR;
            }
        }
        log[0] = u16::MAX;
        log
    })
}

fn alog_table() -> &'static [u16; 65_536] {
    static ALOG: OnceLock<[u16; 65_536]> = OnceLock::new();
    ALOG.get_or_init(|| {
        let mut alog = [0u16; 65_536];
        let mut b: u32 = 1;
        for l in 0..u16::MAX {
            alog[usize::from(l)] = u16::try_from(b).expect("GF16 element fits in u16");
            b <<= 1;
            if b & 0x1_0000 != 0 {
                b ^= FIELD_GENERATOR;
            }
        }
        alog[usize::from(u16::MAX)] = 0;
        alog
    })
}

pub fn mul(mut a: u16, mut b: u16) -> u16 {
    let mut acc = 0u16;
    while b != 0 {
        if b & 1 != 0 {
            acc ^= a;
        }
        let carry = (a & 0x8000) != 0;
        a <<= 1;
        if carry {
            a ^= FIELD_POLY_LOW;
        }
        b >>= 1;
    }
    acc
}

/// `base^exp` in the field. `exp == 0` gives 1 for any base (including 0),
/// which is what makes exponent-0 recovery slices plain XOR parity.
pub fn pow(base: u16, exp: u32) -> u16 {
    if exp == 0 {
        return 1;
    }
    if base == 0 {
        return 0;
    }
    let log = log_table();
    let alog = alog_table();
    let e = (u64::from(log[usize::from(base)]) * u64::from(exp)) % u64::from(FIELD_ORDER);
    alog[usize::try_from(e).expect("GF16 exponent fits in table")]
}

pub fn inv(a: u16) -> Option<u16> {
    if a == 0 {
        return None;
    }
    let log = log_table();
    let alog = alog_table();
    let e = (u64::from(FIELD_ORDER) - u64::from(log[usize::from(a)])) % u64::from(FIELD_ORDER);
    Some(alog[usize::try_from(e).expect("GF16 exponent fits in table")])
}

pub fn div(a: u16, b: u16) -> Option<u16> {
    if b == 0 {
        return None;
    }
    if a == 0 {
        return Some(0);
    }
    let log = log_table();
    let alog = alog_table();
    let e = (u64::from(log[usize::from(a)]) + u64::from(FIELD_ORDER)
        - u64::from(log[usize::from(b)]))
        % u64::from(FIELD_ORDER);
    Some(alog[usize::try_from(e).expect("GF16 exponent fits in table")])
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while a != 0 && b != 0 {
        if a > b {
            a %= b;
        } else {
            b %= a;
        }
    }
    a + b
}

/// Number of full-order bases in GF(2^16): φ(65535) = 32 768. No larger
/// [`input_bases`] count can succeed, so larger counts are rejected before
/// any allocation.
pub const MAX_INPUT_BASES: usize = 32_768;

/// Vandermonde bases for `count` input slices: the first `count` full-order
/// powers of the primitive element, i.e. `antilog[logbase]` skipping every
/// `logbase` with `gcd(65535, logbase) != 1`. Fails closed past the group
/// order (the scheme has no more full-order bases beyond it), and rejects
/// counts past [`MAX_INPUT_BASES`] before allocating.
pub fn input_bases(count: usize) -> Option<Vec<u16>> {
    if count > MAX_INPUT_BASES {
        return None;
    }
    let alog = alog_table();
    let mut bases = Vec::with_capacity(count);
    let mut logbase: u32 = 0;
    for _ in 0..count {
        while gcd(FIELD_ORDER, logbase) != 1 {
            logbase += 1;
            if logbase >= FIELD_ORDER {
                return None;
            }
        }
        bases.push(alog[usize::try_from(logbase).expect("GF16 logbase fits in table")]);
        logbase += 1;
    }
    Some(bases)
}

#[repr(align(16))]
#[derive(Debug, Clone)]
pub struct NibbleMul {
    pub lo: [[u8; 16]; 4],
    pub hi: [[u8; 16]; 4],
}

pub fn nibble_tables(factor: u16) -> NibbleMul {
    let mut t = NibbleMul {
        lo: [[0; 16]; 4],
        hi: [[0; 16]; 4],
    };
    for k in 0..4usize {
        for n in 0..16u16 {
            let p = mul(n << (4 * k), factor);
            let [lo, hi] = p.to_le_bytes();
            t.lo[k][usize::from(n)] = lo;
            t.hi[k][usize::from(n)] = hi;
        }
    }
    t
}

/// Scalar multiply-accumulate: `dst[i] ^= mul(src[i], factor)` via `t`.
/// Panics on length mismatch; empty slices are a no-op.
pub fn madd_scalar(dst: &mut [u16], src: &[u16], t: &NibbleMul) {
    assert_eq!(dst.len(), src.len());
    for (d, &w) in dst.iter_mut().zip(src.iter()) {
        let n0 = (w & 0xF) as usize;
        let n1 = ((w >> 4) & 0xF) as usize;
        let n2 = ((w >> 8) & 0xF) as usize;
        let n3 = (w >> 12) as usize;
        let lo = t.lo[0][n0] ^ t.lo[1][n1] ^ t.lo[2][n2] ^ t.lo[3][n3];
        let hi = t.hi[0][n0] ^ t.hi[1][n1] ^ t.hi[2][n2] ^ t.hi[3][n3];
        *d ^= (u16::from(hi) << 8) | u16::from(lo);
    }
}

/// # Safety
///
/// `src` must be readable and `dst` readable/writable for `words` `u16`s;
/// `t` must be valid. Only whole 8-word chunks take the vector path; the
/// caller handles the tail with [`madd_scalar`].
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
pub unsafe fn madd_simd128(dst: *mut u16, src: *const u16, words: usize, t: &NibbleMul) {
    use core::arch::wasm32::*;

    static REGROUP: [u8; 16] = [0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15];
    static KEEP_LO: [u8; 16] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    static KEEP_HI: [u8; 16] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    static FOLD_HI_DOWN: [u8; 16] = [8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7];
    static SPREAD: [u8; 16] = [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7];
    static KEEP_EVEN: [u8; 16] = [
        0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0,
    ];
    static KEEP_ODD: [u8; 16] = [
        0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF, 0, 0xFF,
    ];

    let regroup = v128_load(REGROUP.as_ptr() as *const v128);
    let keep_lo = v128_load(KEEP_LO.as_ptr() as *const v128);
    let keep_hi = v128_load(KEEP_HI.as_ptr() as *const v128);
    let fold_hi_down = v128_load(FOLD_HI_DOWN.as_ptr() as *const v128);
    let spread = v128_load(SPREAD.as_ptr() as *const v128);
    let keep_even = v128_load(KEEP_EVEN.as_ptr() as *const v128);
    let keep_odd = v128_load(KEEP_ODD.as_ptr() as *const v128);
    let nibble_mask = i8x16_splat(0x0F);

    let t0lo = v128_load(t.lo[0].as_ptr() as *const v128);
    let t1lo = v128_load(t.lo[1].as_ptr() as *const v128);
    let t2lo = v128_load(t.lo[2].as_ptr() as *const v128);
    let t3lo = v128_load(t.lo[3].as_ptr() as *const v128);
    let t0hi = v128_load(t.hi[0].as_ptr() as *const v128);
    let t1hi = v128_load(t.hi[1].as_ptr() as *const v128);
    let t2hi = v128_load(t.hi[2].as_ptr() as *const v128);
    let t3hi = v128_load(t.hi[3].as_ptr() as *const v128);

    let chunks = words / 8;
    for c in 0..chunks {
        // SAFETY: `c` addresses a whole 8-word chunk inside the caller's
        // range; loads/stores are unaligned-safe.
        let s = v128_load((src as *const u8).add(c * 16) as *const v128);
        let lo_idx = v128_and(s, nibble_mask);
        let shifted = u16x8_shr(s, 4);
        let hi_idx = v128_and(shifted, nibble_mask);
        let idx_lo = i8x16_swizzle(lo_idx, regroup);
        let idx_hi = i8x16_swizzle(hi_idx, regroup);

        let lo_res = v128_xor(
            v128_xor(
                v128_and(i8x16_swizzle(t0lo, idx_lo), keep_lo),
                v128_and(i8x16_swizzle(t1lo, idx_hi), keep_lo),
            ),
            v128_xor(
                v128_and(i8x16_swizzle(t2lo, idx_lo), keep_hi),
                v128_and(i8x16_swizzle(t3lo, idx_hi), keep_hi),
            ),
        );
        let hi_res = v128_xor(
            v128_xor(
                v128_and(i8x16_swizzle(t0hi, idx_lo), keep_lo),
                v128_and(i8x16_swizzle(t1hi, idx_hi), keep_lo),
            ),
            v128_xor(
                v128_and(i8x16_swizzle(t2hi, idx_lo), keep_hi),
                v128_and(i8x16_swizzle(t3hi, idx_hi), keep_hi),
            ),
        );

        let lo_folded = v128_and(
            v128_xor(lo_res, i8x16_swizzle(lo_res, fold_hi_down)),
            keep_lo,
        );
        let hi_folded = v128_and(
            v128_xor(hi_res, i8x16_swizzle(hi_res, fold_hi_down)),
            keep_lo,
        );
        let emit = v128_xor(
            v128_and(i8x16_swizzle(lo_folded, spread), keep_even),
            v128_and(i8x16_swizzle(hi_folded, spread), keep_odd),
        );

        let d = v128_load((dst as *const u8).add(c * 16) as *const v128);
        v128_store((dst as *mut u8).add(c * 16) as *mut v128, v128_xor(d, emit));
    }
}

/// Multiply-accumulate: `dst[i] ^= mul(src[i], factor)` for whole slices.
/// Dispatches to the simd128 kernel where available, otherwise the scalar
/// nibble loop. A zero factor is a no-op (matches the reference early-out).
pub fn madd(dst: &mut [u16], src: &[u16], factor: u16) {
    // Unconditional: this safe fn guards unsafe backend reads sized by
    // `dst.len()`, so a shorter `src` must panic here, never read OOB in a
    // release simd128 build.
    assert_eq!(dst.len(), src.len());
    if factor == 0 || dst.is_empty() {
        return;
    }
    let t = nibble_tables(factor);
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        let words = dst.len();
        let chunks = words / 8 * 8;
        if chunks > 0 {
            // SAFETY: both slices cover `words` words; the vector path only
            // touches the whole-chunk prefix, the scalar path the tail.
            unsafe {
                madd_simd128(dst.as_mut_ptr(), src.as_ptr(), chunks, &t);
            }
        }
        madd_scalar(&mut dst[chunks..], &src[chunks..], &t);
    }
    #[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
    {
        madd_scalar(dst, src, &t);
    }
}
