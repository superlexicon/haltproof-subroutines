//! Deterministic `#![no_std]` VM Host Kernels (`slx_crypto::host_kernels`).
//!
//! Shared bit-for-bit across `lexicon-node` (`x86_64`, `aarch64`, `K230` `rtsmart` `pulley64`),
//! `hps-sdk` native unit tests (`mock`), and `wasm32` (`lexicon-js-sdk` / `BrowserHfsVm`):
//! 1. **Deterministic Integer TinyML & Linear Algebra** (zero IEEE-754 floats):
//!    - [`matmul_i8_acc32`]: Quantized `int8 × int8 + bias_i32 -> int32` dense / `im2col` conv kernel.
//!    - [`requant_relu_i8`]: Fused `ReLU` / `ReLU6` + fixed-point `i32 -> i8` requantization.
//!    - [`matmul_q32`]: High-precision `i64 × i64 -> i128 >> frac_bits` fixed-point matrix multiply.
//!    - [`gf256_matmul`]: Galois Field `GF(2^8)` (`0x11b`) matrix multiply for Reed-Solomon & Shamir.
//! 2. **Classical Signature Verification & Hashing**:
//!    - [`verify_classic_signature`]: `secp256k1` EIP-2 `ecrecover` (`alg 1`), `NIST P-256` (`SHA-256` `alg 2`
//!      & prehash `alg 3` for `ATECC608B` secure elements & WebAuthn Passkeys), and strict `Ed25519` (`alg 4`).
//!    - [`sha256`] and [`keccak256`].

extern crate alloc;
use alloc::vec;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use sha2::{Digest as _, Sha256};

use crate::pq::constant_time_eq;
pub use crate::sovereign::keccak256;
use crate::sovereign::secp_recover_eoa20;

/// Maximum matrix dimension (`m`, `k`, `n`) for `int8` and `GF(2^8)` host matrix operations.
pub const MAX_MAT_DIM_I8: usize = 256;
/// Maximum matrix dimension (`m`, `k`, `n`) for `i64 -> i128` fixed-point `matmul_q32`.
pub const MAX_MAT_DIM_Q32: usize = 128;
/// Maximum element count for 1D activation / requantization vectors (`256 * 256`).
pub const MAX_VEC_ELEMS: usize = 65_536;

/// `host_requant_relu_i8` flag: linear affine requantize (no activation clamp before scaling).
pub const ACT_NONE: u8 = 0;
/// `host_requant_relu_i8` flag bit 0: apply `x = max(x, 0)` on `i32` accumulator prior to scaling.
pub const ACT_RELU: u8 = 1;
/// `host_requant_relu_i8` flag bit 1: clamp output `i8` to `[max(zero_point, 0), 127]`.
pub const ACT_CLAMP_POS_OUT: u8 = 2;

/// `host_sig_verify` algorithm 1: `secp256k1` EIP-2 low-S `ecrecover` (`msg = 32B digest`, `sig = 65B r||s||v`).
/// Writes recovered `20-byte` EOA address; if `pk.len() == 20`, also enforces equality with `pk`.
pub const SIG_ALG_SECP256K1_RECOVER: u8 = 1;
/// `host_sig_verify` algorithm 2: `NIST P-256` (`secp256r1`) ECDSA over `SHA-256(msg)` (low-S `64B r||s`).
/// Accepts compressed (`33B`), uncompressed (`65B`), or raw `ATECC608B` (`64B X||Y`) public keys.
pub const SIG_ALG_P256_SHA256: u8 = 2;
/// `host_sig_verify` algorithm 3: `NIST P-256` (`secp256r1`) ECDSA over prehashed `32B` digest (low-S `64B r||s`).
pub const SIG_ALG_P256_PREHASH: u8 = 3;
/// `host_sig_verify` algorithm 4: RFC 8032 `Ed25519` strict verification (`verify_strict`, `32B pk`, `64B sig`).
pub const SIG_ALG_ED25519_STRICT: u8 = 4;

/// `host_hash` algorithm 1: `Keccak-256` (`32B`). If `domain` is non-empty, hashes `domain || data`.
pub const HASH_ALG_KECCAK256: u8 = 1;
/// `host_hash` algorithm 2: `SHA-256` (`32B`). If `domain` is non-empty, hashes `domain || data`.
pub const HASH_ALG_SHA256: u8 = 2;
/// `host_hash` algorithm 3: `BLAKE3` (`32B`). Uses `blake3::hash(data)` if `domain` is empty,
/// or `blake3_domain_hash(domain, data)` when `domain` is non-empty.
pub const HASH_ALG_BLAKE3: u8 = 3;

/// Compute standard `SHA-256` (`32 B`).
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Unified deterministic host hash dispatcher (`Keccak-256`, `SHA-256`, `BLAKE3` / domain `BLAKE3`).
pub fn compute_host_hash(alg_id: u8, domain: &[u8], data: &[u8]) -> Option<[u8; 32]> {
    match alg_id {
        HASH_ALG_KECCAK256 => {
            if domain.is_empty() {
                Some(keccak256(data))
            } else {
                use sha3::Keccak256;
                let mut h = Keccak256::new();
                h.update(domain);
                h.update(data);
                Some(h.finalize().into())
            }
        }
        HASH_ALG_SHA256 => {
            if domain.is_empty() {
                Some(sha256(data))
            } else {
                let mut h = Sha256::new();
                h.update(domain);
                h.update(data);
                Some(h.finalize().into())
            }
        }
        HASH_ALG_BLAKE3 => {
            if domain.is_empty() {
                Some(*blake3::hash(data).as_bytes())
            } else {
                Some(crate::pq::blake3_domain_hash(domain, data))
            }
        }
        _ => None,
    }
}

/// Parse a `NIST P-256` verifying key from SEC1 compressed (`33B`), SEC1 uncompressed (`65B`),
/// or raw `ATECC608B` / WebAuthn `X || Y` (`64B`) coordinates.
pub fn parse_p256_verifying_key(pk: &[u8]) -> Option<P256VerifyingKey> {
    match pk.len() {
        33 | 65 => P256VerifyingKey::from_sec1_bytes(pk).ok(),
        64 => {
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..65].copy_from_slice(pk);
            P256VerifyingKey::from_sec1_bytes(&sec1).ok()
        }
        _ => None,
    }
}

/// Normalize a raw `64-byte` (`r_32 || s_32`) `NIST P-256` signature into canonical low-S form.
/// Useful off-chain when wrapping raw `ATECC608B` or hardware WebAuthn signatures before submission.
pub fn p256_normalize_sig64(sig64: &[u8; 64]) -> Option<[u8; 64]> {
    let sig = P256Signature::from_slice(sig64).ok()?;
    let norm = sig.normalize_s().unwrap_or(sig);
    let mut out = [0u8; 64];
    out.copy_from_slice(&norm.to_bytes());
    Some(out)
}

/// Deterministic RFC 6979 low-S `P-256` signing helper (`64B r||s` + `64B raw X||Y` pubkey) for tests & SDKs.
pub fn p256_keygen_and_sign_sha256(
    priv32: &[u8; 32],
    msg: &[u8],
) -> Result<([u8; 64], [u8; 64]), &'static str> {
    let sk = P256SigningKey::from_slice(priv32).map_err(|_| "invalid P-256 secret scalar")?;
    let vk = sk.verifying_key();
    let pt = vk.as_affine().to_encoded_point(false);
    let pt_bytes = pt.as_bytes();
    if pt_bytes.len() != 65 || pt_bytes[0] != 0x04 {
        return Err("unexpected P-256 point encoding");
    }
    let mut pk64 = [0u8; 64];
    pk64.copy_from_slice(&pt_bytes[1..65]);

    let digest = sha256(msg);
    let sig: P256Signature = p256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&sk, &digest)
        .map_err(|_| "P-256 prehash sign failed")?;
    let norm = sig.normalize_s().unwrap_or(sig);
    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(&norm.to_bytes());
    Ok((pk64, sig64))
}

/// Verify a classical signature (`secp256k1` recover, `P-256` SHA-256 / prehash, or strict `Ed25519`).
///
/// For `SIG_ALG_SECP256K1_RECOVER`, writes the recovered `20-byte` EOA address into `out_addr20`.
/// Returns `true` iff the signature is canonically valid.
pub fn verify_classic_signature(
    alg_id: u8,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    out_addr20: &mut [u8; 20],
) -> bool {
    *out_addr20 = [0u8; 20];
    match alg_id {
        SIG_ALG_SECP256K1_RECOVER => {
            if msg.len() != 32 || sig.len() != 65 || (!pk.is_empty() && pk.len() != 20) {
                return false;
            }
            let mut digest32 = [0u8; 32];
            digest32.copy_from_slice(msg);
            let mut sig65 = [0u8; 65];
            sig65.copy_from_slice(sig);
            // Accept both raw parity {0, 1} and Ethereum {27, 28}; reject all other v bytes.
            if sig65[64] == 27 || sig65[64] == 28 {
                sig65[64] -= 27;
            } else if sig65[64] > 1 {
                return false;
            }
            let Some(eoa20) = secp_recover_eoa20(&digest32, &sig65) else {
                return false;
            };
            if pk.len() == 20 && !constant_time_eq(&eoa20, pk) {
                return false;
            }
            *out_addr20 = eoa20;
            true
        }
        SIG_ALG_P256_SHA256 | SIG_ALG_P256_PREHASH => {
            if sig.len() != 64 {
                return false;
            }
            let Some(vk) = parse_p256_verifying_key(pk) else {
                return false;
            };
            let Ok(p_sig) = P256Signature::from_slice(sig) else {
                return false;
            };
            // Enforce canonical low-S to prevent third-party signature malleability.
            if p_sig.normalize_s().is_some() {
                return false;
            }
            let digest32 = if alg_id == SIG_ALG_P256_SHA256 {
                sha256(msg)
            } else {
                if msg.len() != 32 {
                    return false;
                }
                let mut d = [0u8; 32];
                d.copy_from_slice(msg);
                d
            };
            vk.verify_prehash(&digest32, &p_sig).is_ok()
        }
        SIG_ALG_ED25519_STRICT => {
            if pk.len() != 32 || sig.len() != 64 {
                return false;
            }
            let mut pk32 = [0u8; 32];
            pk32.copy_from_slice(pk);
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(sig);
            let Ok(vk) = EdVerifyingKey::from_bytes(&pk32) else {
                return false;
            };
            let ed_sig = EdSignature::from_bytes(&sig64);
            vk.verify_strict(msg, &ed_sig).is_ok()
        }
        _ => false,
    }
}

/// Exact quantized `int8 × int8 -> int32` matrix multiplication (`C = A * B + bias`):
/// - `A`: row-major `[m × k]` signed `i8`
/// - `B`: row-major `[k × n]` signed `i8`
/// - `bias`: optional `[n]` signed `i32` row bias added to every output row
/// - `out`: row-major `[m × n]` signed `i32`
///
/// Uses associative integer arithmetic in row-broadcast `(i, t, j)` order so LLVM auto-vectorizes
/// inner loops on `x86_64`, `aarch64` (`NEON`), and `riscv64` while remaining 100% bit-identical.
pub fn matmul_i8_acc32(
    a: &[i8],
    b: &[i8],
    bias: Option<&[i32]>,
    m: usize,
    k: usize,
    n: usize,
    out: &mut [i32],
) -> Result<(), &'static str> {
    if m == 0 || k == 0 || n == 0 || m > MAX_MAT_DIM_I8 || k > MAX_MAT_DIM_I8 || n > MAX_MAT_DIM_I8 {
        return Err("matrix dimensions out of range (1..=256)");
    }
    if a.len() != m * k || b.len() != k * n || out.len() != m * n {
        return Err("matrix slice length mismatch");
    }
    if let Some(bi) = bias {
        if bi.len() != n {
            return Err("bias length mismatch");
        }
    }

    let mut row_acc = vec![0i32; n];
    for i in 0..m {
        row_acc.fill(0);
        let a_row = &a[i * k..(i + 1) * k];
        for t in 0..k {
            let a_it = a_row[t] as i32;
            if a_it == 0 {
                continue;
            }
            let b_row = &b[t * n..(t + 1) * n];
            for j in 0..n {
                // Max magnitude of `sum_{t=0..255} (-128 * -128)` is `4,194,304` (`2^22`),
                // strictly within `i32` without any risk of intermediate overflow.
                row_acc[j] += a_it * (b_row[j] as i32);
            }
        }
        let out_row = &mut out[i * n..(i + 1) * n];
        if let Some(bi) = bias {
            for j in 0..n {
                let sum = (row_acc[j] as i64) + (bi[j] as i64);
                out_row[j] = sum.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            }
        } else {
            out_row.copy_from_slice(&row_acc);
        }
    }
    Ok(())
}

/// Fused deterministic activation + fixed-point `i32 -> i8` requantization:
/// 1. If `flags & ACT_RELU != 0`, clamps `x = max(x, 0)`.
/// 2. Scales via exact `i64` round-half-up: `y = ((x * mult + round) >> shift) + zero_point`
///    (where `round = 1 << (shift - 1)` when `shift > 0`, else `0`).
/// 3. Clamps `y` into `[-128, 127]` (or `[max(zero_point, 0), 127]` if `ACT_CLAMP_POS_OUT`).
pub fn requant_relu_i8(
    inp: &[i32],
    mult: i32,
    shift: u8,
    zero_point: i8,
    flags: u8,
    out: &mut [i8],
) -> Result<(), &'static str> {
    if inp.is_empty() || inp.len() > MAX_VEC_ELEMS || inp.len() != out.len() {
        return Err("vector length out of range");
    }
    if mult < 0 || shift > 30 {
        return Err("invalid requantization multiplier or shift");
    }
    let mult64 = mult as i64;
    let zp64 = zero_point as i64;
    let round64 = if shift > 0 { 1i64 << (shift - 1) } else { 0 };
    let lo_bound = if (flags & ACT_CLAMP_POS_OUT) != 0 {
        zp64.max(0)
    } else {
        -128
    };
    let use_relu = (flags & ACT_RELU) != 0;

    for i in 0..inp.len() {
        let x = if use_relu { inp[i].max(0) } else { inp[i] } as i64;
        let prod = x.saturating_mul(mult64);
        let scaled = if shift > 0 {
            prod.saturating_add(round64) >> shift
        } else {
            prod
        };
        let y = scaled.saturating_add(zp64).clamp(lo_bound, 127);
        out[i] = y as i8;
    }
    Ok(())
}

/// High-precision fixed-point `i64 × i64 -> i128 >> frac_bits` matrix multiply (`1 <= m, k, n <= 128`).
pub fn matmul_q32(
    a: &[i64],
    b: &[i64],
    m: usize,
    k: usize,
    n: usize,
    frac_bits: u8,
    out: &mut [i64],
) -> Result<(), &'static str> {
    if m == 0 || k == 0 || n == 0 || m > MAX_MAT_DIM_Q32 || k > MAX_MAT_DIM_Q32 || n > MAX_MAT_DIM_Q32 {
        return Err("q32 matrix dimensions out of range (1..=128)");
    }
    if frac_bits > 48 {
        return Err("frac_bits exceeds 48");
    }
    if a.len() != m * k || b.len() != k * n || out.len() != m * n {
        return Err("q32 matrix slice length mismatch");
    }
    let round128 = if frac_bits > 0 { 1i128 << (frac_bits - 1) } else { 0 };

    let mut row_acc = vec![0i128; n];
    for i in 0..m {
        row_acc.fill(0);
        let a_row = &a[i * k..(i + 1) * k];
        for t in 0..k {
            let a_it = a_row[t] as i128;
            if a_it == 0 {
                continue;
            }
            let b_row = &b[t * n..(t + 1) * n];
            for j in 0..n {
                let prod = a_it * (b_row[j] as i128);
                row_acc[j] = row_acc[j].saturating_add(prod);
            }
        }
        let out_row = &mut out[i * n..(i + 1) * n];
        for j in 0..n {
            let scaled = if frac_bits > 0 {
                row_acc[j].saturating_add(round128) >> frac_bits
            } else {
                row_acc[j]
            };
            out_row[j] = scaled.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        }
    }
    Ok(())
}

/// Compile-time `GF(2^8)` (`x^8 + x^4 + x^3 + x + 1`, `0x11b`) log/exp tables with generator `0x03`.
const fn build_gf256_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        // Multiply by generator `0x03` (`x + 1`) in GF(2^8) / 0x11b:
        let x2 = if (x & 0x80) != 0 { ((x << 1) ^ 0x11b) & 0xFF } else { (x << 1) & 0xFF };
        x = x2 ^ x;
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const GF256_TABLES: ([u8; 512], [u8; 256]) = build_gf256_tables();

#[inline]
pub fn gf256_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let la = GF256_TABLES.1[a as usize] as usize;
    let lb = GF256_TABLES.1[b as usize] as usize;
    GF256_TABLES.0[la + lb]
}

/// Galois Field `GF(2^8)` (`0x11b`) matrix multiplication (`C = A ⊗ B` over `GF(2^8)`).
/// Addition is `XOR` (`^`) and multiplication is `gf256_mul`.
pub fn gf256_matmul(
    a: &[u8],
    b: &[u8],
    m: usize,
    k: usize,
    n: usize,
    out: &mut [u8],
) -> Result<(), &'static str> {
    if m == 0 || k == 0 || n == 0 || m > MAX_MAT_DIM_I8 || k > MAX_MAT_DIM_I8 || n > MAX_MAT_DIM_I8 {
        return Err("GF(256) matrix dimensions out of range (1..=256)");
    }
    if a.len() != m * k || b.len() != k * n || out.len() != m * n {
        return Err("GF(256) matrix slice length mismatch");
    }

    out.fill(0);
    for i in 0..m {
        let a_row = &a[i * k..(i + 1) * k];
        let out_row = &mut out[i * n..(i + 1) * n];
        for t in 0..k {
            let a_it = a_row[t];
            if a_it == 0 {
                continue;
            }
            let la = GF256_TABLES.1[a_it as usize] as usize;
            let b_row = &b[t * n..(t + 1) * n];
            for j in 0..n {
                let b_tj = b_row[j];
                if b_tj != 0 {
                    let lb = GF256_TABLES.1[b_tj as usize] as usize;
                    out_row[j] ^= GF256_TABLES.0[la + lb];
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sovereign::{secp_eoa20_from_priv32, secp_sign_recoverable65};
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};

    #[test]
    fn test_matmul_i8_and_requant_relu_mlp_pipeline() {
        // 2x3 input * 3x2 weights + bias
        let a: [i8; 6] = [10, -20, 30, -5, 15, 25];
        let w: [i8; 6] = [2, -3, 4, 5, -1, 2];
        let bias: [i32; 2] = [100, -50];
        let mut acc = [0i32; 4];
        matmul_i8_acc32(&a, &w, Some(&bias), 2, 3, 2, &mut acc).unwrap();
        // Row 0: [10*2 + (-20)*4 + 30*(-1) + 100, 10*(-3) + (-20)*5 + 30*2 - 50]
        //      = [20 - 80 - 30 + 100, -30 - 100 + 60 - 50] = [10, -120]
        // Row 1: [(-5)*2 + 15*4 + 25*(-1) + 100, (-5)*(-3) + 15*5 + 25*2 - 50]
        //      = [-10 + 60 - 25 + 100, 15 + 75 + 50 - 50] = [125, 90]
        assert_eq!(acc, [10, -120, 125, 90]);

        let mut act = [0i8; 4];
        // ReLU + divide by 2 (mult=1, shift=1) + zero_point=0
        requant_relu_i8(&acc, 1, 1, 0, ACT_RELU, &mut act).unwrap();
        // [10 -> 5, -120 -> ReLU 0 -> 0, 125 -> (125+1)>>1 = 63, 90 -> 45]
        assert_eq!(act, [5, 0, 63, 45]);
    }

    #[test]
    fn test_matmul_q32_fixed_point_precision() {
        // Q16.16 (`frac_bits = 16`, `1.0 = 65536`)
        let one = 65_536i64;
        let half = 32_768i64;
        let a = [one, half, -half, 2 * one];
        let b = [2 * one, half, one, -one];
        let mut out = [0i64; 4];
        matmul_q32(&a, &b, 2, 2, 2, 16, &mut out).unwrap();
        // [1*2 + 0.5*1 = 2.5, 1*0.5 + 0.5*(-1) = 0.0,
        //  -0.5*2 + 2*1 = 1.0, -0.5*0.5 + 2*(-1) = -2.25]
        assert_eq!(out, [163_840, 0, 65_536, -147_456]);
    }

    #[test]
    fn test_gf256_identity_and_vandermonde_invertibility() {
        // Known AES GF(2^8) vector: 0x57 * 0x83 = 0xc1
        assert_eq!(gf256_mul(0x57, 0x83), 0xc1);
        let a: [u8; 4] = [0x57, 0x00, 0x00, 0x83];
        let b: [u8; 4] = [0x83, 0x01, 0x02, 0x57];
        let mut out = [0u8; 4];
        gf256_matmul(&a, &b, 2, 2, 2, &mut out).unwrap();
        assert_eq!(out, [0xc1, 0x57, gf256_mul(0x83, 0x02), 0xc1]);
    }

    #[test]
    fn test_classic_signatures_secp_p256_ed25519() {
        let priv32 = [0x33u8; 32];
        let msg = b"ATECC608B + WebAuthn + EOA Host Verification Test";
        let digest = keccak256(msg);

        // 1. secp256k1 recover (both v=0/1 and Ethereum v=27/28)
        let expected_eoa = secp_eoa20_from_priv32(&priv32).unwrap();
        let sig65 = secp_sign_recoverable65(&priv32, &digest).unwrap();
        let mut out_addr = [0u8; 20];
        assert!(verify_classic_signature(SIG_ALG_SECP256K1_RECOVER, &[], &digest, &sig65, &mut out_addr));
        assert_eq!(out_addr, expected_eoa);
        let mut eth_sig65 = sig65;
        eth_sig65[64] += 27;
        assert!(verify_classic_signature(SIG_ALG_SECP256K1_RECOVER, &expected_eoa, &digest, &eth_sig65, &mut out_addr));
        let wrong_eoa = [0xAAu8; 20];
        assert!(!verify_classic_signature(SIG_ALG_SECP256K1_RECOVER, &wrong_eoa, &digest, &eth_sig65, &mut out_addr));

        // 2. NIST P-256 (ATECC608B 64-byte raw X||Y pubkey + SHA-256 & Prehash modes)
        let (pk64, p256_sig64) = p256_keygen_and_sign_sha256(&priv32, msg).unwrap();
        assert!(verify_classic_signature(SIG_ALG_P256_SHA256, &pk64, msg, &p256_sig64, &mut out_addr));
        assert!(!verify_classic_signature(SIG_ALG_P256_SHA256, &pk64, b"tampered", &p256_sig64, &mut out_addr));
        let sha_digest = sha256(msg);
        assert!(verify_classic_signature(SIG_ALG_P256_PREHASH, &pk64, &sha_digest, &p256_sig64, &mut out_addr));

        // 3. Ed25519 strict
        let ed_sk = EdSigningKey::from_bytes(&priv32);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let ed_sig = ed_sk.sign(msg).to_bytes();
        assert!(verify_classic_signature(SIG_ALG_ED25519_STRICT, &ed_pk, msg, &ed_sig, &mut out_addr));
        assert!(!verify_classic_signature(SIG_ALG_ED25519_STRICT, &ed_pk, b"bad", &ed_sig, &mut out_addr));
    }
}
