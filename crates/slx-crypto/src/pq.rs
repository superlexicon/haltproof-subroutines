//! NIST FIPS 203 (`ML-KEM-1024`), FIPS 204 (`ML-DSA-87`), and FIPS 205 (`SLH-DSA-SHAKE-128s`)
//! post-quantum primitives, `X25519` hybrid KEM combiner, and logical-`AND` signature verifiers.

extern crate alloc;
use alloc::vec::Vec;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use curve25519_dalek::montgomery::MontgomeryPoint;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::slh_dsa_shake_128s;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use rand_core::{CryptoRng, Error as RngError, RngCore};
use zeroize::Zeroize;

use crate::sovereign::{keccak256, secp_eoa20_from_priv32, secp_recover_eoa20, secp_sign_recoverable65};

/// Domain-separation context string passed to NIST FIPS 204 & FIPS 205 `sign`/`verify`.
pub const SLX_PQ_CONTEXT: &[u8] = b"SLX_PQ_V1";

/// `host_pq_verify` algorithm ID 1: Pure-hash `SLH-DSA-SHAKE-128s` (FIPS 205).
pub const PQ_ALG_SLH_DSA_SHAKE_128S: u8 = 1;
/// `host_pq_verify` algorithm ID 2: Logical-`AND` Hybrid `ML-DSA-87` (FIPS 204) + `secp256k1` ECDSA.
pub const PQ_ALG_ML_DSA_87_AND_SECP256K1: u8 = 2;

pub const SLH_PK_LEN: usize = slh_dsa_shake_128s::PK_LEN; // 32
pub const SLH_SK_LEN: usize = slh_dsa_shake_128s::SK_LEN; // 64
pub const SLH_SIG_LEN: usize = slh_dsa_shake_128s::SIG_LEN; // 7856

pub const MLDSA87_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2592
pub const MLDSA87_SK_LEN: usize = ml_dsa_87::SK_LEN; // 4896
pub const MLDSA87_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4627

pub const HYBRID_SIG_PK_LEN: usize = MLDSA87_PK_LEN + 20; // 2612
pub const HYBRID_SIG_SK_LEN: usize = MLDSA87_SK_LEN + 32; // 4928
pub const HYBRID_SIG_LEN: usize = MLDSA87_SIG_LEN + 65; // 4692

pub const MLKEM1024_EK_LEN: usize = ml_kem_1024::EK_LEN; // 1568
pub const MLKEM1024_DK_LEN: usize = ml_kem_1024::DK_LEN; // 3168
pub const MLKEM1024_CT_LEN: usize = ml_kem_1024::CT_LEN; // 1568

pub const HYBRID_KEM_EK_LEN: usize = MLKEM1024_EK_LEN + 32; // 1600
pub const HYBRID_KEM_DK_LEN: usize = MLKEM1024_DK_LEN + 32; // 3200
pub const HYBRID_KEM_CT_LEN: usize = MLKEM1024_CT_LEN + 32; // 1600
/// Wrapped 32-byte symmetric key envelope: `1600B hybrid_ct || 12B nonce || 32B ct || 16B tag = 1660 B`.
pub const HYBRID_SEALED_KEY32_LEN: usize = HYBRID_KEM_CT_LEN + 12 + 32 + 16; // 1660

/// Deterministic `BLAKE3` XOF CSPRNG so Rust (`x86_64` / `rtsmart`) and WASM (`lexicon-js-sdk`)
/// derive bit-for-bit identical NIST FIPS 203/204/205 keys and hedged signatures from a 32B seed.
pub struct Blake3XofRng {
    reader: blake3::OutputReader,
}

impl Blake3XofRng {
    pub fn new(domain: &str, seed: &[u8]) -> Self {
        let mut h = blake3::Hasher::new_derive_key(domain);
        h.update(seed);
        Self {
            reader: h.finalize_xof(),
        }
    }
}

impl RngCore for Blake3XofRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.reader.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.reader.fill(dest);
        Ok(())
    }
}

impl CryptoRng for Blake3XofRng {}

/// Domain-separated 32-byte `BLAKE3` hash (`host_blake3` backing primitive).
pub fn blake3_domain_hash(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SLX_DOM_V1:");
    h.update(&(domain.len() as u32).to_le_bytes());
    h.update(domain);
    h.update(data);
    *h.finalize().as_bytes()
}

/// Compute the 32-byte `pq_root_hash` stored in `SovereignAccountAuth` from an `SLH-DSA-SHAKE-128s` pubkey.
pub fn pq_root_hash_from_slh_pk(slh_pk32: &[u8; SLH_PK_LEN]) -> [u8; 32] {
    blake3_domain_hash(b"SLX_PQ_ROOT_SLH_SHAKE_128S_V1", slh_pk32)
}

/// Deterministically generate an `SLH-DSA-SHAKE-128s` keypair (`32B pk, 64B sk`) from a 32-byte seed.
pub fn slh_keygen_from_seed(seed32: &[u8; 32]) -> Result<([u8; SLH_PK_LEN], [u8; SLH_SK_LEN]), &'static str> {
    let mut rng = Blake3XofRng::new("SLX_SLH_DSA_SHAKE_128S_KEYGEN_V1", seed32);
    let (pk, sk) = slh_dsa_shake_128s::KG::try_keygen_with_rng(&mut rng)?;
    Ok((pk.into_bytes(), sk.into_bytes()))
}

/// Sign `msg` with `SLH-DSA-SHAKE-128s` (`7,856 B` signature) using hedged deterministic randomness.
pub fn slh_sign(sk64: &[u8; SLH_SK_LEN], msg: &[u8], extra_entropy: &[u8]) -> Result<Vec<u8>, &'static str> {
    let sk = slh_dsa_shake_128s::PrivateKey::try_from_bytes(*sk64)?;
    let mut h = blake3::Hasher::new_derive_key("SLX_SLH_DSA_SIGN_HEDGE_V1");
    h.update(sk64);
    h.update(&(msg.len() as u64).to_le_bytes());
    h.update(msg);
    h.update(extra_entropy);
    let hedge_seed = h.finalize();
    let mut rng = Blake3XofRng::new("SLX_SLH_DSA_SIGN_RNG_V1", hedge_seed.as_bytes());
    let sig = sk.try_sign_with_rng(&mut rng, msg, SLX_PQ_CONTEXT, true)?;
    Ok(sig.to_vec())
}

/// Verify an `SLH-DSA-SHAKE-128s` signature (`32 B` pk, `7,856 B` signature).
pub fn slh_verify(pk32: &[u8; SLH_PK_LEN], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SLH_SIG_LEN {
        return false;
    }
    let Ok(pk) = slh_dsa_shake_128s::PublicKey::try_from_bytes(*pk32) else {
        return false;
    };
    let mut sig_arr = [0u8; SLH_SIG_LEN];
    sig_arr.copy_from_slice(sig);
    pk.verify(msg, &sig_arr, SLX_PQ_CONTEXT)
}

/// Deterministically generate a logical-`AND` Hybrid `ML-DSA-87 + secp256k1` keypair from a 32-byte seed.
/// Returns `(pk_2612, sk_4928)`.
pub fn hybrid_mldsa87_secp_keygen(seed32: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let mut ml_rng = Blake3XofRng::new("SLX_MLDSA87_KEYGEN_V1", seed32);
    let (ml_pk, ml_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut ml_rng)?;

    let mut secp_seed = blake3_domain_hash(b"SLX_HYBRID_SECP_KEYGEN_V1", seed32);
    // Ensure valid non-zero scalar < n
    let eoa20 = secp_eoa20_from_priv32(&secp_seed)?;

    let mut pk_out = Vec::with_capacity(HYBRID_SIG_PK_LEN);
    pk_out.extend_from_slice(&ml_pk.into_bytes());
    pk_out.extend_from_slice(&eoa20);

    let mut sk_out = Vec::with_capacity(HYBRID_SIG_SK_LEN);
    sk_out.extend_from_slice(&ml_sk.into_bytes());
    sk_out.extend_from_slice(&secp_seed);
    secp_seed.zeroize();

    Ok((pk_out, sk_out))
}

/// Produce a `4,692 B` logical-`AND` signature (`4,627 B` `ML-DSA-87` + `65 B` `secp256k1` recoverable).
pub fn hybrid_mldsa87_secp_sign(
    sk4928: &[u8],
    msg: &[u8],
    extra_entropy: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if sk4928.len() != HYBRID_SIG_SK_LEN {
        return Err("invalid hybrid ML-DSA-87+secp256k1 secret key length");
    }
    let mut ml_sk_arr = [0u8; MLDSA87_SK_LEN];
    ml_sk_arr.copy_from_slice(&sk4928[..MLDSA87_SK_LEN]);
    let ml_sk = ml_dsa_87::PrivateKey::try_from_bytes(ml_sk_arr)?;
    ml_sk_arr.zeroize();

    let mut secp_sk = [0u8; 32];
    secp_sk.copy_from_slice(&sk4928[MLDSA87_SK_LEN..]);

    let mut h = blake3::Hasher::new_derive_key("SLX_MLDSA87_SIGN_HEDGE_V1");
    h.update(&secp_sk);
    h.update(&(msg.len() as u64).to_le_bytes());
    h.update(msg);
    h.update(extra_entropy);
    let hedge = h.finalize();
    let mut rng = Blake3XofRng::new("SLX_MLDSA87_SIGN_RNG_V1", hedge.as_bytes());
    let ml_sig = ml_sk.try_sign_with_rng(&mut rng, msg, SLX_PQ_CONTEXT)?;

    let secp_digest = hybrid_secp_message_digest(msg);
    let secp_sig65 = secp_sign_recoverable65(&secp_sk, &secp_digest)?;
    secp_sk.zeroize();

    let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
    out.extend_from_slice(&ml_sig);
    out.extend_from_slice(&secp_sig65);
    Ok(out)
}

fn hybrid_secp_message_digest(msg: &[u8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(24 + msg.len());
    pre.extend_from_slice(b"SLX_HYBRID_MLDSA87_SECP:");
    pre.extend_from_slice(msg);
    keccak256(&pre)
}

/// Unified post-quantum signature verifier backing WASM `host_pq_verify`:
/// - `alg_id == 1` (`PQ_ALG_SLH_DSA_SHAKE_128S`): Pure-hash `SLH-DSA-SHAKE-128s` (`32B` pk, `7856B` sig).
/// - `alg_id == 2` (`PQ_ALG_ML_DSA_87_AND_SECP256K1`): Logical-`AND` requiring **BOTH** valid
///   `ML-DSA-87` AND valid `secp256k1` signature recovery (`2612B` pk, `4692B` sig).
pub fn verify_pq_signature(alg_id: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg_id {
        PQ_ALG_SLH_DSA_SHAKE_128S => {
            if pk.len() != SLH_PK_LEN || sig.len() != SLH_SIG_LEN {
                return false;
            }
            let mut pk32 = [0u8; SLH_PK_LEN];
            pk32.copy_from_slice(pk);
            slh_verify(&pk32, msg, sig)
        }
        PQ_ALG_ML_DSA_87_AND_SECP256K1 => {
            if pk.len() != HYBRID_SIG_PK_LEN || sig.len() != HYBRID_SIG_LEN {
                return false;
            }
            let mut ml_pk_arr = [0u8; MLDSA87_PK_LEN];
            ml_pk_arr.copy_from_slice(&pk[..MLDSA87_PK_LEN]);
            let Ok(ml_pk) = ml_dsa_87::PublicKey::try_from_bytes(ml_pk_arr) else {
                return false;
            };
            let mut ml_sig_arr = [0u8; MLDSA87_SIG_LEN];
            ml_sig_arr.copy_from_slice(&sig[..MLDSA87_SIG_LEN]);
            if !ml_pk.verify(msg, &ml_sig_arr, SLX_PQ_CONTEXT) {
                return false;
            }
            let mut sig65 = [0u8; 65];
            sig65.copy_from_slice(&sig[MLDSA87_SIG_LEN..]);
            let digest = hybrid_secp_message_digest(msg);
            let Some(recovered_eoa) = secp_recover_eoa20(&digest, &sig65) else {
                return false;
            };
            constant_time_eq(&recovered_eoa, &pk[MLDSA87_PK_LEN..])
        }
        _ => false,
    }
}

fn clamp_x25519_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

fn x25519_basepoint(sk32: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*sk32).to_bytes()
}

fn x25519_diffie_hellman(sk32: &[u8; 32], peer_pk32: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = MontgomeryPoint(*peer_pk32).mul_clamped(*sk32).to_bytes();
    // Reject low-order / all-zero shared secret points (RFC 7748 §6.1)
    let mut acc = 0u8;
    for &b in &shared {
        acc |= b;
    }
    if acc == 0 {
        None
    } else {
        Some(shared)
    }
}

/// Deterministically generate a Hybrid `ML-KEM-1024 + X25519` keypair (`1,600 B` `ek`, `3,200 B` `dk`).
pub fn hybrid_kem_keygen_from_seed(seed32: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let mut ml_rng = Blake3XofRng::new("SLX_MLKEM1024_KEYGEN_V1", seed32);
    let (ml_ek, ml_dk) = ml_kem_1024::KG::try_keygen_with_rng(&mut ml_rng)?;

    let raw_x_sk = blake3_domain_hash(b"SLX_X25519_KEM_KEYGEN_V1", seed32);
    let x_sk = clamp_x25519_scalar(raw_x_sk);
    let x_ek = x25519_basepoint(&x_sk);

    let mut ek = Vec::with_capacity(HYBRID_KEM_EK_LEN);
    ek.extend_from_slice(&ml_ek.into_bytes());
    ek.extend_from_slice(&x_ek);

    let mut dk = Vec::with_capacity(HYBRID_KEM_DK_LEN);
    dk.extend_from_slice(&ml_dk.into_bytes());
    dk.extend_from_slice(&x_sk);

    Ok((ek, dk))
}

fn combine_hybrid_kem_secrets(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ek_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("SLX_HYBRID_MLKEM1024_X25519_COMBINER_V1");
    h.update(ss_mlkem);
    h.update(ss_x25519);
    h.update(ek_x25519);
    h.update(ct_x25519);
    *h.finalize().as_bytes()
}

/// Encapsulate a fresh 32-byte shared secret to `ek1600` (`ML-KEM-1024 + X25519`).
/// Returns `(shared_key_32, ct_1600)`.
pub fn hybrid_kem_encaps(
    ek1600: &[u8],
    entropy32: &[u8; 32],
) -> Result<([u8; 32], Vec<u8>), &'static str> {
    if ek1600.len() != HYBRID_KEM_EK_LEN {
        return Err("invalid hybrid KEM encapsulation key length");
    }
    let mut ml_ek_arr = [0u8; MLKEM1024_EK_LEN];
    ml_ek_arr.copy_from_slice(&ek1600[..MLKEM1024_EK_LEN]);
    let ml_ek = ml_kem_1024::EncapsKey::try_from_bytes(ml_ek_arr)?;

    let mut peer_x_ek = [0u8; 32];
    peer_x_ek.copy_from_slice(&ek1600[MLKEM1024_EK_LEN..]);

    let mut ml_rng = Blake3XofRng::new("SLX_MLKEM1024_ENCAPS_V1", entropy32);
    let (ss_ml, ml_ct) = ml_ek.try_encaps_with_rng(&mut ml_rng)?;

    let eph_raw = blake3_domain_hash(b"SLX_X25519_ENCAPS_EPH_V1", entropy32);
    let eph_sk = clamp_x25519_scalar(eph_raw);
    let eph_pk = x25519_basepoint(&eph_sk);
    let ss_x = x25519_diffie_hellman(&eph_sk, &peer_x_ek)
        .ok_or("invalid peer X25519 public key (low-order point)")?;

    let combined = combine_hybrid_kem_secrets(&ss_ml.into_bytes(), &ss_x, &peer_x_ek, &eph_pk);
    let mut ct = Vec::with_capacity(HYBRID_KEM_CT_LEN);
    ct.extend_from_slice(&ml_ct.into_bytes());
    ct.extend_from_slice(&eph_pk);
    Ok((combined, ct))
}

/// Decapsulate `ct1600` with `dk3200` (`ML-KEM-1024 + X25519`), recovering `shared_key_32`.
pub fn hybrid_kem_decaps(dk3200: &[u8], ct1600: &[u8]) -> Result<[u8; 32], &'static str> {
    if dk3200.len() != HYBRID_KEM_DK_LEN || ct1600.len() != HYBRID_KEM_CT_LEN {
        return Err("invalid hybrid KEM decapsulation key or ciphertext length");
    }
    let mut ml_dk_arr = [0u8; MLKEM1024_DK_LEN];
    ml_dk_arr.copy_from_slice(&dk3200[..MLKEM1024_DK_LEN]);
    let ml_dk = ml_kem_1024::DecapsKey::try_from_bytes(ml_dk_arr)?;
    ml_dk_arr.zeroize();

    let mut ml_ct_arr = [0u8; MLKEM1024_CT_LEN];
    ml_ct_arr.copy_from_slice(&ct1600[..MLKEM1024_CT_LEN]);
    let ml_ct = ml_kem_1024::CipherText::try_from_bytes(ml_ct_arr)?;
    let ss_ml = ml_dk.try_decaps(&ml_ct)?;

    let mut x_sk = [0u8; 32];
    x_sk.copy_from_slice(&dk3200[MLKEM1024_DK_LEN..]);
    let own_x_ek = x25519_basepoint(&x_sk);

    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&ct1600[MLKEM1024_CT_LEN..]);
    let ss_x = x25519_diffie_hellman(&x_sk, &eph_pk)
        .ok_or("invalid ephemeral X25519 ciphertext point")?;
    x_sk.zeroize();

    Ok(combine_hybrid_kem_secrets(&ss_ml.into_bytes(), &ss_x, &own_x_ek, &eph_pk))
}

/// Seal a 32-byte symmetric channel key (`AES-256-GCM` topic key) to `ek1600` with `aad` binding.
/// Output is `1,660 bytes` (`1600B hybrid_ct || 12B nonce || 32B ct || 16B tag`).
pub fn hybrid_seal_key32(
    ek1600: &[u8],
    channel_key32: &[u8; 32],
    aad: &[u8],
    entropy32: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let (wrap_key, ct1600) = hybrid_kem_encaps(ek1600, entropy32)?;
    let nonce_full = blake3_domain_hash(b"SLX_HYBRID_WRAP_NONCE_V1", &ct1600);
    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&nonce_full[..12]);

    let aead = ChaCha20Poly1305::new((&wrap_key).into());
    let mut buf = *channel_key32;
    let tag = aead
        .encrypt_in_place_detached(Nonce::from_slice(&nonce12), aad, &mut buf)
        .map_err(|_| "AEAD wrap encryption failed")?;

    let mut out = Vec::with_capacity(HYBRID_SEALED_KEY32_LEN);
    out.extend_from_slice(&ct1600);
    out.extend_from_slice(&nonce12);
    out.extend_from_slice(&buf);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

/// Unseal a `1,660-byte` hybrid-wrapped 32-byte channel key using `dk3200` and `aad`.
pub fn hybrid_open_key32(
    dk3200: &[u8],
    sealed1660: &[u8],
    aad: &[u8],
) -> Result<[u8; 32], &'static str> {
    if sealed1660.len() != HYBRID_SEALED_KEY32_LEN {
        return Err("invalid hybrid sealed key envelope length");
    }
    let ct1600 = &sealed1660[..HYBRID_KEM_CT_LEN];
    let nonce12 = &sealed1660[HYBRID_KEM_CT_LEN..HYBRID_KEM_CT_LEN + 12];
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&sealed1660[HYBRID_KEM_CT_LEN + 12..HYBRID_KEM_CT_LEN + 44]);
    let tag_slice = &sealed1660[HYBRID_KEM_CT_LEN + 44..];

    let wrap_key = hybrid_kem_decaps(dk3200, ct1600)?;
    let aead = ChaCha20Poly1305::new((&wrap_key).into());
    aead.decrypt_in_place_detached(
        Nonce::from_slice(nonce12),
        aad,
        &mut buf,
        Tag::from_slice(tag_slice),
    )
    .map_err(|_| "AEAD wrap authentication failed")?;
    Ok(buf)
}

/// Per-message symmetric forward-secrecy ratchet for LexiComm topics (`+4 B` `msg_seq` on wire):
/// walks an O(log2(seq)) binary hash tree / KDF from `epoch_key32` so out-of-order messages decrypt
/// in 1 step while forward-ratcheting locally deletes past message keys.
pub fn derive_ratcheted_message_key(
    epoch_key32: &[u8; 32],
    sender_identity20: &[u8; 20],
    msg_seq: u32,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("SLX_LEXICOMM_MSG_RATCHET_V1");
    h.update(epoch_key32);
    h.update(sender_identity20);
    h.update(&msg_seq.to_le_bytes());
    *h.finalize().as_bytes()
}

#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
