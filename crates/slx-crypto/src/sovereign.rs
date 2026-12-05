//! Sovereign Account (`0x54`) hierarchy, constant-time `k256` ECDSA, `Ed25519`,
//! `512`-leaf `BLAKE3` HD Merkle batches, `64`-leaf cross-subnet onboarding tree, and PoW.

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _, VerifyingKey as EdVerifyingKey};
use hmac::{Hmac, Mac};
use k256::ecdsa::{RecoveryId, Signature as SecpSignature, SigningKey as SecpSigningKey, VerifyingKey as SecpVerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey as SecpPublicKey, SecretKey as SecpSecretKey};
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use zeroize::Zeroize;

use crate::pq::{constant_time_eq, pq_root_hash_from_slh_pk, slh_keygen_from_seed, slh_verify, SLH_PK_LEN, SLH_SIG_LEN, SLH_SK_LEN};
use crate::short_uuid::ChainUuid;

type HmacSha512 = Hmac<Sha512>;

/// Typed transaction prefix for SuperLexicon Sovereign Accounts (`0x54`).
pub const SLX_SOVEREIGN_TX_TYPE: u8 = 0x54;

/// Mode `0x01`: Fast hardened HD `secp256k1` leaf (`0..511`), cached for `~30s` (`6` blocks).
pub const AUTH_MODE_HD_LEAF: u8 = 0x01;
/// Mode `0x02`: `nonce == 0` subnet onboarding via one-shot `join_root` leaf + `BLAKE3` PoW.
pub const AUTH_MODE_SUBNET_JOIN: u8 = 0x02;
/// Mode `0x03`: Cold `SLH-DSA-SHAKE-128s` root override / emergency post-quantum transaction.
pub const AUTH_MODE_PQ_ROOT: u8 = 0x03;

pub const HD_BATCH_SIZE: usize = 512;
pub const HD_MERKLE_DEPTH: usize = 9;
pub const HD_PROOF_BYTES: usize = HD_MERKLE_DEPTH * 32; // 288 B
pub const HD_ROLLOVER_LEAF_IDX: u16 = 511;

pub const JOIN_TREE_SIZE: usize = 64;
pub const JOIN_MERKLE_DEPTH: usize = 6;
pub const JOIN_PROOF_BYTES: usize = JOIN_MERKLE_DEPTH * 32; // 192 B

/// Active ring grace duration in blocks (`6` blocks × `4.898s` ≈ `29.4 seconds`).
pub const ACTIVE_RING_GRACE_BLOCKS: u64 = 6;
/// Default `BLAKE3` leading-zero-bit PoW difficulty on `nonce == 0` account initialization (`4,096` hashes ≈ `~3 ms`).
pub const DEFAULT_GENESIS_POW_BITS: u8 = 12;
pub const DEFAULT_NONCE0_POW_BITS: u8 = DEFAULT_GENESIS_POW_BITS;
/// Per-block cap on `AUTH_MODE_SUBNET_JOIN` onboarding witnesses (`4 * 364 B = 1.45 KB`).
pub const MAX_SUBNET_JOINS_PER_BLOCK: usize = 4;
/// Per-block cap on `AUTH_MODE_PQ_ROOT` (`SLH-DSA-SHAKE-128s`) override witnesses (`2 * 7,954 B = 15.9 KB`).
pub const MAX_PQ_ROOT_TXS_PER_BLOCK: usize = 2;
/// Fixed serialized length of `SovereignAccountAuth` (`1 + 32*3 + 4 + 2 + 4*34 = 239` bytes).
pub const SOVEREIGN_AUTH_STATE_BYTES: usize = 239;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Constant-time `secp256k1` uncompressed 64-byte public key (`X || Y`) from 32-byte private scalar.
pub fn secp_pubkey64_from_priv32(priv32: &[u8; 32]) -> Result<[u8; 64], &'static str> {
    let sk = SecpSigningKey::from_slice(priv32).map_err(|_| "invalid secp256k1 secret key")?;
    let pt = sk.verifying_key().as_affine().to_encoded_point(false);
    let bytes = pt.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err("unexpected uncompressed point length");
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes[1..65]);
    Ok(out)
}

/// Constant-time `20-byte` `Keccak-256` EOA address from a 32-byte `secp256k1` private scalar.
pub fn secp_eoa20_from_priv32(priv32: &[u8; 32]) -> Result<[u8; 20], &'static str> {
    let pub64 = secp_pubkey64_from_priv32(priv32)?;
    Ok(secp_eoa20_from_pub64(&pub64))
}

pub fn secp_eoa20_from_pub64(pub64: &[u8; 64]) -> [u8; 20] {
    let h = keccak256(pub64);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..32]);
    out
}

/// Constant-time RFC 6979 low-S recoverable `secp256k1` signature (`r_32 || s_32 || y_parity_1 = 65 B`).
pub fn secp_sign_recoverable65(
    priv32: &[u8; 32],
    digest32: &[u8; 32],
) -> Result<[u8; 65], &'static str> {
    let sk = SecpSigningKey::from_slice(priv32).map_err(|_| "invalid secp256k1 secret key")?;
    let (sig, recid) = sk
        .sign_prehash_recoverable(digest32)
        .map_err(|_| "secp256k1 sign_prehash_recoverable failed")?;
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out[64] = recid.to_byte();
    Ok(out)
}

/// Recover 64-byte uncompressed `secp256k1` public key from `(digest32, sig65)` enforcing EIP-2 low-S.
pub fn secp_recover_pub64(digest32: &[u8; 32], sig65: &[u8; 65]) -> Option<[u8; 64]> {
    if sig65[64] > 1 {
        return None;
    }
    let sig = SecpSignature::from_slice(&sig65[..64]).ok()?;
    if sig.normalize_s().is_some() {
        return None;
    }
    let recid = RecoveryId::from_byte(sig65[64])?;
    let vk = SecpVerifyingKey::recover_from_prehash(digest32, &sig, recid).ok()?;
    let pt = vk.as_affine().to_encoded_point(false);
    let bytes = pt.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return None;
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes[1..65]);
    Some(out)
}

/// Recover 20-byte `Keccak-256` EOA address from `(digest32, sig65)`.
pub fn secp_recover_eoa20(digest32: &[u8; 32], sig65: &[u8; 65]) -> Option<[u8; 20]> {
    let pub64 = secp_recover_pub64(digest32, sig65)?;
    Some(secp_eoa20_from_pub64(&pub64))
}

/// Constant-time `secp256k1` ECDH X-coordinate (`32 B`) with curve-membership validation.
pub fn secp_ecdh_x32(priv32: &[u8; 32], peer_pub64: &[u8; 64]) -> Result<[u8; 32], &'static str> {
    let sk = SecpSecretKey::from_slice(priv32).map_err(|_| "invalid secp256k1 secret key")?;
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..65].copy_from_slice(peer_pub64);
    let pk = SecpPublicKey::from_sec1_bytes(&sec1).map_err(|_| "invalid peer secp256k1 public key")?;
    let shared = k256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(out)
}

/// `Ed25519` public key, sign, verify, and cofactor-8 prime-order subgroup check (fixes `edDecode` P1-5).
pub fn ed25519_pubkey32(seed32: &[u8; 32]) -> [u8; 32] {
    EdSigningKey::from_bytes(seed32).verifying_key().to_bytes()
}

pub fn ed25519_sign64(seed32: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    EdSigningKey::from_bytes(seed32).sign(msg).to_bytes()
}

pub fn ed25519_verify64(pk32: &[u8; 32], msg: &[u8], sig64: &[u8; 64]) -> bool {
    let Ok(vk) = EdVerifyingKey::from_bytes(pk32) else {
        return false;
    };
    let sig = EdSignature::from_bytes(sig64);
    vk.verify(msg, &sig).is_ok()
}

/// Check that a compressed `Edwards25519` point is canonical, non-identity, and free of cofactor-8 torsion.
pub fn edwards25519_is_prime_order(pt32: &[u8; 32]) -> bool {
    let Some(pt) = CompressedEdwardsY(*pt32).decompress() else {
        return false;
    };
    // Verify canonical encoding (rejects non-canonical y >= p) and torsion-free prime-order subgroup
    pt.compress().to_bytes() == *pt32 && !bool::from(pt.is_small_order()) && pt.is_torsion_free()
}

/// Hardened `HMAC-SHA512` scalar derivation (`k256`-valid non-zero scalar guaranteed via rejection counter).
pub fn derive_hardened_secp_priv32(master_seed: &[u8], label: &[u8], idx: u32) -> [u8; 32] {
    let mut attempt = 0u32;
    loop {
        let mut mac = HmacSha512::new_from_slice(b"SLX_HARDENED_HD_SECP256K1_V1")
            .expect("HMAC accepts any key size");
        mac.update(&(master_seed.len() as u32).to_le_bytes());
        mac.update(master_seed);
        mac.update(&[0x00]); // Hardened domain separator
        mac.update(&(label.len() as u32).to_le_bytes());
        mac.update(label);
        mac.update(&(idx | 0x8000_0000).to_be_bytes());
        mac.update(&attempt.to_le_bytes());
        let out = mac.finalize().into_bytes();
        let mut candidate = [0u8; 32];
        candidate.copy_from_slice(&out[..32]);
        if SecpSigningKey::from_slice(&candidate).is_ok() {
            return candidate;
        }
        attempt = attempt.wrapping_add(1);
    }
}

fn merkle_leaf_hash(domain: &[u8], idx: u16, eoa20: &[u8; 20]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SLX_MERKLE_LEAF_V1:");
    h.update(domain);
    h.update(&idx.to_le_bytes());
    h.update(eoa20);
    *h.finalize().as_bytes()
}

fn merkle_parent_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SLX_MERKLE_NODE_V1:");
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Build a power-of-two `BLAKE3` Merkle tree (`N` leaves -> `2 * N` flat array where `[1]` is root).
pub fn build_merkle_tree(domain: &[u8], eoas: &[[u8; 20]]) -> Vec<[u8; 32]> {
    let n = eoas.len();
    assert!(n.is_power_of_two() && n >= 2);
    let mut nodes = vec![[0u8; 32]; 2 * n];
    for (i, eoa) in eoas.iter().enumerate() {
        nodes[n + i] = merkle_leaf_hash(domain, i as u16, eoa);
    }
    for i in (1..n).rev() {
        nodes[i] = merkle_parent_hash(&nodes[2 * i], &nodes[2 * i + 1]);
    }
    nodes
}

pub fn extract_merkle_proof(tree: &[[u8; 32]], leaf_idx: usize) -> Vec<u8> {
    let n = tree.len() / 2;
    let depth = n.trailing_zeros() as usize;
    let mut out = Vec::with_capacity(depth * 32);
    let mut pos = n + leaf_idx;
    while pos > 1 {
        let sib = pos ^ 1;
        out.extend_from_slice(&tree[sib]);
        pos >>= 1;
    }
    out
}

pub fn verify_merkle_proof(
    domain: &[u8],
    expected_root: &[u8; 32],
    leaf_idx: u16,
    eoa20: &[u8; 20],
    proof: &[u8],
    depth: usize,
) -> bool {
    if proof.len() != depth * 32 || (leaf_idx as usize) >= (1usize << depth) {
        return false;
    }
    let mut cur = merkle_leaf_hash(domain, leaf_idx, eoa20);
    let mut idx = leaf_idx as usize;
    for lvl in 0..depth {
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&proof[lvl * 32..(lvl + 1) * 32]);
        cur = if (idx & 1) == 0 {
            merkle_parent_hash(&cur, &sib)
        } else {
            merkle_parent_hash(&sib, &cur)
        };
        idx >>= 1;
    }
    constant_time_eq(&cur, expected_root)
}

pub fn hd_merkle_domain(chain_uuid: &ChainUuid, batch_epoch: u32) -> [u8; 24] {
    let mut d = [0u8; 24];
    d[..4].copy_from_slice(b"HDB1");
    d[4..20].copy_from_slice(chain_uuid);
    d[20..24].copy_from_slice(&batch_epoch.to_le_bytes());
    d
}

pub const JOIN_MERKLE_DOMAIN: &[u8] = b"JOIN_SUBNET_V1";

/// Compute the permanent global `20-byte` Sovereign Account address (`identical` across all subnets).
pub fn compute_sovereign_address(pq_root_hash: &[u8; 32], join_root: &[u8; 32]) -> [u8; 20] {
    let mut h = blake3::Hasher::new_derive_key("SLX_SOVEREIGN_ACCOUNT_ADDR_V1");
    h.update(pq_root_hash);
    h.update(join_root);
    let d = h.finalize();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&d.as_bytes()[..20]);
    addr
}

/// Derive a single hardened child key (`priv32`) for `(chain_uuid, device_slot, batch_epoch, leaf_idx)`.
pub fn derive_subnet_hd_leaf_priv32(
    master_seed: &[u8],
    chain_uuid: &ChainUuid,
    device_slot: u32,
    batch_epoch: u32,
    leaf_idx: u16,
) -> [u8; 32] {
    let mut label = [0u8; 24];
    label[..16].copy_from_slice(chain_uuid);
    label[16..20].copy_from_slice(&device_slot.to_le_bytes());
    label[20..24].copy_from_slice(&batch_epoch.to_le_bytes());
    derive_hardened_secp_priv32(master_seed, &label, leaf_idx as u32)
}

/// Derive all `512` hardened `secp256k1` child EOAs and build the `BLAKE3` Merkle tree for `(chain_uuid, batch_epoch)`.
pub fn build_subnet_hd_batch_tree(
    master_seed: &[u8],
    chain_uuid: &ChainUuid,
    device_slot: u32,
    batch_epoch: u32,
) -> ([u8; 32], Vec<[u8; 32]>) {
    let mut eoas = Vec::with_capacity(HD_BATCH_SIZE);
    for k in 0..(HD_BATCH_SIZE as u16) {
        let mut sk = derive_subnet_hd_leaf_priv32(master_seed, chain_uuid, device_slot, batch_epoch, k);
        let eoa = secp_eoa20_from_priv32(&sk).expect("derived scalar is valid");
        sk.zeroize();
        eoas.push(eoa);
    }
    let dom = hd_merkle_domain(chain_uuid, batch_epoch);
    let tree = build_merkle_tree(&dom, &eoas);
    (tree[1], tree)
}

pub fn derive_join_leaf_priv32(master_seed: &[u8], device_slot: u32, join_idx: u16) -> [u8; 32] {
    let mut label = [0u8; 12];
    label[..8].copy_from_slice(b"SLXJOIN1");
    label[8..12].copy_from_slice(&device_slot.to_le_bytes());
    derive_hardened_secp_priv32(master_seed, &label, join_idx as u32)
}

pub fn build_global_join_tree(master_seed: &[u8], device_slot: u32) -> ([u8; 32], Vec<[u8; 32]>) {
    let mut eoas = Vec::with_capacity(JOIN_TREE_SIZE);
    for j in 0..(JOIN_TREE_SIZE as u16) {
        let mut sk = derive_join_leaf_priv32(master_seed, device_slot, j);
        let eoa = secp_eoa20_from_priv32(&sk).expect("derived scalar is valid");
        sk.zeroize();
        eoas.push(eoa);
    }
    let tree = build_merkle_tree(JOIN_MERKLE_DOMAIN, &eoas);
    (tree[1], tree)
}

/// Derive global Sovereign Account roots `(sender20, pq_root_hash, slh_pk, slh_sk, join_root, join_tree)`
/// from `(master_seed, device_slot)`.
pub struct SovereignIdentityRoots {
    pub sender: [u8; 20],
    pub pq_root_hash: [u8; 32],
    pub slh_pk: [u8; SLH_PK_LEN],
    pub slh_sk: [u8; SLH_SK_LEN],
    pub join_root: [u8; 32],
    pub join_tree: Vec<[u8; 32]>,
}

pub fn derive_sovereign_roots(
    master_seed: &[u8],
    device_slot: u32,
) -> Result<SovereignIdentityRoots, &'static str> {
    let mut h = blake3::Hasher::new_derive_key("SLX_MASTER_TO_SLH_SEED_V1");
    h.update(&(master_seed.len() as u32).to_le_bytes());
    h.update(master_seed);
    h.update(&device_slot.to_le_bytes());
    let slh_seed = *h.finalize().as_bytes();

    let (slh_pk, slh_sk) = slh_keygen_from_seed(&slh_seed)?;
    let pq_root_hash = pq_root_hash_from_slh_pk(&slh_pk);
    let (join_root, join_tree) = build_global_join_tree(master_seed, device_slot);
    let sender = compute_sovereign_address(&pq_root_hash, &join_root);

    Ok(SovereignIdentityRoots {
        sender,
        pq_root_hash,
        slh_pk,
        slh_sk,
        join_root,
        join_tree,
    })
}

/// Leading-zero-bit `BLAKE3` Proof-of-Work bound to `(chain_uuid, sender, signing_hash)` for `nonce == 0`.
pub fn genesis_pow_digest(
    chain_uuid: &ChainUuid,
    sender: &[u8; 20],
    signing_hash: &[u8; 32],
    pow_nonce: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("SLX_NONCE0_GENESIS_POW_V1");
    h.update(chain_uuid);
    h.update(sender);
    h.update(signing_hash);
    h.update(&pow_nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

pub fn count_leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &b in hash {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

pub fn solve_genesis_pow(
    chain_uuid: &ChainUuid,
    sender: &[u8; 20],
    signing_hash: &[u8; 32],
    min_bits: u8,
) -> u64 {
    if min_bits == 0 {
        return 0;
    }
    let mut nonce = 0u64;
    loop {
        let d = genesis_pow_digest(chain_uuid, sender, signing_hash, nonce);
        if count_leading_zero_bits(&d) >= min_bits as u32 {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

pub fn verify_genesis_pow(
    chain_uuid: &ChainUuid,
    sender: &[u8; 20],
    signing_hash: &[u8; 32],
    pow_nonce: u64,
    min_bits: u8,
) -> bool {
    if min_bits == 0 {
        return true;
    }
    let d = genesis_pow_digest(chain_uuid, sender, signing_hash, pow_nonce);
    count_leading_zero_bits(&d) >= min_bits as u32
}

/// 4-slot active child ring entry stored in `Account` metadata (`28 B` each).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActiveHdLeafSlot {
    pub leaf_idx: u16,
    pub batch_epoch: u32,
    pub eoa: [u8; 20],
    pub expires_block: u64,
}

/// Compact per-account Sovereign Authentication state (`~220 B`) stored in `Account` / `FlatKvState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SovereignAccountAuth {
    pub initialized: bool,
    pub pq_root_hash: [u8; 32],
    pub join_root: [u8; 32],
    pub hd_root: [u8; 32],
    pub batch_epoch: u32,
    pub min_leaf_idx: u16,
    pub ring: [ActiveHdLeafSlot; 4],
}

impl Default for SovereignAccountAuth {
    fn default() -> Self {
        Self {
            initialized: false,
            pq_root_hash: [0u8; 32],
            join_root: [0u8; 32],
            hd_root: [0u8; 32],
            batch_epoch: 0,
            min_leaf_idx: 0,
            ring: [ActiveHdLeafSlot::default(); 4],
        }
    }
}

impl SovereignAccountAuth {
    pub fn to_bytes(&self) -> [u8; SOVEREIGN_AUTH_STATE_BYTES] {
        let mut out = [0u8; SOVEREIGN_AUTH_STATE_BYTES];
        out[0] = if self.initialized { 1 } else { 0 };
        out[1..33].copy_from_slice(&self.pq_root_hash);
        out[33..65].copy_from_slice(&self.join_root);
        out[65..97].copy_from_slice(&self.hd_root);
        out[97..101].copy_from_slice(&self.batch_epoch.to_le_bytes());
        out[101..103].copy_from_slice(&self.min_leaf_idx.to_le_bytes());
        let mut pos = 103usize;
        for slot in &self.ring {
            out[pos..pos + 2].copy_from_slice(&slot.leaf_idx.to_le_bytes());
            out[pos + 2..pos + 6].copy_from_slice(&slot.batch_epoch.to_le_bytes());
            out[pos + 6..pos + 26].copy_from_slice(&slot.eoa);
            out[pos + 26..pos + 34].copy_from_slice(&slot.expires_block.to_le_bytes());
            pos += 34;
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() != SOVEREIGN_AUTH_STATE_BYTES {
            return Err("invalid SovereignAccountAuth byte length");
        }
        let initialized = b[0] != 0;
        let mut pq_root_hash = [0u8; 32];
        pq_root_hash.copy_from_slice(&b[1..33]);
        let mut join_root = [0u8; 32];
        join_root.copy_from_slice(&b[33..65]);
        let mut hd_root = [0u8; 32];
        hd_root.copy_from_slice(&b[65..97]);
        let batch_epoch = u32::from_le_bytes([b[97], b[98], b[99], b[100]]);
        let min_leaf_idx = u16::from_le_bytes([b[101], b[102]]);
        let mut ring = [ActiveHdLeafSlot::default(); 4];
        let mut pos = 103usize;
        for slot in &mut ring {
            slot.leaf_idx = u16::from_le_bytes([b[pos], b[pos + 1]]);
            slot.batch_epoch =
                u32::from_le_bytes([b[pos + 2], b[pos + 3], b[pos + 4], b[pos + 5]]);
            slot.eoa.copy_from_slice(&b[pos + 6..pos + 26]);
            slot.expires_block = u64::from_le_bytes([
                b[pos + 26],
                b[pos + 27],
                b[pos + 28],
                b[pos + 29],
                b[pos + 30],
                b[pos + 31],
                b[pos + 32],
                b[pos + 33],
            ]);
            pos += 34;
        }
        Ok(Self {
            initialized,
            pq_root_hash,
            join_root,
            hd_root,
            batch_epoch,
            min_leaf_idx,
            ring,
        })
    }
}

/// Compact binary witness carried in `0x54` Sovereign Transactions:
/// - Mode `0x01` (`AUTH_MODE_HD_LEAF`):
///   `[0x01][flags: u8][leaf_idx: u16 LE][sig65][optional proof288 (flag bit 0)][optional next_hd_root32 (flag bit 1)]`
///   * When cached in `ring`: **`69 bytes` total** (`+4 B` over legacy `65 B` `(v,r,s)`!).
/// - Mode `0x02` (`AUTH_MODE_SUBNET_JOIN`, `nonce == 0`):
///   `[0x02][join_idx: u16 LE][pow_nonce: u64 LE][pq_root_hash: 32B][join_root: 32B][subnet_hd_root: 32B][join_proof: 192B][sig65]`
///   * **`364 bytes` total** once per subnet lifetime!
/// - Mode `0x03` (`AUTH_MODE_PQ_ROOT`, cold `SLH-DSA-SHAKE-128s` override):
///   `[0x03][flags: u8][slh_pk: 32B][optional join_root32 (bit 0, if uninitialized)][optional new_hd_root32 (bit 1)][slh_sig: 7856B]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SovereignAuthWitness {
    HdLeaf {
        leaf_idx: u16,
        sig65: [u8; 65],
        merkle_proof: Option<[u8; HD_PROOF_BYTES]>,
        next_hd_root: Option<[u8; 32]>,
    },
    SubnetJoin {
        join_idx: u16,
        pow_nonce: u64,
        pq_root_hash: [u8; 32],
        join_root: [u8; 32],
        subnet_hd_root: [u8; 32],
        join_proof: [u8; JOIN_PROOF_BYTES],
        sig65: [u8; 65],
    },
    PqRoot {
        slh_pk: [u8; SLH_PK_LEN],
        join_root_if_init: Option<[u8; 32]>,
        new_hd_root: Option<[u8; 32]>,
        slh_sig: Vec<u8>,
    },
}

impl SovereignAuthWitness {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::HdLeaf {
                leaf_idx,
                sig65,
                merkle_proof,
                next_hd_root,
            } => {
                let mut flags = 0u8;
                if merkle_proof.is_some() {
                    flags |= 0x01;
                }
                if next_hd_root.is_some() {
                    flags |= 0x02;
                }
                let mut out = Vec::with_capacity(69 + 288 + 32);
                out.push(AUTH_MODE_HD_LEAF);
                out.push(flags);
                out.extend_from_slice(&leaf_idx.to_le_bytes());
                out.extend_from_slice(sig65);
                if let Some(p) = merkle_proof {
                    out.extend_from_slice(p);
                }
                if let Some(nr) = next_hd_root {
                    out.extend_from_slice(nr);
                }
                out
            }
            Self::SubnetJoin {
                join_idx,
                pow_nonce,
                pq_root_hash,
                join_root,
                subnet_hd_root,
                join_proof,
                sig65,
            } => {
                let mut out = Vec::with_capacity(364);
                out.push(AUTH_MODE_SUBNET_JOIN);
                out.extend_from_slice(&join_idx.to_le_bytes());
                out.extend_from_slice(&pow_nonce.to_le_bytes());
                out.extend_from_slice(pq_root_hash);
                out.extend_from_slice(join_root);
                out.extend_from_slice(subnet_hd_root);
                out.extend_from_slice(join_proof);
                out.extend_from_slice(sig65);
                out
            }
            Self::PqRoot {
                slh_pk,
                join_root_if_init,
                new_hd_root,
                slh_sig,
            } => {
                let mut flags = 0u8;
                if join_root_if_init.is_some() {
                    flags |= 0x01;
                }
                if new_hd_root.is_some() {
                    flags |= 0x02;
                }
                let mut out = Vec::with_capacity(34 + 64 + SLH_SIG_LEN);
                out.push(AUTH_MODE_PQ_ROOT);
                out.push(flags);
                out.extend_from_slice(slh_pk);
                if let Some(jr) = join_root_if_init {
                    out.extend_from_slice(jr);
                }
                if let Some(nr) = new_hd_root {
                    out.extend_from_slice(nr);
                }
                out.extend_from_slice(slh_sig);
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.is_empty() {
            return Err("empty 0x54 auth witness");
        }
        match bytes[0] {
            AUTH_MODE_HD_LEAF => {
                if bytes.len() < 69 {
                    return Err("truncated AUTH_MODE_HD_LEAF witness");
                }
                let flags = bytes[1];
                if (flags & !0x03) != 0 {
                    return Err("unknown AUTH_MODE_HD_LEAF flags");
                }
                let leaf_idx = u16::from_le_bytes([bytes[2], bytes[3]]);
                let mut sig65 = [0u8; 65];
                sig65.copy_from_slice(&bytes[4..69]);
                let mut pos = 69usize;
                let merkle_proof = if (flags & 0x01) != 0 {
                    if bytes.len() < pos + HD_PROOF_BYTES {
                        return Err("truncated HD Merkle proof");
                    }
                    let mut p = [0u8; HD_PROOF_BYTES];
                    p.copy_from_slice(&bytes[pos..pos + HD_PROOF_BYTES]);
                    pos += HD_PROOF_BYTES;
                    Some(p)
                } else {
                    None
                };
                let next_hd_root = if (flags & 0x02) != 0 {
                    if bytes.len() < pos + 32 {
                        return Err("truncated next_hd_root");
                    }
                    let mut nr = [0u8; 32];
                    nr.copy_from_slice(&bytes[pos..pos + 32]);
                    pos += 32;
                    Some(nr)
                } else {
                    None
                };
                if pos != bytes.len() {
                    return Err("trailing bytes in AUTH_MODE_HD_LEAF witness");
                }
                Ok(Self::HdLeaf {
                    leaf_idx,
                    sig65,
                    merkle_proof,
                    next_hd_root,
                })
            }
            AUTH_MODE_SUBNET_JOIN => {
                if bytes.len() != 364 {
                    return Err("invalid AUTH_MODE_SUBNET_JOIN witness length");
                }
                let join_idx = u16::from_le_bytes([bytes[1], bytes[2]]);
                let mut pn = [0u8; 8];
                pn.copy_from_slice(&bytes[3..11]);
                let pow_nonce = u64::from_le_bytes(pn);
                let mut pq_root_hash = [0u8; 32];
                pq_root_hash.copy_from_slice(&bytes[11..43]);
                let mut join_root = [0u8; 32];
                join_root.copy_from_slice(&bytes[43..75]);
                let mut subnet_hd_root = [0u8; 32];
                subnet_hd_root.copy_from_slice(&bytes[75..107]);
                let mut join_proof = [0u8; JOIN_PROOF_BYTES];
                join_proof.copy_from_slice(&bytes[107..299]);
                let mut sig65 = [0u8; 65];
                sig65.copy_from_slice(&bytes[299..364]);
                Ok(Self::SubnetJoin {
                    join_idx,
                    pow_nonce,
                    pq_root_hash,
                    join_root,
                    subnet_hd_root,
                    join_proof,
                    sig65,
                })
            }
            AUTH_MODE_PQ_ROOT => {
                if bytes.len() < 34 + SLH_SIG_LEN {
                    return Err("truncated AUTH_MODE_PQ_ROOT witness");
                }
                let flags = bytes[1];
                if (flags & !0x03) != 0 {
                    return Err("unknown AUTH_MODE_PQ_ROOT flags");
                }
                let mut slh_pk = [0u8; SLH_PK_LEN];
                slh_pk.copy_from_slice(&bytes[2..34]);
                let mut pos = 34usize;
                let join_root_if_init = if (flags & 0x01) != 0 {
                    if bytes.len() < pos + 32 + SLH_SIG_LEN {
                        return Err("truncated join_root in PQ witness");
                    }
                    let mut jr = [0u8; 32];
                    jr.copy_from_slice(&bytes[pos..pos + 32]);
                    pos += 32;
                    Some(jr)
                } else {
                    None
                };
                let new_hd_root = if (flags & 0x02) != 0 {
                    if bytes.len() < pos + 32 + SLH_SIG_LEN {
                        return Err("truncated new_hd_root in PQ witness");
                    }
                    let mut nr = [0u8; 32];
                    nr.copy_from_slice(&bytes[pos..pos + 32]);
                    pos += 32;
                    Some(nr)
                } else {
                    None
                };
                if bytes.len() != pos + SLH_SIG_LEN {
                    return Err("invalid SLH-DSA signature length in PQ witness");
                }
                let slh_sig = bytes[pos..].to_vec();
                Ok(Self::PqRoot {
                    slh_pk,
                    join_root_if_init,
                    new_hd_root,
                    slh_sig,
                })
            }
            _ => Err("unknown 0x54 auth mode"),
        }
    }
}

/// Verify a `0x54` `SovereignAuthWitness` against `current_auth` (statelessly in mempool when cloned,
/// or mutating `next_auth` on block finalization).
pub fn verify_and_advance_sovereign_auth(
    chain_uuid: &ChainUuid,
    sender: &[u8; 20],
    tx_nonce: u64,
    signing_hash: &[u8; 32],
    witness: &SovereignAuthWitness,
    current_auth: &SovereignAccountAuth,
    current_block: u64,
    min_pow_bits: u8,
) -> Result<SovereignAccountAuth, &'static str> {
    let mut next = current_auth.clone();
    match witness {
        SovereignAuthWitness::SubnetJoin {
            join_idx,
            pow_nonce,
            pq_root_hash,
            join_root,
            subnet_hd_root,
            join_proof,
            sig65,
        } => {
            if current_auth.initialized || tx_nonce != 0 {
                return Err("AUTH_MODE_SUBNET_JOIN is only valid on uninitialized nonce == 0");
            }
            let expected_sender = compute_sovereign_address(pq_root_hash, join_root);
            if !constant_time_eq(&expected_sender, sender) {
                return Err("sender does not match (pq_root_hash, join_root)");
            }
            if !verify_genesis_pow(chain_uuid, sender, signing_hash, *pow_nonce, min_pow_bits) {
                return Err("insufficient nonce == 0 BLAKE3 PoW");
            }
            let join_eoa = secp_recover_eoa20(signing_hash, sig65)
                .ok_or("invalid join_eoa secp256k1 signature")?;
            if !verify_merkle_proof(
                JOIN_MERKLE_DOMAIN,
                join_root,
                *join_idx,
                &join_eoa,
                join_proof,
                JOIN_MERKLE_DEPTH,
            ) {
                return Err("invalid join_root Merkle proof");
            }
            next.initialized = true;
            next.pq_root_hash = *pq_root_hash;
            next.join_root = *join_root;
            next.hd_root = *subnet_hd_root;
            next.batch_epoch = 0;
            next.min_leaf_idx = 0;
            next.ring = [ActiveHdLeafSlot::default(); 4];
            Ok(next)
        }
        SovereignAuthWitness::HdLeaf {
            leaf_idx,
            sig65,
            merkle_proof,
            next_hd_root,
        } => {
            if !current_auth.initialized {
                return Err("account sovereign auth not initialized (submit nonce == 0 join first)");
            }
            if *leaf_idx >= HD_BATCH_SIZE as u16 {
                return Err("HD leaf_idx out of range (>= 512)");
            }
            let recovered_eoa = secp_recover_eoa20(signing_hash, sig65)
                .ok_or("invalid HD leaf secp256k1 signature")?;

            // 1. Check if `(batch_epoch, leaf_idx, recovered_eoa)` is currently live in the 4-slot ring
            let mut matched_in_ring = false;
            for slot in &current_auth.ring {
                if slot.expires_block >= current_block
                    && slot.expires_block > 0
                    && slot.batch_epoch == current_auth.batch_epoch
                    && slot.leaf_idx == *leaf_idx
                    && constant_time_eq(&slot.eoa, &recovered_eoa)
                {
                    matched_in_ring = true;
                    break;
                }
            }

            if !matched_in_ring {
                // Prevent reusing an already-retired leaf index below the high-water floor
                if *leaf_idx < current_auth.min_leaf_idx {
                    return Err("HD leaf_idx already retired below min_leaf_idx floor");
                }
                let proof = merkle_proof.as_ref().ok_or("missing HD Merkle proof for cold leaf")?;
                let dom = hd_merkle_domain(chain_uuid, current_auth.batch_epoch);
                if !verify_merkle_proof(
                    &dom,
                    &current_auth.hd_root,
                    *leaf_idx,
                    &recovered_eoa,
                    proof,
                    HD_MERKLE_DEPTH,
                ) {
                    return Err("invalid HD leaf BLAKE3 Merkle proof");
                }
                // Insert into 4-slot ring (evicting expired or earliest-expiring slot)
                let expires = current_block.saturating_add(ACTIVE_RING_GRACE_BLOCKS);
                let replace_pos = next
                    .ring
                    .iter()
                    .position(|s| s.expires_block < current_block || s.expires_block == 0)
                    .unwrap_or_else(|| {
                        next.ring
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, s)| s.expires_block)
                            .map(|(i, _)| i)
                            .unwrap_or(0)
                    });
                next.ring[replace_pos] = ActiveHdLeafSlot {
                    leaf_idx: *leaf_idx,
                    batch_epoch: current_auth.batch_epoch,
                    eoa: recovered_eoa,
                    expires_block: expires,
                };
                // Advance floor conservatively (`leaf_idx`, keeping in-ring lower indices valid via `matched_in_ring`)
                if *leaf_idx > next.min_leaf_idx {
                    next.min_leaf_idx = *leaf_idx;
                }
            }

            // Optional self-rolling 512-leaf batch upgrade on leaf `#511`
            if let Some(nr) = next_hd_root {
                if *leaf_idx != HD_ROLLOVER_LEAF_IDX {
                    return Err("next_hd_root rollover is only authorized by leaf #511");
                }
                next.hd_root = *nr;
                next.batch_epoch = current_auth.batch_epoch.saturating_add(1);
                next.min_leaf_idx = 0;
            }
            Ok(next)
        }
        SovereignAuthWitness::PqRoot {
            slh_pk,
            join_root_if_init,
            new_hd_root,
            slh_sig,
        } => {
            let computed_pq_hash = pq_root_hash_from_slh_pk(slh_pk);
            if current_auth.initialized {
                if !constant_time_eq(&computed_pq_hash, &current_auth.pq_root_hash) {
                    return Err("SLH-DSA pubkey does not match account pq_root_hash");
                }
            } else {
                let jr = join_root_if_init
                    .as_ref()
                    .ok_or("uninitialized PQ tx requires join_root")?;
                let expected_sender = compute_sovereign_address(&computed_pq_hash, jr);
                if !constant_time_eq(&expected_sender, sender) {
                    return Err("SLH-DSA + join_root does not match sender");
                }
                next.initialized = true;
                next.pq_root_hash = computed_pq_hash;
                next.join_root = *jr;
            }
            if !slh_verify(slh_pk, signing_hash, slh_sig) {
                return Err("invalid SLH-DSA-SHAKE-128s root signature");
            }
            if let Some(nr) = new_hd_root {
                next.hd_root = *nr;
                next.batch_epoch = next.batch_epoch.saturating_add(1);
                next.min_leaf_idx = 0;
                next.ring = [ActiveHdLeafSlot::default(); 4];
            }
            Ok(next)
        }
    }
}
