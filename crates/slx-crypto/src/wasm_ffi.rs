//! Minimal zero-dependency C-ABI exports for synchronous inline `WebAssembly.Instance` execution
//! inside `@superlexicon/sdk` (`lexicon-js-sdk/src/vendor/slx-crypto-wasm.js`).

extern crate alloc;
use alloc::vec::Vec;
use core::slice;

use crate::pq::{
    blake3_domain_hash, derive_ratcheted_message_key, hybrid_kem_decaps, hybrid_kem_encaps,
    hybrid_kem_keygen_from_seed, hybrid_mldsa87_secp_keygen, hybrid_mldsa87_secp_sign,
    hybrid_open_key32, hybrid_seal_key32, slh_keygen_from_seed, slh_sign, verify_pq_signature,
    HYBRID_KEM_DK_LEN, HYBRID_KEM_EK_LEN, HYBRID_SEALED_KEY32_LEN, HYBRID_SIG_LEN,
    HYBRID_SIG_PK_LEN, HYBRID_SIG_SK_LEN, SLH_PK_LEN, SLH_SIG_LEN, SLH_SK_LEN,
};
use crate::short_uuid::{decode_short_uuid, encode_short_uuid_bytes};
use crate::sovereign::{
    build_subnet_hd_batch_tree, derive_join_leaf_priv32, derive_sovereign_roots,
    derive_subnet_hd_leaf_priv32, ed25519_pubkey32, ed25519_sign64, ed25519_verify64,
    edwards25519_is_prime_order, extract_merkle_proof, keccak256, secp_ecdh_x32,
    secp_eoa20_from_priv32, secp_pubkey64_from_priv32, secp_recover_eoa20, secp_recover_pub64,
    secp_sign_recoverable65, solve_genesis_pow, HD_PROOF_BYTES, JOIN_PROOF_BYTES,
};

#[unsafe(no_mangle)]
pub extern "C" fn slx_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_dealloc(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        unsafe {
            drop(Vec::from_raw_parts(ptr, 0, cap));
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_keccak256(in_ptr: *const u8, in_len: usize, out32_ptr: *mut u8) {
    unsafe {
        let data = if in_len == 0 { &[] } else { slice::from_raw_parts(in_ptr, in_len) };
        let h = keccak256(data);
        slice::from_raw_parts_mut(out32_ptr, 32).copy_from_slice(&h);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_blake3_domain(
    dom_ptr: *const u8,
    dom_len: usize,
    in_ptr: *const u8,
    in_len: usize,
    out32_ptr: *mut u8,
) {
    unsafe {
        let dom = if dom_len == 0 { &[] } else { slice::from_raw_parts(dom_ptr, dom_len) };
        let data = if in_len == 0 { &[] } else { slice::from_raw_parts(in_ptr, in_len) };
        let h = blake3_domain_hash(dom, data);
        slice::from_raw_parts_mut(out32_ptr, 32).copy_from_slice(&h);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_secp_pubkey64(priv32_ptr: *const u8, out64_ptr: *mut u8) -> i32 {
    unsafe {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(slice::from_raw_parts(priv32_ptr, 32));
        match secp_pubkey64_from_priv32(&sk) {
            Ok(pk) => {
                slice::from_raw_parts_mut(out64_ptr, 64).copy_from_slice(&pk);
                1
            }
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_secp_eoa20(priv32_ptr: *const u8, out20_ptr: *mut u8) -> i32 {
    unsafe {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(slice::from_raw_parts(priv32_ptr, 32));
        match secp_eoa20_from_priv32(&sk) {
            Ok(eoa) => {
                slice::from_raw_parts_mut(out20_ptr, 20).copy_from_slice(&eoa);
                1
            }
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_secp_sign65(
    priv32_ptr: *const u8,
    digest32_ptr: *const u8,
    out65_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(slice::from_raw_parts(priv32_ptr, 32));
        let mut d = [0u8; 32];
        d.copy_from_slice(slice::from_raw_parts(digest32_ptr, 32));
        match secp_sign_recoverable65(&sk, &d) {
            Ok(sig) => {
                slice::from_raw_parts_mut(out65_ptr, 65).copy_from_slice(&sig);
                1
            }
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_secp_recover_pub64(
    digest32_ptr: *const u8,
    sig65_ptr: *const u8,
    out64_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut d = [0u8; 32];
        d.copy_from_slice(slice::from_raw_parts(digest32_ptr, 32));
        let mut s = [0u8; 65];
        s.copy_from_slice(slice::from_raw_parts(sig65_ptr, 65));
        match secp_recover_pub64(&d, &s) {
            Some(pk) => {
                slice::from_raw_parts_mut(out64_ptr, 64).copy_from_slice(&pk);
                1
            }
            None => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_secp_recover_eoa20(
    digest32_ptr: *const u8,
    sig65_ptr: *const u8,
    out20_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut d = [0u8; 32];
        d.copy_from_slice(slice::from_raw_parts(digest32_ptr, 32));
        let mut s = [0u8; 65];
        s.copy_from_slice(slice::from_raw_parts(sig65_ptr, 65));
        match secp_recover_eoa20(&d, &s) {
            Some(eoa) => {
                slice::from_raw_parts_mut(out20_ptr, 20).copy_from_slice(&eoa);
                1
            }
            None => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_secp_ecdh32(
    priv32_ptr: *const u8,
    peer64_ptr: *const u8,
    out32_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(slice::from_raw_parts(priv32_ptr, 32));
        let mut pk = [0u8; 64];
        pk.copy_from_slice(slice::from_raw_parts(peer64_ptr, 64));
        match secp_ecdh_x32(&sk, &pk) {
            Ok(ss) => {
                slice::from_raw_parts_mut(out32_ptr, 32).copy_from_slice(&ss);
                1
            }
            Err(_) => 0,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_ed25519_pubkey32(seed32_ptr: *const u8, out32_ptr: *mut u8) {
    unsafe {
        let mut sd = [0u8; 32];
        sd.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
        let pk = ed25519_pubkey32(&sd);
        slice::from_raw_parts_mut(out32_ptr, 32).copy_from_slice(&pk);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_ed25519_sign64(
    seed32_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    out64_ptr: *mut u8,
) {
    unsafe {
        let mut sd = [0u8; 32];
        sd.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
        let msg = if msg_len == 0 { &[] } else { slice::from_raw_parts(msg_ptr, msg_len) };
        let sig = ed25519_sign64(&sd, msg);
        slice::from_raw_parts_mut(out64_ptr, 64).copy_from_slice(&sig);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_ed25519_verify64(
    pk32_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig64_ptr: *const u8,
) -> i32 {
    unsafe {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(slice::from_raw_parts(pk32_ptr, 32));
        let msg = if msg_len == 0 { &[] } else { slice::from_raw_parts(msg_ptr, msg_len) };
        let mut sig = [0u8; 64];
        sig.copy_from_slice(slice::from_raw_parts(sig64_ptr, 64));
        i32::from(ed25519_verify64(&pk, msg, &sig))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_edwards25519_check(pt32_ptr: *const u8) -> i32 {
    unsafe {
        let mut pt = [0u8; 32];
        pt.copy_from_slice(slice::from_raw_parts(pt32_ptr, 32));
        i32::from(edwards25519_is_prime_order(&pt))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_short_uuid_encode(uuid16_ptr: *const u8, out26_ptr: *mut u8) {
    unsafe {
        let mut id = [0u8; 16];
        id.copy_from_slice(slice::from_raw_parts(uuid16_ptr, 16));
        let b26 = encode_short_uuid_bytes(&id);
        slice::from_raw_parts_mut(out26_ptr, 26).copy_from_slice(&b26);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_short_uuid_decode(
    in_ptr: *const u8,
    in_len: usize,
    out16_ptr: *mut u8,
) -> i32 {
    unsafe {
        let raw = slice::from_raw_parts(in_ptr, in_len);
        let Ok(s) = core::str::from_utf8(raw) else {
            return 0;
        };
        match decode_short_uuid(s) {
            Some(id) => {
                slice::from_raw_parts_mut(out16_ptr, 16).copy_from_slice(&id);
                1
            }
            None => 0,
        }
    }
}

/// Derive Sovereign Account global roots:
/// writes `[sender:20][pq_root_hash:32][slh_pk:32][slh_sk:64][join_root:32] = 180 B` to `out180_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_derive_sovereign_roots(
    seed_ptr: *const u8,
    seed_len: usize,
    device_slot: u32,
    out180_ptr: *mut u8,
) -> i32 {
    unsafe {
        let seed = slice::from_raw_parts(seed_ptr, seed_len);
        let Ok(roots) = derive_sovereign_roots(seed, device_slot) else {
            return 0;
        };
        let out = slice::from_raw_parts_mut(out180_ptr, 180);
        out[0..20].copy_from_slice(&roots.sender);
        out[20..52].copy_from_slice(&roots.pq_root_hash);
        out[52..84].copy_from_slice(&roots.slh_pk);
        out[84..148].copy_from_slice(&roots.slh_sk);
        out[148..180].copy_from_slice(&roots.join_root);
        1
    }
}

/// Derive a subnet join key & 192B proof for `join_idx`:
/// writes `[join_priv32:32][join_proof:192] = 224 B` to `out224_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_derive_subnet_join_material(
    seed_ptr: *const u8,
    seed_len: usize,
    device_slot: u32,
    join_idx: u16,
    out224_ptr: *mut u8,
) -> i32 {
    unsafe {
        if join_idx >= 64 {
            return 0;
        }
        let seed = slice::from_raw_parts(seed_ptr, seed_len);
        let sk = derive_join_leaf_priv32(seed, device_slot, join_idx);
        let (_, tree) = crate::sovereign::build_global_join_tree(seed, device_slot);
        let proof = extract_merkle_proof(&tree, join_idx as usize);
        let out = slice::from_raw_parts_mut(out224_ptr, 32 + JOIN_PROOF_BYTES);
        out[..32].copy_from_slice(&sk);
        out[32..].copy_from_slice(&proof);
        1
    }
}

/// Build an entire 512-leaf subnet HD batch (`~18 ms` in WASM!):
/// writes `[hd_root:32][tree_nodes: 1024 * 32 = 32768] = 32800 B` to `out32800_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_build_hd_batch_tree(
    seed_ptr: *const u8,
    seed_len: usize,
    chain16_ptr: *const u8,
    device_slot: u32,
    batch_epoch: u32,
    out32800_ptr: *mut u8,
) {
    unsafe {
        let seed = slice::from_raw_parts(seed_ptr, seed_len);
        let mut cu = [0u8; 16];
        cu.copy_from_slice(slice::from_raw_parts(chain16_ptr, 16));
        let (hd_root, tree) = build_subnet_hd_batch_tree(seed, &cu, device_slot, batch_epoch);
        let out = slice::from_raw_parts_mut(out32800_ptr, 32 + 1024 * 32);
        out[..32].copy_from_slice(&hd_root);
        for (i, node) in tree.iter().enumerate() {
            out[32 + i * 32..32 + (i + 1) * 32].copy_from_slice(node);
        }
    }
}

/// Extract `[leaf_priv32:32][merkle_proof:288] = 320 B` from a cached `1024 * 32` tree buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_extract_hd_leaf(
    seed_ptr: *const u8,
    seed_len: usize,
    chain16_ptr: *const u8,
    device_slot: u32,
    batch_epoch: u32,
    leaf_idx: u16,
    tree32768_ptr: *const u8,
    out320_ptr: *mut u8,
) -> i32 {
    unsafe {
        if leaf_idx >= 512 {
            return 0;
        }
        let seed = slice::from_raw_parts(seed_ptr, seed_len);
        let mut cu = [0u8; 16];
        cu.copy_from_slice(slice::from_raw_parts(chain16_ptr, 16));
        let sk = derive_subnet_hd_leaf_priv32(seed, &cu, device_slot, batch_epoch, leaf_idx);
        let raw_tree = slice::from_raw_parts(tree32768_ptr, 1024 * 32);
        let mut tree = Vec::with_capacity(1024);
        for chunk in raw_tree.chunks_exact(32) {
            let mut n = [0u8; 32];
            n.copy_from_slice(chunk);
            tree.push(n);
        }
        let proof = extract_merkle_proof(&tree, leaf_idx as usize);
        let out = slice::from_raw_parts_mut(out320_ptr, 32 + HD_PROOF_BYTES);
        out[..32].copy_from_slice(&sk);
        out[32..].copy_from_slice(&proof);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_solve_genesis_pow(
    chain16_ptr: *const u8,
    sender20_ptr: *const u8,
    hash32_ptr: *const u8,
    min_bits: u8,
    out8_ptr: *mut u8,
) {
    unsafe {
        let mut cu = [0u8; 16];
        cu.copy_from_slice(slice::from_raw_parts(chain16_ptr, 16));
        let mut snd = [0u8; 20];
        snd.copy_from_slice(slice::from_raw_parts(sender20_ptr, 20));
        let mut h = [0u8; 32];
        h.copy_from_slice(slice::from_raw_parts(hash32_ptr, 32));
        let nonce = solve_genesis_pow(&cu, &snd, &h, min_bits);
        slice::from_raw_parts_mut(out8_ptr, 8).copy_from_slice(&nonce.to_le_bytes());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_slh_keygen(seed32_ptr: *const u8, out96_ptr: *mut u8) -> i32 {
    unsafe {
        let mut sd = [0u8; 32];
        sd.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
        let Ok((pk, sk)) = slh_keygen_from_seed(&sd) else {
            return 0;
        };
        let out = slice::from_raw_parts_mut(out96_ptr, SLH_PK_LEN + SLH_SK_LEN);
        out[..SLH_PK_LEN].copy_from_slice(&pk);
        out[SLH_PK_LEN..].copy_from_slice(&sk);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_slh_sign(
    sk64_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ent_ptr: *const u8,
    ent_len: usize,
    out7856_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut sk = [0u8; SLH_SK_LEN];
        sk.copy_from_slice(slice::from_raw_parts(sk64_ptr, SLH_SK_LEN));
        let msg = if msg_len == 0 { &[] } else { slice::from_raw_parts(msg_ptr, msg_len) };
        let ent = if ent_len == 0 { &[] } else { slice::from_raw_parts(ent_ptr, ent_len) };
        let Ok(sig) = slh_sign(&sk, msg, ent) else {
            return 0;
        };
        slice::from_raw_parts_mut(out7856_ptr, SLH_SIG_LEN).copy_from_slice(&sig);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_hybrid_mldsa87_keygen(
    seed32_ptr: *const u8,
    out_pk2612_ptr: *mut u8,
    out_sk4928_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut sd = [0u8; 32];
        sd.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
        let Ok((pk, sk)) = hybrid_mldsa87_secp_keygen(&sd) else {
            return 0;
        };
        slice::from_raw_parts_mut(out_pk2612_ptr, HYBRID_SIG_PK_LEN).copy_from_slice(&pk);
        slice::from_raw_parts_mut(out_sk4928_ptr, HYBRID_SIG_SK_LEN).copy_from_slice(&sk);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_hybrid_mldsa87_sign(
    sk4928_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ent_ptr: *const u8,
    ent_len: usize,
    out4692_ptr: *mut u8,
) -> i32 {
    unsafe {
        let sk = slice::from_raw_parts(sk4928_ptr, HYBRID_SIG_SK_LEN);
        let msg = if msg_len == 0 { &[] } else { slice::from_raw_parts(msg_ptr, msg_len) };
        let ent = if ent_len == 0 { &[] } else { slice::from_raw_parts(ent_ptr, ent_len) };
        let Ok(sig) = hybrid_mldsa87_secp_sign(sk, msg, ent) else {
            return 0;
        };
        slice::from_raw_parts_mut(out4692_ptr, HYBRID_SIG_LEN).copy_from_slice(&sig);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_verify_pq_sig(
    alg_id: u8,
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    unsafe {
        let pk = slice::from_raw_parts(pk_ptr, pk_len);
        let msg = if msg_len == 0 { &[] } else { slice::from_raw_parts(msg_ptr, msg_len) };
        let sig = slice::from_raw_parts(sig_ptr, sig_len);
        i32::from(verify_pq_signature(alg_id, pk, msg, sig))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_hybrid_kem_keygen(
    seed32_ptr: *const u8,
    out_ek1600_ptr: *mut u8,
    out_dk3200_ptr: *mut u8,
) -> i32 {
    unsafe {
        let mut sd = [0u8; 32];
        sd.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
        let Ok((ek, dk)) = hybrid_kem_keygen_from_seed(&sd) else {
            return 0;
        };
        slice::from_raw_parts_mut(out_ek1600_ptr, HYBRID_KEM_EK_LEN).copy_from_slice(&ek);
        slice::from_raw_parts_mut(out_dk3200_ptr, HYBRID_KEM_DK_LEN).copy_from_slice(&dk);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_hybrid_seal_key32(
    ek1600_ptr: *const u8,
    key32_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    ent32_ptr: *const u8,
    out1660_ptr: *mut u8,
) -> i32 {
    unsafe {
        let ek = slice::from_raw_parts(ek1600_ptr, HYBRID_KEM_EK_LEN);
        let mut k32 = [0u8; 32];
        k32.copy_from_slice(slice::from_raw_parts(key32_ptr, 32));
        let aad = if aad_len == 0 { &[] } else { slice::from_raw_parts(aad_ptr, aad_len) };
        let mut ent = [0u8; 32];
        ent.copy_from_slice(slice::from_raw_parts(ent32_ptr, 32));
        let Ok(sealed) = hybrid_seal_key32(ek, &k32, aad, &ent) else {
            return 0;
        };
        slice::from_raw_parts_mut(out1660_ptr, HYBRID_SEALED_KEY32_LEN).copy_from_slice(&sealed);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_hybrid_open_key32(
    dk3200_ptr: *const u8,
    sealed1660_ptr: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    out32_ptr: *mut u8,
) -> i32 {
    unsafe {
        let dk = slice::from_raw_parts(dk3200_ptr, HYBRID_KEM_DK_LEN);
        let sealed = slice::from_raw_parts(sealed1660_ptr, HYBRID_SEALED_KEY32_LEN);
        let aad = if aad_len == 0 { &[] } else { slice::from_raw_parts(aad_ptr, aad_len) };
        let Ok(k32) = hybrid_open_key32(dk, sealed, aad) else {
            return 0;
        };
        slice::from_raw_parts_mut(out32_ptr, 32).copy_from_slice(&k32);
        1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn slx_ratchet_msg_key(
    epoch_key32_ptr: *const u8,
    sender20_ptr: *const u8,
    msg_seq: u32,
    out32_ptr: *mut u8,
) {
    unsafe {
        let mut ek = [0u8; 32];
        ek.copy_from_slice(slice::from_raw_parts(epoch_key32_ptr, 32));
        let mut snd = [0u8; 20];
        snd.copy_from_slice(slice::from_raw_parts(sender20_ptr, 20));
        let mk = derive_ratcheted_message_key(&ek, &snd, msg_seq);
        slice::from_raw_parts_mut(out32_ptr, 32).copy_from_slice(&mk);
    }
}

// Unused expose suppressor for standalone wasm32 cdylib builds
#[allow(dead_code)]
fn _keep_kem_fns() {
    let _ = hybrid_kem_encaps;
    let _ = hybrid_kem_decaps;
}
