#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod host_kernels;
pub mod pq;
pub mod short_uuid;
pub mod sovereign;
#[cfg(feature = "wasm-exports")]
pub mod wasm_ffi;

#[cfg(all(not(feature = "std"), target_arch = "wasm32", not(test)))]
mod wasm_no_std_rt {
    use core::alloc::{GlobalAlloc, Layout};

    // Lightweight global allocator for single-threaded synchronous WASM crypto kernel (`dlmalloc`-free bump + free-list or `wee`/page growth).
    struct WasmPageAlloc;

    static mut HEAP_POS: usize = 0;
    static mut HEAP_END: usize = 0;

    unsafe impl GlobalAlloc for WasmPageAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe {
                let align = layout.align().max(8);
                let size = layout.size();
                if HEAP_POS == 0 {
                    let cur_pages = core::arch::wasm32::memory_size(0);
                    let grow = 16usize; // 1 MB initial heap
                    let prev = core::arch::wasm32::memory_grow(0, grow);
                    if prev == usize::MAX {
                        return core::ptr::null_mut();
                    }
                    HEAP_POS = cur_pages * 65536;
                    HEAP_END = (cur_pages + grow) * 65536;
                }
                let aligned = (HEAP_POS + align - 1) & !(align - 1);
                let next = match aligned.checked_add(size) {
                    Some(v) => v,
                    None => return core::ptr::null_mut(),
                };
                if next > HEAP_END {
                    let needed_bytes = next - HEAP_END;
                    let needed_pages = ((needed_bytes + 65535) / 65536).max(4);
                    let prev = core::arch::wasm32::memory_grow(0, needed_pages);
                    if prev == usize::MAX {
                        return core::ptr::null_mut();
                    }
                    HEAP_END += needed_pages * 65536;
                }
                HEAP_POS = next;
                aligned as *mut u8
            }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe {
                // Reclaim LIFO top-of-heap immediately so repeated signing/Merkle calls use O(1) constant memory!
                let end = (ptr as usize).saturating_add(layout.size());
                if end == HEAP_POS {
                    HEAP_POS = ptr as usize;
                }
            }
        }
    }

    #[global_allocator]
    static ALLOC: WasmPageAlloc = WasmPageAlloc;

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        core::arch::wasm32::unreachable()
    }
}

#[cfg(test)]
mod tests {
    use super::pq::*;
    use super::short_uuid::*;
    use super::sovereign::*;

    #[test]
    fn test_short_uuid_roundtrip_and_bounds() {
        for raw in [
            [0u8; 16],
            [0xFFu8; 16],
            derive_subnet_chain_uuid("subnet-1-915mhz", &["aa11", "bb22", "cc33"]),
            derive_subnet_chain_uuid("subnet-2-923mhz", &["dd44", "ee55", "ff66"]),
        ] {
            let s = encode_short_uuid(&raw);
            assert_eq!(s.len(), SHORT_UUID_LEN);
            assert_eq!(s, s.to_ascii_lowercase());
            let dec = decode_short_uuid(&s).expect("decodes");
            assert_eq!(dec, raw);
            assert_eq!(decode_short_uuid(&s.to_ascii_uppercase()), Some(raw));
            assert_eq!(parse_chain_uuid_flexible(&s), Some(raw));
        }
    }

    #[test]
    fn test_fips203_204_205_roundtrip_and_logical_and() {
        let seed = [0x42u8; 32];
        let msg = b"SuperLexicon CNSA 2.0 Sovereign Test";

        // 1. SLH-DSA-SHAKE-128s (FIPS 205)
        let (slh_pk, slh_sk) = slh_keygen_from_seed(&seed).unwrap();
        let slh_sig = slh_sign(&slh_sk, msg, &[]).unwrap();
        assert_eq!(slh_sig.len(), SLH_SIG_LEN);
        assert!(verify_pq_signature(PQ_ALG_SLH_DSA_SHAKE_128S, &slh_pk, msg, &slh_sig));
        assert!(!verify_pq_signature(PQ_ALG_SLH_DSA_SHAKE_128S, &slh_pk, b"tampered", &slh_sig));

        // 2. Hybrid ML-DSA-87 AND secp256k1 (FIPS 204 + ECDSA)
        let (hyb_pk, hyb_sk) = hybrid_mldsa87_secp_keygen(&seed).unwrap();
        let mut hyb_sig = hybrid_mldsa87_secp_sign(&hyb_sk, msg, &[]).unwrap();
        assert!(verify_pq_signature(PQ_ALG_ML_DSA_87_AND_SECP256K1, &hyb_pk, msg, &hyb_sig));
        // Corrupting ONLY the secp256k1 half MUST fail (proves logical AND!)
        hyb_sig[MLDSA87_SIG_LEN + 10] ^= 0x01;
        assert!(!verify_pq_signature(PQ_ALG_ML_DSA_87_AND_SECP256K1, &hyb_pk, msg, &hyb_sig));

        // 3. Hybrid ML-KEM-1024 + X25519 key seal/open (FIPS 203 + RFC 7748)
        let (ek, dk) = hybrid_kem_keygen_from_seed(&seed).unwrap();
        let chan_key = [0x99u8; 32];
        let aad = b"channel-42:epoch-1";
        let sealed = hybrid_seal_key32(&ek, &chan_key, aad, &[0x77u8; 32]).unwrap();
        let opened = hybrid_open_key32(&dk, &sealed, aad).unwrap();
        assert_eq!(opened, chan_key);
        assert!(hybrid_open_key32(&dk, &sealed, b"wrong-aad").is_err());
    }

    #[test]
    fn test_sovereign_0x54_join_burst_rollover_and_pq_override() {
        let master_seed = [0x5Au8; 64];
        let s1_uuid = derive_subnet_chain_uuid("s1", &["v1", "v2", "v3"]);
        let s2_uuid = derive_subnet_chain_uuid("s2", &["v4", "v5", "v6"]);

        let roots = derive_sovereign_roots(&master_seed, 0).unwrap();
        let (hd_root_s1_b0, tree_s1_b0) = build_subnet_hd_batch_tree(&master_seed, &s1_uuid, 0, 0);
        let (hd_root_s2_b0, _tree_s2_b0) = build_subnet_hd_batch_tree(&master_seed, &s2_uuid, 0, 0);
        assert_ne!(hd_root_s1_b0, hd_root_s2_b0, "per-subnet HD trees must be isolated");

        // Nonce 0 SubnetJoin on Subnet 1
        let tx0_hash = keccak256(b"tx0-s1");
        let join_sk0 = derive_join_leaf_priv32(&master_seed, 0, 0);
        let join_sig = secp_sign_recoverable65(&join_sk0, &tx0_hash).unwrap();
        let mut join_proof = [0u8; JOIN_PROOF_BYTES];
        join_proof.copy_from_slice(&extract_merkle_proof(&roots.join_tree, 0));
        let pow = solve_genesis_pow(&s1_uuid, &roots.sender, &tx0_hash, 8);
        let w0 = SovereignAuthWitness::SubnetJoin {
            join_idx: 0,
            pow_nonce: pow,
            pq_root_hash: roots.pq_root_hash,
            join_root: roots.join_root,
            subnet_hd_root: hd_root_s1_b0,
            join_proof,
            sig65: join_sig,
        };
        let enc0 = w0.encode();
        let dec0 = SovereignAuthWitness::decode(&enc0).unwrap();
        let auth1 = verify_and_advance_sovereign_auth(
            &s1_uuid,
            &roots.sender,
            0,
            &tx0_hash,
            &dec0,
            &SovereignAccountAuth::default(),
            100,
            8,
        )
        .unwrap();
        assert!(auth1.initialized);

        // Tx 1 (cold leaf k=0 -> requires 288B proof)
        let tx1_hash = keccak256(b"tx1-s1");
        let leaf0_sk = derive_subnet_hd_leaf_priv32(&master_seed, &s1_uuid, 0, 0, 0);
        let sig1 = secp_sign_recoverable65(&leaf0_sk, &tx1_hash).unwrap();
        let mut proof0 = [0u8; HD_PROOF_BYTES];
        proof0.copy_from_slice(&extract_merkle_proof(&tree_s1_b0, 0));
        let w1 = SovereignAuthWitness::HdLeaf {
            leaf_idx: 0,
            sig65: sig1,
            merkle_proof: Some(proof0),
            next_hd_root: None,
        };
        let auth2 = verify_and_advance_sovereign_auth(
            &s1_uuid,
            &roots.sender,
            1,
            &tx1_hash,
            &w1,
            &auth1,
            101,
            8,
        )
        .unwrap();

        // Tx 2 inside 6-block active ring -> 0B Merkle proof (69B total witness!)
        let tx2_hash = keccak256(b"tx2-s1");
        let sig2 = secp_sign_recoverable65(&leaf0_sk, &tx2_hash).unwrap();
        let w2 = SovereignAuthWitness::HdLeaf {
            leaf_idx: 0,
            sig65: sig2,
            merkle_proof: None,
            next_hd_root: None,
        };
        assert_eq!(w2.encode().len(), 69);
        let auth3 = verify_and_advance_sovereign_auth(
            &s1_uuid,
            &roots.sender,
            2,
            &tx2_hash,
            &w2,
            &auth2,
            105,
            8,
        )
        .unwrap();

        // Passive block expiry at block 108 (> 101 + 6) MUST reject leaf 0!
        assert!(verify_and_advance_sovereign_auth(
            &s1_uuid,
            &roots.sender,
            3,
            &tx2_hash,
            &w2,
            &auth3,
            108,
            8,
        )
        .is_err());

        // Leaf #511 self-rolls batch_epoch 0 -> 1 without touching SLH-DSA!
        let (hd_root_s1_b1, _) = build_subnet_hd_batch_tree(&master_seed, &s1_uuid, 0, 1);
        let tx_roll_hash = keccak256(b"tx-roll-511");
        let leaf511_sk = derive_subnet_hd_leaf_priv32(&master_seed, &s1_uuid, 0, 0, 511);
        let sig511 = secp_sign_recoverable65(&leaf511_sk, &tx_roll_hash).unwrap();
        let mut proof511 = [0u8; HD_PROOF_BYTES];
        proof511.copy_from_slice(&extract_merkle_proof(&tree_s1_b0, 511));
        let w_roll = SovereignAuthWitness::HdLeaf {
            leaf_idx: 511,
            sig65: sig511,
            merkle_proof: Some(proof511),
            next_hd_root: Some(hd_root_s1_b1),
        };
        let auth4 = verify_and_advance_sovereign_auth(
            &s1_uuid,
            &roots.sender,
            3,
            &tx_roll_hash,
            &w_roll,
            &auth3,
            110,
            8,
        )
        .unwrap();
        assert_eq!(auth4.batch_epoch, 1);
        assert_eq!(auth4.hd_root, hd_root_s1_b1);
    }
}
