//! Hardware-Accelerated Classical Signatures (`NIST P-256` / `ATECC608B` / Passkeys, `secp256k1`
//! `ecrecover`, strict `Ed25519`) and Native Hashing (`SHA-256`, `Keccak-256`) (`hps_sdk::crypto`).

pub const SIG_ALG_SECP256K1_RECOVER: u8 = 1;
pub const SIG_ALG_P256_SHA256: u8 = 2;
pub const SIG_ALG_P256_PREHASH: u8 = 3;
pub const SIG_ALG_ED25519_STRICT: u8 = 4;

pub const HASH_ALG_KECCAK256: u8 = 1;
pub const HASH_ALG_SHA256: u8 = 2;
pub const HASH_ALG_BLAKE3: u8 = 3;

#[cfg(target_arch = "wasm32")]
mod sys {
    #[link(wasm_import_module = "env")]
    extern "C" {
        pub fn host_hash(
            alg_id: i32,
            dom_ptr: i32,
            dom_len: i32,
            in_ptr: i32,
            in_len: i32,
            out32_ptr: i32,
        ) -> i32;
        pub fn host_sig_verify(
            alg_id: i32,
            pk_ptr: i32,
            pk_len: i32,
            msg_ptr: i32,
            msg_len: i32,
            sig_ptr: i32,
            sig_len: i32,
            out20_ptr: i32,
        ) -> i32;
    }
}

/// Compute `Keccak-256` (`32 B`) via native host hardware instructions.
/// (Use `hps_sdk::selector` / `hps_sdk::keccak::keccak256` for `const fn` compile-time constants.)
pub fn keccak256_host(data: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let mut out = [0u8; 32];
        let _ = sys::host_hash(
            HASH_ALG_KECCAK256 as i32,
            0,
            0,
            data.as_ptr() as i32,
            data.len() as i32,
            out.as_mut_ptr() as i32,
        );
        out
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::keccak256(data)
    }
}

/// Compute standard `SHA-256` (`32 B`) via native host hardware instructions.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let mut out = [0u8; 32];
        let _ = sys::host_hash(
            HASH_ALG_SHA256 as i32,
            0,
            0,
            data.as_ptr() as i32,
            data.len() as i32,
            out.as_mut_ptr() as i32,
        );
        out
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::sha256(data)
    }
}

/// Compute raw 32-byte `BLAKE3` (`domain = ""`) via native host hardware instructions.
pub fn blake3(data: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let mut out = [0u8; 32];
        let _ = sys::host_hash(
            HASH_ALG_BLAKE3 as i32,
            0,
            0,
            data.as_ptr() as i32,
            data.len() as i32,
            out.as_mut_ptr() as i32,
        );
        out
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        slx_crypto::host_kernels::compute_host_hash(HASH_ALG_BLAKE3, &[], data).unwrap_or([0u8; 32])
    }
}

/// Recover a 20-byte `Keccak-256` EOA address from a 32-byte digest and 65-byte `secp256k1`
/// signature (`r_32 || s_32 || v_1`, accepting `v` in `{0, 1, 27, 28}` and enforcing EIP-2 low-S).
pub fn ecrecover_secp256k1(digest32: &[u8; 32], sig65: &[u8; 65]) -> Option<[u8; 20]> {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        let mut out = [0u8; 20];
        let rc = sys::host_sig_verify(
            SIG_ALG_SECP256K1_RECOVER as i32,
            0,
            0,
            digest32.as_ptr() as i32,
            32,
            sig65.as_ptr() as i32,
            65,
            out.as_mut_ptr() as i32,
        );
        if rc == 1 {
            Some(out)
        } else {
            None
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut out = [0u8; 20];
        if slx_crypto::host_kernels::verify_classic_signature(
            SIG_ALG_SECP256K1_RECOVER,
            &[],
            digest32,
            sig65,
            &mut out,
        ) {
            Some(out)
        } else {
            None
        }
    }
}

/// Verify that `sig65` over `digest32` recovers strictly to `expected_eoa` (`secp256k1` EIP-2 low-S).
pub fn verify_secp256k1_eoa(
    expected_eoa: &[u8; 20],
    digest32: &[u8; 32],
    sig65: &[u8; 65],
) -> bool {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        sys::host_sig_verify(
            SIG_ALG_SECP256K1_RECOVER as i32,
            expected_eoa.as_ptr() as i32,
            20,
            digest32.as_ptr() as i32,
            32,
            sig65.as_ptr() as i32,
            65,
            -1,
        ) == 1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut out = [0u8; 20];
        slx_crypto::host_kernels::verify_classic_signature(
            SIG_ALG_SECP256K1_RECOVER,
            expected_eoa,
            digest32,
            sig65,
            &mut out,
        )
    }
}

/// Verify a `NIST P-256` (`secp256r1`) ECDSA signature (`64B r||s`, canonical low-S) over `SHA-256(msg)`.
/// Accepts `ATECC608B` raw `64-byte` (`X||Y`), SEC1 compressed (`33B`), or SEC1 uncompressed (`65B`) keys.
pub fn verify_p256_sha256(pk: &[u8], msg: &[u8], sig64: &[u8; 64]) -> bool {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        sys::host_sig_verify(
            SIG_ALG_P256_SHA256 as i32,
            pk.as_ptr() as i32,
            pk.len() as i32,
            msg.as_ptr() as i32,
            msg.len() as i32,
            sig64.as_ptr() as i32,
            64,
            -1,
        ) == 1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut out = [0u8; 20];
        slx_crypto::host_kernels::verify_classic_signature(
            SIG_ALG_P256_SHA256,
            pk,
            msg,
            sig64,
            &mut out,
        )
    }
}

/// Verify a `NIST P-256` (`secp256r1`) ECDSA signature (`64B r||s`, canonical low-S) over a prehashed `32B` digest.
pub fn verify_p256_prehash(pk: &[u8], digest32: &[u8; 32], sig64: &[u8; 64]) -> bool {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        sys::host_sig_verify(
            SIG_ALG_P256_PREHASH as i32,
            pk.as_ptr() as i32,
            pk.len() as i32,
            digest32.as_ptr() as i32,
            32,
            sig64.as_ptr() as i32,
            64,
            -1,
        ) == 1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut out = [0u8; 20];
        slx_crypto::host_kernels::verify_classic_signature(
            SIG_ALG_P256_PREHASH,
            pk,
            digest32,
            sig64,
            &mut out,
        )
    }
}

/// Verify a strict RFC 8032 `Ed25519` signature (`32B pk`, `64B sig`).
pub fn verify_ed25519_strict(pk32: &[u8; 32], msg: &[u8], sig64: &[u8; 64]) -> bool {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        sys::host_sig_verify(
            SIG_ALG_ED25519_STRICT as i32,
            pk32.as_ptr() as i32,
            32,
            msg.as_ptr() as i32,
            msg.len() as i32,
            sig64.as_ptr() as i32,
            64,
            -1,
        ) == 1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut out = [0u8; 20];
        slx_crypto::host_kernels::verify_classic_signature(
            SIG_ALG_ED25519_STRICT,
            pk32,
            msg,
            sig64,
            &mut out,
        )
    }
}
