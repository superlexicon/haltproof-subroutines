//! 128-bit Per-Subnet Chain ShortUUID (`[u8; 16]` binary, 26-char lowercase Crockford Base32 text).
//!
//! Uses lowercase Crockford Base32 (`0123456789abcdefghjkmnpqrstvwxyz`) so `.toLowerCase()` /
//! `.to_ascii_lowercase()` across `SubnetRegistry` WASM (`<= 32` chars), `SubnetWorldMap`, and
//! `@superlexicon/sdk` preserves the full 128-bit UUID losslessly without case-folding corruption.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;

/// Canonical 128-bit chain / subnet identifier (`[u8; 16]`).
pub type ChainUuid = [u8; 16];

/// All-zero sentinel (`"unset"` / `"any"` in routing headers).
pub const ZERO_CHAIN_UUID: ChainUuid = [0u8; 16];

/// Canonical string length of a 128-bit Crockford Base32 ShortUUID (`ceil(128 / 5) = 26`).
pub const SHORT_UUID_LEN: usize = 26;

const CROCKFORD32: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

const fn build_crockford_decode_table() -> [i8; 128] {
    let mut table = [-1i8; 128];
    let mut i = 0usize;
    while i < 32 {
        let lo = CROCKFORD32[i];
        table[lo as usize] = i as i8;
        if lo >= b'a' && lo <= b'z' {
            table[(lo - 32) as usize] = i as i8;
        }
        i += 1;
    }
    // Crockford visual-ambiguity aliases
    table[b'o' as usize] = 0;
    table[b'O' as usize] = 0;
    table[b'i' as usize] = 1;
    table[b'I' as usize] = 1;
    table[b'l' as usize] = 1;
    table[b'L' as usize] = 1;
    table
}

const CROCKFORD_DECODE: [i8; 128] = build_crockford_decode_table();

/// Encode a 16-byte `ChainUuid` into a fixed 26-character lowercase Crockford Base32 ShortUUID.
pub fn encode_short_uuid_bytes(id: &ChainUuid) -> [u8; SHORT_UUID_LEN] {
    let mut val = u128::from_be_bytes(*id);
    let mut out = [b'0'; SHORT_UUID_LEN];
    for idx in (0..SHORT_UUID_LEN).rev() {
        out[idx] = CROCKFORD32[(val & 0x1F) as usize];
        val >>= 5;
    }
    out
}

/// Format a `ChainUuid` as its canonical 26-char lowercase ShortUUID string.
pub fn encode_short_uuid(id: &ChainUuid) -> String {
    if *id == ZERO_CHAIN_UUID {
        return String::from("00000000000000000000000000");
    }
    let bytes = encode_short_uuid_bytes(id);
    String::from_utf8(bytes.to_vec()).unwrap_or_default()
}

/// Decode a 26-character Crockford Base32 ShortUUID (case-insensitive) back into 16 bytes.
pub fn decode_short_uuid(s: &str) -> Option<ChainUuid> {
    let trimmed = s.trim();
    if trimmed.len() != SHORT_UUID_LEN {
        return None;
    }
    let bytes = trimmed.as_bytes();
    // Top character holds only top 3 bits (`26 * 5 = 130` bits -> top 2 bits must be 0)
    if bytes[0] >= 128 {
        return None;
    }
    let top_digit = CROCKFORD_DECODE[bytes[0] as usize];
    if top_digit < 0 || top_digit > 7 {
        return None;
    }
    let mut acc: u128 = 0;
    for &b in bytes {
        if b >= 128 {
            return None;
        }
        let digit = CROCKFORD_DECODE[b as usize];
        if digit < 0 {
            return None;
        }
        acc = (acc << 5) | (digit as u128);
    }
    Some(acc.to_be_bytes())
}

/// Flexible parser accepting:
/// 1. Canonical 26-char lowercase ShortUUID (case-insensitive)
/// 2. Standard 36-char RFC UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
/// 3. 32-char hex (`0x`-prefixed or bare)
/// 4. Zero sentinels (`""`, `"0"`, `"00000000"`, `"0x0"`, 26 `'0'`s) -> `[0u8; 16]`
/// 5. Legacy 8-hex-char `SubnetId` or decimal integer (deterministically domain-expanded via BLAKE3)
pub fn parse_chain_uuid_flexible(s: &str) -> Option<ChainUuid> {
    let t = s.trim();
    if t.is_empty()
        || t == "0"
        || t == "0x0"
        || t == "00000000"
        || t == "00000000000000000000000000"
        || t == "00000000000000000000000000000000"
    {
        return Some(ZERO_CHAIN_UUID);
    }
    if t.len() == SHORT_UUID_LEN {
        if let Some(id) = decode_short_uuid(t) {
            return Some(id);
        }
    }
    if t.len() == 36 && t.as_bytes()[8] == b'-' {
        let hex_only: Vec<u8> = t.bytes().filter(|&b| b != b'-').collect();
        if hex_only.len() == 32 {
            if let Some(bytes) = decode_hex_exact::<16>(&hex_only) {
                return Some(bytes);
            }
        }
    }
    let bare = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if bare.len() == 32 {
        if let Some(bytes) = decode_hex_exact::<16>(bare.as_bytes()) {
            return Some(bytes);
        }
    }
    if bare.len() == 8 {
        if let Some(b4) = decode_hex_exact::<4>(bare.as_bytes()) {
            if b4 == [0, 0, 0, 0] {
                return Some(ZERO_CHAIN_UUID);
            }
            return Some(expand_legacy_subnet4(&b4));
        }
    }
    if let Ok(num) = t.parse::<u64>() {
        if num == 0 {
            return Some(ZERO_CHAIN_UUID);
        }
        return Some(expand_legacy_chain_u64(num));
    }
    None
}

pub fn expand_legacy_subnet4(id4: &[u8; 4]) -> ChainUuid {
    if *id4 == [0, 0, 0, 0] {
        return ZERO_CHAIN_UUID;
    }
    let mut h = blake3::Hasher::new_derive_key("SLX_LEGACY_SUBNET4_TO_UUID_V1");
    h.update(id4);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

pub fn expand_legacy_chain_u64(chain_id: u64) -> ChainUuid {
    if chain_id == 0 {
        return ZERO_CHAIN_UUID;
    }
    let mut h = blake3::Hasher::new_derive_key("SLX_LEGACY_CHAIN_U64_TO_UUID_V1");
    h.update(&chain_id.to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

pub fn derive_subnet_chain_uuid(subnet_salt: &str, validators: &[&str]) -> ChainUuid {
    let mut sorted: Vec<String> = validators
        .iter()
        .map(|v| {
            let trimmed = v.trim();
            let s = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            s.to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect();
    sorted.sort();
    sorted.dedup();

    let mut h = blake3::Hasher::new_derive_key("SLX_SUBNET_CHAIN_UUID_V1");
    h.update(&(subnet_salt.len() as u32).to_le_bytes());
    h.update(subnet_salt.as_bytes());
    h.update(&(sorted.len() as u32).to_le_bytes());
    for v in &sorted {
        h.update(&(v.len() as u32).to_le_bytes());
        h.update(v.as_bytes());
    }
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    if out == ZERO_CHAIN_UUID {
        out[15] = 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn decode_hex_exact<const N: usize>(hex: &[u8]) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(hex[2 * i])?;
        let lo = hex_nibble(hex[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Deterministically project a 128-bit `ChainUuid` onto a non-zero 53-bit integer (`<= Number.MAX_SAFE_INTEGER`)
/// for legacy Ethereum JSON-RPC `eth_chainId` compatibility.
pub fn derive_u53_chain_id_from_subnet(id: &ChainUuid) -> u64 {
    if *id == ZERO_CHAIN_UUID {
        return 1337;
    }
    let mut top8 = [0u8; 8];
    top8.copy_from_slice(&id[..8]);
    let u53 = u64::from_be_bytes(top8) & 0x001F_FFFF_FFFF_FFFF;
    if u53 == 0 { 1 } else { u53 }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0F) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}
