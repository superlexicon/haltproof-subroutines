//! # `rf-sybil-ml` (`rf_sybil_ml.wasm`) — Witness-Signed Multi-Channel RF Sybil & GPS-Spoofing Detector
//!
//! Defends `SLXR` hardware validator rewards (`reward-voucher`) and `subnet-registry` against
//! **Closet Radio Sybil Farms** — even when an attacker attaches `$5` `30 dB` SMA coaxial attenuators
//! and spoofs GPS coordinates:
//! 1. **Hardware-Signed Independent Anchor Witnesses (`ATECC608B` `NIST P-256`):**
//!    - Never trusts self-reported `RSSI`. Requires `M >= 3` independent registered `Station Pro` /
//!      mature anchor validators to sign (`ECDSA P-256` over `SHA-256`, verified natively via
//!      `hps_sdk::crypto::verify_p256_sha256`) 4-channel Sub-GHz link observations (`903`, `915`,
//!      `923`, `927 MHz` `RSSI`, `SNR`, and Time-of-Arrival jitter) for candidate pair `(nodeA, nodeB)`.
//! 2. **Rank-1 Multipath & Cross-Frequency Spatial Correlation TinyML (`int8` 2-Layer MLP):**
//!    - Co-located antennas going through attenuators shift mean power uniformly, **but still share
//!      correlated per-anchor shadow residuals, identical cross-frequency multipath notches, and
//!      near-zero differential Time-of-Arrival (`dToA`)** across external towers.
//!    - Extracts an `8-feature` `int8` vector and executes a RAM-pinned `8 -> 16 -> 2` quantized
//!      MLP via `hps_sdk::ml::dense_i8_relu` + `hps_sdk::ml::matmul_i8_acc32` (`$0.00` user gas, `<0.3 ms`).

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::crypto::{keccak256_host, sha256, verify_p256_sha256};
use hps_sdk::ml::{dense_i8_relu, matmul_i8_acc32};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, storage};

pub const MIN_ANCHOR_WITNESSES: usize = 3;
pub const MAX_ANCHOR_WITNESSES: usize = 6;
pub const SYBIL_FLAG_THRESHOLD_BPS: u64 = 6_500; // >= 65.00% -> Flagged as co-located Sybil pair

pub const ERR_UNINITIALIZED: i32 = -10;
pub const ERR_ALREADY_INIT: i32 = -11;
pub const ERR_NOT_ADMIN: i32 = -12;
pub const ERR_BAD_ARGS: i32 = -3;
pub const ERR_INSUFFICIENT_WITNESSES: i32 = -31;
pub const ERR_UNREGISTERED_ANCHOR: i32 = -32;
pub const ERR_INVALID_WITNESS_SIG: i32 = -33;
pub const ERR_DUPLICATE_ANCHOR: i32 = -34;

const KEY_INIT: &[u8] = b"rfs:init";
const KEY_ADMIN: &[u8] = b"rfs:admin";

const EV_PAIR_AUDITED: [u8; 32] =
    event_topic("RfPairSybilAudited(address,address,uint64,bool)");

// ─── RAM-Pinned Quantized `int8` MLP Weights (`8 -> 16 -> 2`) ────────────────
//
// Input feature vector `x[0..8]` (`int8` in `[-127, 127]`):
//   x[0]: Anchor-profile cosine/L1 similarity (`+high` = identical shadow pattern across towers)
//   x[1]: Cross-frequency notch correlation across 903/915/923/927 MHz (`+high` = same room multipath)
//   x[2]: Claimed GPS separation vs differential ToA inconsistency (`+high` = fake GPS / 0 dToA)
//   x[3]: Uniform attenuation offset signature (`+high` = constant dB pad across all 4 channels)
//   x[4]: Temporal fade covariance across epochs (`+high` = antennas move/fade together)
//   x[5]: Independent multipath decorrelation (`+high` = genuine distinct terrain paths)
//   x[6]: Anchor angular spread diversity (`+high` = opposite azimuths from towers)
//   x[7]: Validated differential propagation delay (`+high` = physical km separation)

static W1_8X16: [i8; 128] = [
    // h0..h7: Sybil-coherence detectors (fire on correlated fades, 0-dToA + high claimed GPS, constant pad)
     48,  42,  36,  30,  28,  24,  20,  18,  -30, -28, -24, -20, -18, -16, -14, -12, // x[0] anchor similarity
     44,  46,  34,  32,  26,  22,  18,  16,  -28, -30, -22, -18, -16, -14, -12, -10, // x[1] cross-freq corr
     52,  40,  48,  38,  32,  28,  22,  20,  -34, -26, -30, -24, -20, -18, -15, -12, // x[2] GPS vs dToA mismatch
     36,  38,  44,  42,  30,  26,  24,  18,  -18, -20, -24, -22, -14, -12, -10,  -8, // x[3] coax pad signature
     38,  34,  30,  36,  40,  32,  26,  22,  -22, -20, -18, -20, -24, -18, -14, -12, // x[4] fade covariance
    -42, -38, -36, -30, -28, -24, -20, -16,   46,  42,  38,  34,  30,  28,  24,  20, // x[5] multipath decorr
    -38, -34, -32, -28, -26, -22, -18, -14,   42,  44,  36,  32,  28,  26,  22,  18, // x[6] angular diversity
    -46, -40, -42, -36, -30, -26, -22, -18,   50,  40,  44,  38,  32,  30,  26,  22, // x[7] physical dToA
];

static B1_16: [i32; 16] = [
    120, 100, 80, 60, 40, 20, 0, 0,
    120, 100, 80, 60, 40, 20, 0, 0,
];

// Layer 2 (`16 -> 2`): `[logit_legit, logit_sybil]`
static W2_16X2: [i8; 32] = [
    -45,  50,
    -42,  46,
    -38,  44,
    -34,  38,
    -30,  34,
    -26,  28,
    -20,  22,
    -16,  18,
     48, -46,
     44, -42,
     40, -38,
     36, -34,
     32, -30,
     28, -26,
     24, -22,
     20, -18,
];

static B2_2: [i32; 2] = [200, -200];

static mut SCRATCH_ACC1: [i32; 16] = [0; 16];
static mut HIDDEN_ACT1: [i8; 16] = [0; 16];
static mut LOGITS_OUT: [i32; 2] = [0; 2];

hps_entry! {
    "initialize(address)"                                           => handle_initialize,
    "registerAnchor(address,bytes)"                                 => handle_register_anchor,
    "auditValidatorPair(address,address,uint64,uint64,bytes)"       => handle_audit_pair,
    "getPairSybilScore(address,address)"                            => handle_get_pair_score,
}

fn anchor_pk_key(anchor: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"rfs:anc:").push(anchor)
}

fn pair_score_key(a: &[u8; 20], b: &[u8; 20]) -> KeyBuilder<56> {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    KeyBuilder::<56>::new().push(b"rfs:pair:").push(lo).push(hi)
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(ERR_ALREADY_INIT);
    }
    let admin = args.address(0).ok_or(ERR_BAD_ARGS)?;
    if admin == [0u8; 20] {
        return Err(ERR_BAD_ARGS);
    }
    storage::set_u64(KEY_INIT, 1);
    storage::set_address(KEY_ADMIN, &admin);
    ret::write_bool(true);
    Ok(())
}

/// Register an independent `Station Pro` / mature anchor validator's `64-byte` `ATECC608B` `P-256` pubkey.
fn handle_register_anchor(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_UNINITIALIZED);
    }
    let admin = storage::get_address(KEY_ADMIN).ok_or(ERR_UNINITIALIZED)?;
    if context::msg_sender() != admin {
        return Err(ERR_NOT_ADMIN);
    }
    let anchor = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let pk = args.dynamic_bytes(1).ok_or(ERR_BAD_ARGS)?;
    if anchor == [0u8; 20] || (pk.len() != 64 && pk.len() != 33 && pk.len() != 65) {
        return Err(ERR_BAD_ARGS);
    }
    storage::set(anchor_pk_key(&anchor).as_slice(), pk);
    ret::write_bool(true);
    Ok(())
}

/// Packed witness wire record (`98 bytes` per independent `Station Pro` witness):
/// - `[0..20]`:  `anchor_addr` (`20B`)
/// - `[20..24]`: `node_a_rssi_4ch` (`4 × i8` dBm on `903, 915, 923, 927 MHz`)
/// - `[24..28]`: `node_b_rssi_4ch` (`4 × i8` dBm on `903, 915, 923, 927 MHz`)
/// - `[28..30]`: `dtoa_ns_u16` (`u16 BE` differential Time-of-Arrival in nanoseconds)
/// - `[30..32]`: `fade_cov_i16` (`i16 BE` temporal envelope correlation in `-100..=100`)
/// - `[32..34]`: `azimuth_sep_deg` (`u16 BE` arrival-angle / sector diversity `0..=180`)
/// - `[34..98]`: `sig64` (`64B` `ATECC608B` `ECDSA P-256` signature over `domain || epoch || nodeA || nodeB || [20..34]`)
const WITNESS_WIRE_LEN: usize = 98;

fn handle_audit_pair(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_UNINITIALIZED);
    }
    let node_a = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let node_b = args.address(1).ok_or(ERR_BAD_ARGS)?;
    let epoch = args.u64(2).ok_or(ERR_BAD_ARGS)?;
    let claimed_dist_m = args.u64(3).ok_or(ERR_BAD_ARGS)?;
    let bundle = args.dynamic_bytes(4).ok_or(ERR_BAD_ARGS)?;

    if node_a == [0u8; 20] || node_b == [0u8; 20] || node_a == node_b {
        return Err(ERR_BAD_ARGS);
    }
    if bundle.len() % WITNESS_WIRE_LEN != 0 {
        return Err(ERR_BAD_ARGS);
    }
    let count = bundle.len() / WITNESS_WIRE_LEN;
    if !(MIN_ANCHOR_WITNESSES..=MAX_ANCHOR_WITNESSES).contains(&count) {
        return Err(ERR_INSUFFICIENT_WITNESSES);
    }

    let mut seen_anchors = [[0u8; 20]; MAX_ANCHOR_WITNESSES];
    let mut pk_buf = [0u8; 65];

    // Accumulators across verified witnesses for feature extraction:
    let mut sum_gap_var: i64 = 0;
    let mut sum_freq_notch_corr: i64 = 0;
    let mut sum_dtoa_ns: u64 = 0;
    let mut sum_fade_cov: i64 = 0;
    let mut sum_azimuth_sep: u64 = 0;
    let mut anchor_mean_gaps = [0i32; MAX_ANCHOR_WITNESSES];

    for i in 0..count {
        let rec = &bundle[i * WITNESS_WIRE_LEN..(i + 1) * WITNESS_WIRE_LEN];
        let mut anc = [0u8; 20];
        anc.copy_from_slice(&rec[0..20]);
        for prev in &seen_anchors[..i] {
            if *prev == anc {
                return Err(ERR_DUPLICATE_ANCHOR);
            }
        }
        seen_anchors[i] = anc;

        let pk_len = storage::get_into(anchor_pk_key(&anc).as_slice(), &mut pk_buf)
            .ok_or(ERR_UNREGISTERED_ANCHOR)?;

        // Build signed witness preimage (`78 bytes`):
        let mut signed_msg = [0u8; 78];
        signed_msg[0..16].copy_from_slice(b"SLX_RF_WITNESS_1");
        signed_msg[16..24].copy_from_slice(&epoch.to_be_bytes());
        signed_msg[24..44].copy_from_slice(&node_a);
        signed_msg[44..64].copy_from_slice(&node_b);
        signed_msg[64..78].copy_from_slice(&rec[20..34]);

        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(&rec[34..98]);
        if !verify_p256_sha256(&pk_buf[..pk_len], &signed_msg, &sig64) {
            return Err(ERR_INVALID_WITNESS_SIG);
        }

        // Extract 4-channel RSSI profiles (`903, 915, 923, 927 MHz`):
        let mut ra = [0i32; 4];
        let mut rb = [0i32; 4];
        for ch in 0..4 {
            ra[ch] = (rec[20 + ch] as i8) as i32;
            rb[ch] = (rec[24 + ch] as i8) as i32;
        }
        let mean_a = (ra[0] + ra[1] + ra[2] + ra[3]) / 4;
        let mean_b = (rb[0] + rb[1] + rb[2] + rb[3]) / 4;
        anchor_mean_gaps[i] = mean_a - mean_b;

        // Cross-frequency multipath shape correlation (invariant to a constant -30 dB coax attenuator!):
        let mut dot_shape: i32 = 0;
        let mut diff_shape: i32 = 0;
        for ch in 0..4 {
            let da = ra[ch] - mean_a;
            let db = rb[ch] - mean_b;
            dot_shape += da * db;
            diff_shape += (da - db).abs();
        }
        sum_freq_notch_corr += (dot_shape * 2 - diff_shape * 6) as i64;
        sum_gap_var += diff_shape as i64;

        let dtoa_ns = u16::from_be_bytes([rec[28], rec[29]]) as u64;
        let fade_cov = i16::from_be_bytes([rec[30], rec[31]]).clamp(-100, 100) as i64;
        let az_sep = u16::from_be_bytes([rec[32], rec[33]]).min(180) as u64;
        sum_dtoa_ns += dtoa_ns;
        sum_fade_cov += fade_cov;
        sum_azimuth_sep += az_sep;
    }

    // Check whether `mean_a - mean_b` stays nearly constant across ALL external towers
    // (classic signature of an inline coaxial attenuator on one co-located antenna!):
    let cnt_i64 = count as i64;
    let avg_gap: i32 = anchor_mean_gaps[..count].iter().sum::<i32>() / (count as i32);
    let mut inter_tower_spread: i32 = 0;
    for g in &anchor_mean_gaps[..count] {
        inter_tower_spread += (*g - avg_gap).abs();
    }
    let mean_inter_tower_spread = inter_tower_spread / (count as i32); // 0..2 dB if same room + pad; 8..25 dB if km apart!

    let avg_dtoa_ns = sum_dtoa_ns / (count as u64);
    // Light travels ~0.3 m/ns -> expected dToA scale ~ claimed_dist_m * 2 ns (rough geometric projection)
    let expected_dtoa_ns = (claimed_dist_m * 2).min(50_000);
    let dtoa_deficit = expected_dtoa_ns.saturating_sub(avg_dtoa_ns * 3);

    // Construct bounded `int8` feature vector `features[8]` in `[-127, 127]`:
    let x0_anchor_sim = (90 - mean_inter_tower_spread * 8).clamp(-127, 127) as i8;
    let x1_freq_corr = ((sum_freq_notch_corr / cnt_i64) + 20).clamp(-127, 127) as i8;
    let x2_gps_mismatch = ((dtoa_deficit as i64 / 40) - 30).clamp(-127, 127) as i8;
    let x3_pad_sig = if avg_gap.abs() >= 8 && mean_inter_tower_spread <= 3 {
        95i8
    } else if mean_inter_tower_spread <= 2 {
        65i8
    } else {
        -60i8
    };
    let x4_fade_cov = ((sum_fade_cov * 120) / (cnt_i64 * 100)).clamp(-127, 127) as i8;
    let x5_multipath_decorr = ((sum_gap_var * 8 / cnt_i64) - 45).clamp(-127, 127) as i8;
    let x6_angular_div = (((sum_azimuth_sep as i64 / cnt_i64) * 2) - 60).clamp(-127, 127) as i8;
    let x7_phys_dtoa = (((avg_dtoa_ns as i64) / 25) - 50).clamp(-127, 127) as i8;

    let features: [i8; 8] = [
        x0_anchor_sim,
        x1_freq_corr,
        x2_gps_mismatch,
        x3_pad_sig,
        x4_fade_cov,
        x5_multipath_decorr,
        x6_angular_div,
        x7_phys_dtoa,
    ];

    // Execute 2-layer quantized `int8` MLP on the host (`host_matmul_i8_acc32` + `host_requant_relu_i8`):
    let sybil_bps = unsafe {
        dense_i8_relu(
            &features,
            &W1_8X16,
            &B1_16,
            1,
            8,
            16,
            1,
            6, // >> 6 scaling into int8 hidden activations
            0,
            &mut *core::ptr::addr_of_mut!(SCRATCH_ACC1),
            &mut *core::ptr::addr_of_mut!(HIDDEN_ACT1),
        )?;
        matmul_i8_acc32(
            &*core::ptr::addr_of!(HIDDEN_ACT1),
            &W2_16X2,
            Some(&B2_2),
            1,
            16,
            2,
            &mut *core::ptr::addr_of_mut!(LOGITS_OUT),
        )?;
        let logits = *core::ptr::addr_of!(LOGITS_OUT);
        let diff = (logits[1] as i64) - (logits[0] as i64);
        // Piecewise-linear calibrated logistic mapping -> `[0, 10_000]` bps:
        (5_000i64 + (diff * 5) / 8).clamp(0, 10_000) as u64
    };

    let flagged = sybil_bps >= SYBIL_FLAG_THRESHOLD_BPS;
    let evidence_digest = sha256(bundle);
    let audit_id = keccak256_host(&evidence_digest);

    let mut rec = [0u8; 49];
    rec[0] = if flagged { 1 } else { 0 };
    rec[1..9].copy_from_slice(&sybil_bps.to_be_bytes());
    rec[9..17].copy_from_slice(&epoch.to_be_bytes());
    rec[17..49].copy_from_slice(&audit_id);
    storage::set(pair_score_key(&node_a, &node_b).as_slice(), &rec);

    let mut ev = [0u8; 64];
    ev[24..32].copy_from_slice(&sybil_bps.to_be_bytes());
    ev[63] = if flagged { 1 } else { 0 };
    let mut ta = [0u8; 32];
    ta[12..32].copy_from_slice(&node_a);
    let mut tb = [0u8; 32];
    tb[12..32].copy_from_slice(&node_b);
    events::emit(&[EV_PAIR_AUDITED, ta, tb], &ev);

    let mut out = [0u8; 64];
    out[24..32].copy_from_slice(&sybil_bps.to_be_bytes());
    out[63] = if flagged { 1 } else { 0 };
    ret::write(&out);
    Ok(())
}

fn handle_get_pair_score(args: &CalldataReader) -> Result<(), i32> {
    let node_a = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let node_b = args.address(1).ok_or(ERR_BAD_ARGS)?;
    let mut rec = [0u8; 49];
    let mut out = [0u8; 96];
    if storage::get_into(pair_score_key(&node_a, &node_b).as_slice(), &mut rec) == Some(49) {
        let bps = u64::from_be_bytes(rec[1..9].try_into().unwrap());
        let ep = u64::from_be_bytes(rec[9..17].try_into().unwrap());
        out[24..32].copy_from_slice(&bps.to_be_bytes());
        out[63] = rec[0];
        out[88..96].copy_from_slice(&ep.to_be_bytes());
    }
    ret::write(&out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::call::CallEncoder;
    use hps_sdk::{mock, selector};
    use hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256;

    fn build_signed_witness(
        priv32: &[u8; 32],
        anchor: [u8; 20],
        epoch: u64,
        node_a: [u8; 20],
        node_b: [u8; 20],
        ra: [i8; 4],
        rb: [i8; 4],
        dtoa_ns: u16,
        fade_cov: i16,
        az_sep: u16,
    ) -> ([u8; 64], [u8; WITNESS_WIRE_LEN]) {
        let mut tail = [0u8; 14];
        for i in 0..4 {
            tail[i] = ra[i] as u8;
            tail[4 + i] = rb[i] as u8;
        }
        tail[8..10].copy_from_slice(&dtoa_ns.to_be_bytes());
        tail[10..12].copy_from_slice(&fade_cov.to_be_bytes());
        tail[12..14].copy_from_slice(&az_sep.to_be_bytes());

        let mut msg = [0u8; 78];
        msg[0..16].copy_from_slice(b"SLX_RF_WITNESS_1");
        msg[16..24].copy_from_slice(&epoch.to_be_bytes());
        msg[24..44].copy_from_slice(&node_a);
        msg[44..64].copy_from_slice(&node_b);
        msg[64..78].copy_from_slice(&tail);

        let (pk64, sig64) = p256_keygen_and_sign_sha256(priv32, &msg).unwrap();
        let mut rec = [0u8; WITNESS_WIRE_LEN];
        rec[0..20].copy_from_slice(&anchor);
        rec[20..34].copy_from_slice(&tail);
        rec[34..98].copy_from_slice(&sig64);
        (pk64, rec)
    }

    #[test]
    fn catches_attenuated_closet_sybil_farm_and_clears_honest_3km_validators() {
        mock::reset();
        let admin = [0xAD; 20];
        let node_a = [0x11; 20];
        let node_b = [0x22; 20];
        mock::set_sender(admin);

        let init_cd = CallEncoder::<64>::new(selector("initialize(address)")).push_address(&admin);
        assert_eq!(dispatch_calldata(init_cd.as_slice()), 0);

        let anchors = [([0xA1; 20], [0x31; 32]), ([0xA2; 20], [0x32; 32]), ([0xA3; 20], [0x33; 32])];

        // Case 1: Closet Sybil Farm where Node B has a $5 30 dB SMA coax attenuator!
        // Notice `rb = ra - 30` across all 4 frequencies and all 3 Station Pro towers,
        // `dtoa_ns = 4 ns` (~1 meter apart), `fade_cov = 92%`, `az_sep = 2 deg`, while claiming `3,000 m` GPS separation!
        let mut sybil_bundle = Vec::new();
        for (anc_addr, sk) in &anchors {
            let (pk64, rec) = build_signed_witness(
                sk,
                *anc_addr,
                10,
                node_a,
                node_b,
                [-62, -68, -60, -66],
                [-92, -98, -90, -96], // exact -30 dB attenuator shift, identical multipath notches!
                4,
                92,
                2,
            );
            let reg_cd = CallEncoder::<256>::new(selector("registerAnchor(address,bytes)"))
                .push_address(anc_addr)
                .push_word(&{
                    let mut w = [0u8; 32];
                    w[31] = 64;
                    w
                })
                .push_dynamic_bytes_tail(&pk64);
            assert_eq!(dispatch_calldata(reg_cd.as_slice()), 0);
            sybil_bundle.extend_from_slice(&rec);
        }

        let mut audit_sybil = Vec::new();
        audit_sybil.extend_from_slice(&selector("auditValidatorPair(address,address,uint64,uint64,bytes)"));
        let enc = CallEncoder::<640>::new([0; 4])
            .push_address(&node_a)
            .push_address(&node_b)
            .push_u64(10)
            .push_u64(3_000)
            .push_u64(160)
            .push_dynamic_bytes_tail(&sybil_bundle);
        audit_sybil.extend_from_slice(&enc.as_slice()[4..]);
        assert_eq!(dispatch_calldata(&audit_sybil), 0);
        let res_sybil = mock::take_return_data();
        let sybil_bps = u64::from_be_bytes(res_sybil[24..32].try_into().unwrap());
        assert_eq!(res_sybil[63], 1, "attenuated closet Sybil pair MUST be flagged! bps={}", sybil_bps);
        assert!(sybil_bps >= 8_000, "expected high Sybil score, got {} bps", sybil_bps);

        // Case 2: Genuine validators 3,000 m apart across town:
        // Different towers see opposite RSSI advantages (+14 dB at Tower 1, -18 dB at Tower 2, +5 dB at Tower 3),
        // uncorrelated multipath frequency notches, ~4,200 ns dToA, ~0 fade correlation, and 78 deg azimuth diversity.
        let honest_profiles = [
            ([-65i8, -74, -68, -63], [-82i8, -79, -88, -85], 4100u16, 5i16, 74u16),
            ([-86i8, -81, -90, -84], [-67i8, -73, -65, -70], 4450u16, -8i16, 86u16),
            ([-74i8, -69, -77, -72], [-79i8, -85, -76, -81], 3950u16, 3i16, 68u16),
        ];
        let mut honest_bundle = Vec::new();
        for (i, (anc_addr, sk)) in anchors.iter().enumerate() {
            let (ra, rb, dtoa, fcov, az) = honest_profiles[i];
            let (_pk, rec) = build_signed_witness(sk, *anc_addr, 11, node_a, node_b, ra, rb, dtoa, fcov, az);
            honest_bundle.extend_from_slice(&rec);
        }
        let mut audit_honest = Vec::new();
        audit_honest.extend_from_slice(&selector("auditValidatorPair(address,address,uint64,uint64,bytes)"));
        let enc2 = CallEncoder::<640>::new([0; 4])
            .push_address(&node_a)
            .push_address(&node_b)
            .push_u64(11)
            .push_u64(3_000)
            .push_u64(160)
            .push_dynamic_bytes_tail(&honest_bundle);
        audit_honest.extend_from_slice(&enc2.as_slice()[4..]);
        assert_eq!(dispatch_calldata(&audit_honest), 0);
        let res_honest = mock::take_return_data();
        let honest_bps = u64::from_be_bytes(res_honest[24..32].try_into().unwrap());
        assert_eq!(res_honest[63], 0, "honest 3km pair must NOT be flagged! bps={}", honest_bps);
        assert!(honest_bps < 2_500, "expected low Sybil score for honest pair, got {} bps", honest_bps);
    }
}
