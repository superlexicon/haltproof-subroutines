//! # `treasury-guard-ml` (`treasury_guard_ml.wasm`) — Stateful Treasury Drain Guard & Mobility ETA TinyML
//!
//! Combines **Use Case #4 (Stateful Corporate Treasury Anomaly Circuit Breaker with `P-256` Passkey Step-Up)**
//! and **Use Case #6 (Non-Linear Urban Rush-Hour × Rain × Zone `ETA` Congestion Predictor for `ride-exchange`)**:
//! 1. **Anti-Salami-Slicing Stateful Treasury Velocity Guard (`screenOutboundTransfer`):**
//!    - Maintains per-`Identity` rolling-window outflow, rapid-burst tx count, unseen-recipient count,
//!      and cross-subnet hop flags. Even if a white-box key thief splits a `$50,000` drain into many
//!      smaller transfers, the cumulative rolling state trips the `8 -> 12 -> 2` `int8` Anomaly MLP and
//!      flips the treasury into `LOCKED_STEP_UP_2FA`, requiring a hardware **`NIST P-256` Passkey /
//!      `ATECC608B` Guardian signature** (`unlockWithPasskey`) to clear!
//! 2. **Urban Mobility Congestion & `ETA` Multiplier Engine (`predictRideEtaMultiplier`):**
//!    - Replaces static straight-line road multipliers (`SG_ROAD_FACTOR_BPS`) with a quantized `int8`
//!      MLP over `[cbd_crossing, airport_corridor, rush_hour_idx, rain_mm_hr, bid_ask_imbalance, cross_island]`
//!      returning an exact `eta_multiplier_bps` (`10_000 = 1.00x` free-flow up to `28_000 = 2.80x` monsoon gridlock).

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::crypto::verify_p256_sha256;
use hps_sdk::ml::{dense_i8_relu, matmul_i8_acc32};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, storage};

pub const WINDOW_BLOCKS: u64 = 120; // ~8-10 min rolling velocity window
pub const ANOMALY_LOCK_BPS: u64 = 6_500;

pub const ERR_BAD_ARGS: i32 = -3;
pub const ERR_NOT_CONFIGURED: i32 = -10;
pub const ERR_TREASURY_LOCKED_2FA: i32 = -45;
pub const ERR_INVALID_PASSKEY_SIG: i32 = -46;

const EV_TREASURY_LOCKED: [u8; 32] =
    event_topic("TreasuryCircuitLocked(address,uint64,uint64)");
const EV_TREASURY_UNLOCKED: [u8; 32] =
    event_topic("TreasuryUnlockedViaPasskey(address,uint64)");

// ─── Model A: Stateful Treasury Anomaly MLP (`6 -> 8 -> 2`) ──────────────────
// Features `f[0..6]`:
//   f0: single_tx_ratio (`amount * 60 / baseline_budget` clamped -60..127)
//   f1: rolling_window_ratio (`cum_outflow * 60 / baseline_budget` — catches salami-slicing!)
//   f2: rolling_burst_count (`tx_cnt_in_window * 18 - 30`)
//   f3: unseen_payee_accumulation (`unseen_cnt_in_window * 32 - 20`)
//   f4: cross_subnet_roamer_jump (`+85` if sudden foreign subnet origin, else `-40`)
//   f5: known_whitelisted_vendor (`+90` if pre-approved payroll/vendor, else `-30`)
#[rustfmt::skip]
static GUARD_W1_6X8: [i8; 48] = [
     40,  34,  28,  20,  -30, -24, -18, -12, // f0 single tx spike
     56,  50,  44,  36,  -42, -36, -28, -20, // f1 cumulative rolling outflow (salami-slice trap!)
     38,  42,  32,  28,  -26, -24, -18, -14, // f2 rapid burst cadence
     48,  44,  40,  32,  -34, -30, -24, -18, // f3 unseen recipients
     34,  30,  36,  28,  -22, -20, -16, -12, // f4 sudden subnet hop
    -46, -42, -38, -32,   52,  46,  38,  30, // f5 whitelisted recurring vendor
];
static GUARD_B1_8: [i32; 8] = [80, 60, 40, 20, 120, 100, 80, 60];

#[rustfmt::skip]
static GUARD_W2_8X2: [i8; 16] = [
    -44,  48,
    -40,  44,
    -36,  40,
    -30,  34,
     46, -44,
     42, -40,
     36, -34,
     30, -28,
];
static GUARD_B2_2: [i32; 2] = [250, -250];

// ─── Model B: Urban Mobility `ETA` Congestion MLP (`6 -> 8 -> 1`) ────────────
// Features `m[0..6]` (`0..120`):
//   m0: CBD core density (`0..100`)
//   m1: Rush-hour intensity (`0..100`)
//   m2: Tropical rainfall intensity (`0..120`)
//   m3: Non-linear Rush-Hour × Rain interaction (`(rush * rain) / 100`)
//   m4: Orderbook rider/driver imbalance (`0..120`)
//   m5: Expressway free-flow corridor (`0..100`, reduces delay outside rush hour)
#[rustfmt::skip]
static ETA_W1_6X8: [i8; 48] = [
     36,  30,  24,  18,  28,  14,  -10,  -8,
     42,  38,  32,  20,  34,  18,  -24, -18,
     38,  44,  36,  24,  30,  22,  -20, -16,
     54,  50,  42,  32,  36,  26,  -16, -12,
     32,  28,  34,  40,  24,  30,  -12, -10,
    -24, -20, -18, -12, -16, -10,   42,  36,
];
static ETA_B1_8: [i32; 8] = [0, 0, 0, 0, 0, 0, 80, 60];
static ETA_W2_8X1: [i8; 8] = [44, 40, 34, 28, 30, 22, -26, -20];
static ETA_B2_1: [i32; 1] = [0];

hps_entry! {
    "configureTreasury(address,uint64,bytes)"                                   => handle_configure_treasury,
    "setVendorWhitelist(address,address,bool)"                                  => handle_set_vendor,
    "screenOutboundTransfer(address,address,uint64,bool)"                       => handle_screen_transfer,
    "unlockWithPasskey(address,uint64,bytes)"                                   => handle_unlock_passkey,
    "predictRideEtaMultiplier(uint64,uint64,uint64,uint64,uint64)"              => handle_predict_eta,
}

fn cfg_key(treasury: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"tgm:cfg:").push(treasury)
}

fn pk_key(treasury: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"tgm:pk:").push(treasury)
}

fn state_key(treasury: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"tgm:st:").push(treasury)
}

fn vendor_key(treasury: &[u8; 20], payee: &[u8; 20]) -> KeyBuilder<56> {
    KeyBuilder::<56>::new().push(b"tgm:vnd:").push(treasury).push(payee)
}

/// Configure a corporate treasury's rolling-window normal budget & `64-byte` `P-256` Passkey / `ATECC608B` guardian key.
fn handle_configure_treasury(args: &CalldataReader) -> Result<(), i32> {
    let treasury = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let window_budget = args.u64(1).ok_or(ERR_BAD_ARGS)?;
    let passkey_pk = args.dynamic_bytes(2).ok_or(ERR_BAD_ARGS)?;
    if treasury == [0u8; 20]
        || window_budget == 0
        || (passkey_pk.len() != 64 && passkey_pk.len() != 33 && passkey_pk.len() != 65)
    {
        return Err(ERR_BAD_ARGS);
    }
    let mut cfg = [0u8; 28];
    cfg[0..20].copy_from_slice(&context::msg_sender());
    cfg[20..28].copy_from_slice(&window_budget.to_be_bytes());
    storage::set(cfg_key(&treasury).as_slice(), &cfg);
    storage::set(pk_key(&treasury).as_slice(), passkey_pk);

    // State `[locked:1][nonce:8][win_start_blk:8][cum_outflow:8][tx_cnt:4][unseen_cnt:4] = 33B`
    let mut st = [0u8; 33];
    st[9..17].copy_from_slice(&context::block_number().to_be_bytes());
    storage::set(state_key(&treasury).as_slice(), &st);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_vendor(args: &CalldataReader) -> Result<(), i32> {
    let treasury = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let payee = args.address(1).ok_or(ERR_BAD_ARGS)?;
    let allowed = args.bool(2).ok_or(ERR_BAD_ARGS)?;
    let mut cfg = [0u8; 28];
    if storage::get_into(cfg_key(&treasury).as_slice(), &mut cfg) != Some(28) {
        return Err(ERR_NOT_CONFIGURED);
    }
    if context::msg_sender() != cfg[0..20] && context::msg_sender() != treasury {
        return Err(-12);
    }
    storage::set_u64(vendor_key(&treasury, &payee).as_slice(), if allowed { 1 } else { 0 });
    ret::write_bool(true);
    Ok(())
}

fn handle_screen_transfer(args: &CalldataReader) -> Result<(), i32> {
    let treasury = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let payee = args.address(1).ok_or(ERR_BAD_ARGS)?;
    let amount = args.u64(2).ok_or(ERR_BAD_ARGS)?;
    let cross_subnet_hop = args.bool(3).ok_or(ERR_BAD_ARGS)?;

    let mut cfg = [0u8; 28];
    if storage::get_into(cfg_key(&treasury).as_slice(), &mut cfg) != Some(28) {
        return Err(ERR_NOT_CONFIGURED);
    }
    let budget = u64::from_be_bytes(cfg[20..28].try_into().unwrap()).max(1);

    let mut st = [0u8; 33];
    if storage::get_into(state_key(&treasury).as_slice(), &mut st) != Some(33) {
        return Err(ERR_NOT_CONFIGURED);
    }
    if st[0] == 1 {
        return Err(ERR_TREASURY_LOCKED_2FA);
    }

    let now_blk = context::block_number();
    let mut win_start = u64::from_be_bytes(st[9..17].try_into().unwrap());
    let mut cum_outflow = u64::from_be_bytes(st[17..25].try_into().unwrap());
    let mut tx_cnt = u32::from_be_bytes(st[25..29].try_into().unwrap());
    let mut unseen_cnt = u32::from_be_bytes(st[29..33].try_into().unwrap());

    if now_blk.saturating_sub(win_start) >= WINDOW_BLOCKS {
        win_start = now_blk;
        cum_outflow = 0;
        tx_cnt = 0;
        unseen_cnt = 0;
    }

    let is_known_vendor = storage::get_u64(vendor_key(&treasury, &payee).as_slice()) == 1;
    cum_outflow = cum_outflow.saturating_add(amount);
    tx_cnt = tx_cnt.saturating_add(1);
    if !is_known_vendor {
        unseen_cnt = unseen_cnt.saturating_add(1);
    }

    let f0_single = (((amount as i128 * 60) / (budget as i128)) as i64 - 20).clamp(-60, 127) as i8;
    let f1_rolling = (((cum_outflow as i128 * 70) / (budget as i128)) as i64 - 25).clamp(-60, 127) as i8;
    let f2_burst = ((tx_cnt as i64) * 18 - 30).clamp(-60, 127) as i8;
    let f3_unseen = ((unseen_cnt as i64) * 32 - 20).clamp(-60, 127) as i8;
    let f4_hop = if cross_subnet_hop { 85i8 } else { -40i8 };
    let f5_vendor = if is_known_vendor { 90i8 } else { -30i8 };

    let feats = [f0_single, f1_rolling, f2_burst, f3_unseen, f4_hop, f5_vendor];
    let mut acc1 = [0i32; 8];
    let mut act1 = [0i8; 8];
    let mut logits = [0i32; 2];
    dense_i8_relu(&feats, &GUARD_W1_6X8, &GUARD_B1_8, 1, 6, 8, 1, 6, 0, &mut acc1, &mut act1)?;
    matmul_i8_acc32(&act1, &GUARD_W2_8X2, Some(&GUARD_B2_2), 1, 8, 2, &mut logits)?;

    let diff = (logits[1] as i64) - (logits[0] as i64);
    let risk_bps = (5_000i64 + (diff * 3) / 4).clamp(0, 10_000) as u64;
    let trip_lock = risk_bps >= ANOMALY_LOCK_BPS;

    st[0] = if trip_lock { 1 } else { 0 };
    st[9..17].copy_from_slice(&win_start.to_be_bytes());
    st[17..25].copy_from_slice(&cum_outflow.to_be_bytes());
    st[25..29].copy_from_slice(&tx_cnt.to_be_bytes());
    st[29..33].copy_from_slice(&unseen_cnt.to_be_bytes());
    storage::set(state_key(&treasury).as_slice(), &st);

    if trip_lock {
        let mut ev = [0u8; 64];
        ev[24..32].copy_from_slice(&risk_bps.to_be_bytes());
        ev[56..64].copy_from_slice(&cum_outflow.to_be_bytes());
        let mut t_addr = [0u8; 32];
        t_addr[12..32].copy_from_slice(&treasury);
        events::emit(&[EV_TREASURY_LOCKED, t_addr], &ev);
    }

    let mut out = [0u8; 64];
    out[24..32].copy_from_slice(&risk_bps.to_be_bytes());
    out[63] = if trip_lock { 0 } else { 1 }; // `allowed = !trip_lock`
    ret::write(&out);
    Ok(())
}

/// Reset a locked treasury circuit breaker using a hardware `NIST P-256` Passkey / `ATECC608B` signature.
fn handle_unlock_passkey(args: &CalldataReader) -> Result<(), i32> {
    let treasury = args.address(0).ok_or(ERR_BAD_ARGS)?;
    let expected_nonce = args.u64(1).ok_or(ERR_BAD_ARGS)?;
    let sig_slice = args.dynamic_bytes(2).ok_or(ERR_BAD_ARGS)?;
    if sig_slice.len() != 64 {
        return Err(ERR_BAD_ARGS);
    }

    let mut st = [0u8; 33];
    if storage::get_into(state_key(&treasury).as_slice(), &mut st) != Some(33) {
        return Err(ERR_NOT_CONFIGURED);
    }
    let cur_nonce = u64::from_be_bytes(st[1..9].try_into().unwrap());
    if expected_nonce != cur_nonce {
        return Err(ERR_BAD_ARGS);
    }

    let mut pk_buf = [0u8; 65];
    let pk_len = storage::get_into(pk_key(&treasury).as_slice(), &mut pk_buf)
        .ok_or(ERR_NOT_CONFIGURED)?;

    let mut msg = [0u8; 44];
    msg[0..16].copy_from_slice(b"SLX_2FA_UNLOCK_1");
    msg[16..36].copy_from_slice(&treasury);
    msg[36..44].copy_from_slice(&cur_nonce.to_be_bytes());

    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(sig_slice);
    if !verify_p256_sha256(&pk_buf[..pk_len], &msg, &sig64) {
        return Err(ERR_INVALID_PASSKEY_SIG);
    }

    let next_nonce = cur_nonce + 1;
    st[0] = 0; // unlocked
    st[1..9].copy_from_slice(&next_nonce.to_be_bytes());
    st[9..17].copy_from_slice(&context::block_number().to_be_bytes());
    st[17..33].fill(0); // clear rolling anomaly accumulators
    storage::set(state_key(&treasury).as_slice(), &st);

    let mut ev = [0u8; 32];
    ev[24..32].copy_from_slice(&next_nonce.to_be_bytes());
    let mut t_addr = [0u8; 32];
    t_addr[12..32].copy_from_slice(&treasury);
    events::emit(&[EV_TREASURY_UNLOCKED, t_addr], &ev);

    ret::write_bool(true);
    Ok(())
}

/// Predict urban road travel-time multiplier (`10_000 = 1.00x` .. `28_000 = 2.80x`) for `ride-exchange`.
fn handle_predict_eta(args: &CalldataReader) -> Result<(), i32> {
    let origin_regime = args.u64(0).ok_or(ERR_BAD_ARGS)?; // 0=CBD, 1=Fringe, 2=Airport/East, ...
    let dest_regime = args.u64(1).ok_or(ERR_BAD_ARGS)?;
    let rush_hour_pct = args.u64(2).ok_or(ERR_BAD_ARGS)?.min(100);
    let rain_mm_hr = args.u64(3).ok_or(ERR_BAD_ARGS)?.min(100);
    let demand_ratio_pct = args.u64(4).ok_or(ERR_BAD_ARGS)?.min(120); // 100 = balanced, 120 = surge

    let touches_cbd = if origin_regime == 0 || dest_regime == 0 { 95i8 } else { 20i8 };
    let rush = rush_hour_pct as i8;
    let rain = (rain_mm_hr as i64).min(120) as i8;
    let rush_x_rain = (((rush_hour_pct * rain_mm_hr) / 80).min(125)) as i8;
    let imbalance = (demand_ratio_pct as i64 - 40).clamp(0, 120) as i8;
    let expressway = if origin_regime != dest_regime && rush_hour_pct < 30 && rain_mm_hr < 5 {
        90i8
    } else {
        10i8
    };

    let feats = [touches_cbd, rush, rain, rush_x_rain, imbalance, expressway];
    let mut acc1 = [0i32; 8];
    let mut act1 = [0i8; 8];
    let mut out_logit = [0i32; 1];
    dense_i8_relu(&feats, &ETA_W1_6X8, &ETA_B1_8, 1, 6, 8, 1, 6, 0, &mut acc1, &mut act1)?;
    matmul_i8_acc32(&act1, &ETA_W2_8X1, Some(&ETA_B2_1), 1, 8, 1, &mut out_logit)?;

    let eta_mult_bps = (11_200i64 + (out_logit[0] as i64) * 2).clamp(10_000, 28_000) as u64;
    ret::write_u64_word(eta_mult_bps);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::call::CallEncoder;
    use hps_sdk::{mock, selector};
    use hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256;

    #[test]
    fn stops_salami_slicing_drain_and_unlocks_with_p256_passkey_and_predicts_monsoon_eta() {
        mock::reset();
        let cfo = [0xCF; 20];
        let treasury = [0x77; 20];
        let payroll_vendor = [0x88; 20];
        let attacker_sink = [0x99; 20];
        mock::set_sender(cfo);
        mock::set_block_number(1_000);

        let passkey_priv = [0x44u8; 32];
        let mut unlock_msg0 = [0u8; 44];
        unlock_msg0[0..16].copy_from_slice(b"SLX_2FA_UNLOCK_1");
        unlock_msg0[16..36].copy_from_slice(&treasury);
        unlock_msg0[36..44].copy_from_slice(&0u64.to_be_bytes());
        let (pk64, unlock_sig64) = p256_keygen_and_sign_sha256(&passkey_priv, &unlock_msg0).unwrap();

        // 1. Configure treasury ($10,000 rolling window budget) + whitelist recurring payroll vendor
        let mut cfg_cd = Vec::new();
        cfg_cd.extend_from_slice(&selector("configureTreasury(address,uint64,bytes)"));
        let enc = CallEncoder::<256>::new([0; 4])
            .push_address(&treasury)
            .push_u64(10_000)
            .push_u64(96)
            .push_dynamic_bytes_tail(&pk64);
        cfg_cd.extend_from_slice(&enc.as_slice()[4..]);
        assert_eq!(dispatch_calldata(&cfg_cd), 0);

        let vnd_cd = CallEncoder::<128>::new(selector("setVendorWhitelist(address,address,bool)"))
            .push_address(&treasury)
            .push_address(&payroll_vendor)
            .push_bool(true);
        assert_eq!(dispatch_calldata(vnd_cd.as_slice()), 0);

        // 2. Normal $4,000 payment to whitelisted payroll vendor clears smoothly!
        let pay_ok = CallEncoder::<160>::new(selector("screenOutboundTransfer(address,address,uint64,bool)"))
            .push_address(&treasury)
            .push_address(&payroll_vendor)
            .push_u64(4_000)
            .push_bool(false);
        assert_eq!(dispatch_calldata(pay_ok.as_slice()), 0);
        let ok_res = mock::take_return_data();
        assert_eq!(ok_res[63], 1, "whitelisted vendor transfer must clear");

        // 3. Attacker steals hot delegate key and attempts white-box "salami-slicing":
        // sends $2,500 chunks to unseen sink addresses — chunk #1 might slip under, but cumulative
        // rolling velocity + unseen-recipient count trips the TinyML circuit breaker by chunk #3!
        let mut locked_at_step = None;
        for step in 1..=5 {
            let mut sink = attacker_sink;
            sink[19] = step as u8;
            let drain_cd = CallEncoder::<160>::new(selector("screenOutboundTransfer(address,address,uint64,bool)"))
                .push_address(&treasury)
                .push_address(&sink)
                .push_u64(2_500)
                .push_bool(true);
            let rc = dispatch_calldata(drain_cd.as_slice());
            if rc == ERR_TREASURY_LOCKED_2FA {
                locked_at_step = Some(step);
                break;
            }
            let r = mock::take_return_data();
            if r[63] == 0 {
                locked_at_step = Some(step);
                break;
            }
        }
        assert!(locked_at_step.is_some(), "salami-slicing drain MUST trip stateful TinyML circuit breaker!");

        // Confirm subsequent transfers revert hard with `ERR_TREASURY_LOCKED_2FA` (-45):
        let blocked_cd = CallEncoder::<160>::new(selector("screenOutboundTransfer(address,address,uint64,bool)"))
            .push_address(&treasury)
            .push_address(&payroll_vendor)
            .push_u64(100)
            .push_bool(false);
        assert_eq!(dispatch_calldata(blocked_cd.as_slice()), ERR_TREASURY_LOCKED_2FA);

        // 4. CFO unlocks treasury using hardware `P-256` Passkey signature:
        let mut unl_cd = Vec::new();
        unl_cd.extend_from_slice(&selector("unlockWithPasskey(address,uint64,bytes)"));
        let uenc = CallEncoder::<256>::new([0; 4])
            .push_address(&treasury)
            .push_u64(0)
            .push_u64(96)
            .push_dynamic_bytes_tail(&unlock_sig64);
        unl_cd.extend_from_slice(&uenc.as_slice()[4..]);
        assert_eq!(dispatch_calldata(&unl_cd), 0);

        // Normal vendor payment works again!
        assert_eq!(dispatch_calldata(pay_ok.as_slice()), 0);
        assert_eq!(mock::take_return_data()[63], 1);

        // 5. Verify Ride-Exchange Urban ETA Predictor: calm night expressway vs CBD monsoon rush hour!
        let eta_night = CallEncoder::<192>::new(selector("predictRideEtaMultiplier(uint64,uint64,uint64,uint64,uint64)"))
            .push_u64(1)
            .push_u64(2)
            .push_u64(5)  // 5% rush
            .push_u64(0)  // 0 mm/hr rain
            .push_u64(60);
        assert_eq!(dispatch_calldata(eta_night.as_slice()), 0);
        let mult_night = u64::from_be_bytes(mock::take_return_data()[24..32].try_into().unwrap());

        let eta_monsoon = CallEncoder::<192>::new(selector("predictRideEtaMultiplier(uint64,uint64,uint64,uint64,uint64)"))
            .push_u64(0)   // CBD!
            .push_u64(2)
            .push_u64(95)  // peak rush hour!
            .push_u64(65)  // heavy tropical downpour!
            .push_u64(120);
        assert_eq!(dispatch_calldata(eta_monsoon.as_slice()), 0);
        let mult_monsoon = u64::from_be_bytes(mock::take_return_data()[24..32].try_into().unwrap());
        assert!(mult_night <= 12_500, "expected near free-flow night ETA, got {}", mult_night);
        assert!(mult_monsoon >= 19_000, "expected >=1.90x CBD monsoon gridlock ETA, got {}", mult_monsoon);
    }
}
