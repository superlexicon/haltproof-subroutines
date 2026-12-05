//! # `weather-hazard-ml` (`weather_hazard_ml.wasm`) — 1D-CNN Synoptic Weather & Catastrophe Actuarial Engine
//!
//! Replaces subjective off-chain `hazard_bps` quotes with **100% deterministic on-chain TinyML**:
//! - Maintains a `16-step × 4-channel` (`64-byte`) WMO synoptic sensor tensor per weather station
//!   (`[pressure_drop_i8, wind_gust_i8, rain_rate_i8, dryness_heat_i8]`), updating each new epoch
//!   in-place via **`hps_sdk::storage::patch_slice`** (1 single chunk write!).
//! - Executes a **Quantized 1D Temporal Convolutional Neural Network (`conv1d_valid_i8_relu` `16×4 -> 13×8`)**
//!   followed by temporal `[mean_pool_8 || max_pool_8]` (`1×16`) and Dense output head (`16 -> 3`)
//!   via `hps_sdk::ml` to price three parametric catastrophe perils simultaneously:
//!   1. `typhoon_bps` (`100..=9900` bps) — non-linear interaction of rapid barometric drop `dP/dt` + wind shear
//!   2. `flash_flood_bps` (`100..=9900` bps) — non-linear compounding of prior-window soil saturation + intense rain burst
//!   3. `drought_heat_bps` (`100..=9900` bps) — sustained multi-window rain deficit + high dewpoint spread

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::ml::{conv1d_valid_i8_relu, matmul_i8_acc32};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{event_topic, events, hps_entry, ret, storage};

pub const SEQ_LEN: usize = 16;
pub const IN_CH: usize = 4;
pub const KERNEL_W: usize = 4;
pub const CONV_OUT_CH: usize = 8;
pub const CONV_STEPS: usize = SEQ_LEN - KERNEL_W + 1; // 13

pub const ERR_BAD_ARGS: i32 = -3;
pub const ERR_STATION_NOT_FOUND: i32 = -33;

const EV_HAZARD_COMPUTED: [u8; 32] =
    event_topic("SynopticHazardPriced(uint64,uint64,uint64,uint64)");

// ─── RAM-Pinned 1D-CNN Weights (`kernel_w=4 × in_ch=4 = 16` -> `out_ch=8`) ───
//
// Input channels per step `t`:
//   ch0: barometric drop below 1013 hPa (`0..120`, e.g. `1013 - P_hpa` * 2)
//   ch1: wind gust intensity (`0..120`, e.g. `gust_kmh / 2`)
//   ch2: rainfall intensity (`0..120`, e.g. `precip_mm_hr * 2`)
//   ch3: heat/dryness index (`-60..120`, positive = hot/arid, negative = saturated)
//
// Output conv filters `f0..f7`:
//   f0: Rapid barometric deepening (`dP/dt` ramp across t..t+3) + high wind -> Cyclogenesis / Typhoon!
//   f1: Sustained extreme wind + low pressure core -> Typhoon eyewall!
//   f2: Prior 3-step heavy rain (soil saturation!) + step-4 cloudburst -> Flash Flood!
//   f3: Sustained 4-step heavy rainfall accumulation -> Riverine Flood!
//   f4: Persistent zero-rain + high heat/dryness -> Drought / Wildfire!
//   f5: Rising pressure / calm clearing detector (suppresses storm perils)
//   f6: Wind-rain squall interaction
//   f7: Moderate baseline stability filter

#[rustfmt::skip]
static CONV_W_16X8: [i8; 128] = [
    // Step t-3 (oldest in 4-window kernel): [f0, f1, f2, f3, f4, f5, f6, f7]
    -20,  18,   0,   0,  -8, -20,   5, -10, // ch0 pressure_drop
      8,  22,   0,   0,  -4, -18,  14,  -8, // ch1 wind_gust
      0,   4,  34,  28, -35, -15,  14,  -8, // ch2 rain_rate (soil saturation build-up!)
      0,   0, -18, -12,  26,  10, -10,   6, // ch3 dryness
    // Step t-2:
     -5,  20,   0,   0,  -8, -20,   6, -10,
     14,  24,   0,   0,  -4, -18,  16,  -8,
      0,   4,  36,  28, -35, -15,  16,  -8,
      0,   0, -18, -12,  28,  10, -10,   6,
    // Step t-1:
     22,  24,   0,   0,  -8, -20,   8, -10,
     26,  28,   4,   0,  -4, -18,  20,  -8,
      4,   6,  38,  30, -35, -15,  18,  -8,
      0,   0, -20, -14,  30,  10, -10,   6,
    // Step t (latest synoptic observation — captures steep dP/dt jump & cloudburst!):
     52,  30,   6,   0,  -8, -25,  12, -12, // ch0 steep barometric plunge!
     44,  34,   8,   0,  -4, -22,  24, -10, // ch1 accelerating gust!
     10,  10,  54,  34, -40, -20,  24, -10, // ch2 cloudburst on already-saturated soil!
    -10,  -6, -24, -16,  36,  12, -12,   8, // ch3 dryness spike!
];

static CONV_B_8: [i32; 8] = [-200, -250, -300, -220, -180, 900, -200, 600];

// Output head (`16 -> 3`): `[mean_f0..mean_f7, max_f0..max_f7]` -> `[typhoon, flash_flood, drought]`
#[rustfmt::skip]
static HEAD_W_16X3: [i8; 48] = [
    // Mean-pooled conv channels (sustained multi-window energy):
     38,   8, -20, // mean f0 (cyclogenesis)
     44,  10, -20, // mean f1 (eyewall wind+lowP)
      8,  46, -28, // mean f2 (saturated cloudburst)
      6,  42, -30, // mean f3 (sustained rain)
    -24, -30,  52, // mean f4 (sustained heat/aridity)
    -35, -35, -18, // mean f5 (calm high-pressure stability)
     22,  24, -22, // mean f6 (squall)
    -28, -28, -14, // mean f7 (benign baseline)
    // Max-pooled conv channels (peak acute catastrophe spike):
     56,  12, -15, // max f0
     48,  10, -15, // max f1
     12,  58, -20, // max f2
      8,  40, -20, // max f3
    -18, -22,  46, // max f4
    -20, -20, -10, // max f5
     26,  28, -16, // max f6
    -18, -18, -10, // max f7
];

static HEAD_B_3: [i32; 3] = [-800, -800, -900];

static mut IM2COL_BUF: [i8; CONV_STEPS * KERNEL_W * IN_CH] = [0; CONV_STEPS * KERNEL_W * IN_CH];
static mut CONV_ACC: [i32; CONV_STEPS * CONV_OUT_CH] = [0; CONV_STEPS * CONV_OUT_CH];
static mut CONV_ACT: [i8; CONV_STEPS * CONV_OUT_CH] = [0; CONV_STEPS * CONV_OUT_CH];

hps_entry! {
    "initStation(uint64,bytes)"                                 => handle_init_station,
    "pushSynopticFrame(uint64,uint64,uint64,uint64,uint64)"     => handle_push_frame,
    "evaluateStationHazards(uint64)"                            => handle_evaluate_hazards,
}

fn ring_key(station_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"whm:ring:").push_u64_be(station_id)
}

fn head_key(station_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"whm:head:").push_u64_be(station_id)
}

/// Initialize a station's `64-byte` (`16 × 4`) synoptic ring buffer.
fn handle_init_station(args: &CalldataReader) -> Result<(), i32> {
    let station_id = args.u64(0).ok_or(ERR_BAD_ARGS)?;
    let init_ring = args.dynamic_bytes(1).ok_or(ERR_BAD_ARGS)?;
    if init_ring.len() != SEQ_LEN * IN_CH {
        return Err(ERR_BAD_ARGS);
    }
    storage::set(ring_key(station_id).as_slice(), init_ring);
    storage::set_u64(head_key(station_id).as_slice(), 0);
    ret::write_bool(true);
    Ok(())
}

/// Append one new WMO synoptic observation (`pressure_hpa`, `wind_gust_kmh`, `rain_mm_hr`, `dryness_idx`)
/// into the circular ring using **`storage::patch_slice`** (patches ONLY 4 bytes in-place!) and run the 1D-CNN.
fn handle_push_frame(args: &CalldataReader) -> Result<(), i32> {
    let station_id = args.u64(0).ok_or(ERR_BAD_ARGS)?;
    let pressure_hpa = args.u64(1).ok_or(ERR_BAD_ARGS)?;
    let wind_gust_kmh = args.u64(2).ok_or(ERR_BAD_ARGS)?;
    let rain_mm_hr = args.u64(3).ok_or(ERR_BAD_ARGS)?;
    let dryness_raw = args.u64(4).ok_or(ERR_BAD_ARGS)?; // 0..180 mapped to -60..+120

    let p_drop = (1013i64.saturating_sub(pressure_hpa as i64) * 2).clamp(0, 120) as i8;
    let gust = ((wind_gust_kmh as i64) / 2).clamp(0, 120) as i8;
    let rain = ((rain_mm_hr as i64) * 2).clamp(0, 120) as i8;
    let dry = ((dryness_raw as i64) - 60).clamp(-60, 120) as i8;

    let rkey = ring_key(station_id);
    if !storage::exists(rkey.as_slice()) {
        return Err(ERR_STATION_NOT_FOUND);
    }
    let head = storage::get_u64(head_key(station_id).as_slice());
    let slot_idx = (head as usize) % SEQ_LEN;
    let frame = [p_drop as u8, gust as u8, rain as u8, dry as u8];
    storage::patch_slice(rkey.as_slice(), slot_idx * IN_CH, &frame)?;
    storage::set_u64(head_key(station_id).as_slice(), head + 1);

    let (typhoon_bps, flood_bps, drought_bps) = run_station_cnn(station_id)?;
    let mut ev = [0u8; 96];
    ev[24..32].copy_from_slice(&typhoon_bps.to_be_bytes());
    ev[56..64].copy_from_slice(&flood_bps.to_be_bytes());
    ev[88..96].copy_from_slice(&drought_bps.to_be_bytes());
    let mut topic_st = [0u8; 32];
    topic_st[24..32].copy_from_slice(&station_id.to_be_bytes());
    events::emit(&[EV_HAZARD_COMPUTED, topic_st], &ev);

    ret::write(&ev);
    Ok(())
}

fn handle_evaluate_hazards(args: &CalldataReader) -> Result<(), i32> {
    let station_id = args.u64(0).ok_or(ERR_BAD_ARGS)?;
    let (typhoon_bps, flood_bps, drought_bps) = run_station_cnn(station_id)?;
    let mut out = [0u8; 96];
    out[24..32].copy_from_slice(&typhoon_bps.to_be_bytes());
    out[56..64].copy_from_slice(&flood_bps.to_be_bytes());
    out[88..96].copy_from_slice(&drought_bps.to_be_bytes());
    ret::write(&out);
    Ok(())
}

fn run_station_cnn(station_id: u64) -> Result<(u64, u64, u64), i32> {
    let mut raw_ring = [0u8; SEQ_LEN * IN_CH];
    let len = storage::get_slice(ring_key(station_id).as_slice(), 0, &mut raw_ring)
        .ok_or(ERR_STATION_NOT_FOUND)?;
    if len != SEQ_LEN * IN_CH {
        return Err(ERR_STATION_NOT_FOUND);
    }
    let head = storage::get_u64(head_key(station_id).as_slice()) as usize;

    // Unroll circular ring chronologically `t = 0..16` (oldest -> newest):
    let mut seq = [0i8; SEQ_LEN * IN_CH];
    for t in 0..SEQ_LEN {
        let ring_pos = (head + t) % SEQ_LEN;
        for c in 0..IN_CH {
            seq[t * IN_CH + c] = raw_ring[ring_pos * IN_CH + c] as i8;
        }
    }

    unsafe {
        let steps = conv1d_valid_i8_relu(
            &seq,
            SEQ_LEN,
            IN_CH,
            KERNEL_W,
            CONV_OUT_CH,
            &CONV_W_16X8,
            &CONV_B_8,
            1,
            7, // >> 7 scaling into [0..127] int8 feature maps
            0,
            &mut *core::ptr::addr_of_mut!(IM2COL_BUF),
            &mut *core::ptr::addr_of_mut!(CONV_ACC),
            &mut *core::ptr::addr_of_mut!(CONV_ACT),
        )?;

        let act = &*core::ptr::addr_of!(CONV_ACT);
        let mut pooled = [0i8; CONV_OUT_CH * 2];
        for ch in 0..CONV_OUT_CH {
            let mut sum: i32 = 0;
            let mut mx: i8 = 0;
            for s in 0..steps {
                let v = act[s * CONV_OUT_CH + ch];
                sum += v as i32;
                if v > mx {
                    mx = v;
                }
            }
            pooled[ch] = (sum / (steps as i32)).clamp(0, 127) as i8;
            pooled[CONV_OUT_CH + ch] = mx;
        }

        let mut logits = [0i32; 3];
        matmul_i8_acc32(
            &pooled,
            &HEAD_W_16X3,
            Some(&HEAD_B_3),
            1,
            16,
            3,
            &mut logits,
        )?;

        let to_bps = |l: i32| -> u64 { (1_200i64 + (l as i64) * 2).clamp(100, 9_900) as u64 };
        Ok((to_bps(logits[0]), to_bps(logits[1]), to_bps(logits[2])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::call::CallEncoder;
    use hps_sdk::{mock, selector};

    #[test]
    fn prices_calm_vs_typhoon_eyewall_vs_saturated_flash_flood() {
        mock::reset();

        // 1. Initialize Station #1 with 16 calm clear-sky epochs (1013 hPa -> drop=0, gust=12 km/h -> 6, rain=0, mild dryness=10)
        let mut calm_ring = [0u8; 64];
        for t in 0..16 {
            calm_ring[t * 4] = 0;
            calm_ring[t * 4 + 1] = 6;
            calm_ring[t * 4 + 2] = 0;
            calm_ring[t * 4 + 3] = 10;
        }
        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector("initStation(uint64,bytes)"));
        let enc = CallEncoder::<192>::new([0; 4])
            .push_u64(1)
            .push_u64(64)
            .push_dynamic_bytes_tail(&calm_ring);
        init_cd.extend_from_slice(&enc.as_slice()[4..]);
        assert_eq!(dispatch_calldata(&init_cd), 0);

        let eval_cd = CallEncoder::<64>::new(selector("evaluateStationHazards(uint64)")).push_u64(1);
        assert_eq!(dispatch_calldata(eval_cd.as_slice()), 0);
        let calm_out = mock::take_return_data();
        let calm_typhoon = u64::from_be_bytes(calm_out[24..32].try_into().unwrap());
        let calm_flood = u64::from_be_bytes(calm_out[56..64].try_into().unwrap());
        assert!(calm_typhoon <= 500 && calm_flood <= 500, "calm hazards too high: {:?}", (calm_typhoon, calm_flood));

        // 2. Feed 4 escalating Typhoon landfall frames via in-place `patch_slice` (`1002 -> 988 -> 972 -> 955 hPa`, `180 km/h` gusts, `55 mm/hr` rain):
        let storm_frames = [
            (1002u64, 90u64, 20u64, 20u64),
            (988u64, 130u64, 35u64, 10u64),
            (972u64, 165u64, 48u64, 5u64),
            (955u64, 195u64, 60u64, 0u64),
        ];
        let mut last_out = Vec::new();
        for (p, w, r, d) in storm_frames {
            let push_cd = CallEncoder::<192>::new(selector("pushSynopticFrame(uint64,uint64,uint64,uint64,uint64)"))
                .push_u64(1)
                .push_u64(p)
                .push_u64(w)
                .push_u64(r)
                .push_u64(d);
            assert_eq!(dispatch_calldata(push_cd.as_slice()), 0);
            last_out = mock::take_return_data();
        }
        let storm_typhoon = u64::from_be_bytes(last_out[24..32].try_into().unwrap());
        let storm_flood = u64::from_be_bytes(last_out[56..64].try_into().unwrap());
        assert!(storm_typhoon >= 7_500, "typhoon peril should spike on rapid dP/dt + eyewall gusts, got {}", storm_typhoon);
        assert!(storm_flood >= 6_000, "flash-flood peril should spike on saturating rain burst, got {}", storm_flood);
    }
}
