//! # `weather-oracle` (`weather_oracle.wasm`) — Bonded Multi-Agency Meteorological Peril Oracle HFS
//!
//! Manipulation-resistant, zero-float (`#![deny(clippy::float_arithmetic)]`) Parametric Weather
//! Oracle Haltproof Subroutine (`HFS_TYPE_WEATHER_ORACLE`) backing `weather-insurance`:
//! 1. **Bonded Multi-Agency Meteorological Panels (`3 <= N <= 7`, Strict BFT Majority `2 * M > N`)**:
//!    - Each reporter (e.g. polling independent ECMWF IFS, NOAA GFS, DWD ICON, JMA GSM, ECCC GEM
//!      station/assimilation feeds) must be an `IdentityRegistry`-verified `Identity` HFS staking at
//!      least `min_reporter_bond` on `bondLedger` (`AssetLedger`).
//! 2. **Live WMO Synoptic Telemetry & Actuarial Hazard Median (`submitStationTelemetry`)**:
//!    - Reporters stream physical station measurements (`metric_x100: i64` + packed 4-sensor
//!      `temp_c_x10`, `precip_mm_x10`, `wind_gust_kmh_x10`, `pressure_hpa_x10`) alongside
//!      actuarial expected payout rate (`hazard_bps` in `100..=9900`) and raw API JSON `keccak256`.
//!    - Published station metric and hazard rate are aggregated via **exact statistical median**
//!      across all `N` panel slots, preventing any minority rogue reporter from skewing underwriting rates.
//! 3. **Binary Cliff & Proportional Linear Ramp Settlement via BFT Order-Statistic Median**:
//!    - Supports both `PAYOUT_BINARY_CLIFF` (`0` or `10,000` bps) and `PAYOUT_LINEAR_RAMP`
//!      (linear interpolation in `0..=10,000` bps between `attach_val` and `exhaust_val`, for both
//!      upper perils `GTE_UPPER` like Flood/Typhoon/Heatwave and lower perils `LTE_LOWER` like
//!      Drought/Frost/Wind-Drought/Barometric Drop).
//!    - At `>= coverage_end_block`, reporters submit realized window measurements (`submitFinalMeasurement`).
//!      Once `>= quorum_m` measurements arrive (and `challenge_blocks` elapses, or immediately on
//!      `N-of-N` consensus), `finalizePeril` computes the **BFT Order-Statistic Median** measurement,
//!      derives exact `final_payout_bps` (`0..=10,000`), and slashes any outlier reporter exceeding
//!      `max_deviation_x100` from the quorum median!

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

pub mod qmodel;

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::require_valid_identity;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const MIN_REPORTERS: usize = 3;
pub const MAX_REPORTERS: usize = 7;
pub const MIN_QUORUM: u8 = 2;

pub const HAZARD_MIN_BPS: u64 = 100; // 1.00%
pub const HAZARD_MAX_BPS: u64 = 9_900; // 99.00%
pub const PAYOUT_MAX_BPS: u64 = 10_000; // 100.00% ($1.0000 per lot)

pub const MIN_PROTOCOL_REPORTER_BOND: u64 = 1_000_000; // $100.00 (4 decimals)
pub const DEMO_REPORTER_BOND_GRANT: u64 = 5_000_000; // $500.00

pub const HISTORY_RING_CAP: usize = 32;
pub const MAX_TITLE_LEN: usize = 96;
pub const MAX_REGION_LEN: usize = 32;
pub const MAX_SOURCE_LEN: usize = 160;
pub const MAX_SLICE_LIMIT: u64 = 32;

pub const METRIC_RAINFALL_MM: u8 = 1;
pub const METRIC_WIND_GUST_KMH: u8 = 2;
pub const METRIC_TEMP_MAX_C: u8 = 3;
pub const METRIC_TEMP_MIN_C: u8 = 4;
pub const METRIC_WIND_MEAN_KMH: u8 = 5;
pub const METRIC_PRESSURE_HPA: u8 = 6;
pub const METRIC_SEISMIC_MAG_MW: u8 = 7;
pub const METRIC_RIVER_DISCHARGE_CMS: u8 = 8;
pub const METRIC_WILDFIRE_FWI: u8 = 9;
pub const METRIC_COASTAL_WAVE_SURGE_M: u8 = 10;

pub const DIR_GTE_UPPER: u8 = 1;
pub const DIR_LTE_LOWER: u8 = 2;

pub const PAYOUT_BINARY_CLIFF: u8 = 1;
pub const PAYOUT_LINEAR_RAMP: u8 = 2;

pub const PERIL_STATUS_NONE: u8 = 0;
pub const PERIL_STATUS_ACTIVE: u8 = 1;
pub const PERIL_STATUS_QUORUM_REACHED: u8 = 2;
pub const PERIL_STATUS_FINALIZED: u8 = 3;

pub const ERR_NOT_INITIALIZED: i32 = -10;
pub const ERR_ALREADY_INITIALIZED: i32 = -11;
pub const ERR_INVALID_PARAMS: i32 = -31;
pub const ERR_PERIL_ALREADY_EXISTS: i32 = -32;
pub const ERR_PERIL_NOT_FOUND: i32 = -33;
pub const ERR_INSECURE_PANEL: i32 = -34;
pub const ERR_INSUFFICIENT_BOND: i32 = -35;
pub const ERR_BOND_LOCKED: i32 = -36;
pub const ERR_NOT_PANEL_REPORTER: i32 = -37;
pub const ERR_PERIL_NOT_ACTIVE: i32 = -38;
pub const ERR_TOO_EARLY_TO_RESOLVE: i32 = -39;
pub const ERR_CHALLENGE_WINDOW_OPEN: i32 = -40;
pub const ERR_QUORUM_NOT_MET: i32 = -41;
pub const ERR_UNAUTHORIZED_REGIME_PROVIDER: i32 = -42;
pub const ERR_NOT_ADMIN: i32 = -43;
pub const ERR_FAUCET_DEPLETED: i32 = -46;

pub const VERIFICATION_BYTES: usize = 128;
pub const ACTUARIAL_PRICING_BYTES: usize = 128;
pub const REGIME_PRIOR_BYTES: usize = 96;
const PERIL_META_BYTES: usize = 192;
const REPORTER_SLOT_BYTES: usize = 104;
const REPORTER_ACCT_BYTES: usize = 32;
const HISTORY_ENTRY_BYTES: usize = 24;

#[cfg(target_arch = "wasm32")]
static mut VIEW_BUF: [u8; 49_152] = [0u8; 49_152];

#[inline]
fn with_view_buf<R>(f: impl FnOnce(&mut [u8; 49_152]) -> R) -> R {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        f(&mut *core::ptr::addr_of_mut!(VIEW_BUF))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut buf = Box::new([0u8; 49_152]);
        f(&mut buf)
    }
}

const KEY_INIT: &[u8] = b"wo:init";
const KEY_ADMIN: &[u8] = b"wo:admin";
const KEY_REGISTRY: &[u8] = b"wo:reg";
const KEY_BOND_LEDGER: &[u8] = b"wo:bled";
const KEY_BOND_ESCROW: &[u8] = b"wo:besc";
const KEY_TOTAL_STAKED: &[u8] = b"wo:staked";
const KEY_PERIL_COUNT: &[u8] = b"wo:p_cnt";

const EV_ORACLE_INIT: [u8; 32] =
    event_topic("WeatherOracleInitialized(address,address,address)");
const EV_BOND_STAKED: [u8; 32] = event_topic("WeatherReporterBondStaked(address,uint64,uint64)");
const EV_BOND_WITHDRAWN: [u8; 32] =
    event_topic("WeatherReporterBondWithdrawn(address,uint64,uint64)");
const EV_PERIL_REGISTERED: [u8; 32] =
    event_topic("WeatherPerilRegistered(bytes32,address,uint64,uint64,uint64)");
const EV_TELEMETRY_UPDATED: [u8; 32] =
    event_topic("WeatherTelemetryUpdated(bytes32,address,uint64,uint64,uint64)");
const EV_MEASUREMENT_SUBMITTED: [u8; 32] =
    event_topic("WeatherMeasurementSubmitted(bytes32,address,uint64,uint64)");
const EV_PERIL_FINALIZED: [u8; 32] =
    event_topic("WeatherPerilFinalized(bytes32,uint64,uint64,uint64)");
const EV_REGIME_PRIOR_UPDATED: [u8; 32] =
    event_topic("WeatherRegimePriorUpdated(bytes32,address,uint64,uint64,uint64)");

hps_entry! {
    "initialize(address,address,address)" => handle_initialize,
    "claimAndStakeDemoBond()"             => handle_claim_and_stake_demo_bond,
    "stakeReporterBond(uint64)"           => handle_stake_reporter_bond,
    "withdrawReporterBond(uint64)"        => handle_withdraw_reporter_bond,
    "getReporterBond(address)"            => handle_get_reporter_bond,
    "authorizeRegimeProvider(address,uint64)" => handle_authorize_regime_provider,
    "getRegimeProviderTier(address)"      => handle_get_regime_provider_tier,
    "registerPeril(bytes32,string,string,string,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,bytes)" => handle_register_peril,
    "submitPhysicalTelemetry(bytes32,uint64,uint64,uint64,uint64,bytes32)" => handle_submit_physical_telemetry,
    "submitStationTelemetry(bytes32,uint64,uint64,uint64,bytes32)" => handle_submit_station_telemetry,
    "submitRegimePrior(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)" => handle_submit_regime_prior,
    "getRegimePrior(bytes32)"             => handle_get_regime_prior,
    "submitFinalMeasurement(bytes32,uint64,bytes32)" => handle_submit_final_measurement,
    "submitVoidVote(bytes32,bytes32)"     => handle_submit_void_vote,
    "finalizePeril(bytes32)"              => handle_finalize_peril,
    "getLiveActuarialPricing(bytes32)"    => handle_get_live_actuarial_pricing,
    "qmodelWeightsHash()"                 => handle_qmodel_weights_hash,
    "getPerilVerification(bytes32)"       => handle_get_peril_verification,
    "getPerilDetails(bytes32)"            => handle_get_peril_details,
    "getPerilsSlice(uint64,uint64)"       => handle_get_perils_slice,
    "perilCount()"                        => handle_peril_count,
    "totalStakedBonds()"                  => handle_total_staked_bonds,
    "identityRegistry()"                  => handle_identity_registry,
    "bondLedger()"                        => handle_bond_ledger,
    "bondEscrowIdentity()"                => handle_bond_escrow_identity,
}

#[derive(Clone, Copy, Default)]
struct ReporterAccount {
    staked_bond: u64,
    active_locks: u64,
    slashed_count: u64,
    honest_resolved: u64,
}

#[derive(Clone, Copy)]
struct PerilMeta {
    status: u8,
    reporter_count: u8,
    quorum_m: u8,
    metric_kind: u8,
    direction: u8,
    payout_mode: u8,
    is_void: u8,
    creator: [u8; 20],
    doy: u16,
    coords_packed: u64,
    attach_val: i64,
    exhaust_val: i64,
    current_hazard_bps: u64,
    median_live_metric: i64,
    synop_packed: u64,
    telemetry_seq: u64,
    last_telemetry_block: u64,
    trading_cutoff_block: u64,
    coverage_end_block: u64,
    finalized_block: u64,
    min_reporter_bond: u64,
    total_bonded_units: u64,
    challenge_blocks: u64,
    quorum_block: u64,
    max_deviation_x100: u64,
    final_metric_val: i64,
    final_payout_bps: u64,
    history_total: u64,
    created_block: u64,
}

#[derive(Clone, Copy)]
struct ReporterSlot {
    identity: [u8; 20],
    rem_forecast: i64,
    hazard_bps: u64,
    live_metric: i64,
    synop_packed: u64,
    telemetry_block: u64,
    has_final: u8,
    voted_void: u8,
    slashed: u8,
    has_telemetry: u8,
    realized_metric: i64,
    final_metric: i64,
    obs_hash: [u8; 32],
}

/// Exact integer parametric payout calculation in `[0, 10_000]` bps (`0.00%..=100.00%`).
pub fn compute_parametric_payout_bps(
    measured: i64,
    direction: u8,
    payout_mode: u8,
    attach_val: i64,
    exhaust_val: i64,
) -> u64 {
    if payout_mode == PAYOUT_BINARY_CLIFF {
        let triggered = if direction == DIR_LTE_LOWER {
            measured <= attach_val
        } else {
            measured >= attach_val
        };
        return if triggered { PAYOUT_MAX_BPS } else { 0 };
    }

    // PAYOUT_LINEAR_RAMP
    if direction == DIR_LTE_LOWER {
        // Lower-tail peril (e.g., Drought <= 15.00mm ramping to 100% at <= 2.00mm; exhaust_val < attach_val)
        if measured >= attach_val {
            return 0;
        }
        if measured <= exhaust_val || attach_val <= exhaust_val {
            return PAYOUT_MAX_BPS;
        }
        let num = (attach_val as i128 - measured as i128) * (PAYOUT_MAX_BPS as i128);
        let den = attach_val as i128 - exhaust_val as i128;
        ((num / den).clamp(0, PAYOUT_MAX_BPS as i128)) as u64
    } else {
        // Upper-tail peril (e.g., Flood >= 25.00mm ramping to 100% at >= 90.00mm; attach_val < exhaust_val)
        if measured <= attach_val {
            return 0;
        }
        if measured >= exhaust_val || exhaust_val <= attach_val {
            return PAYOUT_MAX_BPS;
        }
        let num = (measured as i128 - attach_val as i128) * (PAYOUT_MAX_BPS as i128);
        let den = exhaust_val as i128 - attach_val as i128;
        ((num / den).clamp(0, PAYOUT_MAX_BPS as i128)) as u64
    }
}

fn reporter_acct_key(id: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"wo:rep:").push(id)
}

fn peril_idx_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"wo:pi:").push_u64_be(idx)
}

fn peril_meta_key(peril_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"wo:pm:").push(peril_id)
}

fn peril_strings_key(peril_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"wo:ps:").push(peril_id)
}

fn peril_slot_key(peril_id: &[u8; 32], idx: u8) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"wo:sl:")
        .push(peril_id)
        .push(&[idx])
}

fn peril_hist_key(peril_id: &[u8; 32], ring_pos: u8) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"wo:hi:")
        .push(peril_id)
        .push(&[ring_pos])
}

fn demo_claim_key(id: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"wo:demo:").push(id)
}

fn regime_provider_key(id: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"wo:rprov:").push(id)
}

fn peril_regime_key(peril_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"wo:rpri:").push(peril_id)
}

#[derive(Clone, Copy)]
struct RegimePriorRecord {
    source_kind: u8,
    provider: [u8; 20],
    sigma_scale_bps: u32,
    tail_lambda_bonus_bps: u32,
    mu_delta_x100: i64,
    updated_block: u64,
    valid_until_block: u64,
    attestation_hash: [u8; 32],
}

impl Default for RegimePriorRecord {
    fn default() -> Self {
        Self {
            source_kind: 0,
            provider: [0u8; 20],
            sigma_scale_bps: 10_000,
            tail_lambda_bonus_bps: 0,
            mu_delta_x100: 0,
            updated_block: 0,
            valid_until_block: 0,
            attestation_hash: [0u8; 32],
        }
    }
}

fn load_regime_prior(peril_id: &[u8; 32]) -> RegimePriorRecord {
    let mut b = [0u8; REGIME_PRIOR_BYTES];
    if storage::get_into(peril_regime_key(peril_id).as_slice(), &mut b) != Some(REGIME_PRIOR_BYTES)
    {
        return RegimePriorRecord::default();
    }
    let mut provider = [0u8; 20];
    provider.copy_from_slice(&b[8..28]);
    let mut attestation_hash = [0u8; 32];
    attestation_hash.copy_from_slice(&b[64..96]);
    RegimePriorRecord {
        source_kind: b[0],
        provider,
        sigma_scale_bps: u32::from_be_bytes([b[28], b[29], b[30], b[31]]),
        tail_lambda_bonus_bps: u32::from_be_bytes([b[32], b[33], b[34], b[35]]),
        mu_delta_x100: read_i64(&b, 40),
        updated_block: read_u64(&b, 48),
        valid_until_block: read_u64(&b, 56),
        attestation_hash,
    }
}

fn save_regime_prior(peril_id: &[u8; 32], r: &RegimePriorRecord) {
    let mut b = [0u8; REGIME_PRIOR_BYTES];
    b[0] = r.source_kind;
    b[8..28].copy_from_slice(&r.provider);
    b[28..32].copy_from_slice(&r.sigma_scale_bps.to_be_bytes());
    b[32..36].copy_from_slice(&r.tail_lambda_bonus_bps.to_be_bytes());
    b[40..48].copy_from_slice(&(r.mu_delta_x100 as u64).to_be_bytes());
    b[48..56].copy_from_slice(&r.updated_block.to_be_bytes());
    b[56..64].copy_from_slice(&r.valid_until_block.to_be_bytes());
    b[64..96].copy_from_slice(&r.attestation_hash);
    storage::set(peril_regime_key(peril_id).as_slice(), &b);
}

fn load_reporter_acct(id: &[u8; 20]) -> ReporterAccount {
    let mut b = [0u8; REPORTER_ACCT_BYTES];
    if storage::get_into(reporter_acct_key(id).as_slice(), &mut b) != Some(REPORTER_ACCT_BYTES) {
        return ReporterAccount::default();
    }
    ReporterAccount {
        staked_bond: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        active_locks: u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        slashed_count: u64::from_be_bytes([
            b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
        ]),
        honest_resolved: u64::from_be_bytes([
            b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
        ]),
    }
}

fn save_reporter_acct(id: &[u8; 20], a: &ReporterAccount) {
    let mut b = [0u8; REPORTER_ACCT_BYTES];
    b[0..8].copy_from_slice(&a.staked_bond.to_be_bytes());
    b[8..16].copy_from_slice(&a.active_locks.to_be_bytes());
    b[16..24].copy_from_slice(&a.slashed_count.to_be_bytes());
    b[24..32].copy_from_slice(&a.honest_resolved.to_be_bytes());
    storage::set(reporter_acct_key(id).as_slice(), &b);
}

#[inline]
fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
fn read_i64(b: &[u8], off: usize) -> i64 {
    read_u64(b, off) as i64
}

#[inline]
fn read_i32(b: &[u8], off: usize) -> i64 {
    i32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as i64
}

#[inline]
fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn load_peril_meta(peril_id: &[u8; 32]) -> Option<PerilMeta> {
    let mut b = [0u8; PERIL_META_BYTES];
    if storage::get_into(peril_meta_key(peril_id).as_slice(), &mut b) != Some(PERIL_META_BYTES) {
        return None;
    }
    let status = b[0];
    if status == PERIL_STATUS_NONE {
        return None;
    }
    let mut creator = [0u8; 20];
    creator.copy_from_slice(&b[8..28]);
    let doy = u16::from_be_bytes([b[28], b[29]]);
    Some(PerilMeta {
        status,
        reporter_count: b[1],
        quorum_m: b[2],
        metric_kind: b[3],
        direction: b[4],
        payout_mode: b[5],
        is_void: b[6],
        creator,
        doy,
        coords_packed: read_u64(&b, 32),
        attach_val: read_i64(&b, 40),
        exhaust_val: read_i64(&b, 48),
        current_hazard_bps: read_u64(&b, 56),
        median_live_metric: read_i64(&b, 64),
        synop_packed: read_u64(&b, 72),
        telemetry_seq: read_u64(&b, 80),
        last_telemetry_block: read_u64(&b, 88),
        trading_cutoff_block: read_u64(&b, 96),
        coverage_end_block: read_u64(&b, 104),
        finalized_block: read_u64(&b, 112),
        min_reporter_bond: read_u64(&b, 120),
        total_bonded_units: read_u64(&b, 128),
        challenge_blocks: read_u64(&b, 136),
        quorum_block: read_u64(&b, 144),
        max_deviation_x100: read_u64(&b, 152),
        final_metric_val: read_i64(&b, 160),
        final_payout_bps: read_u64(&b, 168),
        history_total: read_u64(&b, 176),
        created_block: read_u64(&b, 184),
    })
}

fn save_peril_meta(peril_id: &[u8; 32], m: &PerilMeta) {
    let mut b = [0u8; PERIL_META_BYTES];
    b[0] = m.status;
    b[1] = m.reporter_count;
    b[2] = m.quorum_m;
    b[3] = m.metric_kind;
    b[4] = m.direction;
    b[5] = m.payout_mode;
    b[6] = m.is_void;
    b[8..28].copy_from_slice(&m.creator);
    b[28..30].copy_from_slice(&m.doy.to_be_bytes());
    b[32..40].copy_from_slice(&m.coords_packed.to_be_bytes());
    b[40..48].copy_from_slice(&(m.attach_val as u64).to_be_bytes());
    b[48..56].copy_from_slice(&(m.exhaust_val as u64).to_be_bytes());
    b[56..64].copy_from_slice(&m.current_hazard_bps.to_be_bytes());
    b[64..72].copy_from_slice(&(m.median_live_metric as u64).to_be_bytes());
    b[72..80].copy_from_slice(&m.synop_packed.to_be_bytes());
    b[80..88].copy_from_slice(&m.telemetry_seq.to_be_bytes());
    b[88..96].copy_from_slice(&m.last_telemetry_block.to_be_bytes());
    b[96..104].copy_from_slice(&m.trading_cutoff_block.to_be_bytes());
    b[104..112].copy_from_slice(&m.coverage_end_block.to_be_bytes());
    b[112..120].copy_from_slice(&m.finalized_block.to_be_bytes());
    b[120..128].copy_from_slice(&m.min_reporter_bond.to_be_bytes());
    b[128..136].copy_from_slice(&m.total_bonded_units.to_be_bytes());
    b[136..144].copy_from_slice(&m.challenge_blocks.to_be_bytes());
    b[144..152].copy_from_slice(&m.quorum_block.to_be_bytes());
    b[152..160].copy_from_slice(&m.max_deviation_x100.to_be_bytes());
    b[160..168].copy_from_slice(&(m.final_metric_val as u64).to_be_bytes());
    b[168..176].copy_from_slice(&m.final_payout_bps.to_be_bytes());
    b[176..184].copy_from_slice(&m.history_total.to_be_bytes());
    b[184..192].copy_from_slice(&m.created_block.to_be_bytes());
    storage::set(peril_meta_key(peril_id).as_slice(), &b);
}

fn load_slot(peril_id: &[u8; 32], idx: u8) -> Option<ReporterSlot> {
    let mut b = [0u8; REPORTER_SLOT_BYTES];
    if storage::get_into(peril_slot_key(peril_id, idx).as_slice(), &mut b)
        != Some(REPORTER_SLOT_BYTES)
    {
        return None;
    }
    let mut identity = [0u8; 20];
    identity.copy_from_slice(&b[0..20]);
    let mut obs_hash = [0u8; 32];
    obs_hash.copy_from_slice(&b[72..104]);
    Some(ReporterSlot {
        identity,
        rem_forecast: read_i32(&b, 20),
        hazard_bps: read_u64(&b, 24),
        live_metric: read_i64(&b, 32),
        synop_packed: read_u64(&b, 40),
        telemetry_block: read_u64(&b, 48),
        has_final: b[56],
        voted_void: b[57],
        slashed: b[58],
        has_telemetry: b[59],
        realized_metric: read_i32(&b, 60),
        final_metric: read_i64(&b, 64),
        obs_hash,
    })
}

fn save_slot(peril_id: &[u8; 32], idx: u8, s: &ReporterSlot) {
    let mut b = [0u8; REPORTER_SLOT_BYTES];
    b[0..20].copy_from_slice(&s.identity);
    b[20..24].copy_from_slice(&clamp_i32(s.rem_forecast).to_be_bytes());
    b[24..32].copy_from_slice(&s.hazard_bps.to_be_bytes());
    b[32..40].copy_from_slice(&(s.live_metric as u64).to_be_bytes());
    b[40..48].copy_from_slice(&s.synop_packed.to_be_bytes());
    b[48..56].copy_from_slice(&s.telemetry_block.to_be_bytes());
    b[56] = s.has_final;
    b[57] = s.voted_void;
    b[58] = s.slashed;
    b[59] = s.has_telemetry;
    b[60..64].copy_from_slice(&clamp_i32(s.realized_metric).to_be_bytes());
    b[64..72].copy_from_slice(&(s.final_metric as u64).to_be_bytes());
    b[72..104].copy_from_slice(&s.obs_hash);
    storage::set(peril_slot_key(peril_id, idx).as_slice(), &b);
}

fn append_history(peril_id: &[u8; 32], meta: &mut PerilMeta, block: u64, metric: i64, haz: u64) {
    let ring_pos = (meta.history_total % (HISTORY_RING_CAP as u64)) as u8;
    let mut b = [0u8; HISTORY_ENTRY_BYTES];
    b[0..8].copy_from_slice(&block.to_be_bytes());
    b[8..16].copy_from_slice(&(metric as u64).to_be_bytes());
    b[16..24].copy_from_slice(&haz.to_be_bytes());
    storage::set(peril_hist_key(peril_id, ring_pos).as_slice(), &b);
    meta.history_total = meta.history_total.saturating_add(1);
}

fn read_ordered_history(
    peril_id: &[u8; 32],
    total: u64,
    out: &mut [(u64, i64, u64); HISTORY_RING_CAP],
) -> usize {
    let count = (total as usize).min(HISTORY_RING_CAP);
    let start_seq = total.saturating_sub(count as u64);
    for (i, slot) in out.iter_mut().take(count).enumerate() {
        let rp = ((start_seq + i as u64) % (HISTORY_RING_CAP as u64)) as u8;
        let mut b = [0u8; HISTORY_ENTRY_BYTES];
        if storage::get_into(peril_hist_key(peril_id, rp).as_slice(), &mut b)
            == Some(HISTORY_ENTRY_BYTES)
        {
            *slot = (read_u64(&b, 0), read_i64(&b, 8), read_u64(&b, 16));
        }
    }
    count
}

fn median_i64(vals: &mut [i64]) -> i64 {
    let n = vals.len();
    if n == 0 {
        return 0;
    }
    for i in 1..n {
        let mut j = i;
        while j > 0 && vals[j - 1] > vals[j] {
            vals.swap(j - 1, j);
            j -= 1;
        }
    }
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        ((vals[n / 2 - 1] as i128 + vals[n / 2] as i128) / 2) as i64
    }
}

#[inline]
fn addr_topic(a: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(a);
    t
}

fn call_dex_transfer(ledger: &[u8; 20], from: &[u8; 20], to: &[u8; 20], amt: u64) -> Result<(), i32> {
    if amt == 0 || from == to {
        return Ok(());
    }
    let cd = CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
        .push_address(from)
        .push_address(to)
        .push_u64(amt);
    let ok = call::call_bool(ledger, cd.as_slice())?;
    if !ok {
        return Err(-20);
    }
    Ok(())
}

fn call_balance_of(ledger: &[u8; 20], holder: &[u8; 20]) -> u64 {
    let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(holder);
    call::static_call_u64(ledger, cd.as_slice()).unwrap_or(0)
}

fn ensure_initialized_and_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(ERR_NOT_INITIALIZED)?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;
    Ok((registry, caller))
}

fn encode_verification_bytes(
    peril_id: &[u8; 32],
    meta: Option<&PerilMeta>,
    out: &mut [u8; VERIFICATION_BYTES],
) {
    *out = [0u8; VERIFICATION_BYTES];
    let Some(m) = meta else {
        return;
    };
    let live_haz = if m.status == PERIL_STATUS_ACTIVE {
        let (q_out, _, _, _) =
            evaluate_peril_actuarial_snapshot(peril_id, m, context::block_number());
        q_out.wang_technical_bps.clamp(HAZARD_MIN_BPS, HAZARD_MAX_BPS)
    } else {
        m.current_hazard_bps
    };
    out[0] = 1;
    out[1] = m.status;
    out[2] = m.reporter_count;
    out[3] = m.quorum_m;
    out[4] = m.metric_kind;
    out[5] = m.direction;
    out[6] = m.payout_mode;
    out[7] = m.is_void;
    out[8..16].copy_from_slice(&live_haz.to_be_bytes());
    out[16..24].copy_from_slice(&m.telemetry_seq.to_be_bytes());
    out[24..32].copy_from_slice(&m.trading_cutoff_block.to_be_bytes());
    out[32..40].copy_from_slice(&m.coverage_end_block.to_be_bytes());
    out[40..48].copy_from_slice(&m.finalized_block.to_be_bytes());
    out[48..56].copy_from_slice(&m.total_bonded_units.to_be_bytes());
    out[56..64].copy_from_slice(&(m.attach_val as u64).to_be_bytes());
    out[64..72].copy_from_slice(&(m.exhaust_val as u64).to_be_bytes());
    out[72..80].copy_from_slice(&(m.median_live_metric as u64).to_be_bytes());
    out[80..88].copy_from_slice(&(m.final_metric_val as u64).to_be_bytes());
    out[88..96].copy_from_slice(&m.final_payout_bps.to_be_bytes());
    out[96..104].copy_from_slice(&m.synop_packed.to_be_bytes());
    out[104..112].copy_from_slice(&m.coords_packed.to_be_bytes());
    out[112..120].copy_from_slice(&m.challenge_blocks.to_be_bytes());
    out[120..128].copy_from_slice(&m.quorum_block.to_be_bytes());
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(ERR_ALREADY_INITIALIZED);
    }
    let registry = args.address(0).ok_or(-3)?;
    let bond_ledger = args.address(1).ok_or(-3)?;
    let bond_escrow = args.address(2).ok_or(-3)?;
    if registry == [0u8; 20] || bond_ledger == [0u8; 20] || bond_escrow == [0u8; 20] {
        return Err(ERR_INVALID_PARAMS);
    }
    require_valid_identity(&registry, &bond_escrow)?;

    storage::set_address(KEY_ADMIN, &context::msg_sender());
    storage::set_address(KEY_REGISTRY, &registry);
    storage::set_address(KEY_BOND_LEDGER, &bond_ledger);
    storage::set_address(KEY_BOND_ESCROW, &bond_escrow);
    storage::set_u64(KEY_INIT, 1);

    events::emit(
        &[
            EV_ORACLE_INIT,
            addr_topic(&registry),
            addr_topic(&bond_ledger),
            addr_topic(&bond_escrow),
        ],
        &[],
    );

    ret::write_bool(true);
    Ok(())
}

fn handle_claim_and_stake_demo_bond(_args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let ck = demo_claim_key(&caller);
    let claims = storage::get_u64(ck.as_slice());
    if claims >= 4 {
        return Err(ERR_INVALID_PARAMS);
    }
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    let total_staked = storage::get_u64(KEY_TOTAL_STAKED);
    let escrow_bal = call_balance_of(&bond_ledger, &bond_escrow);
    if escrow_bal < total_staked.saturating_add(DEMO_REPORTER_BOND_GRANT) {
        return Err(ERR_FAUCET_DEPLETED);
    }

    storage::set_u64(ck.as_slice(), claims + 1);
    let mut acct = load_reporter_acct(&caller);
    acct.staked_bond = acct.staked_bond.saturating_add(DEMO_REPORTER_BOND_GRANT);
    save_reporter_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_STAKED,
        total_staked.saturating_add(DEMO_REPORTER_BOND_GRANT),
    );

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&DEMO_REPORTER_BOND_GRANT.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_STAKED, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_stake_reporter_bond(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let amt = args.u64(0).ok_or(-3)?;
    if amt == 0 {
        return Err(ERR_INVALID_PARAMS);
    }
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    call_dex_transfer(&bond_ledger, &caller, &bond_escrow, amt)?;

    let mut acct = load_reporter_acct(&caller);
    acct.staked_bond = acct.staked_bond.saturating_add(amt);
    save_reporter_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_STAKED,
        storage::get_u64(KEY_TOTAL_STAKED).saturating_add(amt),
    );

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amt.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_STAKED, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_withdraw_reporter_bond(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let amt = args.u64(0).ok_or(-3)?;
    if amt == 0 {
        return Err(ERR_INVALID_PARAMS);
    }
    let mut acct = load_reporter_acct(&caller);
    if acct.active_locks > 0 {
        return Err(ERR_BOND_LOCKED);
    }
    if acct.staked_bond < amt {
        return Err(ERR_INSUFFICIENT_BOND);
    }
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    acct.staked_bond -= amt;
    save_reporter_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_STAKED,
        storage::get_u64(KEY_TOTAL_STAKED).saturating_sub(amt),
    );
    call_dex_transfer(&bond_ledger, &bond_escrow, &caller, amt)?;

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amt.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_WITHDRAWN, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_get_reporter_bond(args: &CalldataReader) -> Result<(), i32> {
    let who = args.address(0).ok_or(-3)?;
    let a = load_reporter_acct(&who);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a.staked_bond.to_be_bytes());
    out[8..16].copy_from_slice(&a.active_locks.to_be_bytes());
    out[16..24].copy_from_slice(&a.slashed_count.to_be_bytes());
    out[24..32].copy_from_slice(&a.honest_resolved.to_be_bytes());
    ret::write_abi_bytes(&out);
    Ok(())
}

/// Admin-gated registration for external forward-regime catastrophe model providers
/// (`source_kind`: `1` = Open `ECMWF-SEAS5`, `2` = Authorized External Climate Ensemble,
/// `3` = Institutional Reinsurer Cat-Model; `0` = revoke).
fn handle_authorize_regime_provider(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let admin = storage::get_address(KEY_ADMIN).ok_or(ERR_NOT_INITIALIZED)?;
    if caller != admin {
        return Err(ERR_NOT_ADMIN);
    }
    let provider = args.address(0).ok_or(-3)?;
    let source_kind = args.u64(1).ok_or(-3)?;
    if provider == [0u8; 20] || source_kind > 3 {
        return Err(ERR_INVALID_PARAMS);
    }
    if source_kind > 0 {
        require_valid_identity(&registry, &provider)?;
    }
    storage::set_u64(regime_provider_key(&provider).as_slice(), source_kind);
    ret::write_u64_word(source_kind);
    Ok(())
}

fn handle_get_regime_provider_tier(args: &CalldataReader) -> Result<(), i32> {
    let provider = args.address(0).ok_or(-3)?;
    ret::write_u64_word(storage::get_u64(regime_provider_key(&provider).as_slice()));
    Ok(())
}

fn handle_register_peril(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let title = args.dynamic_bytes(1).ok_or(-3)?;
    let region_code = args.dynamic_bytes(2).ok_or(-3)?;
    let station_source = args.dynamic_bytes(3).ok_or(-3)?;
    let coords_packed = args.u64(4).ok_or(-3)?;
    let rules_packed = args.u64(5).ok_or(-3)?;
    let attach_val = args.u64(6).ok_or(-3)? as i64;
    let exhaust_val = args.u64(7).ok_or(-3)? as i64;
    let trading_cutoff_block = args.u64(8).ok_or(-3)?;
    let coverage_end_block = args.u64(9).ok_or(-3)?;
    let initial_hazard_bps = args.u64(10).ok_or(-3)?;
    let min_reporter_bond = args.u64(11).ok_or(-3)?;
    let challenge_blocks = args.u64(12).ok_or(-3)?;
    let max_dev_arg = args.u64(13).ok_or(-3)?;
    let reporters_packed = args.dynamic_bytes(14).ok_or(-3)?;

    let metric_kind = ((rules_packed >> 24) & 0xff) as u8;
    let direction = ((rules_packed >> 16) & 0xff) as u8;
    let payout_mode = ((rules_packed >> 8) & 0xff) as u8;
    let quorum_m = (rules_packed & 0xff) as u8;

    if peril_id == [0u8; 32]
        || title.is_empty()
        || !(METRIC_RAINFALL_MM..=METRIC_COASTAL_WAVE_SURGE_M).contains(&metric_kind)
        || !(DIR_GTE_UPPER..=DIR_LTE_LOWER).contains(&direction)
        || !(PAYOUT_BINARY_CLIFF..=PAYOUT_LINEAR_RAMP).contains(&payout_mode)
        || !(HAZARD_MIN_BPS..=HAZARD_MAX_BPS).contains(&initial_hazard_bps)
        || min_reporter_bond < MIN_PROTOCOL_REPORTER_BOND
        || challenge_blocks > 256
    {
        return Err(ERR_INVALID_PARAMS);
    }

    if payout_mode == PAYOUT_LINEAR_RAMP {
        if direction == DIR_GTE_UPPER && exhaust_val <= attach_val {
            return Err(ERR_INVALID_PARAMS);
        }
        if direction == DIR_LTE_LOWER && exhaust_val >= attach_val {
            return Err(ERR_INVALID_PARAMS);
        }
    }

    if load_peril_meta(&peril_id).is_some() {
        return Err(ERR_PERIL_ALREADY_EXISTS);
    }

    let current_block = context::block_number();
    if trading_cutoff_block <= current_block || coverage_end_block < trading_cutoff_block {
        return Err(ERR_INVALID_PARAMS);
    }

    if reporters_packed.len() % 20 != 0 {
        return Err(ERR_INSECURE_PANEL);
    }
    let rep_n = reporters_packed.len() / 20;
    if !(MIN_REPORTERS..=MAX_REPORTERS).contains(&rep_n) {
        return Err(ERR_INSECURE_PANEL);
    }
    if quorum_m < MIN_QUORUM
        || (quorum_m as usize) > rep_n
        || (quorum_m as usize) * 2 <= rep_n
    {
        return Err(ERR_INSECURE_PANEL);
    }

    let mut addrs = [[0u8; 20]; MAX_REPORTERS];
    let mut accts = [ReporterAccount::default(); MAX_REPORTERS];
    let mut total_bonded = 0u64;

    for i in 0..rep_n {
        addrs[i].copy_from_slice(&reporters_packed[i * 20..(i + 1) * 20]);
        if addrs[i] == [0u8; 20] {
            return Err(ERR_INSECURE_PANEL);
        }
        for prev in addrs.iter().take(i) {
            if *prev == addrs[i] {
                return Err(ERR_INSECURE_PANEL);
            }
        }
        require_valid_identity(&registry, &addrs[i])?;
        accts[i] = load_reporter_acct(&addrs[i]);
        if accts[i].staked_bond < min_reporter_bond {
            return Err(ERR_INSUFFICIENT_BOND);
        }
        total_bonded = total_bonded.saturating_add(accts[i].staked_bond);
    }

    let (clim_mu_72h, clim_sig_72h, init_doy) =
        qmodel::seasonal_prior_x100(coords_packed, metric_kind, 0, current_block);
    let init_rem_array = [clim_mu_72h; MAX_REPORTERS];
    let init_realized = default_unsubmitted_realized(metric_kind, clim_mu_72h, clim_sig_72h);
    let init_q = qmodel::evaluate_onchain_actuarial_model(
        coords_packed,
        metric_kind,
        direction,
        payout_mode,
        attach_val,
        exhaust_val,
        current_block,
        coverage_end_block,
        current_block,
        init_realized,
        &init_rem_array[..rep_n],
        0,
        init_doy,
    );

    for i in 0..rep_n {
        accts[i].active_locks = accts[i].active_locks.saturating_add(1);
        save_reporter_acct(&addrs[i], &accts[i]);
        let slot = ReporterSlot {
            identity: addrs[i],
            rem_forecast: clim_mu_72h,
            hazard_bps: init_q.wang_technical_bps,
            live_metric: clim_mu_72h,
            synop_packed: 0,
            telemetry_block: 0,
            has_final: 0,
            voted_void: 0,
            slashed: 0,
            has_telemetry: 0,
            realized_metric: init_realized,
            final_metric: 0,
            obs_hash: [0u8; 32],
        };
        save_slot(&peril_id, i as u8, &slot);
    }

    let span_abs = (exhaust_val as i128 - attach_val as i128).unsigned_abs() as u64;
    let max_deviation_x100 = if max_dev_arg > 0 {
        max_dev_arg
    } else {
        (span_abs / 2).max(500)
    };

    let t_len = title.len().min(MAX_TITLE_LEN);
    let r_len = region_code.len().min(MAX_REGION_LEN);
    let s_len = station_source.len().min(MAX_SOURCE_LEN);
    let mut str_buf = [0u8; 6 + MAX_TITLE_LEN + MAX_REGION_LEN + MAX_SOURCE_LEN];
    str_buf[0..2].copy_from_slice(&(t_len as u16).to_be_bytes());
    str_buf[2..4].copy_from_slice(&(r_len as u16).to_be_bytes());
    str_buf[4..6].copy_from_slice(&(s_len as u16).to_be_bytes());
    let mut sp = 6usize;
    str_buf[sp..sp + t_len].copy_from_slice(&title[..t_len]);
    sp += t_len;
    str_buf[sp..sp + r_len].copy_from_slice(&region_code[..r_len]);
    sp += r_len;
    str_buf[sp..sp + s_len].copy_from_slice(&station_source[..s_len]);
    sp += s_len;
    storage::set(peril_strings_key(&peril_id).as_slice(), &str_buf[..sp]);

    let mut meta = PerilMeta {
        status: PERIL_STATUS_ACTIVE,
        reporter_count: rep_n as u8,
        quorum_m,
        metric_kind,
        direction,
        payout_mode,
        is_void: 0,
        creator: caller,
        doy: init_doy,
        coords_packed,
        attach_val,
        exhaust_val,
        current_hazard_bps: init_q.wang_technical_bps,
        median_live_metric: clim_mu_72h,
        synop_packed: 0,
        telemetry_seq: 1,
        last_telemetry_block: current_block,
        trading_cutoff_block,
        coverage_end_block,
        finalized_block: 0,
        min_reporter_bond,
        total_bonded_units: total_bonded,
        challenge_blocks,
        quorum_block: 0,
        max_deviation_x100,
        final_metric_val: 0,
        final_payout_bps: 0,
        history_total: 0,
        created_block: current_block,
    };
    append_history(
        &peril_id,
        &mut meta,
        current_block,
        clim_mu_72h,
        init_q.wang_technical_bps,
    );
    save_peril_meta(&peril_id, &meta);

    let idx = storage::get_u64(KEY_PERIL_COUNT);
    storage::set(peril_idx_key(idx).as_slice(), &peril_id);
    storage::set_u64(KEY_PERIL_COUNT, idx + 1);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(rep_n as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&(quorum_m as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&init_q.wang_technical_bps.to_be_bytes());
    events::emit(&[EV_PERIL_REGISTERED, peril_id, addr_topic(&caller)], &ev);

    ret::write_bool(true);
    Ok(())
}

fn default_unsubmitted_realized(metric_kind: u8, clim_mu: i64, clim_sig: u64) -> i64 {
    match metric_kind {
        METRIC_RAINFALL_MM
        | METRIC_WIND_GUST_KMH
        | METRIC_WIND_MEAN_KMH
        | METRIC_SEISMIC_MAG_MW
        | METRIC_RIVER_DISCHARGE_CMS
        | METRIC_WILDFIRE_FWI
        | METRIC_COASTAL_WAVE_SURGE_M => 0,
        METRIC_TEMP_MAX_C => clim_mu.saturating_sub((clim_sig as i64).saturating_mul(2)),
        METRIC_TEMP_MIN_C | METRIC_PRESSURE_HPA => {
            clim_mu.saturating_add((clim_sig as i64).saturating_mul(2))
        }
        _ => 0,
    }
}

fn combine_agency_expected_metric(
    metric_kind: u8,
    realized: i64,
    rem_forecast: i64,
    start_block: u64,
    coverage_end_block: u64,
    current_block: u64,
) -> i64 {
    let total_span = coverage_end_block.saturating_sub(start_block).max(1);
    let rem_blks = coverage_end_block.saturating_sub(current_block).min(total_span);
    match metric_kind {
        METRIC_RAINFALL_MM => realized.max(0).saturating_add(rem_forecast.max(0)),
        METRIC_WIND_GUST_KMH
        | METRIC_TEMP_MAX_C
        | METRIC_SEISMIC_MAG_MW
        | METRIC_RIVER_DISCHARGE_CMS
        | METRIC_WILDFIRE_FWI
        | METRIC_COASTAL_WAVE_SURGE_M => {
            if rem_blks == total_span || realized == 0 {
                rem_forecast
            } else {
                realized.max(rem_forecast)
            }
        }
        METRIC_TEMP_MIN_C | METRIC_PRESSURE_HPA => {
            if rem_blks == total_span || realized == 0 {
                rem_forecast
            } else {
                realized.min(rem_forecast)
            }
        }
        METRIC_WIND_MEAN_KMH => {
            let elapsed = total_span.saturating_sub(rem_blks) as i128;
            (((elapsed * realized as i128) + (rem_blks as i128 * rem_forecast.max(0) as i128))
                / (total_span as i128)) as i64
        }
        _ => rem_forecast,
    }
}

fn to_external_regime_prior(rec: &RegimePriorRecord) -> qmodel::ExternalRegimePrior {
    qmodel::ExternalRegimePrior {
        source_kind: rec.source_kind,
        mu_delta_x100: rec.mu_delta_x100,
        sigma_scale_bps: rec.sigma_scale_bps,
        tail_lambda_bonus_bps: rec.tail_lambda_bonus_bps,
        valid_until_block: rec.valid_until_block,
    }
}

fn evaluate_peril_actuarial_snapshot(
    peril_id: &[u8; 32],
    meta: &PerilMeta,
    current_block: u64,
) -> (qmodel::ActuarialPricingOutput, i64, i64, u64) {
    let (clim_mu, clim_sig, eff_doy) = qmodel::seasonal_prior_x100(
        meta.coords_packed,
        meta.metric_kind,
        meta.doy,
        current_block,
    );
    let def_realized = default_unsubmitted_realized(meta.metric_kind, clim_mu, clim_sig);
    let lat_micro = ((meta.coords_packed >> 32) as u32) as i32;
    let lon_micro = (meta.coords_packed as u32) as i32;
    let reg_idx = qmodel::classify_regime(lat_micro, lon_micro);
    let def_press_x10 = qmodel::REGIME_WEIGHTS[reg_idx].mean_press_x10 as i64;
    let ext_prior = to_external_regime_prior(&load_regime_prior(peril_id));

    let mut rem_vals = [0i64; MAX_REPORTERS];
    let mut real_vals = [0i64; MAX_REPORTERS];
    let mut live_vals = [0i64; MAX_REPORTERS];
    let mut syn_t = [0i64; MAX_REPORTERS];
    let mut syn_r = [0i64; MAX_REPORTERS];
    let mut syn_w = [0i64; MAX_REPORTERS];
    let mut syn_p = [0i64; MAX_REPORTERS];
    let mut any_synop = false;
    let mut cnt = 0usize;

    for i in 0..meta.reporter_count {
        if let Some(s) = load_slot(peril_id, i) {
            if s.has_telemetry == 1 {
                rem_vals[cnt] = s.rem_forecast;
                real_vals[cnt] = s.realized_metric;
                live_vals[cnt] = s.live_metric;
            } else {
                rem_vals[cnt] = clim_mu;
                real_vals[cnt] = def_realized;
                live_vals[cnt] = clim_mu;
            }
            if s.synop_packed != 0 {
                any_synop = true;
                syn_t[cnt] = (((s.synop_packed >> 48) & 0xffff) as u16 as i16) as i64;
                syn_r[cnt] = ((s.synop_packed >> 32) & 0xffff) as i64;
                syn_w[cnt] = ((s.synop_packed >> 16) & 0xffff) as i64;
                syn_p[cnt] = (s.synop_packed & 0xffff) as i64;
            } else if meta.metric_kind == METRIC_SEISMIC_MAG_MW {
                syn_t[cnt] = 0;
                syn_r[cnt] = 350;
                syn_w[cnt] = 200;
                syn_p[cnt] = 250;
            } else {
                syn_t[cnt] = 220;
                syn_r[cnt] = 0;
                syn_w[cnt] = 200;
                syn_p[cnt] = def_press_x10;
            }
            cnt += 1;
        }
    }

    let mut real_copy = real_vals;
    let mut live_copy = live_vals;
    let realized_med = median_i64(&mut real_copy[..cnt]);
    let live_med = median_i64(&mut live_copy[..cnt]);

    let bft_synop = if any_synop && cnt > 0 {
        let med_t = (median_i64(&mut syn_t[..cnt]).clamp(i16::MIN as i64, i16::MAX as i64) as i16)
            as u16 as u64;
        let med_r = median_i64(&mut syn_r[..cnt]).clamp(0, 65_535) as u64;
        let med_w = median_i64(&mut syn_w[..cnt]).clamp(0, 65_535) as u64;
        let med_p = median_i64(&mut syn_p[..cnt]).clamp(0, 65_535) as u64;
        (med_t << 48) | (med_r << 32) | (med_w << 16) | med_p
    } else {
        0
    };

    let mut q_out = qmodel::evaluate_onchain_actuarial_model_with_regime(
        meta.coords_packed,
        meta.metric_kind,
        meta.direction,
        meta.payout_mode,
        meta.attach_val,
        meta.exhaust_val,
        meta.created_block,
        meta.coverage_end_block,
        current_block,
        realized_med,
        &rem_vals[..cnt],
        bft_synop,
        eff_doy,
        ext_prior,
    );

    // Incorporate v3.0 5-State Non-Homogeneous Markov Regime-Trajectory Process over recent telemetry
    let mut ring_pts = [(0u64, 0i64, 0u64); HISTORY_RING_CAP];
    let ring_cnt = read_ordered_history(peril_id, meta.history_total, &mut ring_pts);
    let mut hist_buf = [(0u64, 0i64, 0u64); HISTORY_RING_CAP + 1];
    hist_buf[..ring_cnt].copy_from_slice(&ring_pts[..ring_cnt]);
    let mut hist_cnt = ring_cnt;
    if any_synop || hist_cnt > 0 {
        if hist_cnt == 0 || hist_buf[hist_cnt - 1].0 < current_block {
            hist_buf[hist_cnt] = (current_block, live_med, q_out.wang_technical_bps);
            hist_cnt += 1;
        }
        let mkv = qmodel::evaluate_markov_trajectory_model(
            meta.metric_kind,
            meta.direction,
            meta.payout_mode,
            meta.attach_val,
            meta.exhaust_val,
            live_med,
            q_out.ensemble_spread_x100,
            q_out.synop_amp_bps,
            q_out.rem_horizon_bps,
            q_out.locked_floor_bps,
            &hist_buf[..hist_cnt],
        );
        let w_mkv: u64 = if hist_cnt >= 3 { 7_800 } else { 6_200 };
        let w_ens: u64 = 10_000 - w_mkv;
        q_out.pure_loss_bps = ((mkv.markov_pure_bps * w_mkv + q_out.pure_loss_bps * w_ens) / 10_000)
            .max(q_out.locked_floor_bps)
            .clamp(100, 9_900);
        q_out.wang_technical_bps = ((mkv.markov_wang_bps * w_mkv + q_out.wang_technical_bps * w_ens) / 10_000)
            .max(q_out.pure_loss_bps.saturating_add(50))
            .max(q_out.locked_floor_bps)
            .clamp(150, 9_900);
    }

    (q_out, realized_med, live_med, bft_synop)
}

fn find_reporter_slot(peril_id: &[u8; 32], rep_n: u8, caller: &[u8; 20]) -> Option<(u8, ReporterSlot)> {
    for i in 0..rep_n {
        if let Some(s) = load_slot(peril_id, i) {
            if &s.identity == caller {
                return Some((i, s));
            }
        }
    }
    None
}

fn apply_physical_slot_update(
    peril_id: [u8; 32],
    caller: [u8; 20],
    realized_metric: i64,
    rem_forecast: i64,
    synop_packed: u64,
    doy_arg: u16,
    obs_hash: [u8; 32],
) -> Result<u64, i32> {
    let mut meta = load_peril_meta(&peril_id).ok_or(ERR_PERIL_NOT_FOUND)?;
    if meta.status != PERIL_STATUS_ACTIVE {
        return Err(ERR_PERIL_NOT_ACTIVE);
    }

    let (slot_idx, mut slot) =
        find_reporter_slot(&peril_id, meta.reporter_count, &caller).ok_or(ERR_NOT_PANEL_REPORTER)?;
    let current_block = context::block_number();

    if (1..=366).contains(&doy_arg) {
        meta.doy = doy_arg;
    }

    let expected_live = combine_agency_expected_metric(
        meta.metric_kind,
        realized_metric,
        rem_forecast,
        meta.created_block,
        meta.coverage_end_block,
        current_block,
    );

    // Evaluate single-agency implied Wang technical rate for display in the 5-Agency Quorum table
    let ext_prior = to_external_regime_prior(&load_regime_prior(&peril_id));
    let single_q = qmodel::evaluate_onchain_actuarial_model_with_regime(
        meta.coords_packed,
        meta.metric_kind,
        meta.direction,
        meta.payout_mode,
        meta.attach_val,
        meta.exhaust_val,
        meta.created_block,
        meta.coverage_end_block,
        current_block,
        realized_metric,
        &[rem_forecast],
        synop_packed,
        meta.doy,
        ext_prior,
    );

    slot.realized_metric = realized_metric;
    slot.rem_forecast = rem_forecast;
    slot.live_metric = expected_live;
    if synop_packed != 0 {
        slot.synop_packed = synop_packed;
    }
    slot.hazard_bps = single_q.wang_technical_bps;
    slot.telemetry_block = current_block;
    slot.has_telemetry = 1;
    slot.obs_hash = obs_hash;
    save_slot(&peril_id, slot_idx, &slot);

    let (q_out, _real_med, live_med, bft_synop) =
        evaluate_peril_actuarial_snapshot(&peril_id, &meta, current_block);
    let onchain_haz = q_out
        .wang_technical_bps
        .clamp(HAZARD_MIN_BPS, HAZARD_MAX_BPS);

    meta.current_hazard_bps = onchain_haz;
    meta.median_live_metric = live_med;
    if bft_synop != 0 {
        meta.synop_packed = bft_synop;
    }
    meta.telemetry_seq = meta.telemetry_seq.saturating_add(1);
    meta.last_telemetry_block = current_block;

    append_history(&peril_id, &mut meta, current_block, live_med, onchain_haz);
    save_peril_meta(&peril_id, &meta);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(live_med as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&onchain_haz.to_be_bytes());
    ev[16..24].copy_from_slice(&meta.telemetry_seq.to_be_bytes());
    events::emit(&[EV_TELEMETRY_UPDATED, peril_id, addr_topic(&caller)], &ev);

    Ok(onchain_haz)
}

fn handle_submit_physical_telemetry(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let realized_metric = args.u64(1).ok_or(-3)? as i64;
    let rem_forecast = args.u64(2).ok_or(-3)? as i64;
    let synop_packed = args.u64(3).ok_or(-3)?;
    let doy_arg = (args.u64(4).ok_or(-3)? & 0xffff) as u16;
    let obs_hash = args.bytes32(5).ok_or(-3)?;

    let onchain_haz = apply_physical_slot_update(
        peril_id,
        caller,
        realized_metric,
        rem_forecast,
        synop_packed,
        doy_arg,
        obs_hash,
    )?;
    ret::write_u64_word(onchain_haz);
    Ok(())
}

fn handle_submit_station_telemetry(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let live_metric = args.u64(1).ok_or(-3)? as i64;
    let synop_packed = args.u64(2).ok_or(-3)?;
    let hazard_hint_bps = args.u64(3).ok_or(-3)?;
    let obs_hash = args.bytes32(4).ok_or(-3)?;

    if !(HAZARD_MIN_BPS..=HAZARD_MAX_BPS).contains(&hazard_hint_bps) {
        return Err(ERR_INVALID_PARAMS);
    }

    // Legacy 5-arg entrypoint also routes 100% through the on-chain ERA5 Quantitative Model!
    let onchain_haz = apply_physical_slot_update(
        peril_id,
        caller,
        0,
        live_metric,
        synop_packed,
        0,
        obs_hash,
    )?;
    ret::write_u64_word(onchain_haz);
    Ok(())
}

/// Submits a forward-looking climate/geosphere regime-shift prior (`mu_delta_x100`, `sigma_scale_bps`,
/// `tail_lambda_bonus_bps`, `valid_until_block`, `source_kind`, `attestation_hash`) for a peril.
///
/// Plug-in ready for:
///  - `source_kind = 1`: Open Copernicus/ECMWF `SEAS5` 51-member seasonal ensemble (bonded panel reporters
///    or authorized regime providers)
///  - `source_kind = 2`: Authorized External Climate Ensemble feed (authorized provider)
///  - `source_kind = 3`: Institutional Cat-Model Syndicate feed (authorized provider)
///
/// Strictly separated from post-event `submitFinalMeasurement` / `finalizePeril` claim settlement!
fn handle_submit_regime_prior(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let mu_delta_x100 = args.u64(1).ok_or(-3)? as i64;
    let sigma_scale_raw = args.u64(2).ok_or(-3)?;
    let tail_bonus_raw = args.u64(3).ok_or(-3)?;
    let valid_until_block = args.u64(4).ok_or(-3)?;
    let req_source_kind = args.u64(5).ok_or(-3)?;
    let attestation_hash = args.bytes32(6).ok_or(-3)?;

    if !(1..=3).contains(&req_source_kind)
        || !(5_000..=25_000).contains(&sigma_scale_raw)
        || tail_bonus_raw > 4_500
    {
        return Err(ERR_INVALID_PARAMS);
    }

    let mut meta = load_peril_meta(&peril_id).ok_or(ERR_PERIL_NOT_FOUND)?;
    if meta.status != PERIL_STATUS_ACTIVE {
        return Err(ERR_PERIL_NOT_ACTIVE);
    }
    let current_block = context::block_number();
    if valid_until_block <= current_block {
        return Err(ERR_INVALID_PARAMS);
    }

    let auth_tier = storage::get_u64(regime_provider_key(&caller).as_slice());
    let is_panel_reporter =
        find_reporter_slot(&peril_id, meta.reporter_count, &caller).is_some();

    let eff_source_kind = if auth_tier > 0 {
        if req_source_kind == auth_tier || auth_tier >= 2 {
            req_source_kind as u8
        } else {
            auth_tier as u8
        }
    } else if is_panel_reporter && req_source_kind == 1 {
        1u8 // Bonded panel reporters can submit open ECMWF-SEAS5 seasonal ensemble anomalies!
    } else {
        return Err(ERR_UNAUTHORIZED_REGIME_PROVIDER);
    };

    let rec = RegimePriorRecord {
        source_kind: eff_source_kind,
        provider: caller,
        sigma_scale_bps: sigma_scale_raw as u32,
        tail_lambda_bonus_bps: tail_bonus_raw as u32,
        mu_delta_x100,
        updated_block: current_block,
        valid_until_block,
        attestation_hash,
    };
    save_regime_prior(&peril_id, &rec);

    let (q_out, _real_med, live_med, _syn) =
        evaluate_peril_actuarial_snapshot(&peril_id, &meta, current_block);
    let onchain_haz = q_out
        .wang_technical_bps
        .clamp(HAZARD_MIN_BPS, HAZARD_MAX_BPS);
    meta.current_hazard_bps = onchain_haz;
    meta.telemetry_seq = meta.telemetry_seq.saturating_add(1);
    meta.last_telemetry_block = current_block;
    append_history(&peril_id, &mut meta, current_block, live_med, onchain_haz);
    save_peril_meta(&peril_id, &meta);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(eff_source_kind as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&sigma_scale_raw.to_be_bytes());
    ev[16..24].copy_from_slice(&onchain_haz.to_be_bytes());
    events::emit(&[EV_REGIME_PRIOR_UPDATED, peril_id, addr_topic(&caller)], &ev);

    ret::write_u64_word(onchain_haz);
    Ok(())
}

fn handle_get_regime_prior(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let mut b = [0u8; REGIME_PRIOR_BYTES];
    let _ = storage::get_into(peril_regime_key(&peril_id).as_slice(), &mut b);
    ret::write_abi_bytes(&b);
    Ok(())
}

fn execute_finalization(peril_id: &[u8; 32], meta: &mut PerilMeta, current_block: u64) -> Result<(), i32> {
    let mut final_vals = [0i64; MAX_REPORTERS];
    let mut final_cnt = 0usize;
    let mut void_cnt = 0u8;
    let mut slots = [None; MAX_REPORTERS];

    for i in 0..meta.reporter_count {
        slots[i as usize] = load_slot(peril_id, i);
        if let Some(ref s) = slots[i as usize] {
            if s.voted_void == 1 {
                void_cnt += 1;
            } else if s.has_final == 1 {
                final_vals[final_cnt] = s.final_metric;
                final_cnt += 1;
            }
        }
    }

    if void_cnt >= meta.quorum_m {
        meta.status = PERIL_STATUS_FINALIZED;
        meta.is_void = 1;
        meta.final_payout_bps = 0;
        meta.finalized_block = current_block;
        for s in slots.iter().take(meta.reporter_count as usize).flatten() {
            let mut acct = load_reporter_acct(&s.identity);
            acct.active_locks = acct.active_locks.saturating_sub(1);
            acct.honest_resolved = acct.honest_resolved.saturating_add(1);
            save_reporter_acct(&s.identity, &acct);
        }
        save_peril_meta(peril_id, meta);
        return Ok(());
    }

    if (final_cnt as u8) < meta.quorum_m {
        return Err(ERR_QUORUM_NOT_MET);
    }

    let med_metric = median_i64(&mut final_vals[..final_cnt]);
    let payout_bps = compute_parametric_payout_bps(
        med_metric,
        meta.direction,
        meta.payout_mode,
        meta.attach_val,
        meta.exhaust_val,
    );

    // Slash any reporter who submitted a final measurement deviating > `max_deviation_x100` from BFT median!
    let slash_unit = meta.min_reporter_bond / 2;
    let mut slashed_pool = 0u64;
    let mut honest_indices = [0usize; MAX_REPORTERS];
    let mut honest_cnt = 0usize;

    for (i, slot_opt) in slots.iter_mut().enumerate().take(meta.reporter_count as usize) {
        if let Some(mut s) = *slot_opt {
            let mut acct = load_reporter_acct(&s.identity);
            acct.active_locks = acct.active_locks.saturating_sub(1);
            if s.has_final == 1 {
                let diff = (s.final_metric as i128 - med_metric as i128).unsigned_abs() as u64;
                if diff > meta.max_deviation_x100 {
                    let slash_amt = slash_unit.min(acct.staked_bond);
                    acct.staked_bond -= slash_amt;
                    acct.slashed_count = acct.slashed_count.saturating_add(1);
                    slashed_pool = slashed_pool.saturating_add(slash_amt);
                    s.slashed = 1;
                    save_slot(peril_id, i as u8, &s);
                } else {
                    acct.honest_resolved = acct.honest_resolved.saturating_add(1);
                    honest_indices[honest_cnt] = i;
                    honest_cnt += 1;
                }
            }
            save_reporter_acct(&s.identity, &acct);
            *slot_opt = Some(s);
        }
    }

    if slashed_pool > 0 && honest_cnt > 0 {
        let per_honest = slashed_pool / (honest_cnt as u64);
        let rem = slashed_pool % (honest_cnt as u64);
        for (k, &idx) in honest_indices.iter().take(honest_cnt).enumerate() {
            if let Some(ref s) = slots[idx] {
                let mut acct = load_reporter_acct(&s.identity);
                let bonus = per_honest + if k == 0 { rem } else { 0 };
                acct.staked_bond = acct.staked_bond.saturating_add(bonus);
                save_reporter_acct(&s.identity, &acct);
            }
        }
    }

    meta.status = PERIL_STATUS_FINALIZED;
    meta.is_void = 0;
    meta.final_metric_val = med_metric;
    meta.final_payout_bps = payout_bps;
    meta.current_hazard_bps = payout_bps;
    meta.median_live_metric = med_metric;
    meta.finalized_block = current_block;
    append_history(peril_id, meta, current_block, med_metric, payout_bps);
    save_peril_meta(peril_id, meta);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(med_metric as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&payout_bps.to_be_bytes());
    ev[16..24].copy_from_slice(&slashed_pool.to_be_bytes());
    events::emit(&[EV_PERIL_FINALIZED, *peril_id], &ev);

    Ok(())
}

fn check_quorum_transition(peril_id: &[u8; 32], meta: &mut PerilMeta, current_block: u64) -> Result<(), i32> {
    let mut final_cnt = 0u8;
    let mut void_cnt = 0u8;
    for i in 0..meta.reporter_count {
        if let Some(s) = load_slot(peril_id, i) {
            if s.voted_void == 1 {
                void_cnt += 1;
            } else if s.has_final == 1 {
                final_cnt += 1;
            }
        }
    }
    let best = final_cnt.max(void_cnt);
    if best == meta.reporter_count || (best >= meta.quorum_m && meta.challenge_blocks == 0) {
        return execute_finalization(peril_id, meta, current_block);
    }
    if best >= meta.quorum_m && meta.status == PERIL_STATUS_ACTIVE {
        meta.status = PERIL_STATUS_QUORUM_REACHED;
        meta.quorum_block = current_block;
    }
    save_peril_meta(peril_id, meta);
    Ok(())
}

fn handle_submit_final_measurement(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let final_metric = args.u64(1).ok_or(-3)? as i64;
    let attestation_hash = args.bytes32(2).ok_or(-3)?;

    let mut meta = load_peril_meta(&peril_id).ok_or(ERR_PERIL_NOT_FOUND)?;
    if meta.status == PERIL_STATUS_FINALIZED {
        return Err(ERR_PERIL_NOT_ACTIVE);
    }
    let current_block = context::block_number();
    if current_block < meta.coverage_end_block {
        return Err(ERR_TOO_EARLY_TO_RESOLVE);
    }

    let (slot_idx, mut slot) =
        find_reporter_slot(&peril_id, meta.reporter_count, &caller).ok_or(ERR_NOT_PANEL_REPORTER)?;
    slot.has_final = 1;
    slot.voted_void = 0;
    slot.final_metric = final_metric;
    slot.live_metric = final_metric;
    slot.obs_hash = attestation_hash;
    save_slot(&peril_id, slot_idx, &slot);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(final_metric as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&current_block.to_be_bytes());
    events::emit(&[EV_MEASUREMENT_SUBMITTED, peril_id, addr_topic(&caller)], &ev);

    check_quorum_transition(&peril_id, &mut meta, current_block)?;
    ret::write_u64_word(meta.status as u64);
    Ok(())
}

fn handle_submit_void_vote(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let attestation_hash = args.bytes32(1).ok_or(-3)?;

    let mut meta = load_peril_meta(&peril_id).ok_or(ERR_PERIL_NOT_FOUND)?;
    if meta.status == PERIL_STATUS_FINALIZED {
        return Err(ERR_PERIL_NOT_ACTIVE);
    }
    let current_block = context::block_number();
    if current_block < meta.coverage_end_block {
        return Err(ERR_TOO_EARLY_TO_RESOLVE);
    }
    let (slot_idx, mut slot) =
        find_reporter_slot(&peril_id, meta.reporter_count, &caller).ok_or(ERR_NOT_PANEL_REPORTER)?;
    slot.voted_void = 1;
    slot.has_final = 0;
    slot.obs_hash = attestation_hash;
    save_slot(&peril_id, slot_idx, &slot);

    check_quorum_transition(&peril_id, &mut meta, current_block)?;
    ret::write_u64_word(meta.status as u64);
    Ok(())
}

fn handle_finalize_peril(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let mut meta = load_peril_meta(&peril_id).ok_or(ERR_PERIL_NOT_FOUND)?;
    if meta.status == PERIL_STATUS_FINALIZED {
        ret::write_u64_word(meta.final_payout_bps);
        return Ok(());
    }
    let current_block = context::block_number();
    if current_block < meta.coverage_end_block {
        return Err(ERR_TOO_EARLY_TO_RESOLVE);
    }
    if meta.status != PERIL_STATUS_QUORUM_REACHED {
        return Err(ERR_QUORUM_NOT_MET);
    }
    if current_block < meta.quorum_block.saturating_add(meta.challenge_blocks) {
        return Err(ERR_CHALLENGE_WINDOW_OPEN);
    }
    execute_finalization(&peril_id, &mut meta, current_block)?;
    ret::write_u64_word(meta.final_payout_bps);
    Ok(())
}

fn handle_get_live_actuarial_pricing(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let mut out = [0u8; ACTUARIAL_PRICING_BYTES];
    let Some(meta) = load_peril_meta(&peril_id) else {
        ret::write_abi_bytes(&out);
        return Ok(());
    };
    let current_block = context::block_number();
    let (q_out, realized_med, _live_med, _syn) =
        evaluate_peril_actuarial_snapshot(&peril_id, &meta, current_block);

    let (pure_bps, wang_bps, floor_bps, rem_bps) = if meta.status == PERIL_STATUS_FINALIZED {
        (
            meta.final_payout_bps,
            meta.final_payout_bps,
            meta.final_payout_bps,
            0u16,
        )
    } else {
        (
            q_out.pure_loss_bps,
            q_out.wang_technical_bps,
            q_out.locked_floor_bps,
            q_out.rem_horizon_bps,
        )
    };

    out[0] = 1;
    out[1] = q_out.regime_id;
    out[2..4].copy_from_slice(&q_out.doy.to_be_bytes());
    out[4..6].copy_from_slice(&rem_bps.to_be_bytes());
    out[6] = meta.metric_kind;
    out[7] = meta.status;
    out[8..16].copy_from_slice(&pure_bps.to_be_bytes());
    out[16..24].copy_from_slice(&wang_bps.to_be_bytes());
    out[24..32].copy_from_slice(&floor_bps.to_be_bytes());
    out[32..40].copy_from_slice(&(q_out.clim_prior_mean_x100 as u64).to_be_bytes());
    out[40..48].copy_from_slice(&q_out.clim_prior_sig_x100.to_be_bytes());
    out[48..56].copy_from_slice(&(q_out.nwp_median_rem_x100 as u64).to_be_bytes());
    out[56..64].copy_from_slice(&q_out.ensemble_spread_x100.to_be_bytes());
    out[64..72].copy_from_slice(&q_out.effective_sigma_x100.to_be_bytes());
    out[72..80].copy_from_slice(&q_out.synop_amp_bps.to_be_bytes());
    out[80..88].copy_from_slice(&(realized_med as u64).to_be_bytes());
    out[88..96].copy_from_slice(&meta.telemetry_seq.to_be_bytes());

    // v2.0 Multi-Peril & External Forward-Regime Prior Extension (`96..128`):
    let reg_rec = load_regime_prior(&peril_id);
    out[96] = q_out.regime_source_kind;
    out[97] = q_out.peril_domain;
    out[98..100].copy_from_slice(&q_out.regime_sigma_scale_bps.to_be_bytes());
    out[100..102].copy_from_slice(&q_out.regime_tail_bonus_bps.to_be_bytes());
    out[102..104].copy_from_slice(&q_out.window_days.to_be_bytes());
    out[104..112].copy_from_slice(&(q_out.regime_mu_delta_x100 as u64).to_be_bytes());
    out[112..120].copy_from_slice(&reg_rec.valid_until_block.to_be_bytes());
    out[120..128].copy_from_slice(&q_out.annual_exceedance_bps.to_be_bytes());

    ret::write_abi_bytes(&out);
    Ok(())
}

fn handle_qmodel_weights_hash(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_word(&qmodel::QMODEL_WEIGHTS_HASH);
    Ok(())
}

fn handle_get_peril_verification(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let meta = load_peril_meta(&peril_id);
    let mut ver = [0u8; VERIFICATION_BYTES];
    encode_verification_bytes(&peril_id, meta.as_ref(), &mut ver);
    ret::write_abi_bytes(&ver);
    Ok(())
}

fn handle_get_peril_details(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let Some(meta) = load_peril_meta(&peril_id) else {
        ret::write_abi_bytes(&[]);
        return Ok(());
    };

    let mut str_buf = [0u8; 6 + MAX_TITLE_LEN + MAX_REGION_LEN + MAX_SOURCE_LEN];
    let str_n = storage::get_into(peril_strings_key(&peril_id).as_slice(), &mut str_buf)
        .unwrap_or(6)
        .max(6);

    let mut hist_pts = [(0u64, 0i64, 0u64); HISTORY_RING_CAP];
    let hist_cnt = read_ordered_history(&peril_id, meta.history_total, &mut hist_pts);

    with_view_buf(|out| {
        let mut ver = [0u8; VERIFICATION_BYTES];
        encode_verification_bytes(&peril_id, Some(&meta), &mut ver);
        out[0..VERIFICATION_BYTES].copy_from_slice(&ver);
        let mut pos = VERIFICATION_BYTES;

        out[pos..pos + 20].copy_from_slice(&meta.creator);
        pos += 20;
        out[pos..pos + 2].copy_from_slice(&(hist_cnt as u16).to_be_bytes());
        pos += 2;

        out[pos..pos + str_n].copy_from_slice(&str_buf[..str_n]);
        pos += str_n;

        for i in 0..meta.reporter_count {
            let mut sb = [0u8; REPORTER_SLOT_BYTES];
            let _ = storage::get_into(peril_slot_key(&peril_id, i).as_slice(), &mut sb);
            out[pos..pos + REPORTER_SLOT_BYTES].copy_from_slice(&sb);
            pos += REPORTER_SLOT_BYTES;
        }

        for &(blk, met, haz) in hist_pts.iter().take(hist_cnt) {
            out[pos..pos + 8].copy_from_slice(&blk.to_be_bytes());
            out[pos + 8..pos + 16].copy_from_slice(&(met as u64).to_be_bytes());
            out[pos + 16..pos + 24].copy_from_slice(&haz.to_be_bytes());
            pos += 24;
        }

        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_get_perils_slice(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).unwrap_or(0);
    let limit = args.u64(1).unwrap_or(16).min(MAX_SLICE_LIMIT);
    let total = storage::get_u64(KEY_PERIL_COUNT);

    with_view_buf(|out| {
        out[0..8].copy_from_slice(&total.to_be_bytes());
        let mut pos = 16usize;
        let mut returned = 0u64;
        let mut idx = offset;

        while idx < total && returned < limit && pos + 360 < out.len() {
            let mut pid = [0u8; 32];
            if storage::get_into(peril_idx_key(idx).as_slice(), &mut pid) == Some(32) {
                if let Some(meta) = load_peril_meta(&pid) {
                    out[pos..pos + 32].copy_from_slice(&pid);
                    pos += 32;
                    let mut ver = [0u8; VERIFICATION_BYTES];
                    encode_verification_bytes(&pid, Some(&meta), &mut ver);
                    out[pos..pos + VERIFICATION_BYTES].copy_from_slice(&ver);
                    pos += VERIFICATION_BYTES;

                    let mut str_buf = [0u8; 6 + MAX_TITLE_LEN + MAX_REGION_LEN + MAX_SOURCE_LEN];
                    let sn =
                        storage::get_into(peril_strings_key(&pid).as_slice(), &mut str_buf)
                            .unwrap_or(6);
                    if sn >= 6 {
                        let t_len = u16::from_be_bytes([str_buf[0], str_buf[1]]) as usize;
                        let r_len = u16::from_be_bytes([str_buf[2], str_buf[3]]) as usize;
                        let safe_t = t_len.min(MAX_TITLE_LEN).min(sn.saturating_sub(6));
                        let safe_r = r_len
                            .min(MAX_REGION_LEN)
                            .min(sn.saturating_sub(6 + safe_t));
                        out[pos..pos + 2].copy_from_slice(&(safe_t as u16).to_be_bytes());
                        out[pos + 2..pos + 4].copy_from_slice(&(safe_r as u16).to_be_bytes());
                        pos += 4;
                        out[pos..pos + safe_t].copy_from_slice(&str_buf[6..6 + safe_t]);
                        pos += safe_t;
                        out[pos..pos + safe_r]
                            .copy_from_slice(&str_buf[6 + safe_t..6 + safe_t + safe_r]);
                        pos += safe_r;
                    } else {
                        out[pos..pos + 4].copy_from_slice(&[0, 0, 0, 0]);
                        pos += 4;
                    }
                    returned += 1;
                }
            }
            idx += 1;
        }
        out[8..16].copy_from_slice(&returned.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_peril_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_PERIL_COUNT));
    Ok(())
}

fn handle_total_staked_bonds(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_TOTAL_STAKED));
    Ok(())
}

fn handle_identity_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_bond_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BOND_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_bond_escrow_identity(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BOND_ESCROW).unwrap_or([0u8; 20]));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::keccak::keccak256;
    use hps_sdk::mock;

    const REG_ADDR: [u8; 20] = [0x11; 20];
    const BOND_LEDGER: [u8; 20] = [0x22; 20];
    const ESCROW_ID: [u8; 20] = [0x33; 20];
    const ORACLE_ADDR: [u8; 20] = [0x44; 20];

    const REP_ECMWF: [u8; 20] = [0x51; 20];
    const REP_GFS: [u8; 20] = [0x52; 20];
    const REP_ICON: [u8; 20] = [0x53; 20];
    const OUTSIDER: [u8; 20] = [0x99; 20];

    fn mock_registry(cd: &[u8]) -> i32 {
        if cd.len() >= 36 && cd[0..4] == selector("isValidIdentity(address)") {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&cd[16..36]);
            let valid = matches!(addr, ESCROW_ID | REP_ECMWF | REP_GFS | REP_ICON | OUTSIDER);
            ret::write_bool(valid);
            return 32;
        }
        -1
    }

    fn mock_ledger(cd: &[u8]) -> i32 {
        if cd.len() >= 100 && cd[0..4] == selector("dexTransfer(address,address,uint64)") {
            let mut from = [0u8; 20];
            let mut to = [0u8; 20];
            from.copy_from_slice(&cd[16..36]);
            to.copy_from_slice(&cd[48..68]);
            let amt = read_u64(cd, 92);
            let fk = KeyBuilder::<32>::new().push(b"bal:").push(&from);
            let tk = KeyBuilder::<32>::new().push(b"bal:").push(&to);
            let fb = storage::get_u64(fk.as_slice());
            if fb < amt {
                return -20;
            }
            storage::set_u64(fk.as_slice(), fb - amt);
            storage::set_u64(tk.as_slice(), storage::get_u64(tk.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 36 && cd[0..4] == selector("balanceOf(address)") {
            let mut who = [0u8; 20];
            who.copy_from_slice(&cd[16..36]);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            ret::write_u64_word(storage::get_u64(k.as_slice()));
            return 32;
        }
        if cd.len() >= 68 && cd[0..4] == selector("mint(address,uint64)") {
            let mut who = [0u8; 20];
            who.copy_from_slice(&cd[16..36]);
            let amt = read_u64(cd, 60);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            storage::set_u64(k.as_slice(), storage::get_u64(k.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        -1
    }

    fn set_bal(who: [u8; 20], amt: u64) {
        let cd = CallEncoder::<96>::new(selector("mint(address,uint64)"))
            .push_address(&who)
            .push_u64(amt);
        mock::transact_as(who, BOND_LEDGER, cd.as_slice()).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn build_register_peril_cd(
        peril_id: [u8; 32],
        metric: u8,
        direction: u8,
        payout_mode: u8,
        quorum_m: u8,
        attach_val: i64,
        exhaust_val: i64,
        cutoff_blk: u64,
        end_blk: u64,
        init_haz_bps: u64,
        min_bond: u64,
        challenge_blks: u64,
        max_dev: u64,
        reps: &[[u8; 20]],
    ) -> Vec<u8> {
        let title = b"Singapore Changi 72h Monsoon Flood Cover";
        let region = b"SG-CHANGI";
        let src = b"Open-Meteo Multi-Agency (ECMWF/GFS/ICON)";
        let mut packed_reps = Vec::with_capacity(reps.len() * 20);
        for r in reps {
            packed_reps.extend_from_slice(r);
        }
        let coords = ((1_364_400i32 as u32 as u64) << 32) | (103_991_500i32 as u32 as u64);
        let rules = ((metric as u64) << 24)
            | ((direction as u64) << 16)
            | ((payout_mode as u64) << 8)
            | (quorum_m as u64);

        // 15 head words = 480 bytes
        let off_title = 480u64;
        let off_region = off_title + 32 + (title.len() as u64).div_ceil(32) * 32;
        let off_src = off_region + 32 + (region.len() as u64).div_ceil(32) * 32;
        let off_reps = off_src + 32 + (src.len() as u64).div_ceil(32) * 32;

        let enc = CallEncoder::<1536>::new(selector(
            "registerPeril(bytes32,string,string,string,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,bytes)",
        ))
        .push_bytes32(&peril_id)
        .push_u64(off_title)
        .push_u64(off_region)
        .push_u64(off_src)
        .push_u64(coords)
        .push_u64(rules)
        .push_u64(attach_val as u64)
        .push_u64(exhaust_val as u64)
        .push_u64(cutoff_blk)
        .push_u64(end_blk)
        .push_u64(init_haz_bps)
        .push_u64(min_bond)
        .push_u64(challenge_blks)
        .push_u64(max_dev)
        .push_u64(off_reps)
        .push_dynamic_bytes_tail(title)
        .push_dynamic_bytes_tail(region)
        .push_dynamic_bytes_tail(src)
        .push_dynamic_bytes_tail(&packed_reps);
        enc.as_slice().to_vec()
    }

    #[test]
    fn test_parametric_payout_curves_binary_and_linear_ramp() {
        // Upper Linear Ramp: 80.00 mm (8000) -> 160.00 mm (16000)
        assert_eq!(
            compute_parametric_payout_bps(7_999, DIR_GTE_UPPER, PAYOUT_LINEAR_RAMP, 8_000, 16_000),
            0
        );
        assert_eq!(
            compute_parametric_payout_bps(12_000, DIR_GTE_UPPER, PAYOUT_LINEAR_RAMP, 8_000, 16_000),
            5_000
        );
        assert_eq!(
            compute_parametric_payout_bps(12_200, DIR_GTE_UPPER, PAYOUT_LINEAR_RAMP, 8_000, 16_000),
            5_250
        );
        assert_eq!(
            compute_parametric_payout_bps(18_500, DIR_GTE_UPPER, PAYOUT_LINEAR_RAMP, 8_000, 16_000),
            10_000
        );

        // Lower Linear Ramp (Drought): <= 50.00 mm (5000) attachment -> <= 10.00 mm (1000) exhaustion
        assert_eq!(
            compute_parametric_payout_bps(5_500, DIR_LTE_LOWER, PAYOUT_LINEAR_RAMP, 5_000, 1_000),
            0
        );
        assert_eq!(
            compute_parametric_payout_bps(3_000, DIR_LTE_LOWER, PAYOUT_LINEAR_RAMP, 5_000, 1_000),
            5_000
        );
        assert_eq!(
            compute_parametric_payout_bps(800, DIR_LTE_LOWER, PAYOUT_LINEAR_RAMP, 5_000, 1_000),
            10_000
        );

        // Sub-Zero Frost Binary Cliff: <= -4.00°C (-400)
        assert_eq!(
            compute_parametric_payout_bps(-350, DIR_LTE_LOWER, PAYOUT_BINARY_CLIFF, -400, -400),
            0
        );
        assert_eq!(
            compute_parametric_payout_bps(-620, DIR_LTE_LOWER, PAYOUT_BINARY_CLIFF, -400, -400),
            10_000
        );
    }

    #[test]
    fn test_multi_agency_telemetry_bft_median_and_outlier_slashing() {
        mock::reset();
        mock::set_self_address(ORACLE_ADDR);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(BOND_LEDGER, mock_ledger);
        mock::register_hps(ORACLE_ADDR, dispatch_calldata);

        set_bal(ESCROW_ID, 50_000_000);
        set_bal(REP_ECMWF, 3_000_000);
        set_bal(REP_GFS, 3_000_000);
        set_bal(REP_ICON, 3_000_000);

        mock::set_block_number(10);
        let init_cd = CallEncoder::<128>::new(selector("initialize(address,address,address)"))
            .push_address(&REG_ADDR)
            .push_address(&BOND_LEDGER)
            .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, ORACLE_ADDR, init_cd.as_slice()).unwrap();

        for r in [REP_ECMWF, REP_GFS, REP_ICON] {
            let st_cd =
                CallEncoder::<64>::new(selector("stakeReporterBond(uint64)")).push_u64(2_000_000);
            mock::transact_as(r, ORACLE_ADDR, st_cd.as_slice()).unwrap();
        }

        let pid = keccak256(b"SG_CHANGI_MONSOON_RAMP_80_160MM");

        // Register 2-of-3 Linear Ramp Peril: 80.00mm -> 160.00mm, initial hazard 12.00% (1200 bps), max_dev 15.00mm (1500)
        let reg_cd = build_register_peril_cd(
            pid,
            METRIC_RAINFALL_MM,
            DIR_GTE_UPPER,
            PAYOUT_LINEAR_RAMP,
            2,
            8_000,
            16_000,
            22,
            25,
            1_200,
            2_000_000,
            2,
            1_500,
            &[REP_ECMWF, REP_GFS, REP_ICON],
        );
        mock::transact_as(REP_ECMWF, ORACLE_ADDR, &reg_cd).unwrap();

        // Read initial ERA5 Climatological Baseline Wang rate at block 14 before any NWP submission
        mock::set_block_number(14);
        let init_ver = mock::transact_as(
            OUTSIDER,
            ORACLE_ADDR,
            CallEncoder::<64>::new(selector("getPerilVerification(bytes32)"))
                .push_bytes32(&pid)
                .as_slice(),
        )
        .unwrap();
        let baseline_era5_haz = read_u64(&init_ver[64..64 + VERIFICATION_BYTES], 8);

        // Block 14: Rogue REP_ICON tries to spike rainfall to 300mm (30_000) with 960.0 hPa hurricane pressure;
        // because 2 of 3 slots hold the ERA5 Climatological Prior, BFT median & MAD spread are 100% immune!
        let rogue_synop = ((278u64) << 48) | ((3000u64) << 32) | ((900u64) << 16) | 9600u64;
        let t_rogue = CallEncoder::<224>::new(selector(
            "submitPhysicalTelemetry(bytes32,uint64,uint64,uint64,uint64,bytes32)",
        ))
        .push_bytes32(&pid)
        .push_u64(15_000)
        .push_u64(30_000)
        .push_u64(rogue_synop)
        .push_u64(330)
        .push_bytes32(&[0xEE; 32]);
        let r1 = mock::transact_as(REP_ICON, ORACLE_ADDR, t_rogue.as_slice()).unwrap();
        let after_rogue_haz = read_u64(&r1, 24);
        assert!(
            after_rogue_haz.abs_diff(baseline_era5_haz) <= 50,
            "1 rogue reporter must not skew ERA5 BFT actuarial rate: baseline={baseline_era5_haz}, got={after_rogue_haz}"
        );

        // Block 16: Honest REP_ECMWF & REP_GFS report 92.00mm realized + 32.00mm remaining forecast -> locked floor > 15% & hazard jumps!
        mock::set_block_number(16);
        let honest_synop = ((285u64) << 48) | ((920u64) << 32) | ((380u64) << 16) | 10040u64;
        for (rep, rem_f, tag) in [(REP_ECMWF, 3_200u64, 0xAAu8), (REP_GFS, 3_500u64, 0xBBu8)] {
            let t_honest = CallEncoder::<224>::new(selector(
                "submitPhysicalTelemetry(bytes32,uint64,uint64,uint64,uint64,bytes32)",
            ))
            .push_bytes32(&pid)
            .push_u64(9_200)
            .push_u64(rem_f)
            .push_u64(honest_synop)
            .push_u64(330)
            .push_bytes32(&[tag; 32]);
            let r2 = mock::transact_as(rep, ORACLE_ADDR, t_honest.as_slice()).unwrap();
            assert!(read_u64(&r2, 24) >= 5_000);
        }

        // Verify `qmodelWeightsHash()` and `getLiveActuarialPricing(bytes32)`
        let h_raw = mock::transact_as(
            OUTSIDER,
            ORACLE_ADDR,
            CallEncoder::<32>::new(selector("qmodelWeightsHash()")).as_slice(),
        )
        .unwrap();
        assert_eq!(&h_raw[0..32], &qmodel::QMODEL_WEIGHTS_HASH);

        let ap_raw = mock::transact_as(
            OUTSIDER,
            ORACLE_ADDR,
            CallEncoder::<64>::new(selector("getLiveActuarialPricing(bytes32)"))
                .push_bytes32(&pid)
                .as_slice(),
        )
        .unwrap();
        let ap = &ap_raw[64..64 + ACTUARIAL_PRICING_BYTES];
        assert_eq!(ap[0], 1);
        assert_eq!(ap[1], 0); // Regime 0: EQ_MARITIME_CONVECTIVE (Singapore)
        let pure_bps = read_u64(ap, 8);
        let wang_bps = read_u64(ap, 16);
        let floor_bps = read_u64(ap, 24);
        assert_eq!(floor_bps, 1_500); // (92.00 - 80.00) / (160.00 - 80.00) = 15.00% locked floor!
        assert!(wang_bps >= pure_bps && pure_bps >= floor_bps);

        // Block 26 (>= coverage_end_block = 25):
        // ECMWF reports 120.00 mm (12000), GFS reports 124.00 mm (12400), Rogue ICON reports 350.00 mm (35000)!
        mock::set_block_number(26);
        let m_ecmwf = CallEncoder::<128>::new(selector(
            "submitFinalMeasurement(bytes32,uint64,bytes32)",
        ))
        .push_bytes32(&pid)
        .push_u64(12_000)
        .push_bytes32(&[0x01; 32]);
        let m_gfs = CallEncoder::<128>::new(selector(
            "submitFinalMeasurement(bytes32,uint64,bytes32)",
        ))
        .push_bytes32(&pid)
        .push_u64(12_400)
        .push_bytes32(&[0x02; 32]);
        let m_rogue = CallEncoder::<128>::new(selector(
            "submitFinalMeasurement(bytes32,uint64,bytes32)",
        ))
        .push_bytes32(&pid)
        .push_u64(35_000)
        .push_bytes32(&[0x03; 32]);

        mock::transact_as(REP_ECMWF, ORACLE_ADDR, m_ecmwf.as_slice()).unwrap();
        mock::transact_as(REP_GFS, ORACLE_ADDR, m_gfs.as_slice()).unwrap();
        // 3rd submission completes 3-of-3 N-of-N consensus -> auto-finalizes immediately!
        mock::transact_as(REP_ICON, ORACLE_ADDR, m_rogue.as_slice()).unwrap();

        // Median of [12000, 12400, 35000] == 12400 (124.00 mm)
        // Linear ramp payout = (12400 - 8000) * 10000 / (16000 - 8000) = 4400 * 10000 / 8000 = 5,500 bps (55.00%)!
        let ver_cd =
            CallEncoder::<64>::new(selector("getPerilVerification(bytes32)")).push_bytes32(&pid);
        let ver_raw = mock::transact_as(OUTSIDER, ORACLE_ADDR, ver_cd.as_slice()).unwrap();
        let ver = &ver_raw[64..64 + VERIFICATION_BYTES];
        assert_eq!(ver[1], PERIL_STATUS_FINALIZED);
        assert_eq!(read_i64(ver, 80), 12_400);
        assert_eq!(read_u64(ver, 88), 5_500);

        // Rogue ICON deviated by |35000 - 12400| = 22600 > max_dev 1500 -> slashed 1_000_000, split +500_000 each to ECMWF & GFS!
        assert_eq!(load_reporter_acct(&REP_ICON).staked_bond, 1_000_000);
        assert_eq!(load_reporter_acct(&REP_ICON).slashed_count, 1);
        assert_eq!(load_reporter_acct(&REP_ECMWF).staked_bond, 2_500_000);
        assert_eq!(load_reporter_acct(&REP_GFS).staked_bond, 2_500_000);
    }

    #[test]
    fn test_qmodel_ensemble_ambiguity_barometric_amplification_and_horizon_decay() {
        // Tokyo Bay coordinates (Regime 3: EAST_ASIA_TYPHOON_COAST)
        let tokyo_coords = ((35_549_400i32 as u32 as u64) << 32) | (139_779_800i32 as u32 as u64);
        assert_eq!(qmodel::classify_regime(35_549_400, 139_779_800), 3);

        // 1. Tight 5-agency consensus around 58.0 km/h vs Wide 5-agency disagreement [42, 48, 58, 72, 84] km/h
        //    on a >= 65.0 km/h Binary Cliff Typhoon Gust policy:
        let tight_ens = [5_750, 5_780, 5_800, 5_820, 5_850];
        let wide_ens = [4_200, 4_800, 5_800, 7_200, 8_400];
        let calm_synop = ((260u64) << 48) | ((50u64) << 32) | ((580u64) << 16) | 10_140u64; // 1014.0 hPa
        let drop_synop = ((260u64) << 48) | ((250u64) << 32) | ((580u64) << 16) | 9_880u64; // 988.0 hPa

        let q_tight = qmodel::evaluate_onchain_actuarial_model(
            tokyo_coords,
            METRIC_WIND_GUST_KMH,
            DIR_GTE_UPPER,
            PAYOUT_BINARY_CLIFF,
            6_500,
            6_500,
            1_000,
            65_800,
            1_000,
            0,
            &tight_ens,
            calm_synop,
            245, // early September peak typhoon season
        );
        let q_wide = qmodel::evaluate_onchain_actuarial_model(
            tokyo_coords,
            METRIC_WIND_GUST_KMH,
            DIR_GTE_UPPER,
            PAYOUT_BINARY_CLIFF,
            6_500,
            6_500,
            1_000,
            65_800,
            1_000,
            0,
            &wide_ens,
            calm_synop,
            245,
        );
        assert!(
            q_wide.ensemble_spread_x100 > q_tight.ensemble_spread_x100 + 1_000,
            "Wide ensemble must raise MAD spread: wide={} vs tight={}",
            q_wide.ensemble_spread_x100,
            q_tight.ensemble_spread_x100
        );
        assert!(
            q_wide.wang_technical_bps > q_tight.wang_technical_bps + 800,
            "Ensemble disagreement must widen tail probability & Wang ambiguity rate: wide={} vs tight={}",
            q_wide.wang_technical_bps,
            q_tight.wang_technical_bps
        );

        // 2. Central barometric pressure drop (988.0 hPa vs 1014.0 hPa) amplifies Typhoon Gust sigma & Wang rate!
        let q_drop = qmodel::evaluate_onchain_actuarial_model(
            tokyo_coords,
            METRIC_WIND_GUST_KMH,
            DIR_GTE_UPPER,
            PAYOUT_BINARY_CLIFF,
            6_500,
            6_500,
            1_000,
            65_800,
            1_000,
            0,
            &tight_ens,
            drop_synop,
            245,
        );
        assert!(q_drop.synop_amp_bps > 12_500);
        assert!(q_drop.effective_sigma_x100 > q_tight.effective_sigma_x100);
        assert!(q_drop.wang_technical_bps > q_tight.wang_technical_bps);

        // 3. Per-block horizon decay: near expiry (`current_block = 64_500`), forecast sigma shrinks vs `block = 1_000`
        let q_late = qmodel::evaluate_onchain_actuarial_model(
            tokyo_coords,
            METRIC_WIND_GUST_KMH,
            DIR_GTE_UPPER,
            PAYOUT_BINARY_CLIFF,
            6_500,
            6_500,
            1_000,
            65_800,
            64_500,
            4_500,
            &tight_ens,
            calm_synop,
            245,
        );
        assert!(q_late.effective_sigma_x100 < q_tight.effective_sigma_x100);
    }

    #[test]
    fn test_natural_disasters_seismic_etas_flood_wildfire_and_regime_prior_hooks() {
        // 1. Seismic Gutenberg-Richter + ETAS Foreshock Clustering (`METRIC_SEISMIC_MAG_MW = 7`):
        //    Compare 180-day M >= 6.00 -> 7.50 Earthquake Cat Bond in Tokyo Sagami Trench vs Stable Craton (London)
        let tokyo_eq = ((35_680_000i32 as u32 as u64) << 32) | (139_760_000i32 as u32 as u64);
        let london_craton = ((51_500_000i32 as u32 as u64) << 32) | ((-120_000i32 as u32) as u64);
        assert_eq!(qmodel::classify_tectonic_province(35_680_000, 139_760_000), 0);
        assert_eq!(qmodel::classify_tectonic_province(51_500_000, -120_000), 7);

        let fdsn_bg = [460, 470, 475, 480, 485];
        let quiet_seismic_synop = (1u64 << 48) | (420u64 << 32) | (450u64 << 16) | 280u64;
        // Shallow M 5.60 foreshock swarm (9 events in 7d, 14.0 km depth, 55 km from Tokyo Bay)
        let swarm_seismic_synop = (9u64 << 48) | (560u64 << 32) | (140u64 << 16) | 55u64;

        let q_tokyo_quiet = qmodel::evaluate_onchain_actuarial_model(
            tokyo_eq,
            METRIC_SEISMIC_MAG_MW,
            DIR_GTE_UPPER,
            PAYOUT_LINEAR_RAMP,
            600, // M 6.00 attachment
            750, // M 7.50 exhaustion
            1_000,
            1_000 + 3_888_000, // 180-day Cat Bond
            1_000,
            0,
            &fdsn_bg,
            quiet_seismic_synop,
            180,
        );
        let q_craton = qmodel::evaluate_onchain_actuarial_model(
            london_craton,
            METRIC_SEISMIC_MAG_MW,
            DIR_GTE_UPPER,
            PAYOUT_LINEAR_RAMP,
            600,
            750,
            1_000,
            1_000 + 3_888_000,
            1_000,
            0,
            &[310, 320, 320],
            0,
            180,
        );
        assert_eq!(q_tokyo_quiet.peril_domain, qmodel::DOMAIN_SEISMIC_FAULT);
        assert!(
            q_tokyo_quiet.wang_technical_bps > q_craton.wang_technical_bps + 800,
            "Tokyo Sagami megathrust must price substantially above stable craton: tokyo={} vs craton={}",
            q_tokyo_quiet.wang_technical_bps,
            q_craton.wang_technical_bps
        );

        let q_tokyo_swarm = qmodel::evaluate_onchain_actuarial_model(
            tokyo_eq,
            METRIC_SEISMIC_MAG_MW,
            DIR_GTE_UPPER,
            PAYOUT_LINEAR_RAMP,
            600,
            750,
            1_000,
            1_000 + 3_888_000,
            1_000,
            0,
            &[555, 560, 560, 562, 565],
            swarm_seismic_synop,
            180,
        );
        assert!(q_tokyo_swarm.synop_amp_bps >= 18_000);
        assert!(
            q_tokyo_swarm.wang_technical_bps > q_tokyo_quiet.wang_technical_bps + 400,
            "ETAS shallow foreshock swarm must amplify earthquake Cat-Bond rate: swarm={} vs quiet={}",
            q_tokyo_swarm.wang_technical_bps,
            q_tokyo_quiet.wang_technical_bps
        );

        // 2. Riverine Flood (`METRIC_RIVER_DISCHARGE_CMS = 8`) & Wildfire (`METRIC_WILDFIRE_FWI = 9`)
        let nola_coords = ((29_951_100i32 as u32 as u64) << 32) | ((-90_071_500i32 as u32) as u64);
        let q_flood = qmodel::evaluate_onchain_actuarial_model(
            nola_coords,
            METRIC_RIVER_DISCHARGE_CMS,
            DIR_GTE_UPPER,
            PAYOUT_LINEAR_RAMP,
            2_200_000, // 22,000.00 m³/s
            3_400_000, // 34,000.00 m³/s
            1_000,
            65_800,
            1_000,
            1_850_000,
            &[2_350_000, 2_480_000, 2_560_000, 2_690_000, 2_820_000],
            (220u64 << 48) | (850u64 << 32) | (320u64 << 16) | 10_080u64,
            115, // Spring snowmelt crest
        );
        assert_eq!(q_flood.peril_domain, qmodel::DOMAIN_RIVER_FLOOD);
        assert!(q_flood.wang_technical_bps > 1_500);

        // 3. External Forward-Regime Prior Contract Flow (`ECMWF-SEAS5` + Authorized Institutional Ensemble)
        mock::reset();
        mock::set_self_address(ORACLE_ADDR);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(BOND_LEDGER, mock_ledger);
        mock::register_hps(ORACLE_ADDR, dispatch_calldata);

        set_bal(ESCROW_ID, 50_000_000);
        for r in [REP_ECMWF, REP_GFS, REP_ICON] {
            set_bal(r, 3_000_000);
        }
        mock::set_block_number(100);
        let init_cd = CallEncoder::<128>::new(selector("initialize(address,address,address)"))
            .push_address(&REG_ADDR)
            .push_address(&BOND_LEDGER)
            .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, ORACLE_ADDR, init_cd.as_slice()).unwrap();

        for r in [REP_ECMWF, REP_GFS, REP_ICON] {
            let st_cd =
                CallEncoder::<64>::new(selector("stakeReporterBond(uint64)")).push_u64(2_000_000);
            mock::transact_as(r, ORACLE_ADDR, st_cd.as_slice()).unwrap();
        }

        // Register a 90-day Seasonal Monsoon Cat Bond (cutoff 1_900_000, end 1_944_100)
        let seasonal_pid = keccak256(b"SEASONAL_MONSOON_CAT_BOND_90D");
        let reg_cd = build_register_peril_cd(
            seasonal_pid,
            METRIC_RAINFALL_MM,
            DIR_GTE_UPPER,
            PAYOUT_LINEAR_RAMP,
            2,
            68_000,  // 680.00 mm seasonal attachment
            110_000, // 1,100.00 mm seasonal exhaustion
            1_900_000,
            1_944_100,
            1_800,
            2_000_000,
            2,
            5_000,
            &[REP_ECMWF, REP_GFS, REP_ICON],
        );
        mock::transact_as(REP_ECMWF, ORACLE_ADDR, &reg_cd).unwrap();

        let ap0 = mock::transact_as(
            OUTSIDER,
            ORACLE_ADDR,
            CallEncoder::<64>::new(selector("getLiveActuarialPricing(bytes32)"))
                .push_bytes32(&seasonal_pid)
                .as_slice(),
        )
        .unwrap();
        let base_seasonal_wang = read_u64(&ap0[64..64 + ACTUARIAL_PRICING_BYTES], 16);
        assert_eq!(ap0[64 + 96], 0); // No external regime prior yet

        // Unbonded OUTSIDER cannot submit a regime prior!
        let bad_prior = CallEncoder::<256>::new(selector(
            "submitRegimePrior(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)",
        ))
        .push_bytes32(&seasonal_pid)
        .push_u64(15_000)
        .push_u64(13_500)
        .push_u64(1_200)
        .push_u64(500_000)
        .push_u64(2)
        .push_bytes32(&[0x77; 32]);
        assert_eq!(
            mock::transact_as(OUTSIDER, ORACLE_ADDR, bad_prior.as_slice()),
            Err(ERR_UNAUTHORIZED_REGIME_PROVIDER)
        );

        // Bonded panel reporter REP_ECMWF CAN submit open `ECMWF-SEAS5` (source_kind = 1) seasonal anomaly!
        let seas5_prior = CallEncoder::<256>::new(selector(
            "submitRegimePrior(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)",
        ))
        .push_bytes32(&seasonal_pid)
        .push_u64(12_000) // +120.00 mm La Niña seasonal rainfall shift
        .push_u64(12_000) // 1.20x dispersion
        .push_u64(800)    // +800 bps tail distortion
        .push_u64(500_000)
        .push_u64(1)      // 1 = ECMWF-SEAS5
        .push_bytes32(&[0x51; 32]);
        let r_seas5 = mock::transact_as(REP_ECMWF, ORACLE_ADDR, seas5_prior.as_slice()).unwrap();
        let seas5_wang = read_u64(&r_seas5, 24);
        assert!(seas5_wang > base_seasonal_wang);

        // Admin (`ESCROW_ID`) authorizes `OUTSIDER` as an external institutional climate ensemble feed (`tier = 2`)!
        let auth_cd = CallEncoder::<96>::new(selector("authorizeRegimeProvider(address,uint64)"))
            .push_address(&OUTSIDER)
            .push_u64(2);
        mock::transact_as(ESCROW_ID, ORACLE_ADDR, auth_cd.as_slice()).unwrap();

        let ext_prior = CallEncoder::<256>::new(selector(
            "submitRegimePrior(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)",
        ))
        .push_bytes32(&seasonal_pid)
        .push_u64(22_000) // +220.00 mm forward regime shift
        .push_u64(14_000) // 1.40x volatility
        .push_u64(1_600)  // +1600 bps tail stress
        .push_u64(900_000)
        .push_u64(2)      // 2 = Authorized External Climate Ensemble
        .push_bytes32(&[0xAC; 32]);
        let r_ext = mock::transact_as(OUTSIDER, ORACLE_ADDR, ext_prior.as_slice()).unwrap();
        let ext_wang = read_u64(&r_ext, 24);
        assert!(ext_wang > seas5_wang);

        let ap2 = mock::transact_as(
            OUTSIDER,
            ORACLE_ADDR,
            CallEncoder::<64>::new(selector("getLiveActuarialPricing(bytes32)"))
                .push_bytes32(&seasonal_pid)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(ap2[64 + 96], 2); // Active source_kind == 2 (Authorized External Climate Ensemble)
    }
}
