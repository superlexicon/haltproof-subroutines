//! # `oracle-registry` (`oracle_registry.wasm`) — Stateless On-Chain Feed & Reporter Directory HFS
//!
//! Eliminates all local database state (`0` SQLite/Postgres) in the public `superoracle` daemon:
//! - Stores registered `SuperOracle` reporter nodes (`Identity`, `capabilities_mask`, `agency_slot`,
//!   `endpoint_label`).
//! - Stores self-describing multi-domain feed definitions (`feed_id`, `schema_kind`,
//!   `connector_kind`, `quorum_m`, `target_oracle`, `cadence_blocks`, `expiry_block`,
//!   `max_deviation_x100`, `label`, and UTF-8 `params_json`).
//! - Atomically provisions new feeds on the canonical `SuperOracle` HFS upon `registerFeed(...)`.
//! - Serves `getActiveFeedsForReporter(address,uint64,uint64)` in a single `eth_call`, returning
//!   every matching active feed alongside the reporter's on-chain `last_reported_block` cursor and
//!   `due_now` flag queried directly from `target_oracle.getReporterCursor(feedId, reporter)`.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::require_valid_identity;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const STATUS_NONE: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;
pub const STATUS_PAUSED: u8 = 2;
pub const STATUS_ARCHIVED: u8 = 3;

pub const SCHEMA_SCALAR_I64_STREAM: u8 = 1;
pub const SCHEMA_DISCRETE_OUTCOME: u8 = 2;
pub const SCHEMA_BYTES32_DIGEST: u8 = 3;

pub const CONN_WEATHER_WMO: u8 = 1;
pub const CONN_SEISMIC_FDSN: u8 = 2;
pub const CONN_HYDRO_GLOFAS: u8 = 3;
pub const CONN_MARINE_SURGE: u8 = 4;
pub const CONN_FX_SPOT: u8 = 5;
pub const CONN_SPORTS_EVENTS: u8 = 6;
pub const CONN_WEBHOOK_DIGEST: u8 = 7;
pub const CONN_EQUITIES_YAHOO: u8 = 8;
pub const CONN_AVIATION_FLIGHTS: u8 = 9;
pub const CONN_CRYPTO_MARKET: u8 = 10;
pub const CONN_MACRO_RATES: u8 = 11;
pub const CONN_AIR_ENVIRONMENTAL: u8 = 12;
pub const CONN_ENERGY_GRID_CARBON: u8 = 13;
pub const CONN_SPACE_WEATHER_RF: u8 = 14;
pub const CONN_SHIPPING_TRANSIT: u8 = 15;

pub const CAP_WEATHER_WMO: u64 = 1 << 0;
pub const CAP_SEISMIC_FDSN: u64 = 1 << 1;
pub const CAP_HYDRO_GLOFAS: u64 = 1 << 2;
pub const CAP_MARINE_SURGE: u64 = 1 << 3;
pub const CAP_FX_SPOT: u64 = 1 << 4;
pub const CAP_SPORTS_EVENTS: u64 = 1 << 5;
pub const CAP_WEBHOOK_DIGEST: u64 = 1 << 6;
pub const CAP_EQUITIES_YAHOO: u64 = 1 << 7;
pub const CAP_AVIATION_FLIGHTS: u64 = 1 << 8;
pub const CAP_CRYPTO_MARKET: u64 = 1 << 9;
pub const CAP_MACRO_RATES: u64 = 1 << 10;
pub const CAP_AIR_ENVIRONMENTAL: u64 = 1 << 11;
pub const CAP_ENERGY_GRID_CARBON: u64 = 1 << 12;
pub const CAP_SPACE_WEATHER_RF: u64 = 1 << 13;
pub const CAP_SHIPPING_TRANSIT: u64 = 1 << 14;
pub const CAP_NET_CLOUD_SLA: u64 = 1 << 15;
pub const CAP_MARITIME_FREIGHT: u64 = 1 << 16;
pub const CAP_POWER_COMMODITIES: u64 = 1 << 17;
pub const CAP_SOVEREIGN_RATES: u64 = 1 << 18;
pub const CAP_BEACON_ANCHORS: u64 = 1 << 19;
pub const CAP_CIVIL_CYBER_ALERTS: u64 = 1 << 20;
pub const CAP_ALL_PUBLIC: u64 = (1u64 << 63) - 1;

pub const ERR_NOT_INITIALIZED: i32 = -10;
pub const ERR_ALREADY_INITIALIZED: i32 = -11;
pub const ERR_NOT_ADMIN: i32 = -12;
pub const ERR_INVALID_PARAMS: i32 = -31;
pub const ERR_FEED_EXISTS: i32 = -32;
pub const ERR_FEED_NOT_FOUND: i32 = -33;
pub const ERR_UNAUTHORIZED: i32 = -34;
pub const ERR_INVALID_ORACLE_HFS: i32 = -35;

const MAX_LABEL_LEN: usize = 96;
const MAX_PARAMS_LEN: usize = 384;
const MAX_SLICE_LIMIT: u64 = 32;
const FEED_META_BYTES: usize = 104;
const REP_META_BYTES: usize = 24;

#[cfg(target_arch = "wasm32")]
static mut VIEW_BUF: [u8; 32_768] = [0u8; 32_768];

#[inline]
fn with_view_buf<R>(f: impl FnOnce(&mut [u8; 32_768]) -> R) -> R {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        f(&mut *core::ptr::addr_of_mut!(VIEW_BUF))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut buf = Box::new([0u8; 32_768]);
        f(&mut buf)
    }
}

const KEY_INIT: &[u8] = b"oreg:init";
const KEY_ADMIN: &[u8] = b"oreg:admin";
const KEY_ID_REGISTRY: &[u8] = b"oreg:idreg";
const KEY_SUPER_ORACLE: &[u8] = b"oreg:sora";
const KEY_FEED_COUNT: &[u8] = b"oreg:fcnt";
const KEY_REP_COUNT: &[u8] = b"oreg:rcnt";

const EV_INIT: [u8; 32] = event_topic("OracleRegistryInitialized(address,address)");
const EV_REPORTER_REG: [u8; 32] =
    event_topic("OracleReporterRegistered(address,uint64,uint64)");
const EV_FEED_REG: [u8; 32] =
    event_topic("OracleFeedRegistered(bytes32,address,uint64,uint64)");
const EV_FEED_STATUS: [u8; 32] = event_topic("OracleFeedStatusChanged(bytes32,uint64)");

hps_entry! {
    "initialize(address,address)"                                                                     => handle_initialize,
    "setCanonicalSuperOracle(address)"                                                                => handle_set_super_oracle,
    "canonicalSuperOracle()"                                                                          => handle_get_super_oracle,
    "identityRegistry()"                                                                              => handle_get_id_registry,
    "feedCount()"                                                                                     => handle_feed_count,
    "reporterCount()"                                                                                 => handle_reporter_count,
    "registerReporter(uint64,uint64,string)"                                                          => handle_register_reporter,
    "getReporterProfile(address)"                                                                     => handle_get_reporter_profile,
    "getReportersSlice(uint64,uint64)"                                                                => handle_get_reporters_slice,
    "registerFeed(bytes32,uint64,uint64,uint64,uint64,address,string,bytes)"                          => handle_register_feed,
    "setFeedStatus(bytes32,uint64)"                                                                   => handle_set_feed_status,
    "getFeedSpec(bytes32)"                                                                            => handle_get_feed_spec,
    "getActiveFeedsForReporter(address,uint64,uint64)"                                                => handle_get_active_feeds_for_reporter,
}

#[derive(Clone, Copy)]
struct FeedMeta {
    status: u8,
    schema_kind: u8,
    connector_kind: u8,
    quorum_m: u8,
    creator: [u8; 20],
    target_oracle: [u8; 20],
    cadence_blocks: u64,
    expiry_block: u64,
    max_deviation_x100: u64,
    created_block: u64,
    min_bond: u64,
}

#[inline]
fn addr_topic(a: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(a);
    t
}

#[inline]
fn read_u64(b: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&b[off..off + 8]);
    u64::from_be_bytes(arr)
}

#[inline]
fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

pub fn unpack_feed_rules(packed: u64) -> (u8, u8, u8) {
    let schema = ((packed >> 16) & 0xFF) as u8;
    let conn = ((packed >> 8) & 0xFF) as u8;
    let quorum = (packed & 0xFF) as u8;
    (schema, conn, quorum)
}

pub fn connector_capability_bit(connector_kind: u8) -> u64 {
    if (1..=63).contains(&connector_kind) {
        1u64 << ((connector_kind - 1) as u32)
    } else {
        0
    }
}

fn feed_idx_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"oreg:fi:").push_u64_be(idx)
}
fn feed_meta_key(feed_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"oreg:fm:").push(feed_id)
}
fn feed_blob_key(feed_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"oreg:fb:").push(feed_id)
}
fn rep_idx_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"oreg:ri:").push_u64_be(idx)
}
fn rep_meta_key(rep: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"oreg:rm:").push(rep)
}
fn rep_lbl_key(rep: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"oreg:rl:").push(rep)
}

fn save_feed_meta(feed_id: &[u8; 32], m: &FeedMeta) {
    let mut b = [0u8; FEED_META_BYTES];
    b[0] = m.status;
    b[1] = m.schema_kind;
    b[2] = m.connector_kind;
    b[3] = m.quorum_m;
    b[8..28].copy_from_slice(&m.creator);
    b[28..48].copy_from_slice(&m.target_oracle);
    b[48..56].copy_from_slice(&m.cadence_blocks.to_be_bytes());
    b[56..64].copy_from_slice(&m.expiry_block.to_be_bytes());
    b[64..72].copy_from_slice(&m.max_deviation_x100.to_be_bytes());
    b[72..80].copy_from_slice(&m.created_block.to_be_bytes());
    b[80..88].copy_from_slice(&m.min_bond.to_be_bytes());
    storage::set(feed_meta_key(feed_id).as_slice(), &b);
}

fn load_feed_meta(feed_id: &[u8; 32]) -> Option<FeedMeta> {
    let mut b = [0u8; FEED_META_BYTES];
    if storage::get_into(feed_meta_key(feed_id).as_slice(), &mut b) != Some(FEED_META_BYTES) {
        return None;
    }
    let mut creator = [0u8; 20];
    creator.copy_from_slice(&b[8..28]);
    let mut target_oracle = [0u8; 20];
    target_oracle.copy_from_slice(&b[28..48]);
    Some(FeedMeta {
        status: b[0],
        schema_kind: b[1],
        connector_kind: b[2],
        quorum_m: b[3],
        creator,
        target_oracle,
        cadence_blocks: read_u64(&b, 48),
        expiry_block: read_u64(&b, 56),
        max_deviation_x100: read_u64(&b, 64),
        created_block: read_u64(&b, 72),
        min_bond: read_u64(&b, 80),
    })
}

fn ensure_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let id_reg = storage::get_address(KEY_ID_REGISTRY).ok_or(ERR_NOT_INITIALIZED)?;
    let caller = context::msg_sender();
    require_valid_identity(&id_reg, &caller)?;
    Ok((id_reg, caller))
}

fn query_oracle_cursor(target_oracle: &[u8; 20], feed_id: &[u8; 32], reporter: &[u8; 20]) -> (u64, u8) {
    if *reporter == [0u8; 20] || *target_oracle == [0u8; 20] {
        return (0, 0);
    }
    let cd = CallEncoder::<96>::new(const { selector("getReporterCursor(bytes32,address)") })
        .push_bytes32(feed_id)
        .push_address(reporter);
    let packed = call::static_call_u64(target_oracle, cd.as_slice()).unwrap_or(0);
    (packed >> 8, (packed & 0xFF) as u8)
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(ERR_ALREADY_INITIALIZED);
    }
    let id_reg = args.address(0).ok_or(-3)?;
    let super_oracle = args.address(1).ok_or(-3)?;
    if id_reg == [0u8; 20] {
        return Err(ERR_INVALID_PARAMS);
    }
    if super_oracle != [0u8; 20] && context::code_hash_of(&super_oracle).is_none() {
        return Err(ERR_INVALID_ORACLE_HFS);
    }
    let admin = context::msg_sender();
    storage::set_address(KEY_ADMIN, &admin);
    storage::set_address(KEY_ID_REGISTRY, &id_reg);
    storage::set_address(KEY_SUPER_ORACLE, &super_oracle);
    storage::set_u64(KEY_INIT, 1);

    events::emit(&[EV_INIT, addr_topic(&id_reg), addr_topic(&super_oracle)], &[]);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_super_oracle(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let admin = storage::get_address(KEY_ADMIN).ok_or(ERR_NOT_INITIALIZED)?;
    if context::msg_sender() != admin {
        return Err(ERR_NOT_ADMIN);
    }
    let super_oracle = args.address(0).ok_or(-3)?;
    if super_oracle == [0u8; 20] || context::code_hash_of(&super_oracle).is_none() {
        return Err(ERR_INVALID_ORACLE_HFS);
    }
    storage::set_address(KEY_SUPER_ORACLE, &super_oracle);
    ret::write_bool(true);
    Ok(())
}

fn handle_get_super_oracle(_args: &CalldataReader) -> Result<(), i32> {
    let addr = storage::get_address(KEY_SUPER_ORACLE).unwrap_or([0u8; 20]);
    ret::write_address(&addr);
    Ok(())
}

fn handle_get_id_registry(_args: &CalldataReader) -> Result<(), i32> {
    let addr = storage::get_address(KEY_ID_REGISTRY).unwrap_or([0u8; 20]);
    ret::write_address(&addr);
    Ok(())
}

fn handle_feed_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_FEED_COUNT));
    Ok(())
}

fn handle_reporter_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_REP_COUNT));
    Ok(())
}

fn handle_register_reporter(args: &CalldataReader) -> Result<(), i32> {
    let (_id_reg, caller) = ensure_valid_caller()?;
    let caps = args.u64(0).ok_or(-3)?;
    let slot = args.u64(1).ok_or(-3)?;
    let label = args.dynamic_bytes(2).ok_or(-3)?;
    if caps == 0 || slot > 15 || label.len() > MAX_LABEL_LEN {
        return Err(ERR_INVALID_PARAMS);
    }

    let rk = rep_meta_key(&caller);
    let mut existing = [0u8; REP_META_BYTES];
    let is_new = storage::get_into(rk.as_slice(), &mut existing) != Some(REP_META_BYTES);
    if is_new {
        let cnt = storage::get_u64(KEY_REP_COUNT);
        storage::set(rep_idx_key(cnt).as_slice(), &caller);
        storage::set_u64(KEY_REP_COUNT, cnt + 1);
    }

    let mut meta = [0u8; REP_META_BYTES];
    meta[0] = 1;
    meta[1] = slot as u8;
    meta[8..16].copy_from_slice(&caps.to_be_bytes());
    meta[16..24].copy_from_slice(&context::block_number().to_be_bytes());
    storage::set(rk.as_slice(), &meta);
    storage::set(rep_lbl_key(&caller).as_slice(), label);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&caps.to_be_bytes());
    ev[8..16].copy_from_slice(&slot.to_be_bytes());
    events::emit(&[EV_REPORTER_REG, addr_topic(&caller)], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_get_reporter_profile(args: &CalldataReader) -> Result<(), i32> {
    let rep = args.address(0).ok_or(-3)?;
    with_view_buf(|out| {
        let mut meta = [0u8; REP_META_BYTES];
        if storage::get_into(rep_meta_key(&rep).as_slice(), &mut meta) != Some(REP_META_BYTES) {
            out[0..26].fill(0);
            ret::write_abi_bytes(&out[..26]);
            return Ok(());
        }
        out[0..24].copy_from_slice(&meta);
        let lbl_len = storage::get_into(rep_lbl_key(&rep).as_slice(), &mut out[26..26 + MAX_LABEL_LEN]).unwrap_or(0);
        out[24..26].copy_from_slice(&(lbl_len as u16).to_be_bytes());
        ret::write_abi_bytes(&out[..26 + lbl_len]);
        Ok(())
    })
}

fn handle_get_reporters_slice(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).unwrap_or(0);
    let limit = args.u64(1).unwrap_or(16).min(MAX_SLICE_LIMIT);
    let total = storage::get_u64(KEY_REP_COUNT);
    with_view_buf(|out| {
        out[0..8].copy_from_slice(&total.to_be_bytes());
        let mut count = 0u64;
        let mut pos = 16usize;
        let mut idx = offset;
        while idx < total && count < limit {
            let mut rep = [0u8; 20];
            if storage::get_into(rep_idx_key(idx).as_slice(), &mut rep) == Some(20) {
                let mut meta = [0u8; REP_META_BYTES];
                if storage::get_into(rep_meta_key(&rep).as_slice(), &mut meta) == Some(REP_META_BYTES) {
                    if pos + 46 + MAX_LABEL_LEN > out.len() {
                        break;
                    }
                    out[pos..pos + 20].copy_from_slice(&rep);
                    out[pos + 20..pos + 44].copy_from_slice(&meta);
                    let lbl_len = storage::get_into(
                        rep_lbl_key(&rep).as_slice(),
                        &mut out[pos + 46..pos + 46 + MAX_LABEL_LEN],
                    )
                    .unwrap_or(0);
                    out[pos + 44..pos + 46].copy_from_slice(&(lbl_len as u16).to_be_bytes());
                    pos += 46 + lbl_len;
                    count += 1;
                }
            }
            idx += 1;
        }
        out[8..16].copy_from_slice(&count.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
        Ok(())
    })
}

fn handle_register_feed(args: &CalldataReader) -> Result<(), i32> {
    let (_id_reg, caller) = ensure_valid_caller()?;
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let rules_packed = args.u64(1).ok_or(-3)?;
    let cadence_blocks = args.u64(2).ok_or(-3)?;
    let expiry_block = args.u64(3).ok_or(-3)?;
    let max_dev_x100 = args.u64(4).ok_or(-3)?;
    let raw_target = args.address(5).ok_or(-3)?;
    let label = args.dynamic_bytes(6).ok_or(-3)?;
    let params = args.dynamic_bytes(7).ok_or(-3)?;

    let (schema_kind, connector_kind, quorum_m) = unpack_feed_rules(rules_packed);
    if !(1..=3).contains(&schema_kind)
        || !(1..=63).contains(&connector_kind)
        || !(1..=9).contains(&quorum_m)
        || label.is_empty()
        || label.len() > MAX_LABEL_LEN
        || params.len() > MAX_PARAMS_LEN
    {
        return Err(ERR_INVALID_PARAMS);
    }

    if load_feed_meta(&feed_id).is_some() {
        return Err(ERR_FEED_EXISTS);
    }

    let canonical_so = storage::get_address(KEY_SUPER_ORACLE).unwrap_or([0u8; 20]);
    let target_oracle = if raw_target == [0u8; 20] {
        canonical_so
    } else {
        raw_target
    };
    if target_oracle == [0u8; 20] || context::code_hash_of(&target_oracle).is_none() {
        return Err(ERR_INVALID_ORACLE_HFS);
    }

    let cur_blk = context::block_number();
    let eff_cadence = cadence_blocks.max(1);
    let min_bond: u64 = 1_000_000; // $100.00 PUSD default reporter bond

    // If targeting the canonical SuperOracle HFS, auto-initialize its feed slot state!
    if target_oracle == canonical_so {
        let cd = CallEncoder::<224>::new(
            const {
                selector("ensureFeedInitialized(bytes32,uint64,uint64,uint64,uint64,uint64)")
            },
        )
        .push_bytes32(&feed_id)
        .push_u64(rules_packed)
        .push_u64(expiry_block)
        .push_u64(min_bond)
        .push_u64(2) // challenge_blocks
        .push_u64(max_dev_x100);
        let ok = call::call_bool(&target_oracle, cd.as_slice())?;
        if !ok {
            return Err(ERR_INVALID_ORACLE_HFS);
        }
    }

    let cnt = storage::get_u64(KEY_FEED_COUNT);
    storage::set(feed_idx_key(cnt).as_slice(), &feed_id);
    storage::set_u64(KEY_FEED_COUNT, cnt + 1);

    let meta = FeedMeta {
        status: STATUS_ACTIVE,
        schema_kind,
        connector_kind,
        quorum_m,
        creator: caller,
        target_oracle,
        cadence_blocks: eff_cadence,
        expiry_block,
        max_deviation_x100: max_dev_x100,
        created_block: cur_blk,
        min_bond,
    };
    save_feed_meta(&feed_id, &meta);

    let mut blob = [0u8; 4 + MAX_LABEL_LEN + MAX_PARAMS_LEN];
    let l_len = label.len();
    let p_len = params.len();
    blob[0..2].copy_from_slice(&(l_len as u16).to_be_bytes());
    blob[2..4].copy_from_slice(&(p_len as u16).to_be_bytes());
    blob[4..4 + l_len].copy_from_slice(label);
    blob[4 + l_len..4 + l_len + p_len].copy_from_slice(params);
    storage::set(feed_blob_key(&feed_id).as_slice(), &blob[..4 + l_len + p_len]);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&rules_packed.to_be_bytes());
    ev[8..16].copy_from_slice(&eff_cadence.to_be_bytes());
    events::emit(&[EV_FEED_REG, feed_id, addr_topic(&target_oracle)], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_feed_status(args: &CalldataReader) -> Result<(), i32> {
    let (_id_reg, caller) = ensure_valid_caller()?;
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let new_status = args.u64(1).ok_or(-3)? as u8;
    if !(STATUS_ACTIVE..=STATUS_ARCHIVED).contains(&new_status) {
        return Err(ERR_INVALID_PARAMS);
    }
    let mut meta = load_feed_meta(&feed_id).ok_or(ERR_FEED_NOT_FOUND)?;
    let admin = storage::get_address(KEY_ADMIN).unwrap_or([0u8; 20]);
    if caller != meta.creator && caller != admin {
        return Err(ERR_UNAUTHORIZED);
    }
    meta.status = new_status;
    save_feed_meta(&feed_id, &meta);

    let mut ev = [0u8; 8];
    ev.copy_from_slice(&(new_status as u64).to_be_bytes());
    events::emit(&[EV_FEED_STATUS, feed_id], &ev);
    ret::write_bool(true);
    Ok(())
}

fn write_feed_record(
    feed_id: &[u8; 32],
    m: &FeedMeta,
    last_blk: u64,
    has_final: u8,
    cur_blk: u64,
    out: &mut [u8],
) -> Option<usize> {
    let mut blob = [0u8; 4 + MAX_LABEL_LEN + MAX_PARAMS_LEN];
    let blob_len = storage::get_into(feed_blob_key(feed_id).as_slice(), &mut blob).unwrap_or(0);
    let (l_len, p_len) = if blob_len >= 4 {
        (read_u16(&blob, 0) as usize, read_u16(&blob, 2) as usize)
    } else {
        (0, 0)
    };
    let total_var = (l_len + p_len).min(blob_len.saturating_sub(4));
    let needed = 128 + total_var;
    if out.len() < needed {
        return None;
    }

    let due_now: u8 = if has_final == 1 {
        0
    } else if m.expiry_block > 0 && cur_blk >= m.expiry_block {
        1 // Final settlement report due!
    } else if last_blk == 0 || cur_blk >= last_blk.saturating_add(m.cadence_blocks) {
        1
    } else {
        0
    };

    out[0..32].copy_from_slice(feed_id);
    out[32] = m.status;
    out[33] = m.schema_kind;
    out[34] = m.connector_kind;
    out[35] = m.quorum_m;
    out[36] = has_final;
    out[37] = due_now;
    out[38..40].fill(0);
    out[40..60].copy_from_slice(&m.target_oracle);
    out[60..80].copy_from_slice(&m.creator);
    out[80..88].copy_from_slice(&m.cadence_blocks.to_be_bytes());
    out[88..96].copy_from_slice(&m.expiry_block.to_be_bytes());
    out[96..104].copy_from_slice(&m.max_deviation_x100.to_be_bytes());
    out[104..112].copy_from_slice(&last_blk.to_be_bytes());
    out[112..120].copy_from_slice(&m.min_bond.to_be_bytes());
    out[120..124].fill(0);
    out[124..126].copy_from_slice(&(l_len as u16).to_be_bytes());
    out[126..128].copy_from_slice(&(p_len as u16).to_be_bytes());
    if total_var > 0 {
        out[128..128 + total_var].copy_from_slice(&blob[4..4 + total_var]);
    }
    Some(needed)
}

fn handle_get_feed_spec(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let cur_blk = context::block_number();
    with_view_buf(|out| {
        let Some(m) = load_feed_meta(&feed_id) else {
            out[0..36].fill(0);
            ret::write_abi_bytes(&out[..36]);
            return Ok(());
        };
        let n = write_feed_record(&feed_id, &m, 0, 0, cur_blk, out).unwrap_or(0);
        ret::write_abi_bytes(&out[..n]);
        Ok(())
    })
}

fn handle_get_active_feeds_for_reporter(args: &CalldataReader) -> Result<(), i32> {
    let reporter = args.address(0).unwrap_or([0u8; 20]);
    let offset = args.u64(1).unwrap_or(0);
    let limit = args.u64(2).unwrap_or(32).min(MAX_SLICE_LIMIT);

    let rep_caps = if reporter == [0u8; 20] {
        u64::MAX
    } else {
        let mut rmeta = [0u8; REP_META_BYTES];
        if storage::get_into(rep_meta_key(&reporter).as_slice(), &mut rmeta) == Some(REP_META_BYTES) {
            read_u64(&rmeta, 8)
        } else {
            CAP_ALL_PUBLIC
        }
    };

    let cur_blk = context::block_number();
    let total_feeds = storage::get_u64(KEY_FEED_COUNT);

    with_view_buf(|out| {
        out[0..8].copy_from_slice(&cur_blk.to_be_bytes());
        let mut matched = 0u64;
        let mut returned = 0u64;
        let mut pos = 24usize;

        for idx in 0..total_feeds {
            let mut fid = [0u8; 32];
            if storage::get_into(feed_idx_key(idx).as_slice(), &mut fid) != Some(32) {
                continue;
            }
            let Some(m) = load_feed_meta(&fid) else {
                continue;
            };
            if m.status != STATUS_ACTIVE {
                continue;
            }
            let cap_bit = connector_capability_bit(m.connector_kind);
            if (rep_caps & cap_bit) == 0 {
                continue;
            }

            if matched >= offset && returned < limit {
                let (last_blk, has_final) = query_oracle_cursor(&m.target_oracle, &fid, &reporter);
                let Some(written) =
                    write_feed_record(&fid, &m, last_blk, has_final, cur_blk, &mut out[pos..])
                else {
                    break;
                };
                pos += written;
                returned += 1;
            }
            matched += 1;
        }

        out[8..16].copy_from_slice(&matched.to_be_bytes());
        out[16..24].copy_from_slice(&returned.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unpack_feed_rules_and_capability_bits() {
        let packed = ((SCHEMA_SCALAR_I64_STREAM as u64) << 16)
            | ((CONN_FX_SPOT as u64) << 8)
            | 3u64;
        let (s, c, q) = unpack_feed_rules(packed);
        assert_eq!(s, SCHEMA_SCALAR_I64_STREAM);
        assert_eq!(c, CONN_FX_SPOT);
        assert_eq!(q, 3);
        assert_eq!(connector_capability_bit(CONN_WEATHER_WMO), CAP_WEATHER_WMO);
        assert_eq!(connector_capability_bit(CONN_FX_SPOT), CAP_FX_SPOT);
        assert_ne!(CAP_ALL_PUBLIC & connector_capability_bit(CONN_SPORTS_EVENTS), 0);
    }
}
