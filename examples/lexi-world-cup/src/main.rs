//! Lexi World Cup (`lexi-world-cup`) — On-Chain Quantized Fixed-Point Large Soccer Model (`LSM`)
//! & 1-Block Threshold-VRF Tournament Haltproof Subroutine (HPS).

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

pub mod forecast_model;
pub mod lsm_engine;
pub mod pdfs_and_math;
pub mod population;
pub mod rosters_2026;
pub mod rosters_groups_af;
pub mod rosters_groups_gl;
pub mod tournament;
pub mod venues_and_roles;

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::HFS_TYPE_LEXI_WORLD_CUP;
#[cfg(test)]
use hps_sdk::keccak::keccak256;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

use forecast_model::{compute_live_match_forecast, MatchForecastTick, MAX_FORECAST_HISTORY_TICKS};
#[cfg(test)]
use lsm_engine::create_initial_match_state;
use lsm_engine::{
    create_initial_match_state_with_dynamics, lsm_weights_v1_hash, step_match_window_60s,
    MatchHighlightEvent, MatchState, EVT_GOAL, EVT_PENALTY_GOAL, MAX_MATCH_EVENTS, PHASE_FINISHED,
};
use population::{
    evolve_all_48_populations_for_new_season, load_nation_dyn_records, load_pop_meta,
    nation_talent_dna, update_squad_stats_after_match,
};
use rosters_2026::{get_nation, NUM_TEAMS};
use rosters_groups_af::SQUAD_SIZE;
use venues_and_roles::trim_nul_bytes;
use tournament::{
    cur_fixture_meta, decay_dynamics_for_new_season, draw_new_season_in_place,
    encode_all_48_dynamics_view, get_season_id, init_default_nation_dynamics,
    read_team_dynamic_ctx, recompute_season_dynamics_and_forecasts,
    record_finished_match_in_place, set_active_match, sync_legacy_480_group_table,
    update_dynamics_after_match, NationDynamicsBuf, TournamentBuf, NATION_DYN_TOTAL_BYTES,
    STAGE_QUARTER_FINAL, TOURN_STATE_BYTES,
};

#[inline(never)]
pub(crate) fn lwc_keccak256(data: &[u8]) -> [u8; 32] {
    hps_sdk::crypto::keccak256_host(data)
}

#[inline(never)]
fn emit_abi_bytes(data: &[u8]) {
    ret::write_abi_bytes(data);
}

#[inline(never)]
fn storage_load(key: &[u8], out: &mut [u8]) -> usize {
    storage::get_into(key, out).unwrap_or(0)
}

// ─── Storage Keys & Events ───────────────────────────────────────────────────

const KEY_INIT: &[u8] = b"lwc:init";
const KEY_ADMIN: &[u8] = b"lwc:admin";
const KEY_ID_REG: &[u8] = b"lwc:idreg";
const KEY_VRF_BEACON: &[u8] = b"lwc:beacon";
const KEY_MIN_VALS: &[u8] = b"lwc:min_v";
const KEY_TITLE: &[u8] = b"lwc:title";
const KEY_MATCH_SEQ: &[u8] = b"lwc:m_seq";
const KEY_TOURN_SEQ: &[u8] = b"lwc:t_seq";
const KEY_ACTIVE_MATCH: &[u8] = b"lwc:act_m";
const KEY_GROUP_TABLE: &[u8] = b"lwc:grp_tbl"; // 48 * 10 = 480 bytes
const KEY_TOURN_STATE: &[u8] = b"lwc:trn_st";  // 1,008 bytes TournamentState (base 848 + 160 dynamic tail)
const KEY_NATION_DYNAMICS: &[u8] = b"lwc:ndyn"; // 48 * 12 = 576 bytes NationDynamicsBuf
const KEY_QUEUED_CUSTOM: &[u8] = b"lwc:q_cust"; // 27 bytes QueuedCustomMatch when queued
const KEY_LAST_VRF_REQ_BLK: &[u8] = b"lwc:vrf_blk"; // last block a VRF window request was issued

const EV_INITIALIZED: [u8; 32] =
    event_topic("LexiWorldCupInitialized(address,address,uint64,bytes32)");
const EV_MATCH_STARTED: [u8; 32] =
    event_topic("MatchStarted(uint64,uint64,uint64,uint64,bytes32)");
const EV_WINDOW_STEPPED: [u8; 32] =
    event_topic("MatchWindowStepped(uint64,uint64,uint64,uint64,uint64,uint64)");
const EV_MATCH_FINALIZED: [u8; 32] =
    event_topic("MatchFinalized(uint64,uint64,uint64,uint64,uint64,uint64,uint64,bytes32)");
const EV_WORLD_CUP_COMPLETED: [u8; 32] =
    event_topic("WorldCupCompleted(uint64,uint64,uint64,uint64,bytes32)");

/// Ring-buffer slot count (`64` active/recent full match states kept in constant storage keys
/// so all 31 fixtures of an entire World Cup + recent matches remain inspectable).
const MATCH_RING_SLOTS: u64 = 64;

fn key_match_state(match_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"lwc:ms:")
        .push_u64_be(match_id % MATCH_RING_SLOTS)
}

fn key_match_events(match_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"lwc:me:")
        .push_u64_be(match_id % MATCH_RING_SLOTS)
}

fn key_match_forecast_history(match_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"lwc:mf:")
        .push_u64_be(match_id % MATCH_RING_SLOTS)
}

fn key_match_forecast_tally(match_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"lwc:ft:")
        .push_u64_be(match_id % MATCH_RING_SLOTS)
}

fn key_match_shock(match_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"lwc:sh:")
        .push_u64_be(match_id % MATCH_RING_SLOTS)
}

fn key_fan_pending(fan: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"lwc:fp:").push(fan)
}

fn key_fan_profile(fan: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"lwc:fs:").push(fan)
}

fn key_vrf_req_to_match(req_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"lwc:req:").push(req_id)
}

hps_entry! {
    "initialize(address,address,uint64,string)"                                        => handle_initialize,
    "startExhibitionMatch(uint64,uint64,uint64,bool)"                                  => handle_start_exhibition_match,
    "startCustomLineupMatch(uint64,uint64,uint64,bool,bytes,bytes)"                    => handle_start_custom_lineup_match,
    "startWorldCupSeason()"                                                            => handle_start_world_cup_season,
    "stepTournamentIfIdle()"                                                           => handle_step_tournament_if_idle,
    "setMinValidators(uint64)"                                                         => handle_set_min_validators,
    "submitMatchForecast(uint64,uint64)"                                               => handle_submit_match_forecast,
    "onVrfFulfilled(bytes32,bytes32,bytes32,uint64,uint64)"                            => handle_on_vrf_fulfilled,
    "getMatchState(uint64)"                                                            => handle_get_match_state,
    "getMatchShockState(uint64)"                                                       => handle_get_match_shock_state,
    "getLiveMatchForecast(uint64)"                                                     => handle_get_live_match_forecast,
    "getMatchForecastHistory(uint64)"                                                  => handle_get_match_forecast_history,
    "getMatchForecastTally(uint64,address)"                                            => handle_get_match_forecast_tally,
    "getMatchHighlights(uint64)"                                                       => handle_get_match_highlights,
    "getGroupStandings()"                                                              => handle_get_group_standings,
    "getTournamentState()"                                                             => handle_get_tournament_state,
    "getNationDynamics()"                                                              => handle_get_nation_dynamics,
    "getNationRoster(uint64)"                                                          => handle_get_nation_roster,
    "getPopulationMeta()"                                                              => handle_get_population_meta,
    "vrfBeacon()"                                                                      => handle_vrf_beacon,
    "lsmWeightsHash()"                                                                 => handle_lsm_weights_hash,
    "hfsType()"                                                                        => handle_hfs_type,
}

// ─── Write Handlers ──────────────────────────────────────────────────────────

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-1);
    }
    let id_reg = args.address(0).ok_or(-3)?;
    let vrf_beacon = args.address(1).ok_or(-3)?;
    let min_vals = args.u64(2).ok_or(-3)?.max(1);
    let title = args.dynamic_bytes(3).ok_or(-3)?;

    storage::set_u64(KEY_INIT, 1);
    storage::set(KEY_ADMIN, &context::msg_sender());
    storage::set(KEY_ID_REG, &id_reg);
    storage::set(KEY_VRF_BEACON, &vrf_beacon);
    storage::set_u64(KEY_MIN_VALS, min_vals);
    storage::set(KEY_TITLE, &title[..title.len().min(96)]);

    let w_hash = lsm_weights_v1_hash();
    let mut ev = [0u8; 104];
    ev[12..32].copy_from_slice(&id_reg);
    ev[44..64].copy_from_slice(&vrf_beacon);
    ev[64..72].copy_from_slice(&min_vals.to_be_bytes());
    ev[72..104].copy_from_slice(&w_hash);
    events::emit(&[EV_INITIALIZED], &ev);

    ret::write_bool(true);
    Ok(())
}

/// Returns `Some(active_match_id)` if a match is currently in play (`phase != PHASE_FINISHED`),
/// enforcing the strict invariant that **two matches NEVER run in parallel**.
#[inline(never)]
fn active_in_progress_match_id() -> Option<u64> {
    let act_id = storage::get_u64(KEY_ACTIVE_MATCH);
    if act_id == 0 {
        return None;
    }
    let mut hdr = [0u8; 24];
    let n = storage::get_into(key_match_state(act_id).as_slice(), &mut hdr)?;
    if n < 24 {
        return None;
    }
    let stored_id = u64::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]]);
    if stored_id == act_id && hdr[18] != PHASE_FINISHED {
        Some(act_id)
    } else {
        None
    }
}

#[inline(never)]
fn load_or_init_nation_dynamics(out: &mut NationDynamicsBuf) {
    if storage::get_into(KEY_NATION_DYNAMICS, out) != Some(NATION_DYN_TOTAL_BYTES) {
        init_default_nation_dynamics(out);
    }
}

#[inline(never)]
fn load_tournament_buf(out: &mut TournamentBuf) -> bool {
    let n = storage::get_into(KEY_TOURN_STATE, out).unwrap_or(0);
    if n == 848 {
        let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
        load_or_init_nation_dynamics(&mut nd);
        recompute_season_dynamics_and_forecasts(out, &nd);
        true
    } else {
        n == TOURN_STATE_BYTES
    }
}

#[inline(never)]
fn save_tournament_and_legacy_table(buf: &TournamentBuf) {
    storage::set(KEY_TOURN_STATE, buf);
    let mut legacy = [0u8; 480];
    sync_legacy_480_group_table(buf, &mut legacy);
    storage::set(KEY_GROUP_TABLE, &legacy);
}

#[inline(never)]
fn enqueue_custom_match(raw_27: &[u8; 27]) {
    storage::set(KEY_QUEUED_CUSTOM, raw_27);
    let mut tbuf = [0u8; TOURN_STATE_BYTES];
    if load_tournament_buf(&mut tbuf) {
        tbuf[26] = 1;
        storage::set(KEY_TOURN_STATE, &tbuf);
    }
}

#[inline(never)]
fn try_pop_and_kickoff_queued_custom(tbuf_opt: Option<&mut TournamentBuf>) -> Option<Result<u64, i32>> {
    let mut q = [0u8; 27];
    let n = storage::get_into(KEY_QUEUED_CUSTOM, &mut q)?;
    if n < 27 {
        return None;
    }
    storage::set(KEY_QUEUED_CUSTOM, &[]);
    if let Some(tb) = tbuf_opt {
        tb[26] = 0;
        storage::set(KEY_TOURN_STATE, tb);
    } else {
        let mut tb = [0u8; TOURN_STATE_BYTES];
        if load_tournament_buf(&mut tb) {
            tb[26] = 0;
            storage::set(KEY_TOURN_STATE, &tb);
        }
    }
    let mut h_xi = [0u8; 11];
    let mut a_xi = [0u8; 11];
    h_xi.copy_from_slice(&q[5..16]);
    a_xi.copy_from_slice(&q[16..27]);
    let custom_pair = if q[0] != 0 {
        (Some(&h_xi), Some(&a_xi))
    } else {
        (None, None)
    };
    Some(create_and_kickoff_match(
        0,
        0,
        q[1] != 0,
        q[2],
        q[3],
        q[4],
        custom_pair.0,
        custom_pair.1,
    ))
}

#[inline(never)]
fn kickoff_current_tournament_fixture(tbuf: &mut TournamentBuf) -> Result<u64, i32> {
    let season_id = get_season_id(tbuf);
    let (f_idx, stage, home, away, venue) = cur_fixture_meta(tbuf);
    let match_id = create_and_kickoff_match(
        season_id,
        stage,
        stage >= STAGE_QUARTER_FINAL,
        home,
        away,
        venue,
        None,
        None,
    )?;
    set_active_match(tbuf, match_id, f_idx);
    save_tournament_and_legacy_table(tbuf);
    Ok(match_id)
}

#[inline(never)]
fn block_entropy_seed() -> [u8; 32] {
    let mut seed_pre = [0u8; 64];
    seed_pre[0..20].copy_from_slice(&context::self_address());
    seed_pre[20..40].copy_from_slice(&context::msg_sender());
    seed_pre[40..48].copy_from_slice(&context::block_number().to_be_bytes());
    seed_pre[48..56].copy_from_slice(&storage::get_u64(KEY_TOURN_SEQ).to_be_bytes());
    seed_pre[56..64].copy_from_slice(&storage::get_u64(KEY_MATCH_SEQ).to_be_bytes());
    lwc_keccak256(&seed_pre)
}

fn handle_start_exhibition_match(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 0 {
        return Err(-2);
    }
    let home = (args.u64(0).ok_or(-3)? as usize % NUM_TEAMS) as u8;
    let mut away = (args.u64(1).ok_or(-3)? as usize % NUM_TEAMS) as u8;
    if away == home {
        away = (home + 1) % (NUM_TEAMS as u8);
    }
    let venue = (args.u64(2).ok_or(-3)? % 16) as u8;
    let is_knockout = args.bool(3).ok_or(-3)?;

    if let Some(live_id) = active_in_progress_match_id() {
        let mut q = [0u8; 27];
        q[1] = u8::from(is_knockout);
        q[2] = home;
        q[3] = away;
        q[4] = venue;
        enqueue_custom_match(&q);
        ret::write_u64_word(live_id);
        return Ok(());
    }

    let match_id = create_and_kickoff_match(0, 0, is_knockout, home, away, venue, None, None)?;
    ret::write_u64_word(match_id);
    Ok(())
}

fn handle_start_custom_lineup_match(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 0 {
        return Err(-2);
    }
    let home = (args.u64(0).ok_or(-3)? as usize % NUM_TEAMS) as u8;
    let mut away = (args.u64(1).ok_or(-3)? as usize % NUM_TEAMS) as u8;
    if away == home {
        away = (home + 1) % (NUM_TEAMS as u8);
    }
    let venue = (args.u64(2).ok_or(-3)? % 16) as u8;
    let is_knockout = args.bool(3).ok_or(-3)?;
    let h_bytes = args.dynamic_bytes(4).ok_or(-3)?;
    let a_bytes = args.dynamic_bytes(5).ok_or(-3)?;
    if h_bytes.len() < 11 || a_bytes.len() < 11 {
        return Err(-4);
    }
    let mut h_xi = [0u8; 11];
    let mut a_xi = [0u8; 11];
    h_xi.copy_from_slice(&h_bytes[..11]);
    a_xi.copy_from_slice(&a_bytes[..11]);

    if let Some(live_id) = active_in_progress_match_id() {
        let mut q = [0u8; 27];
        q[0] = 1;
        q[1] = u8::from(is_knockout);
        q[2] = home;
        q[3] = away;
        q[4] = venue;
        q[5..16].copy_from_slice(&h_xi);
        q[16..27].copy_from_slice(&a_xi);
        enqueue_custom_match(&q);
        ret::write_u64_word(live_id);
        return Ok(());
    }

    let match_id = create_and_kickoff_match(
        0,
        0,
        is_knockout,
        home,
        away,
        venue,
        Some(&h_xi),
        Some(&a_xi),
    )?;
    ret::write_u64_word(match_id);
    Ok(())
}

#[inline(never)]
fn init_and_kickoff_new_season() -> Result<u64, i32> {
    let season_id = storage::get_u64(KEY_TOURN_SEQ).saturating_add(1);
    storage::set_u64(KEY_TOURN_SEQ, season_id);
    let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
    load_or_init_nation_dynamics(&mut nd);
    storage::set(KEY_NATION_DYNAMICS, &nd);
    let mut tbuf = [0u8; TOURN_STATE_BYTES];
    let _ = load_tournament_buf(&mut tbuf);
    draw_new_season_in_place(&mut tbuf, &nd, season_id, &block_entropy_seed());
    kickoff_current_tournament_fixture(&mut tbuf)
}

fn handle_start_world_cup_season(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 0 {
        return Err(-2);
    }
    if let Some(live_id) = active_in_progress_match_id() {
        let mut tbuf = [0u8; TOURN_STATE_BYTES];
        if !load_tournament_buf(&mut tbuf) {
            let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
            load_or_init_nation_dynamics(&mut nd);
            storage::set(KEY_NATION_DYNAMICS, &nd);
            let season_id = storage::get_u64(KEY_TOURN_SEQ).saturating_add(1);
            storage::set_u64(KEY_TOURN_SEQ, season_id);
            draw_new_season_in_place(&mut tbuf, &nd, season_id, &block_entropy_seed());
            save_tournament_and_legacy_table(&tbuf);
        }
        ret::write_u64_word(live_id);
        return Ok(());
    }

    let match_id = init_and_kickoff_new_season()?;
    ret::write_u64_word(match_id);
    Ok(())
}

fn handle_set_min_validators(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 0 {
        return Err(-2);
    }
    let mut admin = [0u8; 20];
    if storage::get_into(KEY_ADMIN, &mut admin) != Some(20) || context::msg_sender() != admin {
        return Err(-403);
    }
    let min_vals = args.u64(0).ok_or(-3)?.max(1);
    storage::set_u64(KEY_MIN_VALS, min_vals);
    ret::write_bool(true);
    Ok(())
}

fn handle_step_tournament_if_idle(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 0 {
        return Err(-2);
    }
    if let Some(live_id) = active_in_progress_match_id() {
        let last_req_blk = storage::get_u64(KEY_LAST_VRF_REQ_BLK);
        let now_blk = context::block_number();
        // Self-healing VRF epoch-rotation / validator-restart recovery:
        // If an in-progress match's pending VRF request has not been fulfilled for > 10 blocks
        // (e.g. validator set rotated mid-match or validators restarted), re-request the current
        // window's deterministic seed on the active VRF epoch!
        if now_blk > last_req_blk.saturating_add(10) {
            let mut raw_ms = [0u8; MatchState::BYTE_LEN];
            if let Some(sn) = storage::get_into(key_match_state(live_id).as_slice(), &mut raw_ms) {
                if let Some(mut ms) = MatchState::decode(&raw_ms[..sn]) {
                    if ms.phase < PHASE_FINISHED {
                        let new_req = request_next_vrf_window(&ms)?;
                        ms.pending_vrf_req = new_req;
                        let enc = ms.encode();
                        storage::set(key_match_state(live_id).as_slice(), &enc);
                        storage::set(
                            key_vrf_req_to_match(&new_req).as_slice(),
                            &live_id.to_be_bytes(),
                        );
                    }
                }
            }
        }
        ret::write_u64_word(live_id);
        return Ok(());
    }
    if let Some(res) = try_pop_and_kickoff_queued_custom(None) {
        let mid = res?;
        ret::write_u64_word(mid);
        return Ok(());
    }
    let mut tbuf = [0u8; TOURN_STATE_BYTES];
    if load_tournament_buf(&mut tbuf) {
        let mid = kickoff_current_tournament_fixture(&mut tbuf)?;
        ret::write_u64_word(mid);
        return Ok(());
    }
    let mid = init_and_kickoff_new_season()?;
    ret::write_u64_word(mid);
    Ok(())
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn create_and_kickoff_match(
    tournament_id: u64,
    stage_code: u8,
    is_knockout: bool,
    home: u8,
    away: u8,
    venue: u8,
    custom_home_xi: Option<&[u8; 11]>,
    custom_away_xi: Option<&[u8; 11]>,
) -> Result<u64, i32> {
    let match_id = storage::get_u64(KEY_MATCH_SEQ).saturating_add(1);
    storage::set_u64(KEY_MATCH_SEQ, match_id);

    let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
    load_or_init_nation_dynamics(&mut nd);
    let mut dyn_h = read_team_dynamic_ctx(&nd, home);
    let mut dyn_a = read_team_dynamic_ctx(&nd, away);
    if tournament_id == 0 {
        // Exhibition matches reflect live ELO & form, without enforcing tournament card bans/fatigue
        dyn_h.suspended_mask = 0;
        dyn_a.suspended_mask = 0;
        dyn_h.fatigue_bps = 0;
        dyn_a.fatigue_bps = 0;
    }

    let mut ms = create_initial_match_state_with_dynamics(
        match_id,
        tournament_id,
        stage_code,
        is_knockout,
        home,
        away,
        venue,
        custom_home_xi,
        custom_away_xi,
        dyn_h,
        dyn_a,
    );

    // Clear highlight & community forecast tally buffers, and seed pre-kickoff Window #0 forecast tick!
    storage::set(key_match_events(match_id).as_slice(), &[]);
    let mut zero_tally = [0u8; 20];
    zero_tally[0..8].copy_from_slice(&match_id.to_be_bytes());
    storage::set(key_match_forecast_tally(match_id).as_slice(), &zero_tally);
    let init_fc = compute_live_match_forecast(&ms);
    let mut init_tick_bytes = [0u8; MatchForecastTick::BYTE_LEN];
    init_fc.to_history_tick(0).encode_into(&mut init_tick_bytes);
    storage::set(key_match_forecast_history(match_id).as_slice(), &init_tick_bytes);

    // Request Window #1 randomness from `vrf-beacon`!
    let req_id = request_next_vrf_window(&ms)?;
    ms.pending_vrf_req = req_id;
    let enc = ms.encode();
    storage::set(key_match_state(match_id).as_slice(), &enc);
    storage::set_u64(KEY_ACTIVE_MATCH, match_id);
    storage::set(
        key_vrf_req_to_match(&req_id).as_slice(),
        &match_id.to_be_bytes(),
    );

    let mut ev = [0u8; 64];
    ev[0..8].copy_from_slice(&match_id.to_be_bytes());
    ev[8..16].copy_from_slice(&(home as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&(away as u64).to_be_bytes());
    ev[24..32].copy_from_slice(&(venue as u64).to_be_bytes());
    ev[32..64].copy_from_slice(&req_id);
    events::emit(&[EV_MATCH_STARTED], &ev);

    Ok(match_id)
}

#[inline(never)]
fn request_next_vrf_window(ms: &MatchState) -> Result<[u8; 32], i32> {
    let mut beacon = [0u8; 20];
    let Some(n) = storage::get_into(KEY_VRF_BEACON, &mut beacon) else {
        return Err(-10);
    };
    if n < 20 {
        return Err(-10);
    }
    let min_vals = storage::get_u64(KEY_MIN_VALS).max(1);

    // Canonical non-malleable VRF seed binding contract address, match_id, window_seq & current state!
    let mut pre = [0u8; 20 + 20 + 8 + 4 + 32];
    pre[0..20].copy_from_slice(b"SLX_LWC_VRF_WIN_V01:");
    pre[20..40].copy_from_slice(&context::self_address());
    pre[40..48].copy_from_slice(&ms.match_id.to_be_bytes());
    pre[48..52].copy_from_slice(&ms.window_seq.to_be_bytes());
    pre[52..84].copy_from_slice(&ms.vrf_chain_root);
    let seed = lwc_keccak256(&pre);

    let enc = CallEncoder::<68>::new(const { selector("requestRandomness(bytes32,uint64)") })
        .push_bytes32(&seed)
        .push_u64(min_vals);

    let mut ret_word = [0u8; 32];
    let rc = call::call_into(&beacon, enc.as_slice(), &mut ret_word).map_err(|_| -11)?;
    if rc < 32 {
        return Err(-12);
    }
    storage::set_u64(KEY_LAST_VRF_REQ_BLK, context::block_number());
    Ok(ret_word)
}

/// Autonomous 1-Block VRF Callback: advances `60` match-seconds (`4..8` contested `LSM` events)
/// and immediately chains the next block's VRF request until `PHASE_FINISHED`!
#[inline(never)]
fn handle_on_vrf_fulfilled(args: &CalldataReader) -> Result<(), i32> {
    let mut beacon = [0u8; 20];
    if storage::get_into(KEY_VRF_BEACON, &mut beacon) != Some(20) {
        return Err(-10);
    }
    if context::msg_sender() != beacon {
        return Err(-13); // Strictly callable ONLY by the pinned `vrf-beacon` HFS!
    }

    let req_id = args.bytes32(0).ok_or(-3)?;
    let random_32 = args.bytes32(1).ok_or(-3)?;

    let mut m_bytes = [0u8; 8];
    let Some(mn) = storage::get_into(key_vrf_req_to_match(&req_id).as_slice(), &mut m_bytes) else {
        return Err(-14);
    };
    if mn < 8 {
        return Err(-14);
    }
    let match_id = u64::from_be_bytes(m_bytes);

    let mut raw_ms = [0u8; MatchState::BYTE_LEN];
    let Some(sn) = storage::get_into(key_match_state(match_id).as_slice(), &mut raw_ms) else {
        return Err(-15);
    };
    let Some(mut ms) = MatchState::decode(&raw_ms[..sn]) else {
        return Err(-15);
    };
    if ms.match_id != match_id
        || ms.pending_vrf_req != req_id
        || storage::get_u64(KEY_ACTIVE_MATCH) != match_id
    {
        return Err(-16); // Replay / stale / non-active match guard!
    }

    let prev_goals = ms.score_home.saturating_add(ms.score_away);
    let prev_reds = ms.stats_home.reds.saturating_add(ms.stats_away.reds);

    let mut step_events = [MatchHighlightEvent::default(); 16];
    let added_evs = step_match_window_60s(&mut ms, &random_32, &mut step_events);

    // Recompute live block-current probabilities & append 12-byte tick to `key_match_forecast_history`!
    let new_goals = ms.score_home.saturating_add(ms.score_away);
    let new_reds = ms.stats_home.reds.saturating_add(ms.stats_away.reds);
    let tick_flags = (if new_goals > prev_goals { 1u8 } else { 0u8 })
        | (if new_reds > prev_reds { 2u8 } else { 0u8 });
    let live_fc = compute_live_match_forecast(&ms);
    append_forecast_history_tick(match_id, &live_fc.to_history_tick(tick_flags));

    // Update bounded 32-byte `key_match_shock(match_id)` for zero-delay `betting-exchange` resting-maker protection!
    {
        let shk_key = key_match_shock(match_id);
        let mut shk = [0u8; 32];
        let _ = storage::get_into(shk_key.as_slice(), &mut shk);
        let prev_mid = u64::from_be_bytes([
            shk[0], shk[1], shk[2], shk[3], shk[4], shk[5], shk[6], shk[7],
        ]);
        if prev_mid != match_id {
            shk = [0u8; 32];
            shk[0..8].copy_from_slice(&match_id.to_be_bytes());
        }
        let shock_kind = if new_goals > prev_goals {
            1u8 // GOAL
        } else if new_reds > prev_reds {
            2u8 // RED_CARD
        } else if live_fc.is_danger_state != 0 {
            3u8 // PENALTY_SPOT
        } else {
            0u8
        };
        if shock_kind != 0 {
            let cur_blk = context::block_number();
            let prev_seq = u64::from_be_bytes([
                shk[16], shk[17], shk[18], shk[19], shk[20], shk[21], shk[22], shk[23],
            ]);
            shk[8..16].copy_from_slice(&cur_blk.to_be_bytes());
            shk[16..24].copy_from_slice(&prev_seq.saturating_add(1).to_be_bytes());
            shk[24] = shock_kind;
        }
        shk[25] = u8::from(live_fc.is_danger_state != 0);
        storage::set(shk_key.as_slice(), &shk);
    }

    // Append new highlight events to bounded `MAX_MATCH_EVENTS` buffer (`<= 1,024` bytes)
    if added_evs > 0 {
        let mut ev_blob = [0u8; MAX_MATCH_EVENTS * MatchHighlightEvent::BYTE_LEN];
        let existing_len = storage::get_into(key_match_events(match_id).as_slice(), &mut ev_blob)
            .unwrap_or(0);
        let mut write_pos = existing_len.min(MAX_MATCH_EVENTS * MatchHighlightEvent::BYTE_LEN);
        let mut k = 0usize;
        while k < added_evs && write_pos + MatchHighlightEvent::BYTE_LEN <= ev_blob.len() {
            step_events[k].encode_into(&mut ev_blob[write_pos..write_pos + MatchHighlightEvent::BYTE_LEN]);
            write_pos += MatchHighlightEvent::BYTE_LEN;
            k += 1;
        }
        storage::set(key_match_events(match_id).as_slice(), &ev_blob[..write_pos]);
    }

    let mut wev = [0u8; 48];
    wev[0..8].copy_from_slice(&match_id.to_be_bytes());
    wev[8..16].copy_from_slice(&(ms.window_seq as u64).to_be_bytes());
    wev[16..24].copy_from_slice(&((ms.clock_sec / 60) as u64).to_be_bytes());
    wev[24..32].copy_from_slice(&(ms.phase as u64).to_be_bytes());
    wev[32..40].copy_from_slice(&(ms.score_home as u64).to_be_bytes());
    wev[40..48].copy_from_slice(&(ms.score_away as u64).to_be_bytes());
    events::emit(&[EV_WINDOW_STEPPED], &wev);

    if ms.phase != PHASE_FINISHED {
        // Daisy-chain the very next block's 60-second VRF window!
        let next_req = request_next_vrf_window(&ms)?;
        ms.pending_vrf_req = next_req;
        storage::set(
            key_vrf_req_to_match(&next_req).as_slice(),
            &match_id.to_be_bytes(),
        );
        let enc = ms.encode();
        storage::set(key_match_state(match_id).as_slice(), &enc);
    } else {
        ms.pending_vrf_req = [0u8; 32];
        let enc = ms.encode();
        storage::set(key_match_state(match_id).as_slice(), &enc);

        let mut fev = [0u8; 88];
        fev[0..8].copy_from_slice(&match_id.to_be_bytes());
        fev[8..16].copy_from_slice(&(ms.home_team as u64).to_be_bytes());
        fev[16..24].copy_from_slice(&(ms.away_team as u64).to_be_bytes());
        fev[24..32].copy_from_slice(&(ms.score_home as u64).to_be_bytes());
        fev[32..40].copy_from_slice(&(ms.score_away as u64).to_be_bytes());
        fev[40..48].copy_from_slice(&(ms.pens_home as u64).to_be_bytes());
        fev[48..56].copy_from_slice(&(ms.pens_away as u64).to_be_bytes());
        fev[56..88].copy_from_slice(&ms.vrf_chain_root);
        events::emit(&[EV_MATCH_FINALIZED], &fev);

        // Update live ELO, tournament form/morale, 1-match red-card suspensions & ET fatigue!
        let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
        load_or_init_nation_dynamics(&mut nd);
        update_dynamics_after_match(&mut nd, &ms);

        // Update player World Cup minutes (narrowing Scouting Fog-of-War!), caps, and career goals!
        if ms.tournament_id > 0 {
            let used_h = ms.bench_used_home & !ms.susp_home_mask;
            let used_a = ms.bench_used_away & !ms.susp_away_mask;
            let mut finish_h_mask = 0u32;
            let mut finish_a_mask = 0u32;
            let mut si = 0usize;
            while si < 11 {
                finish_h_mask |= 1u32 << (ms.lineup_home[si].squad_idx % (SQUAD_SIZE as u8));
                finish_a_mask |= 1u32 << (ms.lineup_away[si].squad_idx % (SQUAD_SIZE as u8));
                si += 1;
            }
            let mut goals_h = [0u8; SQUAD_SIZE];
            let mut goals_a = [0u8; SQUAD_SIZE];
            let mut ev_blob = [0u8; MAX_MATCH_EVENTS * MatchHighlightEvent::BYTE_LEN];
            let ev_n = storage::get_into(key_match_events(match_id).as_slice(), &mut ev_blob)
                .unwrap_or(0);
            let mut ep = 0usize;
            while ep + MatchHighlightEvent::BYTE_LEN <= ev_n {
                let kind = ev_blob[ep + 2];
                let team = ev_blob[ep + 3];
                let p1 = (ev_blob[ep + 4] as usize) % SQUAD_SIZE;
                if kind == EVT_GOAL || kind == EVT_PENALTY_GOAL {
                    if team == 0 {
                        goals_h[p1] = goals_h[p1].saturating_add(1);
                    } else {
                        goals_a[p1] = goals_a[p1].saturating_add(1);
                    }
                }
                ep += MatchHighlightEvent::BYTE_LEN;
            }
            let tot_mins = (ms.clock_sec / 60).max(90);
            update_squad_stats_after_match(
                ms.home_team,
                ms.away_team,
                used_h,
                used_a,
                finish_h_mask,
                finish_a_mask,
                tot_mins,
                &goals_h,
                &goals_a,
            );
        }

        // Advance sequential World Cup state machine (Group -> QF -> SF -> Final -> Immediate New Season!)
        let mut tbuf = [0u8; TOURN_STATE_BYTES];
        let has_tourn = load_tournament_buf(&mut tbuf);
        if has_tourn && ms.tournament_id > 0 && ms.tournament_id == get_season_id(&tbuf) {
            if let Some((done_season, champ, runner_up, final_mid)) =
                record_finished_match_in_place(&mut tbuf, &nd, &ms)
            {
                let mut cev = [0u8; 64];
                cev[0..8].copy_from_slice(&done_season.to_be_bytes());
                cev[8..16].copy_from_slice(&(champ as u64).to_be_bytes());
                cev[16..24].copy_from_slice(&(runner_up as u64).to_be_bytes());
                cev[24..32].copy_from_slice(&final_mid.to_be_bytes());
                cev[32..64].copy_from_slice(&ms.vrf_chain_root);
                events::emit(&[EV_WORLD_CUP_COMPLETED], &cev);

                // Clear intra-season card bans & fatigue while applying stationary Ornstein-Uhlenbeck carry into Season `S + 1`!
                let next_season = storage::get_u64(KEY_TOURN_SEQ).saturating_add(1);
                storage::set_u64(KEY_TOURN_SEQ, next_season);
                // Evolve all 48 national squads (+4 yrs aging, Weibull retirements, extreme-value academy call-ups & fog-of-war)!
                evolve_all_48_populations_for_new_season(next_season, &ms.vrf_chain_root);
                decay_dynamics_for_new_season(&mut nd, next_season, champ, &ms.vrf_chain_root);
                draw_new_season_in_place(&mut tbuf, &nd, next_season, &ms.vrf_chain_root);
            }
            save_tournament_and_legacy_table(&tbuf);
        } else if has_tourn {
            recompute_season_dynamics_and_forecasts(&mut tbuf, &nd);
            storage::set(KEY_TOURN_STATE, &tbuf);
        }
        storage::set(KEY_NATION_DYNAMICS, &nd);

        if let Some(res) = try_pop_and_kickoff_queued_custom(if has_tourn { Some(&mut tbuf) } else { None }) {
            let _ = res;
        } else if has_tourn {
            let _ = kickoff_current_tournament_fixture(&mut tbuf);
        }
    }

    ret::write_bool(true);
    Ok(())
}

fn append_forecast_history_tick(match_id: u64, tick: &MatchForecastTick) {
    let mut blob = [0u8; MAX_FORECAST_HISTORY_TICKS * MatchForecastTick::BYTE_LEN];
    let existing = storage::get_into(key_match_forecast_history(match_id).as_slice(), &mut blob)
        .unwrap_or(0);
    let mut pos = existing.min((MAX_FORECAST_HISTORY_TICKS - 1) * MatchForecastTick::BYTE_LEN);
    // Align to 12-byte boundary
    pos -= pos % MatchForecastTick::BYTE_LEN;
    if pos + MatchForecastTick::BYTE_LEN <= blob.len() {
        tick.encode_into(&mut blob[pos..pos + MatchForecastTick::BYTE_LEN]);
        pos += MatchForecastTick::BYTE_LEN;
        storage::set(key_match_forecast_history(match_id).as_slice(), &blob[..pos]);
    }
}

/// Evaluates a forecaster's prior pending non-monetary match call (`key_fan_pending`) once the
/// referenced match has recorded its 90-minute outcome, returning `(eval_total, correct_calls, skill_pts_sum, pend)`.
#[inline(never)]
fn evaluate_fan_skill_profile(
    fan: &[u8; 20],
    persist: bool,
) -> (u32, u32, u32, [u8; 12]) {
    let mut prof = [0u8; 12];
    let _ = storage::get_into(key_fan_profile(fan).as_slice(), &mut prof);
    let mut eval_tot = u32::from_be_bytes([prof[0], prof[1], prof[2], prof[3]]);
    let mut correct = u32::from_be_bytes([prof[4], prof[5], prof[6], prof[7]]);
    let mut skill_sum = u32::from_be_bytes([prof[8], prof[9], prof[10], prof[11]]);

    let mut pend = [0u8; 12];
    if storage::get_into(key_fan_pending(fan).as_slice(), &mut pend) == Some(12) && pend[11] == 0 {
        let pm_id = u64::from_be_bytes([
            pend[0], pend[1], pend[2], pend[3], pend[4], pend[5], pend[6], pend[7],
        ]);
        let pick = pend[8];
        let snap_bps = u16::from_be_bytes([pend[9], pend[10]]) as u32;
        if pm_id > 0 && (1..=3).contains(&pick) {
            let mut raw = [0u8; MatchState::BYTE_LEN];
            let n = storage_load(key_match_state(pm_id).as_slice(), &mut raw);
            if let Some(ms) = MatchState::decode(&raw[..n]) {
                if ms.match_id == pm_id && (ms.reg90_recorded || ms.phase == PHASE_FINISHED) {
                    let (gh, ga) = if ms.reg90_recorded {
                        (ms.reg90_score_home, ms.reg90_score_away)
                    } else {
                        (ms.score_home, ms.score_away)
                    };
                    let actual = if gh > ga {
                        1u8
                    } else if gh == ga {
                        2u8
                    } else {
                        3u8
                    };
                    eval_tot = eval_tot.saturating_add(1);
                    let hit = pick == actual;
                    if hit {
                        correct = correct.saturating_add(1);
                    }
                    // Proper Brier Accuracy Skill Score in `[0..1000]` milli-points (`1000 = perfect`!):
                    let p_milli = (snap_bps / 10).min(1_000) as i32;
                    let err = if hit { 1_000 - p_milli } else { p_milli };
                    let brier_acc = (1_000 - ((err * err) / 1_000)).clamp(0, 1_000) as u32;
                    skill_sum = skill_sum.saturating_add(brier_acc);
                    pend[11] = if hit { 1 } else { 2 };
                    if persist {
                        prof[0..4].copy_from_slice(&eval_tot.to_be_bytes());
                        prof[4..8].copy_from_slice(&correct.to_be_bytes());
                        prof[8..12].copy_from_slice(&skill_sum.to_be_bytes());
                        storage::set(key_fan_profile(fan).as_slice(), &prof);
                        storage::set(key_fan_pending(fan).as_slice(), &pend);
                    }
                }
            }
        }
    }
    (eval_tot, correct, skill_sum, pend)
}

/// Records a 100% free, non-monetary supporter match outcome forecast (`1 = Home 90m Win`,
/// `2 = 90m Draw`, `3 = Away 90m Win`) before the 75th minute (`clock_sec < 4_500`) for
/// community consensus telemetry and personal Brier accuracy benchmarking.
#[inline(never)]
fn handle_submit_match_forecast(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 0 {
        return Err(-2);
    }
    let match_id = resolve_requested_or_active_match_id(args);
    let pick = args.u64(1).ok_or(-3)? as u8;
    if match_id == 0 || !(1..=3).contains(&pick) {
        return Err(-3);
    }
    let mut raw = [0u8; MatchState::BYTE_LEN];
    let n = storage_load(key_match_state(match_id).as_slice(), &mut raw);
    let Some(ms) = MatchState::decode(&raw[..n]) else {
        return Err(-15);
    };
    if ms.match_id != match_id || ms.phase == PHASE_FINISHED || ms.reg90_recorded || ms.clock_sec >= 4_500 {
        return Err(-20);
    }

    let fan = context::msg_sender();
    let (_, _, _, prev_pend) = evaluate_fan_skill_profile(&fan, true);
    let prev_mid = u64::from_be_bytes([
        prev_pend[0], prev_pend[1], prev_pend[2], prev_pend[3],
        prev_pend[4], prev_pend[5], prev_pend[6], prev_pend[7],
    ]);
    if prev_mid == match_id && prev_pend[8] != 0 {
        return Err(-21); // Already submitted a forecast for this match!
    }

    let fc = compute_live_match_forecast(&ms);
    let snap_bps = match pick {
        1 => fc.p_home_win_90_bps,
        2 => fc.p_draw_90_bps,
        _ => fc.p_away_win_90_bps,
    };

    let mut tally = [0u8; 20];
    let _ = storage::get_into(key_match_forecast_tally(match_id).as_slice(), &mut tally);
    let stored_mid = u64::from_be_bytes([
        tally[0], tally[1], tally[2], tally[3], tally[4], tally[5], tally[6], tally[7],
    ]);
    if stored_mid != match_id {
        tally = [0u8; 20];
        tally[0..8].copy_from_slice(&match_id.to_be_bytes());
    }
    let off = 8 + ((pick - 1) as usize) * 4;
    let cur_cnt = u32::from_be_bytes([tally[off], tally[off + 1], tally[off + 2], tally[off + 3]]);
    tally[off..off + 4].copy_from_slice(&cur_cnt.saturating_add(1).to_be_bytes());
    storage::set(key_match_forecast_tally(match_id).as_slice(), &tally);

    let mut next_pend = [0u8; 12];
    next_pend[0..8].copy_from_slice(&match_id.to_be_bytes());
    next_pend[8] = pick;
    next_pend[9..11].copy_from_slice(&snap_bps.to_be_bytes());
    next_pend[11] = 0;
    storage::set(key_fan_pending(&fan).as_slice(), &next_pend);

    ret::write_bool(true);
    Ok(())
}

// ─── Read Handlers ───────────────────────────────────────────────────────────

fn resolve_requested_or_active_match_id(args: &CalldataReader) -> u64 {
    let req_id = args.u64(0).unwrap_or(0);
    if req_id == 0 {
        storage::get_u64(KEY_ACTIVE_MATCH)
    } else {
        req_id
    }
}

fn handle_get_match_state(args: &CalldataReader) -> Result<(), i32> {
    let match_id = resolve_requested_or_active_match_id(args);
    let mut raw = [0u8; MatchState::BYTE_LEN];
    let n = storage_load(key_match_state(match_id).as_slice(), &mut raw);
    emit_abi_bytes(&raw[..n]);
    Ok(())
}

fn handle_get_match_shock_state(args: &CalldataReader) -> Result<(), i32> {
    let match_id = resolve_requested_or_active_match_id(args);
    let mut shk = [0u8; 32];
    if match_id > 0 {
        let _ = storage::get_into(key_match_shock(match_id).as_slice(), &mut shk);
        let stored_mid = u64::from_be_bytes([
            shk[0], shk[1], shk[2], shk[3], shk[4], shk[5], shk[6], shk[7],
        ]);
        if stored_mid != match_id {
            shk = [0u8; 32];
            shk[0..8].copy_from_slice(&match_id.to_be_bytes());
        }
    }
    ret::write_word(&shk);
    Ok(())
}

fn handle_get_live_match_forecast(args: &CalldataReader) -> Result<(), i32> {
    let match_id = resolve_requested_or_active_match_id(args);
    let mut raw = [0u8; MatchState::BYTE_LEN];
    let n = storage_load(key_match_state(match_id).as_slice(), &mut raw);
    if let Some(ms) = MatchState::decode(&raw[..n]) {
        let fc = compute_live_match_forecast(&ms);
        emit_abi_bytes(&fc.encode());
    } else {
        emit_abi_bytes(&[]);
    }
    Ok(())
}

fn handle_get_match_forecast_history(args: &CalldataReader) -> Result<(), i32> {
    let match_id = resolve_requested_or_active_match_id(args);
    let mut buf = [0u8; MAX_FORECAST_HISTORY_TICKS * MatchForecastTick::BYTE_LEN];
    let n = storage_load(key_match_forecast_history(match_id).as_slice(), &mut buf);
    emit_abi_bytes(&buf[..n]);
    Ok(())
}

fn handle_get_match_forecast_tally(args: &CalldataReader) -> Result<(), i32> {
    let match_id = resolve_requested_or_active_match_id(args);
    let fan = args.address(1).unwrap_or([0u8; 20]);
    let mut tally = [0u8; 20];
    let _ = storage::get_into(key_match_forecast_tally(match_id).as_slice(), &mut tally);
    let stored_mid = u64::from_be_bytes([
        tally[0], tally[1], tally[2], tally[3], tally[4], tally[5], tally[6], tally[7],
    ]);
    let mut out = [0u8; 32];
    if stored_mid == match_id && match_id > 0 {
        out[0..12].copy_from_slice(&tally[8..20]);
    }
    if fan != [0u8; 20] {
        let (eval_tot, correct, skill_sum, pend) = evaluate_fan_skill_profile(&fan, false);
        let p_mid = u64::from_be_bytes([
            pend[0], pend[1], pend[2], pend[3], pend[4], pend[5], pend[6], pend[7],
        ]);
        if p_mid == match_id {
            out[12] = pend[8];
            out[13] = pend[11];
            out[14..16].copy_from_slice(&pend[9..11]);
        }
        out[16..20].copy_from_slice(&eval_tot.to_be_bytes());
        out[20..24].copy_from_slice(&correct.to_be_bytes());
        out[24..28].copy_from_slice(&skill_sum.to_be_bytes());
    }
    emit_abi_bytes(&out);
    Ok(())
}

fn handle_get_match_highlights(args: &CalldataReader) -> Result<(), i32> {
    let match_id = args.u64(0).unwrap_or(0);
    let mut buf = [0u8; MAX_MATCH_EVENTS * MatchHighlightEvent::BYTE_LEN];
    let n = storage_load(key_match_events(match_id).as_slice(), &mut buf);
    emit_abi_bytes(&buf[..n]);
    Ok(())
}

fn handle_get_group_standings(_args: &CalldataReader) -> Result<(), i32> {
    let mut tbl = [0u8; 480];
    let n = storage_load(KEY_GROUP_TABLE, &mut tbl);
    emit_abi_bytes(&tbl[..n]);
    Ok(())
}

fn handle_get_tournament_state(_args: &CalldataReader) -> Result<(), i32> {
    let mut raw = [0u8; TOURN_STATE_BYTES];
    if load_tournament_buf(&mut raw) {
        emit_abi_bytes(&raw);
    } else {
        emit_abi_bytes(&[]);
    }
    Ok(())
}

fn handle_get_nation_dynamics(_args: &CalldataReader) -> Result<(), i32> {
    let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
    load_or_init_nation_dynamics(&mut nd);
    let mut view = [0u8; NATION_DYN_TOTAL_BYTES];
    encode_all_48_dynamics_view(&nd, &mut view);
    emit_abi_bytes(&view);
    Ok(())
}

#[inline(never)]
fn handle_get_nation_roster(args: &CalldataReader) -> Result<(), i32> {
    let team_id = (args.u64(0).unwrap_or(0) as usize % NUM_TEAMS) as u8;
    let sq = get_nation(team_id);
    let dyn_recs = load_nation_dyn_records(team_id);
    let pop_meta = load_pop_meta();
    let dna = nation_talent_dna(team_id);
    let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
    load_or_init_nation_dynamics(&mut nd);
    let dyn_ctx = read_team_dynamic_ctx(&nd, team_id);

    // Backward-compatible binary roster wire:
    //  - `[0..632]`: base v1 header + 18 * 32B player slots (now carrying evolved names & scouted OVR!)
    //  - `[632..644]`: v2.1 live Elo, form, fatigue & suspension tail
    //  - `[644..868]`: v3.0 generational cohort + per-player Scouting Fog-of-War & career stats tail (`8 + 18 * 12 = 224` bytes)
    let mut out = [0u8; 56 + SQUAD_SIZE * 32 + 12 + 8 + SQUAD_SIZE * 12];
    out[0] = sq.id;
    out[1] = sq.group;
    out[2..4].copy_from_slice(&dyn_ctx.live_elo.to_be_bytes());
    let cb = trim_nul_bytes(&sq.code);
    out[4..4 + cb.len().min(4)].copy_from_slice(&cb[..cb.len().min(4)]);
    let nb = trim_nul_bytes(&sq.name);
    out[8..8 + nb.len().min(24)].copy_from_slice(&nb[..nb.len().min(24)]);
    let coach_b = trim_nul_bytes(&sq.coach.name);
    out[32..32 + coach_b.len().min(24)].copy_from_slice(&coach_b[..coach_b.len().min(24)]);

    let gen_hdr_off = 56 + SQUAD_SIZE * 32 + 12;
    out[gen_hdr_off..gen_hdr_off + 4].copy_from_slice(&(pop_meta.generation_seq as u32).to_be_bytes());
    out[gen_hdr_off + 4] = dna.academy_depth_x10 as u8;
    out[gen_hdr_off + 5] = dna.culture;

    let mut i = 0usize;
    while i < SQUAD_SIZE {
        let rec = &dyn_recs[i];
        let p = &rec.blueprint;
        let rep = rec.scouting_report();
        let off = 56 + i * 32;
        let full_24 = rec.full_name_24();
        let pb = trim_nul_bytes(&full_24);
        out[off..off + pb.len().min(24)].copy_from_slice(&pb[..pb.len().min(24)]);
        out[off + 24..off + 26].copy_from_slice(&p.primary_pos().to_be_bytes());
        out[off + 26] = p.pref_role();
        out[off + 27] = rep.scouted_ovr; // Publicly scouted midpoint (never leaks hidden debutant OVR!)
        out[off + 28] = p.height_cm();
        out[off + 29] = p.weight_kg();
        out[off + 30] = p.age();
        out[off + 31] = p.foot();

        // v3.0 per-player 12-byte scouting & career tail (`[uid:4][low:1][high:1][conf:1][flags_and_tier:1][mins:2][caps:1][goals:1]`)
        let v3_off = gen_hdr_off + 8 + i * 12;
        let pot_grade = if rec.potential_ovr >= 90 {
            4u8 // S+ Generational Rumor
        } else if rec.potential_ovr >= 86 {
            3u8 // A Tier
        } else if rec.potential_ovr >= 82 {
            2u8 // B Tier
        } else {
            1u8 // C Tier
        };
        let pub_flags = (rec.flags & 0x0F) | (pot_grade << 4);
        out[v3_off..v3_off + 4].copy_from_slice(&rec.player_uid.to_be_bytes());
        out[v3_off + 4] = rep.ovr_low;
        out[v3_off + 5] = rep.ovr_high;
        out[v3_off + 6] = rep.confidence_pct;
        out[v3_off + 7] = pub_flags;
        out[v3_off + 8..v3_off + 10].copy_from_slice(&rec.wc_minutes.to_be_bytes());
        out[v3_off + 10] = rec.career_caps;
        out[v3_off + 11] = rec.career_goals;
        i += 1;
    }
    let tail = 56 + SQUAD_SIZE * 32;
    out[tail..tail + 2].copy_from_slice(&sq.world_elo.to_be_bytes());
    out[tail + 2..tail + 4].copy_from_slice(&dyn_ctx.live_elo.to_be_bytes());
    out[tail + 4..tail + 6].copy_from_slice(&dyn_ctx.form_bps.to_be_bytes());
    out[tail + 6..tail + 8].copy_from_slice(&dyn_ctx.fatigue_bps.to_be_bytes());
    out[tail + 8..tail + 12].copy_from_slice(&dyn_ctx.suspended_mask.to_be_bytes());
    emit_abi_bytes(&out);
    Ok(())
}

fn handle_get_population_meta(_args: &CalldataReader) -> Result<(), i32> {
    let meta = load_pop_meta();
    let mut w = [0u8; 32];
    w[0..8].copy_from_slice(&meta.generation_seq.to_be_bytes());
    w[8..12].copy_from_slice(&(meta.next_player_uid).to_be_bytes());
    w[12] = u8::from(meta.initialized);
    ret::write_word(&w);
    Ok(())
}

fn handle_vrf_beacon(_args: &CalldataReader) -> Result<(), i32> {
    let mut beacon = [0u8; 20];
    let _ = storage::get_into(KEY_VRF_BEACON, &mut beacon);
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(&beacon);
    ret::write_word(&word);
    Ok(())
}

fn handle_lsm_weights_hash(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_word(&lsm_weights_v1_hash());
    Ok(())
}

fn handle_hfs_type(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_word(&HFS_TYPE_LEXI_WORLD_CUP);
    Ok(())
}

// ─── Comprehensive Unit, Phonetic, PDF, Tactical & International Calibration Suite ────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsm_engine::select_prematch_tactics;
    use hps_sdk::mock;
    use pdfs_and_math::*;
    use venues_and_roles::*;

    fn run_full_simulated_match(
        match_id: u64,
        home: u8,
        away: u8,
        venue: u8,
        is_knockout: bool,
        custom_home_xi: Option<&[u8; 11]>,
        custom_away_xi: Option<&[u8; 11]>,
    ) -> MatchState {
        let mut ms = create_initial_match_state(
            match_id,
            1,
            1,
            is_knockout,
            home,
            away,
            venue,
            custom_home_xi,
            custom_away_xi,
        );
        let mut evs = [MatchHighlightEvent::default(); 16];
        let mut blk = 0u64;
        while ms.phase != PHASE_FINISHED && blk < 160 {
            let mut seed_in = [0u8; 16];
            seed_in[0..8].copy_from_slice(&match_id.to_be_bytes());
            seed_in[8..16].copy_from_slice(&blk.to_be_bytes());
            let gamma = keccak256(&seed_in);
            let _ = step_match_window_60s(&mut ms, &gamma, &mut evs);
            blk += 1;
        }
        assert_eq!(
            ms.phase, PHASE_FINISHED,
            "match must finish cleanly within bounded windows: clock={} stop={} h_inj={} a_inj={} h_goals={} a_goals={}",
            ms.clock_sec, ms.half_stoppage_sec, ms.stats_home.injuries, ms.stats_away.injuries, ms.score_home, ms.score_away
        );
        ms
    }

    #[test]
    fn test_all_48_nations_rosters_and_zero_exact_real_names() {
        const FORBIDDEN_EXACT_REAL_NAMES: &[&str] = &[
            "Carlo Ancelotti",
            "Walid Regragui",
            "Thomas Tuchel",
            "Lionel Scaloni",
            "Didier Deschamps",
            "Luis de la Fuente",
            "Julian Nagelsmann",
            "Marcelo Bielsa",
            "Mauricio Pochettino",
            "Roberto Martinez",
            "Ronald Koeman",
            "Hajime Moriyasu",
            "Hong Myung-bo",
            "Ralf Rangnick",
            "Fabio Cannavaro",
            "Cristiano Ronaldo",
            "Lionel Messi",
            "Kylian Mbappe",
            "Kylian Mbappé",
            "Vinicius Junior",
            "Vinícius Júnior",
            "Erling Haaland",
            "Harry Kane",
            "Jude Bellingham",
            "Bukayo Saka",
            "Lamine Yamal",
            "Rodri Hernandez",
            "Mohamed Salah",
            "Kevin De Bruyne",
            "Luka Modric",
            "Virgil van Dijk",
            "Frenkie de Jong",
            "Alphonso Davies",
            "Jonathan David",
            "Christian Pulisic",
            "Son Heung-min",
            "Kim Min-jae",
            "Takefusa Kubo",
            "Kaoru Mitoma",
            "Achraf Hakimi",
            "Yassine Bounou",
            "Jamal Musiala",
            "Florian Wirtz",
            "Antonio Rudiger",
            "Federico Valverde",
            "Darwin Nunez",
            "Luis Diaz",
            "James Rodriguez",
            "Moises Caicedo",
            "Alexander Isak",
            "Viktor Gyokeres",
            "Granit Xhaka",
            "Bruno Fernandes",
            "Bernardo Silva",
            "Rafael Leao",
            "Martin Odegaard",
            "Mehdi Taremi",
            "Riyad Mahrez",
            "Sadio Mane",
            "Chris Wood",
            "Patrik Schick",
            "Edin Dzeko",
            "Scott McTominay",
            "Andrew Robertson",
        ];

        let mut group_counts = [0usize; 12];
        for t_id in 0..48u8 {
            let sq = get_nation(t_id);
            assert_eq!(sq.id, t_id);
            assert!((sq.group as usize) < 12);
            group_counts[sq.group as usize] += 1;

            let sq_code_str = core::str::from_utf8(trim_nul_bytes(&sq.code)).unwrap();
            let coach_str = core::str::from_utf8(trim_nul_bytes(&sq.coach.name)).unwrap();
            let coach_clean = coach_str.trim();
            assert!(!coach_clean.is_empty() && coach_clean == coach_str);
            for &real in FORBIDDEN_EXACT_REAL_NAMES {
                assert!(
                    !coach_clean.eq_ignore_ascii_case(real),
                    "Coach {} matched exact real name {}",
                    coach_clean,
                    real
                );
            }

            // Slot 0 and Slot 11 must be Goalkeepers (`POS_GK`)
            assert_ne!(sq.players[0].primary_pos() & POS_GK, 0, "Team {} slot 0 must be GK", sq_code_str);
            assert_ne!(
                sq.players[11].primary_pos() & POS_GK,
                0,
                "Team {} slot 11 reserve must be GK",
                sq_code_str
            );

            for (p_idx, p) in sq.players.iter().enumerate() {
                let p_name_str = core::str::from_utf8(p.name_bytes()).unwrap();
                let p_clean = p_name_str.trim();
                assert!(
                    !p_clean.is_empty() && p_clean == p_name_str,
                    "Player {}:{} has leading/trailing whitespace: '{}'",
                    sq_code_str,
                    p_idx,
                    p_name_str
                );
                for &real in FORBIDDEN_EXACT_REAL_NAMES {
                    assert!(
                        !p_clean.eq_ignore_ascii_case(real),
                        "Player {} matched exact real name {}",
                        p_clean,
                        real
                    );
                }
                let prof = p.expand();
                for &a in &prof.attrs {
                    assert!((800..=9900).contains(&a));
                }
            }
        }
        assert_eq!(group_counts, [4; 12], "All 12 Groups A-L must have exact 4 teams");
    }

    #[test]
    fn test_all_7_error_pdf_samplers_statistical_properties() {
        let seed = keccak256(b"PDF_CALIBRATION_SEED_2026");
        let mut rng = VrfRng::new(&seed, 42, 1);

        // 1. Gumbel(0, 1): theoretical mean ≈ Euler-Mascheroni γ ≈ 0.5772 (37,828 in Q16.16)
        let mut g_sum: i64 = 0;
        for _ in 0..8_000 {
            g_sum += sample_gumbel_q16(&mut rng) as i64;
        }
        let g_mean = g_sum / 8_000;
        assert!(
            (32_000..=44_000).contains(&g_mean),
            "Gumbel(0,1) Q16 mean {} outside expected ~37,828",
            g_mean
        );

        // 2. Heavy-tailed Student-t(ν=4) vs Standard Normal: Student-t must produce heavier >2.5σ tails!
        let mut norm_tails = 0usize;
        let mut stud_tails = 0usize;
        let thresh = (25 * Q16_ONE) / 10; // 2.5σ
        for _ in 0..10_000 {
            if sample_standard_normal_q16(&mut rng).abs() > thresh {
                norm_tails += 1;
            }
            if sample_student_t_q16(4, &mut rng).abs() > thresh {
                stud_tails += 1;
            }
        }
        assert!(
            stud_tails > norm_tails * 2,
            "Student-t(4) tails ({}) must exceed 2x Gaussian tails ({})",
            stud_tails,
            norm_tails
        );

        // 3. Log-Normal: strictly positive
        for _ in 0..2_000 {
            assert!(sample_lognormal_q16(0, Q16_ONE / 2, &mut rng) > 0);
        }

        // 4. Shifted Ex-Gaussian: strictly >= physiological floor τ_min = 150ms
        let mut exg_sum = 0i64;
        for _ in 0..4_000 {
            let rt = sample_shifted_ex_gaussian_ms(150, 60, 25, 90, &mut rng);
            assert!(rt >= 150);
            exg_sum += rt as i64;
        }
        let exg_mean = exg_sum / 4_000;
        assert!((270..=335).contains(&exg_mean), "Ex-Gaussian mean {} unexpected", exg_mean);

        // 5. Bounded Beta(min=70, max=130, α=5, β=2): strictly in [70..130] & right-peaked (mean ≈ 70 + 60*5/7 ≈ 112.8)
        let mut beta_sum = 0i64;
        for _ in 0..4_000 {
            let v = sample_bounded_beta(70, 130, 5, 2, &mut rng);
            assert!((70..=130).contains(&v));
            beta_sum += v as i64;
        }
        let beta_mean = beta_sum / 4_000;
        assert!((109..=117).contains(&beta_mean), "Beta(5,2) mean {} unexpected", beta_mean);

        // 6. Weibull Hazard: high fatigue load (8500 bps) triggers vastly more pulls than low load (4000 bps)
        let mut low_inj = 0usize;
        let mut high_inj = 0usize;
        for _ in 0..20_000 {
            if sample_weibull_injury_trigger(4_000, 10_000, 5_000, &mut rng) {
                low_inj += 1;
            }
            if sample_weibull_injury_trigger(9_000, 10_000, 5_000, &mut rng) {
                high_inj += 1;
            }
        }
        assert!(high_inj > low_inj * 5, "Weibull high-fatigue pulls ({}) must >> low ({})", high_inj, low_inj);
    }

    #[test]
    fn test_coach_ai_morocco_vs_brazil_and_ronaldu_cb_mismatch() {
        // A. Verify Morocco's Coach AI automatically adopts a compact counter-block vs Brazil!
        let bra = get_nation(8);
        let mar = get_nation(9);
        let tac_mar = select_prematch_tactics(mar, bra);
        let tac_bra = select_prematch_tactics(bra, mar);
        assert_eq!(tac_mar.formation, FORM_4141_LOW);
        assert_eq!(tac_mar.in_possession_style, STYLE_DIRECT_COUNTER);
        assert!(tac_mar.line_height_dm < tac_bra.line_height_dm);

        let mut bra_wins = 0usize;
        let mut draws = 0usize;
        let mut mar_upsets = 0usize;
        let mut mar_poss_sum = 0u64;
        let mut tot_poss_sum = 0u64;
        for m in 0..200u64 {
            let res = run_full_simulated_match(10_000 + m, 8, 9, 5, false, None, None);
            if res.score_home > res.score_away {
                bra_wins += 1;
            } else if res.score_home == res.score_away {
                draws += 1;
            } else {
                mar_upsets += 1;
            }
            mar_poss_sum += res.stats_away.poss_events as u64;
            tot_poss_sum += (res.stats_home.poss_events + res.stats_away.poss_events) as u64;
        }
        let mar_poss_pct = (mar_poss_sum * 100) / tot_poss_sum.max(1);
        println!(
            "[Tactical Matchup] Brazil vs Morocco (200 sims): BRA={} DRAW={} MAR={} | MAR Poss={}%",
            bra_wins, draws, mar_upsets, mar_poss_pct
        );
        assert!(
            mar_poss_pct <= 49,
            "Morocco counter-block should concede majority possession to Brazil (got {}%)",
            mar_poss_pct
        );
        assert!(
            bra_wins > mar_upsets && mar_upsets >= 14 && draws >= 25,
            "Unrealistic Brazil/Draw/Morocco distribution: {}/{}/{}",
            bra_wins,
            draws,
            mar_upsets
        );

        // B. Role-Mismatch Proof: `Kristiano Ronaldu` (Portugal #10) at `PoacherST` vs `StopperCB`!
        let por = get_nation(40);
        let ronaldu_prof = por.players[10].expand();
        let fit_st = evaluate_role_fit(&ronaldu_prof, POS_ST, ROLE_POACHER_ST);
        let fit_cb = evaluate_role_fit(&ronaldu_prof, POS_CB, ROLE_STOPPER_CB);
        assert_eq!(fit_st.familiarity_bps, 10_000);
        assert_eq!(fit_cb.familiarity_bps, 3_500);
        assert!(fit_st.effective_rating_bps > 8_200);
        assert!(fit_cb.effective_rating_bps < 2_200);
        assert!(fit_cb.spatial_drift_dm > fit_st.spatial_drift_dm * 8);
        assert!(fit_cb.clumsy_foul_mult_bps > 24_000);

        // Compare 200 matches of Portugal vs Spain: Natural XI vs Ronaldu swapped into CB slot #3!
        let natural_xi: [u8; 11] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mismatched_xi: [u8; 11] = [0, 1, 2, 10, 4, 5, 6, 7, 8, 9, 3]; // Ronaldu(#10) at CB, Inasiu(#3) at ST!

        let mut nat_ga = 0u32;
        let mut nat_gf = 0u32;
        let mut mis_ga = 0u32;
        let mut mis_gf = 0u32;
        for m in 0..200u64 {
            let r_nat = run_full_simulated_match(20_000 + m, 40, 28, 5, false, Some(&natural_xi), None);
            let r_mis = run_full_simulated_match(20_000 + m, 40, 28, 5, false, Some(&mismatched_xi), None);
            nat_gf += r_nat.score_home as u32;
            nat_ga += r_nat.score_away as u32;
            mis_gf += r_mis.score_home as u32;
            mis_ga += r_mis.score_away as u32;
        }
        let nat_gd = (nat_gf as i32) - (nat_ga as i32);
        let mis_gd = (mis_gf as i32) - (mis_ga as i32);
        println!(
            "[Role Mismatch] Ronaldu Fit ST={}bps vs CB={}bps (drift={}dm, foul_mult={}bps) | Portugal vs Spain (200 sims): Natural (GF={} GA={} GD={}) vs Ronaldu@CB (GF={} GA={} GD={})",
            fit_st.effective_rating_bps, fit_cb.effective_rating_bps, fit_cb.spatial_drift_dm, fit_cb.clumsy_foul_mult_bps,
            nat_gf, nat_ga, nat_gd, mis_gf, mis_ga, mis_gd
        );
        assert!(
            nat_gd > mis_gd + 25,
            "Swapping Ronaldu into CB must significantly hurt goal difference (Natural GD={} vs Mismatch GD={})",
            nat_gd,
            mis_gd
        );
    }

    #[test]
    fn test_world_world_cup_macro_statistical_calibration_400_matches() {
        let n_matches = 400u64;
        let mut tot_goals = 0u64;
        let mut tot_draws = 0u64;
        let mut tot_passes_att = 0u64;
        let mut tot_passes_cmp = 0u64;
        let mut tot_shots = 0u64;
        let mut tot_sot = 0u64;
        let mut tot_fouls = 0u64;
        let mut tot_yellows = 0u64;
        let mut tot_reds = 0u64;
        let mut tot_corners = 0u64;
        let mut tot_offsides = 0u64;
        let mut tot_injuries = 0u64;

        for m in 0..n_matches {
            let h = ((m * 7) % 48) as u8;
            let mut a = ((m * 13 + 3) % 48) as u8;
            if a == h {
                a = (h + 1) % 48;
            }
            let venue = (m % 16) as u8;
            let ms = run_full_simulated_match(50_000 + m, h, a, venue, false, None, None);

            tot_goals += (ms.score_home + ms.score_away) as u64;
            if ms.score_home == ms.score_away {
                tot_draws += 1;
            }
            tot_passes_att += (ms.stats_home.passes_att + ms.stats_away.passes_att) as u64;
            tot_passes_cmp += (ms.stats_home.passes_cmp + ms.stats_away.passes_cmp) as u64;
            tot_shots += (ms.stats_home.shots + ms.stats_away.shots) as u64;
            tot_sot += (ms.stats_home.shots_on_target + ms.stats_away.shots_on_target) as u64;
            tot_fouls += (ms.stats_home.fouls + ms.stats_away.fouls) as u64;
            tot_yellows += (ms.stats_home.yellows + ms.stats_away.yellows) as u64;
            tot_reds += (ms.stats_home.reds + ms.stats_away.reds) as u64;
            tot_corners += (ms.stats_home.corners + ms.stats_away.corners) as u64;
            tot_offsides += (ms.stats_home.offsides + ms.stats_away.offsides) as u64;
            tot_injuries += (ms.stats_home.injuries + ms.stats_away.injuries) as u64;
        }

        let goals_per_match_x100 = (tot_goals * 100) / n_matches;
        let draw_pct = (tot_draws * 100) / n_matches;
        let shots_per_match_x10 = (tot_shots * 10) / n_matches;
        let pass_cmp_pct = (tot_passes_cmp * 100) / tot_passes_att.max(1);
        let yellows_per_match_x10 = (tot_yellows * 10) / n_matches;
        let corners_per_match_x10 = (tot_corners * 10) / n_matches;
        println!(
            "[International Calibration 400 Matches] Goals/m={}.{:02} | Draw={}% | Shots/m={}.{} (SoT/m={}.{}) | PassCmp={}% | Fouls/m={}.{} | Yellows/m={}.{} | Reds/m=0.{:02} | Corners/m={}.{} | Offsides/m={}.{} | Injuries/m=0.{:02}",
            goals_per_match_x100 / 100, goals_per_match_x100 % 100,
            draw_pct,
            shots_per_match_x10 / 10, shots_per_match_x10 % 10,
            (tot_sot * 10 / n_matches) / 10, (tot_sot * 10 / n_matches) % 10,
            pass_cmp_pct,
            (tot_fouls * 10 / n_matches) / 10, (tot_fouls * 10 / n_matches) % 10,
            yellows_per_match_x10 / 10, yellows_per_match_x10 % 10,
            (tot_reds * 100) / n_matches,
            corners_per_match_x10 / 10, corners_per_match_x10 % 10,
            (tot_offsides * 10 / n_matches) / 10, (tot_offsides * 10 / n_matches) % 10,
            (tot_injuries * 100) / n_matches
        );

        // Assert realistic International World Cup statistical corridors!
        assert!(
            (205..=340).contains(&goals_per_match_x100),
            "Goals/match x100 = {} outside International realistic corridor [2.05..3.40]",
            goals_per_match_x100
        );
        assert!(
            (17..=34).contains(&draw_pct),
            "90m Draw % = {}% outside realistic [17%..34%]",
            draw_pct
        );
        assert!(
            (150..=340).contains(&shots_per_match_x10),
            "Shots/match x10 = {} outside realistic [15.0..34.0]",
            shots_per_match_x10
        );
        assert!(
            (72..=92).contains(&pass_cmp_pct),
            "Pass completion % = {}% outside realistic [72%..92%]",
            pass_cmp_pct
        );
        assert!(tot_sot > 0 && tot_fouls > 0 && yellows_per_match_x10 >= 15 && corners_per_match_x10 >= 45);
        let _ = (tot_reds, tot_offsides, tot_injuries);
    }

    #[test]
    fn test_onchain_hps_vrf_daisy_chain_1_block_cadence() {
        mock::reset();

        const ADMIN: [u8; 20] = [0xAA; 20];
        const ID_REG: [u8; 20] = [0xBB; 20];
        const BEACON: [u8; 20] = [0xCC; 20];
        const LWC_ADDR: [u8; 20] = [0xDD; 20];

        // Minimal mock `vrf-beacon` handler returning deterministic `req_id` on `requestRandomness`
        fn mock_vrf_beacon(cd: &[u8]) -> i32 {
            let sel = selector("requestRandomness(bytes32,uint64)");
            if cd.len() >= 36 && cd[0..4] == sel {
                let n = storage::get_u64(b"mock:seq").saturating_add(1);
                storage::set_u64(b"mock:seq", n);
                let mut pre = [0u8; 40];
                pre[0..32].copy_from_slice(&cd[4..36]);
                pre[32..40].copy_from_slice(&n.to_be_bytes());
                let req_id = keccak256(&pre);
                storage::set(b"mock:last_req", &req_id);
                ret::write_word(&req_id);
                return 0;
            }
            -1
        }

        mock::register_hps_with_code_hash(BEACON, [0x11; 32], mock_vrf_beacon);
        mock::register_hps_with_code_hash(LWC_ADDR, [0x22; 32], dispatch_calldata);

        // 1. Initialize `lexi-world-cup`
        mock::set_self_address(LWC_ADDR);
        mock::set_sender(ADMIN);
        mock::set_block_number(100);
        let init_cd = CallEncoder::<256>::new(selector("initialize(address,address,uint64,string)"))
            .push_address(&ID_REG)
            .push_address(&BEACON)
            .push_u64(4)
            .push_u64(128)
            .push_dynamic_bytes_tail(b"Lexi World Cup S01");
        assert_eq!(dispatch_calldata(init_cd.as_slice()), 0);

        // 2. Start World Cup Knockout Exhibition (`France #32 vs Argentina #36` at `MetLyfe #5`)
        let start_cd = CallEncoder::<132>::new(selector("startExhibitionMatch(uint64,uint64,uint64,bool)"))
            .push_u64(32)
            .push_u64(36)
            .push_u64(5)
            .push_bool(true);
        assert_eq!(dispatch_calldata(start_cd.as_slice()), 0);

        // 3. Step block-by-block (`1` VRF fulfillment per block) until match reaches `PHASE_FINISHED`!
        let mut block = 101u64;
        let mut finished = false;
        while block < 250 {
            let mut req_id = [0u8; 32];
            mock::set_self_address(BEACON);
            assert_eq!(storage::get_into(b"mock:last_req", &mut req_id), Some(32));

            let mut seed_pre = [0u8; 40];
            seed_pre[0..32].copy_from_slice(&req_id);
            seed_pre[32..40].copy_from_slice(&block.to_be_bytes());
            let random_out = keccak256(&seed_pre);

            mock::set_self_address(LWC_ADDR);
            mock::set_sender(BEACON);
            mock::set_block_number(block);
            let ful_cd = CallEncoder::<196>::new(selector(
                "onVrfFulfilled(bytes32,bytes32,bytes32,uint64,uint64)",
            ))
            .push_bytes32(&req_id)
            .push_bytes32(&random_out)
            .push_bytes32(&random_out)
            .push_u64(1)
            .push_u64(0x0F);
            assert_eq!(dispatch_calldata(ful_cd.as_slice()), 0);

            // Inspect live `MatchState`
            let mut raw = [0u8; MatchState::BYTE_LEN];
            assert_eq!(storage::get_into(key_match_state(1).as_slice(), &mut raw), Some(MatchState::BYTE_LEN));
            let ms = MatchState::decode(&raw).unwrap();
            if ms.phase == PHASE_FINISHED {
                finished = true;
                // Knockout match MUST determine a winner (either in 90m, 120m ET, or Penalty Shootout!)
                assert!(
                    ms.score_home != ms.score_away || ms.pens_home != ms.pens_away,
                    "Knockout match must produce a decisive winner!"
                );
                break;
            }
            block += 1;
        }
        assert!(finished, "1-block VRF daisy-chain must complete the match within ~92-125 blocks!");

        // Verify `getLiveMatchForecast(1)` & `getMatchForecastHistory(1)` populated every single block!
        let mut hist_buf = [0u8; MAX_FORECAST_HISTORY_TICKS * MatchForecastTick::BYTE_LEN];
        let hist_n = storage::get_into(key_match_forecast_history(1).as_slice(), &mut hist_buf).unwrap_or(0);
        assert!(
            hist_n >= 90 * MatchForecastTick::BYTE_LEN,
            "Expected >= 90 per-block forecast ticks stored, got {} bytes",
            hist_n
        );
    }

    #[test]
    fn test_per_block_live_forecast_pricing_and_brier_calibration() {
        use crate::lsm_engine::SP_PENALTY;

        // 1. Relative Strength & Conservation (`Brazil vs Morocco` vs `Spain vs Curacao`)
        let ms_bra_mar = create_initial_match_state(1, 0, 0, false, 8, 9, 5, None, None);
        let forecast_bm = compute_live_match_forecast(&ms_bra_mar);
        assert_eq!(
            forecast_bm.p_home_win_90_bps + forecast_bm.p_draw_90_bps + forecast_bm.p_away_win_90_bps,
            10_000
        );
        assert_eq!(forecast_bm.p_home_advance_bps + forecast_bm.p_away_advance_bps, 10_000);
        assert_eq!(
            forecast_bm.p_next_goal_home_bps + forecast_bm.p_next_goal_none_bps + forecast_bm.p_next_goal_away_bps,
            10_000
        );
        assert!(
            forecast_bm.p_home_win_90_bps > forecast_bm.p_away_win_90_bps + 1_200,
            "Brazil pre-match win prob ({}) must meaningfully exceed Morocco ({})",
            forecast_bm.p_home_win_90_bps,
            forecast_bm.p_away_win_90_bps
        );

        // 2. Immediate Role-Mismatch Forecast (`Portugal Natural XI` vs `Ronaldu @ Stopper CB` vs Spain)
        let nat_xi: [u8; 11] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mis_xi: [u8; 11] = [0, 1, 2, 10, 4, 5, 6, 7, 8, 9, 3];
        let ms_por_nat = create_initial_match_state(2, 0, 0, false, 40, 28, 5, Some(&nat_xi), None);
        let ms_por_mis = create_initial_match_state(3, 0, 0, false, 40, 28, 5, Some(&mis_xi), None);
        let o_nat = compute_live_match_forecast(&ms_por_nat);
        let o_mis = compute_live_match_forecast(&ms_por_mis);
        println!(
            "[Live Forecast Role-Mismatch @ 00:00] POR vs ESP Natural: POR={}bps DRAW={}bps ESP={}bps (Pwr {}/{}) | Ronaldu@CB: POR={}bps DRAW={}bps ESP={}bps (Pwr {}/{})",
            o_nat.p_home_win_90_bps, o_nat.p_draw_90_bps, o_nat.p_away_win_90_bps,
            o_nat.eff_strength_home_bps, o_nat.eff_strength_away_bps,
            o_mis.p_home_win_90_bps, o_mis.p_draw_90_bps, o_mis.p_away_win_90_bps,
            o_mis.eff_strength_home_bps, o_mis.eff_strength_away_bps
        );
        assert!(
            o_nat.p_home_win_90_bps > o_mis.p_home_win_90_bps + 1_400,
            "Forecast engine must slash Portugal win prob when Ronaldu is placed at CB!"
        );

        // 3. Monotonic Live State Responses: Goal, Red Card, Spotted Penalty, & Late Clock Decay
        let mut ms_live = ms_bra_mar;
        ms_live.clock_sec = 55 * 60;
        ms_live.phase = lsm_engine::PHASE_SECOND_HALF;
        let o_base = compute_live_match_forecast(&ms_live);

        // 3a. Home Goal (`1-0` at `55:00`)
        let mut ms_goal = ms_live;
        ms_goal.score_home = 1;
        let o_goal = compute_live_match_forecast(&ms_goal);
        assert!(o_goal.p_home_win_90_bps > o_base.p_home_win_90_bps + 2_500);
        assert!(o_goal.p_over_25_bps > o_base.p_over_25_bps + 1_500);

        // 3b. Home Straight Red Card (`10v11` at `0-0`, `55:00`)
        let mut ms_red = ms_live;
        ms_red.lineup_home[3].flags |= 2;
        let o_red = compute_live_match_forecast(&ms_red);
        assert!(o_red.p_home_win_90_bps + 900 < o_base.p_home_win_90_bps);
        assert!(o_red.p_away_win_90_bps > o_base.p_away_win_90_bps + 800);

        // 3c. Spotted Penalty Kick (`SP_PENALTY` for Home at `0-0`, `55:00`)
        let mut ms_pen = ms_live;
        ms_pen.poss_team = 0;
        ms_pen.set_piece_kind = SP_PENALTY;
        let o_pen = compute_live_match_forecast(&ms_pen);
        assert_eq!(o_pen.is_danger_state, 1);
        assert!(
            o_pen.p_home_win_90_bps > o_base.p_home_win_90_bps + 1_800,
            "Spotted penalty must immediately factor in +0.78 xG (base={} vs pen={})",
            o_base.p_home_win_90_bps,
            o_pen.p_home_win_90_bps
        );

        // 3d. Clock Decay (`0-0` at `87:00` -> Draw > 65%, Over 2.5 < 6%)
        let mut ms_late = ms_live;
        ms_late.clock_sec = 87 * 60;
        let o_late = compute_live_match_forecast(&ms_late);
        assert!(o_late.p_draw_90_bps > 6_200 && o_late.p_over_25_bps < 600);

        // 4. Empirical Calibration Across 300 Simulated Matches (Predicted vs Realized Win & Over 2.5!)
        let n_cal = 300u64;
        let mut pred_home_sum = 0u64;
        let mut real_home_wins = 0u64;
        let mut pred_o25_sum = 0u64;
        let mut real_o25_hits = 0u64;

        for m in 0..n_cal {
            let h = ((m * 11) % 48) as u8;
            let mut a = ((m * 17 + 5) % 48) as u8;
            if a == h {
                a = (h + 1) % 48;
            }
            let venue = (m % 16) as u8;
            let init_ms = create_initial_match_state(70_000 + m, 0, 0, false, h, a, venue, None, None);
            let pre_forecast = compute_live_match_forecast(&init_ms);
            pred_home_sum += pre_forecast.p_home_win_90_bps as u64;
            pred_o25_sum += pre_forecast.p_over_25_bps as u64;

            let fin_ms = run_full_simulated_match(70_000 + m, h, a, venue, false, None, None);
            if fin_ms.score_home > fin_ms.score_away {
                real_home_wins += 10_000;
            }
            if (fin_ms.score_home + fin_ms.score_away) >= 3 {
                real_o25_hits += 10_000;
            }
            let fin_forecast = compute_live_match_forecast(&fin_ms);
            assert_eq!(
                fin_forecast.p_home_win_90_bps + fin_forecast.p_draw_90_bps + fin_forecast.p_away_win_90_bps,
                10_000
            );
        }

        let mean_pred_h = (pred_home_sum / n_cal) as i32;
        let mean_real_h = (real_home_wins / n_cal) as i32;
        let mean_pred_o25 = (pred_o25_sum / n_cal) as i32;
        let mean_real_o25 = (real_o25_hits / n_cal) as i32;
        println!(
            "[Live Forecast Calibration 300 Matches] HomeWin Pred={}bps vs Realized={}bps | Over2.5 Pred={}bps vs Realized={}bps",
            mean_pred_h, mean_real_h, mean_pred_o25, mean_real_o25
        );
        assert!(
            (mean_pred_h - mean_real_h).abs() <= 650 && (mean_pred_o25 - mean_real_o25).abs() <= 750,
            "Forecast model must closely match empirical LSM frequencies: H({} vs {}), O2.5({} vs {})",
            mean_pred_h,
            mean_real_h,
            mean_pred_o25,
            mean_real_o25
        );
    }

    #[test]
    fn test_full_sequential_world_cup_group_qf_sf_final_and_auto_new_season() {
        mock::reset();

        const ADMIN: [u8; 20] = [0xAA; 20];
        const ID_REG: [u8; 20] = [0xBB; 20];
        const BEACON: [u8; 20] = [0xCC; 20];
        const LWC_ADDR: [u8; 20] = [0xDD; 20];

        fn mock_vrf_beacon(cd: &[u8]) -> i32 {
            let sel = selector("requestRandomness(bytes32,uint64)");
            if cd.len() >= 36 && cd[0..4] == sel {
                let n = storage::get_u64(b"mock:seq").saturating_add(1);
                storage::set_u64(b"mock:seq", n);
                let mut pre = [0u8; 40];
                pre[0..32].copy_from_slice(&cd[4..36]);
                pre[32..40].copy_from_slice(&n.to_be_bytes());
                let req_id = keccak256(&pre);
                storage::set(b"mock:last_req", &req_id);
                ret::write_word(&req_id);
                return 0;
            }
            -1
        }

        mock::register_hps_with_code_hash(BEACON, [0x11; 32], mock_vrf_beacon);
        mock::register_hps_with_code_hash(LWC_ADDR, [0x22; 32], dispatch_calldata);

        // Initialize `lexi-world-cup` & start World Cup Season #1!
        mock::set_self_address(LWC_ADDR);
        mock::set_sender(ADMIN);
        mock::set_block_number(500);
        let init_cd = CallEncoder::<256>::new(selector("initialize(address,address,uint64,string)"))
            .push_address(&ID_REG)
            .push_address(&BEACON)
            .push_u64(4)
            .push_u64(128)
            .push_dynamic_bytes_tail(b"Lexi World Cup Perpetual");
        assert_eq!(dispatch_calldata(init_cd.as_slice()), 0);

        let start_wc = CallEncoder::<16>::new(selector("startWorldCupSeason()"));
        assert_eq!(dispatch_calldata(start_wc.as_slice()), 0);
        assert_eq!(storage::get_u64(KEY_ACTIVE_MATCH), 1);

        // Verify calling `startExhibitionMatch` mid-match NEVER starts a parallel match — it queues it!
        let exh_cd = CallEncoder::<132>::new(selector("startExhibitionMatch(uint64,uint64,uint64,bool)"))
            .push_u64(8)
            .push_u64(9)
            .push_u64(5)
            .push_bool(false);
        assert_eq!(dispatch_calldata(exh_cd.as_slice()), 0);
        assert_eq!(
            storage::get_u64(KEY_ACTIVE_MATCH),
            1,
            "Active match must remain #1 — zero parallel matches allowed!"
        );

        let mut block = 501u64;
        let mut prev_active = 1u64;
        let mut saw_queued_exhibition = false;
        let mut saw_quarter_final = false;
        let mut saw_semi_final = false;
        let mut saw_final = false;
        let mut reached_season_3 = false;

        // Step across 2 COMPLETE World Cups (`31 * 2 + 1` queued exhibition = 63 sequential matches!)
        while block < 9_500 {
            let mut req_id = [0u8; 32];
            mock::set_self_address(BEACON);
            assert_eq!(storage::get_into(b"mock:last_req", &mut req_id), Some(32));

            let mut seed_pre = [0u8; 40];
            seed_pre[0..32].copy_from_slice(&req_id);
            seed_pre[32..40].copy_from_slice(&block.to_be_bytes());
            let random_out = keccak256(&seed_pre);

            mock::set_self_address(LWC_ADDR);
            mock::set_sender(BEACON);
            mock::set_block_number(block);
            let ful_cd = CallEncoder::<196>::new(selector(
                "onVrfFulfilled(bytes32,bytes32,bytes32,uint64,uint64)",
            ))
            .push_bytes32(&req_id)
            .push_bytes32(&random_out)
            .push_bytes32(&random_out)
            .push_u64(1)
            .push_u64(0x0F);
            assert_eq!(dispatch_calldata(ful_cd.as_slice()), 0);

            let cur_active = storage::get_u64(KEY_ACTIVE_MATCH);
            if cur_active != prev_active {
                // Sequential invariant: new match MUST equal `prev_active + 1` AND previous match MUST be `PHASE_FINISHED`!
                assert_eq!(cur_active, prev_active + 1);
                let mut prev_raw = [0u8; MatchState::BYTE_LEN];
                assert_eq!(
                    storage::get_into(key_match_state(prev_active).as_slice(), &mut prev_raw),
                    Some(MatchState::BYTE_LEN)
                );
                let prev_ms = MatchState::decode(&prev_raw).unwrap();
                assert_eq!(prev_ms.phase, PHASE_FINISHED);

                let mut cur_raw = [0u8; MatchState::BYTE_LEN];
                assert_eq!(
                    storage::get_into(key_match_state(cur_active).as_slice(), &mut cur_raw),
                    Some(MatchState::BYTE_LEN)
                );
                let cur_ms = MatchState::decode(&cur_raw).unwrap();
                if cur_active == 2 {
                    assert_eq!(cur_ms.tournament_id, 0);
                    assert_eq!((cur_ms.home_team, cur_ms.away_team), (8, 9));
                    saw_queued_exhibition = true;
                }
                if cur_ms.stage_code == 4 {
                    saw_quarter_final = true;
                } else if cur_ms.stage_code == 5 {
                    saw_semi_final = true;
                } else if cur_ms.stage_code == 7 {
                    saw_final = true;
                }
                if cur_ms.tournament_id == 3 {
                    reached_season_3 = true;
                    break;
                }
                prev_active = cur_active;
            }
            block += 1;
        }

        assert!(saw_queued_exhibition, "Queued exhibition must run sequentially after Match #1");
        assert!(saw_quarter_final, "Tournament must advance through Quarter-Finals");
        assert!(saw_semi_final, "Tournament must advance through Semi-Finals");
        assert!(saw_final, "Tournament must advance through World Cup Final");
        assert!(
            reached_season_3,
            "Two consecutive 31-match World Cups must complete and auto-start Season #3 immediately!"
        );

        let mut tbuf = [0u8; TOURN_STATE_BYTES];
        assert!(load_tournament_buf(&mut tbuf));
        assert_eq!(get_season_id(&tbuf), 3);
        assert_eq!(tournament::get_completed_seasons(&tbuf), 2);
        assert_eq!(tbuf[29], 2);
        let c0 = tournament::OFF_CHAMPIONS;
        let c1 = tournament::OFF_CHAMPIONS + 16;
        assert_ne!(tbuf[c0 + 8], tournament::TEAM_TBD);
        assert_ne!(tbuf[c1 + 8], tournament::TEAM_TBD);
        assert_ne!(
            tbuf[c0 + 8], tbuf[c0 + 9],
            "Champion and Runner-Up must be distinct nations"
        );
    }

    #[test]
    fn test_cross_match_elo_form_suspensions_and_outright_forecast_brazil_slump() {
        let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
        init_default_nation_dynamics(&mut nd);

        // Pick a Season seed that draws Brazil (`team_id = 8`) into the 16-nation World Cup!
        let mut tbuf = [0u8; TOURN_STATE_BYTES];
        let mut brazil_slot = None;
        for seed_b in 0..32u8 {
            draw_new_season_in_place(&mut tbuf, &nd, 1, &[seed_b; 32]);
            for i in 0..tournament::TOURN_TEAMS {
                if tbuf[tournament::OFF_TEAMS + i * 12] == 8 {
                    brazil_slot = Some(i);
                    break;
                }
            }
            if brazil_slot.is_some() {
                break;
            }
        }
        let b_slot = brazil_slot.expect("Brazil must be drawn in one of 32 deterministic seeds");
        let b_doff = tournament::OFF_TEAM_DYNAMICS + b_slot * 10;

        // Verify Outright Cup Win probabilities sum to exact `10_000` bps (`100.00%`) at Season start!
        let sum_start: u32 = (0..tournament::TOURN_TEAMS)
            .map(|i| {
                let o = tournament::OFF_TEAM_DYNAMICS + i * 10;
                u16::from_be_bytes([tbuf[o + 6], tbuf[o + 7]]) as u32
            })
            .sum();
        assert_eq!(sum_start, 10_000);
        let bra_outright_pre = u16::from_be_bytes([tbuf[b_doff + 6], tbuf[b_doff + 7]]);
        assert!(
            bra_outright_pre >= 900,
            "Brazil should start as a top tournament favourite (>= 9%), got {} bps",
            bra_outright_pre
        );

        // Baseline pre-tournament Brazil (`8`) vs Morocco (`9`) Match 00:00 forecast:
        let pre_bra = read_team_dynamic_ctx(&nd, 8);
        let pre_mar = read_team_dynamic_ctx(&nd, 9);
        let ms_pre = create_initial_match_state_with_dynamics(
            1, 1, 1, false, 8, 9, 5, None, None, pre_bra, pre_mar,
        );
        let forecast_pre = compute_live_match_forecast(&ms_pre);

        // Now simulate Brazil underperforming badly in Match 1 (losing 0-2 with 0.45 vs 2.15 xG + straight red on CB #3)
        // against a lower-rated group opponent!
        let grp_idx = tbuf[tournament::OFF_TEAMS + b_slot * 12 + 1];
        let opp1 = (0..tournament::TOURN_TEAMS)
            .map(|i| tbuf[tournament::OFF_TEAMS + i * 12])
            .find(|&tid| tid != 8 && get_nation(tid).world_elo < 1900)
            .unwrap_or(1);
        let mut upset_m1 = create_initial_match_state_with_dynamics(
            10,
            1,
            1,
            false,
            8,
            opp1,
            5,
            None,
            None,
            read_team_dynamic_ctx(&nd, 8),
            read_team_dynamic_ctx(&nd, opp1),
        );
        upset_m1.phase = PHASE_FINISHED;
        upset_m1.clock_sec = 5_580;
        upset_m1.score_home = 0;
        upset_m1.score_away = 2;
        upset_m1.stats_home.xg_centi = 45;
        upset_m1.stats_away.xg_centi = 215;
        let sent_off_sq_idx = upset_m1.lineup_home[3].squad_idx;
        upset_m1.lineup_home[3].flags |= 2; // Red card!

        update_dynamics_after_match(&mut nd, &upset_m1);
        let after_m1_bra = read_team_dynamic_ctx(&nd, 8);
        assert!(
            after_m1_bra.live_elo + 35 <= pre_bra.live_elo,
            "Brazil live ELO must drop significantly after upset loss: {} -> {}",
            pre_bra.live_elo,
            after_m1_bra.live_elo
        );
        assert!(
            after_m1_bra.form_bps <= 9_650,
            "Brazil form_bps must drop after underperforming expectations: {}",
            after_m1_bra.form_bps
        );
        assert_eq!(
            after_m1_bra.suspended_mask,
            1u32 << sent_off_sq_idx,
            "Sent-off starter must carry 1-match suspension into Match 2!"
        );

        // Verify Match 2 Starting XI automatically benches the suspended starter & promotes a bench replacement!
        let mut draw_m2 = create_initial_match_state_with_dynamics(
            11,
            1,
            1,
            false,
            8,
            opp1,
            5,
            None,
            None,
            after_m1_bra,
            read_team_dynamic_ctx(&nd, opp1),
        );
        assert!(
            draw_m2.lineup_home.iter().all(|sl| sl.squad_idx != sent_off_sq_idx),
            "Suspended starter #{} must NOT appear in Match 2 starting XI!",
            sent_off_sq_idx
        );
        assert!(
            draw_m2.lineup_home.iter().any(|sl| sl.squad_idx >= 11),
            "A tactical bench player (11..17) must step into Match 2 starting XI!"
        );

        // Brazil draws Match 2 (1-1, xG 0.90 vs 1.40) — still below favourite expectations!
        draw_m2.phase = PHASE_FINISHED;
        draw_m2.clock_sec = 5_580;
        draw_m2.score_home = 1;
        draw_m2.score_away = 1;
        draw_m2.stats_home.xg_centi = 90;
        draw_m2.stats_away.xg_centi = 140;
        update_dynamics_after_match(&mut nd, &draw_m2);

        let after_m2_bra = read_team_dynamic_ctx(&nd, 8);
        assert_eq!(
            after_m2_bra.suspended_mask, 0,
            "1-match red-card ban must clear automatically once served in Match 2!"
        );

        // Record group standings loss + draw for Brazil and verify Outright Cup Win probability plunged!
        let b_toff = tournament::OFF_TEAMS + b_slot * 12;
        tbuf[b_toff + 3] = 2; // played = 2
        tbuf[b_toff + 5] = 1; // 1 draw
        tbuf[b_toff + 6] = 1; // 1 loss
        tbuf[b_toff + 7] = 1; // GF = 1
        tbuf[b_toff + 8] = 3; // GA = 3
        tbuf[b_toff + 9] = 1; // PTS = 1
        // Give two group rivals wins so Brazil is under real group-stage pressure
        for i in 0..tournament::TOURN_TEAMS {
            let to = tournament::OFF_TEAMS + i * 12;
            if i != b_slot && tbuf[to + 1] == grp_idx {
                tbuf[to + 3] = 2;
                tbuf[to + 4] = 1;
                tbuf[to + 5] = 1;
                tbuf[to + 7] = 3;
                tbuf[to + 8] = 1;
                tbuf[to + 9] = 4;
            }
        }
        tournament::recompute_group_rankings(&mut tbuf, &nd);
        tournament::recompute_season_dynamics_and_forecasts(&mut tbuf, &nd);

        let bra_outright_post = u16::from_be_bytes([tbuf[b_doff + 6], tbuf[b_doff + 7]]);
        let sum_post: u32 = (0..tournament::TOURN_TEAMS)
            .map(|i| {
                let o = tournament::OFF_TEAM_DYNAMICS + i * 10;
                u16::from_be_bytes([tbuf[o + 6], tbuf[o + 7]]) as u32
            })
            .sum();
        assert_eq!(sum_post, 10_000);
        assert!(
            bra_outright_post * 2 < bra_outright_pre,
            "Brazil outright Cup Win prob must drop by >50% after 0-2 loss + 1-1 draw ({} -> {} bps)",
            bra_outright_pre,
            bra_outright_post
        );

        // And verify next-match pre-kickoff win probability vs Morocco (`9`) is meaningfully lower!
        let ms_post = create_initial_match_state_with_dynamics(
            12, 1, 1, false, 8, 9, 5, None, None, after_m2_bra, pre_mar,
        );
        let forecast_post = compute_live_match_forecast(&ms_post);
        println!(
            "[Brazil Tournament Slump] ELO {}->{} | Form 100.0%->{}.{}% | Next-Match Win vs MAR {}->{} bps | Outright Cup Win {}->{} bps",
            pre_bra.live_elo,
            after_m2_bra.live_elo,
            after_m2_bra.form_bps / 100,
            (after_m2_bra.form_bps % 100) / 10,
            forecast_pre.p_home_win_90_bps,
            forecast_post.p_home_win_90_bps,
            bra_outright_pre,
            bra_outright_post
        );
        assert!(
            forecast_post.p_home_win_90_bps + 550 <= forecast_pre.p_home_win_90_bps,
            "Slumping Brazil next-match win prob ({}) must drop meaningfully vs pre-tournament ({})",
            forecast_post.p_home_win_90_bps,
            forecast_pre.p_home_win_90_bps
        );
    }

    #[test]
    fn test_multi_season_anti_drift_champion_carry_and_upset_variance() {
        // 1. Champion Carry Verification: if Brazil (`8`, base ELO 2045) wins Season #1 (`live_elo = 2115`),
        //    after `decay_dynamics_for_new_season` it MUST start Season #2 above baseline (`> 2045`)
        //    and with a higher pre-kickoff probability vs Morocco (`9`) than baseline!
        let mut nd_base = [0u8; NATION_DYN_TOTAL_BYTES];
        init_default_nation_dynamics(&mut nd_base);
        let base_bra_ctx = read_team_dynamic_ctx(&nd_base, 8);
        let base_mar_ctx = read_team_dynamic_ctx(&nd_base, 9);
        let ms_base = create_initial_match_state_with_dynamics(
            1, 2, 1, false, 8, 9, 5, None, None, base_bra_ctx, base_mar_ctx,
        );
        let fc_base = compute_live_match_forecast(&ms_base);

        let mut nd_champ = nd_base;
        // Brazil surged to 2115 ELO & 108% form while winning Season #1
        nd_champ[8 * 12..8 * 12 + 2].copy_from_slice(&2_115u16.to_be_bytes());
        nd_champ[8 * 12 + 2..8 * 12 + 4].copy_from_slice(&10_800u16.to_be_bytes());
        decay_dynamics_for_new_season(&mut nd_champ, 2, 8, &[0x42u8; 32]);

        let champ_bra_ctx = read_team_dynamic_ctx(&nd_champ, 8);
        assert!(
            champ_bra_ctx.live_elo >= base_bra_ctx.live_elo + 20,
            "Defending Champion Brazil must start Season #2 above baseline ELO ({} vs {})",
            champ_bra_ctx.live_elo,
            base_bra_ctx.live_elo
        );
        let ms_champ = create_initial_match_state_with_dynamics(
            2, 2, 1, false, 8, 9, 5, None, None, champ_bra_ctx, base_mar_ctx,
        );
        let fc_champ = compute_live_match_forecast(&ms_champ);
        assert!(
            fc_champ.p_home_win_90_bps > fc_base.p_home_win_90_bps,
            "Defending Champion Brazil must start Season #2 with higher win prob ({} > {} bps)",
            fc_champ.p_home_win_90_bps,
            fc_base.p_home_win_90_bps
        );

        // 2. Multi-Season Stationarity & Organic Upset Variance Across 24 Full World Cups (`744` Sequential Matches!)
        let mut nd = [0u8; NATION_DYN_TOTAL_BYTES];
        init_default_nation_dynamics(&mut nd);
        let init_mean_elo: i64 = (0..48u8)
            .map(|t| read_team_dynamic_ctx(&nd, t).live_elo as i64)
            .sum::<i64>()
            / 48;

        let mut tbuf = [0u8; TOURN_STATE_BYTES];
        let mut title_counts = [0u32; 48];
        let mut top_seed_wins = 0u32;
        let n_seasons = 24u64;
        let mut match_seq = 1u64;

        for s in 1..=n_seasons {
            let mut seed_pre = [0u8; 16];
            seed_pre[0..8].copy_from_slice(b"ANTIDRFT");
            seed_pre[8..16].copy_from_slice(&s.to_be_bytes());
            let draw_seed = keccak256(&seed_pre);
            draw_new_season_in_place(&mut tbuf, &nd, s, &draw_seed);

            // Identify pre-tournament #1 favourite among the 16 drawn teams
            let mut top_fav_team = 0u8;
            let mut top_fav_bps = 0u16;
            for i in 0..16usize {
                let tid = tbuf[tournament::OFF_TEAMS + i * 12];
                let doff = tournament::OFF_TEAM_DYNAMICS + i * 10;
                let p_bps = u16::from_be_bytes([tbuf[doff + 6], tbuf[doff + 7]]);
                if p_bps > top_fav_bps {
                    top_fav_bps = p_bps;
                    top_fav_team = tid;
                }
            }
            assert!(
                top_fav_bps <= 3_200,
                "Season #{} top seed outright prob ({} bps) must not be over-concentrated (>32%)",
                s,
                top_fav_bps
            );

            // Play all 31 matches sequentially
            let mut season_champ = 255u8;
            for _f in 0..31usize {
                let (f_idx, stage, home, away, venue) = cur_fixture_meta(&tbuf);
                set_active_match(&mut tbuf, match_seq, f_idx);
                let dh = read_team_dynamic_ctx(&nd, home);
                let da = read_team_dynamic_ctx(&nd, away);
                let mut ms = create_initial_match_state_with_dynamics(
                    match_seq,
                    s,
                    stage,
                    stage >= STAGE_QUARTER_FINAL,
                    home,
                    away,
                    venue,
                    None,
                    None,
                    dh,
                    da,
                );
                let mut w_idx = 0u64;
                let mut evs = [MatchHighlightEvent::default(); 16];
                while ms.phase != PHASE_FINISHED && w_idx < 180 {
                    let mut r_pre = [0u8; 24];
                    r_pre[0..8].copy_from_slice(&s.to_be_bytes());
                    r_pre[8..16].copy_from_slice(&match_seq.to_be_bytes());
                    r_pre[16..24].copy_from_slice(&w_idx.to_be_bytes());
                    let gamma = keccak256(&r_pre);
                    let _ = step_match_window_60s(&mut ms, &gamma, &mut evs);
                    w_idx += 1;
                }
                assert_eq!(ms.phase, PHASE_FINISHED);
                match_seq += 1;

                update_dynamics_after_match(&mut nd, &ms);
                if let Some((_ds, champ, _ru, _fmid)) =
                    record_finished_match_in_place(&mut tbuf, &nd, &ms)
                {
                    season_champ = champ;
                    decay_dynamics_for_new_season(&mut nd, s + 1, champ, &ms.vrf_chain_root);
                }
            }
            assert!(season_champ < 48);
            title_counts[season_champ as usize] += 1;
            if season_champ == top_fav_team {
                top_seed_wins += 1;
            }
        }

        let final_mean_elo: i64 = (0..48u8)
            .map(|t| read_team_dynamic_ctx(&nd, t).live_elo as i64)
            .sum::<i64>()
            / 48;
        let distinct_champs = title_counts.iter().filter(|&&c| c > 0).count();
        let max_titles = *title_counts.iter().max().unwrap_or(&0);
        println!(
            "[Multi-Season Anti-Drift 24 Cups / 744 Matches] MeanELO {}->{} | DistinctChamps={} | MaxTitles={}/24 | PreSeason#1Wins={}/24 | ChampCarryBRA={}->{}(+{}bps)",
            init_mean_elo,
            final_mean_elo,
            distinct_champs,
            max_titles,
            top_seed_wins,
            base_bra_ctx.live_elo,
            champ_bra_ctx.live_elo,
            fc_champ.p_home_win_90_bps - fc_base.p_home_win_90_bps
        );

        assert!(
            (final_mean_elo - init_mean_elo).abs() <= 12,
            "Long-run 48-nation mean ELO drifted too far: {} -> {}",
            init_mean_elo,
            final_mean_elo
        );
        assert!(
            distinct_champs >= 5,
            "Expected organic stochasticity to produce >= 5 distinct World Cup winners across 24 seasons, got {}",
            distinct_champs
        );
        assert!(
            max_titles <= 9 && top_seed_wins <= 10,
            "Top seed won too predictably: max_titles={}/24, top_seed_wins={}/24",
            max_titles,
            top_seed_wins
        );
    }

    #[test]
    fn test_v3_generational_population_scouting_fog_bounded_state_and_forbidden_names() {
        mock::reset();
        // 1. Verify 32-bit uniform tail precision (`neg_ln_unit_u32_q16(1) > 22.0`) & odd Student-t(ν=3)
        let tail_max = neg_ln_unit_u32_q16(1);
        assert!(
            tail_max > 22 * Q16_ONE,
            "32-bit Exp(1) upper tail must exceed 22.0 (got {})",
            tail_max / Q16_ONE
        );
        let mut rng = VrfRng::new(&keccak256(b"V3_TAIL_TEST"), 1, 1);
        for _ in 0..64 {
            let t3 = sample_student_t_q16(3, &mut rng);
            assert!(t3.abs() <= 9 * Q16_ONE);
        }

        // 2. Exhaustively check all 16 * 32 * 16 = 8,192 cultural lexicon names are crisp ASCII & non-empty
        for c in 0..population::NUM_CULTURES {
            for g in 0..32u8 {
                for s in 0..16u8 {
                    let full = population::format_lexicon_name_24(c as u8, g, s);
                    let st = core::str::from_utf8(trim_nul_bytes(&full)).unwrap();
                    assert!(
                        st.len() >= 6 && st.contains(' '),
                        "invalid generated name '{}' for ({},{},{})",
                        st,
                        c,
                        g,
                        s
                    );
                }
            }
        }

        // 3. Simulate 8 consecutive World Cup rollovers (32 virtual years!) across all 48 nations
        for season in 2..=9u64 {
            let mut seed_in = [0u8; 16];
            seed_in[0..8].copy_from_slice(b"GEN_ROLL");
            seed_in[8..16].copy_from_slice(&season.to_be_bytes());
            let vrf_root = keccak256(&seed_in);
            evolve_all_48_populations_for_new_season(season, &vrf_root);
        }

        let meta = load_pop_meta();
        assert_eq!(meta.generation_seq, 8);
        assert!(
            meta.next_player_uid > 2_200,
            "Expected >= 1,300 academy graduations across 8 World Cups, got next_uid={}",
            meta.next_player_uid
        );

        let mut total_ovr = 0u64;
        let mut grad_count = 0usize;
        let mut unscouted_count = 0usize;
        for tid in 0..48u8 {
            let recs = load_nation_dyn_records(tid);
            // Slot 0 and Slot 11 must ALWAYS remain natural POS_GK goalkeepers
            assert_ne!(recs[0].blueprint.primary_pos() & POS_GK, 0);
            assert_ne!(recs[11].blueprint.primary_pos() & POS_GK, 0);

            for r in &recs {
                total_ovr += r.blueprint.base_ovr() as u64;
                if r.player_uid > 864 {
                    grad_count += 1;
                }
                let rep = r.scouting_report();
                if !rep.is_fully_scouted {
                    unscouted_count += 1;
                    assert!(rep.ovr_high > rep.ovr_low);
                    assert!(rep.confidence_pct < 100);
                }
            }
        }
        let mean_ovr_x10 = (total_ovr * 10) / (48 * 18);
        assert!(
            (755..=815).contains(&mean_ovr_x10),
            "Stationary OU anchor must keep global mean OVR in [75.5..81.5], got {}.{}",
            mean_ovr_x10 / 10,
            mean_ovr_x10 % 10
        );
        assert!(
            grad_count >= 750 && unscouted_count >= 150,
            "After 32 virtual years nearly all 864 slots must be academy-evolved: grad={}, unscouted={}",
            grad_count,
            unscouted_count
        );

        // 4. Verify live match minutes progressively lift Scouting Fog-of-War (`0m -> 90m -> 180m = 100% exact`)
        let bra_before = load_nation_dyn_records(8);
        let deb_idx = bra_before
            .iter()
            .position(|r| r.wc_minutes == 0)
            .expect("Brazil must have at least 1 uncapped academy debutant");
        let true_ovr = bra_before[deb_idx].blueprint.base_ovr();
        let rep0 = bra_before[deb_idx].scouting_report();
        assert!(!rep0.is_fully_scouted && rep0.confidence_pct == 35);
        assert!(rep0.ovr_high - rep0.ovr_low >= 6);

        let mask = 1u32 << deb_idx;
        let mut goals = [0u8; SQUAD_SIZE];
        goals[deb_idx] = 2;
        update_squad_stats_after_match(8, 36, mask, 0, mask, 0, 90, &goals, &[0u8; SQUAD_SIZE]);
        let rep90 = load_nation_dyn_records(8)[deb_idx].scouting_report();
        assert!(!rep90.is_fully_scouted && rep90.confidence_pct > rep0.confidence_pct);

        update_squad_stats_after_match(8, 28, mask, 0, mask, 0, 90, &[0u8; SQUAD_SIZE], &[0u8; SQUAD_SIZE]);
        let after_180 = load_nation_dyn_records(8)[deb_idx];
        let rep180 = after_180.scouting_report();
        assert!(rep180.is_fully_scouted && rep180.confidence_pct == 100);
        assert_eq!(rep180.scouted_ovr, true_ovr);
        assert_eq!(rep180.ovr_low, true_ovr);
        assert_eq!(rep180.ovr_high, true_ovr);
        assert_eq!(after_180.career_caps, 2);
        assert_eq!(after_180.career_goals, 2);
    }
}
