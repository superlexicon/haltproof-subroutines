//! Compact Zero-Copy Sequential World Cup Tournament & Dynamic Rating Engine (`tournament.rs`).
//!
//! Operates directly on:
//!  1. `NationDynamicsBuf` (`576` bytes = `48 × 12B` in `KEY_NATION_DYNAMICS`):
//!     `[live_elo:2][form_bps:2][fatigue_bps:2][suspended_mask:4][matches_played:2]`
//!     Updates after EVERY match from `65%` scoreboard result + `35%` expected-goals (`xG`) share
//!     vs World Elo expectation, plus tournament form/morale drift, `1`-match red-card suspensions,
//!     `120'` Extra-Time / `33°C` heat fatigue carryover, and Ornstein-Uhlenbeck inter-season mean reversion.
//!  2. `TournamentBuf` (`1,008` bytes in `KEY_TOURN_STATE`):
//!     - `[0..32]` Header
//!     - `[32..224]` 16 Drawn Group-Stage Nations (`4 Groups A..D × 4 Pots 1..4`, `12B` each)
//!     - `[224..720]` 31 Sequential Fixtures (`24` Group + `4` QF + `2` SF + `1` Final, `16B` each)
//!     - `[720..848]` 8 Recent World Cup Champions (`16B` each)
//!     - `[848..1008]` Live Team Dynamics & Tournament Champion Forecast Probabilities
//!       (`16 × 10B`: `[live_elo:2][base_elo:2][form_bps:2][champion_prob_bps:2][fatigue_pct:1][susp_cnt:1]`)

#![deny(clippy::float_arithmetic)]

use crate::lsm_engine::{MatchState, TeamDynamicCtx};
use crate::pdfs_and_math::{clamp_i32, exp_q16, sample_standard_normal_q16, VrfRng, Q16_ONE};
use crate::rosters_2026::{get_nation, NUM_TEAMS};
use crate::venues_and_roles::WEATHER_HUMID_HEAT_33C;

pub const NUM_TOURN_GROUPS: usize = 4;
pub const TOURN_TEAMS: usize = 16;
pub const GROUP_FIXTURES: usize = 24;
pub const TOTAL_FIXTURES: usize = 31;
pub const MAX_CHAMPION_HISTORY: usize = 8;

pub const OFF_TEAMS: usize = 32;
pub const OFF_FIXTURES: usize = 224;
pub const OFF_CHAMPIONS: usize = 720;
pub const OFF_TEAM_DYNAMICS: usize = 848;
pub const TOURN_STATE_BYTES: usize = 1_008;

pub const NATION_DYN_REC_BYTES: usize = 12;
pub const NATION_DYN_TOTAL_BYTES: usize = NUM_TEAMS * NATION_DYN_REC_BYTES; // 576 bytes

pub const STAGE_GROUP: u8 = 1;
pub const STAGE_QUARTER_FINAL: u8 = 4;
pub const STAGE_SEMI_FINAL: u8 = 5;
pub const STAGE_FINAL: u8 = 7;

pub const FIX_STATUS_PENDING: u8 = 0;
pub const FIX_STATUS_LIVE: u8 = 1;
pub const FIX_STATUS_FINISHED: u8 = 2;

pub const TEAM_TBD: u8 = 0xFF;

pub type TournamentBuf = [u8; TOURN_STATE_BYTES];
pub type NationDynamicsBuf = [u8; NATION_DYN_TOTAL_BYTES];

// ─── 48-Nation Live ELO, Form, Fatigue & Red-Card Suspension State ───────────

#[inline(never)]
pub fn init_default_nation_dynamics(nd: &mut NationDynamicsBuf) {
    nd.fill(0);
    let mut t = 0usize;
    while t < NUM_TEAMS {
        let off = t * NATION_DYN_REC_BYTES;
        let base_elo = get_nation(t as u8).world_elo;
        nd[off..off + 2].copy_from_slice(&base_elo.to_be_bytes());
        nd[off + 2..off + 4].copy_from_slice(&10_000u16.to_be_bytes());
        t += 1;
    }
}

#[inline(never)]
pub fn read_team_dynamic_ctx(nd: &NationDynamicsBuf, team_id: u8) -> TeamDynamicCtx {
    let idx = (team_id as usize) % NUM_TEAMS;
    let off = idx * NATION_DYN_REC_BYTES;
    let raw_elo = u16::from_be_bytes([nd[off], nd[off + 1]]);
    let raw_form = u16::from_be_bytes([nd[off + 2], nd[off + 3]]);
    TeamDynamicCtx {
        live_elo: if raw_elo > 0 {
            raw_elo
        } else {
            get_nation(team_id).world_elo
        },
        form_bps: if raw_form > 0 { raw_form } else { 10_000 },
        fatigue_bps: u16::from_be_bytes([nd[off + 4], nd[off + 5]]),
        suspended_mask: u32::from_be_bytes([nd[off + 6], nd[off + 7], nd[off + 8], nd[off + 9]]),
    }
}

/// Exact zero-float World Elo expected score `10_000 / (1 + 10^(-(elo_a - elo_b)/400))`
/// using `10^(-d/400) = exp(-ln(10)/400 * d)` (`-377.25` in `Q16.16` per Elo point).
#[inline(never)]
pub fn elo_expected_score_bps(elo_a: u16, elo_b: u16) -> i32 {
    let diff = clamp_i32((elo_a as i32) - (elo_b as i32), -800, 800);
    let neg_arg_q16 = -diff * 377;
    let pow10_q16 = exp_q16(neg_arg_q16).max(1) as i64;
    let num = (Q16_ONE as i64) * 10_000;
    let den = (Q16_ONE as i64) + pow10_q16;
    clamp_i32(((num + den / 2) / den) as i32, 300, 9_700)
}

/// Updates both nations' live ELO, tournament form/morale (`form_bps`), 1-match red-card
/// suspensions (`suspended_mask`), and cumulative tournament fatigue (`fatigue_bps`) after `ms`!
#[inline(never)]
pub fn update_dynamics_after_match(nd: &mut NationDynamicsBuf, ms: &MatchState) {
    let h_id = ms.home_team % (NUM_TEAMS as u8);
    let a_id = ms.away_team % (NUM_TEAMS as u8);
    if h_id == a_id {
        return;
    }

    let dh = read_team_dynamic_ctx(nd, h_id);
    let da = read_team_dynamic_ctx(nd, a_id);

    // Include current tournament form in prior expectation so repeated slumps don't double-penalize indefinitely
    let eff_h = clamp_i32(dh.live_elo as i32 + ((dh.form_bps as i32 - 10_000) / 20), 1_200, 2_450) as u16;
    let eff_a = clamp_i32(da.live_elo as i32 + ((da.form_bps as i32 - 10_000) / 20), 1_200, 2_450) as u16;
    let exp_h_bps = elo_expected_score_bps(eff_h, eff_a);

    // 1. Scoreboard result `S_score` (`0..10_000` bps)
    let s_score_h: i32 = if ms.score_home > ms.score_away {
        10_000
    } else if ms.score_away > ms.score_home {
        0
    } else if ms.is_knockout && ms.pens_home != ms.pens_away {
        if ms.pens_home > ms.pens_away {
            6_500
        } else {
            3_500
        }
    } else {
        5_000
    };

    // 2. Expected-Goals (`xG`) performance share `S_xg` (`0..10_000` bps, regularized with 0.35 goal prior)
    let xgh = ms.stats_home.xg_centi as i64;
    let xga = ms.stats_away.xg_centi as i64;
    let s_xg_h = (((xgh + 35) * 10_000) / (xgh + xga + 70)) as i32;

    // 3. Composite performance (`65%` Scoreboard + `35%` xG Dominance) vs Prior Expectation!
    let s_comp_h = (65 * s_score_h + 35 * s_xg_h) / 100;
    let surprise_h = s_comp_h - exp_h_bps; // in `[-9700..+9700]` bps

    let goal_diff = (ms.score_home as i32 - ms.score_away as i32).abs();
    let g_mult_bps: i64 = if goal_diff >= 3 {
        17_500
    } else if goal_diff == 2 {
        14_500
    } else {
        10_000
    };
    let k_weight: i64 = if ms.tournament_id == 0 {
        24
    } else if ms.is_knockout {
        68
    } else {
        56
    };

    let delta_elo = (((k_weight * g_mult_bps * (surprise_h as i64)) + 50_000_000) / 100_000_000) as i32;
    let next_elo_h = clamp_i32(dh.live_elo as i32 + delta_elo, 1_250, 2_400) as u16;
    let next_elo_a = clamp_i32(da.live_elo as i32 - delta_elo, 1_250, 2_400) as u16;

    // 4. Tournament Form / Confidence Drift (`[8_600..11_400]` bps = `-14.0%..+14.0%`)
    let form_step_h = clamp_i32((surprise_h * 62) / 1_000, -540, 540);
    let retained_h = 10_000 + (((dh.form_bps as i32 - 10_000) * 85) / 100);
    let retained_a = 10_000 + (((da.form_bps as i32 - 10_000) * 85) / 100);
    let next_form_h = clamp_i32(retained_h + form_step_h, 8_600, 11_400) as u16;
    let next_form_a = clamp_i32(retained_a - form_step_h, 8_600, 11_400) as u16;

    // 5. Tournament Red-Card 1-Match Suspensions & Extra-Time / Heat Cumulative Fatigue
    let (next_fat_h, next_fat_a, next_susp_h, next_susp_a) = if ms.tournament_id > 0 {
        let et_load = if ms.clock_sec >= 6_600 { 850i32 } else { 200i32 };
        let heat_load = if ms.env.weather == WEATHER_HUMID_HEAT_33C { 180i32 } else { 0i32 };
        let fh = clamp_i32(((dh.fatigue_bps as i32) * 45) / 100 + et_load + heat_load, 0, 2_200) as u16;
        let fa = clamp_i32(((da.fatigue_bps as i32) * 45) / 100 + et_load + heat_load, 0, 2_200) as u16;

        let mut sh = 0u32;
        let mut sa = 0u32;
        let mut s = 0usize;
        while s < 11 {
            if ms.lineup_home[s].is_sent_off() {
                sh |= 1u32 << (ms.lineup_home[s].squad_idx.min(17));
            }
            if ms.lineup_away[s].is_sent_off() {
                sa |= 1u32 << (ms.lineup_away[s].squad_idx.min(17));
            }
            s += 1;
        }
        (fh, fa, sh, sa)
    } else {
        (dh.fatigue_bps, da.fatigue_bps, dh.suspended_mask, da.suspended_mask)
    };

    let write_rec = |buf: &mut NationDynamicsBuf, tid: u8, elo: u16, form: u16, fat: u16, susp: u32| {
        let o = (tid as usize % NUM_TEAMS) * NATION_DYN_REC_BYTES;
        let played = u16::from_be_bytes([buf[o + 10], buf[o + 11]]).saturating_add(1);
        buf[o..o + 2].copy_from_slice(&elo.to_be_bytes());
        buf[o + 2..o + 4].copy_from_slice(&form.to_be_bytes());
        buf[o + 4..o + 6].copy_from_slice(&fat.to_be_bytes());
        buf[o + 6..o + 10].copy_from_slice(&susp.to_be_bytes());
        buf[o + 10..o + 12].copy_from_slice(&played.to_be_bytes());
    };

    write_rec(nd, h_id, next_elo_h, next_form_h, next_fat_h, next_susp_h);
    write_rec(nd, a_id, next_elo_a, next_form_a, next_fat_a, next_susp_a);
}

/// At World Cup Season rollover (`Season S -> S + 1`), clears intra-tournament fatigue & card
/// suspensions while applying stationary Ornstein-Uhlenbeck mean reversion (`45%` earned World Cup
/// carry + `55%` reversion toward `world_elo` + zero-mean generational squad-cycle shock `σ ≈ 14` Elo,
/// plus a defending-champion positive carry floor) so a reigning Champion naturally starts the next
/// World Cup higher while long-run rating drift across seasons is mathematically impossible!
#[inline(never)]
pub fn decay_dynamics_for_new_season(
    nd: &mut NationDynamicsBuf,
    next_season_id: u64,
    defending_champ: u8,
    entropy_seed: &[u8; 32],
) {
    let mut rng = VrfRng::new(entropy_seed, next_season_id, 0x5345_4153);
    let mut t = 0usize;
    while t < NUM_TEAMS {
        let o = t * NATION_DYN_REC_BYTES;
        let base_elo = get_nation(t as u8).world_elo as i32;
        let cur_elo = {
            let v = u16::from_be_bytes([nd[o], nd[o + 1]]);
            if v > 0 { v as i32 } else { base_elo }
        };
        let cur_form = {
            let v = u16::from_be_bytes([nd[o + 2], nd[o + 3]]);
            if v > 0 { v as i32 } else { 10_000 }
        };
        let carried_delta = ((cur_elo - base_elo) * 45) / 100;
        let z_cycle = sample_standard_normal_q16(&mut rng);
        let cycle_shock = clamp_i32((z_cycle * 14) >> 16, -28, 28);
        let mut bounded_delta = clamp_i32(carried_delta + cycle_shock, -140, 140);
        if (t as u8) == defending_champ {
            bounded_delta = bounded_delta.max(20);
        }
        let next_elo = clamp_i32(base_elo + bounded_delta, 1_300, 2_320) as u16;
        let next_form = clamp_i32(10_000 + ((cur_form - 10_000) * 25) / 100, 9_500, 10_500) as u16;
        nd[o..o + 2].copy_from_slice(&next_elo.to_be_bytes());
        nd[o + 2..o + 4].copy_from_slice(&next_form.to_be_bytes());
        nd[o + 4..o + 10].fill(0);
        t += 1;
    }
}

/// Exports `[live_elo:2][base_elo:2][form_bps:2][fatigue_bps:2][suspended_mask:4]` (`576` bytes)
/// across all 48 Global Pool nations for `getNationDynamics()`.
#[inline(never)]
pub fn encode_all_48_dynamics_view(nd: &NationDynamicsBuf, out: &mut [u8; NATION_DYN_TOTAL_BYTES]) {
    let mut t = 0usize;
    while t < NUM_TEAMS {
        let ctx = read_team_dynamic_ctx(nd, t as u8);
        let base_elo = get_nation(t as u8).world_elo;
        let o = t * 12;
        out[o..o + 2].copy_from_slice(&ctx.live_elo.to_be_bytes());
        out[o + 2..o + 4].copy_from_slice(&base_elo.to_be_bytes());
        out[o + 4..o + 6].copy_from_slice(&ctx.form_bps.to_be_bytes());
        out[o + 6..o + 8].copy_from_slice(&ctx.fatigue_bps.to_be_bytes());
        out[o + 8..o + 12].copy_from_slice(&ctx.suspended_mask.to_be_bytes());
        t += 1;
    }
}

// ─── Sequential 31-Match Tournament State & Live Champion Forecasts ──────────

#[inline]
pub fn get_season_id(b: &TournamentBuf) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
pub fn get_completed_seasons(b: &TournamentBuf) -> u64 {
    u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])
}

#[inline]
pub fn set_active_match(b: &mut TournamentBuf, match_id: u64, fix_idx: usize) {
    b[16..24].copy_from_slice(&match_id.to_be_bytes());
    let f_off = OFF_FIXTURES + fix_idx * 16;
    b[25] = b[f_off + 1];
    b[f_off + 2] = FIX_STATUS_LIVE;
    b[f_off + 12..f_off + 16].copy_from_slice(&(match_id as u32).to_be_bytes());
}

#[inline]
pub fn cur_fixture_meta(b: &TournamentBuf) -> (usize, u8, u8, u8, u8) {
    let f_idx = (b[24] as usize).min(TOTAL_FIXTURES - 1);
    let f_off = OFF_FIXTURES + f_idx * 16;
    (f_idx, b[f_off + 1], b[f_off + 4], b[f_off + 5], b[f_off + 6])
}

#[inline(never)]
fn sorted_48_by_live_elo(nd: &NationDynamicsBuf) -> [u8; NUM_TEAMS] {
    let mut ids = [0u8; NUM_TEAMS];
    let mut i = 0;
    while i < NUM_TEAMS {
        ids[i] = i as u8;
        i += 1;
    }
    let mut a = 1usize;
    while a < NUM_TEAMS {
        let key = ids[a];
        let key_elo = read_team_dynamic_ctx(nd, key).live_elo;
        let mut k = a;
        while k > 0 {
            let prev = ids[k - 1];
            let prev_elo = read_team_dynamic_ctx(nd, prev).live_elo;
            if prev_elo < key_elo || (prev_elo == key_elo && prev > key) {
                ids[k] = prev;
                k -= 1;
            } else {
                break;
            }
        }
        ids[k] = key;
        a += 1;
    }
    ids
}

#[inline(never)]
pub fn draw_new_season_in_place(
    b: &mut TournamentBuf,
    nd: &NationDynamicsBuf,
    season_id: u64,
    entropy_seed: &[u8; 32],
) {
    b[0..8].copy_from_slice(&season_id.to_be_bytes());
    b[16..24].fill(0);
    b[24] = 0;
    b[25] = STAGE_GROUP;
    b[OFF_TEAMS..OFF_CHAMPIONS].fill(0);
    b[OFF_TEAM_DYNAMICS..TOURN_STATE_BYTES].fill(0);

    let elo_ranked = sorted_48_by_live_elo(nd);
    let mut pot = 0usize;
    while pot < 4 {
        let mut pool = [0u8; 12];
        let mut k = 0;
        while k < 12 {
            pool[k] = elo_ranked[pot * 12 + k];
            k += 1;
        }
        let mut pre = [0u8; 49];
        pre[0..8].copy_from_slice(b"WC_DRAW:");
        pre[8..16].copy_from_slice(&season_id.to_be_bytes());
        pre[16] = pot as u8;
        pre[17..49].copy_from_slice(entropy_seed);
        let h = crate::lwc_keccak256(&pre);

        let mut g = 0usize;
        while g < NUM_TOURN_GROUPS {
            let rand_u16 = u16::from_be_bytes([h[g * 2], h[g * 2 + 1]]) as usize;
            let pick = g + (rand_u16 % (12 - g));
            pool.swap(g, pick);

            let t_off = OFF_TEAMS + (g * 4 + pot) * 12;
            b[t_off] = pool[g];
            b[t_off + 1] = g as u8;
            b[t_off + 2] = pot as u8;
            b[t_off + 10] = (pot + 1) as u8;
            b[t_off + 11] = u8::from(pot < 2);
            g += 1;
        }
        pot += 1;
    }

    const MD_PAIRS: [[(usize, usize); 2]; 3] = [[(0, 1), (2, 3)], [(0, 2), (1, 3)], [(3, 0), (1, 2)]];
    let mut idx = 0usize;
    let mut md = 0usize;
    while md < 3 {
        let mut g = 0usize;
        while g < NUM_TOURN_GROUPS {
            let mut p = 0usize;
            while p < 2 {
                let (sh, sa) = MD_PAIRS[md][p];
                let h_tid = b[OFF_TEAMS + (g * 4 + sh) * 12];
                let a_tid = b[OFF_TEAMS + (g * 4 + sa) * 12];
                let f_off = OFF_FIXTURES + idx * 16;
                b[f_off] = idx as u8;
                b[f_off + 1] = STAGE_GROUP;
                b[f_off + 3] = g as u8;
                b[f_off + 4] = h_tid;
                b[f_off + 5] = a_tid;
                b[f_off + 6] = ((idx + (season_id as usize) * 3) % 16) as u8;
                b[f_off + 11] = TEAM_TBD;
                idx += 1;
                p += 1;
            }
            g += 1;
        }
        md += 1;
    }

    const KO_META: [(u8, u8, u8); 7] = [
        (STAGE_QUARTER_FINAL, 0, 6),
        (STAGE_QUARTER_FINAL, 1, 14),
        (STAGE_QUARTER_FINAL, 2, 8),
        (STAGE_QUARTER_FINAL, 3, 15),
        (STAGE_SEMI_FINAL, 0, 7),
        (STAGE_SEMI_FINAL, 1, 9),
        (STAGE_FINAL, 0, 5),
    ];
    let mut k = 0usize;
    while k < 7 {
        let f_idx = 24 + k;
        let f_off = OFF_FIXTURES + f_idx * 16;
        b[f_off] = f_idx as u8;
        b[f_off + 1] = KO_META[k].0;
        b[f_off + 3] = KO_META[k].1;
        b[f_off + 4] = TEAM_TBD;
        b[f_off + 5] = TEAM_TBD;
        b[f_off + 6] = if k == 6 && (season_id & 1) == 0 { 0 } else { KO_META[k].2 };
        b[f_off + 11] = TEAM_TBD;
        k += 1;
    }
    recompute_group_rankings(b, nd);
    recompute_season_dynamics_and_forecasts(b, nd);
}

fn h2h_diff(b: &TournamentBuf, group_idx: u8, ta: u8, tb: u8) -> i16 {
    let mut f = 0usize;
    while f < GROUP_FIXTURES {
        let fo = OFF_FIXTURES + f * 16;
        if b[fo + 3] == group_idx && b[fo + 2] == FIX_STATUS_FINISHED {
            if b[fo + 4] == ta && b[fo + 5] == tb {
                return (b[fo + 7] as i16) - (b[fo + 8] as i16);
            }
            if b[fo + 4] == tb && b[fo + 5] == ta {
                return (b[fo + 8] as i16) - (b[fo + 7] as i16);
            }
        }
        f += 1;
    }
    0
}

#[inline(never)]
pub fn recompute_group_rankings(b: &mut TournamentBuf, nd: &NationDynamicsBuf) {
    let mut g = 0usize;
    while g < NUM_TOURN_GROUPS {
        let mut ord = [0usize, 1, 2, 3];
        let mut i = 1usize;
        while i < 4 {
            let cur = ord[i];
            let mut j = i;
            while j > 0 {
                let prev = ord[j - 1];
                let oc = OFF_TEAMS + (g * 4 + cur) * 12;
                let op = OFF_TEAMS + (g * 4 + prev) * 12;
                let tc = b[oc];
                let tp = b[op];
                let gdc = (b[oc + 7] as i16) - (b[oc + 8] as i16);
                let gdp = (b[op + 7] as i16) - (b[op + 8] as i16);
                let h2h = h2h_diff(b, g as u8, tc, tp);
                let eloc = read_team_dynamic_ctx(nd, tc).live_elo;
                let elop = read_team_dynamic_ctx(nd, tp).live_elo;
                let beats = if b[oc + 9] != b[op + 9] {
                    b[oc + 9] > b[op + 9]
                } else if gdc != gdp {
                    gdc > gdp
                } else if b[oc + 7] != b[op + 7] {
                    b[oc + 7] > b[op + 7]
                } else if h2h != 0 {
                    h2h > 0
                } else if eloc != elop {
                    eloc > elop
                } else {
                    tc < tp
                };
                if beats {
                    ord[j] = prev;
                    j -= 1;
                } else {
                    break;
                }
            }
            ord[j] = cur;
            i += 1;
        }
        let mut r = 0usize;
        while r < 4 {
            let to = OFF_TEAMS + (g * 4 + ord[r]) * 12;
            b[to + 10] = (r + 1) as u8;
            b[to + 11] = u8::from(r < 2);
            r += 1;
        }
        g += 1;
    }
}

/// Computes live Tournament Champion Forecast ("To Win World Cup Season #S") probabilities (`sum == 10_000` bps)
/// across all 16 Season nations, combining live ELO, form/morale, fatigue, suspensions, group
/// points/elimination math, and knockout bracket survival!
#[inline(never)]
pub fn recompute_season_dynamics_and_forecasts(b: &mut TournamentBuf, nd: &NationDynamicsBuf) {
    let cur_fix = (b[24] as usize).min(TOTAL_FIXTURES - 1);
    let stage = b[OFF_FIXTURES + cur_fix * 16 + 1];

    let mut mass = [0i64; TOURN_TEAMS];
    let mut total_mass: i64 = 0;

    // Precompute average live ELO per group for projected remaining points-per-game
    let mut grp_avg_elo = [1800i32; NUM_TOURN_GROUPS];
    let mut g = 0usize;
    while g < NUM_TOURN_GROUPS {
        let mut s = 0i32;
        let mut k = 0usize;
        while k < 4 {
            let tid = b[OFF_TEAMS + (g * 4 + k) * 12];
            s += read_team_dynamic_ctx(nd, tid).live_elo as i32;
            k += 1;
        }
        grp_avg_elo[g] = s / 4;
        g += 1;
    }

    // Precompute projected final points (x100) and max attainable points per group slot
    let mut proj_pts = [0i32; TOURN_TEAMS];
    let mut max_pts = [0u8; TOURN_TEAMS];
    let mut min_pts = [0u8; TOURN_TEAMS];
    let mut idx = 0usize;
    while idx < TOURN_TEAMS {
        let to = OFF_TEAMS + idx * 12;
        let tid = b[to];
        let grp = (b[to + 1] as usize) % NUM_TOURN_GROUPS;
        let played = b[to + 3].min(3);
        let rem = 3 - played;
        let pts = b[to + 9];
        let gd = (b[to + 7] as i32) - (b[to + 8] as i32);
        max_pts[idx] = pts + rem * 3;
        min_pts[idx] = pts;

        let ctx = read_team_dynamic_ctx(nd, tid);
        let eff_elo = (ctx.live_elo as i32) + ((ctx.form_bps as i32 - 10_000) / 14);
        let exp_vs_grp = elo_expected_score_bps(eff_elo.clamp(1200, 2450) as u16, grp_avg_elo[grp] as u16);
        // Expected points per remaining game in centi-points (`2.75 * exp_share`)
        let ppg_x100 = (exp_vs_grp * 275) / 10_000;
        proj_pts[idx] = (pts as i32) * 100 + (rem as i32) * ppg_x100 + gd * 12;
        idx += 1;
    }

    // Find 2nd-highest projected points in each group as qualification cutline
    let mut grp_cutline = [400i32; NUM_TOURN_GROUPS];
    g = 0;
    while g < NUM_TOURN_GROUPS {
        let mut vals = [
            proj_pts[g * 4],
            proj_pts[g * 4 + 1],
            proj_pts[g * 4 + 2],
            proj_pts[g * 4 + 3],
        ];
        // Simple 4-element sort descending
        let mut a = 0;
        while a < 4 {
            let mut c = a + 1;
            while c < 4 {
                if vals[c] > vals[a] {
                    vals.swap(a, c);
                }
                c += 1;
            }
            a += 1;
        }
        grp_cutline[g] = (vals[1] + vals[2]) / 2;
        g += 1;
    }

    idx = 0;
    while idx < TOURN_TEAMS {
        let to = OFF_TEAMS + idx * 12;
        let tid = b[to];
        let grp = (b[to + 1] as usize) % NUM_TOURN_GROUPS;
        let played = b[to + 3];
        let rank = b[to + 10];
        let ctx = read_team_dynamic_ctx(nd, tid);
        let susp_cnt = ctx.suspended_mask.count_ones();

        // 1. Survival / Advancement Weight (`0` if mathematically eliminated!)
        let surv_bps: i64 = if stage == STAGE_GROUP {
            let mut strictly_unreachable = 0usize;
            let mut strictly_beaten = 0usize;
            let mut r = 0usize;
            while r < 4 {
                let peer = grp * 4 + r;
                if peer != idx {
                    if min_pts[peer] > max_pts[idx] {
                        strictly_unreachable += 1;
                    }
                    if min_pts[idx] > max_pts[peer] {
                        strictly_beaten += 1;
                    }
                }
                r += 1;
            }
            if strictly_unreachable >= 2 || (played >= 3 && rank > 2) {
                0
            } else if strictly_beaten >= 2 || (played >= 3 && rank <= 2) {
                if rank == 1 { 11_000 } else { 9_800 }
            } else {
                let margin = clamp_i32(proj_pts[idx] - grp_cutline[grp], -450, 450);
                let neg_q16 = -margin * 520;
                let e_q16 = exp_q16(neg_q16).max(1) as i64;
                (((Q16_ONE as i64) * 10_000) / ((Q16_ONE as i64) + e_q16)).clamp(250, 9_900)
            }
        } else if stage == STAGE_QUARTER_FINAL {
            let mut st_w = 0i64;
            let mut q = 24usize;
            while q < 28 {
                let fo = OFF_FIXTURES + q * 16;
                if b[fo + 4] == tid || b[fo + 5] == tid {
                    st_w = if b[fo + 2] == FIX_STATUS_FINISHED {
                        if b[fo + 11] == tid { 18_500 } else { 0 }
                    } else {
                        10_000
                    };
                    break;
                }
                q += 1;
            }
            st_w
        } else if stage == STAGE_SEMI_FINAL {
            let mut st_w = 0i64;
            let mut s_f = 28usize;
            while s_f < 30 {
                let fo = OFF_FIXTURES + s_f * 16;
                if b[fo + 4] == tid || b[fo + 5] == tid {
                    st_w = if b[fo + 2] == FIX_STATUS_FINISHED {
                        if b[fo + 11] == tid { 20_500 } else { 0 }
                    } else {
                        10_000
                    };
                    break;
                }
                s_f += 1;
            }
            st_w
        } else {
            let fo = OFF_FIXTURES + 30 * 16;
            if b[fo + 2] == FIX_STATUS_FINISHED {
                if b[fo + 11] == tid { 10_000 } else { 0 }
            } else if b[fo + 4] == tid || b[fo + 5] == tid {
                10_000
            } else {
                0
            }
        };

        // 2. Knockout Cup-Winning Power from Live ELO + Form - Fatigue - Suspensions
        // Calibrated temperature `/ 255` reflects multi-round stochastic variance across
        // Group + QF + SF + Final so the #1 seed starts around ~15-22% rather than ~40%+!
        if surv_bps > 0 {
            let cup_rating = (ctx.live_elo as i32)
                + ((ctx.form_bps as i32 - 10_000) / 11)
                - ((ctx.fatigue_bps as i32) / 18)
                - (susp_cnt as i32) * 32;
            let rel = clamp_i32(cup_rating - 1_780, -500, 620);
            let pwr_q16 = exp_q16((rel * Q16_ONE) / 255).max(16) as i64;
            let m = ((surv_bps * pwr_q16) >> 12).max(1);
            mass[idx] = m;
            total_mass += m;
        }
        idx += 1;
    }

    // Normalize `champion_prob_bps` cleanly to `10_000` bps (`100.00%`) and serialize `[848..1008]`
    let mut assigned: u16 = 0;
    let mut max_idx = 0usize;
    let mut max_m = -1i64;
    idx = 0;
    while idx < TOURN_TEAMS {
        if mass[idx] > max_m {
            max_m = mass[idx];
            max_idx = idx;
        }
        idx += 1;
    }

    let mut out_probs = [0u16; TOURN_TEAMS];
    if total_mass > 0 {
        idx = 0;
        while idx < TOURN_TEAMS {
            if mass[idx] > 0 {
                let p = (((mass[idx] * 10_000) + total_mass / 2) / total_mass).clamp(1, 10_000) as u16;
                out_probs[idx] = p;
                assigned = assigned.saturating_add(p);
            }
            idx += 1;
        }
        if assigned > 10_000 {
            let diff = assigned - 10_000;
            out_probs[max_idx] = out_probs[max_idx].saturating_sub(diff);
        } else if assigned < 10_000 {
            out_probs[max_idx] = out_probs[max_idx].saturating_add(10_000 - assigned);
        }
    }

    idx = 0;
    while idx < TOURN_TEAMS {
        let tid = b[OFF_TEAMS + idx * 12];
        let ctx = read_team_dynamic_ctx(nd, tid);
        let base_elo = get_nation(tid).world_elo;
        let doff = OFF_TEAM_DYNAMICS + idx * 10;
        b[doff..doff + 2].copy_from_slice(&ctx.live_elo.to_be_bytes());
        b[doff + 2..doff + 4].copy_from_slice(&base_elo.to_be_bytes());
        b[doff + 4..doff + 6].copy_from_slice(&ctx.form_bps.to_be_bytes());
        b[doff + 6..doff + 8].copy_from_slice(&out_probs[idx].to_be_bytes());
        b[doff + 8] = ((ctx.fatigue_bps + 50) / 100).min(99) as u8;
        b[doff + 9] = ctx.suspended_mask.count_ones().min(18) as u8;
        idx += 1;
    }
}

fn group_rank_team(b: &TournamentBuf, g: usize, rank_1b: u8) -> u8 {
    let mut i = 0;
    while i < 4 {
        let to = OFF_TEAMS + (g * 4 + i) * 12;
        if b[to + 10] == rank_1b {
            return b[to];
        }
        i += 1;
    }
    b[OFF_TEAMS + g * 4 * 12]
}

fn update_team_group_row(b: &mut TournamentBuf, tid: u8, gf: u8, ga: u8) {
    let mut i = 0usize;
    while i < TOURN_TEAMS {
        let to = OFF_TEAMS + i * 12;
        if b[to] == tid {
            b[to + 3] = b[to + 3].saturating_add(1);
            b[to + 7] = b[to + 7].saturating_add(gf);
            b[to + 8] = b[to + 8].saturating_add(ga);
            if gf > ga {
                b[to + 4] = b[to + 4].saturating_add(1);
                b[to + 9] = b[to + 9].saturating_add(3);
            } else if ga > gf {
                b[to + 6] = b[to + 6].saturating_add(1);
            } else {
                b[to + 5] = b[to + 5].saturating_add(1);
                b[to + 9] = b[to + 9].saturating_add(1);
            }
            return;
        }
        i += 1;
    }
}

/// Records the finished match into `b` (using updated `nd` for tiebreakers & live champion forecasts).
/// Returns `Some((season_id, champ, runner_up, final_mid))` if Fixture `30` (World Cup Final) completed!
#[inline(never)]
pub fn record_finished_match_in_place(
    b: &mut TournamentBuf,
    nd: &NationDynamicsBuf,
    ms: &MatchState,
) -> Option<(u64, u8, u8, u64)> {
    let idx = (b[24] as usize).min(TOTAL_FIXTURES - 1);
    let fo = OFF_FIXTURES + idx * 16;
    let stage = b[fo + 1];

    let home_won_ko = ms.score_home > ms.score_away
        || (ms.score_home == ms.score_away && ms.pens_home >= ms.pens_away);
    let winner = if stage == STAGE_GROUP {
        if ms.score_home > ms.score_away {
            ms.home_team
        } else if ms.score_away > ms.score_home {
            ms.away_team
        } else {
            TEAM_TBD
        }
    } else if home_won_ko {
        ms.home_team
    } else {
        ms.away_team
    };

    b[fo + 2] = FIX_STATUS_FINISHED;
    b[fo + 7] = ms.score_home;
    b[fo + 8] = ms.score_away;
    b[fo + 9] = ms.pens_home;
    b[fo + 10] = ms.pens_away;
    b[fo + 11] = winner;
    b[fo + 12..fo + 16].copy_from_slice(&(ms.match_id as u32).to_be_bytes());

    if idx < GROUP_FIXTURES {
        update_team_group_row(b, ms.home_team, ms.score_home, ms.score_away);
        update_team_group_row(b, ms.away_team, ms.score_away, ms.score_home);
        recompute_group_rankings(b, nd);

        if idx == GROUP_FIXTURES - 1 {
            // Seed Quarter-Finals: QF1(1A v 2B), QF2(1C v 2D), QF3(1B v 2A), QF4(1D v 2C)
            let pairs = [
                (group_rank_team(b, 0, 1), group_rank_team(b, 1, 2)),
                (group_rank_team(b, 2, 1), group_rank_team(b, 3, 2)),
                (group_rank_team(b, 1, 1), group_rank_team(b, 0, 2)),
                (group_rank_team(b, 3, 1), group_rank_team(b, 2, 2)),
            ];
            let mut q = 0usize;
            while q < 4 {
                let qf_off = OFF_FIXTURES + (24 + q) * 16;
                b[qf_off + 4] = pairs[q].0;
                b[qf_off + 5] = pairs[q].1;
                q += 1;
            }
        }
    } else if idx < 30 {
        let (target_fix, is_away_slot) = match idx {
            24 => (28usize, false),
            25 => (28usize, true),
            26 => (29usize, false),
            27 => (29usize, true),
            28 => (30usize, false),
            _ => (30usize, true),
        };
        let to_off = OFF_FIXTURES + target_fix * 16 + if is_away_slot { 5 } else { 4 };
        b[to_off] = winner;
    } else {
        let season_id = get_season_id(b);
        let (champ, runner_up) = if home_won_ko {
            (ms.home_team, ms.away_team)
        } else {
            (ms.away_team, ms.home_team)
        };
        let sf1_o = OFF_FIXTURES + 28 * 16;
        let sf2_o = OFF_FIXTURES + 29 * 16;
        let sf1_loser = if b[sf1_o + 11] == b[sf1_o + 4] { b[sf1_o + 5] } else { b[sf1_o + 4] };
        let sf2_loser = if b[sf2_o + 11] == b[sf2_o + 4] { b[sf2_o + 5] } else { b[sf2_o + 4] };

        let mut c = MAX_CHAMPION_HISTORY - 1;
        while c > 0 {
            let dst = OFF_CHAMPIONS + c * 16;
            let src = OFF_CHAMPIONS + (c - 1) * 16;
            let mut m = 0;
            while m < 16 {
                b[dst + m] = b[src + m];
                m += 1;
            }
            c -= 1;
        }
        let c0 = OFF_CHAMPIONS;
        b[c0..c0 + 4].copy_from_slice(&(season_id as u32).to_be_bytes());
        b[c0 + 4..c0 + 8].copy_from_slice(&(ms.match_id as u32).to_be_bytes());
        b[c0 + 8] = champ;
        b[c0 + 9] = runner_up;
        b[c0 + 10] = sf1_loser;
        b[c0 + 11] = sf2_loser;
        b[c0 + 12] = ms.score_home;
        b[c0 + 13] = ms.score_away;
        b[c0 + 14] = ms.pens_home;
        b[c0 + 15] = ms.pens_away;

        let comp = get_completed_seasons(b).saturating_add(1);
        b[8..16].copy_from_slice(&comp.to_be_bytes());
        b[27] = champ;
        b[28] = runner_up;
        b[29] = b[29].saturating_add(1).min(MAX_CHAMPION_HISTORY as u8);
        recompute_season_dynamics_and_forecasts(b, nd);
        return Some((season_id, champ, runner_up, ms.match_id));
    }

    let next_idx = idx + 1;
    b[24] = next_idx as u8;
    b[25] = b[OFF_FIXTURES + next_idx * 16 + 1];
    recompute_season_dynamics_and_forecasts(b, nd);
    None
}

#[inline(never)]
pub fn sync_legacy_480_group_table(b: &TournamentBuf, tbl: &mut [u8; 480]) {
    let mut t = 0usize;
    while t < NUM_TEAMS {
        let off = t * 10;
        tbl[off] = t as u8;
        tbl[off + 1] = 0xFF;
        tbl[off + 2..off + 10].fill(0);
        t += 1;
    }
    let mut i = 0usize;
    while i < TOURN_TEAMS {
        let eo = OFF_TEAMS + i * 12;
        let tid = b[eo];
        let off = (tid as usize % NUM_TEAMS) * 10;
        tbl[off] = tid;
        tbl[off + 1] = b[eo + 1];
        tbl[off + 2..off + 6].copy_from_slice(&b[eo + 3..eo + 7]);
        tbl[off + 6] = 0;
        tbl[off + 7] = b[eo + 7];
        tbl[off + 8] = b[eo + 8];
        tbl[off + 9] = b[eo + 9];
        i += 1;
    }
}
