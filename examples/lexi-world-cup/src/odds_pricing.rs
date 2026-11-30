//! Sub-Model 8: Per-Block State-Conditioned Dixon-Coles / Time-Inhomogeneous Bivariate Poisson
//! Live Probability & Fair-Odds Engine (`odds_pricing.rs`).
//!
//! Recalculates exact, arbitrage-free (`sum == 10,000` bps) live probabilities after EVERY block
//! from the full `MatchState` in 100% deterministic `Q16.16` integer arithmetic (`#![deny(clippy::float_arithmetic)]`):
//!  1. Live Role-Adjusted On-Pitch XI Strength (`evaluate_role_fit` × `effort_bps` × `day_sharpness_bps`)
//!     across Goalkeeper, Defense, Midfield, and Attack (immediately reflecting `Ronaldu @ CB`, subs, & knocks)
//!  2. Red-Card / Man-Down Markov Hazard Multipliers (`0.72^k` own attack, `1.36^k` opponent attack)
//!  3. Coach Live Tactical Posture (`4-2-4 Late Overload`, `4-1-4-1 Low Block`, `5-4-1 Bus`, `89'+ GK Rush`)
//!  4. Venue Altitude Air Density, Wet-Turf Skid & Waterlogged Ground Drag Physics
//!  5. In-Play Momentum & xG Bayesian Updating
//!  6. Pending Contested Set-Piece Impulse (`SP_PENALTY` `+0.78 xG`, `SP_DIRECT_FK`, `SP_CORNER`, box danger)
//!  7. Non-Homogeneous Remaining Time Integral + Exact 9×9 Dixon-Coles Joint Score Convolution!

#![deny(clippy::float_arithmetic)]

use crate::lsm_engine::{
    MatchState, PHASE_EXTRA_TIME_1, PHASE_EXTRA_TIME_2, PHASE_FINISHED, PHASE_FIRST_HALF,
    PHASE_PENALTIES, SP_CORNER, SP_DIRECT_FK, SP_PENALTY,
};
use crate::pdfs_and_math::{clamp_i32, exp_q16, Q16_ONE};
use crate::rosters_2026::get_nation;
use crate::rosters_groups_af::SQUAD_SIZE;
use crate::venues_and_roles::*;

/// Maximum historical per-block odds ticks stored per match (`0'` pre-kickoff through `125'` FT).
pub const MAX_ODDS_HISTORY_TICKS: usize = 148;

/// Compact 12-byte per-block historical odds snapshot stored in `key_match_odds_history(match_id)`.
#[derive(Clone, Copy, Default)]
pub struct MatchOddsTick {
    pub window_seq: u16,
    pub minute: u8,
    /// Bit 0: Goal occurred this window, Bit 1: Red card, Bit 2: Penalty pending, Bit 3: Reg90/FT settled
    pub flags: u8,
    pub p_home_win_90_bps: u16,
    pub p_draw_90_bps: u16,
    pub p_away_win_90_bps: u16,
    pub p_over_25_bps: u16,
}

impl MatchOddsTick {
    pub const BYTE_LEN: usize = 12;

    pub fn encode_into(&self, out: &mut [u8]) {
        out[0..2].copy_from_slice(&self.window_seq.to_be_bytes());
        out[2] = self.minute;
        out[3] = self.flags;
        out[4..6].copy_from_slice(&self.p_home_win_90_bps.to_be_bytes());
        out[6..8].copy_from_slice(&self.p_draw_90_bps.to_be_bytes());
        out[8..10].copy_from_slice(&self.p_away_win_90_bps.to_be_bytes());
        out[10..12].copy_from_slice(&self.p_over_25_bps.to_be_bytes());
    }
}

/// Complete 48-byte instantaneous live pricing & team-strength output for block `w`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveMatchOdds {
    pub match_id: u64,
    pub window_seq: u32,
    pub clock_sec: u16,
    /// Monotonically increments on discontinuous jump events (Goal, Red Card, Penalty, Reg90/FT)
    /// so `BettingExchange` & market-makers can auto-invalidate stale pre-goal resting quotes!
    pub market_state_epoch: u16,
    /// 90-minute + stoppage `1X2` probabilities (`p_home + p_draw + p_away == 10_000` bps guaranteed).
    pub p_home_win_90_bps: u16,
    pub p_draw_90_bps: u16,
    pub p_away_win_90_bps: u16,
    /// Tie Winner / To-Advance (`p_home_adv + p_away_adv == 10_000` bps; includes ET + Pens in knockout,
    /// or Draw-No-Bet conditional probability in group stage).
    pub p_home_advance_bps: u16,
    pub p_away_advance_bps: u16,
    /// 90-minute + stoppage Total Goals `Over 2.5` (`0..10_000` bps).
    pub p_over_25_bps: u16,
    /// 90-minute + stoppage Both Teams To Score `YES` (`0..10_000` bps).
    pub p_btts_yes_bps: u16,
    /// Next Goal (`p_next_home + p_next_none + p_next_away == 10_000` bps).
    pub p_next_goal_home_bps: u16,
    pub p_next_goal_none_bps: u16,
    pub p_next_goal_away_bps: u16,
    /// Expected *remaining* goals in milli-goals (`1450` = `1.450` remaining xG).
    pub rem_xg_home_milli: u16,
    pub rem_xg_away_milli: u16,
    /// Live effective lineup & tactical power index (`1000..10_000` bps).
    pub eff_strength_home_bps: u16,
    pub eff_strength_away_bps: u16,
    /// `1` if a penalty kick is currently spotted (`SP_PENALTY`), signaling high-volatility danger.
    pub is_danger_state: u8,
    pub phase: u8,
}

impl LiveMatchOdds {
    pub const BYTE_LEN: usize = 48;

    pub fn encode(&self) -> [u8; Self::BYTE_LEN] {
        let mut b = [0u8; Self::BYTE_LEN];
        b[0..8].copy_from_slice(&self.match_id.to_be_bytes());
        b[8..12].copy_from_slice(&self.window_seq.to_be_bytes());
        b[12..14].copy_from_slice(&self.clock_sec.to_be_bytes());
        b[14..16].copy_from_slice(&self.market_state_epoch.to_be_bytes());
        b[16..18].copy_from_slice(&self.p_home_win_90_bps.to_be_bytes());
        b[18..20].copy_from_slice(&self.p_draw_90_bps.to_be_bytes());
        b[20..22].copy_from_slice(&self.p_away_win_90_bps.to_be_bytes());
        b[22..24].copy_from_slice(&self.p_home_advance_bps.to_be_bytes());
        b[24..26].copy_from_slice(&self.p_away_advance_bps.to_be_bytes());
        b[26..28].copy_from_slice(&self.p_over_25_bps.to_be_bytes());
        b[28..30].copy_from_slice(&self.p_btts_yes_bps.to_be_bytes());
        b[30..32].copy_from_slice(&self.p_next_goal_home_bps.to_be_bytes());
        b[32..34].copy_from_slice(&self.p_next_goal_none_bps.to_be_bytes());
        b[34..36].copy_from_slice(&self.p_next_goal_away_bps.to_be_bytes());
        b[36..38].copy_from_slice(&self.rem_xg_home_milli.to_be_bytes());
        b[38..40].copy_from_slice(&self.rem_xg_away_milli.to_be_bytes());
        b[40..42].copy_from_slice(&self.eff_strength_home_bps.to_be_bytes());
        b[42..44].copy_from_slice(&self.eff_strength_away_bps.to_be_bytes());
        b[44] = self.is_danger_state;
        b[45] = self.phase;
        b
    }

    pub fn to_history_tick(&self, event_flags: u8) -> MatchOddsTick {
        MatchOddsTick {
            window_seq: (self.window_seq.min(65_535)) as u16,
            minute: (self.clock_sec / 60).min(250) as u8,
            flags: event_flags
                | if self.is_danger_state != 0 { 4 } else { 0 }
                | if self.phase == PHASE_FINISHED { 8 } else { 0 },
            p_home_win_90_bps: self.p_home_win_90_bps,
            p_draw_90_bps: self.p_draw_90_bps,
            p_away_win_90_bps: self.p_away_win_90_bps,
            p_over_25_bps: self.p_over_25_bps,
        }
    }
}

struct SideLivePower {
    att_bps: i32,
    def_bps: i32,
    overall_bps: i32,
    shootout_skill_bps: i32,
    missing_players: i32,
}

fn evaluate_side_live_power(ms: &MatchState, side: u8) -> SideLivePower {
    let team_id = if side == 0 { ms.home_team } else { ms.away_team };
    let lineup = if side == 0 {
        &ms.lineup_home
    } else {
        &ms.lineup_away
    };
    let tac = if side == 0 {
        &ms.tactics_home
    } else {
        &ms.tactics_away
    };
    let sq = get_nation(team_id);
    let form = &FORMATIONS[(tac.formation as usize) % NUM_FORMATIONS];

    // 1. Goalkeeper Live Quality (Slot 0)
    let gk_quality = if lineup[0].is_sent_off() {
        1_600
    } else {
        let gk_prof = sq.players[(lineup[0].squad_idx as usize) % SQUAD_SIZE].expand();
        let gk_fit = evaluate_role_fit(&gk_prof, form[0].zone_mask, lineup[0].role_id);
        (((gk_fit.effective_rating_bps as i64) * (lineup[0].day_sharpness_bps as i64)) / 10_000) as i32
    };

    // 2. Outfield 10 Slots Partitioned into Defense, Midfield, Attack + Severe Mismatch Penalty
    let mut def_sum = 0i32;
    let mut def_cnt = 0i32;
    let mut mid_sum = 0i32;
    let mut mid_cnt = 0i32;
    let mut att_sum = 0i32;
    let mut att_cnt = 0i32;
    let mut active_outfield = 0i32;
    let mut severe_def_mismatch_pen = 0i32;
    let mut pen_taker_sum = 0i32;

    let mut s = 1usize;
    while s < 11 {
        let slot = &lineup[s];
        if !slot.is_sent_off() {
            active_outfield += 1;
            let prof = sq.players[(slot.squad_idx as usize) % SQUAD_SIZE].expand();
            let fit = evaluate_role_fit(&prof, form[s].zone_mask, slot.role_id);
            let live_eff = ((((fit.effective_rating_bps as i64) * (slot.effort_bps as i64)) / 10_000)
                * (slot.day_sharpness_bps as i64)
                / 10_000) as i32;

            pen_taker_sum += (prof.attrs[ATTR_FINISHING] as i32 + prof.big_match_nerve_bps as i32) / 2;

            if form[s].base_x_dm < 330 {
                def_sum += live_eff;
                def_cnt += 1;
                if fit.familiarity_bps < 5_000 {
                    // Out-of-position defender breaks offside trap, drifts 12m & commits 3x fouls!
                    severe_def_mismatch_pen += 1_350;
                } else if fit.familiarity_bps < 8_000 {
                    severe_def_mismatch_pen += 320;
                }
            } else if form[s].base_x_dm < 640 {
                mid_sum += live_eff;
                mid_cnt += 1;
                if fit.familiarity_bps < 5_000 {
                    severe_def_mismatch_pen += 350;
                }
            } else {
                att_sum += live_eff;
                att_cnt += 1;
            }
        }
        s += 1;
    }

    let def_avg = if def_cnt > 0 { def_sum / def_cnt } else { 4_200 };
    let mid_avg = if mid_cnt > 0 { mid_sum / mid_cnt } else { 4_500 };
    let att_avg = if att_cnt > 0 { att_sum / att_cnt } else { 4_500 };

    // Blend live on-pitch role-adjusted ratings with live dynamic World Cup Elo, Form & Fatigue!
    let live_elo = if side == 0 { ms.live_elo_home } else { ms.live_elo_away };
    let eff_elo = if live_elo > 0 { live_elo as i32 } else { sq.fifa_elo as i32 };
    let raw_form = if side == 0 { ms.form_home_bps } else { ms.form_away_bps };
    let eff_form = if raw_form > 0 { raw_form as i32 } else { 10_000 };
    let fat_bps = if side == 0 {
        ms.fatigue_home_bps as i32
    } else {
        ms.fatigue_away_bps as i32
    };
    let elo_adj = (eff_elo - 1_850) * 5 + ((eff_form - 10_000) * 3) / 5 - (fat_bps * 2) / 5;
    let venue = &VENUES_2026[(ms.venue_id as usize) % 16];
    let host_bonus = if venue.host_nation_id == team_id {
        220
    } else if side == 0 {
        55
    } else {
        0
    };

    let att_bps = clamp_i32(
        (att_avg * 54 + mid_avg * 46) / 100 + elo_adj + host_bonus,
        1_800,
        9_950,
    );
    let def_bps = clamp_i32(
        (def_avg * 48 + gk_quality * 34 + mid_avg * 18) / 100 + elo_adj + host_bonus
            - severe_def_mismatch_pen,
        1_200,
        9_950,
    );
    let missing_players = (10 - active_outfield).max(0) + i32::from(lineup[0].is_sent_off());
    let man_down_pen = missing_players * 950;
    let overall_bps = clamp_i32((att_bps + def_bps) / 2 - man_down_pen, 1_000, 9_900);

    let pen_avg = if active_outfield > 0 {
        pen_taker_sum / active_outfield
    } else {
        6_000
    };
    let shootout_skill_bps = clamp_i32((pen_avg * 65 + gk_quality * 35) / 100, 3_000, 9_500);

    SideLivePower {
        att_bps,
        def_bps,
        overall_bps,
        shootout_skill_bps,
        missing_players,
    }
}

/// Computes instantaneous per-90-minute goal hazard rates `(lambda_h_milli, lambda_a_milli)`
/// where `1450 == 1.450` expected goals per 90 minutes.
fn compute_instantaneous_per90_rates_milli(
    ms: &MatchState,
    ph: &SideLivePower,
    pa: &SideLivePower,
) -> (i32, i32) {
    // 1. Exponential Dixon-Coles attack-vs-defense differential (`exp((Att - Def) / 3400)`)
    let diff_h = clamp_i32(ph.att_bps - pa.def_bps, -5_500, 5_500);
    let diff_a = clamp_i32(pa.att_bps - ph.def_bps, -5_500, 5_500);

    let exp_h_q16 = exp_q16(((diff_h as i64 * Q16_ONE as i64) / 3_400) as i32) as i64;
    let exp_a_q16 = exp_q16(((diff_a as i64 * Q16_ONE as i64) / 3_400) as i32) as i64;

    // Calibrated baseline matching 400-match LSM mean (~2.86 total goals/90m: 1.445 + 1.415)
    let mut lam_h = ((1_445i64 * exp_h_q16) >> 16) as i32;
    let mut lam_a = ((1_415i64 * exp_a_q16) >> 16) as i32;

    // 2. Red-Card / Man-Down Markov Hazard Multipliers (`0.72^k` own, `1.36^k` opponent)
    let mut m = 0;
    while m < ph.missing_players {
        lam_h = (lam_h * 72) / 100;
        lam_a = (lam_a * 136) / 100;
        m += 1;
    }
    let mut n = 0;
    while n < pa.missing_players {
        lam_a = (lam_a * 72) / 100;
        lam_h = (lam_h * 136) / 100;
        n += 1;
    }

    // 3. Coach Tactical Formations & In-Possession Tempo/Posture Multipliers
    let apply_tactics = |own_lam: &mut i32, opp_lam: &mut i32, tac: &TeamTactics| {
        match tac.formation {
            FORM_424_CHASE => {
                *own_lam = (*own_lam * 116) / 100;
                *opp_lam = (*opp_lam * 122) / 100;
            }
            FORM_541_BUS => {
                *own_lam = (*own_lam * 74) / 100;
                *opp_lam = (*opp_lam * 81) / 100;
            }
            FORM_4141_LOW => {
                *own_lam = (*own_lam * 89) / 100;
                *opp_lam = (*opp_lam * 85) / 100;
            }
            _ => {}
        }
        if tac.in_possession_style == STYLE_TIME_WASTE_SHIELD {
            *own_lam = (*own_lam * 72) / 100;
            *opp_lam = (*opp_lam * 82) / 100;
        }
        if tac.gk_rush_corners != 0 {
            *own_lam = (*own_lam * 118) / 100;
            *opp_lam = (*opp_lam * 128) / 100;
        }
    };
    apply_tactics(&mut lam_h, &mut lam_a, &ms.tactics_home);
    apply_tactics(&mut lam_a, &mut lam_h, &ms.tactics_away);

    // 4. Venue Altitude, Waterlogged Drag & Wet-Turf Skid Modifiers
    if ms.env.ground_drag_bps > 11_300 {
        lam_h = (lam_h * 91) / 100;
        lam_a = (lam_a * 91) / 100;
    } else if ms.env.air_density_bps < 8_600 || ms.env.turf_skid_bps > 10_900 {
        lam_h = (lam_h * 105) / 100;
        lam_a = (lam_a * 105) / 100;
    }

    // 5. Bounded Live Momentum & xG Bayesian Updating (`±10%` max so early noise never overreacts)
    let elapsed_weight = (ms.clock_sec as i32).min(5_400) * 100 / 5_400; // 0..100
    let mom_diff = (ms.momentum_home_bps as i32) - (ms.momentum_away_bps as i32); // -4500..+4500
    let xg_diff = (ms.stats_home.xg_centi as i32) - (ms.stats_away.xg_centi as i32);
    let live_tilt_pct = clamp_i32(
        (mom_diff / 450) + ((xg_diff * elapsed_weight) / 3_200),
        -10,
        10,
    );
    lam_h = (lam_h * (100 + live_tilt_pct)) / 100;
    lam_a = (lam_a * (100 - live_tilt_pct)) / 100;

    (clamp_i32(lam_h, 120, 5_600), clamp_i32(lam_a, 120, 5_600))
}

/// Computes discrete Poisson PMF `P(K = k)` for `k ∈ 0..=8` in `Q16.16`-style `1_000_000` micro-units
/// so `sum(pmf) == 1_000_000` identically.
fn poisson_pmf_9(mu_milli: i32) -> [i64; 9] {
    if mu_milli <= 0 {
        return [1_000_000, 0, 0, 0, 0, 0, 0, 0, 0];
    }
    let mu_clamped = mu_milli.min(7_500);
    let neg_mu_q16 = -(((mu_clamped as i64) * (Q16_ONE as i64)) / 1_000) as i32;
    let p0_q16 = exp_q16(neg_mu_q16) as i64;
    let mut pmf = [0i64; 9];
    pmf[0] = ((p0_q16 * 1_000_000) >> 16).max(1);

    let mut sum = pmf[0];
    let mut k = 1usize;
    while k < 8 {
        pmf[k] = (pmf[k - 1] * (mu_clamped as i64)) / ((k as i64) * 1_000);
        sum += pmf[k];
        k += 1;
    }
    pmf[8] = (1_000_000 - sum).max(0);
    pmf
}

/// Convolves `(mu_h_milli, mu_a_milli)` around current score `(gh, ga)` with Dixon-Coles low-score
/// correlation `rho_milli` (e.g. `-85` = `-0.085`), returning `(p_home_bps, p_draw_bps, p_away_bps, p_over25_bps, p_btts_bps)`.
fn convolve_dixon_coles_bps(
    gh: u8,
    ga: u8,
    mu_h_milli: i32,
    mu_a_milli: i32,
    apply_dc_corr: bool,
) -> (u16, u16, u16, u16, u16) {
    let ph = poisson_pmf_9(mu_h_milli);
    let pa = poisson_pmf_9(mu_a_milli);

    // Dixon-Coles (1997) low-score correlation parameter ρ = -0.085 (boosts 0-0 & 1-1 slightly)
    let rho_milli: i64 = if apply_dc_corr && mu_h_milli <= 2_200 && mu_a_milli <= 2_200 {
        -85
    } else {
        0
    };

    let mut joint = [[0i64; 9]; 9];
    let mut total_mass: i64 = 0;

    let mut k = 0usize;
    while k < 9 {
        let mut m = 0usize;
        while m < 9 {
            let base = (ph[k] * pa[m]) / 1_000; // ~0..1_000_000_000
            let tau_milli: i64 = if rho_milli == 0 {
                1_000
            } else if k == 0 && m == 0 {
                // 1 - λ_h * λ_a * ρ
                (1_000_000_000 - (mu_h_milli as i64) * (mu_a_milli as i64) * rho_milli) / 1_000_000
            } else if k == 0 && m == 1 {
                1_000 + ((mu_h_milli as i64) * rho_milli) / 1_000
            } else if k == 1 && m == 0 {
                1_000 + ((mu_a_milli as i64) * rho_milli) / 1_000
            } else if k == 1 && m == 1 {
                1_000 - rho_milli
            } else {
                1_000
            };
            let w = ((base * tau_milli.clamp(650, 1_350)) / 1_000).max(0);
            joint[k][m] = w;
            total_mass += w;
            m += 1;
        }
        k += 1;
    }

    if total_mass <= 0 {
        return (3_400, 3_200, 3_400, 5_000, 5_000);
    }

    let mut mass_h: i64 = 0;
    let mut mass_a: i64 = 0;
    let mut mass_over25: i64 = 0;
    let mut mass_btts: i64 = 0;

    let mut k2 = 0usize;
    while k2 < 9 {
        let mut m2 = 0usize;
        while m2 < 9 {
            let w = joint[k2][m2];
            let fh = (gh as usize) + k2;
            let fa = (ga as usize) + m2;
            if fh > fa {
                mass_h += w;
            } else if fa > fh {
                mass_a += w;
            }
            if fh + fa >= 3 {
                mass_over25 += w;
            }
            if fh >= 1 && fa >= 1 {
                mass_btts += w;
            }
            m2 += 1;
        }
        k2 += 1;
    }

    let p_home = ((mass_h * 10_000 + total_mass / 2) / total_mass).clamp(0, 10_000) as u16;
    let p_away =
        ((mass_a * 10_000 + total_mass / 2) / total_mass).clamp(0, (10_000 - p_home) as i64) as u16;
    let p_draw = 10_000u16.saturating_sub(p_home).saturating_sub(p_away);
    let p_over25 = ((mass_over25 * 10_000 + total_mass / 2) / total_mass).clamp(0, 10_000) as u16;
    let p_btts = ((mass_btts * 10_000 + total_mass / 2) / total_mass).clamp(0, 10_000) as u16;

    (p_home, p_draw, p_away, p_over25, p_btts)
}

/// Evaluates complete live block-current probabilities & team power telemetry for `ms`.
#[inline(never)]
pub fn compute_live_match_odds(ms: &MatchState) -> LiveMatchOdds {
    let ph = evaluate_side_live_power(ms, 0);
    let pa = evaluate_side_live_power(ms, 1);
    let (lam_h_per90, lam_a_per90) = compute_instantaneous_per90_rates_milli(ms, &ph, &pa);

    let is_danger_state = u8::from(ms.set_piece_kind == SP_PENALTY && ms.phase != PHASE_FINISHED);

    // Immediate Set-Piece / Penalty Box Contested Ball Expected-Goal Impulse (`Δμ_sp` in milli-goals)
    let mut sp_h_milli = 0i32;
    let mut sp_a_milli = 0i32;
    if ms.phase != PHASE_FINISHED && ms.phase != PHASE_PENALTIES {
        let att_ball_x = if ms.poss_team == 0 {
            ms.ball_x_dm as i32
        } else {
            PITCH_LEN_DM - (ms.ball_x_dm as i32)
        };
        let sp_impulse = match ms.set_piece_kind {
            SP_PENALTY => 780,   // ~78% immediate penalty conversion!
            SP_DIRECT_FK => 68,  // ~6.8% direct free kick conversion
            SP_CORNER => 35,     // ~3.5% corner header conversion
            _ => {
                if att_ball_x >= 900 {
                    42
                } else {
                    0
                }
            }
        };
        if ms.poss_team == 0 {
            sp_h_milli = sp_impulse;
        } else {
            sp_a_milli = sp_impulse;
        }
    }

    // ── A. 90-Minute Regulation Markets (`1X2`, `Over 2.5`, `BTTS`) ──
    let reg_settled = ms.reg90_recorded || ms.phase >= PHASE_EXTRA_TIME_1;
    let (reg_gh, reg_ga) = if ms.reg90_recorded {
        (ms.reg90_score_home, ms.reg90_score_away)
    } else {
        (ms.score_home, ms.score_away)
    };

    let (p_home_90, p_draw_90, p_away_90, p_over_25, p_btts_yes, rem_90_h, rem_90_a) = if reg_settled
        || ms.phase == PHASE_FINISHED
    {
        let (wh, d, wa) = if reg_gh > reg_ga {
            (10_000, 0, 0)
        } else if reg_ga > reg_gh {
            (0, 0, 10_000)
        } else {
            (0, 10_000, 0)
        };
        let o25 = if (reg_gh as u16) + (reg_ga as u16) >= 3 {
            10_000
        } else {
            0
        };
        let btts = if reg_gh >= 1 && reg_ga >= 1 { 10_000 } else { 0 };
        (wh, d, wa, o25, btts, 0i32, 0i32)
    } else {
        // Compute remaining effective 90m+stoppage seconds (`~5820s` total full match)
        let rem_sec = if ms.phase == PHASE_FIRST_HALF {
            let end_1h = (2_700 + (ms.half_stoppage_sec as i32).max(150)).max((ms.clock_sec as i32) + 20);
            (end_1h - (ms.clock_sec as i32)) + 2_940
        } else {
            let end_2h = (5_400 + (ms.half_stoppage_sec as i32).max(210)).max((ms.clock_sec as i32) + 20);
            end_2h - (ms.clock_sec as i32)
        };
        // Late-match urgency/fatigue hazard boost after 72' (`+16%`)
        let late_boost_pct = if ms.clock_sec >= 72 * 60 { 116 } else { 100 };
        let mu_h = (((lam_h_per90 as i64) * (rem_sec as i64) * late_boost_pct) / (5_820 * 100)) as i32
            + sp_h_milli;
        let mu_a = (((lam_a_per90 as i64) * (rem_sec as i64) * late_boost_pct) / (5_820 * 100)) as i32
            + sp_a_milli;
        let apply_dc = rem_sec > 1_500;
        let (wh, d, wa, o25, btts) = convolve_dixon_coles_bps(reg_gh, reg_ga, mu_h, mu_a, apply_dc);
        (wh, d, wa, o25, btts, mu_h, mu_a)
    };

    // ── B. Knockout Tie-Advance & Extra-Time Remaining xG ──
    let p_home_shootout_bps = clamp_i32(
        5_000 + ((ph.shootout_skill_bps - pa.shootout_skill_bps) * 2) / 3,
        2_800,
        7_200,
    );

    let (p_home_adv, p_away_adv, disp_rem_h, disp_rem_a) = if ms.phase == PHASE_FINISHED {
        let home_won_tie = ms.score_home > ms.score_away
            || (ms.score_home == ms.score_away && ms.pens_home >= ms.pens_away);
        if home_won_tie {
            (10_000u16, 0u16, 0u16, 0u16)
        } else {
            (0u16, 10_000u16, 0u16, 0u16)
        }
    } else if ms.phase == PHASE_PENALTIES {
        let ha = p_home_shootout_bps as u16;
        (ha, 10_000 - ha, 0, 0)
    } else if ms.phase == PHASE_EXTRA_TIME_1 || ms.phase == PHASE_EXTRA_TIME_2 {
        let rem_et_sec = if ms.phase == PHASE_EXTRA_TIME_1 {
            let e1 = (6_300 + (ms.half_stoppage_sec as i32).max(60)).max((ms.clock_sec as i32) + 15);
            (e1 - (ms.clock_sec as i32)) + 960
        } else {
            let e2 = (7_200 + (ms.half_stoppage_sec as i32).max(60)).max((ms.clock_sec as i32) + 15);
            e2 - (ms.clock_sec as i32)
        };
        let mu_et_h = (((lam_h_per90 as i64) * (rem_et_sec as i64)) / 5_820) as i32 + sp_h_milli;
        let mu_et_a = (((lam_a_per90 as i64) * (rem_et_sec as i64)) / 5_820) as i32 + sp_a_milli;
        let (et_wh, et_d, _et_wa, _, _) =
            convolve_dixon_coles_bps(ms.score_home, ms.score_away, mu_et_h, mu_et_a, false);
        let ha = (et_wh as i32 + ((et_d as i32 * p_home_shootout_bps) / 10_000)).clamp(1, 9_999) as u16;
        (ha, 10_000 - ha, mu_et_h as u16, mu_et_a as u16)
    } else if ms.is_knockout {
        // In 1H/2H of a knockout tie: P(Home Advances) = P(Win90) + P(Draw90) * P(Win in ET or Pens)
        let et_mu_h = (lam_h_per90 * 32) / 100;
        let et_mu_a = (lam_a_per90 * 32) / 100;
        let (et0_wh, et0_d, _, _, _) = convolve_dixon_coles_bps(0, 0, et_mu_h, et_mu_a, false);
        let p_win_if_draw = et0_wh as i32 + ((et0_d as i32 * p_home_shootout_bps) / 10_000);
        let ha = (p_home_90 as i32 + (((p_draw_90 as i32) * p_win_if_draw) / 10_000)).clamp(1, 9_999) as u16;
        (ha, 10_000 - ha, rem_90_h as u16, rem_90_a as u16)
    } else {
        // Group / Friendly Draw-No-Bet conditional probability
        let non_draw = (p_home_90 + p_away_90).max(1) as i32;
        let ha = if p_home_90 + p_away_90 == 0 {
            5_000
        } else {
            (((p_home_90 as i32) * 10_000) / non_draw).clamp(1, 9_999) as u16
        };
        (ha, 10_000 - ha, rem_90_h as u16, rem_90_a as u16)
    };

    // ── C. Next Goal Probabilities (`P(No More Goals) = exp(-(μ_H + μ_A))`) ──
    let tot_rem_milli = (disp_rem_h as i32) + (disp_rem_a as i32);
    let (p_next_h, p_next_none, p_next_a) = if tot_rem_milli <= 0 || ms.phase == PHASE_FINISHED {
        (0u16, 10_000u16, 0u16)
    } else {
        let p_none_q16 = exp_q16(-(((tot_rem_milli.min(7_500) as i64) * (Q16_ONE as i64)) / 1_000) as i32) as i64;
        let p_none = ((p_none_q16 * 10_000) >> 16).clamp(0, 10_000) as u16;
        let p_any = 10_000u16.saturating_sub(p_none) as i32;
        let nh = ((p_any * (disp_rem_h as i32)) / tot_rem_milli.max(1)).clamp(0, p_any) as u16;
        let na = (p_any as u16).saturating_sub(nh);
        (nh, p_none, na)
    };

    LiveMatchOdds {
        match_id: ms.match_id,
        window_seq: ms.window_seq,
        clock_sec: ms.clock_sec,
        market_state_epoch: ms.market_state_epoch,
        p_home_win_90_bps: p_home_90,
        p_draw_90_bps: p_draw_90,
        p_away_win_90_bps: p_away_90,
        p_home_advance_bps: p_home_adv,
        p_away_advance_bps: p_away_adv,
        p_over_25_bps: p_over_25,
        p_btts_yes_bps: p_btts_yes,
        p_next_goal_home_bps: p_next_h,
        p_next_goal_none_bps: p_next_none,
        p_next_goal_away_bps: p_next_a,
        rem_xg_home_milli: disp_rem_h,
        rem_xg_away_milli: disp_rem_a,
        eff_strength_home_bps: ph.overall_bps as u16,
        eff_strength_away_bps: pa.overall_bps as u16,
        is_danger_state,
        phase: ms.phase,
    }
}
