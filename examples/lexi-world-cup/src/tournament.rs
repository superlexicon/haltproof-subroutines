//! Compact Zero-Copy Sequential World Cup Tournament Engine (`tournament.rs`).
//!
//! Operates directly on the canonical `848`-byte storage buffer (`TournamentBuf`) with zero
//! heap allocation, zero float arithmetic, and minimal WASM code footprint:
//!  - `[0..32]` Header: `[season_id:8][completed_seasons:8][active_match_id:8][cur_fix:1][cur_stage:1][has_queued:1][last_champ:1][last_runner:1][champ_cnt:1][pad:2]`
//!  - `[32..224]` 16 Drawn Group-Stage Nations (`4 Groups A..D × 4 Pots 1..4`, `12` bytes each):
//!    `[team_id, group_idx, pot, played, won, drawn, lost, gf, ga, pts, rank, qualified]`
//!  - `[224..720]` 31 Sequential Fixtures (`24` Group + `4` QF + `2` SF + `1` Final, `16` bytes each):
//!    `[fix_idx, stage_code, status, group_or_tie, home, away, venue, gh, ga, ph, pa, winner, match_id_u32_be(4)]`
//!  - `[720..848]` 8 Recent World Cup Champions (`16` bytes each):
//!    `[season_u32_be(4), final_mid_u32_be(4), champ, runner_up, sf_loser1, sf_loser2, gh, ga, ph, pa]`

#![deny(clippy::float_arithmetic)]

use crate::lsm_engine::MatchState;
use crate::rosters_2026::{get_nation, NUM_TEAMS};

pub const NUM_TOURN_GROUPS: usize = 4;
pub const TEAMS_PER_GROUP: usize = 4;
pub const TOURN_TEAMS: usize = 16;
pub const GROUP_FIXTURES: usize = 24;
pub const TOTAL_FIXTURES: usize = 31;
pub const MAX_CHAMPION_HISTORY: usize = 8;

pub const OFF_TEAMS: usize = 32;
pub const OFF_FIXTURES: usize = 224;
pub const OFF_CHAMPIONS: usize = 720;
pub const TOURN_STATE_BYTES: usize = 848;

pub const STAGE_GROUP: u8 = 1;
pub const STAGE_QUARTER_FINAL: u8 = 4;
pub const STAGE_SEMI_FINAL: u8 = 5;
pub const STAGE_FINAL: u8 = 7;

pub const FIX_STATUS_PENDING: u8 = 0;
pub const FIX_STATUS_LIVE: u8 = 1;
pub const FIX_STATUS_FINISHED: u8 = 2;

pub const TEAM_TBD: u8 = 0xFF;

pub type TournamentBuf = [u8; TOURN_STATE_BYTES];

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
fn sorted_48_by_elo() -> [u8; NUM_TEAMS] {
    let mut ids = [0u8; NUM_TEAMS];
    let mut i = 0;
    while i < NUM_TEAMS {
        ids[i] = i as u8;
        i += 1;
    }
    let mut a = 1usize;
    while a < NUM_TEAMS {
        let key = ids[a];
        let key_elo = get_nation(key).fifa_elo;
        let mut k = a;
        while k > 0 {
            let prev = ids[k - 1];
            let prev_elo = get_nation(prev).fifa_elo;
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
pub fn draw_new_season_in_place(b: &mut TournamentBuf, season_id: u64, entropy_seed: &[u8; 32]) {
    // Preserve `[8..16]` (`completed_seasons`), `[26..30]` (`has_queued`, `last_champ`, `last_runner`, `champ_cnt`),
    // and `[720..848]` (`champions` history)! Zero only teams & fixtures (`[32..720]`).
    b[0..8].copy_from_slice(&season_id.to_be_bytes());
    b[16..24].fill(0);
    b[24] = 0;
    b[25] = STAGE_GROUP;
    b[OFF_TEAMS..OFF_CHAMPIONS].fill(0);

    let elo_ranked = sorted_48_by_elo();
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

    // Knockout fixtures `24..30`: `[stage, tie, venue]`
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
    recompute_group_rankings(b);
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
pub fn recompute_group_rankings(b: &mut TournamentBuf) {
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
                let eloc = get_nation(tc).fifa_elo;
                let elop = get_nation(tp).fifa_elo;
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

/// Records the finished match into `b`. Returns `Some((season_id, champ, runner_up, final_mid))`
/// if Fixture `30` (World Cup Final) just completed!
#[inline(never)]
pub fn record_finished_match_in_place(
    b: &mut TournamentBuf,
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
        recompute_group_rankings(b);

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
        // QF (`24..27`) -> SF (`28..29`), and SF (`28..29`) -> FINAL (`30`)!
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
        // World Cup Final (`idx == 30`) Completed!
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

        // Shift 8-slot Hall of Champions right by 16 bytes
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
        return Some((season_id, champ, runner_up, ms.match_id));
    }

    let next_idx = idx + 1;
    b[24] = next_idx as u8;
    b[25] = b[OFF_FIXTURES + next_idx * 16 + 1];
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
