//! Quantized Fixed-Point Large Soccer Model (`LSM`) & Sub-Model Execution Engine (`lsm_engine.rs`).
//!
//! Executes 100% deterministically in `#![no_std]` integer arithmetic (`#![deny(clippy::float_arithmetic)]`),
//! stepping `60` match-seconds (`4..8` contested spatiotemporal possession/duel transitions) per L1 VRF block.

#![deny(clippy::float_arithmetic)]

use crate::pdfs_and_math::*;
use crate::rosters_2026::get_nation;
use crate::rosters_groups_af::{NationSquad, SQUAD_SIZE};
use crate::venues_and_roles::*;

// ─── Match Phases & Event Codes ──────────────────────────────────────────────

pub const PHASE_UNINITIALIZED: u8 = 0;
pub const PHASE_FIRST_HALF: u8 = 1;
pub const PHASE_SECOND_HALF: u8 = 2;
pub const PHASE_EXTRA_TIME_1: u8 = 3;
pub const PHASE_EXTRA_TIME_2: u8 = 4;
pub const PHASE_PENALTIES: u8 = 5;
pub const PHASE_FINISHED: u8 = 6;

pub const EVT_KICKOFF: u8 = 1;
pub const EVT_GOAL: u8 = 2;
pub const EVT_OWN_GOAL: u8 = 3;
pub const EVT_PENALTY_GOAL: u8 = 4;
pub const EVT_PENALTY_MISSED: u8 = 5;
pub const EVT_WOODWORK: u8 = 6;
pub const EVT_BIG_SAVE: u8 = 7;
pub const EVT_YELLOW_CARD: u8 = 8;
pub const EVT_SECOND_YELLOW_RED: u8 = 9;
pub const EVT_DIRECT_RED: u8 = 10;
pub const EVT_INJURY_KNOCK: u8 = 11;
pub const EVT_INJURY_FORCED_SUB: u8 = 12;
pub const EVT_TACTICAL_SUB: u8 = 13;
pub const EVT_COACH_TACTIC_SHIFT: u8 = 14;
pub const EVT_VAR_OVERTURN: u8 = 15;
pub const EVT_COOLING_BREAK: u8 = 16;
pub const EVT_HALFTIME: u8 = 17;
pub const EVT_FULLTIME: u8 = 18;
pub const EVT_SHOOTOUT_RESULT: u8 = 19;

pub const SP_NONE: u8 = 0;
pub const SP_CORNER: u8 = 1;
pub const SP_DIRECT_FK: u8 = 2;
pub const SP_PENALTY: u8 = 3;

pub const MAX_MATCH_EVENTS: usize = 64;

// ─── Quantized Gray-Box Large Soccer Model Weights (`LSM_WEIGHTS_V1`) ────────

/// Quantized `i16` residual MLP weights (`16 -> 12 -> 7` action utility & duel modifiers, scale `1/1024`).
/// Hashed via `lsm_weights_v1_hash()` so the exact model version is cryptographically verifiable on-chain.
pub const LSM_RESIDUAL_W1: [[i16; 16]; 12] = [
    // Features: [tech, comp, eff, press, def_tkl, x_pos, y_ctr, short_op, thru_op, lob_op, shot_q, direct, tempo, score_d, mom_d, turf_drg]
    [210, 180, 95, -240, -160, -80, 40, 260, 60, -40, -90, -180, -110, 90, 65, -140],
    [-60, 140, -120, 190, 110, -120, -90, 110, -150, 80, -180, -90, -210, 240, -80, 60],
    [240, 190, 110, -140, -90, 180, 120, 90, 310, 40, 80, 140, 160, -130, 110, -160],
    [150, 110, 80, 140, 60, 90, -160, -80, 70, 290, 60, 260, 120, -160, 85, 180],
    [280, 130, 190, -90, -240, 160, -60, -40, 90, -30, 110, 90, 150, -90, 140, -90],
    [190, 250, 120, -170, -130, 320, 220, -120, -60, -80, 380, 110, 90, -140, 120, 50],
    [-140, -90, -160, 280, 260, -90, 30, -150, -140, 90, -120, 110, 140, 60, -120, 130],
    [120, 160, 140, -110, -120, 140, 90, 180, 160, 60, 90, -60, 80, -40, 95, -110],
    [80, -60, 170, 120, -80, 210, -180, -60, 80, 220, 70, 190, 140, -180, 70, 90],
    [-90, 190, -80, -120, 90, -190, 60, 220, -180, -90, -210, -220, -190, 260, 40, -50],
    [160, 120, 90, -80, -150, 240, 150, 40, 210, 70, 260, 80, 110, -110, 115, -40],
    [110, 140, -90, 160, 180, 60, -70, 90, -50, 140, -40, 130, -60, 95, -55, 140],
];

pub const LSM_RESIDUAL_W2: [[i16; 12]; NUM_CARRIER_ACTIONS] = [
    // 0: RecycleBack
    [160, 220, -140, -80, -120, -190, 140, 90, -110, 240, -150, 80],
    // 1: ShieldHoldTimeWaste
    [80, 280, -160, -40, -60, -180, 160, 40, -90, 290, -140, 120],
    // 2: ShortPass
    [260, 90, 120, -90, 40, -60, -80, 220, -50, 110, 60, 40],
    // 3: ThroughBall
    [40, -140, 310, 60, 90, 120, -130, 140, 80, -160, 210, -70],
    // 4: LobSwitchOrCross
    [-70, -60, 60, 320, 40, 50, 90, -40, 260, -90, 70, 150],
    // 5: DribbleTakeOn
    [-40, -110, 140, 30, 310, 110, -170, 60, 90, -140, 130, -90],
    // 6: Shoot
    [-150, -190, 110, 40, 120, 360, -110, 30, 70, -210, 250, -60],
];

pub fn lsm_weights_v1_hash() -> [u8; 32] {
    let mut bytes = [0u8; (12 * 16 + 7 * 12) * 2];
    let mut pos = 0usize;
    let mut i = 0;
    while i < 12 {
        let mut j = 0;
        while j < 16 {
            let b = LSM_RESIDUAL_W1[i][j].to_be_bytes();
            bytes[pos] = b[0];
            bytes[pos + 1] = b[1];
            pos += 2;
            j += 1;
        }
        i += 1;
    }
    let mut r = 0;
    while r < NUM_CARRIER_ACTIONS {
        let mut c = 0;
        while c < 12 {
            let b = LSM_RESIDUAL_W2[r][c].to_be_bytes();
            bytes[pos] = b[0];
            bytes[pos + 1] = b[1];
            pos += 2;
            c += 1;
        }
        r += 1;
    }
    crate::lwc_keccak256(&bytes)
}

fn eval_lsm_residual_action_logits(features_bps: &[i32; 16]) -> [i32; NUM_CARRIER_ACTIONS] {
    let mut hidden = [0i32; 12];
    let mut h = 0;
    while h < 12 {
        let mut acc: i64 = 0;
        let mut j = 0;
        while j < 16 {
            // Convert feature in [-10000..10000] bps to Q16.16 via * 65536 / 10000, multiply by W1 / 1024
            acc += (features_bps[j] as i64) * (LSM_RESIDUAL_W1[h][j] as i64);
            j += 1;
        }
        let x_q16 = ((acc * 64) / 10_000) as i32;
        hidden[h] = gelu_q16(x_q16);
        h += 1;
    }
    let mut out = [0i32; NUM_CARRIER_ACTIONS];
    let mut a = 0;
    while a < NUM_CARRIER_ACTIONS {
        let mut acc: i64 = 0;
        let mut h2 = 0;
        while h2 < 12 {
            acc += (hidden[h2] as i64) * (LSM_RESIDUAL_W2[a][h2] as i64);
            h2 += 1;
        }
        out[a] = (acc >> 11) as i32; // Q16.16 scale
        a += 1;
    }
    out
}

// ─── Persistent Compact On-Chain Match State (`1,248` Bytes = `39` Slots) ────

#[derive(Clone, Copy, Default)]
pub struct ActivePlayerSlot {
    pub squad_idx: u8, // 0..17
    pub role_id: u8,
    pub duty: u8,
    pub flags: u8, // bit0: yellow1, bit1: red_ejected, bit2: minor_knock
    pub x_dm: i16,
    pub y_dm: i16,
    pub heading_deg: i16,
    pub instant_stamina_bps: u16, // 0..10_000
    pub stamina_capacity: u16,    // 0..50_000 (`rcssserver` non-regenerating lifetime pool)
    pub effort_bps: u16,          // 5_200..10_000
    pub day_sharpness_bps: u16,   // 9_000..11_000 (drawn secretly via VRF at kickoff!)
    pub knock_rem_events: u8,
    pub goals: u8,
    pub assists: u8,
    pub tackles_and_saves: u8,
    pub shots_and_key_passes: u8,
    pub fouls_committed: u8,
    pub rating_centi: u16, // 650 = 6.50 match rating (`300..1000`)
}

impl ActivePlayerSlot {
    pub const BYTE_LEN: usize = 32;

    pub fn has_yellow(&self) -> bool {
        (self.flags & 1) != 0
    }
    pub fn is_sent_off(&self) -> bool {
        (self.flags & 2) != 0
    }
    pub fn has_minor_knock(&self) -> bool {
        (self.flags & 4) != 0
    }

    #[inline(never)]
    pub fn encode_arr(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = self.squad_idx;
        out[1] = self.role_id;
        out[2] = self.duty;
        out[3] = self.flags;
        out[4..6].copy_from_slice(&self.x_dm.to_be_bytes());
        out[6..8].copy_from_slice(&self.y_dm.to_be_bytes());
        out[8..10].copy_from_slice(&self.heading_deg.to_be_bytes());
        out[10..12].copy_from_slice(&self.instant_stamina_bps.to_be_bytes());
        out[12..14].copy_from_slice(&self.stamina_capacity.to_be_bytes());
        out[14..16].copy_from_slice(&self.effort_bps.to_be_bytes());
        out[16..18].copy_from_slice(&self.day_sharpness_bps.to_be_bytes());
        out[18] = self.knock_rem_events;
        out[19] = self.goals;
        out[20] = self.assists;
        out[21] = self.tackles_and_saves;
        out[22] = self.shots_and_key_passes;
        out[23] = self.fouls_committed;
        out[24..26].copy_from_slice(&self.rating_centi.to_be_bytes());
        out
    }

    #[inline(never)]
    pub fn decode_arr(b: &[u8; 32]) -> Self {
        Self {
            squad_idx: b[0],
            role_id: b[1],
            duty: b[2],
            flags: b[3],
            x_dm: i16::from_be_bytes([b[4], b[5]]),
            y_dm: i16::from_be_bytes([b[6], b[7]]),
            heading_deg: i16::from_be_bytes([b[8], b[9]]),
            instant_stamina_bps: u16::from_be_bytes([b[10], b[11]]),
            stamina_capacity: u16::from_be_bytes([b[12], b[13]]),
            effort_bps: u16::from_be_bytes([b[14], b[15]]),
            day_sharpness_bps: u16::from_be_bytes([b[16], b[17]]),
            knock_rem_events: b[18],
            goals: b[19],
            assists: b[20],
            tackles_and_saves: b[21],
            shots_and_key_passes: b[22],
            fouls_committed: b[23],
            rating_centi: u16::from_be_bytes([b[24], b[25]]),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct TeamBoxStats {
    pub poss_events: u16,
    pub passes_att: u16,
    pub passes_cmp: u16,
    pub shots: u8,
    pub shots_on_target: u8,
    pub xg_centi: u16,
    pub tackles_won: u8,
    pub interceptions: u8,
    pub fouls: u8,
    pub yellows: u8,
    pub reds: u8,
    pub corners: u8,
    pub offsides: u8,
    pub saves: u8,
    pub injuries: u8,
}

impl TeamBoxStats {
    pub const BYTE_LEN: usize = 24;

    #[inline(never)]
    pub fn encode_arr(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..2].copy_from_slice(&self.poss_events.to_be_bytes());
        out[2..4].copy_from_slice(&self.passes_att.to_be_bytes());
        out[4..6].copy_from_slice(&self.passes_cmp.to_be_bytes());
        out[6] = self.shots;
        out[7] = self.shots_on_target;
        out[8..10].copy_from_slice(&self.xg_centi.to_be_bytes());
        out[10] = self.tackles_won;
        out[11] = self.interceptions;
        out[12] = self.fouls;
        out[13] = self.yellows;
        out[14] = self.reds;
        out[15] = self.corners;
        out[16] = self.offsides;
        out[17] = self.saves;
        out[18] = self.injuries;
        out
    }

    #[inline(never)]
    pub fn decode_arr(b: &[u8; 24]) -> Self {
        Self {
            poss_events: u16::from_be_bytes([b[0], b[1]]),
            passes_att: u16::from_be_bytes([b[2], b[3]]),
            passes_cmp: u16::from_be_bytes([b[4], b[5]]),
            shots: b[6],
            shots_on_target: b[7],
            xg_centi: u16::from_be_bytes([b[8], b[9]]),
            tackles_won: b[10],
            interceptions: b[11],
            fouls: b[12],
            yellows: b[13],
            reds: b[14],
            corners: b[15],
            offsides: b[16],
            saves: b[17],
            injuries: b[18],
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct MatchHighlightEvent {
    pub minute: u8,
    pub sec: u8,
    pub kind: u8,
    pub team: u8, // 0=Home, 1=Away
    pub primary_player: u8,
    pub secondary_player: u8,
    pub x_dm: i16,
    pub y_dm: i16,
    pub xg_centi: u8,
    pub score_home: u8,
    pub score_away: u8,
}

impl MatchHighlightEvent {
    pub const BYTE_LEN: usize = 16;

    #[inline(never)]
    pub fn encode_into(&self, out: &mut [u8]) {
        out[0] = self.minute;
        out[1] = self.sec;
        out[2] = self.kind;
        out[3] = self.team;
        out[4] = self.primary_player;
        out[5] = self.secondary_player;
        out[6..8].copy_from_slice(&self.x_dm.to_be_bytes());
        out[8..10].copy_from_slice(&self.y_dm.to_be_bytes());
        out[10] = self.xg_centi;
        out[11] = self.score_home;
        out[12] = self.score_away;
    }

    #[inline(never)]
    pub fn decode_from(b: &[u8]) -> Self {
        Self {
            minute: b[0],
            sec: b[1],
            kind: b[2],
            team: b[3],
            primary_player: b[4],
            secondary_player: b[5],
            x_dm: i16::from_be_bytes([b[6], b[7]]),
            y_dm: i16::from_be_bytes([b[8], b[9]]),
            xg_centi: b[10],
            score_home: b[11],
            score_away: b[12],
        }
    }
}

#[derive(Clone, Copy)]
pub struct MatchState {
    pub match_id: u64,
    pub tournament_id: u64,
    pub stage_code: u8, // 0=Exhibition, 1=Group, 2=R32, 3=R16, 4=QF, 5=SF, 6=Third, 7=Final
    pub is_knockout: bool,
    pub phase: u8,
    pub home_team: u8,
    pub away_team: u8,
    pub venue_id: u8,
    pub kickoff_second_half_team: u8,
    pub window_seq: u32,
    pub clock_sec: u16,          // Seconds elapsed (`0..7800`)
    pub half_stoppage_sec: u16,  // Dynamic stoppage time accumulated this period
    pub score_home: u8,
    pub score_away: u8,
    pub pens_home: u8,
    pub pens_away: u8,
    pub reg90_recorded: bool,
    pub reg90_score_home: u8,
    pub reg90_score_away: u8,
    pub telemetry_epoch: u16,
    pub poss_team: u8,           // 0=Home, 1=Away
    pub carrier_slot: u8,        // 0..10 within `poss_team`
    pub last_passer_slot: u8,    // 255 if none
    pub set_piece_kind: u8,      // SP_*
    pub transition_counter_steps: u8,
    pub cooling_breaks_done: u8, // bit0: 30', bit1: 75'
    pub ball_x_dm: i16,
    pub ball_y_dm: i16,
    pub ball_z_cm: i16,
    pub momentum_home_bps: u16,  // 3000..8000 (5000 neutral)
    pub momentum_away_bps: u16,
    pub env: EnvPhysics,
    pub referee: RefereeProfile,
    pub tactics_home: TeamTactics,
    pub tactics_away: TeamTactics,
    pub subs_used_home: u8,
    pub subs_used_away: u8,
    pub sub_windows_home: u8,
    pub sub_windows_away: u8,
    pub bench_used_home: u32,
    pub bench_used_away: u32,
    pub stats_home: TeamBoxStats,
    pub stats_away: TeamBoxStats,
    pub lineup_home: [ActivePlayerSlot; 11],
    pub lineup_away: [ActivePlayerSlot; 11],
    pub event_count: u16,
    pub vrf_chain_root: [u8; 32],
    pub pending_vrf_req: [u8; 32],
    pub live_elo_home: u16,
    pub live_elo_away: u16,
    pub form_home_bps: u16,
    pub form_away_bps: u16,
    pub fatigue_home_bps: u16,
    pub fatigue_away_bps: u16,
    pub susp_home_mask: u32,
    pub susp_away_mask: u32,
}

#[derive(Clone, Copy)]
pub struct TeamDynamicCtx {
    pub live_elo: u16,
    pub form_bps: u16,
    pub fatigue_bps: u16,
    pub suspended_mask: u32,
}

impl TeamDynamicCtx {
    pub fn from_nation(team_id: u8) -> Self {
        Self {
            live_elo: get_nation(team_id).world_elo,
            form_bps: 10_000,
            fatigue_bps: 0,
            suspended_mask: 0,
        }
    }
}

impl MatchState {
    /// Fixed `1,248` bytes (`39 × 32` storage slots) for predictable `113.1k` modify gas!
    pub const BYTE_LEN: usize = 1_248;

    #[inline(never)]
    pub fn encode(&self) -> [u8; Self::BYTE_LEN] {
        let mut b = [0u8; Self::BYTE_LEN];
        b[0..8].copy_from_slice(&self.match_id.to_be_bytes());
        b[8..16].copy_from_slice(&self.tournament_id.to_be_bytes());
        b[16] = self.stage_code;
        b[17] = u8::from(self.is_knockout);
        b[18] = self.phase;
        b[19] = self.home_team;
        b[20] = self.away_team;
        b[21] = self.venue_id;
        b[22] = self.kickoff_second_half_team;
        b[23] = u8::from(self.reg90_recorded);
        b[24..28].copy_from_slice(&self.window_seq.to_be_bytes());
        b[28..30].copy_from_slice(&self.clock_sec.to_be_bytes());
        b[30..32].copy_from_slice(&self.half_stoppage_sec.to_be_bytes());
        b[32] = self.score_home;
        b[33] = self.score_away;
        b[34] = self.pens_home;
        b[35] = self.pens_away;
        b[36] = self.poss_team;
        b[37] = self.carrier_slot;
        b[38] = self.last_passer_slot;
        b[39] = self.set_piece_kind;
        b[40] = self.transition_counter_steps;
        b[41] = self.cooling_breaks_done;
        b[42..44].copy_from_slice(&self.ball_x_dm.to_be_bytes());
        b[44..46].copy_from_slice(&self.ball_y_dm.to_be_bytes());
        b[46..48].copy_from_slice(&self.ball_z_cm.to_be_bytes());
        b[48..50].copy_from_slice(&self.momentum_home_bps.to_be_bytes());
        b[50..52].copy_from_slice(&self.momentum_away_bps.to_be_bytes());

        // EnvPhysics (16 bytes: 52..68)
        b[52] = self.env.weather;
        b[53] = u8::from(self.env.requires_cooling_break);
        b[54..56].copy_from_slice(&self.env.air_density_bps.to_be_bytes());
        b[56..58].copy_from_slice(&self.env.turf_skid_bps.to_be_bytes());
        b[58..60].copy_from_slice(&self.env.ground_drag_bps.to_be_bytes());
        b[60..62].copy_from_slice(&self.env.stamina_drain_bps.to_be_bytes());
        b[62..64].copy_from_slice(&self.env.aerobic_recov_bps.to_be_bytes());
        b[64..66].copy_from_slice(&self.env.slip_hazard_bps.to_be_bytes());
        b[66] = self.reg90_score_home;
        b[67] = self.reg90_score_away;

        // Referee (8 bytes: 68..76)
        b[68..70].copy_from_slice(&self.referee.strictness_bps.to_be_bytes());
        b[70..72].copy_from_slice(&self.referee.card_bias_bps.to_be_bytes());
        b[72..74].copy_from_slice(&self.referee.advantage_skill_bps.to_be_bytes());
        b[74..76].copy_from_slice(&self.referee.var_rigor_bps.to_be_bytes());

        // Tactics Home (16 bytes: 76..92) & Away (16 bytes: 92..108)
        encode_tactics(&self.tactics_home, &mut b[76..92]);
        encode_tactics(&self.tactics_away, &mut b[92..108]);

        // Subs & Bench (16 bytes: 108..124)
        b[108] = self.subs_used_home;
        b[109] = self.subs_used_away;
        b[110] = self.sub_windows_home;
        b[111] = self.sub_windows_away;
        b[112..116].copy_from_slice(&self.bench_used_home.to_be_bytes());
        b[116..120].copy_from_slice(&self.bench_used_away.to_be_bytes());
        b[120..122].copy_from_slice(&self.event_count.to_be_bytes());
        b[122..124].copy_from_slice(&self.telemetry_epoch.to_be_bytes());

        // Stats Home (24B: 124..148) & Away (24B: 148..172)
        b[124..148].copy_from_slice(&self.stats_home.encode_arr());
        b[148..172].copy_from_slice(&self.stats_away.encode_arr());

        // 22 Active Players (22 * 32 = 704B: 176..880)
        let mut p = 0;
        while p < 11 {
            let ph = self.lineup_home[p].encode_arr();
            let pa = self.lineup_away[p].encode_arr();
            let off = 176 + p * 32;
            let off_a = 176 + (11 + p) * 32;
            let mut k = 0;
            while k < 32 {
                b[off + k] = ph[k];
                b[off_a + k] = pa[k];
                k += 1;
            }
            p += 1;
        }

        // Cryptographic VRF Audit Roots (880..944) + v2.1 Dynamic Tournament Context (944..964)
        b[880..912].copy_from_slice(&self.vrf_chain_root);
        b[912..944].copy_from_slice(&self.pending_vrf_req);
        b[944..946].copy_from_slice(&self.live_elo_home.to_be_bytes());
        b[946..948].copy_from_slice(&self.live_elo_away.to_be_bytes());
        b[948..950].copy_from_slice(&self.form_home_bps.to_be_bytes());
        b[950..952].copy_from_slice(&self.form_away_bps.to_be_bytes());
        b[952..954].copy_from_slice(&self.fatigue_home_bps.to_be_bytes());
        b[954..956].copy_from_slice(&self.fatigue_away_bps.to_be_bytes());
        b[956..960].copy_from_slice(&self.susp_home_mask.to_be_bytes());
        b[960..964].copy_from_slice(&self.susp_away_mask.to_be_bytes());
        b
    }

    #[inline(never)]
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::BYTE_LEN {
            return None;
        }
        let mut lineup_home = [ActivePlayerSlot::default(); 11];
        let mut lineup_away = [ActivePlayerSlot::default(); 11];
        let mut p = 0;
        while p < 11 {
            let mut ch = [0u8; 32];
            let mut ca = [0u8; 32];
            let off = 176 + p * 32;
            let off_a = 176 + (11 + p) * 32;
            let mut k = 0;
            while k < 32 {
                ch[k] = b[off + k];
                ca[k] = b[off_a + k];
                k += 1;
            }
            lineup_home[p] = ActivePlayerSlot::decode_arr(&ch);
            lineup_away[p] = ActivePlayerSlot::decode_arr(&ca);
            p += 1;
        }
        let mut sh_arr = [0u8; 24];
        let mut sa_arr = [0u8; 24];
        let mut k = 0;
        while k < 24 {
            sh_arr[k] = b[124 + k];
            sa_arr[k] = b[148 + k];
            k += 1;
        }
        let mut vrf_chain_root = [0u8; 32];
        let mut pending_vrf_req = [0u8; 32];
        vrf_chain_root.copy_from_slice(&b[880..912]);
        pending_vrf_req.copy_from_slice(&b[912..944]);

        Some(Self {
            match_id: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            tournament_id: u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            stage_code: b[16],
            is_knockout: b[17] != 0,
            phase: b[18],
            home_team: b[19],
            away_team: b[20],
            venue_id: b[21],
            kickoff_second_half_team: b[22],
            window_seq: u32::from_be_bytes([b[24], b[25], b[26], b[27]]),
            clock_sec: u16::from_be_bytes([b[28], b[29]]),
            half_stoppage_sec: u16::from_be_bytes([b[30], b[31]]),
            score_home: b[32],
            score_away: b[33],
            pens_home: b[34],
            pens_away: b[35],
            reg90_recorded: b[23] != 0,
            reg90_score_home: b[66],
            reg90_score_away: b[67],
            telemetry_epoch: u16::from_be_bytes([b[122], b[123]]),
            poss_team: b[36],
            carrier_slot: b[37],
            last_passer_slot: b[38],
            set_piece_kind: b[39],
            transition_counter_steps: b[40],
            cooling_breaks_done: b[41],
            ball_x_dm: i16::from_be_bytes([b[42], b[43]]),
            ball_y_dm: i16::from_be_bytes([b[44], b[45]]),
            ball_z_cm: i16::from_be_bytes([b[46], b[47]]),
            momentum_home_bps: u16::from_be_bytes([b[48], b[49]]),
            momentum_away_bps: u16::from_be_bytes([b[50], b[51]]),
            env: EnvPhysics {
                weather: b[52],
                requires_cooling_break: b[53] != 0,
                air_density_bps: u16::from_be_bytes([b[54], b[55]]),
                turf_skid_bps: u16::from_be_bytes([b[56], b[57]]),
                ground_drag_bps: u16::from_be_bytes([b[58], b[59]]),
                stamina_drain_bps: u16::from_be_bytes([b[60], b[61]]),
                aerobic_recov_bps: u16::from_be_bytes([b[62], b[63]]),
                slip_hazard_bps: u16::from_be_bytes([b[64], b[65]]),
            },
            referee: RefereeProfile {
                strictness_bps: u16::from_be_bytes([b[68], b[69]]),
                card_bias_bps: u16::from_be_bytes([b[70], b[71]]),
                advantage_skill_bps: u16::from_be_bytes([b[72], b[73]]),
                var_rigor_bps: u16::from_be_bytes([b[74], b[75]]),
            },
            tactics_home: decode_tactics(&b[76..92]),
            tactics_away: decode_tactics(&b[92..108]),
            subs_used_home: b[108],
            subs_used_away: b[109],
            sub_windows_home: b[110],
            sub_windows_away: b[111],
            bench_used_home: u32::from_be_bytes([b[112], b[113], b[114], b[115]]),
            bench_used_away: u32::from_be_bytes([b[116], b[117], b[118], b[119]]),
            event_count: u16::from_be_bytes([b[120], b[121]]),
            stats_home: TeamBoxStats::decode_arr(&sh_arr),
            stats_away: TeamBoxStats::decode_arr(&sa_arr),
            lineup_home,
            lineup_away,
            vrf_chain_root,
            pending_vrf_req,
            live_elo_home: {
                let v = u16::from_be_bytes([b[944], b[945]]);
                if v > 0 { v } else { get_nation(b[19]).world_elo }
            },
            live_elo_away: {
                let v = u16::from_be_bytes([b[946], b[947]]);
                if v > 0 { v } else { get_nation(b[20]).world_elo }
            },
            form_home_bps: {
                let v = u16::from_be_bytes([b[948], b[949]]);
                if v > 0 { v } else { 10_000 }
            },
            form_away_bps: {
                let v = u16::from_be_bytes([b[950], b[951]]);
                if v > 0 { v } else { 10_000 }
            },
            fatigue_home_bps: u16::from_be_bytes([b[952], b[953]]),
            fatigue_away_bps: u16::from_be_bytes([b[954], b[955]]),
            susp_home_mask: u32::from_be_bytes([b[956], b[957], b[958], b[959]]),
            susp_away_mask: u32::from_be_bytes([b[960], b[961], b[962], b[963]]),
        })
    }
}

#[inline(never)]
fn encode_tactics(t: &TeamTactics, out: &mut [u8]) {
    out[0] = t.formation;
    out[1] = t.in_possession_style;
    out[2..4].copy_from_slice(&t.line_height_dm.to_be_bytes());
    out[4..6].copy_from_slice(&t.pressing_bps.to_be_bytes());
    out[6..8].copy_from_slice(&t.tempo_bps.to_be_bytes());
    out[8..10].copy_from_slice(&t.directness_bps.to_be_bytes());
    out[10..12].copy_from_slice(&t.width_bps.to_be_bytes());
    out[12] = t.offside_trap;
    out[13] = t.gk_rush_corners;
}

#[inline(never)]
fn decode_tactics(b: &[u8]) -> TeamTactics {
    TeamTactics {
        formation: b[0],
        in_possession_style: b[1],
        line_height_dm: i16::from_be_bytes([b[2], b[3]]),
        pressing_bps: u16::from_be_bytes([b[4], b[5]]),
        tempo_bps: u16::from_be_bytes([b[6], b[7]]),
        directness_bps: u16::from_be_bytes([b[8], b[9]]),
        width_bps: u16::from_be_bytes([b[10], b[11]]),
        offside_trap: b[12],
        gk_rush_corners: b[13],
    }
}

// ─── Sub-Model 5: Pre-Match & Live In-Match Coach Tactical Optimizer ─────────

pub fn select_prematch_tactics(own: &NationSquad, opp: &NationSquad) -> TeamTactics {
    select_prematch_tactics_dyn(own, opp, own.world_elo, opp.world_elo, 10_000)
}

#[inline(never)]
pub fn select_prematch_tactics_dyn(
    own: &NationSquad,
    opp: &NationSquad,
    own_elo: u16,
    opp_elo: u16,
    own_form_bps: u16,
) -> TeamTactics {
    let c = &own.coach;
    let form_elo_shift = ((own_form_bps as i32) - 10_000) / 16;
    let elo_diff = (own_elo as i32) - (opp_elo as i32) + form_elo_shift;
    let _ = opp;
    let prag = c.pragmatism as i32;

    // Pragmatic coaches facing stronger or red-hot opponents shift into compact low/mid counter blocks!
    let underdog_shift = if elo_diff < -70 && prag >= 72 {
        ((-elo_diff - 50) * prag) / 100
    } else {
        0
    };

    let formation = if underdog_shift >= 140 {
        FORM_541_BUS
    } else if underdog_shift >= 65 {
        FORM_4141_LOW
    } else {
        c.pref_formation
    };

    let base_press = (c.pressing_pref as i32) * 100 + ((own_form_bps as i32 - 10_000) / 4);
    let pressing = clamp_i32(base_press - underdog_shift * 22 + elo_diff * 4, 2_400, 9_200) as u16;

    let base_line = 220 + ((c.base_aggression as i32) * 24) / 10;
    let line_dm = clamp_i32(base_line - (underdog_shift * 9) / 10 + elo_diff / 6, 185, 465) as i16;

    let base_dir = (c.directness_pref as i32) * 100;
    let directness = clamp_i32(base_dir + underdog_shift * 18, 2_200, 8_900) as u16;

    let style = if underdog_shift >= 65 {
        STYLE_DIRECT_COUNTER
    } else if directness <= 4_200 {
        STYLE_SHORT_BUILDUP
    } else if directness >= 7_400 {
        STYLE_LONG_TARGET_LOB
    } else if formation == FORM_3421 || formation == FORM_352 {
        STYLE_WING_CROSS
    } else {
        STYLE_BALANCED
    };

    let tempo = clamp_i32(4_600 + (c.pressing_pref as i32) * 35, 3_200, 8_600) as u16;
    let width = clamp_i32(6_200 - underdog_shift * 14, 3_400, 8_200) as u16;
    let offside_trap = u8::from(line_dm >= 340 && c.tactical_acumen >= 78);

    TeamTactics {
        formation,
        in_possession_style: style,
        line_height_dm: line_dm,
        pressing_bps: pressing,
        tempo_bps: tempo,
        directness_bps: directness,
        width_bps: width,
        offside_trap,
        gk_rush_corners: 0,
    }
}

/// Assigns the 11 best-fitting eligible players (automatically replacing any red-card suspended
/// starters from the 18-man squad) and returns `(lineup_11, bench_unavailable_mask)`.
#[inline(never)]
pub fn build_starting_eleven_dyn(
    squad: &NationSquad,
    formation: u8,
    custom_squad_indices: Option<&[u8; 11]>,
    dyn_ctx: TeamDynamicCtx,
) -> ([ActivePlayerSlot; 11], u32) {
    let slots = &FORMATIONS[(formation as usize) % NUM_FORMATIONS];
    let mut out = [ActivePlayerSlot::default(); 11];
    // Bounded deterministic sharpness anchor (`±8%` max) so carried ELO & tournament form
    // nudge probabilities realistically without swamping match-day stochastic variance!
    let sharp_anchor = clamp_i32(
        10_000 + ((dyn_ctx.form_bps as i32 - 10_000) / 2)
            + ((dyn_ctx.live_elo as i32 - squad.world_elo as i32) * 2),
        9_200,
        10_800,
    ) as u16;
    let cap_init = clamp_i32(
        (46_000 * (10_000 - (dyn_ctx.fatigue_bps.min(2_500) as i32))) / 10_000,
        34_000,
        46_000,
    ) as u16;

    if let Some(custom) = custom_squad_indices {
        let mut mask = dyn_ctx.suspended_mask;
        let mut s = 0;
        while s < 11 {
            let p_idx = (custom[s] as usize) % SQUAD_SIZE;
            mask |= 1u32 << p_idx;
            let mut sl = init_player_slot(p_idx as u8, &slots[s]);
            sl.day_sharpness_bps = sharp_anchor;
            sl.stamina_capacity = cap_init;
            out[s] = sl;
            s += 1;
        }
        return (out, mask);
    }

    let susp = dyn_ctx.suspended_mask;
    let mut used = [false; SQUAD_SIZE];
    // Slot 0 is GK: starter #0 unless suspended, in which case backup GK #11 steps in!
    let gk_idx = if (susp & 1) == 0 {
        0usize
    } else if (susp & (1 << 11)) == 0 {
        11usize
    } else {
        0usize
    };
    used[gk_idx] = true;
    let mut gk_slot = init_player_slot(gk_idx as u8, &slots[0]);
    gk_slot.day_sharpness_bps = sharp_anchor;
    gk_slot.stamina_capacity = cap_init;
    out[0] = gk_slot;

    // If no outfield starters `1..11` are suspended, search `1..11`; if any starter is suspended,
    // open selection across `1..18` (with +280 bps starter preference so non-suspended starters keep their shirts)
    let search_limit = if (susp & 0x07FE) == 0 { 11usize } else { SQUAD_SIZE };
    let mut s = 1;
    while s < 11 {
        let mut best_p = 1usize;
        let mut best_fit = -1i32;
        let mut p = 1usize;
        while p < search_limit {
            if p != 11 && !used[p] && (susp & (1u32 << p)) == 0 {
                let prof = squad.players[p].expand();
                let fit = evaluate_role_fit(&prof, slots[s].zone_mask, slots[s].default_role);
                let starter_pref = if p < 11 { 260 } else { 0 };
                let score = (fit.effective_rating_bps as i32) + starter_pref;
                if score > best_fit {
                    best_fit = score;
                    best_p = p;
                }
            }
            p += 1;
        }
        used[best_p] = true;
        let mut sl = init_player_slot(best_p as u8, &slots[s]);
        sl.day_sharpness_bps = sharp_anchor;
        sl.stamina_capacity = cap_init;
        out[s] = sl;
        s += 1;
    }

    let mut mask = susp;
    let mut k = 0;
    while k < SQUAD_SIZE {
        if used[k] {
            mask |= 1u32 << k;
        }
        k += 1;
    }
    (out, mask)
}

pub fn build_starting_eleven(
    squad: &NationSquad,
    formation: u8,
    custom_squad_indices: Option<&[u8; 11]>,
) -> [ActivePlayerSlot; 11] {
    build_starting_eleven_dyn(squad, formation, custom_squad_indices, TeamDynamicCtx::from_nation(squad.id)).0
}

fn init_player_slot(squad_idx: u8, spec: &TacticalSlotSpec) -> ActivePlayerSlot {
    ActivePlayerSlot {
        squad_idx,
        role_id: spec.default_role,
        duty: spec.duty,
        flags: 0,
        x_dm: spec.base_x_dm,
        y_dm: spec.base_y_dm,
        heading_deg: 0,
        instant_stamina_bps: 10_000,
        stamina_capacity: 46_000,
        effort_bps: 10_000,
        day_sharpness_bps: 10_000,
        knock_rem_events: 0,
        goals: 0,
        assists: 0,
        tackles_and_saves: 0,
        shots_and_key_passes: 0,
        fouls_committed: 0,
        rating_centi: 650,
    }
}

/// Initializes a new `MatchState` pre-VRF (day sharpness, weather, referee, and kickoff coin-flip
/// are sampled inside Window #1's Threshold-VRF stream so nothing is predictable pre-kickoff!).
#[allow(clippy::too_many_arguments)]
pub fn create_initial_match_state(
    match_id: u64,
    tournament_id: u64,
    stage_code: u8,
    is_knockout: bool,
    home_team: u8,
    away_team: u8,
    venue_id: u8,
    custom_home_xi: Option<&[u8; 11]>,
    custom_away_xi: Option<&[u8; 11]>,
) -> MatchState {
    create_initial_match_state_with_dynamics(
        match_id,
        tournament_id,
        stage_code,
        is_knockout,
        home_team,
        away_team,
        venue_id,
        custom_home_xi,
        custom_away_xi,
        TeamDynamicCtx::from_nation(home_team),
        TeamDynamicCtx::from_nation(away_team),
    )
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn create_initial_match_state_with_dynamics(
    match_id: u64,
    tournament_id: u64,
    stage_code: u8,
    is_knockout: bool,
    home_team: u8,
    away_team: u8,
    venue_id: u8,
    custom_home_xi: Option<&[u8; 11]>,
    custom_away_xi: Option<&[u8; 11]>,
    dyn_h: TeamDynamicCtx,
    dyn_a: TeamDynamicCtx,
) -> MatchState {
    let h_sq = crate::population::load_true_active_squad(home_team);
    let a_sq = crate::population::load_true_active_squad(away_team);
    let tac_h = select_prematch_tactics_dyn(&h_sq, &a_sq, dyn_h.live_elo, dyn_a.live_elo, dyn_h.form_bps);
    let tac_a = select_prematch_tactics_dyn(&a_sq, &h_sq, dyn_a.live_elo, dyn_h.live_elo, dyn_a.form_bps);
    let (mut lineup_home, bench_used_home) =
        build_starting_eleven_dyn(&h_sq, tac_h.formation, custom_home_xi, dyn_h);
    let (mut lineup_away, bench_used_away) =
        build_starting_eleven_dyn(&a_sq, tac_a.formation, custom_away_xi, dyn_a);

    // Mirror Away initial x_dm onto `[525..1050]`
    let mut i = 0;
    while i < 11 {
        lineup_away[i].x_dm = (PITCH_LEN_DM as i16) - lineup_away[i].x_dm;
        lineup_away[i].y_dm = (PITCH_WID_DM as i16) - lineup_away[i].y_dm;
        lineup_away[i].heading_deg = 180;
        lineup_home[i].x_dm /= 2;
        i += 1;
    }

    // Home-crowd boost + Tournament Form morale differential!
    let v = &VENUES_2026[(venue_id as usize) % 16];
    let form_mom_delta = ((dyn_h.form_bps as i32) - (dyn_a.form_bps as i32)) / 3;
    let mom_h = clamp_i32(
        (if v.host_nation_id == home_team { 5_450 } else { 5_080 }) + form_mom_delta,
        3_600,
        6_600,
    ) as u16;
    let mom_a = clamp_i32(
        (if v.host_nation_id == away_team { 5_450 } else { 5_000 }) - form_mom_delta,
        3_600,
        6_600,
    ) as u16;

    MatchState {
        match_id,
        tournament_id,
        stage_code,
        is_knockout,
        phase: PHASE_FIRST_HALF,
        home_team,
        away_team,
        venue_id,
        kickoff_second_half_team: 1,
        window_seq: 0,
        clock_sec: 0,
        half_stoppage_sec: 120,
        score_home: 0,
        score_away: 0,
        pens_home: 0,
        pens_away: 0,
        reg90_recorded: false,
        reg90_score_home: 0,
        reg90_score_away: 0,
        telemetry_epoch: 1,
        poss_team: 0,
        carrier_slot: 10,
        last_passer_slot: 255,
        set_piece_kind: SP_NONE,
        transition_counter_steps: 0,
        cooling_breaks_done: 0,
        ball_x_dm: 525,
        ball_y_dm: 340,
        ball_z_cm: 0,
        momentum_home_bps: mom_h,
        momentum_away_bps: mom_a,
        env: EnvPhysics {
            weather: WEATHER_DRY_CRISP,
            air_density_bps: 10_000,
            turf_skid_bps: 10_000,
            ground_drag_bps: 10_000,
            stamina_drain_bps: 10_000,
            aerobic_recov_bps: 10_000,
            slip_hazard_bps: 80,
            requires_cooling_break: false,
        },
        referee: RefereeProfile {
            strictness_bps: 5_800,
            card_bias_bps: 5_800,
            advantage_skill_bps: 7_500,
            var_rigor_bps: 8_200,
        },
        tactics_home: tac_h,
        tactics_away: tac_a,
        subs_used_home: 0,
        subs_used_away: 0,
        sub_windows_home: 0,
        sub_windows_away: 0,
        bench_used_home,
        bench_used_away,
        stats_home: TeamBoxStats::default(),
        stats_away: TeamBoxStats::default(),
        lineup_home,
        lineup_away,
        event_count: 0,
        vrf_chain_root: [0u8; 32],
        pending_vrf_req: [0u8; 32],
        live_elo_home: dyn_h.live_elo,
        live_elo_away: dyn_a.live_elo,
        form_home_bps: dyn_h.form_bps,
        form_away_bps: dyn_a.form_bps,
        fatigue_home_bps: dyn_h.fatigue_bps,
        fatigue_away_bps: dyn_a.fatigue_bps,
        susp_home_mask: dyn_h.suspended_mask,
        susp_away_mask: dyn_a.suspended_mask,
    }
}

// ─── Main 1-Block (`60` Match-Second) VRF Window Stepper ─────────────────────

/// Advances `ms` by `60` simulated match-seconds (`4..8` contested `LSM` transitions) using
/// the unbiasable 256-bit `vrf-beacon` seed `vrf_gamma_32`.
/// Appends any highlight events (`Goal`, `Card`, `Injury`, `Sub`, `Woodwork`, `VAR`, `FullTime`) to `new_events`.
#[inline(never)]
pub fn step_match_window_60s(
    ms: &mut MatchState,
    vrf_gamma_32: &[u8; 32],
    new_events: &mut [MatchHighlightEvent; 16],
) -> usize {
    if ms.phase == PHASE_FINISHED || ms.phase == PHASE_UNINITIALIZED {
        return 0;
    }

    // Chain VRF seed into `vrf_chain_root` for public cryptographic auditability
    let mut chain_pre = [0u8; 68];
    chain_pre[0..32].copy_from_slice(&ms.vrf_chain_root);
    chain_pre[32..64].copy_from_slice(vrf_gamma_32);
    chain_pre[64..68].copy_from_slice(&ms.window_seq.to_be_bytes());
    ms.vrf_chain_root = crate::lwc_keccak256(&chain_pre);

    let mut rng = VrfRng::new(vrf_gamma_32, ms.match_id, ms.window_seq);
    ms.window_seq = ms.window_seq.saturating_add(1);

    let mut ev_len = 0usize;
    let push_ev = |ms_ref: &mut MatchState,
                   buf: &mut [MatchHighlightEvent; 16],
                   len: &mut usize,
                   kind: u8,
                   team: u8,
                   p1: u8,
                   p2: u8,
                   xg: u8| {
        ms_ref.event_count = ms_ref.event_count.saturating_add(1);
        if *len < 16 {
            buf[*len] = MatchHighlightEvent {
                minute: (ms_ref.clock_sec / 60) as u8,
                sec: (ms_ref.clock_sec % 60) as u8,
                kind,
                team,
                primary_player: p1,
                secondary_player: p2,
                x_dm: ms_ref.ball_x_dm,
                y_dm: ms_ref.ball_y_dm,
                xg_centi: xg,
                score_home: ms_ref.score_home,
                score_away: ms_ref.score_away,
            };
            *len += 1;
        }
    };

    // Window #1 Secret Initialization: weather, referee mood, match-day player sharpness & 50/50 kickoff!
    if ms.window_seq == 1 && ms.clock_sec == 0 {
        ms.env = sample_venue_environment(ms.venue_id, &mut rng);
        ms.referee = sample_referee(&mut rng);
        let ko_team = (rng.next_u32() & 1) as u8;
        ms.poss_team = ko_team;
        ms.kickoff_second_half_team = 1 - ko_team;
        ms.carrier_slot = 6; // Central midfielder receives kickoff
        ms.ball_x_dm = 525;
        ms.ball_y_dm = 340;

        // Sample BOTH shared match-day team tactical/rhythm execution shocks (`σ ≈ 4.5%`) AND
        // individual player match-day sharpness shocks (`σ ≈ 4.3%`) so underdogs retain realistic
        // match-day upset potential and deterministic rating carry never causes predictable drift!
        let team_rhythm_h = (sample_standard_normal_q16(&mut rng) * 450) >> 16;
        let team_rhythm_a = (sample_standard_normal_q16(&mut rng) * 450) >> 16;
        let mut i = 0;
        while i < 11 {
            let z_h = sample_standard_normal_q16(&mut rng);
            let z_a = sample_standard_normal_q16(&mut rng);
            let anch_h = ms.lineup_home[i].day_sharpness_bps as i32;
            let anch_a = ms.lineup_away[i].day_sharpness_bps as i32;
            ms.lineup_home[i].day_sharpness_bps =
                clamp_i32(anch_h + team_rhythm_h + ((z_h * 430) >> 16), 8_000, 12_000) as u16;
            ms.lineup_away[i].day_sharpness_bps =
                clamp_i32(anch_a + team_rhythm_a + ((z_a * 430) >> 16), 8_000, 12_000) as u16;
            i += 1;
        }
        // Bounded VRF Pre-Match Coach Tactical Jitter (`±320 bps` pressing/tempo/directness)
        // so coaches can spring subtle tactical variations on match day instead of 100% deterministic templates!
        let press_j_h = ((sample_student_t_q16(5, &mut rng) * 280) >> 16).clamp(-450, 450);
        let press_j_a = ((sample_student_t_q16(5, &mut rng) * 280) >> 16).clamp(-450, 450);
        let dir_j_h = ((sample_student_t_q16(5, &mut rng) * 260) >> 16).clamp(-420, 420);
        let dir_j_a = ((sample_student_t_q16(5, &mut rng) * 260) >> 16).clamp(-420, 420);
        ms.tactics_home.pressing_bps =
            clamp_i32((ms.tactics_home.pressing_bps as i32) + press_j_h, 2_000, 9_400) as u16;
        ms.tactics_away.pressing_bps =
            clamp_i32((ms.tactics_away.pressing_bps as i32) + press_j_a, 2_000, 9_400) as u16;
        ms.tactics_home.directness_bps =
            clamp_i32((ms.tactics_home.directness_bps as i32) + dir_j_h, 1_800, 9_100) as u16;
        ms.tactics_away.directness_bps =
            clamp_i32((ms.tactics_away.directness_bps as i32) + dir_j_a, 1_800, 9_100) as u16;

        push_ev(ms, new_events, &mut ev_len, EVT_KICKOFF, ko_team, 6, 255, 0);
    }

    // If in Penalty Shootout phase, resolve the entire shootout in this VRF window!
    if ms.phase == PHASE_PENALTIES {
        resolve_penalty_shootout(ms, &mut rng, new_events, &mut ev_len);
        return ev_len;
    }

    // Check Official Hydration / Cooling Breaks at 30' and 75' in humid 33C heat!
    let cur_min = ms.clock_sec / 60;
    if ms.env.requires_cooling_break {
        if cur_min >= 30 && (ms.cooling_breaks_done & 1) == 0 && ms.phase == PHASE_FIRST_HALF {
            ms.cooling_breaks_done |= 1;
            apply_cooling_break_recovery(ms);
            add_stoppage_sec(ms, 60);
            push_ev(ms, new_events, &mut ev_len, EVT_COOLING_BREAK, 0, 255, 255, 0);
        } else if cur_min >= 75 && (ms.cooling_breaks_done & 2) == 0 && ms.phase == PHASE_SECOND_HALF
        {
            ms.cooling_breaks_done |= 2;
            apply_cooling_break_recovery(ms);
            add_stoppage_sec(ms, 60);
            push_ev(ms, new_events, &mut ev_len, EVT_COOLING_BREAK, 0, 255, 255, 0);
        }
    }

    // Coach Live In-Play Tactical & Substitution Check at start of minute window
    coach_live_reactive_manage(ms, false, &mut rng, new_events, &mut ev_len);

    // Step `60` match-seconds via `4..7` variable-duration (`8..16s`) contested `LSM` events
    let mut window_rem_sec: i32 = 60;
    while window_rem_sec > 0 && ms.phase != PHASE_FINISHED && ms.phase != PHASE_PENALTIES {
        let att_tempo = if ms.poss_team == 0 {
            ms.tactics_home.tempo_bps as i32
        } else {
            ms.tactics_away.tempo_bps as i32
        };
        let min_dt = if att_tempo > 7_000 { 7 } else { 9 };
        let max_dt = if att_tempo < 4_200 { 17 } else { 14 };
        let dt_sec = sample_bounded_beta(min_dt, max_dt, 3, 3, &mut rng).min(window_rem_sec);
        window_rem_sec -= dt_sec;
        ms.clock_sec = ms.clock_sec.saturating_add(dt_sec as u16);

        // Execute 1 full `LSM` Spatiotemporal Possession/Duel Event!
        step_single_lsm_event(ms, dt_sec, &mut rng, new_events, &mut ev_len);

        // Check Half / Full-Time / Extra-Time Period Boundaries
        check_period_transitions(ms, &mut rng, new_events, &mut ev_len);
    }

    ev_len
}

fn apply_cooling_break_recovery(ms: &mut MatchState) {
    let mut i = 0;
    while i < 11 {
        ms.lineup_home[i].instant_stamina_bps =
            (ms.lineup_home[i].instant_stamina_bps + 950).min(9_600);
        ms.lineup_away[i].instant_stamina_bps =
            (ms.lineup_away[i].instant_stamina_bps + 950).min(9_600);
        i += 1;
    }
}

#[inline]
fn add_stoppage_sec(ms: &mut MatchState, add_s: u16) {
    let cap = if ms.phase >= PHASE_EXTRA_TIME_1 { 180 } else { 600 };
    ms.half_stoppage_sec = ms.half_stoppage_sec.saturating_add(add_s).min(cap);
}

fn check_period_transitions(
    ms: &mut MatchState,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let reg_target = match ms.phase {
        PHASE_FIRST_HALF => 45 * 60 + ms.half_stoppage_sec,
        PHASE_SECOND_HALF => 90 * 60 + ms.half_stoppage_sec,
        PHASE_EXTRA_TIME_1 => 105 * 60 + ms.half_stoppage_sec,
        PHASE_EXTRA_TIME_2 => 120 * 60 + ms.half_stoppage_sec,
        _ => return,
    };

    if ms.clock_sec < reg_target {
        return;
    }

    match ms.phase {
        PHASE_FIRST_HALF => {
            ms.phase = PHASE_SECOND_HALF;
            ms.clock_sec = 45 * 60;
            ms.half_stoppage_sec = 180; // base 3m second-half stoppage
            ms.poss_team = ms.kickoff_second_half_team;
            ms.carrier_slot = 6;
            ms.last_passer_slot = 255;
            ms.set_piece_kind = SP_NONE;
            ms.ball_x_dm = 525;
            ms.ball_y_dm = 340;
            // Halftime dressing-room stamina recovery + free-window substitutions!
            halftime_recovery_and_coach_talk(ms, rng, new_events, ev_len);
            if *ev_len < 16 {
                new_events[*ev_len] = MatchHighlightEvent {
                    minute: 45,
                    sec: 0,
                    kind: EVT_HALFTIME,
                    team: ms.poss_team,
                    primary_player: 255,
                    secondary_player: 255,
                    x_dm: 525,
                    y_dm: 340,
                    xg_centi: 0,
                    score_home: ms.score_home,
                    score_away: ms.score_away,
                };
                *ev_len += 1;
            }
        }
        PHASE_SECOND_HALF => {
            ms.reg90_recorded = true;
            ms.reg90_score_home = ms.score_home;
            ms.reg90_score_away = ms.score_away;
            ms.telemetry_epoch = ms.telemetry_epoch.saturating_add(1);
            if ms.is_knockout && ms.score_home == ms.score_away {
                ms.phase = PHASE_EXTRA_TIME_1;
                ms.clock_sec = 90 * 60;
                ms.half_stoppage_sec = 60;
                ms.poss_team = rng.next_u32() as u8 & 1;
                ms.carrier_slot = 6;
                ms.set_piece_kind = SP_NONE;
                ms.ball_x_dm = 525;
                ms.ball_y_dm = 340;
            } else {
                ms.phase = PHASE_FINISHED;
                if *ev_len < 16 {
                    new_events[*ev_len] = MatchHighlightEvent {
                        minute: (ms.clock_sec / 60) as u8,
                        sec: (ms.clock_sec % 60) as u8,
                        kind: EVT_FULLTIME,
                        team: 0,
                        primary_player: 255,
                        secondary_player: 255,
                        x_dm: ms.ball_x_dm,
                        y_dm: ms.ball_y_dm,
                        xg_centi: 0,
                        score_home: ms.score_home,
                        score_away: ms.score_away,
                    };
                    *ev_len += 1;
                }
            }
        }
        PHASE_EXTRA_TIME_1 => {
            ms.phase = PHASE_EXTRA_TIME_2;
            ms.clock_sec = 105 * 60;
            ms.half_stoppage_sec = 60;
            ms.poss_team = 1 - ms.poss_team;
            ms.carrier_slot = 6;
            ms.set_piece_kind = SP_NONE;
            ms.ball_x_dm = 525;
            ms.ball_y_dm = 340;
        }
        PHASE_EXTRA_TIME_2 => {
            if ms.score_home == ms.score_away {
                ms.phase = PHASE_PENALTIES;
                resolve_penalty_shootout(ms, rng, new_events, ev_len);
            } else {
                ms.phase = PHASE_FINISHED;
                if *ev_len < 16 {
                    new_events[*ev_len] = MatchHighlightEvent {
                        minute: 120,
                        sec: 0,
                        kind: EVT_FULLTIME,
                        team: 0,
                        primary_player: 255,
                        secondary_player: 255,
                        x_dm: 525,
                        y_dm: 340,
                        xg_centi: 0,
                        score_home: ms.score_home,
                        score_away: ms.score_away,
                    };
                    *ev_len += 1;
                }
            }
        }
        _ => {}
    }
}

fn halftime_recovery_and_coach_talk(
    ms: &mut MatchState,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let mut i = 0;
    while i < 11 {
        let cap_h = ((ms.lineup_home[i].stamina_capacity as u32) * 10_000 / 46_000).min(10_000) as u16;
        let cap_a = ((ms.lineup_away[i].stamina_capacity as u32) * 10_000 / 46_000).min(10_000) as u16;
        ms.lineup_home[i].instant_stamina_bps =
            (ms.lineup_home[i].instant_stamina_bps + 1_800).min(cap_h.max(6_200));
        ms.lineup_away[i].instant_stamina_bps =
            (ms.lineup_away[i].instant_stamina_bps + 1_800).min(cap_a.max(6_200));
        i += 1;
    }
    coach_live_reactive_manage(ms, true, rng, new_events, ev_len);
}

// ─── Coach Live In-Game Adaptation, Red-Card Re-Org & 5-Sub Management ───────

fn coach_live_reactive_manage(
    ms: &mut MatchState,
    is_halftime: bool,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let minute = (ms.clock_sec / 60) as i32;
    let max_subs = if ms.phase == PHASE_EXTRA_TIME_1 || ms.phase == PHASE_EXTRA_TIME_2 {
        6
    } else {
        5
    };

    let mut side = 0u8;
    while side < 2 {
        let sq_val = crate::population::load_true_active_squad(if side == 0 { ms.home_team } else { ms.away_team });
        let sq = &sq_val;
        let score_diff = if side == 0 {
            (ms.score_home as i32) - (ms.score_away as i32)
        } else {
            (ms.score_away as i32) - (ms.score_home as i32)
        };

        // 1. Tactical state adaptation after 60' or when leading/trailing/down to 10 men
        let reds = if side == 0 {
            ms.stats_home.reds
        } else {
            ms.stats_away.reds
        };
        let tac = if side == 0 {
            &mut ms.tactics_home
        } else {
            &mut ms.tactics_away
        };

        if reds > 0 && tac.formation != FORM_4141_LOW && tac.formation != FORM_541_BUS {
            // 10-man emergency compact block!
            tac.formation = FORM_4141_LOW;
            tac.line_height_dm = tac.line_height_dm.min(230);
            tac.pressing_bps = tac.pressing_bps.min(4_800);
            tac.in_possession_style = STYLE_DIRECT_COUNTER;
        } else if minute >= 74 && score_diff == 1 && sq.coach.game_management >= 75 {
            // Protect slim 1-goal lead late: compact block + time-wasting shield!
            tac.in_possession_style = STYLE_TIME_WASTE_SHIELD;
            tac.line_height_dm = (tac.line_height_dm - 45).max(185);
            tac.tempo_bps = 3_100;
            tac.pressing_bps = tac.pressing_bps.min(4_600);
        } else if minute >= 78 && score_diff == -1 {
            // Chasing equalizer late: overload attack + 89'+ GK rush on corners!
            tac.formation = FORM_424_CHASE;
            tac.in_possession_style = STYLE_LONG_TARGET_LOB;
            tac.line_height_dm = 445;
            tac.pressing_bps = 8_600;
            tac.tempo_bps = 8_800;
            tac.directness_bps = 8_400;
            if minute >= 88 && (ms.is_knockout || sq.coach.base_aggression >= 68) {
                tac.gk_rush_corners = 1;
            }
        }

        // 2. Smart Substitutions (exhausted <52% stamina, booked high-risk defender, or knock)
        if minute >= 55 || is_halftime {
            let (subs_used, windows_used, bench_mask) = if side == 0 {
                (ms.subs_used_home, ms.sub_windows_home, ms.bench_used_home)
            } else {
                (ms.subs_used_away, ms.sub_windows_away, ms.bench_used_away)
            };
            let can_open_window = is_halftime
                || windows_used < 3
                || (ms.phase >= PHASE_EXTRA_TIME_1 && windows_used < 4);

            if subs_used < max_subs && can_open_window && (is_halftime || rng.range_u32(100) < 42) {
                if let Some((out_slot, in_squad_idx)) = find_best_tactical_sub(
                    sq,
                    if side == 0 { &ms.lineup_home } else { &ms.lineup_away },
                    bench_mask,
                    tac.formation,
                    minute,
                ) {
                    execute_substitution(ms, side, out_slot, in_squad_idx, is_halftime, rng);
                    if !is_halftime {
                        add_stoppage_sec(ms, 25);
                    }
                    if *ev_len < 16 {
                        new_events[*ev_len] = MatchHighlightEvent {
                            minute: minute as u8,
                            sec: (ms.clock_sec % 60) as u8,
                            kind: EVT_TACTICAL_SUB,
                            team: side,
                            primary_player: in_squad_idx,
                            secondary_player: out_slot as u8,
                            x_dm: ms.ball_x_dm,
                            y_dm: ms.ball_y_dm,
                            xg_centi: 0,
                            score_home: ms.score_home,
                            score_away: ms.score_away,
                        };
                        *ev_len += 1;
                    }
                }
            }
        }

        side += 1;
    }
}

fn find_best_tactical_sub(
    sq: &NationSquad,
    lineup: &[ActivePlayerSlot; 11],
    bench_mask: u32,
    formation: u8,
    minute: i32,
) -> Option<(usize, u8)> {
    let form_slots = &FORMATIONS[(formation as usize) % NUM_FORMATIONS];
    let mut worst_slot = 0usize;
    let mut worst_urgency = 0i32;

    let mut s = 1usize; // Don't tactically sub GK unless injured
    while s < 11 {
        if !lineup[s].is_sent_off() {
            let mut urgency = 6_400 - (lineup[s].instant_stamina_bps as i32);
            if lineup[s].has_minor_knock() {
                urgency += 2_200;
            }
            if lineup[s].has_yellow() && minute >= 62 {
                urgency += 950;
            }
            if urgency > worst_urgency {
                worst_urgency = urgency;
                worst_slot = s;
            }
        }
        s += 1;
    }
    if worst_urgency < 450 {
        return None;
    }

    let target_spec = &form_slots[worst_slot];
    let mut best_bench = 255u8;
    let mut best_fit = -1i32;
    let mut b_idx = 11usize;
    while b_idx < SQUAD_SIZE {
        if (bench_mask & (1u32 << b_idx)) == 0 {
            let prof = sq.players[b_idx].expand();
            let fit = evaluate_role_fit(&prof, target_spec.zone_mask, target_spec.default_role);
            if (fit.effective_rating_bps as i32) > best_fit && fit.familiarity_bps >= 6_500 {
                best_fit = fit.effective_rating_bps as i32;
                best_bench = b_idx as u8;
            }
        }
        b_idx += 1;
    }
    if best_bench == 255 {
        None
    } else {
        Some((worst_slot, best_bench))
    }
}

fn execute_substitution(
    ms: &mut MatchState,
    side: u8,
    slot_idx: usize,
    in_squad_idx: u8,
    is_halftime: bool,
    rng: &mut VrfRng,
) {
    let form = if side == 0 {
        ms.tactics_home.formation
    } else {
        ms.tactics_away.formation
    };
    let spec = &FORMATIONS[(form as usize) % NUM_FORMATIONS][slot_idx];
    // Heavy-tailed Student-t(ν=5) VRF substitute sharpness shock (`±550 bps` super-sub / cold-entry variance!)
    let sub_shock_bps = ((sample_student_t_q16(5, rng) * 420) >> 16).clamp(-1_100, 1_200);
    let fresh = ActivePlayerSlot {
        squad_idx: in_squad_idx,
        role_id: spec.default_role,
        duty: spec.duty,
        flags: 0,
        x_dm: if side == 0 {
            spec.base_x_dm
        } else {
            (PITCH_LEN_DM as i16) - spec.base_x_dm
        },
        y_dm: spec.base_y_dm,
        heading_deg: if side == 0 { 0 } else { 180 },
        instant_stamina_bps: 10_000,
        stamina_capacity: 46_000,
        effort_bps: 10_000,
        day_sharpness_bps: clamp_i32(
            (if side == 0 { ms.form_home_bps } else { ms.form_away_bps }) as i32
                + 150
                + sub_shock_bps,
            8_200,
            12_000,
        ) as u16,
        knock_rem_events: 0,
        goals: 0,
        assists: 0,
        tackles_and_saves: 0,
        shots_and_key_passes: 0,
        fouls_committed: 0,
        rating_centi: 650,
    };

    if side == 0 {
        ms.lineup_home[slot_idx] = fresh;
        ms.subs_used_home += 1;
        if !is_halftime {
            ms.sub_windows_home += 1;
        }
        ms.bench_used_home |= 1u32 << in_squad_idx;
    } else {
        ms.lineup_away[slot_idx] = fresh;
        ms.subs_used_away += 1;
        if !is_halftime {
            ms.sub_windows_away += 1;
        }
        ms.bench_used_away |= 1u32 << in_squad_idx;
    }
}

// ─── Core Spatiotemporal Possession / Duel Event Stepper (`LSM` Forward Pass) ─

fn step_single_lsm_event(
    ms: &mut MatchState,
    dt_sec: i32,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let att_team = ms.poss_team;
    let def_team = 1 - att_team;
    if att_team == 0 {
        ms.stats_home.poss_events = ms.stats_home.poss_events.saturating_add(1);
    } else {
        ms.stats_away.poss_events = ms.stats_away.poss_events.saturating_add(1);
    }

    // 1. Update all 22 players' 5-phase elastic coordinates + out-of-position mismatch drift + 3-pool stamina!
    let mut att_profiles = [PlayerProfile {
        primary_pos: 0,
        secondary_pos: 0,
        pref_role: 0,
        height_cm: 180,
        weight_kg: 75,
        age: 25,
        stride_type: 0,
        left_foot_bps: 6000,
        right_foot_bps: 10000,
        temperament_bps: 7000,
        big_match_nerve_bps: 7000,
        injury_proneness_bps: 3000,
        press_resistance_bps: 7000,
        simulation_bps: 2500,
        traits: 0,
        attrs: [5000; NUM_ATTRS],
    }; 11];
    let mut def_profiles = att_profiles;
    let mut att_fits = [RoleFitResult {
        familiarity_bps: 10_000,
        raw_skill_bps: 7500,
        effective_rating_bps: 7500,
        hesitation_delay_ms: 0,
        spatial_drift_dm: 10,
        clumsy_foul_mult_bps: 10_000,
    }; 11];
    let mut def_fits = att_fits;

    update_spatial_and_physiology(
        ms,
        att_team,
        dt_sec,
        &mut att_profiles,
        &mut def_profiles,
        &mut att_fits,
        &mut def_fits,
        rng,
        new_events,
        ev_len,
    );

    // Ensure carrier is an active non-ejected player
    let mut c_slot = (ms.carrier_slot as usize) % 11;
    let carrier_ejected = if att_team == 0 {
        ms.lineup_home[c_slot].is_sent_off()
    } else {
        ms.lineup_away[c_slot].is_sent_off()
    };
    if carrier_ejected {
        c_slot = find_fallback_active_slot(ms, att_team);
        ms.carrier_slot = c_slot as u8;
    }

    // Check Pending Set-Piece (`Penalty`, `Corner`, `Direct Free Kick`)!
    if ms.set_piece_kind != SP_NONE {
        let sp = ms.set_piece_kind;
        ms.set_piece_kind = SP_NONE;
        resolve_set_piece(
            ms,
            sp,
            att_team,
            &att_profiles,
            &def_profiles,
            &att_fits,
            &def_fits,
            rng,
            new_events,
            ev_len,
        );
        return;
    }

    // Normalize ball position into Attacking Team's coordinate frame (`att_x ∈ 0..1050` toward opponent goal at `1050`)
    let att_ball_x = if att_team == 0 {
        ms.ball_x_dm as i32
    } else {
        PITCH_LEN_DM - (ms.ball_x_dm as i32)
    };
    let ball_y = ms.ball_y_dm as i32;

    // 2. FOV-Masked 22x22 Relational Pitch-Control & Nearest-Defender Scan
    let (d1_slot, d2_slot, press_density_bps, d1_reach_ms) = scan_nearest_defenders(
        ms,
        def_team,
        ms.ball_x_dm as i32,
        ball_y,
        &def_profiles,
        &def_fits,
        rng,
    );

    let (best_short_target, short_open_bps) =
        scan_best_pass_target(ms, att_team, c_slot, false, &att_profiles, &def_profiles);
    let (best_thru_target, thru_open_bps) =
        scan_best_pass_target(ms, att_team, c_slot, true, &att_profiles, &def_profiles);
    let (best_lob_target, lob_open_bps) =
        scan_best_lob_target(ms, att_team, c_slot, &att_profiles, &def_profiles);

    // 3. Evaluate Shot Geometry (`xG` quality in `[0..10_000]` bps)
    let dist_to_goal_dm = hypot_i32(PITCH_LEN_DM - att_ball_x, GOAL_Y_CENTER_DM - ball_y).max(15);
    let central_align_bps =
        clamp_i32(10_000 - ((GOAL_Y_CENTER_DM - ball_y).abs() * 26), 1_000, 10_000);
    let shot_geom_bps = if att_ball_x < 680 {
        0
    } else {
        clamp_i32(
            ((360 - dist_to_goal_dm).max(0) * 28 * central_align_bps) / 10_000,
            0,
            9_600,
        )
    };

    // 4. Assemble 16 Latent Features for the Gray-Box `LSM` Residual Forward Pass
    let c_prof = &att_profiles[c_slot];
    let c_fit = &att_fits[c_slot];
    let c_slot_st = if att_team == 0 {
        &ms.lineup_home[c_slot]
    } else {
        &ms.lineup_away[c_slot]
    };
    let c_eff_mult =
        ((c_slot_st.effort_bps as i32) * (c_slot_st.day_sharpness_bps as i32)) / 10_000;

    let c_tech = (((c_prof.attrs[ATTR_BALL_CONTROL] as i32
        + c_prof.attrs[ATTR_SHORT_PASSING] as i32
        + c_prof.attrs[ATTR_DRIBBLING] as i32)
        / 3)
        * (c_fit.familiarity_bps as i32))
        / 10_000;
    let c_comp = ((c_prof.attrs[ATTR_COMPOSURE] as i32) * c_eff_mult) / 10_000;
    let d1_tackle = (((def_profiles[d1_slot].attrs[ATTR_STANDING_TACKLE] as i32)
        * (def_fits[d1_slot].familiarity_bps as i32))
        / 10_000)
        .min(9_900);

    let att_tac = if att_team == 0 {
        ms.tactics_home
    } else {
        ms.tactics_away
    };
    let score_diff = if att_team == 0 {
        (ms.score_home as i32) - (ms.score_away as i32)
    } else {
        (ms.score_away as i32) - (ms.score_home as i32)
    };
    let mom_diff = if att_team == 0 {
        (ms.momentum_home_bps as i32) - (ms.momentum_away_bps as i32)
    } else {
        (ms.momentum_away_bps as i32) - (ms.momentum_home_bps as i32)
    };

    let lsm_features: [i32; 16] = [
        c_tech - 5_000,
        c_comp - 5_000,
        (c_slot_st.effort_bps as i32) - 8_000,
        press_density_bps - 5_000,
        d1_tackle - 5_000,
        (att_ball_x * 20) - 10_500,
        5_000 - (GOAL_Y_CENTER_DM - ball_y).abs() * 25,
        short_open_bps - 5_000,
        thru_open_bps - 5_000,
        lob_open_bps - 5_000,
        shot_geom_bps * 2 - 4_000,
        (att_tac.directness_bps as i32) - 5_000,
        (att_tac.tempo_bps as i32) - 5_000,
        clamp_i32(score_diff * 3_000, -9_000, 9_000),
        clamp_i32(mom_diff * 3, -6_000, 6_000),
        (ms.env.ground_drag_bps as i32) - 10_000,
    ];
    let res_logits = eval_lsm_residual_action_logits(&lsm_features);

    // 5. Fuse Role Action Priors + Tactical Style + Mechanistic Geometry + `LSM` Residual Logits
    let role_priors = &ROLE_TEMPLATES[(c_slot_st.role_id as usize) % NUM_ROLES].action_priors;
    let mut act_logits = [0i32; NUM_CARRIER_ACTIONS];
    let mut k = 0;
    while k < NUM_CARRIER_ACTIONS {
        act_logits[k] = (role_priors[k] as i32) * 320 + (res_logits[k] / 4);
        k += 1;
    }

    // Tactical style & pitch-third mechanistics
    match att_tac.in_possession_style {
        STYLE_SHORT_BUILDUP => {
            act_logits[ACT_SHORT_PASS] += 48_000;
            act_logits[ACT_RECYCLE_BACK] += 26_000;
            act_logits[ACT_LOB_SWITCH_OR_CROSS] -= 22_000;
        }
        STYLE_WING_CROSS => {
            act_logits[ACT_LOB_SWITCH_OR_CROSS] += 42_000;
            act_logits[ACT_DRIBBLE_TAKEON] += 18_000;
        }
        STYLE_DIRECT_COUNTER => {
            act_logits[ACT_THROUGH_BALL] += 42_000;
            act_logits[ACT_LOB_SWITCH_OR_CROSS] += 28_000;
            act_logits[ACT_RECYCLE_BACK] -= 25_000;
        }
        STYLE_LONG_TARGET_LOB => {
            act_logits[ACT_LOB_SWITCH_OR_CROSS] += 55_000;
            act_logits[ACT_SHORT_PASS] -= 18_000;
        }
        STYLE_TIME_WASTE_SHIELD => {
            act_logits[ACT_SHIELD_HOLD_TIMEWASTE] += 78_000;
            act_logits[ACT_RECYCLE_BACK] += 52_000;
            act_logits[ACT_THROUGH_BALL] -= 35_000;
        }
        _ => {
            act_logits[ACT_SHORT_PASS] += 25_000;
        }
    }

    if ms.transition_counter_steps > 0 {
        act_logits[ACT_THROUGH_BALL] += 45_000;
        act_logits[ACT_DRIBBLE_TAKEON] += 30_000;
        act_logits[ACT_RECYCLE_BACK] -= 55_000;
        ms.transition_counter_steps -= 1;
    }

    // Compact defensive block compression in final third (`att_ball_x >= 700` shrinks space & boosts press!)
    let final_third_squeeze = if att_ball_x >= 830 {
        2_100
    } else if att_ball_x >= 700 {
        1_150
    } else {
        0
    };
    let eff_press_bps = (press_density_bps + final_third_squeeze).min(9_600);

    // Baseline ball-circulation priors (in international soccer ~75% of on-ball events are ground passes!)
    act_logits[ACT_SHORT_PASS] += 84_000;
    act_logits[ACT_RECYCLE_BACK] += 36_000;
    act_logits[ACT_THROUGH_BALL] -= 22_000;
    act_logits[ACT_LOB_SWITCH_OR_CROSS] -= 26_000;
    act_logits[ACT_DRIBBLE_TAKEON] -= 22_000;

    // Strongly gate Shooting by realistic shooting range (`att_ball_x >= 780` = within ~27m of goal!)
    if att_ball_x < 780 {
        act_logits[ACT_SHOOT] = -395_000;
    } else if att_ball_x >= 895 && shot_geom_bps >= 4_800 {
        act_logits[ACT_SHOOT] += -8_000 + shot_geom_bps * 4;
    } else {
        let long_shot_bonus = if (c_prof.traits & TRAIT_LONG_SHOT_TAKER) != 0 {
            22_000
        } else {
            0
        };
        act_logits[ACT_SHOOT] += shot_geom_bps * 4 - 118_000 + long_shot_bonus;
    }

    if att_ball_x > 840 && !(135..=545).contains(&ball_y) {
        // Deep touchline/byline crossing zone!
        act_logits[ACT_LOB_SWITCH_OR_CROSS] += 42_000;
    }

    // Cognitive Decision Temperature `τ_i` (`decisions` + `composure` + `effort`)
    let cog_quality = ((c_prof.attrs[ATTR_DECISIONS] as i32 + c_comp) / 2).max(2_000);
    let temp_bps = clamp_i32(15_500 - cog_quality, 3_800, 13_500);
    let chosen_action = gumbel_max_select(&act_logits, temp_bps, rng);

    // 6. Pre-Execution Contested Pressing / Tackle Duel if Defender Closes Down Carrier!
    let engage_prob_bps = if chosen_action == ACT_DRIBBLE_TAKEON {
        9_000
    } else if chosen_action == ACT_SHIELD_HOLD_TIMEWASTE {
        7_200
    } else if att_ball_x >= 760 || d1_reach_ms < 850 {
        clamp_i32(eff_press_bps - (c_prof.press_resistance_bps as i32) / 3, 1_800, 7_400)
    } else {
        1_100
    };

    if rng.next_bps() < engage_prob_bps && c_slot != 0 {
        let duel_outcome = resolve_ball_carrier_vs_defender_duel(
            ms,
            att_team,
            c_slot,
            d1_slot,
            d2_slot,
            chosen_action == ACT_SHIELD_HOLD_TIMEWASTE,
            &att_profiles,
            &def_profiles,
            &att_fits,
            &def_fits,
            rng,
            new_events,
            ev_len,
        );
        if !duel_outcome {
            // Turnover, foul/set-piece, or out-of-play occurred during tackle challenge!
            return;
        }
    }

    // 7. Execute Carrier's Chosen Ball Action via Best-Fit Stochastic PDFs!
    match chosen_action {
        ACT_RECYCLE_BACK | ACT_SHORT_PASS => {
            execute_ground_pass(
                ms,
                att_team,
                c_slot,
                best_short_target,
                chosen_action == ACT_RECYCLE_BACK,
                false,
                short_open_bps,
                press_density_bps,
                &att_profiles,
                &def_profiles,
                &att_fits,
                &def_fits,
                rng,
            );
        }
        ACT_SHIELD_HOLD_TIMEWASTE => {
            // Retains ball near touchline/midfield, burns clock & draws occasional foul
            if att_team == 0 {
                ms.stats_home.passes_att += 1;
                ms.stats_home.passes_cmp += 1;
            } else {
                ms.stats_away.passes_att += 1;
                ms.stats_away.passes_cmp += 1;
            }
            if att_tac.in_possession_style == STYLE_TIME_WASTE_SHIELD && rng.range_u32(100) < 6 {
                add_stoppage_sec(ms, 15);
            }
        }
        ACT_THROUGH_BALL => {
            execute_ground_pass(
                ms,
                att_team,
                c_slot,
                best_thru_target,
                false,
                true,
                thru_open_bps,
                press_density_bps,
                &att_profiles,
                &def_profiles,
                &att_fits,
                &def_fits,
                rng,
            );
        }
        ACT_LOB_SWITCH_OR_CROSS => {
            execute_aerial_lob_or_cross(
                ms,
                att_team,
                c_slot,
                best_lob_target,
                press_density_bps,
                &att_profiles,
                &def_profiles,
                &att_fits,
                &def_fits,
                rng,
                new_events,
                ev_len,
            );
        }
        ACT_DRIBBLE_TAKEON => {
            // Carrier beat the defender! Surge 6.5-14m toward goal; occasional immediate cut-inside shot!
            let advance_dm = sample_bounded_beta(65, 140, 4, 2, rng);
            let new_att_x = clamp_i32(att_ball_x + advance_dm, 80, 975);
            ms.ball_x_dm = if att_team == 0 {
                new_att_x as i16
            } else {
                (PITCH_LEN_DM - new_att_x) as i16
            };
            if (c_prof.traits & TRAIT_CUTS_INSIDE) != 0 {
                ms.ball_y_dm = clamp_i32((ball_y * 2 + GOAL_Y_CENTER_DM) / 3, 140, 540) as i16;
            }
            if new_att_x >= 900 && rng.range_u32(100) < 24 {
                execute_shot_sequence(
                    ms,
                    att_team,
                    c_slot,
                    false,
                    true,
                    eff_press_bps / 2,
                    &att_profiles,
                    &def_profiles,
                    &att_fits,
                    &def_fits,
                    rng,
                    new_events,
                    ev_len,
                );
            }
        }
        _ => {
            execute_shot_sequence(
                ms,
                att_team,
                c_slot,
                false,
                false,
                eff_press_bps,
                &att_profiles,
                &def_profiles,
                &att_fits,
                &def_fits,
                rng,
                new_events,
                ev_len,
            );
        }
    }
}

// ─── Spatial Positioning, 3-Pool Physiology & Weibull Soft-Tissue Injuries ───

#[allow(clippy::too_many_arguments)]
fn update_spatial_and_physiology(
    ms: &mut MatchState,
    att_team: u8,
    dt_sec: i32,
    att_profiles: &mut [PlayerProfile; 11],
    def_profiles: &mut [PlayerProfile; 11],
    att_fits: &mut [RoleFitResult; 11],
    def_fits: &mut [RoleFitResult; 11],
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let h_sq = crate::population::load_true_active_squad(ms.home_team);
    let a_sq = crate::population::load_true_active_squad(ms.away_team);
    let form_h = &FORMATIONS[(ms.tactics_home.formation as usize) % NUM_FORMATIONS];
    let form_a = &FORMATIONS[(ms.tactics_away.formation as usize) % NUM_FORMATIONS];

    let ball_prog_h = clamp_i32(ms.ball_x_dm as i32, 0, PITCH_LEN_DM); // 0..1050
    let ball_prog_a = PITCH_LEN_DM - ball_prog_h;

    let mut i = 0usize;
    while i < 11 {
        let ph = h_sq.players[(ms.lineup_home[i].squad_idx as usize) % SQUAD_SIZE].expand();
        let pa = a_sq.players[(ms.lineup_away[i].squad_idx as usize) % SQUAD_SIZE].expand();
        let fh = evaluate_role_fit(&ph, form_h[i].zone_mask, ms.lineup_home[i].role_id);
        let fa = evaluate_role_fit(&pa, form_a[i].zone_mask, ms.lineup_away[i].role_id);

        if att_team == 0 {
            att_profiles[i] = ph;
            def_profiles[i] = pa;
            att_fits[i] = fh;
            def_fits[i] = fa;
        } else {
            att_profiles[i] = pa;
            def_profiles[i] = ph;
            att_fits[i] = fa;
            def_fits[i] = fh;
        }

        // Update Home slot `i`
        update_single_player_slot(
            &mut ms.lineup_home[i],
            &ph,
            &fh,
            &form_h[i],
            &ms.tactics_home,
            att_team == 0,
            true,
            ball_prog_h,
            ms.ball_y_dm as i32,
            dt_sec,
            &ms.env,
            rng,
        );
        // Check non-contact Weibull muscle pull on exhausted high-sprint players!
        if !ms.lineup_home[i].is_sent_off()
            && i > 0
            && ((att_team == 0 && i == ms.carrier_slot as usize) || rng.range_u32(100) < 12)
        {
            check_non_contact_muscle_injury(ms, 0, i, &ph, rng, new_events, ev_len);
        }

        // Update Away slot `i`
        update_single_player_slot(
            &mut ms.lineup_away[i],
            &pa,
            &fa,
            &form_a[i],
            &ms.tactics_away,
            att_team == 1,
            false,
            ball_prog_a,
            PITCH_WID_DM - (ms.ball_y_dm as i32),
            dt_sec,
            &ms.env,
            rng,
        );
        if !ms.lineup_away[i].is_sent_off()
            && i > 0
            && ((att_team == 1 && i == ms.carrier_slot as usize) || rng.range_u32(100) < 12)
        {
            check_non_contact_muscle_injury(ms, 1, i, &pa, rng, new_events, ev_len);
        }

        i += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn update_single_player_slot(
    slot: &mut ActivePlayerSlot,
    prof: &PlayerProfile,
    fit: &RoleFitResult,
    spec: &TacticalSlotSpec,
    tac: &TeamTactics,
    in_possession: bool,
    is_home: bool,
    ball_prog_own: i32,
    ball_y_own: i32,
    dt_sec: i32,
    env: &EnvPhysics,
    rng: &mut VrfRng,
) {
    if slot.is_sent_off() {
        slot.x_dm = -100;
        slot.y_dm = -100;
        return;
    }
    if slot.knock_rem_events > 0 {
        slot.knock_rem_events -= 1;
        if slot.knock_rem_events == 0 {
            slot.flags &= !4;
        }
    }

    let r_tmpl = &ROLE_TEMPLATES[(slot.role_id as usize) % NUM_ROLES];
    let line_offset = (tac.line_height_dm as i32) - 245;
    let phase_dx = if in_possession {
        ((r_tmpl.att_dx_dm as i32) * ball_prog_own) / 850 + line_offset / 2
    } else {
        (r_tmpl.def_dx_dm as i32) + line_offset + ((ball_prog_own - 450) * 28) / 100
    };

    let mut target_own_x = if slot.role_id <= ROLE_SWEEPER_KEEPER {
        (spec.base_x_dm as i32) + (phase_dx / 3)
    } else {
        clamp_i32((spec.base_x_dm as i32) + phase_dx, 95, 975)
    };

    let width_scale = tac.width_bps as i32;
    let centered_y = (spec.base_y_dm as i32) - 340;
    let ball_pull_y = (ball_y_own - 340) / 5;
    let mut target_own_y = clamp_i32(340 + (centered_y * width_scale) / 6_200 + ball_pull_y, 35, 645);

    // Role-Mismatch Spatial Drift (breaks defensive compactness & offside traps when e.g. Striker is at CB!)
    let drift_scale = fit.spatial_drift_dm as i32;
    let dx_noise = ((sample_standard_normal_q16(rng) as i64 * drift_scale as i64) >> 16) as i32;
    let dy_noise = ((sample_standard_normal_q16(rng) as i64 * drift_scale as i64) >> 16) as i32;
    // Instinct override: natural forwards placed in defense drift +6..12m forward toward halfway line!
    let instinct_pull = if !in_possession
        && fit.familiarity_bps <= 4_200
        && (prof.primary_pos & (POS_ST | POS_LW | POS_RW | POS_SS)) != 0
    {
        85
    } else {
        0
    };
    target_own_x = clamp_i32(target_own_x + dx_noise + instinct_pull, 25, 1_015);
    target_own_y = clamp_i32(target_own_y + dy_noise, 20, 660);

    let prev_x = slot.x_dm as i32;
    let prev_y = slot.y_dm as i32;
    let final_x = if is_home {
        target_own_x
    } else {
        PITCH_LEN_DM - target_own_x
    };
    let final_y = if is_home {
        target_own_y
    } else {
        PITCH_WID_DM - target_own_y
    };

    slot.heading_deg = atan2_deg(final_y - prev_y, final_x - prev_x) as i16;
    slot.x_dm = final_x as i16;
    slot.y_dm = final_y as i16;

    // 3-Pool `rcssserver` Exercise Physiology (`instant_stamina`, `stamina_capacity`, `effort`)
    if slot.role_id > ROLE_SWEEPER_KEEPER {
        let press_load = if in_possession {
            (tac.tempo_bps as i32) / 2
        } else {
            tac.pressing_bps as i32
        };
        let work_mult = 6_500 + (prof.attrs[ATTR_WORK_RATE] as i32) / 2;
        let endurance_resist = 5_500 + (prof.attrs[ATTR_STAMINA] as i32) / 2;
        let raw_drain = ((press_load * work_mult) / endurance_resist) * dt_sec;
        let env_drain = ((raw_drain * (env.stamina_drain_bps as i32)) / 10_000) / 155;

        let cur_inst = slot.instant_stamina_bps as i32;
        let cur_cap = slot.stamina_capacity as i32;
        let after_drain = (cur_inst - env_drain).max(1_200);

        // Aerobic micro-recovery limited by remaining lifetime `stamina_capacity`!
        let desired_recov = ((28 * dt_sec * (env.aerobic_recov_bps as i32)) / 10_000).min(cur_cap);
        let cap_ceiling = clamp_i32((cur_cap * 10_000) / 38_000, 3_600, 10_000);
        let next_inst = (after_drain + desired_recov).min(cap_ceiling);
        let used_cap = (next_inst - after_drain).max(0) + (env_drain / 2);

        slot.stamina_capacity = (cur_cap - used_cap).max(0) as u16;
        slot.instant_stamina_bps = next_inst as u16;

        // `effort_bps` dampens speed, jump reach & composure when stamina drops below 65%
        let mut eff = if next_inst >= 6_800 {
            10_000
        } else {
            6_200 + ((next_inst - 1_200) * 3_800) / 5_600
        };
        if slot.has_minor_knock() {
            eff = (eff * 86) / 100;
        }
        slot.effort_bps = clamp_i32(eff, 5_200, 10_000) as u16;
    }
}

fn check_non_contact_muscle_injury(
    ms: &mut MatchState,
    side: u8,
    slot_idx: usize,
    prof: &PlayerProfile,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let slot = if side == 0 {
        &ms.lineup_home[slot_idx]
    } else {
        &ms.lineup_away[slot_idx]
    };
    let fatigue_load = 10_000 - (slot.instant_stamina_bps as i32);
    if slot.is_sent_off() || fatigue_load < 4_800 {
        return; // Fresh muscles rarely pull without contact
    }
    let scale_eta = 13_500 - ((prof.injury_proneness_bps as i32) / 2);
    if sample_weibull_injury_trigger(fatigue_load, scale_eta, prof.injury_proneness_bps as i32, rng)
    {
        handle_player_injury(ms, side, slot_idx, true, rng, new_events, ev_len);
    }
}

fn handle_player_injury(
    ms: &mut MatchState,
    side: u8,
    slot_idx: usize,
    force_sub_pull: bool,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let injured_sq_idx = if side == 0 {
        ms.lineup_home[slot_idx].squad_idx
    } else {
        ms.lineup_away[slot_idx].squad_idx
    };

    if !force_sub_pull && rng.range_u32(100) < 68 {
        // Minor playable contact knock (dead leg / ankle tweak for ~5-7 events)
        if side == 0 {
            ms.lineup_home[slot_idx].flags |= 4;
            ms.lineup_home[slot_idx].knock_rem_events = 6;
        } else {
            ms.lineup_away[slot_idx].flags |= 4;
            ms.lineup_away[slot_idx].knock_rem_events = 6;
        }
        ms.telemetry_epoch = ms.telemetry_epoch.saturating_add(1);
    add_stoppage_sec(ms, 30);
        if *ev_len < 16 {
            new_events[*ev_len] = MatchHighlightEvent {
                minute: (ms.clock_sec / 60) as u8,
                sec: (ms.clock_sec % 60) as u8,
                kind: EVT_INJURY_KNOCK,
                team: side,
                primary_player: injured_sq_idx,
                secondary_player: 255,
                x_dm: ms.ball_x_dm,
                y_dm: ms.ball_y_dm,
                xg_centi: 0,
                score_home: ms.score_home,
                score_away: ms.score_away,
            };
            *ev_len += 1;
        }
        return;
    }

    // Moderate/Severe injury requiring immediate substitution!
    if side == 0 {
        ms.stats_home.injuries = ms.stats_home.injuries.saturating_add(1);
    } else {
        ms.stats_away.injuries = ms.stats_away.injuries.saturating_add(1);
    }
    add_stoppage_sec(ms, 50);

    let max_subs = if ms.phase >= PHASE_EXTRA_TIME_1 { 6 } else { 5 };
    let (subs_used, bench_mask, form) = if side == 0 {
        (ms.subs_used_home, ms.bench_used_home, ms.tactics_home.formation)
    } else {
        (ms.subs_used_away, ms.bench_used_away, ms.tactics_away.formation)
    };

    let mut replacement = 255u8;
    if subs_used < max_subs {
        let sq = crate::population::load_true_active_squad(if side == 0 { ms.home_team } else { ms.away_team });
        let spec = &FORMATIONS[(form as usize) % NUM_FORMATIONS][slot_idx];
        let mut best_fit = -1i32;
        let mut b = 11usize;
        while b < SQUAD_SIZE {
            if (bench_mask & (1u32 << b)) == 0 {
                let pf = sq.players[b].expand();
                let fit = evaluate_role_fit(&pf, spec.zone_mask, spec.default_role);
                if (fit.effective_rating_bps as i32) > best_fit {
                    best_fit = fit.effective_rating_bps as i32;
                    replacement = b as u8;
                }
            }
            b += 1;
        }
    }

    if replacement != 255 {
        execute_substitution(ms, side, slot_idx, replacement, false, rng);
    } else {
        // Out of substitutions: team forced to play a man down!
        if side == 0 {
            ms.lineup_home[slot_idx].flags |= 2;
        } else {
            ms.lineup_away[slot_idx].flags |= 2;
        }
    }

    if *ev_len < 16 {
        new_events[*ev_len] = MatchHighlightEvent {
            minute: (ms.clock_sec / 60) as u8,
            sec: (ms.clock_sec % 60) as u8,
            kind: EVT_INJURY_FORCED_SUB,
            team: side,
            primary_player: injured_sq_idx,
            secondary_player: replacement,
            x_dm: ms.ball_x_dm,
            y_dm: ms.ball_y_dm,
            xg_centi: 0,
            score_home: ms.score_home,
            score_away: ms.score_away,
        };
        *ev_len += 1;
    }
}

// ─── Sensory Pitch-Control Scans & Contested Micro-Challenges ────────────────

fn scan_nearest_defenders(
    ms: &MatchState,
    def_team: u8,
    ball_x: i32,
    ball_y: i32,
    def_profiles: &[PlayerProfile; 11],
    def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
) -> (usize, usize, i32, i32) {
    let lineup = if def_team == 0 {
        &ms.lineup_home
    } else {
        &ms.lineup_away
    };
    let tac = if def_team == 0 {
        &ms.tactics_home
    } else {
        &ms.tactics_away
    };

    let mut best1 = 1usize;
    let mut best2 = 2usize;
    let mut min_t1 = 99_999i32;
    let mut min_t2 = 99_999i32;
    let mut press_sum: i32 = 0;

    let mut j = 1usize; // outfielders press carrier
    while j < 11 {
        if !lineup[j].is_sent_off() {
            let dist_dm = hypot_i32((lineup[j].x_dm as i32) - ball_x, (lineup[j].y_dm as i32) - ball_y);
            // Cognitive Reaction + Turn-Inertia Delay via Shifted Ex-Gaussian (PDF #4)!
            let antic = def_profiles[j].attrs[ATTR_ANTICIPATION] as i32;
            let tail_ms = 60 + ((10_000 - antic) / 35) + (def_fits[j].hesitation_delay_ms as i32);
            let react_ms = sample_shifted_ex_gaussian_ms(150, 75, 35, tail_ms, rng);

            // Stride-archetype sprint speed (in dm/s: ~68..94 dm/s = 6.8..9.4 m/s)
            let base_spd = if dist_dm < 75 {
                def_profiles[j].attrs[ATTR_ACCELERATION] as i32
                    + if def_profiles[j].stride_type == STRIDE_EXPLOSIVE {
                        600
                    } else {
                        0
                    }
            } else {
                def_profiles[j].attrs[ATTR_SPRINT_SPEED] as i32
                    + if def_profiles[j].stride_type == STRIDE_LENGTHY {
                        550
                    } else {
                        0
                    }
            };
            let eff_spd_dms =
                clamp_i32((58 + (base_spd * 34) / 10_000) * (lineup[j].effort_bps as i32) / 10_000, 42, 96);
            let reach_ms = react_ms + (dist_dm * 1_000) / eff_spd_dms;

            if dist_dm < 140 {
                press_sum += ((140 - dist_dm) * (tac.pressing_bps as i32)) / 180;
            }
            if reach_ms < min_t1 {
                min_t2 = min_t1;
                best2 = best1;
                min_t1 = reach_ms;
                best1 = j;
            } else if reach_ms < min_t2 {
                min_t2 = reach_ms;
                best2 = j;
            }
        }
        j += 1;
    }

    let density = clamp_i32(1_800 + press_sum, 1_500, 9_500);
    (best1, best2, density, min_t1)
}

fn scan_best_pass_target(
    ms: &MatchState,
    att_team: u8,
    carrier_slot: usize,
    progressive_through: bool,
    att_profiles: &[PlayerProfile; 11],
    def_profiles: &[PlayerProfile; 11],
) -> (usize, i32) {
    let att_lineup = if att_team == 0 {
        &ms.lineup_home
    } else {
        &ms.lineup_away
    };
    let def_lineup = if att_team == 0 {
        &ms.lineup_away
    } else {
        &ms.lineup_home
    };
    let cx = att_lineup[carrier_slot].x_dm as i32;
    let cy = att_lineup[carrier_slot].y_dm as i32;
    let c_head = att_lineup[carrier_slot].heading_deg as i32;
    let vision = att_profiles[carrier_slot].attrs[ATTR_VISION] as i32;
    // Sensory FOV half-angle: 72° (low vision) .. 128° (elite playmaker pre-scanning!)
    let fov_half_deg = 68 + (vision * 62) / 10_000;

    let mut best_idx = if carrier_slot == 5 { 6 } else { 5 };
    let mut best_score = -999_999i32;

    let mut m = 0usize;
    while m < 11 {
        if m != carrier_slot && !att_lineup[m].is_sent_off() {
            let mut mx = att_lineup[m].x_dm as i32;
            let my = att_lineup[m].y_dm as i32;
            if progressive_through {
                // Penetrative run ahead of current position!
                mx = if att_team == 0 {
                    (mx + 95).min(990)
                } else {
                    (mx - 95).max(60)
                };
            }
            let dist = hypot_i32(mx - cx, my - cy);
            let max_pass_dist = if progressive_through { 380 } else { 295 };
            if dist >= 35 && dist <= max_pass_dist {
                let ray_deg = atan2_deg(my - cy, mx - cx);
                let ang_off = angle_diff_deg(ray_deg, c_head).abs();
                let fov_pen = if ang_off <= fov_half_deg {
                    0
                } else {
                    (ang_off - fov_half_deg) * 38 // Blind-side pass penalty!
                };

                let prog_gain = if att_team == 0 { mx - cx } else { cx - mx };
                if !progressive_through || prog_gain >= 55 {
                    // Check corridor clearance from opposing interceptors
                    let mut min_corridor_dm = 250i32;
                    let mut d = 1usize;
                    while d < 11 {
                        if !def_lineup[d].is_sent_off() {
                            let dx = (def_lineup[d].x_dm as i32) - (cx + mx) / 2;
                            let dy = (def_lineup[d].y_dm as i32) - (cy + my) / 2;
                            let d_mid = hypot_i32(dx, dy)
                                - (def_profiles[d].attrs[ATTR_INTERCEPTIONS] as i32) / 350;
                            if d_mid < min_corridor_dm {
                                min_corridor_dm = d_mid;
                            }
                        }
                        d += 1;
                    }
                    let openness = clamp_i32(3_200 + min_corridor_dm * 42 - fov_pen, 1_200, 9_500);
                    let score = openness
                        + if progressive_through {
                            prog_gain * 16 + (att_profiles[m].attrs[ATTR_OFF_THE_BALL] as i32) / 3
                        } else {
                            prog_gain * 4
                        };
                    if score > best_score {
                        best_score = score;
                        best_idx = m;
                    }
                }
            }
        }
        m += 1;
    }
    (best_idx, clamp_i32(best_score, 1_500, 9_400))
}

fn scan_best_lob_target(
    ms: &MatchState,
    att_team: u8,
    carrier_slot: usize,
    att_profiles: &[PlayerProfile; 11],
    _def_profiles: &[PlayerProfile; 11],
) -> (usize, i32) {
    let att_lineup = if att_team == 0 {
        &ms.lineup_home
    } else {
        &ms.lineup_away
    };
    let cx = att_lineup[carrier_slot].x_dm as i32;
    let mut best_idx = 10usize;
    let mut best_score = -999_999i32;

    let mut m = 1usize;
    while m < 11 {
        if m != carrier_slot && !att_lineup[m].is_sent_off() {
            let mx = att_lineup[m].x_dm as i32;
            let prog = if att_team == 0 { mx - cx } else { cx - mx };
            let att_x = if att_team == 0 { mx } else { PITCH_LEN_DM - mx };
            let aerial = (att_profiles[m].attrs[ATTR_HEADING] as i32
                + att_profiles[m].attrs[ATTR_JUMPING_REACH] as i32
                + att_profiles[m].attrs[ATTR_OFF_THE_BALL] as i32)
                / 3;
            let score = att_x * 6 + prog * 4 + aerial / 2;
            if score > best_score {
                best_score = score;
                best_idx = m;
            }
        }
        m += 1;
    }
    (best_idx, clamp_i32(best_score / 2, 2_500, 8_800))
}

/// Resolves a contested 1v1 (or double-press) Tackle vs Dribble/Shield challenge.
/// Returns `true` if the ball carrier retains possession and can execute their intended action;
/// `false` if dispossessed, tackled out, or fouled.
#[allow(clippy::too_many_arguments)]
fn resolve_ball_carrier_vs_defender_duel(
    ms: &mut MatchState,
    att_team: u8,
    c_slot: usize,
    d1_slot: usize,
    d2_slot: usize,
    is_shielding: bool,
    att_profiles: &[PlayerProfile; 11],
    def_profiles: &[PlayerProfile; 11],
    att_fits: &[RoleFitResult; 11],
    def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) -> bool {
    let def_team = 1 - att_team;
    let c_prof = &att_profiles[c_slot];
    let d_prof = &def_profiles[d1_slot];
    let c_fit = &att_fits[c_slot];
    let d_fit = &def_fits[d1_slot];

    let c_eff = if att_team == 0 {
        ms.lineup_home[c_slot].effort_bps as i32
    } else {
        ms.lineup_away[c_slot].effort_bps as i32
    };
    let d_eff = if def_team == 0 {
        ms.lineup_home[d1_slot].effort_bps as i32
    } else {
        ms.lineup_away[d1_slot].effort_bps as i32
    };

    // Wet-turf slip check during sharp cut!
    if rng.range_u32(10_000) < (ms.env.slip_hazard_bps as u32) / 2 {
        // Defender slips on wet grass -> carrier bursts clean through!
        return true;
    }

    let att_ball_x = if att_team == 0 {
        ms.ball_x_dm as i32
    } else {
        PITCH_LEN_DM - (ms.ball_x_dm as i32)
    };
    let in_pen_box = att_ball_x >= 885 && (ms.ball_y_dm as i32 - 340).abs() <= 201;

    // Defender chooses Standing Tackle vs Sliding Lunge (suppresses rash slides inside penalty box unless desperate/rash!)
    let is_slide = !in_pen_box
        && ((d_prof.traits & TRAIT_DIVES_INTO_TACKLES) != 0 || rng.range_u32(100) < 22);

    let def_tkl_base = if is_slide {
        d_prof.attrs[ATTR_SLIDING_TACKLE] as i32 + 450
    } else {
        d_prof.attrs[ATTR_STANDING_TACKLE] as i32
    };
    let def_score = (((def_tkl_base * 42
        + (d_prof.attrs[ATTR_ANTICIPATION] as i32) * 24
        + (d_prof.attrs[ATTR_STRENGTH] as i32) * 18
        + (d_prof.attrs[ATTR_AGILITY_BALANCE] as i32) * 16)
        / 100)
        * (d_fit.familiarity_bps as i32)
        / 10_000)
        * d_eff
        / 10_000;

    let double_press_bonus = if (if def_team == 0 {
        ms.tactics_home.pressing_bps
    } else {
        ms.tactics_away.pressing_bps
    }) > 7_600
    {
        (def_profiles[d2_slot].attrs[ATTR_STANDING_TACKLE] as i32) / 9
    } else {
        0
    };

    let ret_skill = if is_shielding {
        (c_prof.attrs[ATTR_STRENGTH] as i32 * 38
            + c_prof.attrs[ATTR_BALL_CONTROL] as i32 * 34
            + c_prof.attrs[ATTR_AGILITY_BALANCE] as i32 * 28)
            / 100
            + 550
    } else {
        (c_prof.attrs[ATTR_DRIBBLING] as i32 * 44
            + c_prof.attrs[ATTR_ACCELERATION] as i32 * 24
            + c_prof.attrs[ATTR_AGILITY_BALANCE] as i32 * 20
            + c_prof.attrs[ATTR_COMPOSURE] as i32 * 12)
            / 100
    };
    let att_score = ((ret_skill * (c_fit.familiarity_bps as i32) / 10_000) * c_eff) / 10_000;

    // Already-booked defenders avoid reckless lunges unless low temperament!
    let booked_caution = if (def_team == 0 && ms.lineup_home[d1_slot].has_yellow())
        || (def_team == 1 && ms.lineup_away[d1_slot].has_yellow())
    {
        750
    } else {
        0
    };
    // 4-Outcome Gumbel-Max Duel Resolution: [0=CarrierEvades, 1=CleanDispossess, 2=DeflectedOut, 3=Foul]
    let diff = (def_score + double_press_bonus) - att_score;
    let rashness = ((d_prof.attrs[ATTR_AGGRESSION] as i32 - d_prof.temperament_bps as i32) / 3)
        + if is_slide && booked_caution == 0 { 900 } else { 0 }
        - booked_caution
        + ((d_fit.clumsy_foul_mult_bps as i32 - 10_000) / 5);

    let duel_logits = [
        42_000 - diff * 21,                                     // 0: Carrier Evades
        28_000 + diff * 23,                                     // 1: Clean Dispossession
        15_000 + diff * 5,                                      // 2: Tackled Out (Corner/Throw)
        8_000 + rashness * 14 + (c_prof.simulation_bps as i32), // 3: Foul / Whistle Check
    ];
    let out_idx = gumbel_max_select(&duel_logits, 7_200, rng);

    match out_idx {
        0 => true, // Carrier beats defender!
        1 => {
            // Clean Tackle Won -> Instant Turnover + Transition Counter-Attack!
            if def_team == 0 {
                ms.stats_home.tackles_won = ms.stats_home.tackles_won.saturating_add(1);
                ms.lineup_home[d1_slot].tackles_and_saves =
                    ms.lineup_home[d1_slot].tackles_and_saves.saturating_add(1);
                ms.lineup_home[d1_slot].rating_centi =
                    (ms.lineup_home[d1_slot].rating_centi + 12).min(990);
            } else {
                ms.stats_away.tackles_won = ms.stats_away.tackles_won.saturating_add(1);
                ms.lineup_away[d1_slot].tackles_and_saves =
                    ms.lineup_away[d1_slot].tackles_and_saves.saturating_add(1);
                ms.lineup_away[d1_slot].rating_centi =
                    (ms.lineup_away[d1_slot].rating_centi + 12).min(990);
            }
            ms.poss_team = def_team;
            ms.carrier_slot = d1_slot as u8;
            ms.last_passer_slot = 255;
            ms.transition_counter_steps = 2;
            false
        }
        2 => {
            // Tackled out of bounds: Corner if deep in final third, else Throw-In retention
            if att_ball_x >= 880 && rng.range_u32(100) < 55 {
                if att_team == 0 {
                    ms.stats_home.corners = ms.stats_home.corners.saturating_add(1);
                } else {
                    ms.stats_away.corners = ms.stats_away.corners.saturating_add(1);
                }
                ms.set_piece_kind = SP_CORNER;
            }
            false
        }
        _ => {
            // Ordered Logistic Foul, Referee Advantage, VAR & Contact Injury Check (PDF #7)!
            resolve_foul_and_referee(
                ms,
                att_team,
                def_team,
                c_slot,
                d1_slot,
                in_pen_box,
                att_ball_x,
                is_slide,
                c_prof,
                d_prof,
                d_fit,
                rng,
                new_events,
                ev_len,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_foul_and_referee(
    ms: &mut MatchState,
    att_team: u8,
    def_team: u8,
    c_slot: usize,
    d_slot: usize,
    in_pen_box: bool,
    att_ball_x: i32,
    is_slide: bool,
    c_prof: &PlayerProfile,
    d_prof: &PlayerProfile,
    d_fit: &RoleFitResult,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) -> bool {
    // Check attacker simulation / dive under VAR!
    if in_pen_box
        && c_prof.simulation_bps >= 6_800
        && rng.range_u32(100) < 18
        && (ms.referee.var_rigor_bps as u32) > rng.range_u32(10_000)
    {
        issue_card(ms, att_team, c_slot, false, new_events, ev_len);
        ms.poss_team = def_team;
        ms.carrier_slot = 0;
        return false;
    }

    // Ordered Logistic (`0=PlayOn, 1=SimpleFoul, 2=YellowCard, 3=DirectRed`)
    let strict_shift = ((ms.referee.strictness_bps as i32) - 5_800) * 8;
    let clumsy_shift = ((d_fit.clumsy_foul_mult_bps as i32) - 10_000) * 3;
    let slide_shift = if is_slide { 24_000 } else { 0 };
    let dogso_shift = if att_ball_x >= 840 && !in_pen_box && ms.transition_counter_steps > 0 {
        38_000
    } else {
        0
    };
    let latent_xi = strict_shift + clumsy_shift + slide_shift + dogso_shift;
    let d_booked = if def_team == 0 {
        ms.lineup_home[d_slot].has_yellow()
    } else {
        ms.lineup_away[d_slot].has_yellow()
    };
    let yc_cut = if d_booked { 215_000 } else { 132_000 }; // Referees require clearer threshold for 2nd yellow!
    let cutpoints = [-42_000, yc_cut, 375_000];
    let sev = sample_ordered_logistic(latent_xi, &cutpoints, rng);
    if sev == 0 {
        return true; // Lenient referee waves play on!
    }

    if def_team == 0 {
        ms.stats_home.fouls = ms.stats_home.fouls.saturating_add(1);
        ms.lineup_home[d_slot].fouls_committed =
            ms.lineup_home[d_slot].fouls_committed.saturating_add(1);
    } else {
        ms.stats_away.fouls = ms.stats_away.fouls.saturating_add(1);
        ms.lineup_away[d_slot].fouls_committed =
            ms.lineup_away[d_slot].fouls_committed.saturating_add(1);
    }

    // Contact trauma injury check on heavy slide/reckless fouls
    if (is_slide || sev >= 2) && rng.range_u32(100) < 9 {
        let force_sub = sev == 3 && rng.range_u32(100) < 45;
        handle_player_injury(ms, att_team, c_slot, force_sub, rng, new_events, ev_len);
    }

    // Card issuance (IFAB double-jeopardy rule inside penalty box: genuine slide = Yellow, violent/pull = Red)
    if sev == 2 || (sev == 3 && in_pen_box && is_slide) {
        issue_card(ms, def_team, d_slot, false, new_events, ev_len);
    } else if sev == 3 && d_prof.temperament_bps < 8_400 {
        issue_card(ms, def_team, d_slot, true, new_events, ev_len);
    }

    // Referee Advantage Rule: if outside penalty box on promising counter & no red card, let attack continue!
    if !in_pen_box
        && sev < 3
        && ms.transition_counter_steps > 0
        && (ms.referee.advantage_skill_bps as u32) > rng.range_u32(10_000)
    {
        return true;
    }

    if in_pen_box {
        // VAR Penalty Review (~8% overturned on tight marginal contact!)
        if sev == 1 && rng.range_u32(100) < 12 {
            add_stoppage_sec(ms, 50);
            if *ev_len < 16 {
                new_events[*ev_len] = MatchHighlightEvent {
                    minute: (ms.clock_sec / 60) as u8,
                    sec: (ms.clock_sec % 60) as u8,
                    kind: EVT_VAR_OVERTURN,
                    team: att_team,
                    primary_player: 255,
                    secondary_player: 255,
                    x_dm: ms.ball_x_dm,
                    y_dm: ms.ball_y_dm,
                    xg_centi: 0,
                    score_home: ms.score_home,
                    score_away: ms.score_away,
                };
                *ev_len += 1;
            }
            return false;
        }
        add_stoppage_sec(ms, 45);
        ms.set_piece_kind = SP_PENALTY;
        ms.telemetry_epoch = ms.telemetry_epoch.saturating_add(1);
    } else if att_ball_x >= 735 {
        ms.set_piece_kind = SP_DIRECT_FK;
    }
    false
}

fn issue_card(
    ms: &mut MatchState,
    side: u8,
    slot_idx: usize,
    direct_red: bool,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let slot = if side == 0 {
        &mut ms.lineup_home[slot_idx]
    } else {
        &mut ms.lineup_away[slot_idx]
    };
    let sq_idx = slot.squad_idx;
    let ev_kind = if direct_red {
        slot.flags |= 2;
        ms.telemetry_epoch = ms.telemetry_epoch.saturating_add(1);
        slot.rating_centi = slot.rating_centi.saturating_sub(220).max(300);
        if side == 0 {
            ms.stats_home.reds = ms.stats_home.reds.saturating_add(1);
        } else {
            ms.stats_away.reds = ms.stats_away.reds.saturating_add(1);
        }
        EVT_DIRECT_RED
    } else if slot.has_yellow() {
        slot.flags |= 2;
        ms.telemetry_epoch = ms.telemetry_epoch.saturating_add(1);
        slot.rating_centi = slot.rating_centi.saturating_sub(180).max(300);
        if side == 0 {
            ms.stats_home.yellows = ms.stats_home.yellows.saturating_add(1);
            ms.stats_home.reds = ms.stats_home.reds.saturating_add(1);
        } else {
            ms.stats_away.yellows = ms.stats_away.yellows.saturating_add(1);
            ms.stats_away.reds = ms.stats_away.reds.saturating_add(1);
        }
        EVT_SECOND_YELLOW_RED
    } else {
        slot.flags |= 1;
        slot.rating_centi = slot.rating_centi.saturating_sub(35).max(300);
        if side == 0 {
            ms.stats_home.yellows = ms.stats_home.yellows.saturating_add(1);
        } else {
            ms.stats_away.yellows = ms.stats_away.yellows.saturating_add(1);
        }
        EVT_YELLOW_CARD
    };

    if *ev_len < 16 {
        new_events[*ev_len] = MatchHighlightEvent {
            minute: (ms.clock_sec / 60) as u8,
            sec: (ms.clock_sec % 60) as u8,
            kind: ev_kind,
            team: side,
            primary_player: sq_idx,
            secondary_player: 255,
            x_dm: ms.ball_x_dm,
            y_dm: ms.ball_y_dm,
            xg_centi: 0,
            score_home: ms.score_home,
            score_away: ms.score_away,
        };
        *ev_len += 1;
    }
}

// ─── Ground Passing, SAOT Offside, First-Touch Cushion & Aerial Lobs ─────────

#[allow(clippy::too_many_arguments)]
fn execute_ground_pass(
    ms: &mut MatchState,
    att_team: u8,
    c_slot: usize,
    target_slot: usize,
    is_recycle: bool,
    is_through: bool,
    openness_bps: i32,
    press_bps: i32,
    att_profiles: &[PlayerProfile; 11],
    def_profiles: &[PlayerProfile; 11],
    att_fits: &[RoleFitResult; 11],
    def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
) {
    let def_team = 1 - att_team;
    if att_team == 0 {
        ms.stats_home.passes_att = ms.stats_home.passes_att.saturating_add(1);
    } else {
        ms.stats_away.passes_att = ms.stats_away.passes_att.saturating_add(1);
    }

    // 1. Kick-Tick SAOT Offside Trap Check on forward through-balls!
    if is_through
        && check_saot_offside(
            ms,
            att_team,
            target_slot,
            &att_profiles[target_slot],
            def_profiles,
            def_fits,
            rng,
        )
    {
        if att_team == 0 {
            ms.stats_home.offsides = ms.stats_home.offsides.saturating_add(1);
        } else {
            ms.stats_away.offsides = ms.stats_away.offsides.saturating_add(1);
        }
        ms.poss_team = def_team;
        ms.carrier_slot = 2;
        ms.last_passer_slot = 255;
        return;
    }

    // 2. Heavy-tailed `Student-t(ν=5)` Angular Pass Error (PDF #2)
    let p_skill = ((att_profiles[c_slot].attrs[ATTR_SHORT_PASSING] as i32 * 65
        + att_profiles[c_slot].attrs[ATTR_VISION] as i32 * 35)
        / 100)
        * (att_fits[c_slot].familiarity_bps as i32)
        / 10_000;
    let weak_foot_pen = if rng.range_u32(100) < 26 {
        (10_000 - att_profiles[c_slot].left_foot_bps.min(att_profiles[c_slot].right_foot_bps) as i32)
            / 3
    } else {
        0
    };
    let turf_pen = ((ms.env.ground_drag_bps as i32) - 10_000) / 2;
    let t_err_abs = sample_student_t_q16(5, rng).abs(); // Q16.16
    let err_scale_bps = clamp_i32(
        10_800 - p_skill + weak_foot_pen + turf_pen + (press_bps / 4)
            + if is_through { 1_900 } else if is_recycle { -2_200 } else { 0 },
        900,
        9_500,
    );
    let angular_miss = (((t_err_abs as i64) * (err_scale_bps as i64)) >> 16) as i32;

    if angular_miss > openness_bps + 2_200 {
        // Intercepted in passing corridor!
        let interceptor = (1 + (rng.range_u32(8) as usize)).min(10);
        if def_team == 0 {
            ms.stats_home.interceptions = ms.stats_home.interceptions.saturating_add(1);
        } else {
            ms.stats_away.interceptions = ms.stats_away.interceptions.saturating_add(1);
        }
        ms.poss_team = def_team;
        ms.carrier_slot = interceptor as u8;
        ms.last_passer_slot = 255;
        ms.transition_counter_steps = 2;
        return;
    }

    // 3. First-Touch Cushion Spill via `Log-Normal` (PDF #3)
    let recv_touch = att_profiles[target_slot].attrs[ATTR_FIRST_TOUCH] as i32;
    let mu_q16 = -Q16_ONE + (((8_000 - recv_touch) * Q16_ONE) / 9_000);
    let spill_q16 = sample_lognormal_q16(mu_q16, Q16_ONE / 2, rng); // 65536 = 1.0m spill
    if spill_q16 > 210_000 {
        // Heavy touch > 3.2m pounced on by defender!
        ms.poss_team = def_team;
        ms.carrier_slot = 3;
        ms.last_passer_slot = 255;
        return;
    }

    // Pass completed! Advance ball & record key pass if progressive
    if att_team == 0 {
        ms.stats_home.passes_cmp = ms.stats_home.passes_cmp.saturating_add(1);
        let mut tx = ms.lineup_home[target_slot].x_dm as i32;
        if is_through {
            tx = (tx + 115).min(975);
            ms.lineup_home[c_slot].shots_and_key_passes =
                ms.lineup_home[c_slot].shots_and_key_passes.saturating_add(1);
        } else if is_recycle {
            tx = (tx - 55).max(110);
        }
        ms.ball_x_dm = tx as i16;
        ms.ball_y_dm = ms.lineup_home[target_slot].y_dm;
    } else {
        ms.stats_away.passes_cmp = ms.stats_away.passes_cmp.saturating_add(1);
        let mut tx = ms.lineup_away[target_slot].x_dm as i32;
        if is_through {
            tx = (tx - 115).max(75);
            ms.lineup_away[c_slot].shots_and_key_passes =
                ms.lineup_away[c_slot].shots_and_key_passes.saturating_add(1);
        } else if is_recycle {
            tx = (tx + 55).min(940);
        }
        ms.ball_x_dm = tx as i16;
        ms.ball_y_dm = ms.lineup_away[target_slot].y_dm;
    }
    ms.last_passer_slot = c_slot as u8;
    ms.carrier_slot = target_slot as u8;
}

fn check_saot_offside(
    ms: &MatchState,
    att_team: u8,
    runner_slot: usize,
    runner_prof: &PlayerProfile,
    def_profiles: &[PlayerProfile; 11],
    def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
) -> bool {
    // IFAB Law 11: Cannot be offside in own half or outside final-third behind-the-line runs!
    let runner_att_x = if att_team == 0 {
        ms.lineup_home[runner_slot].x_dm as i32
    } else {
        PITCH_LEN_DM - (ms.lineup_away[runner_slot].x_dm as i32)
    };
    if runner_att_x < 650 {
        return false;
    }
    let def_tac = if att_team == 0 {
        &ms.tactics_away
    } else {
        &ms.tactics_home
    };
    // Average defensive line coordination; severely degraded if an out-of-position player (e.g. Striker at CB) breaks the line!
    let mut min_fam = 10_000u16;
    let mut def_pos_sum = 0i32;
    let mut b = 1usize;
    while b <= 4 {
        if def_fits[b].familiarity_bps < min_fam {
            min_fam = def_fits[b].familiarity_bps;
        }
        def_pos_sum += def_profiles[b].attrs[ATTR_DEF_POSITIONING] as i32;
        b += 1;
    }
    if min_fam <= 4_500 {
        // Broken defensive line: out-of-position defender plays the striker ONSIDE!
        return false;
    }
    let trap_skill = (def_pos_sum / 4) + if def_tac.offside_trap != 0 { 900 } else { -400 };
    let runner_timing = (runner_prof.attrs[ATTR_OFF_THE_BALL] as i32
        + runner_prof.attrs[ATTR_ANTICIPATION] as i32)
        / 2
        + if (runner_prof.traits & TRAIT_BEATS_OFFSIDE_TRAP) != 0 {
            1_100
        } else {
            0
        };
    let offside_prob_bps = clamp_i32(1_550 + (trap_skill - runner_timing) / 5, 420, 3_100);
    rng.next_bps() < offside_prob_bps
}

#[allow(clippy::too_many_arguments)]
fn execute_aerial_lob_or_cross(
    ms: &mut MatchState,
    att_team: u8,
    c_slot: usize,
    target_slot: usize,
    press_bps: i32,
    att_profiles: &[PlayerProfile; 11],
    def_profiles: &[PlayerProfile; 11],
    att_fits: &[RoleFitResult; 11],
    def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let def_team = 1 - att_team;
    if att_team == 0 {
        ms.stats_home.passes_att = ms.stats_home.passes_att.saturating_add(1);
    } else {
        ms.stats_away.passes_att = ms.stats_away.passes_att.saturating_add(1);
    }

    let att_ball_x = if att_team == 0 {
        ms.ball_x_dm as i32
    } else {
        PITCH_LEN_DM - (ms.ball_x_dm as i32)
    };
    let is_box_cross = att_ball_x >= 800;

    let delivery_skill = if is_box_cross {
        att_profiles[c_slot].attrs[ATTR_CROSSING] as i32
            + if (att_profiles[c_slot].traits & TRAIT_WHIPPED_CROSS) != 0 {
                750
            } else {
                0
            }
    } else {
        att_profiles[c_slot].attrs[ATTR_LONG_PASSING] as i32
    };

    // Altitude thin air (`air_density_bps < 8500` at Azteca) reduces Magnus dip -> slightly higher overhit variance!
    let alt_overhit = (10_000 - (ms.env.air_density_bps as i32)) / 3;
    let err_t = sample_student_t_q16(4, rng).abs();
    let miss_score = (((err_t as i64) * ((10_500 - delivery_skill + alt_overhit + press_bps / 4) as i64)) >> 16) as i32;

    if miss_score > 7_400 {
        // Overhit cross / GK high claim!
        ms.poss_team = def_team;
        ms.carrier_slot = 0;
        ms.last_passer_slot = 255;
        return;
    }

    // Move ball to aerial landing zone
    if is_box_cross {
        let land_att_x = sample_bounded_beta(910, 995, 3, 3, rng);
        ms.ball_x_dm = if att_team == 0 {
            land_att_x as i16
        } else {
            (PITCH_LEN_DM - land_att_x) as i16
        };
        ms.ball_y_dm = sample_bounded_beta(245, 435, 3, 3, rng) as i16;

        // Driven low cross 6-yard Own-Goal ricochet peculiarity (~0.6% on whipped deliveries!)
        if (att_profiles[c_slot].traits & TRAIT_WHIPPED_CROSS) != 0 && rng.range_u32(1_000) < 5 {
            record_goal(ms, att_team, target_slot, 255, EVT_OWN_GOAL, 12, new_events, ev_len);
            return;
        }

        // Contested Jump Apex (`height_cm` + `Bounded Beta` PDF #5 `jumping_reach`) vs Center-Back `#2/#3`!
        let marker_slot = if rng.next_u32() & 1 == 0 { 2 } else { 3 };
        let att_jump = (att_profiles[target_slot].height_cm as i32) * 10
            + sample_bounded_beta(
                200,
                (att_profiles[target_slot].attrs[ATTR_JUMPING_REACH] as i32) / 12,
                4,
                2,
                rng,
            );
        let def_jump = (def_profiles[marker_slot].height_cm as i32) * 10
            + ((sample_bounded_beta(
                200,
                (def_profiles[marker_slot].attrs[ATTR_JUMPING_REACH] as i32) / 12,
                4,
                2,
                rng,
            ) * (def_fits[marker_slot].familiarity_bps as i32))
                / 10_000)
            + (((def_profiles[marker_slot].attrs[ATTR_DEF_POSITIONING] as i32)
                * (def_fits[marker_slot].familiarity_bps as i32))
                / 110_000)
            + 135;

        if att_jump + (att_profiles[target_slot].attrs[ATTR_OFF_THE_BALL] as i32) / 22 > def_jump {
            if att_team == 0 {
                ms.stats_home.passes_cmp = ms.stats_home.passes_cmp.saturating_add(1);
            } else {
                ms.stats_away.passes_cmp = ms.stats_away.passes_cmp.saturating_add(1);
            }
            ms.last_passer_slot = c_slot as u8;
            ms.carrier_slot = target_slot as u8;
            execute_shot_sequence(
                ms,
                att_team,
                target_slot,
                true,
                false,
                4_500,
                att_profiles,
                def_profiles,
                att_fits,
                def_fits,
                rng,
                new_events,
                ev_len,
            );
        } else if rng.range_u32(100) < 24 {
            // Headed clearance drops to edge of box (`83m`) for a Second-Ball Volley!
            ms.ball_x_dm = if att_team == 0 { 835 } else { 215 };
            ms.carrier_slot = 7;
            ms.last_passer_slot = 255;
        } else {
            ms.poss_team = def_team;
            ms.carrier_slot = marker_slot as u8;
            ms.last_passer_slot = 255;
        }
    } else {
        // Long diagonal switch of play
        if att_team == 0 {
            ms.stats_home.passes_cmp = ms.stats_home.passes_cmp.saturating_add(1);
            ms.ball_x_dm = ms.lineup_home[target_slot].x_dm;
            ms.ball_y_dm = ms.lineup_home[target_slot].y_dm;
        } else {
            ms.stats_away.passes_cmp = ms.stats_away.passes_cmp.saturating_add(1);
            ms.ball_x_dm = ms.lineup_away[target_slot].x_dm;
            ms.ball_y_dm = ms.lineup_away[target_slot].y_dm;
        }
        ms.last_passer_slot = c_slot as u8;
        ms.carrier_slot = target_slot as u8;
    }
}

// ─── Shooting, Defender Block/Deflection & Goalkeeper Dive Biomechanics ──────

#[allow(clippy::too_many_arguments)]
fn execute_shot_sequence(
    ms: &mut MatchState,
    att_team: u8,
    shooter_slot: usize,
    is_header: bool,
    is_breakaway_1v1: bool,
    press_bps: i32,
    att_profiles: &[PlayerProfile; 11],
    def_profiles: &[PlayerProfile; 11],
    att_fits: &[RoleFitResult; 11],
    _def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let def_team = 1 - att_team;
    let att_x = if att_team == 0 {
        ms.ball_x_dm as i32
    } else {
        PITCH_LEN_DM - (ms.ball_x_dm as i32)
    };
    let dist_dm = hypot_i32(PITCH_LEN_DM - att_x, GOAL_Y_CENTER_DM - (ms.ball_y_dm as i32)).max(25);
    let angle_factor = clamp_i32(10_000 - (GOAL_Y_CENTER_DM - (ms.ball_y_dm as i32)).abs() * 24, 1_800, 10_000);

    // Contextual `xG` in centi-goals (`1..88`)
    let mut xg_centi = clamp_i32(
        (((340 - dist_dm).max(18) * angle_factor) / 9_500)
            + if is_breakaway_1v1 { 24 } else { 0 }
            - if is_header { 6 } else { 0 },
        2,
        78,
    ) as u16;
    if dist_dm > 235 {
        xg_centi = xg_centi.min(5);
    }

    if att_team == 0 {
        ms.stats_home.shots = ms.stats_home.shots.saturating_add(1);
        ms.stats_home.xg_centi = ms.stats_home.xg_centi.saturating_add(xg_centi);
        ms.lineup_home[shooter_slot].shots_and_key_passes =
            ms.lineup_home[shooter_slot].shots_and_key_passes.saturating_add(1);
    } else {
        ms.stats_away.shots = ms.stats_away.shots.saturating_add(1);
        ms.stats_away.xg_centi = ms.stats_away.xg_centi.saturating_add(xg_centi);
        ms.lineup_away[shooter_slot].shots_and_key_passes =
            ms.lineup_away[shooter_slot].shots_and_key_passes.saturating_add(1);
    }

    // 1. Close-Range Defender Shot-Block & Deflection Check!
    let mut deflected = false;
    if !is_breakaway_1v1 && !is_header && press_bps > 3_600 {
        let blk_roll = rng.range_u32(100);
        if blk_roll < 8 {
            // Blocked behind goal-line for a Corner!
            if att_team == 0 {
                ms.stats_home.corners = ms.stats_home.corners.saturating_add(1);
            } else {
                ms.stats_away.corners = ms.stats_away.corners.saturating_add(1);
            }
            ms.set_piece_kind = SP_CORNER;
            return;
        } else if blk_roll < 24 {
            // Blocked & cleared by defense!
            ms.poss_team = def_team;
            ms.carrier_slot = 3;
            ms.last_passer_slot = 255;
            return;
        } else if blk_roll < 28 {
            deflected = true;
        }
    }

    // 2. Shot Speed (`Bounded Beta` PDF #5) & 2D `(y, z)` Placement Dispersion (`Student-t` PDF #2)
    let s_prof = &att_profiles[shooter_slot];
    let finish_attr = if is_header {
        s_prof.attrs[ATTR_HEADING] as i32
    } else if dist_dm > 195 {
        s_prof.attrs[ATTR_LONG_SHOTS] as i32
    } else {
        s_prof.attrs[ATTR_FINISHING] as i32
    };
    let nerve = if ms.is_knockout || ms.clock_sec >= 80 * 60 {
        s_prof.big_match_nerve_bps as i32
    } else {
        s_prof.attrs[ATTR_COMPOSURE] as i32
    };
    let eff_finish = (((finish_attr * 62 + nerve * 38) / 100)
        * (att_fits[shooter_slot].familiarity_bps as i32))
        / 10_000;

    let shot_speed_kmh = if is_header {
        sample_bounded_beta(52, 86, 3, 3, rng)
    } else {
        // Thinner air at high altitude increases effective shot arrival speed!
        let alt_boost = (10_000 - (ms.env.air_density_bps as i32)) / 250;
        sample_bounded_beta(76 + alt_boost, 122 + alt_boost, 4, 2, rng)
    };

    // Aim target in 2D Goal Frame (`y ∈ ±37 dm`, `z ∈ 0..244 cm`):
    let target_corner_dm = 17 + (eff_finish * 11) / 10_000;
    let t_err_y = sample_student_t_q16(4, rng); // Q16.16
    let spread_y_dm = clamp_i32(
        31 - (eff_finish * 14) / 10_000 + press_bps / 520 + if is_header { 8 } else { 0 },
        11,
        39,
    );
    let y_impact_dm = (target_corner_dm + (((t_err_y as i64 * spread_y_dm as i64) >> 16) as i32)).abs();

    let t_err_z = sample_student_t_q16(4, rng);
    let spread_z_cm = clamp_i32(
        122 - (eff_finish * 50) / 10_000 + shot_speed_kmh / 2 + if is_header { 28 } else { 0 },
        48,
        175,
    );
    let z_impact_cm = 118 + (((t_err_z as i64 * spread_z_cm as i64) >> 16) as i32);

    if y_impact_dm > GOAL_HALF_WID_DM + 2 || !(-8..=GOAL_HEIGHT_CM + 9).contains(&z_impact_cm) {
        // Off-target (wide or blazed over crossbar -> goal kick)
        ms.poss_team = def_team;
        ms.carrier_slot = 0;
        ms.last_passer_slot = 255;
        return;
    }
    if (y_impact_dm >= GOAL_HALF_WID_DM || z_impact_cm >= GOAL_HEIGHT_CM) && !deflected {
        // Rattles the Post / Crossbar! (`~3-4%` of shots)
        if *ev_len < 16 {
            let sq_id = if att_team == 0 {
                ms.lineup_home[shooter_slot].squad_idx
            } else {
                ms.lineup_away[shooter_slot].squad_idx
            };
            new_events[*ev_len] = MatchHighlightEvent {
                minute: (ms.clock_sec / 60) as u8,
                sec: (ms.clock_sec % 60) as u8,
                kind: EVT_WOODWORK,
                team: att_team,
                primary_player: sq_id,
                secondary_player: 255,
                x_dm: ms.ball_x_dm,
                y_dm: ms.ball_y_dm,
                xg_centi: xg_centi as u8,
                score_home: ms.score_home,
                score_away: ms.score_away,
            };
            *ev_len += 1;
        }
        // 22% live rebound to attacker, 78% cleared
        if rng.range_u32(100) >= 22 {
            ms.poss_team = def_team;
            ms.carrier_slot = 2;
            ms.last_passer_slot = 255;
        }
        return;
    }

    // Shot is ON TARGET!
    if att_team == 0 {
        ms.stats_home.shots_on_target = ms.stats_home.shots_on_target.saturating_add(1);
    } else {
        ms.stats_away.shots_on_target = ms.stats_away.shots_on_target.saturating_add(1);
    }

    // Check if opposing GK deserted their net for an `89'+` desperation corner (`Empty Net` counter goal!)
    let opp_gk_rushed = if def_team == 0 {
        ms.tactics_home.gk_rush_corners != 0 && ms.transition_counter_steps > 0
    } else {
        ms.tactics_away.gk_rush_corners != 0 && ms.transition_counter_steps > 0
    };
    if opp_gk_rushed {
        record_goal(
            ms,
            att_team,
            shooter_slot,
            ms.last_passer_slot,
            EVT_GOAL,
            xg_centi as u8,
            new_events,
            ev_len,
        );
        return;
    }

    // 3. Goalkeeper Biomechanical Save Check (`Shifted Ex-Gaussian` Reaction PDF #4)
    let gk_prof = &def_profiles[0];
    let speed_dms = (shot_speed_kmh * 28) / 10; // 100 km/h ≈ 278 dm/s
    let flight_ms = ((dist_dm * 1_000) / speed_dms.max(100)).max(150);

    let gk_ref = gk_prof.attrs[ATTR_GK_REFLEXES] as i32;
    let gk_pos = if is_breakaway_1v1 {
        gk_prof.attrs[ATTR_GK_ONE_ON_ONES] as i32
    } else {
        gk_prof.attrs[ATTR_GK_POSITIONING] as i32
    };
    let screen_tail_ms = if deflected {
        205
    } else if is_breakaway_1v1 {
        115
    } else if dist_dm < 125 {
        80
    } else {
        30
    };
    let gk_react_ms = sample_shifted_ex_gaussian_ms(
        145,
        85 - (gk_ref * 48) / 10_000,
        25,
        screen_tail_ms + ((10_000 - gk_pos) / 110),
        rng,
    );

    let dive_time_ms = (flight_ms - gk_react_ms).max(0);
    // GK pre-shot angle-bisector positioning (`~19..24 dm`) + explosive lateral dive reach (`~48..62 dm/s`)
    let breakaway_pen_dm = if is_breakaway_1v1 { 5 } else { 0 };
    let reach_dm = 22
        + (gk_pos * 10) / 10_000
        + ((gk_prof.height_cm as i32 - 180).max(0) / 4)
        + ((dive_time_ms * (46 + (gk_ref * 25) / 10_000)) / 1_000)
        - breakaway_pen_dm;

    if reach_dm >= y_impact_dm {
        // GK gets a hand/body to the shot! Check `gk_handling` vs wet-turf ball skid!
        if def_team == 0 {
            ms.stats_home.saves = ms.stats_home.saves.saturating_add(1);
            ms.lineup_home[0].tackles_and_saves = ms.lineup_home[0].tackles_and_saves.saturating_add(1);
            ms.lineup_home[0].rating_centi = (ms.lineup_home[0].rating_centi + 22).min(990);
        } else {
            ms.stats_away.saves = ms.stats_away.saves.saturating_add(1);
            ms.lineup_away[0].tackles_and_saves = ms.lineup_away[0].tackles_and_saves.saturating_add(1);
            ms.lineup_away[0].rating_centi = (ms.lineup_away[0].rating_centi + 22).min(990);
        }

        let handling_score =
            (gk_prof.attrs[ATTR_GK_HANDLING] as i32) - ((ms.env.turf_skid_bps as i32) - 10_000) - shot_speed_kmh * 16;
        if handling_score > 4_400 && y_impact_dm < 29 {
            // Clean Catch / Safe Parry to Fullback!
            ms.poss_team = def_team;
            ms.carrier_slot = 0;
            ms.last_passer_slot = 255;
        } else if rng.range_u32(100) < 68 {
            // Tipped around post for a Corner!
            if xg_centi >= 30 && *ev_len < 16 {
                let gk_sq = if def_team == 0 {
                    ms.lineup_home[0].squad_idx
                } else {
                    ms.lineup_away[0].squad_idx
                };
                new_events[*ev_len] = MatchHighlightEvent {
                    minute: (ms.clock_sec / 60) as u8,
                    sec: (ms.clock_sec % 60) as u8,
                    kind: EVT_BIG_SAVE,
                    team: def_team,
                    primary_player: gk_sq,
                    secondary_player: 255,
                    x_dm: ms.ball_x_dm,
                    y_dm: ms.ball_y_dm,
                    xg_centi: xg_centi as u8,
                    score_home: ms.score_home,
                    score_away: ms.score_away,
                };
                *ev_len += 1;
            }
            if att_team == 0 {
                ms.stats_home.corners = ms.stats_home.corners.saturating_add(1);
            } else {
                ms.stats_away.corners = ms.stats_away.corners.saturating_add(1);
            }
            ms.set_piece_kind = SP_CORNER;
        } else {
            // Spilled rebound into six-yard box -> Poacher scramble (`10%` poached, `90%` scrambled clear)!
            if rng.range_u32(100) < 10 {
                record_goal(ms, att_team, 10, 255, EVT_GOAL, 55, new_events, ev_len);
            } else {
                ms.poss_team = def_team;
                ms.carrier_slot = 3;
                ms.last_passer_slot = 255;
            }
        }
    } else {
        // GOAL SCORED!
        record_goal(
            ms,
            att_team,
            shooter_slot,
            ms.last_passer_slot,
            EVT_GOAL,
            xg_centi as u8,
            new_events,
            ev_len,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_set_piece(
    ms: &mut MatchState,
    sp_kind: u8,
    att_team: u8,
    att_profiles: &[PlayerProfile; 11],
    def_profiles: &[PlayerProfile; 11],
    att_fits: &[RoleFitResult; 11],
    def_fits: &[RoleFitResult; 11],
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let def_team = 1 - att_team;
    // Find best set-piece taker (`curve_set_pieces`)
    let mut taker = 7usize;
    let mut best_sp = 0u16;
    let mut i = 1usize;
    while i < 11 {
        let ok = if att_team == 0 {
            !ms.lineup_home[i].is_sent_off()
        } else {
            !ms.lineup_away[i].is_sent_off()
        };
        if ok && att_profiles[i].attrs[ATTR_CURVE_SET_PIECES] > best_sp {
            best_sp = att_profiles[i].attrs[ATTR_CURVE_SET_PIECES];
            taker = i;
        }
        i += 1;
    }

    match sp_kind {
        SP_PENALTY => {
            // Best penalty taker (`finishing + composure + nerve`)
            let mut pen_taker = 10usize;
            let mut best_pen = 0i32;
            let mut p = 1usize;
            while p < 11 {
                let ok = if att_team == 0 {
                    !ms.lineup_home[p].is_sent_off()
                } else {
                    !ms.lineup_away[p].is_sent_off()
                };
                let sc = att_profiles[p].attrs[ATTR_FINISHING] as i32
                    + att_profiles[p].big_match_nerve_bps as i32;
                if ok && sc > best_pen {
                    best_pen = sc;
                    pen_taker = p;
                }
                p += 1;
            }
            if att_team == 0 {
                ms.stats_home.shots = ms.stats_home.shots.saturating_add(1);
                ms.stats_home.xg_centi = ms.stats_home.xg_centi.saturating_add(78);
            } else {
                ms.stats_away.shots = ms.stats_away.shots.saturating_add(1);
                ms.stats_away.xg_centi = ms.stats_away.xg_centi.saturating_add(78);
            }

            let gk_reflex = def_profiles[0].attrs[ATTR_GK_REFLEXES] as i32;
            let conv_bps = clamp_i32(7_750 + (best_pen / 2 - gk_reflex) / 4, 6_600, 8_900);
            if rng.next_bps() < conv_bps {
                if att_team == 0 {
                    ms.stats_home.shots_on_target = ms.stats_home.shots_on_target.saturating_add(1);
                } else {
                    ms.stats_away.shots_on_target = ms.stats_away.shots_on_target.saturating_add(1);
                }
                record_goal(ms, att_team, pen_taker, 255, EVT_PENALTY_GOAL, 78, new_events, ev_len);
            } else {
                let sq_id = if att_team == 0 {
                    ms.lineup_home[pen_taker].squad_idx
                } else {
                    ms.lineup_away[pen_taker].squad_idx
                };
                if *ev_len < 16 {
                    new_events[*ev_len] = MatchHighlightEvent {
                        minute: (ms.clock_sec / 60) as u8,
                        sec: (ms.clock_sec % 60) as u8,
                        kind: EVT_PENALTY_MISSED,
                        team: att_team,
                        primary_player: sq_id,
                        secondary_player: 255,
                        x_dm: ms.ball_x_dm,
                        y_dm: ms.ball_y_dm,
                        xg_centi: 78,
                        score_home: ms.score_home,
                        score_away: ms.score_away,
                    };
                    *ev_len += 1;
                }
                ms.poss_team = def_team;
                ms.carrier_slot = 0;
            }
        }
        SP_CORNER => {
            // Tall CBs (#2, #3) & Target ST (#10) attack the corner (+ GK #0 if `gk_rush_corners == 1` at `89'+`!)
            let gk_rushed = if att_team == 0 {
                ms.tactics_home.gk_rush_corners != 0
            } else {
                ms.tactics_away.gk_rush_corners != 0
            };
            let header_slot = if gk_rushed && rng.range_u32(100) < 12 {
                0
            } else {
                match rng.range_u32(3) {
                    0 => 2,
                    1 => 3,
                    _ => 10,
                }
            };
            ms.ball_x_dm = if att_team == 0 { 965 } else { 85 };
            ms.ball_y_dm = 340;
            ms.last_passer_slot = taker as u8;
            if rng.range_u32(100) < 32 {
                execute_shot_sequence(
                    ms,
                    att_team,
                    header_slot,
                    true,
                    false,
                    5_500,
                    att_profiles,
                    def_profiles,
                    att_fits,
                    def_fits,
                    rng,
                    new_events,
                    ev_len,
                );
            } else {
                // Cleared -> if GK rushed up, defending team launches lethal open-net counter!
                ms.poss_team = def_team;
                ms.carrier_slot = 9;
                ms.last_passer_slot = 255;
                ms.transition_counter_steps = if gk_rushed { 3 } else { 1 };
                if gk_rushed {
                    ms.ball_x_dm = if def_team == 0 { 790 } else { 260 };
                }
            }
        }
        _ => {
            // Direct Free Kick (`20-30m`): dipping curled effort over jumping wall!
            ms.ball_x_dm = if att_team == 0 { 825 } else { 225 };
            ms.ball_y_dm = 340;
            execute_shot_sequence(
                ms,
                att_team,
                taker,
                false,
                false,
                2_800,
                att_profiles,
                def_profiles,
                att_fits,
                def_fits,
                rng,
                new_events,
                ev_len,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_goal(
    ms: &mut MatchState,
    scoring_team: u8,
    scorer_slot: usize,
    assister_slot: u8,
    ev_kind: u8,
    xg_centi: u8,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let (scorer_sq, assister_sq) = if scoring_team == 0 {
        ms.score_home = ms.score_home.saturating_add(1);
        ms.momentum_home_bps = (ms.momentum_home_bps + 750).min(7_800);
        ms.momentum_away_bps = ms.momentum_away_bps.saturating_sub(450).max(3_200);
        if ev_kind != EVT_OWN_GOAL {
            ms.lineup_home[scorer_slot].goals = ms.lineup_home[scorer_slot].goals.saturating_add(1);
            ms.lineup_home[scorer_slot].rating_centi =
                (ms.lineup_home[scorer_slot].rating_centi + 110).min(1_000);
        }
        let a_sq = if (assister_slot as usize) < 11
            && (assister_slot as usize) != scorer_slot
            && ev_kind == EVT_GOAL
        {
            let a = assister_slot as usize;
            ms.lineup_home[a].assists = ms.lineup_home[a].assists.saturating_add(1);
            ms.lineup_home[a].rating_centi = (ms.lineup_home[a].rating_centi + 65).min(1_000);
            ms.lineup_home[a].squad_idx
        } else {
            255
        };
        (ms.lineup_home[scorer_slot].squad_idx, a_sq)
    } else {
        ms.score_away = ms.score_away.saturating_add(1);
        ms.momentum_away_bps = (ms.momentum_away_bps + 750).min(7_800);
        ms.momentum_home_bps = ms.momentum_home_bps.saturating_sub(450).max(3_200);
        if ev_kind != EVT_OWN_GOAL {
            ms.lineup_away[scorer_slot].goals = ms.lineup_away[scorer_slot].goals.saturating_add(1);
            ms.lineup_away[scorer_slot].rating_centi =
                (ms.lineup_away[scorer_slot].rating_centi + 110).min(1_000);
        }
        let a_sq = if (assister_slot as usize) < 11
            && (assister_slot as usize) != scorer_slot
            && ev_kind == EVT_GOAL
        {
            let a = assister_slot as usize;
            ms.lineup_away[a].assists = ms.lineup_away[a].assists.saturating_add(1);
            ms.lineup_away[a].rating_centi = (ms.lineup_away[a].rating_centi + 65).min(1_000);
            ms.lineup_away[a].squad_idx
        } else {
            255
        };
        (ms.lineup_away[scorer_slot].squad_idx, a_sq)
    };

    ms.telemetry_epoch = ms.telemetry_epoch.saturating_add(1);
    add_stoppage_sec(ms, 30);
    if *ev_len < 16 {
        new_events[*ev_len] = MatchHighlightEvent {
            minute: (ms.clock_sec / 60) as u8,
            sec: (ms.clock_sec % 60) as u8,
            kind: ev_kind,
            team: scoring_team,
            primary_player: scorer_sq,
            secondary_player: assister_sq,
            x_dm: ms.ball_x_dm,
            y_dm: ms.ball_y_dm,
            xg_centi,
            score_home: ms.score_home,
            score_away: ms.score_away,
        };
        *ev_len += 1;
    }

    // Center-circle kickoff restart for conceding team (`Match Rhythm Settling`)
    ms.poss_team = 1 - scoring_team;
    ms.carrier_slot = 6;
    ms.last_passer_slot = 255;
    ms.transition_counter_steps = 0;
    ms.ball_x_dm = 525;
    ms.ball_y_dm = 340;
}

fn find_fallback_active_slot(ms: &MatchState, side: u8) -> usize {
    let lineup = if side == 0 {
        &ms.lineup_home
    } else {
        &ms.lineup_away
    };
    let mut i = 10usize;
    while i > 0 {
        if !lineup[i].is_sent_off() {
            return i;
        }
        i -= 1;
    }
    0
}

// ─── Knockout 5-Round + Sudden-Death Penalty Shootout Sub-Model ──────────────

fn resolve_penalty_shootout(
    ms: &mut MatchState,
    rng: &mut VrfRng,
    new_events: &mut [MatchHighlightEvent; 16],
    ev_len: &mut usize,
) {
    let h_sq = crate::population::load_true_active_squad(ms.home_team);
    let a_sq = crate::population::load_true_active_squad(ms.away_team);
    let gk_h = h_sq.players[(ms.lineup_home[0].squad_idx as usize) % SQUAD_SIZE]
        .expand()
        .attrs[ATTR_GK_REFLEXES] as i32;
    let gk_a = a_sq.players[(ms.lineup_away[0].squad_idx as usize) % SQUAD_SIZE]
        .expand()
        .attrs[ATTR_GK_REFLEXES] as i32;

    let mut ph = 0u8;
    let mut pa = 0u8;

    // Initial 5 kicks each with mathematical early-clinch detection
    let mut round = 0usize;
    while round < 5 {
        let taker_h_slot = 10 - (round % 10);
        let p_h = h_sq.players[(ms.lineup_home[taker_h_slot].squad_idx as usize) % SQUAD_SIZE].expand();
        let conv_h = clamp_i32(
            7_450 + ((p_h.attrs[ATTR_FINISHING] as i32 + p_h.big_match_nerve_bps as i32) / 2 - gk_a) / 4,
            5_800,
            8_900,
        );
        if rng.next_bps() < conv_h {
            ph += 1;
        }
        let rem_a_before = (5 - round) as i32;
        let rem_h_after = (4 - round) as i32;
        if (ph as i32) - (pa as i32) > rem_a_before || (pa as i32) - (ph as i32) > rem_h_after {
            break;
        }

        let taker_a_slot = 10 - (round % 10);
        let p_a = a_sq.players[(ms.lineup_away[taker_a_slot].squad_idx as usize) % SQUAD_SIZE].expand();
        let conv_a = clamp_i32(
            7_450 + ((p_a.attrs[ATTR_FINISHING] as i32 + p_a.big_match_nerve_bps as i32) / 2 - gk_h) / 4,
            5_800,
            8_900,
        );
        if rng.next_bps() < conv_a {
            pa += 1;
        }
        let rem_both = (4 - round) as i32;
        if ((ph as i32) - (pa as i32)).abs() > rem_both {
            break;
        }
        round += 1;
    }

    // Sudden-death rounds (bounded loop `<= 20` for Haltproof guarantee!)
    let mut sd = 0usize;
    while ph == pa && sd < 20 {
        let slot = 1 + ((5 + sd) % 10);
        let p_h = h_sq.players[(ms.lineup_home[slot].squad_idx as usize) % SQUAD_SIZE].expand();
        let p_a = a_sq.players[(ms.lineup_away[slot].squad_idx as usize) % SQUAD_SIZE].expand();
        let conv_h = clamp_i32(7_200 + (p_h.big_match_nerve_bps as i32 - gk_a) / 4, 5_400, 8_700);
        let conv_a = clamp_i32(7_200 + (p_a.big_match_nerve_bps as i32 - gk_h) / 4, 5_400, 8_700);
        let h_ok = rng.next_bps() < conv_h;
        let a_ok = rng.next_bps() < conv_a;
        if h_ok {
            ph += 1;
        }
        if a_ok {
            pa += 1;
        }
        sd += 1;
    }
    if ph == pa {
        if (rng.next_u32() & 1) == 0 {
            ph += 1;
        } else {
            pa += 1;
        }
    }

    ms.pens_home = ph;
    ms.pens_away = pa;
    ms.phase = PHASE_FINISHED;
    if *ev_len < 16 {
        new_events[*ev_len] = MatchHighlightEvent {
            minute: 120,
            sec: 0,
            kind: EVT_SHOOTOUT_RESULT,
            team: u8::from(pa > ph),
            primary_player: ph,
            secondary_player: pa,
            x_dm: 525,
            y_dm: 340,
            xg_centi: 0,
            score_home: ms.score_home,
            score_away: ms.score_away,
        };
        *ev_len += 1;
    }
}
