//! Sub-Model 1 (Player Schema & 34 Attributes), Sub-Model 2 (Positions, 19 Role Templates,
//! 8 Tactical Formations & 4-Channel Role-Mismatch Physics), and Sub-Model 3 (16 Host Venues,
//! Altitude/Turf/Weather Aerodynamics & Referee Personalities).

#![deny(clippy::float_arithmetic)]

use crate::pdfs_and_math::{clamp_i32, VrfRng};

/// Standard international pitch dimensions in decimeters (`1 dm = 0.1 m`): `105.0m × 68.0m`.
pub const PITCH_LEN_DM: i32 = 1_050;
pub const PITCH_WID_DM: i32 = 680;
pub const GOAL_Y_CENTER_DM: i32 = 340;
pub const GOAL_HALF_WID_DM: i32 = 37; // 7.32m wide -> ±3.66m
pub const GOAL_HEIGHT_CM: i32 = 244; // 2.44m crossbar

// ─── Pitch Position Bitmasks (12 Distinct Zones) ─────────────────────────────

pub const POS_GK: u16 = 1 << 0;
pub const POS_CB: u16 = 1 << 1;
pub const POS_LB: u16 = 1 << 2;
pub const POS_RB: u16 = 1 << 3;
pub const POS_WB: u16 = 1 << 4;
pub const POS_DM: u16 = 1 << 5;
pub const POS_CM: u16 = 1 << 6;
pub const POS_AM: u16 = 1 << 7;
pub const POS_LW: u16 = 1 << 8;
pub const POS_RW: u16 = 1 << 9;
pub const POS_SS: u16 = 1 << 10;
pub const POS_ST: u16 = 1 << 11;
pub const POS_LM: u16 = POS_LW | POS_WB;
pub const POS_RM: u16 = POS_RW | POS_WB;

// ─── Signature PlayStyle Trait Bitmasks ──────────────────────────────────────

pub const TRAIT_CUTS_INSIDE: u16 = 1 << 0;
pub const TRAIT_HUGS_TOUCHLINE: u16 = 1 << 1;
pub const TRAIT_KILLER_THROUGH_BALL: u16 = 1 << 2;
pub const TRAIT_WHIPPED_CROSS: u16 = 1 << 3;
pub const TRAIT_LONG_SHOT_TAKER: u16 = 1 << 4;
pub const TRAIT_DIVES_INTO_TACKLES: u16 = 1 << 5;
pub const TRAIT_BEATS_OFFSIDE_TRAP: u16 = 1 << 6;
pub const TRAIT_PRESS_PROVEN: u16 = 1 << 7;
pub const TRAIT_AERIAL_POWERHOUSE: u16 = 1 << 8;
pub const TRAIT_SET_PIECE_SPECIALIST: u16 = 1 << 9;
pub const TRAIT_CLUTCH_BIG_GAME: u16 = 1 << 10;
pub const TRAIT_SIMULATION_DIVER: u16 = 1 << 11;

// ─── Stride Sprint Curve Archetypes (`EA AcceleRATE` Biomechanics) ───────────

pub const STRIDE_CONTROLLED: u8 = 0;
pub const STRIDE_EXPLOSIVE: u8 = 1; // Short/agile: +12% 0-8m burst, -5% >25m top-end hold
pub const STRIDE_LENGTHY: u8 = 2; // Tall/powerful: -7% 0-6m turn/burst, +10% 15-40m catch-up stride

// ─── Footedness Codes ────────────────────────────────────────────────────────

pub const FOOT_RIGHT: u8 = 0; // Right 10000, Left ~5800
pub const FOOT_LEFT: u8 = 1; // Left 10000, Right ~5500
pub const FOOT_EITHER: u8 = 2; // Both >= 8800
pub const FOOT_ONE_FOOTED_R: u8 = 3; // Right 10000, Left ~3800
pub const FOOT_ONE_FOOTED_L: u8 = 4; // Left 10000, Right ~3600

// ─── 34-Attribute Indices (`28 Outfield + 6 Goalkeeping`, all in `[100..10_000]` bps) ───

pub const ATTR_FIRST_TOUCH: usize = 0;
pub const ATTR_BALL_CONTROL: usize = 1;
pub const ATTR_DRIBBLING: usize = 2;
pub const ATTR_SHORT_PASSING: usize = 3;
pub const ATTR_LONG_PASSING: usize = 4;
pub const ATTR_CROSSING: usize = 5;
pub const ATTR_FINISHING: usize = 6;
pub const ATTR_LONG_SHOTS: usize = 7;
pub const ATTR_CURVE_SET_PIECES: usize = 8;

pub const ATTR_STANDING_TACKLE: usize = 9;
pub const ATTR_SLIDING_TACKLE: usize = 10;
pub const ATTR_MARKING: usize = 11;
pub const ATTR_INTERCEPTIONS: usize = 12;
pub const ATTR_HEADING: usize = 13;

pub const ATTR_VISION: usize = 14;
pub const ATTR_DECISIONS: usize = 15;
pub const ATTR_ANTICIPATION: usize = 16;
pub const ATTR_COMPOSURE: usize = 17;
pub const ATTR_OFF_THE_BALL: usize = 18;
pub const ATTR_DEF_POSITIONING: usize = 19;
pub const ATTR_WORK_RATE: usize = 20;
pub const ATTR_AGGRESSION: usize = 21;

pub const ATTR_ACCELERATION: usize = 22;
pub const ATTR_SPRINT_SPEED: usize = 23;
pub const ATTR_AGILITY_BALANCE: usize = 24;
pub const ATTR_STRENGTH: usize = 25;
pub const ATTR_JUMPING_REACH: usize = 26;
pub const ATTR_STAMINA: usize = 27;

pub const ATTR_GK_REFLEXES: usize = 28;
pub const ATTR_GK_POSITIONING: usize = 29;
pub const ATTR_GK_HANDLING: usize = 30;
pub const ATTR_GK_ONE_ON_ONES: usize = 31;
pub const ATTR_GK_COMMAND_AREA: usize = 32;
pub const ATTR_GK_DISTRIBUTION: usize = 33;

pub const NUM_ATTRS: usize = 34;

/// Packs a UTF-8 player name into a fixed `13`-byte inline array (aligned on UTF-8 char boundaries)
/// and losslessly packs all positional masks, traits, anthropometric fields, and 7 skill offsets
/// into a zero-padding `26`-byte `PlayerBlueprint`.
#[allow(clippy::too_many_arguments)]
pub const fn pack_player_36(
    s: &str,
    p1: u16,
    p2: u16,
    role: u8,
    ovr: u8,
    offs: [i8; 7],
    h: u8,
    w: u8,
    age: u8,
    foot: u8,
    tr: u16,
) -> PlayerBlueprint {
    let sb = s.as_bytes();
    let mut len = if sb.len() <= 13 { sb.len() } else { 13 };
    while len > 0 && len < sb.len() && (sb[len] & 0xC0) == 0x80 {
        len -= 1;
    }
    while len > 0 && sb[len - 1] == b' ' {
        len -= 1;
    }
    let mut out = [0u8; 26];
    let mut i = 0;
    while i < len {
        out[i] = sb[i];
        i += 1;
    }

    let lo: u64 = ((p1 as u64) & 0xfff)
        | (((p2 as u64) & 0xfff) << 12)
        | (((tr as u64) & 0xfff) << 24)
        | (((role as u64) & 0x1f) << 36)
        | (((foot as u64) & 0x07) << 41)
        | (((ovr.saturating_sub(64) as u64) & 0x1f) << 44)
        | (((h.saturating_sub(155) as u64) & 0x3f) << 49)
        | (((w.saturating_sub(55) as u64) & 0x3f) << 55);

    let mut b = 0;
    while b < 8 {
        out[13 + b] = ((lo >> (b * 8)) & 0xff) as u8;
        b += 1;
    }

    let mut hi: u64 = ((age.saturating_sub(16) as u64) & 0x1f) << 35;
    let mut k = 0;
    while k < 7 {
        let u = ((offs[k] as i16 + 12) as u64) & 0x1f;
        hi |= u << (k * 5);
        k += 1;
    }
    out[21] = (hi & 0xff) as u8;
    out[22] = ((hi >> 8) & 0xff) as u8;
    out[23] = ((hi >> 16) & 0xff) as u8;
    out[24] = ((hi >> 24) & 0xff) as u8;
    out[25] = ((hi >> 32) & 0xff) as u8;
    PlayerBlueprint(out)
}

/// Packs a dynamic/evolved player blueprint including a `3`-bit non-zero `micro_tag ∈ 1..=7`
/// in bits `61..63` of `lo` so `expand()` deterministically applies `±260 bps` per-attribute
/// idiosyncratic individuality across all 34 attributes.
#[allow(clippy::too_many_arguments)]
pub fn pack_dynamic_player(
    name_13: &[u8; 13],
    p1: u16,
    p2: u16,
    role: u8,
    ovr: u8,
    offs: [i8; 7],
    h: u8,
    w: u8,
    age: u8,
    foot: u8,
    tr: u16,
    micro_tag: u8,
) -> PlayerBlueprint {
    let mut out = [0u8; 26];
    out[0..13].copy_from_slice(name_13);

    let clamped_ovr = ovr.clamp(64, 95);
    let clamped_h = h.clamp(155, 218);
    let clamped_w = w.clamp(55, 118);
    let clamped_age = age.clamp(16, 47);

    let lo: u64 = ((p1 as u64) & 0xfff)
        | (((p2 as u64) & 0xfff) << 12)
        | (((tr as u64) & 0xfff) << 24)
        | (((role as u64) & 0x1f) << 36)
        | (((foot as u64) & 0x07) << 41)
        | ((((clamped_ovr - 64) as u64) & 0x1f) << 44)
        | ((((clamped_h - 155) as u64) & 0x3f) << 49)
        | ((((clamped_w - 55) as u64) & 0x3f) << 55)
        | (((micro_tag as u64) & 0x07) << 61);

    let mut b = 0;
    while b < 8 {
        out[13 + b] = ((lo >> (b * 8)) & 0xff) as u8;
        b += 1;
    }

    let mut hi: u64 = (((clamped_age - 16) as u64) & 0x1f) << 35;
    let mut k = 0;
    while k < 7 {
        let clamped_off = (offs[k] as i16).clamp(-12, 19);
        let u = ((clamped_off + 12) as u64) & 0x1f;
        hi |= u << (k * 5);
        k += 1;
    }
    out[21] = (hi & 0xff) as u8;
    out[22] = ((hi >> 8) & 0xff) as u8;
    out[23] = ((hi >> 16) & 0xff) as u8;
    out[24] = ((hi >> 24) & 0xff) as u8;
    out[25] = ((hi >> 32) & 0xff) as u8;
    PlayerBlueprint(out)
}

/// Compact `26`-byte `align(1)` static player definition in `.rodata`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct PlayerBlueprint(pub [u8; 26]);

/// Expanded in-memory 34-attribute + anthropometric + psychological profile for a player.
#[derive(Clone, Copy)]
pub struct PlayerProfile {
    pub primary_pos: u16,
    pub secondary_pos: u16,
    pub pref_role: u8,
    pub height_cm: u8,
    pub weight_kg: u8,
    pub age: u8,
    pub stride_type: u8,
    pub left_foot_bps: u16,
    pub right_foot_bps: u16,
    pub temperament_bps: u16,
    pub big_match_nerve_bps: u16,
    pub injury_proneness_bps: u16,
    pub press_resistance_bps: u16,
    pub simulation_bps: u16,
    pub traits: u16,
    pub attrs: [u16; NUM_ATTRS],
}

impl PlayerBlueprint {
    #[inline]
    fn lo_u64(&self) -> u64 {
        u64::from_le_bytes([
            self.0[13], self.0[14], self.0[15], self.0[16],
            self.0[17], self.0[18], self.0[19], self.0[20],
        ])
    }
    #[inline]
    fn hi_u64(&self) -> u64 {
        (self.0[21] as u64)
            | ((self.0[22] as u64) << 8)
            | ((self.0[23] as u64) << 16)
            | ((self.0[24] as u64) << 24)
            | ((self.0[25] as u64) << 32)
    }
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        let mut end = 13;
        while end > 0 && self.0[end - 1] == 0 {
            end -= 1;
        }
        &self.0[..end]
    }
    #[inline]
    pub fn primary_pos(&self) -> u16 {
        (self.lo_u64() & 0xfff) as u16
    }
    #[inline]
    pub fn secondary_pos(&self) -> u16 {
        ((self.lo_u64() >> 12) & 0xfff) as u16
    }
    #[inline]
    pub fn traits(&self) -> u16 {
        ((self.lo_u64() >> 24) & 0xfff) as u16
    }
    #[inline]
    pub fn pref_role(&self) -> u8 {
        ((self.lo_u64() >> 36) & 0x1f) as u8
    }
    #[inline]
    pub fn foot(&self) -> u8 {
        ((self.lo_u64() >> 41) & 0x07) as u8
    }
    #[inline]
    pub fn base_ovr(&self) -> u8 {
        (((self.lo_u64() >> 44) & 0x1f) as u8) + 64
    }
    #[inline]
    pub fn height_cm(&self) -> u8 {
        (((self.lo_u64() >> 49) & 0x3f) as u8) + 155
    }
    #[inline]
    pub fn weight_kg(&self) -> u8 {
        (((self.lo_u64() >> 55) & 0x3f) as u8) + 55
    }
    #[inline]
    pub fn age(&self) -> u8 {
        (((self.hi_u64() >> 35) & 0x1f) as u8) + 16
    }
    #[inline]
    pub fn micro_tag(&self) -> u8 {
        ((self.lo_u64() >> 61) & 0x07) as u8
    }
    #[inline]
    pub fn skill_offsets(&self) -> [i8; 7] {
        let acc = self.hi_u64();
        let mut out = [0i8; 7];
        let mut k = 0usize;
        while k < 7 {
            out[k] = ((((acc >> (k * 5)) & 0x1f) as i16) - 12) as i8;
            k += 1;
        }
        out
    }

    #[inline(never)]
    pub fn expand(&self) -> PlayerProfile {
        let p_pos = self.primary_pos();
        let s_pos = self.secondary_pos();
        let tr = self.traits();
        let h_cm = self.height_cm() as i32;
        let w_kg = self.weight_kg() as i32;
        let age_y = self.age() as i32;
        let base = (self.base_ovr() as i32) * 100;
        let is_gk = (p_pos & POS_GK) != 0;
        let is_def = (p_pos & (POS_CB | POS_LB | POS_RB | POS_WB)) != 0;
        let is_mid = (p_pos & (POS_DM | POS_CM | POS_AM)) != 0;
        let is_fwd = (p_pos & (POS_LW | POS_RW | POS_SS | POS_ST)) != 0;

        let acc = self.hi_u64();
        let u_off = |k: usize| -> i32 { ((((acc >> (k * 5)) & 0x1f) as i32) - 12) * 100 };

        let fin = u_off(0);
        let pas = u_off(1);
        let dri = u_off(2);
        let def = u_off(3);
        let pac = u_off(4);
        let phy = u_off(5);
        let men = u_off(6);

        let b = |v: i32| -> u16 { clamp_i32(v, 800, 9_900) as u16 };

        let mut attrs = [0u16; NUM_ATTRS];
        if is_gk {
            attrs[ATTR_FIRST_TOUCH] = b(base - 2_800 + pas);
            attrs[ATTR_BALL_CONTROL] = b(base - 2_900 + dri);
            attrs[ATTR_DRIBBLING] = b(base - 3_600 + dri);
            attrs[ATTR_SHORT_PASSING] = b(base - 2_000 + pas);
            attrs[ATTR_LONG_PASSING] = b(base - 1_400 + pas);
            attrs[ATTR_CROSSING] = b(1_500);
            attrs[ATTR_FINISHING] = b(1_200);
            attrs[ATTR_LONG_SHOTS] = b(1_400);
            attrs[ATTR_CURVE_SET_PIECES] = b(1_800);
            attrs[ATTR_STANDING_TACKLE] = b(1_900);
            attrs[ATTR_SLIDING_TACKLE] = b(1_800);
            attrs[ATTR_MARKING] = b(1_600);
            attrs[ATTR_INTERCEPTIONS] = b(2_600 + men / 2);
            attrs[ATTR_HEADING] = b(2_200);

            attrs[ATTR_VISION] = b(base - 1_800 + pas);
            attrs[ATTR_DECISIONS] = b(base + men);
            attrs[ATTR_ANTICIPATION] = b(base + men);
            attrs[ATTR_COMPOSURE] = b(base - 200 + men);
            attrs[ATTR_OFF_THE_BALL] = b(1_400);
            attrs[ATTR_DEF_POSITIONING] = b(base - 400 + men);
            attrs[ATTR_WORK_RATE] = b(5_800);
            attrs[ATTR_AGGRESSION] = b(5_400 + phy / 3);

            attrs[ATTR_ACCELERATION] = b(5_200 + pac);
            attrs[ATTR_SPRINT_SPEED] = b(5_000 + pac);
            attrs[ATTR_AGILITY_BALANCE] = b(base - 300 + pac / 2);
            attrs[ATTR_STRENGTH] = b(6_800 + phy + ((w_kg - 78) * 60));
            attrs[ATTR_JUMPING_REACH] = b(6_600 + phy / 2 + ((h_cm - 185) * 90));
            attrs[ATTR_STAMINA] = b(6_200);

            attrs[ATTR_GK_REFLEXES] = b(base + 300 + pac / 3);
            attrs[ATTR_GK_POSITIONING] = b(base + 150 + men / 2);
            attrs[ATTR_GK_HANDLING] = b(base + men / 3);
            attrs[ATTR_GK_ONE_ON_ONES] = b(base + 100 + pac / 2);
            attrs[ATTR_GK_COMMAND_AREA] = b(base - 100 + phy / 2 + ((h_cm - 186) * 80));
            attrs[ATTR_GK_DISTRIBUTION] = b(base - 400 + pas);
        } else {
            let role_fin_base = if is_fwd {
                base + 100
            } else if is_mid {
                base - 1_200
            } else {
                base - 2_900
            };
            let role_def_base = if is_def {
                base + 150
            } else if (p_pos & POS_DM) != 0 {
                base - 100
            } else if is_mid {
                base - 1_400
            } else {
                base - 4_600
            };
            let role_pas_base = if is_mid { base + 100 } else { base - 500 };
            let role_dri_base = if is_fwd || (p_pos & POS_AM) != 0 {
                base + 50
            } else if is_mid {
                base - 250
            } else {
                base - 1_300
            };

            attrs[ATTR_FIRST_TOUCH] = b(role_dri_base + (dri + pas) / 2);
            attrs[ATTR_BALL_CONTROL] = b(role_dri_base + dri);
            attrs[ATTR_DRIBBLING] = b(role_dri_base + dri);
            attrs[ATTR_SHORT_PASSING] = b(role_pas_base + pas);
            attrs[ATTR_LONG_PASSING] = b(role_pas_base - 250 + pas);
            let wide_bonus = if (p_pos & (POS_LW | POS_RW | POS_LB | POS_RB | POS_WB)) != 0 {
                650
            } else {
                -450
            };
            attrs[ATTR_CROSSING] = b(role_pas_base + wide_bonus + (pas + dri) / 2);
            attrs[ATTR_FINISHING] = b(role_fin_base + fin);
            attrs[ATTR_LONG_SHOTS] = b(role_fin_base - 200 + (fin + pas) / 2
                + if (tr & TRAIT_LONG_SHOT_TAKER) != 0 { 700 } else { 0 });
            attrs[ATTR_CURVE_SET_PIECES] = b(base - 700 + (pas + fin) / 2
                + if (tr & TRAIT_SET_PIECE_SPECIALIST) != 0 { 1_300 } else { 0 });

            attrs[ATTR_STANDING_TACKLE] = b(role_def_base + def);
            attrs[ATTR_SLIDING_TACKLE] = b(role_def_base - 250 + def);
            attrs[ATTR_MARKING] = b(role_def_base - 100 + def);
            attrs[ATTR_INTERCEPTIONS] = b(role_def_base + 100 + (def + men) / 2);
            attrs[ATTR_HEADING] = b(base - 900 + phy / 2 + ((h_cm - 178) * 110)
                + if (tr & TRAIT_AERIAL_POWERHOUSE) != 0 { 900 } else { 0 });

            attrs[ATTR_VISION] = b(role_pas_base - 150 + (pas + men) / 2
                + if (tr & TRAIT_KILLER_THROUGH_BALL) != 0 { 700 } else { 0 });
            attrs[ATTR_DECISIONS] = b(base - 150 + men + ((age_y - 24) * 45));
            attrs[ATTR_ANTICIPATION] = b(base - 100 + men);
            attrs[ATTR_COMPOSURE] = b(base - 150 + men
                + if (tr & TRAIT_CLUTCH_BIG_GAME) != 0 { 650 } else { 0 });
            attrs[ATTR_OFF_THE_BALL] =
                b(if is_fwd { base + 150 } else { base - 800 } + men / 2 + fin / 3);
            attrs[ATTR_DEF_POSITIONING] = b(role_def_base + (def + men) / 2);
            attrs[ATTR_WORK_RATE] = b(6_800 + (phy + men) / 2);
            attrs[ATTR_AGGRESSION] = b(6_200 + phy / 2
                + if (tr & TRAIT_DIVES_INTO_TACKLES) != 0 { 900 } else { 0 });

            attrs[ATTR_ACCELERATION] = b(7_200 + pac - ((h_cm - 178) * 35));
            attrs[ATTR_SPRINT_SPEED] = b(7_200 + pac + ((h_cm - 180) * 15));
            attrs[ATTR_AGILITY_BALANCE] = b(7_300 + (dri + pac) / 2 - ((h_cm - 177) * 55));
            attrs[ATTR_STRENGTH] = b(6_700 + phy + ((w_kg - 74) * 85));
            attrs[ATTR_JUMPING_REACH] = b(6_600 + phy / 2 + ((h_cm - 178) * 125));
            attrs[ATTR_STAMINA] = b(7_500 + phy / 2 - ((age_y - 26).max(0) * 95));

            attrs[ATTR_GK_REFLEXES] = 1_250;
            attrs[ATTR_GK_POSITIONING] = 1_050;
            attrs[ATTR_GK_HANDLING] = 950;
            attrs[ATTR_GK_ONE_ON_ONES] = 1_200;
            attrs[ATTR_GK_COMMAND_AREA] = 1_100;
            attrs[ATTR_GK_DISTRIBUTION] = b(role_pas_base - 1_500);
        }

        let stride_type = if h_cm <= 176 && attrs[ATTR_ACCELERATION] >= 8_000 {
            STRIDE_EXPLOSIVE
        } else if h_cm >= 186 && attrs[ATTR_STRENGTH] >= 7_500 {
            STRIDE_LENGTHY
        } else {
            STRIDE_CONTROLLED
        };

        let (left_foot_bps, right_foot_bps) = match self.foot() {
            FOOT_RIGHT => (6_100, 10_000),
            FOOT_LEFT => (10_000, 5_800),
            FOOT_EITHER => (9_100, 9_600),
            FOOT_ONE_FOOTED_R => (3_900, 10_000),
            FOOT_ONE_FOOTED_L => (10_000, 3_700),
            _ => (6_000, 10_000),
        };

        let temperament_bps =
            b(7_000 + men / 2 - if (tr & TRAIT_DIVES_INTO_TACKLES) != 0 { 900 } else { 0 });
        let big_match_nerve_bps =
            b(base - 200 + men / 2 + if (tr & TRAIT_CLUTCH_BIG_GAME) != 0 { 950 } else { 0 });
        let injury_proneness_bps = b(3_200 + ((age_y - 28).max(0) * 180)
            + if pac > 1_200 { 550 } else { 0 }
            - phy / 4);
        let press_resistance_bps = b((attrs[ATTR_BALL_CONTROL] as i32
            + attrs[ATTR_COMPOSURE] as i32
            + attrs[ATTR_AGILITY_BALANCE] as i32)
            / 3
            + if (tr & TRAIT_PRESS_PROVEN) != 0 { 800 } else { 0 });
        let simulation_bps = if (tr & TRAIT_SIMULATION_DIVER) != 0 {
            7_400
        } else if is_fwd {
            3_600
        } else {
            2_100
        };

        // Per-player 34-attribute idiosyncratic micro-variance (`±260 bps`) for evolved/graduated
        // `DynamicPlayerRecord` cohorts (`micro_tag != 0`), ensuring no two same-OVR players in an
        // archetype share identical fine-grained attribute vectors while keeping Gen-0 static unit
        // tests (`micro_tag == 0`) 100% deterministic to the basis point.
        let mtag = self.micro_tag();
        if mtag != 0 {
            let mut st = (self.lo_u64() as u32)
                ^ ((self.lo_u64() >> 32) as u32).rotate_left(7)
                ^ (self.hi_u64() as u32).rotate_left(13)
                ^ ((mtag as u32).wrapping_mul(0x9E37_79B9));
            let mut nb = 0usize;
            while nb < 13 {
                st = st.wrapping_add((self.0[nb] as u32).wrapping_mul(0x85EB_CA6B)).rotate_left(5);
                nb += 1;
            }
            let mut ai = 0usize;
            while ai < NUM_ATTRS {
                if (!is_gk && ai >= ATTR_GK_REFLEXES && ai <= ATTR_GK_COMMAND_AREA)
                    || (is_gk && ai >= ATTR_FINISHING && ai <= ATTR_HEADING)
                {
                    ai += 1;
                    continue;
                }
                st = st.wrapping_add(0x9E37_79B9);
                let mut z = st;
                z = (z ^ (z >> 16)).wrapping_mul(0x85EB_CA6B);
                z = (z ^ (z >> 13)).wrapping_mul(0xC2B2_AE35);
                z ^= z >> 16;
                let jitter = ((z % 521) as i32) - 260; // [-260..+260] bps
                attrs[ai] = b((attrs[ai] as i32) + jitter);
                ai += 1;
            }
        }

        PlayerProfile {
            primary_pos: p_pos,
            secondary_pos: s_pos,
            pref_role: self.pref_role(),
            height_cm: self.height_cm(),
            weight_kg: self.weight_kg(),
            age: self.age(),
            stride_type,
            left_foot_bps,
            right_foot_bps,
            temperament_bps,
            big_match_nerve_bps,
            injury_proneness_bps,
            press_resistance_bps,
            simulation_bps,
            traits: tr,
            attrs,
        }
    }
}

// ─── Sub-Model 2: 19 Canonical Role Templates, Duties & 8 Formations ─────────

pub const ROLE_SHOT_STOPPER_GK: u8 = 0;
pub const ROLE_SWEEPER_KEEPER: u8 = 1;
pub const ROLE_STOPPER_CB: u8 = 2;
pub const ROLE_COVER_CB: u8 = 3;
pub const ROLE_BALL_PLAYING_CB: u8 = 4;
pub const ROLE_FULLBACK_DEF: u8 = 5;
pub const ROLE_ATTACKING_WINGBACK: u8 = 6;
pub const ROLE_INVERTED_FULLBACK: u8 = 7;
pub const ROLE_ANCHOR_DM: u8 = 8;
pub const ROLE_DEEP_PLAYMAKER: u8 = 9;
pub const ROLE_BOX_TO_BOX_CM: u8 = 10;
pub const ROLE_MEZZALA_CM: u8 = 11;
pub const ROLE_ADVANCED_PLAYMAKER: u8 = 12;
pub const ROLE_TRADITIONAL_WINGER: u8 = 13;
pub const ROLE_INSIDE_FORWARD: u8 = 14;
pub const ROLE_TARGET_FORWARD: u8 = 15;
pub const ROLE_POACHER_ST: u8 = 16;
pub const ROLE_PRESSING_FORWARD: u8 = 17;
pub const ROLE_FALSE_NINE: u8 = 18;
pub const NUM_ROLES: usize = 19;

pub const DUTY_DEFEND: u8 = 0;
pub const DUTY_SUPPORT: u8 = 1;
pub const DUTY_ATTACK: u8 = 2;
pub const DUTY_STOPPER: u8 = 3;
pub const DUTY_COVER: u8 = 4;

/// 7 Carrier Action Choices evaluated by the `LSM` Gumbel-Max policy head:
pub const ACT_RECYCLE_BACK: usize = 0;
pub const ACT_SHIELD_HOLD_TIMEWASTE: usize = 1;
pub const ACT_SHORT_PASS: usize = 2;
pub const ACT_THROUGH_BALL: usize = 3;
pub const ACT_LOB_SWITCH_OR_CROSS: usize = 4;
pub const ACT_DRIBBLE_TAKEON: usize = 5;
pub const ACT_SHOOT: usize = 6;
pub const NUM_CARRIER_ACTIONS: usize = 7;

#[derive(Clone, Copy)]
pub struct RoleTemplate {
    pub id: u8,
    pub natural_zones: u16,
    pub compatible_zones: u16,
    /// Top-6 weighted attributes `(attr_idx, weight_pct)` summing to `100`.
    pub weights: [(u8, u8); 6],
    /// Action logit priors in `Q16.16 / 256` (`[-512..+512]`centi-logits) across `NUM_CARRIER_ACTIONS`.
    pub action_priors: [i16; NUM_CARRIER_ACTIONS],
    /// Forward/backward phase shift in decimeters `(att_dx_dm, def_dx_dm, pressing_leash_dm)`.
    pub att_dx_dm: i16,
    pub def_dx_dm: i16,
    pub leash_dm: i16,
}

pub const ROLE_TEMPLATES: [RoleTemplate; NUM_ROLES] = [
    // 0: ShotStopperGK
    RoleTemplate {
        id: ROLE_SHOT_STOPPER_GK,
        natural_zones: POS_GK,
        compatible_zones: 0,
        weights: [
            (ATTR_GK_REFLEXES as u8, 32),
            (ATTR_GK_POSITIONING as u8, 26),
            (ATTR_GK_HANDLING as u8, 18),
            (ATTR_GK_COMMAND_AREA as u8, 12),
            (ATTR_GK_ONE_ON_ONES as u8, 8),
            (ATTR_DECISIONS as u8, 4),
        ],
        action_priors: [40, 80, 110, -220, 160, -350, -500],
        att_dx_dm: 20,
        def_dx_dm: 0,
        leash_dm: 45,
    },
    // 1: SweeperKeeper
    RoleTemplate {
        id: ROLE_SWEEPER_KEEPER,
        natural_zones: POS_GK,
        compatible_zones: 0,
        weights: [
            (ATTR_GK_REFLEXES as u8, 24),
            (ATTR_GK_ONE_ON_ONES as u8, 22),
            (ATTR_GK_DISTRIBUTION as u8, 18),
            (ATTR_GK_POSITIONING as u8, 16),
            (ATTR_ANTICIPATION as u8, 12),
            (ATTR_ACCELERATION as u8, 8),
        ],
        action_priors: [30, 50, 180, -40, 120, -250, -500],
        att_dx_dm: 85,
        def_dx_dm: 25,
        leash_dm: 110,
    },
    // 2: StopperCB
    RoleTemplate {
        id: ROLE_STOPPER_CB,
        natural_zones: POS_CB,
        compatible_zones: POS_DM | POS_LB | POS_RB,
        weights: [
            (ATTR_STANDING_TACKLE as u8, 26),
            (ATTR_MARKING as u8, 22),
            (ATTR_DEF_POSITIONING as u8, 18),
            (ATTR_STRENGTH as u8, 14),
            (ATTR_HEADING as u8, 12),
            (ATTR_AGGRESSION as u8, 8),
        ],
        action_priors: [140, 60, 150, -140, 90, -180, -320],
        att_dx_dm: 90,
        def_dx_dm: 25,
        leash_dm: 95,
    },
    // 3: CoverCB
    RoleTemplate {
        id: ROLE_COVER_CB,
        natural_zones: POS_CB,
        compatible_zones: POS_DM | POS_LB | POS_RB,
        weights: [
            (ATTR_DEF_POSITIONING as u8, 26),
            (ATTR_ANTICIPATION as u8, 22),
            (ATTR_STANDING_TACKLE as u8, 18),
            (ATTR_SPRINT_SPEED as u8, 16),
            (ATTR_INTERCEPTIONS as u8, 10),
            (ATTR_COMPOSURE as u8, 8),
        ],
        action_priors: [150, 70, 160, -120, 75, -190, -340],
        att_dx_dm: 70,
        def_dx_dm: -25,
        leash_dm: 75,
    },
    // 4: BallPlayingCB
    RoleTemplate {
        id: ROLE_BALL_PLAYING_CB,
        natural_zones: POS_CB,
        compatible_zones: POS_DM,
        weights: [
            (ATTR_DEF_POSITIONING as u8, 22),
            (ATTR_STANDING_TACKLE as u8, 20),
            (ATTR_LONG_PASSING as u8, 18),
            (ATTR_SHORT_PASSING as u8, 14),
            (ATTR_COMPOSURE as u8, 14),
            (ATTR_VISION as u8, 12),
        ],
        action_priors: [90, 50, 175, 45, 130, -80, -290],
        att_dx_dm: 120,
        def_dx_dm: 0,
        leash_dm: 85,
    },
    // 5: FullBackDefend
    RoleTemplate {
        id: ROLE_FULLBACK_DEF,
        natural_zones: POS_LB | POS_RB,
        compatible_zones: POS_CB | POS_WB,
        weights: [
            (ATTR_STANDING_TACKLE as u8, 24),
            (ATTR_MARKING as u8, 22),
            (ATTR_DEF_POSITIONING as u8, 18),
            (ATTR_ACCELERATION as u8, 14),
            (ATTR_SPRINT_SPEED as u8, 12),
            (ATTR_STAMINA as u8, 10),
        ],
        action_priors: [120, 65, 155, -80, 85, -60, -260],
        att_dx_dm: 110,
        def_dx_dm: -10,
        leash_dm: 95,
    },
    // 6: AttackingWingBack
    RoleTemplate {
        id: ROLE_ATTACKING_WINGBACK,
        natural_zones: POS_WB | POS_LB | POS_RB,
        compatible_zones: POS_LW | POS_RW,
        weights: [
            (ATTR_STAMINA as u8, 20),
            (ATTR_SPRINT_SPEED as u8, 20),
            (ATTR_CROSSING as u8, 20),
            (ATTR_ACCELERATION as u8, 14),
            (ATTR_DRIBBLING as u8, 14),
            (ATTR_STANDING_TACKLE as u8, 12),
        ],
        action_priors: [40, 20, 120, 35, 185, 110, -80],
        att_dx_dm: 260,
        def_dx_dm: 15,
        leash_dm: 120,
    },
    // 7: InvertedFullBack
    RoleTemplate {
        id: ROLE_INVERTED_FULLBACK,
        natural_zones: POS_LB | POS_RB,
        compatible_zones: POS_DM | POS_CM | POS_WB,
        weights: [
            (ATTR_SHORT_PASSING as u8, 22),
            (ATTR_DEF_POSITIONING as u8, 20),
            (ATTR_INTERCEPTIONS as u8, 18),
            (ATTR_VISION as u8, 14),
            (ATTR_STANDING_TACKLE as u8, 14),
            (ATTR_COMPOSURE as u8, 12),
        ],
        action_priors: [95, 55, 185, 70, 65, -20, -180],
        att_dx_dm: 165,
        def_dx_dm: 0,
        leash_dm: 95,
    },
    // 8: AnchorDM
    RoleTemplate {
        id: ROLE_ANCHOR_DM,
        natural_zones: POS_DM,
        compatible_zones: POS_CB | POS_CM,
        weights: [
            (ATTR_DEF_POSITIONING as u8, 26),
            (ATTR_INTERCEPTIONS as u8, 24),
            (ATTR_STANDING_TACKLE as u8, 20),
            (ATTR_DECISIONS as u8, 12),
            (ATTR_STRENGTH as u8, 10),
            (ATTR_SHORT_PASSING as u8, 8),
        ],
        action_priors: [130, 80, 190, -30, 40, -110, -220],
        att_dx_dm: 75,
        def_dx_dm: -30,
        leash_dm: 105,
    },
    // 9: DeepLyingPlaymaker
    RoleTemplate {
        id: ROLE_DEEP_PLAYMAKER,
        natural_zones: POS_DM | POS_CM,
        compatible_zones: POS_AM,
        weights: [
            (ATTR_VISION as u8, 24),
            (ATTR_LONG_PASSING as u8, 22),
            (ATTR_SHORT_PASSING as u8, 22),
            (ATTR_COMPOSURE as u8, 14),
            (ATTR_FIRST_TOUCH as u8, 10),
            (ATTR_DECISIONS as u8, 8),
        ],
        action_priors: [80, 60, 175, 145, 165, -10, -110],
        att_dx_dm: 120,
        def_dx_dm: -10,
        leash_dm: 95,
    },
    // 10: BoxToBoxCM
    RoleTemplate {
        id: ROLE_BOX_TO_BOX_CM,
        natural_zones: POS_CM,
        compatible_zones: POS_DM | POS_AM,
        weights: [
            (ATTR_STAMINA as u8, 22),
            (ATTR_WORK_RATE as u8, 20),
            (ATTR_SHORT_PASSING as u8, 16),
            (ATTR_STANDING_TACKLE as u8, 16),
            (ATTR_OFF_THE_BALL as u8, 14),
            (ATTR_LONG_SHOTS as u8, 12),
        ],
        action_priors: [55, 40, 150, 85, 75, 75, 55],
        att_dx_dm: 210,
        def_dx_dm: -40,
        leash_dm: 140,
    },
    // 11: MezzalaCM
    RoleTemplate {
        id: ROLE_MEZZALA_CM,
        natural_zones: POS_CM | POS_AM,
        compatible_zones: POS_LW | POS_RW,
        weights: [
            (ATTR_DRIBBLING as u8, 22),
            (ATTR_VISION as u8, 20),
            (ATTR_SHORT_PASSING as u8, 18),
            (ATTR_ACCELERATION as u8, 16),
            (ATTR_OFF_THE_BALL as u8, 14),
            (ATTR_FINISHING as u8, 10),
        ],
        action_priors: [20, 20, 130, 135, 95, 130, 80],
        att_dx_dm: 235,
        def_dx_dm: -10,
        leash_dm: 125,
    },
    // 12: AdvancedPlaymaker
    RoleTemplate {
        id: ROLE_ADVANCED_PLAYMAKER,
        natural_zones: POS_AM | POS_CM,
        compatible_zones: POS_SS | POS_LW | POS_RW,
        weights: [
            (ATTR_VISION as u8, 26),
            (ATTR_SHORT_PASSING as u8, 20),
            (ATTR_BALL_CONTROL as u8, 18),
            (ATTR_DRIBBLING as u8, 14),
            (ATTR_DECISIONS as u8, 12),
            (ATTR_OFF_THE_BALL as u8, 10),
        ],
        action_priors: [25, 30, 145, 195, 110, 115, 75],
        att_dx_dm: 180,
        def_dx_dm: 20,
        leash_dm: 110,
    },
    // 13: TraditionalWinger
    RoleTemplate {
        id: ROLE_TRADITIONAL_WINGER,
        natural_zones: POS_LW | POS_RW,
        compatible_zones: POS_WB | POS_AM,
        weights: [
            (ATTR_SPRINT_SPEED as u8, 22),
            (ATTR_ACCELERATION as u8, 22),
            (ATTR_DRIBBLING as u8, 22),
            (ATTR_CROSSING as u8, 20),
            (ATTR_AGILITY_BALANCE as u8, 8),
            (ATTR_OFF_THE_BALL as u8, 6),
        ],
        action_priors: [-20, 10, 80, 60, 205, 175, 55],
        att_dx_dm: 215,
        def_dx_dm: 10,
        leash_dm: 115,
    },
    // 14: InsideForward
    RoleTemplate {
        id: ROLE_INSIDE_FORWARD,
        natural_zones: POS_LW | POS_RW,
        compatible_zones: POS_SS | POS_ST | POS_AM,
        weights: [
            (ATTR_DRIBBLING as u8, 22),
            (ATTR_FINISHING as u8, 22),
            (ATTR_ACCELERATION as u8, 20),
            (ATTR_OFF_THE_BALL as u8, 16),
            (ATTR_SPRINT_SPEED as u8, 12),
            (ATTR_CURVE_SET_PIECES as u8, 8),
        ],
        action_priors: [-30, 5, 85, 80, 65, 185, 175],
        att_dx_dm: 225,
        def_dx_dm: 30,
        leash_dm: 110,
    },
    // 15: TargetForward
    RoleTemplate {
        id: ROLE_TARGET_FORWARD,
        natural_zones: POS_ST,
        compatible_zones: POS_SS,
        weights: [
            (ATTR_HEADING as u8, 26),
            (ATTR_STRENGTH as u8, 24),
            (ATTR_JUMPING_REACH as u8, 20),
            (ATTR_BALL_CONTROL as u8, 12),
            (ATTR_FINISHING as u8, 12),
            (ATTR_COMPOSURE as u8, 6),
        ],
        action_priors: [65, 155, 120, 35, -30, 10, 180],
        att_dx_dm: 160,
        def_dx_dm: 35,
        leash_dm: 95,
    },
    // 16: PoacherST
    RoleTemplate {
        id: ROLE_POACHER_ST,
        natural_zones: POS_ST,
        compatible_zones: POS_SS | POS_LW | POS_RW,
        weights: [
            (ATTR_FINISHING as u8, 32),
            (ATTR_OFF_THE_BALL as u8, 26),
            (ATTR_COMPOSURE as u8, 18),
            (ATTR_ACCELERATION as u8, 12),
            (ATTR_FIRST_TOUCH as u8, 8),
            (ATTR_HEADING as u8, 4),
        ],
        action_priors: [-40, 15, 70, 20, -40, 85, 235],
        att_dx_dm: 195,
        def_dx_dm: 65,
        leash_dm: 80,
    },
    // 17: PressingForward
    RoleTemplate {
        id: ROLE_PRESSING_FORWARD,
        natural_zones: POS_ST | POS_SS,
        compatible_zones: POS_LW | POS_RW | POS_AM,
        weights: [
            (ATTR_WORK_RATE as u8, 24),
            (ATTR_STAMINA as u8, 18),
            (ATTR_FINISHING as u8, 20),
            (ATTR_ACCELERATION as u8, 16),
            (ATTR_AGGRESSION as u8, 12),
            (ATTR_OFF_THE_BALL as u8, 10),
        ],
        action_priors: [-10, 40, 105, 55, 20, 110, 185],
        att_dx_dm: 185,
        def_dx_dm: -15,
        leash_dm: 165,
    },
    // 18: FalseNine
    RoleTemplate {
        id: ROLE_FALSE_NINE,
        natural_zones: POS_SS | POS_ST,
        compatible_zones: POS_AM | POS_LW | POS_RW,
        weights: [
            (ATTR_VISION as u8, 22),
            (ATTR_DRIBBLING as u8, 22),
            (ATTR_BALL_CONTROL as u8, 20),
            (ATTR_SHORT_PASSING as u8, 16),
            (ATTR_FINISHING as u8, 12),
            (ATTR_OFF_THE_BALL as u8, 8),
        ],
        action_priors: [35, 55, 150, 175, 55, 145, 130],
        att_dx_dm: 110,
        def_dx_dm: 10,
        leash_dm: 120,
    },
];

// ─── 8 Canonical Tactical Formations (`11` Slots Each) ───────────────────────

pub const FORM_433: u8 = 0;
pub const FORM_4231: u8 = 1;
pub const FORM_442: u8 = 2;
pub const FORM_4141_LOW: u8 = 3; // Underdog disciplined block (e.g. Morocco vs Brazil)
pub const FORM_541_BUS: u8 = 4; // Ultra-compact 5-at-the-back
pub const FORM_352: u8 = 5;
pub const FORM_3421: u8 = 6;
pub const FORM_424_CHASE: u8 = 7; // Late-game all-out goal-chasing overload
pub const NUM_FORMATIONS: usize = 8;

#[derive(Clone, Copy)]
pub struct TacticalSlotSpec {
    pub zone_mask: u16,
    pub default_role: u8,
    pub duty: u8,
    /// Home-normalized neutral base anchor `(x_dm ∈ 0..1050, y_dm ∈ 0..680)`.
    pub base_x_dm: i16,
    pub base_y_dm: i16,
}

pub const FORMATIONS: [[TacticalSlotSpec; 11]; NUM_FORMATIONS] = [
    // 0: 4-3-3
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SWEEPER_KEEPER, duty: DUTY_SUPPORT, base_x_dm: 55, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_SUPPORT, base_x_dm: 280, base_y_dm: 95 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_BALL_PLAYING_CB, duty: DUTY_DEFEND, base_x_dm: 245, base_y_dm: 250 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 245, base_y_dm: 430 },
        TacticalSlotSpec { zone_mask: POS_RB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_SUPPORT, base_x_dm: 280, base_y_dm: 585 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_ANCHOR_DM, duty: DUTY_DEFEND, base_x_dm: 390, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_BOX_TO_BOX_CM, duty: DUTY_SUPPORT, base_x_dm: 515, base_y_dm: 215 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_MEZZALA_CM, duty: DUTY_ATTACK, base_x_dm: 535, base_y_dm: 465 },
        TacticalSlotSpec { zone_mask: POS_LW, default_role: ROLE_INSIDE_FORWARD, duty: DUTY_ATTACK, base_x_dm: 745, base_y_dm: 115 },
        TacticalSlotSpec { zone_mask: POS_RW, default_role: ROLE_INSIDE_FORWARD, duty: DUTY_ATTACK, base_x_dm: 745, base_y_dm: 565 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_POACHER_ST, duty: DUTY_ATTACK, base_x_dm: 830, base_y_dm: 340 },
    ],
    // 1: 4-2-3-1
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SWEEPER_KEEPER, duty: DUTY_SUPPORT, base_x_dm: 55, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LB, default_role: ROLE_FULLBACK_DEF, duty: DUTY_SUPPORT, base_x_dm: 270, base_y_dm: 95 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_BALL_PLAYING_CB, duty: DUTY_DEFEND, base_x_dm: 240, base_y_dm: 250 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_COVER_CB, duty: DUTY_COVER, base_x_dm: 235, base_y_dm: 430 },
        TacticalSlotSpec { zone_mask: POS_RB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_SUPPORT, base_x_dm: 275, base_y_dm: 585 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_ANCHOR_DM, duty: DUTY_DEFEND, base_x_dm: 405, base_y_dm: 255 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_DEEP_PLAYMAKER, duty: DUTY_SUPPORT, base_x_dm: 420, base_y_dm: 425 },
        TacticalSlotSpec { zone_mask: POS_AM, default_role: ROLE_ADVANCED_PLAYMAKER, duty: DUTY_ATTACK, base_x_dm: 655, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LW, default_role: ROLE_INSIDE_FORWARD, duty: DUTY_ATTACK, base_x_dm: 715, base_y_dm: 120 },
        TacticalSlotSpec { zone_mask: POS_RW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_ATTACK, base_x_dm: 715, base_y_dm: 560 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_POACHER_ST, duty: DUTY_ATTACK, base_x_dm: 840, base_y_dm: 340 },
    ],
    // 2: 4-4-2
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SHOT_STOPPER_GK, duty: DUTY_DEFEND, base_x_dm: 45, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LB, default_role: ROLE_FULLBACK_DEF, duty: DUTY_DEFEND, base_x_dm: 250, base_y_dm: 100 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 230, base_y_dm: 255 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_COVER_CB, duty: DUTY_COVER, base_x_dm: 225, base_y_dm: 425 },
        TacticalSlotSpec { zone_mask: POS_RB, default_role: ROLE_FULLBACK_DEF, duty: DUTY_DEFEND, base_x_dm: 250, base_y_dm: 580 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_BOX_TO_BOX_CM, duty: DUTY_SUPPORT, base_x_dm: 475, base_y_dm: 255 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_DEEP_PLAYMAKER, duty: DUTY_SUPPORT, base_x_dm: 465, base_y_dm: 425 },
        TacticalSlotSpec { zone_mask: POS_LW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_SUPPORT, base_x_dm: 530, base_y_dm: 105 },
        TacticalSlotSpec { zone_mask: POS_RW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_SUPPORT, base_x_dm: 530, base_y_dm: 575 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_TARGET_FORWARD, duty: DUTY_SUPPORT, base_x_dm: 800, base_y_dm: 265 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_POACHER_ST, duty: DUTY_ATTACK, base_x_dm: 830, base_y_dm: 415 },
    ],
    // 3: 4-1-4-1 Compact Counter Block
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SHOT_STOPPER_GK, duty: DUTY_DEFEND, base_x_dm: 42, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LB, default_role: ROLE_FULLBACK_DEF, duty: DUTY_DEFEND, base_x_dm: 215, base_y_dm: 115 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 200, base_y_dm: 260 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_COVER_CB, duty: DUTY_COVER, base_x_dm: 195, base_y_dm: 420 },
        TacticalSlotSpec { zone_mask: POS_RB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_SUPPORT, base_x_dm: 225, base_y_dm: 565 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_ANCHOR_DM, duty: DUTY_DEFEND, base_x_dm: 315, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_BOX_TO_BOX_CM, duty: DUTY_SUPPORT, base_x_dm: 430, base_y_dm: 245 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_DEEP_PLAYMAKER, duty: DUTY_SUPPORT, base_x_dm: 430, base_y_dm: 435 },
        TacticalSlotSpec { zone_mask: POS_LW, default_role: ROLE_INSIDE_FORWARD, duty: DUTY_SUPPORT, base_x_dm: 495, base_y_dm: 115 },
        TacticalSlotSpec { zone_mask: POS_RW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_ATTACK, base_x_dm: 505, base_y_dm: 565 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_PRESSING_FORWARD, duty: DUTY_ATTACK, base_x_dm: 755, base_y_dm: 340 },
    ],
    // 4: 5-4-1 Low Block Bus
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SHOT_STOPPER_GK, duty: DUTY_DEFEND, base_x_dm: 38, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LB, default_role: ROLE_FULLBACK_DEF, duty: DUTY_DEFEND, base_x_dm: 195, base_y_dm: 95 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 185, base_y_dm: 220 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_COVER_CB, duty: DUTY_COVER, base_x_dm: 175, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 185, base_y_dm: 460 },
        TacticalSlotSpec { zone_mask: POS_RB, default_role: ROLE_FULLBACK_DEF, duty: DUTY_DEFEND, base_x_dm: 195, base_y_dm: 585 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_ANCHOR_DM, duty: DUTY_DEFEND, base_x_dm: 335, base_y_dm: 265 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_BOX_TO_BOX_CM, duty: DUTY_DEFEND, base_x_dm: 345, base_y_dm: 415 },
        TacticalSlotSpec { zone_mask: POS_LW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_SUPPORT, base_x_dm: 425, base_y_dm: 120 },
        TacticalSlotSpec { zone_mask: POS_RW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_SUPPORT, base_x_dm: 425, base_y_dm: 560 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_TARGET_FORWARD, duty: DUTY_ATTACK, base_x_dm: 710, base_y_dm: 340 },
    ],
    // 5: 3-5-2
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SWEEPER_KEEPER, duty: DUTY_SUPPORT, base_x_dm: 50, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_BALL_PLAYING_CB, duty: DUTY_DEFEND, base_x_dm: 230, base_y_dm: 195 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_COVER_CB, duty: DUTY_COVER, base_x_dm: 215, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 230, base_y_dm: 485 },
        TacticalSlotSpec { zone_mask: POS_WB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_ATTACK, base_x_dm: 455, base_y_dm: 85 },
        TacticalSlotSpec { zone_mask: POS_WB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_ATTACK, base_x_dm: 455, base_y_dm: 595 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_ANCHOR_DM, duty: DUTY_DEFEND, base_x_dm: 395, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_BOX_TO_BOX_CM, duty: DUTY_SUPPORT, base_x_dm: 525, base_y_dm: 235 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_ADVANCED_PLAYMAKER, duty: DUTY_ATTACK, base_x_dm: 560, base_y_dm: 445 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_TARGET_FORWARD, duty: DUTY_SUPPORT, base_x_dm: 805, base_y_dm: 265 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_POACHER_ST, duty: DUTY_ATTACK, base_x_dm: 830, base_y_dm: 415 },
    ],
    // 6: 3-4-2-1
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SWEEPER_KEEPER, duty: DUTY_SUPPORT, base_x_dm: 55, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_BALL_PLAYING_CB, duty: DUTY_DEFEND, base_x_dm: 240, base_y_dm: 195 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_COVER_CB, duty: DUTY_COVER, base_x_dm: 225, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_BALL_PLAYING_CB, duty: DUTY_DEFEND, base_x_dm: 240, base_y_dm: 485 },
        TacticalSlotSpec { zone_mask: POS_WB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_SUPPORT, base_x_dm: 470, base_y_dm: 85 },
        TacticalSlotSpec { zone_mask: POS_WB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_SUPPORT, base_x_dm: 470, base_y_dm: 595 },
        TacticalSlotSpec { zone_mask: POS_DM, default_role: ROLE_ANCHOR_DM, duty: DUTY_DEFEND, base_x_dm: 445, base_y_dm: 265 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_DEEP_PLAYMAKER, duty: DUTY_SUPPORT, base_x_dm: 455, base_y_dm: 415 },
        TacticalSlotSpec { zone_mask: POS_AM, default_role: ROLE_INSIDE_FORWARD, duty: DUTY_ATTACK, base_x_dm: 705, base_y_dm: 220 },
        TacticalSlotSpec { zone_mask: POS_AM, default_role: ROLE_ADVANCED_PLAYMAKER, duty: DUTY_ATTACK, base_x_dm: 705, base_y_dm: 460 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_POACHER_ST, duty: DUTY_ATTACK, base_x_dm: 840, base_y_dm: 340 },
    ],
    // 7: 4-2-4 All-Out Desperation Overload
    [
        TacticalSlotSpec { zone_mask: POS_GK, default_role: ROLE_SWEEPER_KEEPER, duty: DUTY_ATTACK, base_x_dm: 80, base_y_dm: 340 },
        TacticalSlotSpec { zone_mask: POS_LB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_ATTACK, base_x_dm: 360, base_y_dm: 85 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_BALL_PLAYING_CB, duty: DUTY_STOPPER, base_x_dm: 310, base_y_dm: 255 },
        TacticalSlotSpec { zone_mask: POS_CB, default_role: ROLE_STOPPER_CB, duty: DUTY_STOPPER, base_x_dm: 310, base_y_dm: 425 },
        TacticalSlotSpec { zone_mask: POS_RB, default_role: ROLE_ATTACKING_WINGBACK, duty: DUTY_ATTACK, base_x_dm: 360, base_y_dm: 595 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_DEEP_PLAYMAKER, duty: DUTY_SUPPORT, base_x_dm: 540, base_y_dm: 255 },
        TacticalSlotSpec { zone_mask: POS_CM, default_role: ROLE_BOX_TO_BOX_CM, duty: DUTY_ATTACK, base_x_dm: 560, base_y_dm: 425 },
        TacticalSlotSpec { zone_mask: POS_LW, default_role: ROLE_INSIDE_FORWARD, duty: DUTY_ATTACK, base_x_dm: 800, base_y_dm: 105 },
        TacticalSlotSpec { zone_mask: POS_RW, default_role: ROLE_TRADITIONAL_WINGER, duty: DUTY_ATTACK, base_x_dm: 800, base_y_dm: 575 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_TARGET_FORWARD, duty: DUTY_ATTACK, base_x_dm: 865, base_y_dm: 265 },
        TacticalSlotSpec { zone_mask: POS_ST, default_role: ROLE_POACHER_ST, duty: DUTY_ATTACK, base_x_dm: 875, base_y_dm: 415 },
    ],
];

// ─── 4-Channel Role-Player Fit & Out-of-Position Mismatch Evaluation ─────────

#[derive(Clone, Copy)]
pub struct RoleFitResult {
    pub familiarity_bps: u16,
    pub raw_skill_bps: u16,
    pub effective_rating_bps: u16,
    pub hesitation_delay_ms: u16,
    pub spatial_drift_dm: u16,
    pub clumsy_foul_mult_bps: u16,
}

#[inline(never)]
pub fn evaluate_role_fit(player: &PlayerProfile, slot_zone: u16, role_id: u8) -> RoleFitResult {
    let r = &ROLE_TEMPLATES[(role_id as usize) % NUM_ROLES];
    let player_is_gk = (player.primary_pos & POS_GK) != 0;
    let slot_is_gk = (slot_zone & POS_GK) != 0;

    // Channel 1: Positional & Role Familiarity φ ∈ [1500..10000] bps
    let mut fam: i32 = if player_is_gk != slot_is_gk {
        1_500 // Emergency outfielder in goal or GK outfield!
    } else if (player.primary_pos & slot_zone) != 0 && (player.primary_pos & r.natural_zones) != 0 {
        if player.pref_role == role_id {
            10_000
        } else {
            9_500
        }
    } else if (player.secondary_pos & slot_zone) != 0 || (player.primary_pos & r.natural_zones) != 0
    {
        8_600
    } else if (player.primary_pos & r.compatible_zones) != 0
        || (player.secondary_pos & r.compatible_zones) != 0
    {
        7_200
    } else {
        // Check adjacent line vs opposite end of pitch (e.g. Striker at Center-Back -> 3,500 bps!)
        let player_fwd = (player.primary_pos & (POS_ST | POS_SS | POS_LW | POS_RW)) != 0;
        let slot_def = (slot_zone & (POS_CB | POS_LB | POS_RB)) != 0;
        let player_def = (player.primary_pos & (POS_CB | POS_LB | POS_RB)) != 0;
        let slot_fwd = (slot_zone & (POS_ST | POS_SS | POS_LW | POS_RW)) != 0;
        if (player_fwd && slot_def) || (player_def && slot_fwd) {
            3_500
        } else {
            5_400
        }
    };
    fam = clamp_i32(fam, 1_500, 10_000);

    // Channel 2: Weighted 34-Attribute Role Alignment
    let mut weighted_sum: i32 = 0;
    let mut i = 0;
    while i < 6 {
        let (attr_idx, wt) = r.weights[i];
        weighted_sum += (player.attrs[attr_idx as usize] as i32) * (wt as i32);
        i += 1;
    }
    let raw_skill = clamp_i32(weighted_sum / 100, 800, 9_900);
    let eff_rating = clamp_i32((raw_skill * fam) / 10_000, 500, 9_900);

    // Channel 3: Cognitive Decision Hesitation & Spatial Positioning Drift (breaks offside lines!)
    let deficit = 10_000 - fam;
    let hesitation_ms = (deficit * 750) / 8_500;
    // Quadratic spatial drift in decimeters: 10 dm (1.0m) when natural -> ~121 dm (12.1m) at φ=3500!
    let drift_dm = 10 + ((deficit * deficit) / 380_000);

    // Channel 4: Clumsy Tackle / Instinct-Override Foul Multiplier
    let tackle_skill = player.attrs[ATTR_STANDING_TACKLE] as i32;
    let def_demand = if (slot_zone & (POS_CB | POS_LB | POS_RB | POS_WB | POS_DM)) != 0 {
        1
    } else {
        0
    };
    let foul_mult = if def_demand == 1 && fam < 6_500 {
        10_000 + ((6_500 - fam) * 5) + ((6_000 - tackle_skill).max(0) * 2)
    } else {
        10_000 + ((10_000 - fam) * 3) / 2
    };

    RoleFitResult {
        familiarity_bps: fam as u16,
        raw_skill_bps: raw_skill as u16,
        effective_rating_bps: eff_rating as u16,
        hesitation_delay_ms: clamp_i32(hesitation_ms, 0, 900) as u16,
        spatial_drift_dm: clamp_i32(drift_dm, 8, 160) as u16,
        clumsy_foul_mult_bps: clamp_i32(foul_mult, 10_000, 36_000) as u16,
    }
}

// ─── Sub-Model 5 Schema: Coach Archetype & Team Tactical Instructions ────────

#[derive(Clone, Copy)]
pub struct CoachBlueprint {
    pub name: [u8; 18],
    pub pref_formation: u8,
    pub tactical_acumen: u8, // 60..96
    pub pragmatism: u8,      // 25..95 (high = adapts low-block vs giants; low = dogmatic)
    pub base_aggression: u8, // 30..92
    pub pressing_pref: u8,   // 25..95
    pub directness_pref: u8, // 20..90 (low = short Tiki-Taka; high = direct counter/lobs)
    pub game_management: u8, // 40..95 (protecting leads, tactical subs, late time-wasting)
}

pub const fn pack_bytes<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let sb = s.as_bytes();
    let len = if sb.len() < N { sb.len() } else { N };
    let mut i = 0usize;
    while i < len {
        out[i] = sb[i];
        i += 1;
    }
    out
}

pub fn trim_nul_bytes(b: &[u8]) -> &[u8] {
    let mut n = 0usize;
    while n < b.len() && b[n] != 0 {
        n += 1;
    }
    &b[..n]
}

pub const STYLE_SHORT_BUILDUP: u8 = 0;
pub const STYLE_BALANCED: u8 = 1;
pub const STYLE_WING_CROSS: u8 = 2;
pub const STYLE_DIRECT_COUNTER: u8 = 3;
pub const STYLE_LONG_TARGET_LOB: u8 = 4;
pub const STYLE_TIME_WASTE_SHIELD: u8 = 5;

#[derive(Clone, Copy)]
pub struct TeamTactics {
    pub formation: u8,
    pub in_possession_style: u8,
    /// Defensive line height in decimeters (`175..520` = `17.5m..52.0m`).
    pub line_height_dm: i16,
    /// Pressing intensity `[1500..9500]` bps.
    pub pressing_bps: u16,
    /// Pass tempo / risk `[2000..9200]` bps.
    pub tempo_bps: u16,
    /// Directness `[1500..9200]` bps.
    pub directness_bps: u16,
    /// Compactness width `[3000..9000]` bps (low = narrow central congestion).
    pub width_bps: u16,
    pub offside_trap: u8,
    pub gk_rush_corners: u8,
}

// ─── Sub-Model 3: 16 Host Stadiums (2026 WC), Weather & Referee Profiles ─────

pub const WEATHER_DRY_CRISP: u8 = 0;
pub const WEATHER_DEW_SLICK: u8 = 1;
pub const WEATHER_LIGHT_RAIN: u8 = 2;
pub const WEATHER_HEAVY_WATERLOGGED: u8 = 3;
pub const WEATHER_HUMID_HEAT_33C: u8 = 4;
pub const WEATHER_INDOOR_DOME: u8 = 5;

#[derive(Clone, Copy)]
pub struct VenueSpec {
    pub id: u8,
    pub altitude_m: u16,
    pub has_roof_dome: bool,
    pub rain_prob_pct: u8,
    pub heat_prob_pct: u8,
    pub host_nation_id: u8, // 0=Mexico, 4=Canada, 12=USA, or 255 neutral
}

pub const VENUES_2026: [VenueSpec; 16] = [
    VenueSpec { id: 0, altitude_m: 2_240, has_roof_dome: false, rain_prob_pct: 22, heat_prob_pct: 18, host_nation_id: 0 },
    VenueSpec { id: 1, altitude_m: 1_566, has_roof_dome: false, rain_prob_pct: 24, heat_prob_pct: 25, host_nation_id: 0 },
    VenueSpec { id: 2, altitude_m: 540, has_roof_dome: false, rain_prob_pct: 12, heat_prob_pct: 52, host_nation_id: 0 },
    VenueSpec { id: 3, altitude_m: 76, has_roof_dome: false, rain_prob_pct: 20, heat_prob_pct: 10, host_nation_id: 4 },
    VenueSpec { id: 4, altitude_m: 12, has_roof_dome: true, rain_prob_pct: 0, heat_prob_pct: 0, host_nation_id: 4 },
    VenueSpec { id: 5, altitude_m: 10, has_roof_dome: false, rain_prob_pct: 20, heat_prob_pct: 26, host_nation_id: 12 },
    VenueSpec { id: 6, altitude_m: 40, has_roof_dome: true, rain_prob_pct: 0, heat_prob_pct: 8, host_nation_id: 12 },
    VenueSpec { id: 7, altitude_m: 184, has_roof_dome: true, rain_prob_pct: 0, heat_prob_pct: 5, host_nation_id: 12 },
    VenueSpec { id: 8, altitude_m: 4, has_roof_dome: false, rain_prob_pct: 32, heat_prob_pct: 58, host_nation_id: 12 },
    VenueSpec { id: 9, altitude_m: 310, has_roof_dome: true, rain_prob_pct: 0, heat_prob_pct: 0, host_nation_id: 12 },
    VenueSpec { id: 10, altitude_m: 15, has_roof_dome: true, rain_prob_pct: 0, heat_prob_pct: 5, host_nation_id: 12 },
    VenueSpec { id: 11, altitude_m: 8, has_roof_dome: false, rain_prob_pct: 34, heat_prob_pct: 4, host_nation_id: 12 },
    VenueSpec { id: 12, altitude_m: 22, has_roof_dome: false, rain_prob_pct: 6, heat_prob_pct: 20, host_nation_id: 12 },
    VenueSpec { id: 13, altitude_m: 12, has_roof_dome: false, rain_prob_pct: 20, heat_prob_pct: 28, host_nation_id: 12 },
    VenueSpec { id: 14, altitude_m: 82, has_roof_dome: false, rain_prob_pct: 22, heat_prob_pct: 18, host_nation_id: 12 },
    VenueSpec { id: 15, altitude_m: 260, has_roof_dome: false, rain_prob_pct: 18, heat_prob_pct: 36, host_nation_id: 12 },
];

#[derive(Clone, Copy)]
pub struct EnvPhysics {
    pub weather: u8,
    pub air_density_bps: u16,     // 10000 sea level -> ~7800 at 2240m Azteca
    pub turf_skid_bps: u16,       // >10000 on wet slick grass (harder GK handling!)
    pub ground_drag_bps: u16,     // >10000 on waterlogged puddles (hurts Tiki-Taka!)
    pub stamina_drain_bps: u16,   // >10000 in 33C humid heat
    pub aerobic_recov_bps: u16,   // <10000 at high altitude
    pub slip_hazard_bps: u16,     // wet-turf sharp-cut slip hazard
    pub requires_cooling_break: bool,
}

pub fn sample_venue_environment(venue_id: u8, rng: &mut VrfRng) -> EnvPhysics {
    let v = &VENUES_2026[(venue_id as usize) % 16];
    let weather = if v.has_roof_dome {
        WEATHER_INDOOR_DOME
    } else {
        let roll = rng.range_u32(100) as u8;
        if roll < v.rain_prob_pct / 4 {
            WEATHER_HEAVY_WATERLOGGED
        } else if roll < v.rain_prob_pct {
            WEATHER_LIGHT_RAIN
        } else if roll < v.rain_prob_pct + v.heat_prob_pct {
            WEATHER_HUMID_HEAT_33C
        } else if roll < v.rain_prob_pct + v.heat_prob_pct + 20 {
            WEATHER_DEW_SLICK
        } else {
            WEATHER_DRY_CRISP
        }
    };

    // Altitude barometric drop: ~1% per 100m
    let air_density = clamp_i32(10_000 - (v.altitude_m as i32), 7_600, 10_000) as u16;
    let aerobic_recov = clamp_i32(10_000 - ((v.altitude_m as i32) * 65) / 100, 8_400, 10_000) as u16;

    let (turf_skid, ground_drag, stamina_drain, slip_hazard, cooling) = match weather {
        WEATHER_INDOOR_DOME | WEATHER_DRY_CRISP => (10_000, 10_000, 10_000, 80, false),
        WEATHER_DEW_SLICK => (10_900, 9_600, 10_000, 150, false),
        WEATHER_LIGHT_RAIN => (11_500, 10_400, 10_300, 260, false),
        WEATHER_HEAVY_WATERLOGGED => (10_200, 13_600, 11_600, 420, false),
        WEATHER_HUMID_HEAT_33C => (9_800, 10_200, 12_600, 100, true),
        _ => (10_000, 10_000, 10_000, 80, false),
    };

    EnvPhysics {
        weather,
        air_density_bps: air_density,
        turf_skid_bps: turf_skid,
        ground_drag_bps: ground_drag,
        stamina_drain_bps: stamina_drain,
        aerobic_recov_bps: aerobic_recov,
        slip_hazard_bps: slip_hazard,
        requires_cooling_break: cooling,
    }
}

#[derive(Clone, Copy)]
pub struct RefereeProfile {
    pub strictness_bps: u16,   // 3500 (lenient) .. 8500 (whistle-happy)
    pub card_bias_bps: u16,    // 3500 .. 8500
    pub advantage_skill_bps: u16,
    pub var_rigor_bps: u16,
}

pub fn sample_referee(rng: &mut VrfRng) -> RefereeProfile {
    RefereeProfile {
        strictness_bps: (4_200 + rng.range_u32(3_600)) as u16,
        card_bias_bps: (4_300 + rng.range_u32(3_400)) as u16,
        advantage_skill_bps: (6_200 + rng.range_u32(3_200)) as u16,
        var_rigor_bps: (7_000 + rng.range_u32(2_500)) as u16,
    }
}
