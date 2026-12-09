//! # SwarmMesh v1.0 (`swarm_mesh.wasm`)
//!
//! Decentralized Autonomous Drone Swarm Area Search, Cryptographic Unit Identity &
//! Multi-Angle Quorum Classification Halt-Free Subroutine.
//!
//! Powers TWO scenarios on one shared deterministic state machine:
//! - `mode = 0` (`MODE_DISASTER_SAR`): Maritime & Wildfire Disaster Search-and-Rescue
//!   (locating moving survivors/life-rafts while filtering thermal glare & wreckage false signals).
//! - `mode = 1` (`MODE_SCIFI_GRID`): Stylized Sci-Fi Tactical Grid
//!   (sweeping fog-of-war sectors for mobile core beacons while exposing dummy holo-emitters
//!   and screening automated radar turrets via commit-reveal Holo-Decoys).
//!
//! Core Halt-Free Primitives:
//! 1. **BFT Validator vs. Client Role Separation:** Units `0..=2` are persistent perimeter
//!    `RELAY_VALIDATOR` nodes (`3f + 1` consensus backbone), while Units `3..=7` (`SCOUT`,
//!    `INSPECTOR_DECOY`, `SPECIALIST`) operate as authenticated mobile client nodes so unit
//!    attrition never halts subnet block finality.
//! 2. **Bayesian Probability-Diffusion Area Search (`10 x 10` Grid):** Unvisited sectors
//!    accumulate uncertainty (`+10` per round) because contacts move; active Scouts run a
//!    bounded zero-overlap CBBA frontier auction each tick.
//! 3. **Multi-Angle Bearing Quorum (`>= 2` Distinct Quadrants):** Single-angle sightings flag
//!    `PUBLIC_UNVERIFIED` (`1/2 Angles`); a second observation from an orthogonal bearing
//!    quadrant (`NE / NW / SW / SE`) or close-in Inspector pass deterministically classifies
//!    true moving objectives vs. false signals before committing scarce Specialist charges.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::crypto::keccak256_host;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const GRID_W: usize = 10;
pub const GRID_H: usize = 10;
pub const GRID_CELLS: usize = GRID_W * GRID_H; // 100

pub const NUM_UNITS: usize = 8;
pub const NUM_CONTACTS: usize = 7; // 3 true moving objectives + 4 moving false signals/decoys
pub const NUM_TRUE_OBJECTIVES: u8 = 3;
pub const NUM_FALSE_SIGNALS: u8 = 4;
pub const NUM_HAZARDS: usize = 2;
pub const MAX_ROUNDS: u8 = 12;

pub const MAX_LEADERBOARD: usize = 16;
pub const MAX_RECENT_LOGS: usize = 12;

// Scenario modes sharing the exact same HFS core
pub const MODE_DISASTER_SAR: u8 = 0;
pub const MODE_SCIFI_GRID: u8 = 1;

// Mission lifecycle states
pub const STATUS_NONE: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;
pub const STATUS_COMPLETED_PARTIAL: u8 = 2;
pub const STATUS_VICTORY: u8 = 3;
pub const STATUS_QUORUM_HALTED: u8 = 4;

// Swarm unit roles
pub const ROLE_RELAY_VALIDATOR: u8 = 1;
pub const ROLE_SCOUT_SENSOR: u8 = 2;
pub const ROLE_INSPECTOR_DECOY: u8 = 3;
pub const ROLE_SPECIALIST_HEAVY: u8 = 4;

// Unit operational state
pub const UNIT_ACTIVE: u8 = 1;
pub const UNIT_SCREENING_REVEALED: u8 = 2;
pub const UNIT_OFFLINE: u8 = 3;

// Public fog-of-war contact classification
pub const PUBLIC_UNKNOWN: u8 = 0;
pub const PUBLIC_UNVERIFIED: u8 = 1;
pub const PUBLIC_CONFIRMED_OBJECTIVE: u8 = 2;
pub const PUBLIC_FILTERED_FALSE_SIGNAL: u8 = 3;
pub const PUBLIC_RESOLVED: u8 = 4;

// Player / Autonomous step commands
pub const CMD_AUTO_SWARM: u8 = 0;
pub const CMD_FLANK_SECTOR: u8 = 1;
pub const CMD_SCREEN_OR_RELAY: u8 = 2;
pub const CMD_FORCE_DISPATCH: u8 = 3;

// Diagnostic event codes for UI telemetry banner
pub const EVT_MISSION_LAUNCHED: u8 = 1;
pub const EVT_FRONTIER_SWEEP: u8 = 2;
pub const EVT_SIGNAL_DETECTED: u8 = 3;
pub const EVT_QUORUM_CONFIRMED: u8 = 4;
pub const EVT_FALSE_SIGNAL_FILTERED: u8 = 5;
pub const EVT_OBJECTIVE_RESOLVED: u8 = 6;
pub const EVT_WASTED_FALSE_DISPATCH: u8 = 7;
pub const EVT_DECOY_SCREEN_ACTIVE: u8 = 8;
pub const EVT_UNIT_ATTRITION_HANDOFF: u8 = 9;
pub const EVT_MISSION_VICTORY: u8 = 10;

// Unlockable Swarm Architect Badges (`u8` bitmask)
pub const BADGE_FIRST_QUORUM: u8 = 1 << 0;
pub const BADGE_DECOY_FILTER_ACE: u8 = 1 << 1;
pub const BADGE_ZERO_WASTE_VICTORY: u8 = 1 << 2;
pub const BADGE_DUAL_MODE_COMMANDER: u8 = 1 << 3;
pub const BADGE_ATTRITION_RESILIENT: u8 = 1 << 4;
pub const BADGE_RAPID_SWEEP: u8 = 1 << 5;

const KEY_META: &[u8] = b"swm:meta";
const KEY_GLOBAL: &[u8] = b"swm:global";
const KEY_LEADERS: &[u8] = b"swm:leaders";
const KEY_LOGS: &[u8] = b"swm:logs";

pub const EV_MISSION_STARTED: [u8; 32] = event_topic("SwarmMissionStarted(address,uint64,uint64)");
pub const EV_MISSION_STEPPED: [u8; 32] =
    event_topic("SwarmMissionStepped(address,uint64,uint64,uint64)");

const SEL_ID_OWNER: [u8; 4] = selector("owner()");
const SEL_ID_IS_DEVICE: [u8; 4] = selector("isOwnerDevice(address)");
const SEL_ID_IS_AUTH: [u8; 4] = selector("isAuthorized(address)");

#[derive(Clone, Copy)]
pub struct UnitState {
    pub role: u8,
    pub status: u8,
    pub x: u8,
    pub y: u8,
    pub prev_x: u8,
    pub prev_y: u8,
    pub goal_x: u8,
    pub goal_y: u8,
    pub battery: u8,
    pub is_validator: u8,
    pub commit_tag: u16,
}

#[derive(Clone, Copy)]
pub struct ContactState {
    pub is_true_objective: u8, // private truth (never leaked while PUBLIC_UNKNOWN / PUBLIC_UNVERIFIED)
    pub resolved: u8,
    pub public_class: u8,
    pub x: u8,
    pub y: u8,
    pub prev_x: u8,
    pub prev_y: u8,
    pub vx: i8,
    pub vy: i8,
    pub quadrant_mask: u8, // bits 0..3 = NE,NW,SW,SE; bit 4 = close inspector pass
    pub last_seen_round: u8,
}

#[derive(Clone, Copy)]
pub struct HazardZone {
    pub x: u8,
    pub y: u8,
    pub radius: u8,
    pub suppressed_turns: u8,
    pub kind: u8,
}

#[derive(Clone, Copy)]
pub struct MissionState {
    pub status: u8,
    pub mode: u8,
    pub round: u8,
    pub specialist_charges: u8,
    pub confirmed_resolved: u8,
    pub false_filtered: u8,
    pub false_dispatches: u8,
    pub last_event_code: u8,
    pub score: u16,
    pub best_score: u16,
    pub missions_played: u16,
    pub victories_won: u16,
    pub badges_mask: u8,
    pub modes_won_mask: u8,
    pub last_cmd_kind: u8,
    pub last_target_x: u8,
    pub last_target_y: u8,
    pub seed_tag: [u8; 8],
    pub units: [UnitState; NUM_UNITS],
    pub contacts: [ContactState; NUM_CONTACTS],
    pub hazards: [HazardZone; NUM_HAZARDS],
    pub uncertainty: [u8; GRID_CELLS],
}

// Serialized per-identity storage size:
// Header: 30 bytes
// Units: 8 * 12 = 96 bytes
// Contacts: 7 * 11 = 77 bytes
// Hazards: 2 * 5 = 10 bytes
// Grid: 100 bytes
// Total = 313 bytes
const MISSION_STORAGE_BYTES: usize = 313;

impl MissionState {
    pub fn empty() -> Self {
        let zero_unit = UnitState {
            role: ROLE_RELAY_VALIDATOR,
            status: UNIT_OFFLINE,
            x: 0,
            y: 0,
            prev_x: 0,
            prev_y: 0,
            goal_x: 0,
            goal_y: 0,
            battery: 0,
            is_validator: 0,
            commit_tag: 0,
        };
        let zero_contact = ContactState {
            is_true_objective: 0,
            resolved: 0,
            public_class: PUBLIC_UNKNOWN,
            x: 0,
            y: 0,
            prev_x: 0,
            prev_y: 0,
            vx: 0,
            vy: 0,
            quadrant_mask: 0,
            last_seen_round: 0,
        };
        let zero_haz = HazardZone {
            x: 5,
            y: 5,
            radius: 1,
            suppressed_turns: 0,
            kind: 0,
        };
        Self {
            status: STATUS_NONE,
            mode: MODE_DISASTER_SAR,
            round: 0,
            specialist_charges: 3,
            confirmed_resolved: 0,
            false_filtered: 0,
            false_dispatches: 0,
            last_event_code: 0,
            score: 0,
            best_score: 0,
            missions_played: 0,
            victories_won: 0,
            badges_mask: 0,
            modes_won_mask: 0,
            last_cmd_kind: 0,
            last_target_x: 0,
            last_target_y: 0,
            seed_tag: [0u8; 8],
            units: [zero_unit; NUM_UNITS],
            contacts: [zero_contact; NUM_CONTACTS],
            hazards: [zero_haz; NUM_HAZARDS],
            uncertainty: [100u8; GRID_CELLS],
        }
    }

    pub fn init_mission(&mut self, mode: u8, entropy: &[u8; 32]) {
        let clean_mode = if mode == MODE_SCIFI_GRID {
            MODE_SCIFI_GRID
        } else {
            MODE_DISASTER_SAR
        };
        self.status = STATUS_ACTIVE;
        self.mode = clean_mode;
        self.round = 0;
        self.specialist_charges = 3;
        self.confirmed_resolved = 0;
        self.false_filtered = 0;
        self.false_dispatches = 0;
        self.last_event_code = EVT_MISSION_LAUNCHED;
        self.score = 0;
        self.missions_played = self.missions_played.saturating_add(1);
        self.last_cmd_kind = CMD_AUTO_SWARM;
        self.last_target_x = 5;
        self.last_target_y = 5;
        self.seed_tag.copy_from_slice(&entropy[0..8]);

        // Initialize 10x10 Bayesian uncertainty heatmap to 92 (unexplored)
        let mut idx = 0usize;
        while idx < GRID_CELLS {
            self.uncertainty[idx] = 92;
            idx += 1;
        }

        // Spawn 8 heterogeneous units:
        //  - 0..=2: Persistent BFT Validator Relays on safe perimeter ring
        //  - 3..=4: High-speed Wide-Area Scouts
        //  - 5..=6: Multi-Angle Inspectors / Commit-Reveal Holo-Decoys
        //  - 7:     Heavy Aid-Drop / Action Specialist (3 charges)
        let starts: [(u8, u8, u8, u8); NUM_UNITS] = [
            (ROLE_RELAY_VALIDATOR, 1, 0, 4),
            (ROLE_RELAY_VALIDATOR, 1, 4, 0),
            (ROLE_RELAY_VALIDATOR, 1, 9, 4),
            (ROLE_SCOUT_SENSOR, 0, 1, 2),
            (ROLE_SCOUT_SENSOR, 0, 8, 2),
            (ROLE_INSPECTOR_DECOY, 0, 2, 7),
            (ROLE_INSPECTOR_DECOY, 0, 7, 7),
            (ROLE_SPECIALIST_HEAVY, 0, 4, 9),
        ];

        let mut u = 0usize;
        while u < NUM_UNITS {
            let (role, is_val, sx, sy) = starts[u];
            // Deterministic commit-reveal blip tag derived from entropy + slot + role
            let hi = entropy[(u * 3) % 32] ^ role.wrapping_mul(37);
            let lo = entropy[(u * 3 + 11) % 32] ^ (u as u8).wrapping_mul(53);
            let tag = u16::from_be_bytes([hi, lo]);
            self.units[u] = UnitState {
                role,
                status: UNIT_ACTIVE,
                x: sx,
                y: sy,
                prev_x: sx,
                prev_y: sy,
                goal_x: sx,
                goal_y: sy,
                battery: 100,
                is_validator: is_val,
                commit_tag: tag,
            };
            clear_uncertainty_around(&mut self.uncertainty, sx, sy, if role == ROLE_SCOUT_SENSOR { 1 } else { 0 });
            u += 1;
        }

        // Deterministically place 7 moving contacts across distinct interior cells:
        // Contacts 0..=2 = True moving objectives; Contacts 3..=6 = False signals / dummy decoys
        let base_anchors: [(u8, u8); NUM_CONTACTS] = [
            (3, 3),
            (6, 5),
            (4, 7),
            (2, 5),
            (7, 3),
            (5, 2),
            (6, 8),
        ];
        let mut used = [false; GRID_CELLS];
        let mut c = 0usize;
        while c < NUM_CONTACTS {
            let e0 = entropy[(c * 4 + 1) % 32];
            let e1 = entropy[(c * 4 + 2) % 32];
            let dx = ((e0 % 3) as i16) - 1;
            let dy = ((e1 % 3) as i16) - 1;
            let mut cx = clamp_coord((base_anchors[c].0 as i16) + dx);
            let mut cy = clamp_coord((base_anchors[c].1 as i16) + dy);
            // Keep interior 1..=8 so moving contacts aren't pinned in corners on turn 0
            if cx == 0 {
                cx = 1;
            } else if cx == 9 {
                cx = 8;
            }
            if cy == 0 {
                cy = 1;
            } else if cy == 9 {
                cy = 8;
            }
            // Ensure no two contacts start on the exact same cell
            let mut guard = 0usize;
            while used[(cy as usize) * GRID_W + (cx as usize)] && guard < 16 {
                cx = ((cx - 1 + 3) % 8) + 1;
                if guard % 2 == 1 {
                    cy = ((cy - 1 + 1) % 8) + 1;
                }
                guard += 1;
            }
            used[(cy as usize) * GRID_W + (cx as usize)] = true;

            let vx: i8 = if (e0 & 1) == 0 { 1 } else { -1 };
            let vy: i8 = if (e1 & 2) == 0 {
                if (c & 1) == 0 { 0 } else { 1 }
            } else {
                -1
            };
            self.contacts[c] = ContactState {
                is_true_objective: if c < (NUM_TRUE_OBJECTIVES as usize) { 1 } else { 0 },
                resolved: 0,
                public_class: PUBLIC_UNKNOWN,
                x: cx,
                y: cy,
                prev_x: cx,
                prev_y: cy,
                vx,
                vy,
                quadrant_mask: 0,
                last_seen_round: 0,
            };
            c += 1;
        }

        // Place 2 hazard / automated radar interceptor zones
        let h0x = 2 + (entropy[19] % 3);
        let h0y = 4 + (entropy[20] % 3);
        let h1x = 6 + (entropy[21] % 3);
        let h1y = 3 + (entropy[22] % 4);
        self.hazards[0] = HazardZone {
            x: h0x.min(8),
            y: h0y.min(8),
            radius: 1,
            suppressed_turns: 0,
            kind: clean_mode,
        };
        self.hazards[1] = HazardZone {
            x: h1x.min(8),
            y: h1y.min(8),
            radius: 1,
            suppressed_turns: 0,
            kind: clean_mode,
        };

        // Run initial passive sensor check from spawn positions
        let _ = fuse_swarm_sensors(self);
    }

    pub fn to_bytes(&self) -> [u8; MISSION_STORAGE_BYTES] {
        let mut b = [0u8; MISSION_STORAGE_BYTES];
        b[0] = self.status;
        b[1] = self.mode;
        b[2] = self.round;
        b[3] = self.specialist_charges;
        b[4] = self.confirmed_resolved;
        b[5] = self.false_filtered;
        b[6] = self.false_dispatches;
        b[7] = self.last_event_code;
        b[8..10].copy_from_slice(&self.score.to_be_bytes());
        b[10..12].copy_from_slice(&self.best_score.to_be_bytes());
        b[12..14].copy_from_slice(&self.missions_played.to_be_bytes());
        b[14..16].copy_from_slice(&self.victories_won.to_be_bytes());
        b[16] = self.badges_mask;
        b[17] = self.modes_won_mask;
        b[18] = self.last_cmd_kind;
        b[19] = self.last_target_x;
        b[20] = self.last_target_y;
        b[22..30].copy_from_slice(&self.seed_tag);

        let mut pos = 30usize;
        let mut u = 0usize;
        while u < NUM_UNITS {
            let un = &self.units[u];
            b[pos] = un.role;
            b[pos + 1] = un.status;
            b[pos + 2] = un.x;
            b[pos + 3] = un.y;
            b[pos + 4] = un.prev_x;
            b[pos + 5] = un.prev_y;
            b[pos + 6] = un.goal_x;
            b[pos + 7] = un.goal_y;
            b[pos + 8] = un.battery;
            b[pos + 9] = un.is_validator;
            b[pos + 10..pos + 12].copy_from_slice(&un.commit_tag.to_be_bytes());
            pos += 12;
            u += 1;
        }

        let mut c = 0usize;
        while c < NUM_CONTACTS {
            let ct = &self.contacts[c];
            b[pos] = ct.is_true_objective;
            b[pos + 1] = ct.resolved;
            b[pos + 2] = ct.public_class;
            b[pos + 3] = ct.x;
            b[pos + 4] = ct.y;
            b[pos + 5] = ct.prev_x;
            b[pos + 6] = ct.prev_y;
            b[pos + 7] = ct.vx as u8;
            b[pos + 8] = ct.vy as u8;
            b[pos + 9] = ct.quadrant_mask;
            b[pos + 10] = ct.last_seen_round;
            pos += 11;
            c += 1;
        }

        let mut h = 0usize;
        while h < NUM_HAZARDS {
            let hz = &self.hazards[h];
            b[pos] = hz.x;
            b[pos + 1] = hz.y;
            b[pos + 2] = hz.radius;
            b[pos + 3] = hz.suppressed_turns;
            b[pos + 4] = hz.kind;
            pos += 5;
            h += 1;
        }

        b[pos..pos + GRID_CELLS].copy_from_slice(&self.uncertainty);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < MISSION_STORAGE_BYTES {
            return None;
        }
        let mut st = Self::empty();
        st.status = b[0];
        st.mode = b[1];
        st.round = b[2];
        st.specialist_charges = b[3];
        st.confirmed_resolved = b[4];
        st.false_filtered = b[5];
        st.false_dispatches = b[6];
        st.last_event_code = b[7];
        st.score = u16::from_be_bytes([b[8], b[9]]);
        st.best_score = u16::from_be_bytes([b[10], b[11]]);
        st.missions_played = u16::from_be_bytes([b[12], b[13]]);
        st.victories_won = u16::from_be_bytes([b[14], b[15]]);
        st.badges_mask = b[16];
        st.modes_won_mask = b[17];
        st.last_cmd_kind = b[18];
        st.last_target_x = b[19];
        st.last_target_y = b[20];
        st.seed_tag.copy_from_slice(&b[22..30]);

        let mut pos = 30usize;
        let mut u = 0usize;
        while u < NUM_UNITS {
            st.units[u] = UnitState {
                role: b[pos],
                status: b[pos + 1],
                x: b[pos + 2],
                y: b[pos + 3],
                prev_x: b[pos + 4],
                prev_y: b[pos + 5],
                goal_x: b[pos + 6],
                goal_y: b[pos + 7],
                battery: b[pos + 8],
                is_validator: b[pos + 9],
                commit_tag: u16::from_be_bytes([b[pos + 10], b[pos + 11]]),
            };
            pos += 12;
            u += 1;
        }

        let mut c = 0usize;
        while c < NUM_CONTACTS {
            st.contacts[c] = ContactState {
                is_true_objective: b[pos],
                resolved: b[pos + 1],
                public_class: b[pos + 2],
                x: b[pos + 3],
                y: b[pos + 4],
                prev_x: b[pos + 5],
                prev_y: b[pos + 6],
                vx: b[pos + 7] as i8,
                vy: b[pos + 8] as i8,
                quadrant_mask: b[pos + 9],
                last_seen_round: b[pos + 10],
            };
            pos += 11;
            c += 1;
        }

        let mut h = 0usize;
        while h < NUM_HAZARDS {
            st.hazards[h] = HazardZone {
                x: b[pos],
                y: b[pos + 1],
                radius: b[pos + 2],
                suppressed_turns: b[pos + 3],
                kind: b[pos + 4],
            };
            pos += 5;
            h += 1;
        }

        st.uncertainty.copy_from_slice(&b[pos..pos + GRID_CELLS]);
        Some(st)
    }

    pub fn validators_alive(&self) -> u8 {
        let mut n = 0u8;
        let mut i = 0usize;
        while i < NUM_UNITS {
            if self.units[i].is_validator == 1 && self.units[i].status != UNIT_OFFLINE {
                n += 1;
            }
            i += 1;
        }
        n
    }

    pub fn clients_alive(&self) -> u8 {
        let mut n = 0u8;
        let mut i = 0usize;
        while i < NUM_UNITS {
            if self.units[i].is_validator == 0 && self.units[i].status != UNIT_OFFLINE {
                n += 1;
            }
            i += 1;
        }
        n
    }

    pub fn area_coverage_pct(&self) -> u8 {
        let mut sum_unc = 0u32;
        let mut i = 0usize;
        while i < GRID_CELLS {
            sum_unc += self.uncertainty[i] as u32;
            i += 1;
        }
        let avg_unc = (sum_unc / (GRID_CELLS as u32)).min(100) as u8;
        100u8.saturating_sub(avg_unc)
    }
}

#[inline]
fn clamp_coord(v: i16) -> u8 {
    if v < 0 {
        0
    } else if v >= (GRID_W as i16) {
        (GRID_W - 1) as u8
    } else {
        v as u8
    }
}

#[inline]
fn abs_diff(a: u8, b: u8) -> u8 {
    if a >= b { a - b } else { b - a }
}

#[inline]
fn manhattan(x1: u8, y1: u8, x2: u8, y2: u8) -> u8 {
    abs_diff(x1, x2).saturating_add(abs_diff(y1, y2))
}

#[inline]
fn chebyshev(x1: u8, y1: u8, x2: u8, y2: u8) -> u8 {
    let dx = abs_diff(x1, x2);
    let dy = abs_diff(y1, y2);
    if dx >= dy { dx } else { dy }
}

fn clear_uncertainty_around(grid: &mut [u8; GRID_CELLS], cx: u8, cy: u8, radius: u8) {
    let mut y = 0u8;
    while y < (GRID_H as u8) {
        let mut x = 0u8;
        while x < (GRID_W as u8) {
            let d = chebyshev(cx, cy, x, y);
            if d <= radius {
                let idx = (y as usize) * GRID_W + (x as usize);
                if d == 0 {
                    grid[idx] = 0;
                } else if d == 1 {
                    grid[idx] = grid[idx].min(6);
                } else {
                    grid[idx] = grid[idx].min(18);
                }
            }
            x += 1;
        }
        y += 1;
    }
}

fn step_unit_toward(u: &mut UnitState, tx: u8, ty: u8, max_steps: u8) {
    u.goal_x = tx;
    u.goal_y = ty;
    let mut rem = max_steps;
    while rem > 0 && (u.x != tx || u.y != ty) {
        let dx = abs_diff(u.x, tx);
        let dy = abs_diff(u.y, ty);
        if dx >= dy && u.x != tx {
            if tx > u.x {
                u.x += 1;
            } else {
                u.x -= 1;
            }
        } else if u.y != ty {
            if ty > u.y {
                u.y += 1;
            } else {
                u.y -= 1;
            }
        }
        rem -= 1;
    }
}

#[inline]
fn bearing_quadrant_bit(ux: u8, uy: u8, cx: u8, cy: u8) -> u8 {
    // 4 geometric bearing quadrants relative to contact (cx, cy):
    // bit 0: ux >= cx && uy <= cy (NE)
    // bit 1: ux <  cx && uy <= cy (NW)
    // bit 2: ux <  cx && uy >  cy (SW)
    // bit 3: ux >= cx && uy >  cy (SE)
    if ux >= cx && uy <= cy {
        1 << 0
    } else if ux < cx && uy <= cy {
        1 << 1
    } else if ux < cx && uy > cy {
        1 << 2
    } else {
        1 << 3
    }
}

/// Multi-agent sensor fusion & multi-angle quorum classification (`>= 2` distinct quadrants/modalities).
fn fuse_swarm_sensors(st: &mut MissionState) -> (u8, u8, u8) {
    let mut newly_detected = 0u8;
    let mut newly_confirmed = 0u8;
    let mut newly_filtered = 0u8;

    let mut c = 0usize;
    while c < NUM_CONTACTS {
        if st.contacts[c].resolved == 1 || st.contacts[c].public_class == PUBLIC_FILTERED_FALSE_SIGNAL {
            c += 1;
            continue;
        }

        let cx = st.contacts[c].x;
        let cy = st.contacts[c].y;
        let prev_class = st.contacts[c].public_class;
        let mut mask = st.contacts[c].quadrant_mask;

        let mut u = 0usize;
        while u < NUM_UNITS {
            let un = &st.units[u];
            if un.status != UNIT_OFFLINE {
                let scan_r = match un.role {
                    ROLE_SCOUT_SENSOR => 2,
                    ROLE_INSPECTOR_DECOY => 2,
                    ROLE_RELAY_VALIDATOR => 1,
                    _ => 1,
                };
                let dist_cheb = chebyshev(un.x, un.y, cx, cy);
                if dist_cheb <= scan_r {
                    mask |= bearing_quadrant_bit(un.x, un.y, cx, cy);
                    // Close-in Inspector pass (Manhattan <= 1) adds dedicated orthogonal modality bit 4!
                    if un.role == ROLE_INSPECTOR_DECOY && manhattan(un.x, un.y, cx, cy) <= 1 {
                        mask |= 1 << 4;
                    }
                    st.contacts[c].last_seen_round = st.round;
                }
            }
            u += 1;
        }

        st.contacts[c].quadrant_mask = mask;
        let angles = mask.count_ones();
        if angles >= 2 {
            if st.contacts[c].is_true_objective == 1 {
                if prev_class != PUBLIC_CONFIRMED_OBJECTIVE {
                    st.contacts[c].public_class = PUBLIC_CONFIRMED_OBJECTIVE;
                    st.score = st.score.saturating_add(110);
                    st.badges_mask |= BADGE_FIRST_QUORUM;
                    newly_confirmed += 1;
                }
            } else if prev_class != PUBLIC_FILTERED_FALSE_SIGNAL {
                st.contacts[c].public_class = PUBLIC_FILTERED_FALSE_SIGNAL;
                st.false_filtered = st.false_filtered.saturating_add(1);
                st.score = st.score.saturating_add(85);
                if st.false_filtered >= 3 {
                    st.badges_mask |= BADGE_DECOY_FILTER_ACE;
                }
                newly_filtered += 1;
            }
        } else if angles == 1 && prev_class == PUBLIC_UNKNOWN {
            st.contacts[c].public_class = PUBLIC_UNVERIFIED;
            st.score = st.score.saturating_add(25);
            newly_detected += 1;
        }

        c += 1;
    }

    (newly_detected, newly_confirmed, newly_filtered)
}

/// Core 1-round Halt-Free Autonomous Swarm Step + Tactical Override execution.
pub fn step_swarm_mission(
    st: &mut MissionState,
    cmd_kind: u8,
    target_idx: u8,
    target_x: u8,
    target_y: u8,
    round_salt: u8,
) -> Result<(), i32> {
    if st.status != STATUS_ACTIVE {
        return Err(-15);
    }

    let clean_tx = target_x.min((GRID_W - 1) as u8);
    let clean_ty = target_y.min((GRID_H - 1) as u8);
    st.round = st.round.saturating_add(1);
    st.last_cmd_kind = cmd_kind;
    st.last_target_x = clean_tx;
    st.last_target_y = clean_ty;

    // 0. Snapshot previous unit & contact positions for smooth 60-FPS trajectory rendering
    let mut u = 0usize;
    while u < NUM_UNITS {
        st.units[u].prev_x = st.units[u].x;
        st.units[u].prev_y = st.units[u].y;
        if st.units[u].status == UNIT_SCREENING_REVEALED {
            st.units[u].status = UNIT_ACTIVE;
        }
        u += 1;
    }
    let mut c = 0usize;
    while c < NUM_CONTACTS {
        st.contacts[c].prev_x = st.contacts[c].x;
        st.contacts[c].prev_y = st.contacts[c].y;
        c += 1;
    }

    // 1. Probability Diffusion: unvisited cells gain uncertainty (+10) because contacts move!
    let mut cell = 0usize;
    while cell < GRID_CELLS {
        st.uncertainty[cell] = st.uncertainty[cell].saturating_add(10).min(100);
        cell += 1;
    }
    let mut h = 0usize;
    while h < NUM_HAZARDS {
        if st.hazards[h].suppressed_turns > 0 {
            st.hazards[h].suppressed_turns -= 1;
        }
        h += 1;
    }

    // 2. Move unresolved ground/surface contacts deterministically (drifting rafts / mobile beacons & decoys)
    c = 0;
    while c < NUM_CONTACTS {
        if st.contacts[c].resolved == 0 {
            let jitter = (round_salt.wrapping_add((c as u8).wrapping_mul(29))).wrapping_add(st.round * 13);
            if (jitter & 3) == 0 {
                // Gentle drift turn
                let tmp = st.contacts[c].vx;
                st.contacts[c].vx = st.contacts[c].vy;
                st.contacts[c].vy = -tmp;
                if st.contacts[c].vx == 0 && st.contacts[c].vy == 0 {
                    st.contacts[c].vx = 1;
                }
            }
            let mut nx = (st.contacts[c].x as i16) + (st.contacts[c].vx as i16);
            let mut ny = (st.contacts[c].y as i16) + (st.contacts[c].vy as i16);
            if nx < 1 {
                nx = 1;
                st.contacts[c].vx = 1;
            } else if nx > 8 {
                nx = 8;
                st.contacts[c].vx = -1;
            }
            if ny < 1 {
                ny = 1;
                st.contacts[c].vy = 1;
            } else if ny > 8 {
                ny = 8;
                st.contacts[c].vy = -1;
            }
            st.contacts[c].x = nx as u8;
            st.contacts[c].y = ny as u8;
        }
        c += 1;
    }

    let mut forced_unit: usize = 99;
    let mut event_priority: u8 = EVT_FRONTIER_SWEEP;

    // 3. Apply explicit player Tactical Overrides if selected
    if cmd_kind == CMD_FLANK_SECTOR {
        // Pick requested Scout/Inspector or nearest active Scout/Inspector
        let mut pick = (target_idx as usize).min(NUM_UNITS - 1);
        if st.units[pick].status == UNIT_OFFLINE || st.units[pick].is_validator == 1 || pick == 7 {
            let mut best_d = 255u8;
            let mut k = 3usize;
            while k <= 6 {
                if st.units[k].status != UNIT_OFFLINE {
                    let d = manhattan(st.units[k].x, st.units[k].y, clean_tx, clean_ty);
                    if d < best_d {
                        best_d = d;
                        pick = k;
                    }
                }
                k += 1;
            }
        }
        if st.units[pick].status != UNIT_OFFLINE {
            step_unit_toward(&mut st.units[pick], clean_tx, clean_ty, 4);
            st.units[pick].battery = st.units[pick].battery.saturating_sub(4);
            clear_uncertainty_around(
                &mut st.uncertainty,
                st.units[pick].x,
                st.units[pick].y,
                if st.units[pick].role == ROLE_SCOUT_SENSOR { 2 } else { 1 },
            );
            forced_unit = pick;
        }
    } else if cmd_kind == CMD_SCREEN_OR_RELAY {
        // Holo-Decoy Screen (Sci-Fi) / Emergency Mesh Relay Pulse (SAR) at (clean_tx, clean_ty)
        let mut best_decoy = 5usize;
        if st.units[5].status == UNIT_OFFLINE && st.units[6].status != UNIT_OFFLINE {
            best_decoy = 6;
        } else if st.units[6].status != UNIT_OFFLINE
            && manhattan(st.units[6].x, st.units[6].y, clean_tx, clean_ty)
                < manhattan(st.units[5].x, st.units[5].y, clean_tx, clean_ty)
        {
            best_decoy = 6;
        }
        if st.units[best_decoy].status != UNIT_OFFLINE {
            step_unit_toward(&mut st.units[best_decoy], clean_tx, clean_ty, 4);
            st.units[best_decoy].status = UNIT_SCREENING_REVEALED;
            clear_uncertainty_around(&mut st.uncertainty, st.units[best_decoy].x, st.units[best_decoy].y, 2);
            forced_unit = best_decoy;
        }
        // Suppress nearby hazards for 3 rounds & boost nearby unit batteries (+18%)
        h = 0;
        while h < NUM_HAZARDS {
            if manhattan(st.hazards[h].x, st.hazards[h].y, clean_tx, clean_ty) <= 3 {
                st.hazards[h].suppressed_turns = 3;
            }
            h += 1;
        }
        u = 0;
        while u < NUM_UNITS {
            if st.units[u].status != UNIT_OFFLINE
                && manhattan(st.units[u].x, st.units[u].y, clean_tx, clean_ty) <= 3
            {
                st.units[u].battery = (st.units[u].battery.saturating_add(18)).min(100);
            }
            u += 1;
        }
        st.score = st.score.saturating_add(45);
        event_priority = EVT_DECOY_SCREEN_ACTIVE;
    } else if cmd_kind == CMD_FORCE_DISPATCH {
        let c_idx = (target_idx as usize).min(NUM_CONTACTS - 1);
        if st.units[7].status != UNIT_OFFLINE
            && st.specialist_charges > 0
            && st.contacts[c_idx].resolved == 0
            && st.contacts[c_idx].public_class != PUBLIC_UNKNOWN
        {
            let tx = st.contacts[c_idx].x;
            let ty = st.contacts[c_idx].y;
            step_unit_toward(&mut st.units[7], tx, ty, 6);
            st.units[7].x = tx;
            st.units[7].y = ty;
            st.specialist_charges -= 1;
            forced_unit = 7;

            if st.contacts[c_idx].is_true_objective == 1 {
                st.contacts[c_idx].resolved = 1;
                st.contacts[c_idx].public_class = PUBLIC_RESOLVED;
                st.confirmed_resolved = st.confirmed_resolved.saturating_add(1);
                st.score = st.score.saturating_add(240);
                event_priority = EVT_OBJECTIVE_RESOLVED;
            } else {
                st.contacts[c_idx].public_class = PUBLIC_FILTERED_FALSE_SIGNAL;
                st.false_filtered = st.false_filtered.saturating_add(1);
                st.false_dispatches = st.false_dispatches.saturating_add(1);
                event_priority = EVT_WASTED_FALSE_DISPATCH;
            }
        }
    }

    // 4. Autonomous CBBA Zero-Overlap Frontier Auction for remaining Scouts & Inspectors (`3..=6`)
    let mut claimed = [[255u8; 2]; 4];
    let mut claim_cnt = 0usize;

    u = 3;
    while u <= 6 {
        if u == forced_unit || st.units[u].status == UNIT_OFFLINE {
            u += 1;
            continue;
        }

        // In Sci-Fi mode, if an unsuppressed hazard turret is near a confirmed target, an Inspector screens it!
        let mut assigned = false;
        if st.mode == MODE_SCIFI_GRID && st.units[u].role == ROLE_INSPECTOR_DECOY {
            h = 0;
            while h < NUM_HAZARDS {
                if st.hazards[h].suppressed_turns == 0
                    && manhattan(st.units[u].x, st.units[u].y, st.hazards[h].x, st.hazards[h].y) <= 3
                {
                    let hx = st.hazards[h].x;
                    let hy = st.hazards[h].y;
                    step_unit_toward(&mut st.units[u], hx, hy, 3);
                    if manhattan(st.units[u].x, st.units[u].y, hx, hy) <= 1 {
                        st.units[u].status = UNIT_SCREENING_REVEALED;
                        st.hazards[h].suppressed_turns = 2;
                        st.score = st.score.saturating_add(35);
                        if event_priority == EVT_FRONTIER_SWEEP {
                            event_priority = EVT_DECOY_SCREEN_ACTIVE;
                        }
                    }
                    clear_uncertainty_around(&mut st.uncertainty, st.units[u].x, st.units[u].y, 1);
                    claimed[claim_cnt] = [hx, hy];
                    claim_cnt += 1;
                    assigned = true;
                    break;
                }
                h += 1;
            }
        }

        if !assigned {
            // Priority A: Flank any `PUBLIC_UNVERIFIED` (1/2 angle) contact from an UNSEEN bearing quadrant!
            let mut best_score: i32 = -99_999;
            let mut best_x = st.units[u].x;
            let mut best_y = st.units[u].y;

            let mut gy = 0u8;
            while gy < (GRID_H as u8) {
                let mut gx = 0u8;
                while gx < (GRID_W as u8) {
                    // Sum 3x3 local uncertainty neighborhood
                    let mut local_unc: i32 = 0;
                    let mut ny_off: i8 = -1;
                    while ny_off <= 1 {
                        let mut nx_off: i8 = -1;
                        while nx_off <= 1 {
                            let sx = (gx as i16) + (nx_off as i16);
                            let sy = (gy as i16) + (ny_off as i16);
                            if sx >= 0 && sx < (GRID_W as i16) && sy >= 0 && sy < (GRID_H as i16) {
                                local_unc += st.uncertainty[(sy as usize) * GRID_W + (sx as usize)] as i32;
                            }
                            nx_off += 1;
                        }
                        ny_off += 1;
                    }

                    // Huge bonus if (gx, gy) gives a NEW bearing quadrant on an UNVERIFIED contact!
                    let mut flank_bonus: i32 = 0;
                    let mut ci = 0usize;
                    while ci < NUM_CONTACTS {
                        if st.contacts[ci].resolved == 0 && st.contacts[ci].public_class == PUBLIC_UNVERIFIED {
                            let cx = st.contacts[ci].x;
                            let cy = st.contacts[ci].y;
                            if chebyshev(gx, gy, cx, cy) <= 1 {
                                let qbit = bearing_quadrant_bit(gx, gy, cx, cy);
                                if (st.contacts[ci].quadrant_mask & qbit) == 0 {
                                    flank_bonus += 950;
                                } else if st.units[u].role == ROLE_INSPECTOR_DECOY
                                    && manhattan(gx, gy, cx, cy) <= 1
                                    && (st.contacts[ci].quadrant_mask & (1 << 4)) == 0
                                {
                                    flank_bonus += 900;
                                }
                            }
                        }
                        ci += 1;
                    }

                    // Zero-overlap teammate deconfliction penalty
                    let mut overlap_pen: i32 = 0;
                    let mut k = 0usize;
                    while k < claim_cnt {
                        let cd = chebyshev(gx, gy, claimed[k][0], claimed[k][1]);
                        if cd <= 2 {
                            overlap_pen += (3 - (cd as i32)) * 280;
                        }
                        k += 1;
                    }

                    let dist_cost = (manhattan(st.units[u].x, st.units[u].y, gx, gy) as i32) * 26;
                    let cand = local_unc + flank_bonus - overlap_pen - dist_cost;
                    if cand > best_score {
                        best_score = cand;
                        best_x = gx;
                        best_y = gy;
                    }
                    gx += 1;
                }
                gy += 1;
            }

            step_unit_toward(&mut st.units[u], best_x, best_y, 3);
            st.units[u].battery = st.units[u].battery.saturating_sub(3);
            let rad = if st.units[u].role == ROLE_SCOUT_SENSOR { 2 } else { 1 };
            clear_uncertainty_around(&mut st.uncertainty, st.units[u].x, st.units[u].y, rad);
            if claim_cnt < 4 {
                claimed[claim_cnt] = [best_x, best_y];
                claim_cnt += 1;
            }
        }
        u += 1;
    }

    // 5. Persistent Relay Validators (`0..=2`) patrol safe perimeter ring to preserve BFT finality
    let relay_waypoints: [(u8, u8); 3] = [
        (0, ((st.round * 2 + 3) % 8) + 1),
        (((st.round * 2 + 3) % 8) + 1, 0),
        (9, ((9u8.saturating_sub((st.round * 2) % 8)).max(1)).min(8)),
    ];
    let mut r = 0usize;
    while r < 3 {
        if st.units[r].status != UNIT_OFFLINE {
            step_unit_toward(&mut st.units[r], relay_waypoints[r].0, relay_waypoints[r].1, 1);
            clear_uncertainty_around(&mut st.uncertainty, st.units[r].x, st.units[r].y, 1);
        }
        r += 1;
    }

    // 6. Execute Multi-Angle Quorum Sensor Fusion across all new positions!
    let (det_cnt, conf_cnt, filt_cnt) = fuse_swarm_sensors(st);
    if filt_cnt > 0 && event_priority == EVT_FRONTIER_SWEEP {
        event_priority = EVT_FALSE_SIGNAL_FILTERED;
    }
    if conf_cnt > 0 && event_priority != EVT_OBJECTIVE_RESOLVED && event_priority != EVT_WASTED_FALSE_DISPATCH {
        event_priority = EVT_QUORUM_CONFIRMED;
    } else if det_cnt > 0 && event_priority == EVT_FRONTIER_SWEEP {
        event_priority = EVT_SIGNAL_DETECTED;
    }

    // 7. Autonomous Specialist Dispatch: if `Unit 7` was not manually overridden and a
    //    `PUBLIC_CONFIRMED_OBJECTIVE` exists, sprint toward & resolve the nearest confirmed objective!
    if forced_unit != 7 && st.units[7].status != UNIT_OFFLINE && st.specialist_charges > 0 {
        let mut best_c: usize = 99;
        let mut best_d: u8 = 255;
        c = 0;
        while c < NUM_CONTACTS {
            if st.contacts[c].resolved == 0 && st.contacts[c].public_class == PUBLIC_CONFIRMED_OBJECTIVE {
                let d = manhattan(st.units[7].x, st.units[7].y, st.contacts[c].x, st.contacts[c].y);
                if d < best_d {
                    best_d = d;
                    best_c = c;
                }
            }
            c += 1;
        }

        if best_c < NUM_CONTACTS {
            let tx = st.contacts[best_c].x;
            let ty = st.contacts[best_c].y;
            step_unit_toward(&mut st.units[7], tx, ty, 5);
            st.units[7].battery = st.units[7].battery.saturating_sub(4);
            if manhattan(st.units[7].x, st.units[7].y, tx, ty) <= 1 {
                st.units[7].x = tx;
                st.units[7].y = ty;
                st.specialist_charges -= 1;
                st.contacts[best_c].resolved = 1;
                st.contacts[best_c].public_class = PUBLIC_RESOLVED;
                st.confirmed_resolved = st.confirmed_resolved.saturating_add(1);
                st.score = st.score.saturating_add(250);
                event_priority = EVT_OBJECTIVE_RESOLVED;
            }
        } else {
            // Stage Specialist near arena center-south ready to pounce once Scouts confirm quorum
            step_unit_toward(&mut st.units[7], 4, 5, 2);
        }
    }

    // 8. Hazard / Unscreened Turret Attrition Check (only non-validator mobile units enter interior hazards;
    //    perimeter Relay Validators remain safe so BFT block finality never halts!)
    let mut had_attrition = false;
    h = 0;
    while h < NUM_HAZARDS {
        if st.hazards[h].suppressed_turns == 0 {
            u = 3;
            while u <= 6 {
                if st.units[u].status == UNIT_ACTIVE
                    && chebyshev(st.units[u].x, st.units[u].y, st.hazards[h].x, st.hazards[h].y)
                        <= st.hazards[h].radius
                {
                    st.units[u].battery = st.units[u].battery.saturating_sub(28);
                    if st.units[u].battery == 0 {
                        st.units[u].status = UNIT_OFFLINE;
                        had_attrition = true;
                    }
                }
                u += 1;
            }
        }
        h += 1;
    }
    if had_attrition && event_priority == EVT_FRONTIER_SWEEP {
        event_priority = EVT_UNIT_ATTRITION_HANDOFF;
    }

    // 9. Evaluate Victory / Quorum / Round Limit Termination
    if st.validators_alive() < 2 {
        st.status = STATUS_QUORUM_HALTED;
    } else if st.confirmed_resolved >= NUM_TRUE_OBJECTIVES {
        st.status = STATUS_VICTORY;
        event_priority = EVT_MISSION_VICTORY;
        let speed_bonus = ((MAX_ROUNDS.saturating_sub(st.round)) as u16) * 45;
        let charge_bonus = (st.specialist_charges as u16) * 60;
        let cov_bonus = st.area_coverage_pct() as u16;
        st.score = st
            .score
            .saturating_add(300)
            .saturating_add(speed_bonus)
            .saturating_add(charge_bonus)
            .saturating_add(cov_bonus);
        st.victories_won = st.victories_won.saturating_add(1);
        st.modes_won_mask |= 1 << (st.mode & 1);
        if st.false_dispatches == 0 {
            st.badges_mask |= BADGE_ZERO_WASTE_VICTORY;
        }
        if st.modes_won_mask == 0b11 {
            st.badges_mask |= BADGE_DUAL_MODE_COMMANDER;
        }
        if st.clients_alive() < 5 {
            st.badges_mask |= BADGE_ATTRITION_RESILIENT;
        }
        if st.round <= 6 {
            st.badges_mask |= BADGE_RAPID_SWEEP;
        }
    } else if st.round >= MAX_ROUNDS || st.specialist_charges == 0 {
        st.status = STATUS_COMPLETED_PARTIAL;
        st.score = st.score.saturating_add(st.area_coverage_pct() as u16);
    }

    if st.score > st.best_score {
        st.best_score = st.score;
    }
    st.last_event_code = event_priority;
    Ok(())
}

// ---------------------------------------------------------------------------
// Storage Helpers
// ---------------------------------------------------------------------------

fn mission_key(identity: &[u8; 20]) -> [u8; 28] {
    let mut k = [0u8; 28];
    k[0..8].copy_from_slice(b"swm:mis:");
    k[8..28].copy_from_slice(identity);
    k
}

fn load_mission(identity: &[u8; 20]) -> MissionState {
    let key = mission_key(identity);
    let mut buf = [0u8; MISSION_STORAGE_BYTES];
    let n = storage::get_into(&key, &mut buf).unwrap_or(0);
    if n >= MISSION_STORAGE_BYTES {
        MissionState::from_bytes(&buf).unwrap_or_else(MissionState::empty)
    } else {
        MissionState::empty()
    }
}

fn save_mission(identity: &[u8; 20], st: &MissionState) {
    let key = mission_key(identity);
    let raw = st.to_bytes();
    storage::set(&key, &raw);
}

fn load_global_counters() -> (u32, u32, u32, u32) {
    let mut b = [0u8; 16];
    let n = storage::get_into(KEY_GLOBAL, &mut b).unwrap_or(0);
    if n >= 16 {
        (
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        )
    } else {
        (0, 0, 0, 0)
    }
}

fn save_global_counters(missions: u32, rescues: u32, filtered: u32, victories: u32) {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&missions.to_be_bytes());
    b[4..8].copy_from_slice(&rescues.to_be_bytes());
    b[8..12].copy_from_slice(&filtered.to_be_bytes());
    b[12..16].copy_from_slice(&victories.to_be_bytes());
    storage::set(KEY_GLOBAL, &b);
}

fn update_leaderboard(identity: &[u8; 20], st: &MissionState) {
    // 28B record: 20B identity + 1B mode + 1B status + 1B round + 1B false_filtered + 2B best_score + 2B victories
    let mut raw = [0u8; 1 + MAX_LEADERBOARD * 28];
    let n = storage::get_into(KEY_LEADERS, &mut raw).unwrap_or(0);
    let mut count = if n >= 1 {
        (raw[0] as usize).min(MAX_LEADERBOARD)
    } else {
        0
    };
    let mut entries = [[0u8; 28]; MAX_LEADERBOARD];
    let mut i = 0usize;
    while i < count && (1 + (i + 1) * 28) <= n {
        entries[i].copy_from_slice(&raw[1 + i * 28..1 + (i + 1) * 28]);
        i += 1;
    }
    count = i;

    let mut rec = [0u8; 28];
    rec[0..20].copy_from_slice(identity);
    rec[20] = st.mode;
    rec[21] = st.status;
    rec[22] = st.round;
    rec[23] = st.false_filtered;
    rec[24..26].copy_from_slice(&st.best_score.to_be_bytes());
    rec[26..28].copy_from_slice(&st.victories_won.to_be_bytes());

    let mut found = false;
    i = 0;
    while i < count {
        if &entries[i][0..20] == identity {
            entries[i] = rec;
            found = true;
            break;
        }
        i += 1;
    }
    if !found {
        if count < MAX_LEADERBOARD {
            entries[count] = rec;
            count += 1;
        } else {
            let lowest = u16::from_be_bytes([entries[count - 1][24], entries[count - 1][25]]);
            if st.best_score >= lowest {
                entries[count - 1] = rec;
            }
        }
    }

    // Insertion sort descending by best_score
    let mut a = 1usize;
    while a < count {
        let cur = entries[a];
        let cur_sc = u16::from_be_bytes([cur[24], cur[25]]);
        let mut b_idx = a;
        while b_idx > 0 {
            let prev_sc = u16::from_be_bytes([entries[b_idx - 1][24], entries[b_idx - 1][25]]);
            if cur_sc > prev_sc {
                entries[b_idx] = entries[b_idx - 1];
                b_idx -= 1;
            } else {
                break;
            }
        }
        entries[b_idx] = cur;
        a += 1;
    }

    let mut out = [0u8; 1 + MAX_LEADERBOARD * 28];
    out[0] = count as u8;
    i = 0;
    while i < count {
        out[1 + i * 28..1 + (i + 1) * 28].copy_from_slice(&entries[i]);
        i += 1;
    }
    storage::set(KEY_LEADERS, &out[0..1 + count * 28]);
}

fn push_mission_log(identity: &[u8; 20], st: &MissionState) {
    // 28B log: 20B identity + 1B mode + 1B status + 1B event_code + 1B round + 1B resolved + 1B filtered + 2B score
    let mut raw = [0u8; 1 + MAX_RECENT_LOGS * 28];
    let n = storage::get_into(KEY_LOGS, &mut raw).unwrap_or(0);
    let mut count = if n >= 1 {
        (raw[0] as usize).min(MAX_RECENT_LOGS)
    } else {
        0
    };
    let mut items = [[0u8; 28]; MAX_RECENT_LOGS];
    let mut i = 0usize;
    while i < count && (1 + (i + 1) * 28) <= n {
        items[i].copy_from_slice(&raw[1 + i * 28..1 + (i + 1) * 28]);
        i += 1;
    }
    count = i;

    let mut rec = [0u8; 28];
    rec[0..20].copy_from_slice(identity);
    rec[20] = st.mode;
    rec[21] = st.status;
    rec[22] = st.last_event_code;
    rec[23] = st.round;
    rec[24] = st.confirmed_resolved;
    rec[25] = st.false_filtered;
    rec[26..28].copy_from_slice(&st.score.to_be_bytes());

    if count == MAX_RECENT_LOGS {
        let mut k = 0usize;
        while k + 1 < MAX_RECENT_LOGS {
            items[k] = items[k + 1];
            k += 1;
        }
        items[MAX_RECENT_LOGS - 1] = rec;
    } else {
        items[count] = rec;
        count += 1;
    }

    let mut out = [0u8; 1 + MAX_RECENT_LOGS * 28];
    out[0] = count as u8;
    i = 0;
    while i < count {
        out[1 + i * 28..1 + (i + 1) * 28].copy_from_slice(&items[i]);
        i += 1;
    }
    storage::set(KEY_LOGS, &out[0..1 + count * 28]);
}

fn is_authorized_for_identity(caller: &[u8; 20], identity_addr: &[u8; 20]) -> bool {
    if *identity_addr == [0u8; 20] {
        return false;
    }
    if caller == identity_addr && context::code_hash_of(identity_addr).is_some() {
        return true;
    }
    let owner_cd = CallEncoder::<16>::new(SEL_ID_OWNER);
    if let Ok(raw) = call::static_call_raw(identity_addr, owner_cd.as_slice()) {
        if raw.len() >= 32 && raw[0..12] == [0u8; 12] && &raw[12..32] == caller {
            return true;
        }
    }
    let dev_cd = CallEncoder::<64>::new(SEL_ID_IS_DEVICE).push_address(caller);
    if let Ok(true) = call::static_call_bool(identity_addr, dev_cd.as_slice()) {
        return true;
    }
    let auth_cd = CallEncoder::<64>::new(SEL_ID_IS_AUTH).push_address(caller);
    if let Ok(true) = call::static_call_bool(identity_addr, auth_cd.as_slice()) {
        return true;
    }
    false
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

// ---------------------------------------------------------------------------
// ABI Entrypoints (`hps_entry!`)
// ---------------------------------------------------------------------------

hps_entry! {
    "initialize(string)"                                  => handle_initialize,
    "startMission(address,uint64,bytes32)"                => handle_start_mission,
    "stepMission(address,uint64,uint64,uint64,uint64)"    => handle_step_mission,
    "setScenarioMode(address,uint64)"                     => handle_set_mode,
    "getOverview(address)"                                => handle_get_overview,
}

fn handle_initialize(args: &CalldataReader) -> Result<i32, i32> {
    let label = args.dynamic_bytes(0).unwrap_or(b"SwarmMesh Autonomous Subnet");
    let len = label.len().min(64);
    let mut meta = [0u8; 65];
    meta[0] = len as u8;
    meta[1..1 + len].copy_from_slice(&label[..len]);
    storage::set(KEY_META, &meta[..1 + len]);
    ret::write_u64_word(1);
    Ok(32)
}

fn handle_start_mission(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let mode = (args.u64(1).unwrap_or(0) & 0xff) as u8;
    let client_salt = args.bytes32(2).unwrap_or([0u8; 32]);

    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mut st = load_mission(&identity);
    let blk = context::block_number();
    let (m_tot, r_tot, f_tot, v_tot) = load_global_counters();

    let mut seed_in = [0u8; 92];
    seed_in[0..20].copy_from_slice(&identity);
    seed_in[20..40].copy_from_slice(&caller);
    seed_in[40..48].copy_from_slice(&blk.to_be_bytes());
    seed_in[48..52].copy_from_slice(&m_tot.to_be_bytes());
    seed_in[52..54].copy_from_slice(&st.missions_played.to_be_bytes());
    seed_in[54] = mode;
    seed_in[60..92].copy_from_slice(&client_salt);
    let entropy = keccak256_host(&seed_in);

    st.init_mission(mode, &entropy);
    save_mission(&identity, &st);

    save_global_counters(m_tot.saturating_add(1), r_tot, f_tot, v_tot);
    push_mission_log(&identity, &st);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&(st.mode as u64).to_be_bytes());
    ev_data[8..16].copy_from_slice(&blk.to_be_bytes());
    events::emit(&[EV_MISSION_STARTED, addr_topic(&identity)], &ev_data);

    ret::write_u64_word(1);
    Ok(32)
}

fn handle_step_mission(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let cmd_kind = (args.u64(1).unwrap_or(0) & 0xff) as u8;
    let target_idx = (args.u64(2).unwrap_or(0) & 0xff) as u8;
    let target_x = (args.u64(3).unwrap_or(0) & 0xff) as u8;
    let target_y = (args.u64(4).unwrap_or(0) & 0xff) as u8;

    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mut st = load_mission(&identity);
    let prev_res = st.confirmed_resolved;
    let prev_flt = st.false_filtered;
    let prev_status = st.status;

    let blk = context::block_number();
    let salt_byte = ((blk as u8) ^ identity[19]).wrapping_add(st.round.wrapping_mul(17));
    step_swarm_mission(&mut st, cmd_kind, target_idx, target_x, target_y, salt_byte)?;
    save_mission(&identity, &st);

    let d_res = st.confirmed_resolved.saturating_sub(prev_res) as u32;
    let d_flt = st.false_filtered.saturating_sub(prev_flt) as u32;
    let d_vic = if prev_status == STATUS_ACTIVE && st.status == STATUS_VICTORY {
        1u32
    } else {
        0u32
    };
    if d_res > 0 || d_flt > 0 || d_vic > 0 {
        let (m_tot, r_tot, f_tot, v_tot) = load_global_counters();
        save_global_counters(
            m_tot,
            r_tot.saturating_add(d_res),
            f_tot.saturating_add(d_flt),
            v_tot.saturating_add(d_vic),
        );
    }

    update_leaderboard(&identity, &st);
    push_mission_log(&identity, &st);

    let mut ev_data = [0u8; 24];
    ev_data[0..8].copy_from_slice(&(st.round as u64).to_be_bytes());
    ev_data[8..16].copy_from_slice(&(st.last_event_code as u64).to_be_bytes());
    ev_data[16..24].copy_from_slice(&(st.score as u64).to_be_bytes());
    events::emit(&[EV_MISSION_STEPPED, addr_topic(&identity)], &ev_data);

    ret::write_u64_word(st.score as u64);
    Ok(32)
}

fn handle_set_mode(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let new_mode = if (args.u64(1).unwrap_or(0) & 0xff) == 1 {
        MODE_SCIFI_GRID
    } else {
        MODE_DISASTER_SAR
    };
    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mut st = load_mission(&identity);
    st.mode = new_mode;
    st.hazards[0].kind = new_mode;
    st.hazards[1].kind = new_mode;
    save_mission(&identity, &st);

    ret::write_u64_word(new_mode as u64);
    Ok(32)
}

fn handle_get_overview(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).unwrap_or([0u8; 20]);
    let st = if identity == [0u8; 20] {
        MissionState::empty()
    } else {
        load_mission(&identity)
    };
    let (m_tot, r_tot, f_tot, v_tot) = load_global_counters();

    let mut out = [0u8; 1120];
    // 0..16: global stats
    out[0..4].copy_from_slice(&m_tot.to_be_bytes());
    out[4..8].copy_from_slice(&r_tot.to_be_bytes());
    out[8..12].copy_from_slice(&f_tot.to_be_bytes());
    out[12..16].copy_from_slice(&v_tot.to_be_bytes());

    // 16..48: mission header (32 bytes)
    out[16] = st.status;
    out[17] = st.mode;
    out[18] = st.round;
    out[19] = MAX_ROUNDS;
    out[20] = st.validators_alive();
    out[21] = st.clients_alive();
    out[22] = st.specialist_charges;
    out[23] = st.confirmed_resolved;
    out[24] = st.false_filtered;
    out[25] = st.false_dispatches;
    out[26] = st.area_coverage_pct();
    out[27] = st.last_event_code;
    out[28..30].copy_from_slice(&st.score.to_be_bytes());
    out[30..32].copy_from_slice(&st.best_score.to_be_bytes());
    out[32..34].copy_from_slice(&st.missions_played.to_be_bytes());
    out[34..36].copy_from_slice(&st.victories_won.to_be_bytes());
    out[36] = st.badges_mask;
    out[37] = st.last_cmd_kind;
    out[38] = st.last_target_x;
    out[39] = st.last_target_y;
    out[40..48].copy_from_slice(&st.seed_tag);

    // 48..144: 8 units * 12 bytes
    let mut pos = 48usize;
    let mut u = 0usize;
    while u < NUM_UNITS {
        let un = &st.units[u];
        out[pos] = un.role;
        out[pos + 1] = un.status;
        out[pos + 2] = un.x;
        out[pos + 3] = un.y;
        out[pos + 4] = un.prev_x;
        out[pos + 5] = un.prev_y;
        out[pos + 6] = un.goal_x;
        out[pos + 7] = un.goal_y;
        out[pos + 8] = un.battery;
        out[pos + 9] = un.is_validator;
        out[pos + 10..pos + 12].copy_from_slice(&un.commit_tag.to_be_bytes());
        pos += 12;
        u += 1;
    }

    // 144..200: 7 contacts * 8 bytes (STRICT FOG-OF-WAR MASKING: hidden contacts return 0xFF!)
    let mut c = 0usize;
    while c < NUM_CONTACTS {
        let ct = &st.contacts[c];
        let pclass = ct.public_class;
        out[pos] = pclass;
        if pclass == PUBLIC_UNKNOWN {
            out[pos + 1] = 0xFF;
            out[pos + 2] = 0xFF;
            out[pos + 3] = 0xFF;
            out[pos + 4] = 0xFF;
            out[pos + 5] = 0;
            out[pos + 6] = 0;
            out[pos + 7] = 0;
        } else {
            out[pos + 1] = ct.x;
            out[pos + 2] = ct.y;
            out[pos + 3] = ct.prev_x;
            out[pos + 4] = ct.prev_y;
            out[pos + 5] = ct.quadrant_mask;
            out[pos + 6] = match pclass {
                PUBLIC_UNVERIFIED => 54,
                PUBLIC_CONFIRMED_OBJECTIVE | PUBLIC_RESOLVED => 99,
                PUBLIC_FILTERED_FALSE_SIGNAL => 3,
                _ => 0,
            };
            out[pos + 7] = ct.last_seen_round;
        }
        pos += 8;
        c += 1;
    }

    // 200..212: 2 hazards * 6 bytes
    let mut h = 0usize;
    while h < NUM_HAZARDS {
        let hz = &st.hazards[h];
        out[pos] = hz.x;
        out[pos + 1] = hz.y;
        out[pos + 2] = hz.radius;
        out[pos + 3] = hz.suppressed_turns;
        out[pos + 4] = hz.kind;
        out[pos + 5] = 0;
        pos += 6;
        h += 1;
    }

    // 212..312: 100-byte Bayesian uncertainty grid
    out[pos..pos + GRID_CELLS].copy_from_slice(&st.uncertainty);
    pos += GRID_CELLS;

    // 312..: leaderboard + recent activity logs
    let mut leaders_raw = [0u8; 1 + MAX_LEADERBOARD * 28];
    let l_n = storage::get_into(KEY_LEADERS, &mut leaders_raw).unwrap_or(0);
    let l_cnt = if l_n >= 1 {
        (leaders_raw[0] as usize).min(MAX_LEADERBOARD)
    } else {
        0
    };

    let mut logs_raw = [0u8; 1 + MAX_RECENT_LOGS * 28];
    let g_n = storage::get_into(KEY_LOGS, &mut logs_raw).unwrap_or(0);
    let g_cnt = if g_n >= 1 {
        (logs_raw[0] as usize).min(MAX_RECENT_LOGS)
    } else {
        0
    };

    out[pos] = l_cnt as u8;
    out[pos + 1] = g_cnt as u8;
    pos += 2;

    if l_cnt > 0 && l_n >= 1 + l_cnt * 28 {
        out[pos..pos + l_cnt * 28].copy_from_slice(&leaders_raw[1..1 + l_cnt * 28]);
        pos += l_cnt * 28;
    }
    if g_cnt > 0 && g_n >= 1 + g_cnt * 28 {
        out[pos..pos + g_cnt * 28].copy_from_slice(&logs_raw[1..1 + g_cnt * 28]);
        pos += g_cnt * 28;
    }

    ret::write(&out[..pos]);
    Ok(pos as i32)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autonomous_swarm_achieves_quorum_filters_decoys_and_wins_both_modes() {
        for mode in [MODE_DISASTER_SAR, MODE_SCIFI_GRID] {
            let mut entropy = [0u8; 32];
            for (i, b) in entropy.iter_mut().enumerate() {
                *b = ((i * 31 + (mode as usize) * 17) & 0xff) as u8;
            }
            let mut st = MissionState::empty();
            st.init_mission(mode, &entropy);
            assert_eq!(st.status, STATUS_ACTIVE);
            assert_eq!(st.validators_alive(), 3);
            assert_eq!(st.clients_alive(), 5);

            for step in 0..MAX_ROUNDS {
                if st.status != STATUS_ACTIVE {
                    break;
                }
                step_swarm_mission(&mut st, CMD_AUTO_SWARM, 0, 0, 0, step * 7 + 3).unwrap();
                // Persistent BFT Relay Validators on perimeter must NEVER drop below quorum!
                assert_eq!(st.validators_alive(), 3);
            }

            assert_eq!(
                st.status, STATUS_VICTORY,
                "mode {} expected VICTORY within 12 autonomous ticks, got status={} resolved={}/3 filtered={}/4 round={}",
                mode, st.status, st.confirmed_resolved, st.false_filtered, st.round
            );
            assert_eq!(st.confirmed_resolved, NUM_TRUE_OBJECTIVES);
            assert_eq!(st.false_dispatches, 0, "Autonomous quorum must never waste charges on false signals!");
            assert!(st.score >= 700, "Expected high victory score, got {}", st.score);
        }
    }

    #[test]
    fn premature_force_dispatch_on_false_signal_consumes_charge_without_crashing() {
        let mut st = MissionState::empty();
        let entropy = [0x42u8; 32];
        st.init_mission(MODE_SCIFI_GRID, &entropy);
        // Mark contact #3 (a known false decoy) as 1-angle UNVERIFIED and force-dispatch Specialist to it
        st.contacts[3].public_class = PUBLIC_UNVERIFIED;
        st.contacts[3].quadrant_mask = 1;
        step_swarm_mission(&mut st, CMD_FORCE_DISPATCH, 3, 0, 0, 9).unwrap();
        assert_eq!(st.specialist_charges, 2);
        assert_eq!(st.false_dispatches, 1);
        assert_eq!(st.contacts[3].public_class, PUBLIC_FILTERED_FALSE_SIGNAL);

        // Roundtrip serialization check
        let bytes = st.to_bytes();
        let decoded = MissionState::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.specialist_charges, 2);
        assert_eq!(decoded.false_dispatches, 1);
        assert_eq!(decoded.mode, MODE_SCIFI_GRID);
    }
}
